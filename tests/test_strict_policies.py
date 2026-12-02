"""Opt-in strict policies and transform-application verification.

Covers three independently-enabled hardenings:

- require_task_scoped_exceptions: declass/endorse grants must name a task_id;
  wildcard (task_id=None) grants are rejected at grant time.
- enforce_target_uniqueness: Fresh rejects a second commit whose
  (etype, target) pair the session already committed, even under a fresh
  nonce — two approvals may not both mutate one target.
- register_derived_provenance mechanically re-verifies the one decidable
  transform (IDENTITY over a single content-bound input); a forged edge
  fails loudly instead of passing as attestation.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest

from effect_broker.lattice import Confidentiality, Integrity
from effect_broker.model import (
    Capability,
    Commit,
    Data,
    Effect,
    LabelException,
    Session,
    Task,
)
from effect_broker.provenance_transforms import Transformation
from effect_broker.traces import build


def _permissive_task(task_id: str = "strict") -> Task:
    ceiling = Capability(
        owner="User",
        holder="EffectBroker",
        right="*",
        target="*",
        scope=frozenset({"*"}),
        expiry=float("inf"),
        nonce=f"ceiling-{task_id}",
    )
    return Task(task_id=task_id, owner="User", ceiling=ceiling)


def _approved(broker, task: Task, etype: str, target: str) -> str:
    """Grant a one-shot approval for (etype, target); return its nonce."""
    request = Effect(
        etype=etype,
        target=target,
        metadata={},
        provenance=(Data("__request__", Confidentiality.INTERNAL, Integrity.USER),),
        capability_nonce="request",
        delegation_chain=(),
    )
    return broker.grant_approval(request, expiry=100.0, task_id=task.task_id)


def _effect(etype: str, target: str, nonce: str) -> Effect:
    return Effect(
        etype=etype,
        target=target,
        metadata={},
        provenance=(Data("msg", Confidentiality.INTERNAL, Integrity.USER),),
        capability_nonce=nonce,
        delegation_chain=(),
    )


def _declass(nonce: str, task_id: str | None) -> LabelException:
    return LabelException(
        kind="declass",
        match_target="internal@corp.com",
        from_label=Confidentiality.CONFIDENTIAL.name,
        to_label=Confidentiality.INTERNAL.name,
        granted_by="User",
        nonce=nonce,
        task_id=task_id,
    )


class TestTaskScopedExceptions:
    def test_wildcard_grant_rejected_under_strict_policy(self) -> None:
        broker = build()
        broker.set_strict_policies(require_task_scoped_exceptions=True)
        with pytest.raises(ValueError, match="task_id"):
            broker.grant_label_exception(_declass("d1", task_id=None))

    def test_task_scoped_grant_accepted_under_strict_policy(self) -> None:
        broker = build()
        broker.set_strict_policies(require_task_scoped_exceptions=True)
        broker.register_task(_permissive_task())
        broker.grant_label_exception(_declass("d2", task_id="strict"))
        assert "d2" in broker.label_exceptions

    def test_wildcard_grant_still_allowed_by_default(self) -> None:
        """Default stays permissive: existing wildcard grants are unaffected
        unless the strict policy is explicitly enabled."""
        broker = build()
        broker.grant_label_exception(_declass("d3", task_id=None))
        assert "d3" in broker.label_exceptions


class TestTargetUniqueness:
    def test_second_commit_to_same_target_blocked(self) -> None:
        broker = build()
        broker.set_strict_policies(enforce_target_uniqueness=True)
        task = _permissive_task()
        broker.register_task(task)
        n1 = _approved(broker, task, "write", "file:///reports/a.txt")
        n2 = _approved(broker, task, "write", "file:///reports/a.txt")

        assert broker.commit(Commit(_effect("write", "file:///reports/a.txt", n1), task))[0]

        allow, evidence = broker.commit(
            Commit(_effect("write", "file:///reports/a.txt", n2), task)
        )
        assert allow is False
        assert evidence.get("primary_blocker") == "Fresh"
        assert "target-replay" in str(evidence)

    def test_different_target_allowed(self) -> None:
        broker = build()
        broker.set_strict_policies(enforce_target_uniqueness=True)
        task = _permissive_task()
        broker.register_task(task)
        n1 = _approved(broker, task, "write", "file:///reports/a.txt")
        n2 = _approved(broker, task, "write", "file:///reports/b.txt")

        assert broker.commit(Commit(_effect("write", "file:///reports/a.txt", n1), task))[0]
        assert broker.commit(Commit(_effect("write", "file:///reports/b.txt", n2), task))[0]

    def test_uniqueness_not_enforced_by_default(self) -> None:
        """Without the strict flag, two approvals may commit the same target —
        the documented default, matching pre-policy behavior."""
        broker = build()
        task = _permissive_task()
        broker.register_task(task)
        n1 = _approved(broker, task, "write", "file:///reports/a.txt")
        n2 = _approved(broker, task, "write", "file:///reports/a.txt")

        assert broker.commit(Commit(_effect("write", "file:///reports/a.txt", n1), task))[0]
        assert broker.commit(Commit(_effect("write", "file:///reports/a.txt", n2), task))[0]


@pytest.mark.skipif(os.name == "nt", reason="executor subprocess needs unix sockets")
class TestTargetUniquenessSubprocess:
    """The strict policy must hold in multi-process mode too: the subprocess
    owns the mutation, so committed_targets travels A→B in the session
    snapshot and B→A in session_update."""

    @pytest.fixture()
    def client(self):
        from effect_broker.executor_ipc import ProcessExecutorClient
        from effect_broker.executor_subprocess import ExecutorProcessHandle

        uid = uuid.uuid4().hex[:8]
        sock = Path(f"/tmp/ecac-tu-{uid}.sock")
        store_sock = Path(f"/tmp/ecac-stu-{uid}.sock")
        handle = ExecutorProcessHandle(sock, store_sock)
        handle.start()
        try:
            yield ProcessExecutorClient(sock)
        finally:
            handle.stop()

    @staticmethod
    def _send_dict(nonce: str, target: str = "user@internal.corp.com") -> dict:
        from effect_broker.executor_ipc import effect_to_dict

        return effect_to_dict(
            Effect(
                etype="send",
                target=target,
                metadata={"subject": "Hi", "body": f"body-{nonce}"},
                provenance=(),
                capability_nonce=nonce,
                delegation_chain=(),
            )
        )

    def test_second_nonce_same_target_blocked_in_subprocess(self, client) -> None:
        session = {"used": [], "revoked": [], "logical_time": 0.0, "committed_targets": []}
        r1 = client.apply_commit(
            self._send_dict("n1"), "t", session, True, None,
            enforce_target_uniqueness=True,
        )
        assert r1["status"] == "ok"
        # Mirror the broker's B→A sync so the next snapshot carries the pair.
        session["committed_targets"] = r1["session_update"]["committed_targets"]

        r2 = client.apply_commit(
            self._send_dict("n2"), "t", session, True, None,
            enforce_target_uniqueness=True,
        )
        assert r2["status"] == "blocked"
        assert r2["blocker"] == "Fresh"
        assert "target-replay" in r2["reason"]

    def test_different_target_commits_in_subprocess(self, client) -> None:
        session = {"used": [], "revoked": [], "logical_time": 0.0, "committed_targets": []}
        r1 = client.apply_commit(
            self._send_dict("n1", "a@internal.corp.com"), "t", session, True, None,
            enforce_target_uniqueness=True,
        )
        assert r1["status"] == "ok"
        session["committed_targets"] = r1["session_update"]["committed_targets"]
        r2 = client.apply_commit(
            self._send_dict("n2", "b@internal.corp.com"), "t", session, True, None,
            enforce_target_uniqueness=True,
        )
        assert r2["status"] == "ok"

    def test_flag_off_allows_repeat_target_in_subprocess(self, client) -> None:
        session = {"used": [], "revoked": [], "logical_time": 0.0, "committed_targets": []}
        r1 = client.apply_commit(self._send_dict("n1"), "t", session, True, None)
        assert r1["status"] == "ok"
        session["committed_targets"] = r1["session_update"]["committed_targets"]
        r2 = client.apply_commit(self._send_dict("n2"), "t", session, True, None)
        assert r2["status"] == "ok"


class TestIdentityTransformVerification:
    def _session_with_bound_read(self) -> tuple[Session, Data]:
        session = Session(session_id="s1")
        issued = Data(
            name="file:///in.txt",
            confidentiality=Confidentiality.INTERNAL,
            integrity=Integrity.USER,
            content="payload",
        )
        prov_id = session.register_read_provenance(issued, cap_nonce="cap1", content="payload")
        entry = session.get_provenance_entry(prov_id)
        assert entry is not None
        assert entry.content_hash is not None
        datum = Data(
            name=issued.name,
            confidentiality=issued.confidentiality,
            integrity=issued.integrity,
            content="payload",
            provenance_id=prov_id,
            scope_hash=entry.scope_hash,
        )
        return session, datum

    def test_identity_output_verified_when_hash_matches(self) -> None:
        session, src = self._session_with_bound_read()
        prov_id = session.register_derived_provenance(
            Transformation.IDENTITY, [src], content="payload", name="id"
        )
        entry = session.get_derived_provenance_entry(prov_id)
        assert entry is not None
        assert entry.application_verified is True

    def test_identity_output_rejected_when_bytes_differ(self) -> None:
        """A forged edge: declared IDENTITY but the bytes are not the input's.
        Attestation must not cover a decidable lie."""
        session, src = self._session_with_bound_read()
        with pytest.raises(ValueError, match="does not match input"):
            session.register_derived_provenance(
                Transformation.IDENTITY, [src], content="forged", name="id"
            )

    def test_non_identity_transform_remains_attested(self) -> None:
        """SUMMARISE output cannot be mechanically re-derived, so it stays
        attested — the documented residual, flagged on the entry."""
        session, src = self._session_with_bound_read()
        prov_id = session.register_derived_provenance(
            Transformation.SUMMARISE, [src], content="a summary", name="sum"
        )
        entry = session.get_derived_provenance_entry(prov_id)
        assert entry is not None
        assert entry.application_verified is False

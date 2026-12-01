"""The recovery oracle must confirm the OPERATION, not the file's existence.

`reconcile_unknowns` settles a `committed_without_evidence` verdict by asking
the filesystem. It used to call `verify_write(path)` with no content binding:
any file at the path — including one containing unrelated data, or one that
predates the effect — counted as "the write happened". A crash-torn write
whose bytes never landed (or landed differently) was settled as COMMITTED.

The fix binds reconciliation to the content hash the gate authorized:
`record_authorization` now carries `content_hash` (the same binding the
content-binding check enforces at execute time), the oracle recomputes
sha256 of the on-disk bytes, and only a match settles the unknown. No hash
recorded → the oracle cannot speak for the operation → stays UNKNOWN.
"""

from __future__ import annotations

import os
from unittest import mock

import pytest

from effect_broker.ledger import LedgerVerdict, UnknownLedgerResult
from effect_broker.model import Capability, Task
from effect_broker.oracle import IndependentOracle
from effect_broker.shim_real import RealFileShim
from effect_broker.traces import build


@pytest.fixture
def scoped(tmp_path):
    canon = os.path.realpath(str(tmp_path))
    b = build()
    task = Task(
        task_id="t",
        owner="User",
        ceiling=Capability(
            owner="User",
            holder="tool",
            right="*",
            target="*",
            scope=frozenset({f"file://{canon}"}),
            expiry=float("inf"),
            nonce="cap",
        ),
    )
    b.register_task(task)
    b.capabilities["cap"] = task.ceiling
    return b, canon


def _torn_write(b, tmpdir: str, content: bytes = b"data") -> str:
    """A write that lands on disk but loses its process before evidence."""
    shim = RealFileShim(b, task_id="t", tool_name="tool")
    target = os.path.join(tmpdir, "torn.txt")

    def die(*_args, **_kwargs):
        raise SystemExit("killed after the write, before measuring it")

    with mock.patch.object(RealFileShim, "_evidence_after_io", side_effect=die):
        with pytest.raises(SystemExit):
            shim._op("write", target, lambda _path: None, content)
    return target


class TestReconcileBindsContent:
    def test_unrelated_content_does_not_settle(self, scoped) -> None:
        """THE HOLE: file exists with DIFFERENT bytes than authorized.

        Pre-fix, existence alone settled this as committed. Post-fix the
        oracle's content check refutes it and the effect stays UNKNOWN.
        """
        b, tmpdir = scoped
        target = _torn_write(b, tmpdir, content=b"data")
        # Someone else's bytes land at the path before reconciliation.
        with open(target, "wb") as f:
            f.write(b"NOT the authorized payload!!")

        report = IndependentOracle().reconcile_unknowns(b.ledger)

        assert report.settled == ()
        key = b.ledger.unknown_keys()[0]
        verdict = b.ledger.verify(*key)
        assert isinstance(verdict, UnknownLedgerResult)
        assert verdict is not LedgerVerdict.CONFIRMED_COMMITTED

    def test_authorized_content_still_settles(self, scoped) -> None:
        """Legit case: the on-disk bytes ARE the authorized bytes."""
        b, tmpdir = scoped
        _torn_write(b, tmpdir, content=b"data")

        report = IndependentOracle().reconcile_unknowns(b.ledger)

        assert len(report.settled) == 1
        assert report.all_settled
        key = b.ledger.unknown_keys()
        assert key == [] or all(
            b.ledger.verify(*k) is LedgerVerdict.CONFIRMED_COMMITTED for k in key
        )

    def test_missing_content_binding_stays_unknown(self, scoped) -> None:
        """No recorded content hash → the oracle cannot prove the operation;
        fail closed rather than confirm on existence."""
        b, tmpdir = scoped
        _torn_write(b, tmpdir)
        key = b.ledger.unknown_keys()[0]
        # Simulate a legacy journal entry: authorization without content_hash.
        for entry in b.ledger._authorizations[key]:
            object.__setattr__(entry, "content_hash", None)

        report = IndependentOracle().reconcile_unknowns(b.ledger)

        assert report.settled == ()
        assert isinstance(b.ledger.verify(*key), UnknownLedgerResult)

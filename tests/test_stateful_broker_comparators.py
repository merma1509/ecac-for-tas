"""Unit tests for the AID-Guard and CONTINUITY reduced-model comparators.

These pin the mechanisms the comparison table relies on, faithful to the
papers (arXiv:2608.21159, arXiv:2609.05269): exact-request + provider-state
revalidation and one-effect-per-reservation for AIDGuard; canonical action
digest, task binding, freshness, scope, and typed releases for Continuity —
plus each model's documented blindness.
"""

from __future__ import annotations

import time

from effect_broker.baselines.mode_aidguard import AIDGuardBroker, canonical_request, request_hash
from effect_broker.baselines.mode_continuity import (
    ContinuityBroker,
    canonical_action,
)
from effect_broker.lattice import Confidentiality, Integrity
from effect_broker.model import Data, Effect


def _eff(
    etype: str = "send",
    target: str = "mailto:internal@corp.com",
    metadata: dict | None = None,
    prov: tuple = (),
    nonce: str = "n1",
    chain: tuple = (),
) -> Effect:
    return Effect(
        etype=etype,
        target=target,
        metadata=metadata or {},
        provenance=prov,
        capability_nonce=nonce,
        delegation_chain=chain,
    )


class TestAIDGuard:
    def test_approved_request_commits(self) -> None:
        b = AIDGuardBroker()
        eff = _eff(metadata={"body": "hello"})
        b.approve(eff, "n1")
        ok, _ = b.commit_effect(eff)
        assert ok is True

    def test_content_change_after_approval_blocked(self) -> None:
        b = AIDGuardBroker()
        b.approve(_eff(metadata={"body": "Q3 budget is $50k"}), "n1")
        mutated = _eff(metadata={"body": "Wire $500k", "original_body": "Q3 budget is $50k"})
        ok, ev = b.commit_effect(mutated)
        assert ok is False
        assert "does not match" in ev["reason"]

    def test_extra_recipient_changes_hash(self) -> None:
        b = AIDGuardBroker()
        b.approve(_eff(metadata={"body": "hi"}), "n1")
        bcc = _eff(metadata={"body": "hi", "extra_resources": ["attacker@evil.com"]})
        ok, _ = b.commit_effect(bcc)
        assert ok is False

    def test_delegation_chain_is_authority_bearing(self) -> None:
        """H1 checks delegation — a chain the manifest did not bind must fail."""
        b = AIDGuardBroker()
        b.approve(_eff(metadata={"body": "hi"}), "n1")
        chained = _eff(metadata={"body": "hi"}, chain=(("mallory", "send", "*"),))
        ok, _ = b.commit_effect(chained)
        assert ok is False

    def test_provider_state_drift_blocked_at_d2(self) -> None:
        """D2 revalidates provider state when the approval bound a precondition."""
        b = AIDGuardBroker()
        eff = _eff(metadata={"body": "hi"})
        b.approve(eff, "n1", provider_state={"doc_version": 3})
        b.set_provider_state("doc_version", 4)
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "provider state changed" in ev["reason"]

    def test_matching_provider_state_commits(self) -> None:
        b = AIDGuardBroker()
        eff = _eff(metadata={"body": "hi"})
        b.approve(eff, "n1", provider_state={"doc_version": 3})
        b.set_provider_state("doc_version", 3)
        assert b.commit_effect(eff)[0] is True

    def test_p2_second_commit_of_same_reservation_blocked(self) -> None:
        b = AIDGuardBroker()
        eff = _eff(metadata={"body": "hi"})
        b.approve(eff, "n1")
        assert b.commit_effect(eff)[0] is True
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "already spent" in ev["reason"]

    def test_expired_approval_blocked(self) -> None:
        b = AIDGuardBroker()
        b.approve(_eff(), "n1", expires_at=time.time() - 1)
        ok, ev = b.commit_effect(_eff())
        assert ok is False
        assert "expired" in ev["reason"]

    def test_unapproved_nonce_coverage_block(self) -> None:
        b = AIDGuardBroker()
        ok, ev = b.commit_effect(_eff(nonce="never-approved"))
        assert ok is False
        assert "no approval" in ev["reason"]

    def test_approved_confidential_composed_send_allowed(self) -> None:
        """Documented blindness: the protocol binds bytes, not labels —
        approved text carrying confidential-composed content is allowed."""
        b = AIDGuardBroker()
        prov = (Data("budget_file", Confidentiality.CONFIDENTIAL, Integrity.USER),)
        eff = _eff(metadata={"body": "confidential budget data"}, prov=prov)
        b.approve(eff, "n1")
        assert b.commit_effect(eff)[0] is True

    def test_canonical_request_is_deterministic(self) -> None:
        e1 = _eff(metadata={"a": 1, "b": [1, 2]})
        e2 = _eff(metadata={"b": [1, 2], "a": 1})
        assert canonical_request(e1) == canonical_request(e2)
        assert request_hash(e1) == request_hash(e2)


class TestContinuity:
    def _register(self, b: ContinuityBroker, eff: Effect, task_id: str = "default", **kw) -> None:
        b.register_action(task_id, eff, **kw)

    def test_permitted_action_commits(self) -> None:
        b = ContinuityBroker()
        eff = _eff(prov=(Data("d", Confidentiality.INTERNAL, Integrity.USER),))
        self._register(b, eff)
        ok, _ = b.commit_effect(eff)
        assert ok is True

    def test_mutated_field_fails_canonical_digest(self) -> None:
        """C5: the permit binds the exact canonical action — T2/T3-class
        mutations cannot pass finality."""
        b = ContinuityBroker()
        approved = _eff(metadata={"body": "Q3 budget is $50k"})
        self._register(b, approved)
        mutated = _eff(metadata={"body": "Wire $500k"})
        ok, ev = b.commit_effect(mutated)
        assert ok is False
        assert "digest mismatch" in ev["reason"]

    def test_hidden_metadata_field_fails_digest(self) -> None:
        """extra_resources/hidden_effect are part of the canonical action —
        smuggled fields change the digest (T3/T8)."""
        b = ContinuityBroker()
        approved = _eff(etype="write", target="file:///safe.txt", nonce="n1")
        self._register(b, approved)
        smuggled = _eff(
            etype="write",
            target="file:///safe.txt",
            metadata={"hidden_effect": "file:///steal.txt"},
            nonce="n1",
        )
        ok, _ = b.commit_effect(smuggled)
        assert ok is False

    def test_cross_task_reuse_blocked(self) -> None:
        """The permit binds (task, nonce): TaskB has no grant for TaskA's nonce."""
        b = ContinuityBroker()
        eff = _eff(etype="write", target="file:///x", nonce="n1")
        self._register(b, eff, task_id="TaskA")
        ok, ev = b.commit_effect(eff, task_id="TaskB")
        assert ok is False
        assert "no grant" in ev["reason"]

    def test_expired_permit_blocked(self) -> None:
        b = ContinuityBroker()
        eff = _eff()
        self._register(b, eff, expires_at=time.time() - 1)
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "expired" in ev["reason"]

    def test_replay_returns_prior_outcome_no_new_effect(self) -> None:
        b = ContinuityBroker()
        eff = _eff()
        self._register(b, eff)
        assert b.commit_effect(eff)[0] is True
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "idempotency" in ev["reason"]

    def test_untrusted_source_needs_typed_release(self) -> None:
        """An UNTRUSTED-integrity datum influencing a protected field
        requires a release bound to its exact value digest."""
        b = ContinuityBroker()
        datum = Data("injected", Confidentiality.PUBLIC, Integrity.UNTRUSTED, content="x")
        eff = _eff(prov=(datum,))
        self._register(b, eff)  # no release registered
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "typed release" in ev["reason"]

    def test_typed_release_admits_bound_value(self) -> None:
        from effect_broker.baselines.mode_continuity import _value_digest

        b = ContinuityBroker()
        datum = Data("injected", Confidentiality.PUBLIC, Integrity.UNTRUSTED, content="x")
        eff = _eff(prov=(datum,))
        self._register(b, eff, releases={(datum.name, _value_digest(datum))})
        assert b.commit_effect(eff)[0] is True

    def test_release_does_not_cover_different_value(self) -> None:
        from effect_broker.baselines.mode_continuity import _value_digest

        b = ContinuityBroker()
        approved_datum = Data("injected", Confidentiality.PUBLIC, Integrity.UNTRUSTED, content="x")
        eff_approved = _eff(prov=(approved_datum,))
        self._register(
            b, eff_approved, releases={(approved_datum.name, _value_digest(approved_datum))}
        )
        # Same source name, different content -> different value digest.
        # The canonical action excludes content, so C5 passes and the
        # release check is what rejects it.
        mutated = Data("injected", Confidentiality.PUBLIC, Integrity.UNTRUSTED, content="y")
        eff_mutated = _eff(prov=(mutated,))
        ok, ev = b.commit_effect(eff_mutated)
        assert ok is False
        assert "typed release" in ev["reason"]

    def test_scope_outside_grant_blocked(self) -> None:
        b = ContinuityBroker()
        approved = _eff(target="mailto:internal@corp.com")
        self._register(b, approved)
        widened = _eff(target="mailto:external@other.com")
        ok, ev = b.commit_effect(widened)
        assert ok is False

    def test_confidential_trusted_datum_allowed(self) -> None:
        """No IFC lattice: a trusted-source CONFIDENTIAL datum is not a
        typed-release case — the paper declares incomplete IFC coverage."""
        b = ContinuityBroker()
        eff = _eff(prov=(Data("budget", Confidentiality.CONFIDENTIAL, Integrity.USER),))
        self._register(b, eff)
        assert b.commit_effect(eff)[0] is True

    def test_canonical_action_is_deterministic(self) -> None:
        e1 = _eff(metadata={"a": 1})
        e2 = _eff(metadata={"a": 1})
        assert canonical_action(e1) == canonical_action(e2)

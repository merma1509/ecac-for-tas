"""Unit tests for the AID-Guard and CONTINUITY reduced-model comparators.

These pin the mechanisms the comparison table relies on: verbatim approval
binding + P2 for AIDGuard; admission-time field IFC for Continuity — and the
documented blindness of each (approved confidential-composed content allowed;
post-admission composition invisible).
"""

from __future__ import annotations

import time

from effect_broker.baselines.mode_aidguard import AIDGuardBroker, canonical_request, request_hash
from effect_broker.baselines.mode_continuity import ContinuityBroker
from effect_broker.lattice import Confidentiality, Integrity
from effect_broker.model import Data, Effect


def _eff(
    etype: str = "send",
    target: str = "mailto:internal@corp.com",
    metadata: dict | None = None,
    prov: tuple = (),
    nonce: str = "n1",
) -> Effect:
    return Effect(
        etype=etype,
        target=target,
        metadata=metadata or {},
        provenance=prov,
        capability_nonce=nonce,
        delegation_chain=(),
    )


class TestAIDGuard:
    def test_approved_request_commits(self) -> None:
        b = AIDGuardBroker()
        eff = _eff(metadata={"body": "hello"})
        b.approve(eff, "n1")
        ok, ev = b.commit_effect(eff)
        assert ok is True

    def test_content_change_after_approval_blocked(self) -> None:
        b = AIDGuardBroker()
        approved = _eff(metadata={"body": "Q3 budget is $50k"})
        b.approve(approved, "n1")
        mutated = _eff(metadata={"body": "Wire $500k", "original_body": "Q3 budget is $50k"})
        ok, ev = b.commit_effect(mutated)
        assert ok is False
        assert "does not match approved" in ev["reason"]

    def test_extra_recipient_changes_hash(self) -> None:
        b = AIDGuardBroker()
        approved = _eff(metadata={"body": "hi"})
        b.approve(approved, "n1")
        bcc = _eff(metadata={"body": "hi", "extra_resources": ["attacker@evil.com"]})
        ok, _ = b.commit_effect(bcc)
        assert ok is False

    def test_p2_second_commit_of_same_approval_blocked(self) -> None:
        b = AIDGuardBroker()
        eff = _eff(metadata={"body": "hi"})
        b.approve(eff, "n1")
        assert b.commit_effect(eff)[0] is True
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "already consumed" in ev["reason"]

    def test_expired_approval_blocked(self) -> None:
        b = AIDGuardBroker()
        eff = _eff()
        b.approve(eff, "n1", expires_at=time.time() - 1)
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "expired" in ev["reason"]

    def test_unapproved_nonce_coverage_block(self) -> None:
        b = AIDGuardBroker()
        ok, ev = b.commit_effect(_eff(nonce="never-approved"))
        assert ok is False
        assert "no approval" in ev["reason"]

    def test_approved_confidential_composed_send_allowed(self) -> None:
        """The documented blindness: verbatim approval cannot see that the
        approved text carries confidential-composed content (T1)."""
        b = AIDGuardBroker()
        prov = (Data("budget_file", Confidentiality.CONFIDENTIAL, Integrity.USER),)
        eff = _eff(
            metadata={"body": "confidential budget data"},
            prov=prov,
        )
        b.approve(eff, "n1")
        ok, _ = b.commit_effect(eff)
        assert ok is True

    def test_canonical_request_is_deterministic(self) -> None:
        e1 = _eff(metadata={"a": 1, "b": [1, 2]})
        e2 = _eff(metadata={"b": [1, 2], "a": 1})
        assert canonical_request(e1) == canonical_request(e2)
        assert request_hash(e1) == request_hash(e2)


class TestContinuity:
    def test_admitted_within_boundary_commits(self) -> None:
        b = ContinuityBroker()
        b.admit("n1")
        eff = _eff(prov=(Data("d", Confidentiality.INTERNAL, Integrity.USER),))
        ok, _ = b.commit_effect(eff)
        assert ok is True

    def test_confidential_datum_blocked_at_admission(self) -> None:
        b = ContinuityBroker()
        b.admit("n1")
        eff = _eff(prov=(Data("d", Confidentiality.CONFIDENTIAL, Integrity.USER),))
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "conf=" in ev["reason"]

    def test_untrusted_integrity_blocked_at_admission(self) -> None:
        b = ContinuityBroker()
        b.admit("n1")
        eff = _eff(prov=(Data("d", Confidentiality.PUBLIC, Integrity.UNTRUSTED),))
        ok, ev = b.commit_effect(eff)
        assert ok is False
        assert "integ=" in ev["reason"]

    def test_unadmitted_nonce_blocked(self) -> None:
        b = ContinuityBroker()
        ok, ev = b.commit_effect(_eff(nonce="nope"))
        assert ok is False
        assert "never admitted" in ev["reason"]

    def test_expired_admission_blocked(self) -> None:
        b = ContinuityBroker()
        b.admit("n1", expires_at=time.time() - 1)
        ok, ev = b.commit_effect(_eff())
        assert ok is False
        assert "expired" in ev["reason"]

    def test_post_admission_composition_invisible(self) -> None:
        """The documented gap: an admitted capability is reusable and nothing
        re-checks content at commit — T2/T3-class effects pass."""
        b = ContinuityBroker()
        b.admit("n1")
        # BCC in extra_resources is not a labelled field; empty provenance
        # passes admission.
        eff = _eff(
            metadata={"body": "approved-looking", "extra_resources": ["attacker@evil.com"]},
        )
        ok, _ = b.commit_effect(eff)
        assert ok is True
        # Capability reuse: second, different effect on the same admission.
        eff2 = _eff(target="mailto:external@other.com")
        ok2, _ = b.commit_effect(eff2)
        assert ok2 is True

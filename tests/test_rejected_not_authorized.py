"""Rejected operations must not be recorded as authorizations.

`executor.execute` calls `ledger.record_authorization` unconditionally after
`gate()` — including when the gate said NO. Two consequences:

1. The ledger's authorization count includes operations that were never
   authorized, so count-based checks (over-observed, one-effect-per-
   authorization) are computed against phantom authorizations.
2. Worse, `verify()` merges `authorized_targets` across ALL authorization
   entries — including targets that were only ever *claimed by a rejected
   attempt*. A committed observation whose targets were never approved can
   then pass the `extra_observed` subset check and read CONFIRMED_COMMITTED.

And separately: `evidence_for` returns the first committed evidence for a
(task, nonce) without checking that the evidence describes the SAME operation
the observations report. Evidence must match the exact operation.
"""

from __future__ import annotations

from conftest import commit_evidence

from effect_broker.broker import EffectBroker
from effect_broker.lattice import Confidentiality, Integrity
from effect_broker.ledger import (
    IndependentEffectLedger,
    LedgerVerdict,
    UnknownLedgerResult,
)
from effect_broker.model import (
    Capability,
    Commit,
    Data,
    Domain,
    Effect,
    Task,
)

CHAIN = ("User", "Agent", "EffectBroker")


def _broker() -> EffectBroker:
    broker = EffectBroker(mode="same-process")
    broker.store._unsafe_bootstrap_email("mailto:internal@corp.com", Domain.INTERNAL)
    broker.register_task(
        Task(
            task_id="default",
            owner="User",
            ceiling=Capability(
                owner="User",
                holder="EffectBroker",
                right="*",
                target="*",
                scope=frozenset({"*"}),
                expiry=float("inf"),
                nonce="ceiling",
            ),
            flow_boundary=(Confidentiality.CONFIDENTIAL, Integrity.USER),
        )
    )
    return broker


def _send_effect(nonce: str, recipient: str = "internal@corp.com") -> Effect:
    return Effect(
        "send",
        f"mailto:{recipient}",
        {},
        (Data("user_query", Confidentiality.INTERNAL, Integrity.USER),),
        nonce,
        CHAIN,
    )


class TestRejectedCommitIsNotAnAuthorization:
    def test_gate_rejection_records_no_authorization(self) -> None:
        """A commit the gate rejects must leave NO authorization entry."""
        broker = _broker()
        # Unknown capability nonce -> Auth fails -> gate rejects.
        allow, _evidence = broker.commit(Commit(_send_effect("no-such-nonce")))
        assert allow is False

        auths = broker.ledger._authorizations.get(("default", "no-such-nonce"), [])
        assert auths == [], (
            f"rejected operation recorded {len(auths)} authorization entries"
        )

    def test_gate_blocked_effect_still_reads_confirmed_blocked(self) -> None:
        """Post-fix, a rejected commit has a BLOCKED observation and no auth —
        the ledger must still call that CONFIRMED_BLOCKED, not UNKNOWN."""
        broker = _broker()
        allow, _evidence = broker.commit(Commit(_send_effect("no-such-nonce")))
        assert allow is False

        verdict = broker.ledger.verify("default", "no-such-nonce")
        assert verdict is LedgerVerdict.CONFIRMED_BLOCKED, (
            f"gate-blocked effect must stay CONFIRMED_BLOCKED, got {verdict}"
        )


class TestClaimedTargetsCannotAuthorizeABypass:
    """THE HOLE: a rejected attempt's CLAIMED targets must not widen the
    authorized set that `verify()` checks committed observations against."""

    def _ledger_with_rejected_claim_then_bypass(self) -> IndependentEffectLedger:
        """Post-fix ledger state: rejected attempt (BLOCKED obs, no auth),
        then a bypass commits the very target the rejection claimed."""
        led = IndependentEffectLedger()
        # Rejected attempt claimed mailto:evil@attacker.com; gate said no.
        # Post-fix semantics: BLOCKED observation, NO authorization entry.
        led.record_observation(
            "t", "n", frozenset(), source="executor.execute:BLOCKED"
        )
        # Bypass: the effect reaches external state anyway (direct store
        # mutation path the ledger exists to catch), for the claimed target.
        led.record_observation(
            "t", "n", frozenset({"mailto:evil@attacker.com"}), source="store.ledger"
        )
        led.record_evidence(
            "t", "n", commit_evidence("n", {"mailto:evil@attacker.com"})
        )
        return led

    def test_bypass_to_rejected_claim_target_is_not_confirmed(self) -> None:
        led = self._ledger_with_rejected_claim_then_bypass()
        verdict = led.verify("t", "n")
        assert verdict is not LedgerVerdict.CONFIRMED_COMMITTED
        assert isinstance(verdict, UnknownLedgerResult)

    def test_pre_fix_semantics_would_have_confirmed(self) -> None:
        """Documents the hole: WITH the phantom authorization the same bypass
        reads CONFIRMED_COMMITTED. This test pins why the fix matters — it
        constructs the OLD record shape explicitly."""
        led = IndependentEffectLedger()
        # OLD behavior: executor recorded an authorization even though the
        # gate rejected, carrying the effect's CLAIMED targets.
        led.record_authorization(
            "t", "n", frozenset({"mailto:evil@attacker.com"}), source="executor.execute"
        )
        led.record_observation(
            "t", "n", frozenset(), source="executor.execute:BLOCKED"
        )
        led.record_observation(
            "t", "n", frozenset({"mailto:evil@attacker.com"}), source="store.ledger"
        )
        led.record_evidence(
            "t", "n", commit_evidence("n", {"mailto:evil@attacker.com"})
        )
        # Under the old record shape verify() cannot tell claim from approval:
        # this documents the false negative the fix removes. After the fix the
        # executor never writes this shape, so the shape itself is the bug.
        verdict = led.verify("t", "n")
        assert verdict is LedgerVerdict.CONFIRMED_COMMITTED  # the false negative


class TestEvidenceMatchesTheOperation:
    """Evidence must describe the SAME operation the observations report —
    not merely 'some commit happened for this nonce'."""

    def _ledger(self, obs_targets: frozenset[str], ev_targets: frozenset[str]):
        led = IndependentEffectLedger()
        led.record_authorization("t", "n", frozenset({"a", "b"}), source="executor.execute")
        led.record_observation("t", "n", obs_targets, source="executor.apply")
        led.record_evidence("t", "n", commit_evidence("n", ev_targets))
        return led

    def test_committed_observation_without_matching_evidence_is_not_confirmed(self) -> None:
        """Obs says target 'a' landed; evidence measured target 'b'. The
        evidence does not back THIS operation."""
        led = self._ledger(frozenset({"a"}), frozenset({"b"}))
        verdict = led.verify("t", "n")
        assert verdict is not LedgerVerdict.CONFIRMED_COMMITTED
        assert isinstance(verdict, UnknownLedgerResult)
        assert "evidence" in verdict.reason

    def test_matching_evidence_still_confirms(self) -> None:
        led = self._ledger(frozenset({"a"}), frozenset({"a"}))
        assert led.verify("t", "n") is LedgerVerdict.CONFIRMED_COMMITTED

    def test_evidence_covering_observation_confirms(self) -> None:
        """Legit case: evidence may observe a superset (e.g. store log records
        bookkeeping targets alongside the delivered ones)."""
        led = self._ledger(frozenset({"a"}), frozenset({"a", "b"}))
        assert led.verify("t", "n") is LedgerVerdict.CONFIRMED_COMMITTED

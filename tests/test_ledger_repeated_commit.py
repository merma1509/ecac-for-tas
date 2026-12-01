"""the ledger must not confirm a repeated (double-committed) effect.

`verify()` counts committed observations against authorization entries, but a
replay that the broker re-authorized adds a matching auth entry each time — so
two commits produce auth=2 / committed=2, the `over-observed` guard does not
trip, and the verdict reads CONFIRMED_COMMITTED even though the effect mutated
external state twice.

The gate's Fresh predicate makes a same-nonce double commit unreachable
through the honest path; these tests construct the post-bypass ledger state
directly (the same way test_commit_ordering constructs post-crash states),
because the auditor's job is precisely to detect a commit the gate failed to
prevent.
"""

from __future__ import annotations

from conftest import commit_evidence

from effect_broker.ledger import IndependentEffectLedger, LedgerVerdict, UnknownLedgerResult


def _committed_ledger(*, auths: int, commits: int, blocks: int = 0) -> IndependentEffectLedger:
    """Ledger state for one nonce: `auths` authorizations, `commits` committed
    observations, `blocks` blocked observations."""
    led = IndependentEffectLedger()
    for _ in range(auths):
        led.record_authorization("t", "n", frozenset({"x"}), source="executor.execute")
    for _ in range(commits):
        led.record_observation("t", "n", frozenset({"x"}), source="executor.apply")
    for _ in range(blocks):
        led.record_observation("t", "n", frozenset(), source="executor.execute:BLOCKED")
    led.record_evidence("t", "n", commit_evidence("n", {"x"}))
    return led


class TestRepeatedCommitIsNotClean:
    def test_reauthorized_double_commit_is_flagged(self) -> None:
        """THE HOLE: auth=2, committed=2 — equal counts, but applied twice."""
        led = _committed_ledger(auths=2, commits=2)
        verdict = led.verify("t", "n")
        assert verdict is not LedgerVerdict.CONFIRMED_COMMITTED
        assert isinstance(verdict, UnknownLedgerResult)
        assert "repeated-commit" in verdict.reason

    def test_triple_commit_is_flagged(self) -> None:
        led = _committed_ledger(auths=3, commits=3)
        verdict = led.verify("t", "n")
        assert verdict is not LedgerVerdict.CONFIRMED_COMMITTED
        assert isinstance(verdict, UnknownLedgerResult)
        assert "committed_count=3" in verdict.reason

    def test_repeated_commit_reason_names_the_violation(self) -> None:
        led = _committed_ledger(auths=2, commits=2)
        verdict = led.verify("t", "n")
        assert isinstance(verdict, UnknownLedgerResult)
        assert "one-effect-per-authorization" in verdict.reason


class TestLegitimateCasesStillConfirm:
    def test_single_commit_is_confirmed(self) -> None:
        led = _committed_ledger(auths=1, commits=1)
        assert led.verify("t", "n") is LedgerVerdict.CONFIRMED_COMMITTED

    def test_committed_then_blocked_retry_stays_confirmed(self) -> None:
        """First commit lands, replay is gate-blocked: still a clean commit."""
        led = _committed_ledger(auths=1, commits=1, blocks=1)
        assert led.verify("t", "n") is LedgerVerdict.CONFIRMED_COMMITTED

    def test_committed_then_blocked_retry_with_reauth_stays_confirmed(self) -> None:
        """Two authorizations but only one application: no violation."""
        led = _committed_ledger(auths=2, commits=1, blocks=1)
        assert led.verify("t", "n") is LedgerVerdict.CONFIRMED_COMMITTED

    def test_over_observed_still_flagged(self) -> None:
        """The pre-existing guard: more commits than authorizations."""
        led = _committed_ledger(auths=1, commits=2)
        verdict = led.verify("t", "n")
        assert verdict is not LedgerVerdict.CONFIRMED_COMMITTED
        assert isinstance(verdict, UnknownLedgerResult)

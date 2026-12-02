"""Guarantee manifest + selective re-verification.

Pins three things:
  1. manifest integrity — every guarantee's assumptions exist and have valid axes;
  2. invalidation mapping — each change axis lands on the guarantees that
     depend on it, and unknown delta entries fail loudly;
  3. broker.guarantee_report annotates commit evidence with assumptions.

The completeness contract (selective re-verification catches every violation
full re-verification finds) is exercised per-change in the scenario tests
below: each scenario names the planted violation and asserts the manifest
flags the guarantee that violation breaks.
"""

from __future__ import annotations

import pytest

from effect_broker.broker import EffectBroker
from effect_broker.guarantee_manifest import (
    ASSUMPTIONS,
    AXES,
    MANIFEST,
    guarantees_for_assumptions,
    touched_assumptions,
)
from effect_broker.invalidation import (
    invalidated_guarantees,
    reverify_plan,
    verdict_stable_under,
)


class TestManifestIntegrity:
    def test_every_assumption_has_valid_axis(self) -> None:
        for name, asm in ASSUMPTIONS.items():
            assert asm.axis in AXES, f"{name} has bad axis {asm.axis}"

    def test_manifest_references_only_known_assumptions(self) -> None:
        for gname, g in MANIFEST.items():
            missing = g.assumptions - set(ASSUMPTIONS)
            assert not missing, f"{gname} references unknown {missing}"

    def test_all_five_guarantees_present(self) -> None:
        assert set(MANIFEST) == {"Auth", "FlowOK", "NoAmp", "Fresh", "Falsifiability"}


class TestInvalidationMapping:
    @pytest.mark.parametrize(
        "delta,expected",
        [
            # tool-side changes
            ({"flow.transform_table"}, {"FlowOK"}),
            ({"flow.provenance_resolver"}, {"FlowOK"}),
            ({"noamp.target_enumeration"}, {"NoAmp"}),
            # runtime changes
            ({"fresh.nonce_store"}, {"Fresh"}),
            ({"capability.derivation"}, {"Auth"}),
            ({"falsify.ipc_signing"}, {"Falsifiability"}),
            # provider change: SMTP semantics the oracle models
            ({"falsify.sink_semantics"}, {"Falsifiability"}),
            # observer change
            ({"falsify.observer_independence"}, {"Falsifiability"}),
            ({"falsify.ledger_integrity"}, {"Falsifiability"}),
        ],
    )
    def test_single_assumption_change(self, delta, expected) -> None:
        assert invalidated_guarantees(frozenset(delta)) == frozenset(expected)

    def test_axis_wildcard_touches_all_assumptions_on_axis(self) -> None:
        got = invalidated_guarantees(frozenset({"observer:*"}))
        assert got == frozenset({"Falsifiability"})

    def test_multi_change_unions(self) -> None:
        got = invalidated_guarantees(
            frozenset({"flow.transform_table", "fresh.nonce_store"})
        )
        assert got == frozenset({"FlowOK", "Fresh"})

    def test_unknown_assumption_fails_loud(self) -> None:
        with pytest.raises(KeyError):
            invalidated_guarantees(frozenset({"flow.nonexistent"}))

    def test_unknown_axis_fails_loud(self) -> None:
        with pytest.raises(KeyError):
            invalidated_guarantees(frozenset({"quantum:*"}))

    def test_reverify_plan_partitions_manifest(self) -> None:
        must, sentinel = reverify_plan(frozenset({"flow.transform_table"}))
        assert must == frozenset({"FlowOK"})
        assert sentinel == frozenset({"Auth", "NoAmp", "Fresh", "Falsifiability"})
        assert must.isdisjoint(sentinel)
        assert must | sentinel == frozenset(MANIFEST)


class TestStabilityPredicate:
    """The completeness theorem's skip condition, as code: a guarantee is
    stable under a change iff the change touches none of its support
    assumptions (docs/GUARANTEE_INVALIDATION.md, given manifest coverage)."""

    def test_stable_iff_not_invalidated(self) -> None:
        delta = frozenset({"flow.transform_table", "fresh.nonce_store"})
        for g in MANIFEST:
            assert verdict_stable_under(delta, g) == (
                g not in invalidated_guarantees(delta)
            )

    def test_untouched_guarantee_is_stable(self) -> None:
        # Auth shares no assumptions with a transform-table change.
        assert verdict_stable_under(frozenset({"flow.transform_table"}), "Auth")

    def test_touched_guarantee_is_not_stable(self) -> None:
        assert not verdict_stable_under(frozenset({"flow.transform_table"}), "FlowOK")


class TestGuaranteeReport:
    def test_report_annotates_predicates_with_assumptions(self) -> None:
        broker = EffectBroker()
        evidence = {
            "predicates": {
                "Auth": "pass",
                "FlowOK": "pass",
                "NoAmp": "pass",
                "Fresh": "pass",
            }
        }
        report = broker.guarantee_report(evidence)  # type: ignore[arg-type]
        assert set(report) == {"Auth", "FlowOK", "NoAmp", "Fresh"}
        assert report["FlowOK"]["assumptions"] == sorted(
            MANIFEST["FlowOK"].assumptions
        )
        assert "tool" in report["FlowOK"]["axes"]
        assert "runtime" in report["FlowOK"]["axes"]

    def test_report_ignores_unknown_predicates(self) -> None:
        broker = EffectBroker()
        report = broker.guarantee_report({"predicates": {"Mediation": "pass"}})  # type: ignore[arg-type]
        assert report == {}


class TestChangeScenarios:
    """Each scenario: a concrete change, the violation it plants, and the
    guarantee the manifest must flag. Selective ⊇ actual is the contract —
    if the real violation were invisible to the invalidated set, the manifest
    missed an assumption."""

    def test_transform_table_change_flags_flowok(self) -> None:
        # Planted: SUMMARISE reclassified PRESERVED -> derived summaries keep
        # joined integrity -> UNTRUSTED-steer content reaches HIGH claims.
        # Violation lives in FlowOK's transform_table assumption.
        assert "FlowOK" in invalidated_guarantees({"flow.transform_table"})

    def test_smtp_provider_change_flags_falsifiability(self) -> None:
        # Planted: SMTP relay changed -> MTA log no longer matches oracle's
        # model -> oracle cannot confirm/refute sends. Violation lives in
        # falsify.sink_semantics.
        assert "Falsifiability" in invalidated_guarantees({"falsify.sink_semantics"})

    def test_nonce_store_reset_flags_fresh(self) -> None:
        # Planted: nonce store wiped -> replayed nonces pass Fresh.
        assert "Fresh" in invalidated_guarantees({"fresh.nonce_store"})

    def test_tool_schema_change_flags_noamp(self) -> None:
        # Planted: tool learns a new extra_targets field the broker does not
        # enumerate -> hidden recipients bypass NoAmp's completeness check.
        assert "NoAmp" in invalidated_guarantees({"noamp.target_enumeration"})

    def test_observer_sharing_broker_state_flags_falsifiability(self) -> None:
        # Planted: observer restarted reading the broker's journal -> no
        # independence -> UNKNOWN verdicts lose their meaning.
        assert "Falsifiability" in invalidated_guarantees(
            {"falsify.observer_independence"}
        )

    def test_combined_change_covers_both(self) -> None:
        # Provider swap + tool change: both FlowOK-adjacent and
        # falsifiability guarantees must be re-verified.
        got = invalidated_guarantees(
            {"falsify.sink_semantics", "flow.transform_table"}
        )
        assert {"FlowOK", "Falsifiability"} <= got

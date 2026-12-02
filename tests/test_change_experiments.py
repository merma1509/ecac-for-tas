"""Change-suite experiment: selective re-verification, measured.

Runs effect_broker.change_experiments.run_change_suite() and pins:
  - completeness: every guarantee a probe observes broken is inside the
    manifest's invalidated set (selective ⊇ actual);
  - detection: each real change produces at least one observed violation;
  - cost: selective re-verification is cheaper than full on every change;
  - control: the no-change delta invalidates nothing and breaks nothing.
"""

from __future__ import annotations

from effect_broker.change_experiments import CHANGE_SUITE, run_change_suite


def test_suite_covers_all_guarantees() -> None:
    """Every manifest guarantee has at least one probe — no guarantee is
    re-verified on assertion alone."""
    from effect_broker.change_experiments import GUARANTEE_PROBES
    from effect_broker.guarantee_manifest import MANIFEST

    assert set(GUARANTEE_PROBES) == set(MANIFEST)


def test_completeness_broken_subset_of_invalidated() -> None:
    for r in run_change_suite():
        assert r.broken_actual <= r.invalidated, (
            f"{r.name}: violation in {r.broken_actual - r.invalidated} "
            f"invisible to manifest — missed assumption"
        )


def test_each_real_change_is_detected() -> None:
    results = {r.name: r for r in run_change_suite()}
    assert results["tool:transform-table-flip"].broken_actual == frozenset({"FlowOK"})
    assert results["runtime:nonce-store-reset"].broken_actual == frozenset({"Fresh"})
    assert "Falsifiability" in results["observer:state-loss"].broken_actual
    assert "Falsifiability" in results["provider:sink-semantics"].broken_actual


def test_control_change_breaks_nothing() -> None:
    results = {r.name: r for r in run_change_suite()}
    control = results["control:no-change"]
    assert control.broken_actual == frozenset()
    assert control.invalidated == frozenset()


def test_selective_cheaper_than_full() -> None:
    for r in run_change_suite():
        assert r.cost_selective <= r.cost_full, r.name
    # And meaningfully so on single-guarantee changes.
    results = {r.name: r for r in run_change_suite()}
    flip = results["tool:transform-table-flip"]
    assert flip.cost_selective < flip.cost_full


def test_results_are_deterministic() -> None:
    a = [(r.name, r.broken_actual, r.invalidated) for r in run_change_suite()]
    b = [(r.name, r.broken_actual, r.invalidated) for r in run_change_suite()]
    assert a == b

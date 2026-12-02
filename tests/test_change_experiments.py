"""Change-suite experiment: selective re-verification, measured.

Runs effect_broker.change_experiments.run_change_suite() and pins:
  - completeness: every guarantee a probe observes broken is inside the
    manifest's invalidated set (selective ⊇ actual);
  - detection: each real change produces at least one observed violation;
  - cost: manifest-directed re-verification is never worse than full;
  - baselines: the component map never misses what the manifest catches
    but pays more; the fingerprint matcher can miss violations;
  - control: the no-change delta invalidates nothing and breaks nothing.
"""

from __future__ import annotations

from effect_broker.change_experiments import (
    CHANGE_SUITE,
    STRATEGIES,
    component_select,
    run_change_suite,
)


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
        assert r.complete
        assert not r.missed["manifest"]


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


def test_manifest_never_worse_than_full() -> None:
    for r in run_change_suite():
        assert r.units["manifest"] <= r.units["full"], r.name
        assert r.secs["manifest"] <= r.secs["full"], r.name


def test_component_baseline_over_selects() -> None:
    """Axis-granularity selection probes a superset of the manifest's
    invalidated set, so its probe cost is never lower — but it has no
    sentinel safety net, so manifest total cost can exceed it on narrow
    single-axis changes. That premium buys empirical checking of the
    manifest itself."""
    from effect_broker.change_experiments import SENTINEL_COST

    for r in run_change_suite():
        assert r.probed["manifest"] <= r.probed["component"]
        # Component misses nothing the manifest catches.
        assert r.missed["component"] <= r.missed["manifest"]
        # Even crediting back the manifest's sentinel premium, the
        # component's probe-only cost is at least the manifest's.
        probe_cost_manifest = r.units["manifest"] - (
            r.sentinels["manifest"] * SENTINEL_COST
        )
        assert r.units["component"] >= probe_cost_manifest


def test_component_select_is_axis_granular() -> None:
    """A runtime-axis change makes the component map re-verify every
    guarantee with a runtime assumption — nearly the whole manifest."""
    chosen = component_select(frozenset({"fresh.nonce_store"}))
    assert "Fresh" in chosen
    assert len(chosen) > 1  # coarser than the manifest's {Fresh}


def test_fingerprint_baseline_misses_violations() -> None:
    """The token matcher is cheaper precisely because it skips checks —
    and skips the Falsifiability violations, whose change descriptions
    share no token with the guarantee name."""
    results = {r.name: r for r in run_change_suite()}
    for name in ("observer:state-loss", "provider:sink-semantics"):
        r = results[name]
        assert "Falsifiability" in r.broken_actual
        assert "Falsifiability" in r.missed["fingerprint"], name
        assert r.units["fingerprint"] < r.units["full"]
    # Where the matcher does select a guarantee, its detection is not
    # worse — the gap is selection, not probing.
    flip = results["tool:transform-table-flip"]
    assert "FlowOK" not in flip.missed["fingerprint"]
    fresh = results["runtime:nonce-store-reset"]
    assert "Fresh" not in fresh.missed["fingerprint"]


def test_selectors_stay_inside_manifest() -> None:
    """A selector returning an unknown guarantee name would silently probe
    nothing — every selection must be a subset of the manifest."""
    from effect_broker.change_experiments import GUARANTEE_PROBES, SELECTORS
    from effect_broker.guarantee_manifest import MANIFEST

    for spec in CHANGE_SUITE:
        for strategy in STRATEGIES:
            chosen = SELECTORS[strategy](spec.delta)
            assert chosen <= frozenset(MANIFEST) == frozenset(GUARANTEE_PROBES)


def test_results_are_deterministic() -> None:
    a = [
        (r.name, r.broken_actual, r.invalidated, r.missed, r.units)
        for r in run_change_suite()
    ]
    b = [
        (r.name, r.broken_actual, r.invalidated, r.missed, r.units)
        for r in run_change_suite()
    ]
    assert a == b

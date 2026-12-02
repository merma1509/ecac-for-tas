"""Selective re-verification: map a change to the guarantees it invalidates.

A ChangeDelta names what changed — assumption names or axis wildcards, see
guarantee_manifest.touched_assumptions. invalidated_guarantees() returns the
guarantees whose assumption set intersects the delta; reverify_plan() splits
the manifest into what must be re-verified and what only needs a sentinel
spot-check.

The completeness theorem and its hypotheses are stated and proved in
docs/GUARANTEE_INVALIDATION.md. Empirically: for every change in the suite,
every guarantee a full re-run shows violated must appear in the invalidated
set — a violation that selective re-verification would miss fails the test
loudly, meaning the manifest missed an assumption.
"""

from __future__ import annotations

from .guarantee_manifest import (
    MANIFEST,
    guarantees_for_assumptions,
    touched_assumptions,
)

#: A change delta: assumption names and/or "<axis>:*" wildcards.
ChangeDelta = frozenset[str]


def invalidated_guarantees(change: ChangeDelta) -> frozenset[str]:
    """Guarantees that may no longer hold after `change`."""
    return guarantees_for_assumptions(touched_assumptions(change))


def verdict_stable_under(change: ChangeDelta, guarantee: str) -> bool:
    """The skip condition from the completeness theorem: `guarantee`'s
    verdict is provably unchanged by `change` iff none of its support
    assumptions is touched — given the manifest's dependency coverage."""
    return guarantee not in invalidated_guarantees(change)


def reverify_plan(change: ChangeDelta) -> tuple[frozenset[str], frozenset[str]]:
    """(must_reverify, sentinel_only) partition of the manifest.

    must_reverify: guarantees with an assumption the change touches — full
    predicate re-check required.
    sentinel_only: guarantees untouched by the change — a cheap sentinel
    trace suffices to confirm they still hold (catches manifest omissions
    empirically rather than trusting the map absolutely).
    """
    bad = invalidated_guarantees(change)
    all_g = frozenset(MANIFEST)
    return bad, all_g - bad

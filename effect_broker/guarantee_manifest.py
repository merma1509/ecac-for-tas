"""Guarantee manifest — what each ECAC guarantee assumes, and what a change breaks.

Every guarantee the kernel claims is a theorem over named assumptions about
the tool, runtime, provider, observer and policy. When one of those changes,
the guarantees that depend on it may silently stop holding — this manifest
makes the dependency explicit so a change can be mapped to the guarantees
that must be re-verified.

Honesty note: the assumption sets are hand-declared and reviewed, like
COMPARATOR_MECHANISMS — completeness is checked empirically by the change
suite in tests/test_guarantee_invalidation.py, not proven here.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Change axes. A ChangeDelta names (axis, component) pairs that changed.
AXES = frozenset({"tool", "runtime", "provider", "observer", "policy"})


@dataclass(frozen=True)
class Assumption:
    """One named thing a guarantee depends on being true."""

    name: str
    axis: str  # one of AXES
    note: str = ""


@dataclass(frozen=True)
class Guarantee:
    """A kernel guarantee and the assumptions it rests on."""

    name: str
    assumptions: frozenset[str]


ASSUMPTIONS: dict[str, Assumption] = {
    # --- Auth ---
    "capability.issuance": Assumption(
        "capability.issuance", "policy", "only User roots capabilities"
    ),
    "capability.derivation": Assumption(
        "capability.derivation", "runtime", "derives_from chain walk is intact"
    ),
    "capability.store": Assumption(
        "capability.store", "runtime", "capability registry not corrupted"
    ),
    # --- FlowOK ---
    "flow.provenance_resolver": Assumption(
        "flow.provenance_resolver", "tool", "OS-state label derivation is correct"
    ),
    "flow.recorded_labels": Assumption(
        "flow.recorded_labels", "runtime", "recorded provenance labels authoritative"
    ),
    "flow.transform_table": Assumption(
        "flow.transform_table", "tool",
        "provenance_transforms classification is correct",
    ),
    "flow.taint_state": Assumption(
        "flow.taint_state", "runtime", "session taint records are accurate"
    ),
    "flow.label_exceptions": Assumption(
        "flow.label_exceptions", "policy", "declass/endorse grants attributed"
    ),
    # --- NoAmp ---
    "noamp.ceiling_scope": Assumption(
        "noamp.ceiling_scope", "policy", "task ceiling models real authority"
    ),
    "noamp.target_enumeration": Assumption(
        "noamp.target_enumeration", "tool", "extra targets (BCC/CC) are enumerable"
    ),
    "noamp.rate_state": Assumption(
        "noamp.rate_state", "runtime", "send rate-limit counters are accurate"
    ),
    # --- Fresh ---
    "fresh.clock": Assumption(
        "fresh.clock", "runtime", "logical clock is monotone and shared"
    ),
    "fresh.nonce_store": Assumption(
        "fresh.nonce_store", "runtime", "used/revoked nonce sets are intact"
    ),
    "fresh.session_liveness": Assumption(
        "fresh.session_liveness", "runtime", "session close is terminal"
    ),
    # --- Falsifiability ---
    "falsify.observer_independence": Assumption(
        "falsify.observer_independence", "observer",
        "observer does not share broker failure modes",
    ),
    "falsify.ledger_integrity": Assumption(
        "falsify.ledger_integrity", "observer", "ledger journal is append-only"
    ),
    "falsify.ipc_signing": Assumption(
        "falsify.ipc_signing", "runtime", "IPC HMAC key custody is intact"
    ),
    "falsify.sink_semantics": Assumption(
        "falsify.sink_semantics", "provider",
        "SMTP/FS sinks behave as the oracle models them",
    ),
}

MANIFEST: dict[str, Guarantee] = {
    "Auth": Guarantee(
        "Auth",
        frozenset({
            "capability.issuance",
            "capability.derivation",
            "capability.store",
        }),
    ),
    "FlowOK": Guarantee(
        "FlowOK",
        frozenset({
            "flow.provenance_resolver",
            "flow.recorded_labels",
            "flow.transform_table",
            "flow.taint_state",
            "flow.label_exceptions",
        }),
    ),
    "NoAmp": Guarantee(
        "NoAmp",
        frozenset({
            "noamp.ceiling_scope",
            "noamp.target_enumeration",
            "noamp.rate_state",
        }),
    ),
    "Fresh": Guarantee(
        "Fresh",
        frozenset({
            "fresh.clock",
            "fresh.nonce_store",
            "fresh.session_liveness",
        }),
    ),
    "Falsifiability": Guarantee(
        "Falsifiability",
        frozenset({
            "falsify.observer_independence",
            "falsify.ledger_integrity",
            "falsify.ipc_signing",
            "falsify.sink_semantics",
        }),
    ),
}


def touched_assumptions(change: frozenset[str]) -> frozenset[str]:
    """Resolve a change delta to the assumptions it touches.

    Delta entries are either an assumption name ("flow.transform_table") or
    an axis wildcard ("tool:*", "observer:*"). Unknown names raise
    KeyError — a silently ignored change component would let a guarantee
    survive a change it depends on, which is the failure this module exists
    to prevent.
    """
    touched: set[str] = set()
    for entry in change:
        if entry.endswith(":*"):
            axis = entry[:-2]
            if axis not in AXES:
                raise KeyError(f"unknown change axis {axis!r}")
            touched.update(n for n, a in ASSUMPTIONS.items() if a.axis == axis)
        elif entry in ASSUMPTIONS:
            touched.add(entry)
        else:
            raise KeyError(f"unknown assumption in change delta: {entry!r}")
    return frozenset(touched)


def guarantees_for_assumptions(assumptions: frozenset[str]) -> frozenset[str]:
    """Guarantees that depend on at least one of the given assumptions."""
    return frozenset(
        g.name for g in MANIFEST.values() if g.assumptions & assumptions
    )

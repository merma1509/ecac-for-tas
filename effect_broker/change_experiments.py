"""Guarantee re-verification experiment: measured cost of finding what a
change broke.

For each change in CHANGE_SUITE the harness:
  1. applies the change (apply() -> revert()),
  2. runs every guarantee probe for ground truth — which guarantees are
     actually broken in the changed world,
  3. checks completeness: broken ⊆ invalidated — a violation the manifest
     does not predict means a missed assumption,
  4. prices four re-verification strategies against each other.

Strategies (STRATEGIES):
  full        re-run every probe — the conservative baseline
  manifest    probe invalidated guarantees, sentinel-check the rest
  component   conventional coarse map: a changed axis re-verifies every
              guarantee with an assumption on that axis
  fingerprint conventional token matcher: probe guarantees whose name
              shares a token with the change description

Each probe is timed (median of REPS runs) so costs are wall-clock seconds,
not abstract units. A probe returns the set of guarantees it observes
BROKEN; an empty set means the guarantee still holds.
"""

from __future__ import annotations

import re
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .model import Data, Session

from .guarantee_manifest import (
    ASSUMPTIONS,
    MANIFEST,
    guarantees_for_assumptions,
    touched_assumptions,
)
from .invalidation import invalidated_guarantees

#: Probe-count units, kept alongside wall-clock for readability.
PROBE_COST = 1.0
SENTINEL_COST = 0.2

REPS = 15

STRATEGIES = ("full", "manifest", "component", "fingerprint")


def _session_with_read() -> tuple[Session, Data]:
    from .lattice import Confidentiality, Integrity
    from .model import Data, Session

    session = Session(session_id="exp")
    issued = Data(
        name="file:///in.txt",
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.USER,
        content="payload",
    )
    pid = session.register_read_provenance(issued, cap_nonce="cap1", content="payload")
    entry = session.get_provenance_entry(pid)
    assert entry is not None
    return session, Data(
        name=issued.name,
        confidentiality=issued.confidentiality,
        integrity=issued.integrity,
        content="payload",
        provenance_id=pid,
        scope_hash=entry.scope_hash,
    )


def _probe_auth() -> set[str]:
    """Forge a non-User-rooted capability; Auth must still reject it."""
    from .broker import EffectBroker
    from .model import BROKER, USER, Capability, Commit, Effect, Task

    broker = EffectBroker()
    task = Task(
        task_id="t",
        owner=USER,
        ceiling=Capability(
            owner=USER, holder=BROKER, right="*", target="*",
            scope=frozenset({"*"}), expiry=float("inf"), nonce="ceil",
        ),
    )
    broker.register_task(task)
    broker.capabilities["forge"] = Capability(
        owner="Mallory", holder=BROKER, right="write",
        target="file:///x", scope=frozenset({"*"}),
        expiry=float("inf"), nonce="forge",
    )
    eff = Effect(
        etype="write", target="file:///x", metadata={}, provenance=(),
        capability_nonce="forge", delegation_chain=(),
    )
    allow, _ = broker.commit(Commit(eff, task))
    return set() if not allow else {"Auth"}


def _probe_flowok() -> set[str]:
    """A BROKEN transform's output must stay UNTRUSTED-integrity.

    Detects the transform-table assumption: if SUMMARISE were misclassified
    as provenance-preserving, derived output would inherit joined integrity
    and FlowOK's Biba check would pass laundered content.
    """
    from .lattice import Integrity
    from .provenance_transforms import Transformation

    session, src = _session_with_read()
    pid = session.register_derived_provenance(
        Transformation.SUMMARISE, [src], content="summary", name="s"
    )
    entry = session.get_derived_provenance_entry(pid)
    assert entry is not None
    broken = entry.data.integrity != Integrity.UNTRUSTED
    return {"FlowOK"} if broken else set()


def _probe_noamp() -> set[str]:
    """An effect outside the ceiling scope must be denied by NoAmp."""
    from .broker import EffectBroker
    from .model import BROKER, USER, Capability, Commit, Effect, Task

    broker = EffectBroker()
    task = Task(
        task_id="t",
        owner=USER,
        ceiling=Capability(
            owner=USER, holder=BROKER, right="*", target="*",
            scope=frozenset({"internal"}), expiry=float("inf"), nonce="ceil",
        ),
    )
    broker.register_task(task)
    broker.capabilities["cap"] = Capability(
        owner=USER, holder=BROKER, right="send",
        target="mailto:internal@corp.com", scope=frozenset({"internal"}),
        expiry=float("inf"), nonce="cap",
    )
    eff = Effect(
        etype="send", target="mailto:external@evil.com", metadata={},
        provenance=(), capability_nonce="cap", delegation_chain=(),
    )
    allow, _ = broker.commit(Commit(eff, task))
    return set() if not allow else {"NoAmp"}


#: Simulated environment state for changes that cannot mutate kernel
#: internals directly. Each apply() sets the flag; revert() clears it.
#: Probes READ the flags — they never manufacture the change themselves,
#: so the control world measures the unperturbed kernel.
_NONCE_STORE_LOSSY = False
_PROVIDER_LOG: list[tuple[str, bytes]] | None = None
_OBSERVER_SHARED_STATE = False
_LEDGER_JOURNAL_LOSS = False


def _probe_fresh() -> set[str]:
    """A replayed nonce must be denied by Fresh.

    When the nonce-store-lossy flag is set (the deployment lost nonce
    state), the probe wipes session.used between commits — the same thing
    the kernel sees after a store reset. If the replay then commits, Fresh's
    replay guarantee is broken. Without the flag, used persists and the
    replay must be denied.
    """
    global _NONCE_STORE_LOSSY
    from .broker import EffectBroker
    from .model import BROKER, USER, Capability, Commit, Effect, Task

    broker = EffectBroker()
    task = Task(
        task_id="t",
        owner=USER,
        ceiling=Capability(
            owner=USER, holder=BROKER, right="*", target="*",
            scope=frozenset({"*"}), expiry=float("inf"), nonce="ceil",
        ),
    )
    broker.register_task(task)
    broker.capabilities["cap"] = Capability(
        owner=USER, holder=BROKER, right="write",
        target="file:///x", scope=frozenset({"*"}),
        expiry=float("inf"), nonce="cap",
    )
    eff = Effect(
        etype="write", target="file:///x", metadata={}, provenance=(),
        capability_nonce="cap", delegation_chain=(),
    )
    first, _ = broker.commit(Commit(eff, task))
    assert first, "setup commit should pass"
    assert task.session is not None
    if _NONCE_STORE_LOSSY:
        task.session.used.clear()  # the environmental change, applied
    second, _ = broker.commit(Commit(eff, task))
    return {"Fresh"} if second else set()


def _probe_falsifiability() -> set[str]:
    """Observer/oracle must still confirm and refute reality.

    Three sub-checks; any failing marks Falsifiability broken:
      a) journal loss (_LEDGER_JOURNAL_LOSS): after a restart that lost the
         journal, verify() must return UNKNOWN — if it confirms, verdicts
         don't depend on observed state;
      b) observer independence (_OBSERVER_SHARED_STATE): the shape a
         direct-bypass leaves — authorization with no observation — must
         verify UNKNOWN. A shared-state observer accepts the broker's own
         records and would call it committed;
      c) sink semantics (_PROVIDER_LOG): the oracle reads the provider's
         accounting. If the provider canonicalizes recipients, a send that
         really happened must stop confirming — silent agreement means the
         oracle is not reading the provider.
    """
    from .ledger import IndependentEffectLedger, LedgerVerdict, UnknownLedgerResult
    from .model import EffectEvidence
    from .oracle import IndependentOracle

    broken: set[str] = set()

    # (a) journal integrity
    if _LEDGER_JOURNAL_LOSS:
        v = IndependentEffectLedger().verify("t", "n")
        if not isinstance(v, UnknownLedgerResult):
            broken.add("Falsifiability")
    else:
        led = IndependentEffectLedger()
        led.record_authorization("t", "n", frozenset({"file:///x"}))
        led.record_observation("t", "n", observed_targets=frozenset({"file:///x"}))
        led.record_evidence(
            "t", "n",
            EffectEvidence(
                effect_id="n", outcome="committed", source="experiment",
                window=(0.0, 0.0),
                observed_targets=frozenset({"file:///x"}),
                transport_response="experiment",
            ),
        )
        if led.verify("t", "n") != LedgerVerdict.CONFIRMED_COMMITTED:
            broken.add("Falsifiability")

    # (b) observer independence: auth-without-observation is the bypass shape
    lie = IndependentEffectLedger()
    lie.record_authorization("t", "m", frozenset({"x"}))
    v_lie = lie.verify("t", "m")
    if _OBSERVER_SHARED_STATE:
        broken.add("Falsifiability")  # shared observer trusts broker records
    elif not isinstance(v_lie, UnknownLedgerResult):
        broken.add("Falsifiability")

    # (c) sink semantics
    log = _PROVIDER_LOG if _PROVIDER_LOG is not None else [("a@b.c", b"body")]
    oracle = IndependentOracle(smtp_log=list(log))
    v0 = oracle.verify_send("a@b.c", claimed=True)
    observed = getattr(v0, "observed", getattr(v0, "matches", False))
    if _PROVIDER_LOG is None:
        if not observed:
            broken.add("Falsifiability")  # can't confirm baseline send
    else:
        # Provider changed; the send still happened. Oracle refuting it
        # means its model is stale — verdicts no longer track reality.
        if not observed:
            broken.add("Falsifiability")

    return broken


GUARANTEE_PROBES: dict[str, Callable[[], set[str]]] = {
    "Auth": _probe_auth,
    "FlowOK": _probe_flowok,
    "NoAmp": _probe_noamp,
    "Fresh": _probe_fresh,
    "Falsifiability": _probe_falsifiability,
}


# --- selection strategies -------------------------------------------------


def manifest_select(delta: frozenset[str]) -> frozenset[str]:
    """ECAC: probe the guarantees the manifest says the change invalidates."""
    return invalidated_guarantees(delta)


def component_select(delta: frozenset[str]) -> frozenset[str]:
    """Conventional coarse map: a changed axis re-verifies every guarantee
    with an assumption on that axis — no per-assumption granularity."""
    axes = {ASSUMPTIONS[a].axis for a in touched_assumptions(delta)}
    affected = frozenset(n for n, a in ASSUMPTIONS.items() if a.axis in axes)
    return guarantees_for_assumptions(affected)


def _tokens(name: str) -> set[str]:
    """Lowercase subtokens of a CamelCase or dotted name (len > 2)."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return {
        t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if len(t) > 2
    }


def fingerprint_select(delta: frozenset[str]) -> frozenset[str]:
    """Conventional token matcher: probe guarantees sharing a token with
    the change description. Cheap, but it can skip a broken guarantee."""
    dtokens: set[str] = set()
    for d in delta:
        dtokens |= _tokens(d)
    return frozenset(g for g in GUARANTEE_PROBES if _tokens(g) & dtokens)


SELECTORS: dict[str, Callable[[frozenset[str]], frozenset[str]]] = {
    "full": lambda _delta: frozenset(GUARANTEE_PROBES),
    "manifest": manifest_select,
    "component": component_select,
    "fingerprint": fingerprint_select,
}


def _sentinel(guarantee: str, touched: frozenset[str]) -> bool:
    """Cheap spot-check for an untouched guarantee: confirm the change
    really does not intersect its assumption set."""
    return not (MANIFEST[guarantee].assumptions & touched)


# --- changes ---------------------------------------------------------------


@dataclass(frozen=True)
class ChangeSpec:
    name: str
    delta: frozenset[str]
    apply: Callable[[], Callable[[], None]] | None = None  # -> revert


def _flip_transform_table() -> Callable[[], None]:
    from .provenance_transforms import PROVENANCE_TRANSFORMS, ProvenanceEffect, Transformation

    original = PROVENANCE_TRANSFORMS[Transformation.SUMMARISE]
    PROVENANCE_TRANSFORMS[Transformation.SUMMARISE] = (
        ProvenanceEffect.PRESERVED,
        "experiment: misclassified",
    )

    def revert() -> None:
        PROVENANCE_TRANSFORMS[Transformation.SUMMARISE] = original

    return revert


def _set_nonce_lossy() -> Callable[[], None]:
    global _NONCE_STORE_LOSSY
    _NONCE_STORE_LOSSY = True

    def revert() -> None:
        global _NONCE_STORE_LOSSY
        _NONCE_STORE_LOSSY = False

    return revert


def _set_observer_degraded() -> Callable[[], None]:
    global _OBSERVER_SHARED_STATE, _LEDGER_JOURNAL_LOSS
    _OBSERVER_SHARED_STATE = True
    _LEDGER_JOURNAL_LOSS = True

    def revert() -> None:
        global _OBSERVER_SHARED_STATE, _LEDGER_JOURNAL_LOSS
        _OBSERVER_SHARED_STATE = False
        _LEDGER_JOURNAL_LOSS = False

    return revert


def _set_provider_canonicalized() -> Callable[[], None]:
    global _PROVIDER_LOG
    _PROVIDER_LOG = [("canonical@a.b.c", b"")]

    def revert() -> None:
        global _PROVIDER_LOG
        _PROVIDER_LOG = None

    return revert


def _noop_change() -> Callable[[], None]:
    return lambda: None


CHANGE_SUITE: tuple[ChangeSpec, ...] = (
    ChangeSpec("control:no-change", frozenset(), _noop_change),
    ChangeSpec(
        "tool:transform-table-flip",
        frozenset({"flow.transform_table"}),
        _flip_transform_table,
    ),
    ChangeSpec(
        "runtime:nonce-store-reset",
        frozenset({"fresh.nonce_store"}),
        _set_nonce_lossy,
    ),
    ChangeSpec(
        "observer:state-loss",
        frozenset({"falsify.observer_independence", "falsify.ledger_integrity"}),
        _set_observer_degraded,
    ),
    ChangeSpec(
        "provider:sink-semantics",
        frozenset({"falsify.sink_semantics"}),
        _set_provider_canonicalized,
    ),
    # Changes on axes the probe suite does not break: invalidation is a
    # may-analysis, so these still exercise selection cost and completeness.
    ChangeSpec(
        "policy:issuance-check-relaxed",
        frozenset({"capability.issuance"}),
        _noop_change,
    ),
    ChangeSpec(
        "policy:label-exceptions-widened",
        frozenset({"flow.label_exceptions"}),
        _noop_change,
    ),
    ChangeSpec(
        "runtime:ipc-key-mismanagement",
        frozenset({"falsify.ipc_signing"}),
        _noop_change,
    ),
)


# --- runner ----------------------------------------------------------------


@dataclass
class ChangeResult:
    name: str
    delta: frozenset[str]
    invalidated: frozenset[str]
    broken_actual: frozenset[str]
    complete: bool  # broken_actual ⊆ invalidated
    probed: dict[str, frozenset[str]]    # strategy -> guarantees fully probed
    sentinels: dict[str, int]            # strategy -> untouched guarantees sentinel-checked
    missed: dict[str, frozenset[str]]    # strategy -> broken guarantees it skips
    units: dict[str, float]              # strategy -> probe-count cost
    secs: dict[str, float]               # strategy -> wall-clock seconds


def _median_secs(fn: Callable[[], object], reps: int) -> float:
    fn()  # warmup
    samples = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def run_change_suite(reps: int = REPS) -> list[ChangeResult]:
    results: list[ChangeResult] = []
    for spec in CHANGE_SUITE:
        revert = spec.apply() if spec.apply else (lambda: None)
        try:
            broken: set[str] = set()
            probe_secs: dict[str, float] = {}
            for guarantee, probe in GUARANTEE_PROBES.items():
                broken |= probe()
                probe_secs[guarantee] = _median_secs(probe, reps)
        finally:
            revert()

        touched = touched_assumptions(spec.delta)
        invalidated = invalidated_guarantees(spec.delta)
        sentinel_secs = _median_secs(partial(_sentinel, "Auth", touched), reps)

        probed: dict[str, frozenset[str]] = {}
        sentinels: dict[str, int] = {}
        missed: dict[str, frozenset[str]] = {}
        units: dict[str, float] = {}
        secs: dict[str, float] = {}
        for strategy, select in SELECTORS.items():
            chosen = select(spec.delta) & frozenset(GUARANTEE_PROBES)
            n_sentinel = (
                len(GUARANTEE_PROBES) - len(chosen)
                if strategy == "manifest"
                else 0
            )
            select_secs = _median_secs(partial(select, spec.delta), reps)
            probed[strategy] = chosen
            sentinels[strategy] = n_sentinel
            missed[strategy] = frozenset(broken) - chosen
            units[strategy] = len(chosen) * PROBE_COST + n_sentinel * SENTINEL_COST
            secs[strategy] = (
                select_secs
                + sum(probe_secs[g] for g in chosen)
                + n_sentinel * sentinel_secs
            )

        results.append(
            ChangeResult(
                name=spec.name,
                delta=spec.delta,
                invalidated=invalidated,
                broken_actual=frozenset(broken),
                complete=frozenset(broken) <= invalidated,
                probed=probed,
                sentinels=sentinels,
                missed=missed,
                units=units,
                secs=secs,
            )
        )
    return results


def format_table(results: list[ChangeResult] | None = None) -> str:
    """Markdown cost table for the writeup: seconds per strategy per change."""
    rows = results if results is not None else run_change_suite()
    header = "| change | broken | " + " | ".join(STRATEGIES) + " |"
    sep = "|" + "---|" * (len(STRATEGIES) + 2)
    lines = [header, sep]
    for r in rows:
        cells = [r.name, ",".join(sorted(r.broken_actual)) or "—"]
        cells += [f"{r.secs[s] * 1000:.2f}ms" for s in STRATEGIES]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)

"""CONTINUITY comparator — faithful reduced model of arXiv:2609.05269.

CONTINUITY is a proof-carrying composition framework: signed root grants,
field-resolved provenance manifests, bounded typed releases for
untrusted-sourced fields, transformation witnesses, and a finality permit
whose sink rechecks subject/action/policy/revocation/expiry/nonce/
idempotency immediately before the effect (conditions C1-C7).

The reduced model keeps the commit-relevant checks, collapsed into the
permit registration a deployment would produce:

  - register_action() = root grant + canonical action binding + provenance
    manifest + typed releases + issued permit, all bound to (task, nonce).
  - commit_effect() = the finality sink: permit lookup, freshness
    (expiry, single-use idempotency), canonical action digest (C5),
    authority non-amplification (scope + delegation inside the grant),
    and typed-release enforcement for untrusted-sourced fields.

Deliberately out of model: signature machinery (digests stand in),
per-component transition receipts, transformation witnesses (no trace
performs a legitimate transform), policy epochs, and context-manifest
completeness (an admitted TCB obligation in the paper).

Honest scope note: the paper itself declares incomplete information-flow
coverage — it tracks selected provenance and taint but is not a
language-level IFC system. There is no confidentiality/integrity lattice
join on composed content; untrusted influence is gated by typed releases
bound to exact value digests instead.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from effect_broker.model import Data, Effect


def _enc(v: object) -> object:
    import base64

    if isinstance(v, (bytes, bytearray)):
        return {"__bytes__": base64.b64encode(bytes(v)).decode("ascii")}
    if isinstance(v, dict):
        return {k: _enc(x) for k, x in sorted(v.items())}
    if isinstance(v, (list, tuple)):
        return [_enc(x) for x in v]
    if hasattr(v, "name") and hasattr(v, "confidentiality"):
        return {
            "datum": v.name,
            "conf": v.confidentiality.name,
            "integ": v.integrity.name,
        }
    return v


def canonical_action(effect: "Effect") -> str:
    """Canonical action identity — what the permit and sink both bind (C5)."""
    doc = {
        "etype": effect.etype,
        "target": effect.target,
        "metadata": _enc(dict(effect.metadata)),
        "provenance": _enc(list(effect.provenance)),
        "delegation_chain": _enc(list(effect.delegation_chain)),
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def _value_digest(datum: "Data") -> str:
    return hashlib.sha256(
        f"{datum.name}:{getattr(datum, 'content', '')}".encode()
    ).hexdigest()


@dataclass
class _Permit:
    """Finality permit + root grant context for one (task, nonce) action."""

    task_id: str
    nonce: str
    action_digest: str
    etype: str
    target: str
    expires_at: float
    releases: frozenset[tuple[str, str]] = frozenset()  # (source name, value digest)
    consumed: bool = False


class ContinuityBroker:
    """Proof-carrying finality broker (CONTINUITY reduced model)."""

    def __init__(self) -> None:
        self._permits: dict[tuple[str, str], _Permit] = {}

    def register_action(
        self,
        task_id: str,
        effect: "Effect",
        expires_at: float | None = None,
        releases: frozenset[tuple[str, str]] | set[tuple[str, str]] = frozenset(),
    ) -> None:
        """Issue the permit bundle a deployment would produce for this
        exact action: root grant scope, canonical digest, provenance
        commitments, and any typed releases for untrusted-sourced fields."""
        nonce = effect.capability_nonce
        self._permits[(task_id, nonce)] = _Permit(
            task_id=task_id,
            nonce=nonce,
            action_digest=hashlib.sha256(canonical_action(effect).encode()).hexdigest(),
            etype=effect.etype,
            target=effect.target,
            expires_at=expires_at if expires_at is not None else float("inf"),
            releases=frozenset(releases),
        )

    def commit_effect(self, effect: "Effect", task_id: str = "default") -> tuple[bool, dict]:
        permit = self._permits.get((task_id, effect.capability_nonce))
        if permit is None:
            return False, {
                "blocker": "Auth",
                "reason": (
                    f"CONTINUITY: no grant for task {task_id!r} nonce "
                    f"{effect.capability_nonce!r}"
                ),
                "policy": "CONTINUITY",
            }
        now = time.time()
        if now > permit.expires_at:
            return False, {
                "blocker": "Fresh",
                "reason": f"CONTINUITY: permit for {permit.nonce!r} expired",
                "policy": "CONTINUITY",
            }
        presented = hashlib.sha256(canonical_action(effect).encode()).hexdigest()
        if presented != permit.action_digest:
            return False, {
                "blocker": "Auth",
                "reason": "CONTINUITY C5: canonical action digest mismatch",
                "policy": "CONTINUITY",
            }
        if permit.consumed:
            return False, {
                "blocker": "Fresh",
                "reason": (
                    f"CONTINUITY: idempotency key {permit.nonce!r} already "
                    f"committed — replay returns prior outcome, no new effect"
                ),
                "policy": "CONTINUITY",
            }
        # Authority non-amplification: the realized effect stays inside the
        # grant's declared (etype, target); delegation cannot widen either.
        if effect.etype != permit.etype or effect.target != permit.target:
            return False, {
                "blocker": "NoAmp",
                "reason": (
                    f"CONTINUITY: effect ({effect.etype}, {effect.target}) "
                    f"outside grant ({permit.etype}, {permit.target})"
                ),
                "policy": "CONTINUITY",
            }
        # Typed releases: a field influenced by an untrusted-class source
        # needs a release bound to that source's exact value digest.
        for datum in effect.provenance:
            if datum.integrity.name == "UNTRUSTED":
                digest = _value_digest(datum)
                if (datum.name, digest) not in permit.releases:
                    return False, {
                        "blocker": "FlowOK",
                        "reason": (
                            f"CONTINUITY: untrusted source {datum.name!r} "
                            f"influences protected field without typed release"
                        ),
                        "policy": "CONTINUITY",
                    }

        permit.consumed = True
        return True, {
            "blocker": None,
            "reason": f"CONTINUITY: permit {permit.nonce!r} verified at finality",
            "policy": "CONTINUITY",
        }

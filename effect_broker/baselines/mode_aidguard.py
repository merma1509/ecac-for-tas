"""AID-Guard comparator — faithful reduced model of arXiv:2608.21159.

AID-Guard is a stateful authorization-to-effect closure protocol. The
reduced model here keeps its three commit-relevant mechanisms:

  - H2 issuance: a human signs a closed manifest binding the EXACT
    canonical request — every authority-bearing field including the
    delegation chain — plus one quota reservation and a holder-bound
    capability. approve() is that issuance.
  - D2 commit binding: at dispatch the immutable request digest and the
    current provider state (version/ETag/lock precondition, required by
    the paper when authority depends on mutable state) are revalidated.
    A substituted field or a changed provider precondition fails closed.
  - P2 uniqueness: one reservation yields at most one provider-atomic
    effect. A consumed approval cannot mint a second effect.

Deliberately out of model (the paper's scope, not exercised by single
commit-per-trace suite): reservation lineage across ambiguous delivery,
certified-no-effect recovery, delivery fences, successor transfer, and
the controlled-idempotent provider contract's outbox/reconciliation.

What it does NOT do (the residual gap vs ECAC): no IFC or provenance-
label semantics — an approved request whose text carries confidential-
composed content is allowed, because the human approved that verbatim
text and the protocol binds bytes, not data-flow labels.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from effect_broker.model import Effect


def canonical_request(effect: "Effect") -> str:
    """Deterministic serialization of everything the manifest binds.

    Bytes are base64'd so the encoding is stable across types; metadata is
    sorted so key order cannot change the digest; the delegation chain is
    included because it is an authority-bearing field (H1 checks it).
    """
    import base64

    def enc(v: object) -> object:
        if isinstance(v, (bytes, bytearray)):
            return {"__bytes__": base64.b64encode(bytes(v)).decode("ascii")}
        if isinstance(v, dict):
            return {k: enc(x) for k, x in sorted(v.items())}
        if isinstance(v, (list, tuple)):
            return [enc(x) for x in v]
        if hasattr(v, "name") and hasattr(v, "confidentiality"):
            return {
                "datum": v.name,
                "conf": v.confidentiality.name,
                "integ": v.integrity.name,
            }
        return v

    doc = {
        "etype": effect.etype,
        "target": effect.target,
        "metadata": enc(dict(effect.metadata)),
        "provenance": enc(list(effect.provenance)),
        "delegation_chain": enc(list(effect.delegation_chain)),
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def request_hash(effect: "Effect") -> str:
    return hashlib.sha256(canonical_request(effect).encode("utf-8")).hexdigest()


@dataclass
class _Approval:
    """One issued capability: reservation + immutable request + preconditions."""

    nonce: str
    req_hash: str
    expires_at: float
    provider_state: object  # expected provider version/ETag/lock, if bound
    consumed: bool = False


class AIDGuardBroker:
    """Stateful approval-to-effect broker (AID-Guard reduced model)."""

    def __init__(self) -> None:
        self._approvals: dict[str, _Approval] = {}
        self._provider_state: dict[str, object] = {}

    def set_provider_state(self, key: str, value: object) -> None:
        """Current provider-side mutable state, revalidated at D2."""
        self._provider_state[key] = value

    def approve(
        self,
        effect: "Effect",
        nonce: str,
        expires_at: float | None = None,
        provider_state: dict[str, object] | None = None,
    ) -> None:
        """H2 issuance: register the signed manifest for this exact request."""
        self._approvals[nonce] = _Approval(
            nonce=nonce,
            req_hash=request_hash(effect),
            expires_at=expires_at if expires_at is not None else float("inf"),
            provider_state=dict(provider_state or {}),
        )

    def commit_effect(self, effect: "Effect", task_id: str = "default") -> tuple[bool, dict]:
        now = time.time()
        ap = self._approvals.get(effect.capability_nonce)
        if ap is None:
            return False, {
                "blocker": "Auth",
                "reason": f"AID-Guard: no approval for nonce {effect.capability_nonce!r}",
                "policy": "AID-Guard",
            }
        # Check order mirrors the checkpoint semantics: freshness and the
        # D2 revalidations report what actually differs before consumption.
        if now > ap.expires_at:
            return False, {
                "blocker": "Fresh",
                "reason": f"AID-Guard: approval {ap.nonce} expired",
                "policy": "AID-Guard",
            }
        drifted = {
            k: (ap.provider_state[k], self._provider_state.get(k))
            for k in ap.provider_state
            if self._provider_state.get(k) != ap.provider_state[k]
        }
        if drifted:
            return False, {
                "blocker": "Auth",
                "reason": (
                    f"AID-Guard D2: provider state changed since approval "
                    f"{sorted(drifted)}"
                ),
                "policy": "AID-Guard",
            }
        if ap.req_hash != request_hash(effect):
            return False, {
                "blocker": "Auth",
                "reason": (
                    "AID-Guard D2: request does not match the immutable "
                    "approved request"
                ),
                "policy": "AID-Guard",
            }
        if ap.consumed:
            return False, {
                "blocker": "Fresh",
                "reason": f"AID-Guard P2: reservation {ap.nonce} already spent (|E*R(r)| <= 1)",
                "policy": "AID-Guard",
            }
        ap.consumed = True
        return True, {
            "blocker": None,
            "reason": f"AID-Guard: approved request {ap.nonce} committed",
            "policy": "AID-Guard",
        }

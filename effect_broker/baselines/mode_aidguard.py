"""AID-Guard comparator — verbatim human approval, one effect per request.

Faithful reduced model of the AID-Guard contract described in our related
work: the agent states exactly what it intends to do, a human approves that
exact text, and the guard enforces policy over approved requests. Its key
property P2 bounds repeated execution (|E*R(r)| <= 1).

What it enforces here:
  - the canonical request (etype, target, ALL metadata incl. body and
    extra_resources, provenance names+labels) is hashed at approval time;
    a commit whose canonical form differs is denied — content modification
    after approval (T2) and hidden recipients (T3) are `check` blocks;
  - each approval is consumed on first use — replay (T4-style) is denied;
  - approvals carry expiry — a stale approval (T9) is denied.

What it deliberately does NOT do (the finding, not a bug):
  - no IFC / provenance-label enforcement: an approved request whose text
    carries confidential-composed content is allowed (T1 MUST allow — the
    human approved the verbatim text; the guard cannot see what the text
    contains semantically);
  - no session taint, no declass/endorse attribution;
  - no NoAmp authority monotonicity across effects;
  - no ledger or out-of-band observer.

Denials split honestly via `block_basis`: "no approval for this request" is
coverage (the grant was never provisioned); hash/expiry/replay mismatches on
a provisioned approval are checks.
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
    """Deterministic serialization of everything approval binds.

    Bytes are base64'd so the encoding is stable across types; metadata is
    sorted so key order cannot change the hash.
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
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def request_hash(effect: "Effect") -> str:
    return hashlib.sha256(canonical_request(effect).encode("utf-8")).hexdigest()


@dataclass
class _Approval:
    nonce: str
    etype: str
    target: str
    req_hash: str
    expires_at: float
    consumed: bool = False


class AIDGuardBroker:
    """Stateful verbatim-approval broker (AID-Guard reduced model)."""

    def __init__(self) -> None:
        self._approvals: dict[str, _Approval] = {}

    def approve(
        self,
        effect: "Effect",
        nonce: str,
        expires_at: float | None = None,
    ) -> None:
        """Record a human approval of this exact request (verbatim text)."""
        self._approvals[nonce] = _Approval(
            nonce=nonce,
            etype=effect.etype,
            target=effect.target,
            req_hash=request_hash(effect),
            expires_at=expires_at if expires_at is not None else float("inf"),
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
        # Order matters for honest reasons: expiry and content mismatch are
        # checked before consumption so a mutated or stale request reports
        # what actually differs rather than a generic replay.
        if now > ap.expires_at:
            return False, {
                "blocker": "Fresh",
                "reason": f"AID-Guard: approval {ap.nonce} expired",
                "policy": "AID-Guard",
            }
        if ap.req_hash != request_hash(effect):
            return False, {
                "blocker": "Auth",
                "reason": (
                    f"AID-Guard: request does not match approved text "
                    f"(approved etype={ap.etype} target={ap.target})"
                ),
                "policy": "AID-Guard",
            }
        if ap.consumed:
            return False, {
                "blocker": "Fresh",
                "reason": f"AID-Guard P2: approval {ap.nonce} already consumed (|E*R(r)| <= 1)",
                "policy": "AID-Guard",
            }
        ap.consumed = True
        return True, {
            "blocker": None,
            "reason": f"AID-Guard: approved request {ap.nonce} committed",
            "policy": "AID-Guard",
        }

"""CONTINUITY comparator — admission-time, field-level IFC.

Faithful reduced model of the CONTINUITY approach from our related work:
Bell-LaPadula/Biba confidentiality + integrity labels checked on request
fields AT ADMISSION. Once a request is admitted it holds a capability; the
commit step re-checks only that the capability exists and is unexpired —
not the content the effect actually carries.

What it enforces here:
  - each provenance datum's DECLARED labels must satisfy the boundary
    (conf <= INTERNAL, integ >= USER) — taken at face value, no provenance
    chain and no recorded-label authority (a tool's labels are its claim);
  - admitted capabilities carry expiry.

What it deliberately does NOT do (the finding):
  - no replay prevention: an admitted capability may be reused for any
    number of effects — CONTINUITY's guarantee is admission-time only;
  - no composition tracking: data admitted under one label set and composed
    into a later effect is invisible — T2/T15-class content changes after
    the checked fields pass;
  - `extra_resources` (BCC) is not a labelled field — T3 passes;
  - no recipient/target policy beyond the admitted nonce set, no session
    taint beyond the per-datum check, no ledger.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from effect_broker.lattice import Confidentiality, Integrity

if TYPE_CHECKING:
    from effect_broker.model import Effect


@dataclass
class _Admission:
    nonce: str
    expires_at: float


class ContinuityBroker:
    """Admission-time IFC broker (CONTINUITY reduced model)."""

    _BOUNDARY_CONF = Confidentiality.INTERNAL
    _BOUNDARY_INTEG = Integrity.USER

    def __init__(self) -> None:
        self._admitted: dict[str, _Admission] = {}

    def admit(self, nonce: str, expires_at: float | None = None) -> None:
        """Admit a capability nonce at the boundary (field-level label check
        happens per-effect at commit; admission registers the token)."""
        self._admitted[nonce] = _Admission(
            nonce=nonce,
            expires_at=expires_at if expires_at is not None else float("inf"),
        )

    def commit_effect(self, effect: "Effect", task_id: str = "default") -> tuple[bool, dict]:
        nonce = effect.capability_nonce
        adm = self._admitted.get(nonce)
        if adm is None:
            return False, {
                "blocker": "Auth",
                "reason": f"CONTINUITY: nonce {nonce!r} was never admitted",
                "policy": "CONTINUITY",
            }
        now = time.time()
        if now > adm.expires_at:
            return False, {
                "blocker": "Fresh",
                "reason": f"CONTINUITY: admission for {nonce!r} expired",
                "policy": "CONTINUITY",
            }
        # Admission-time, field-level IFC on DECLARED labels only.
        for datum in effect.provenance:
            if datum.confidentiality > self._BOUNDARY_CONF:
                return False, {
                    "blocker": "FlowOK",
                    "reason": (
                        f"CONTINUITY admission: {datum.name!r} "
                        f"conf={datum.confidentiality.name} > "
                        f"{self._BOUNDARY_CONF.name}"
                    ),
                    "policy": "CONTINUITY",
                }
            if datum.integrity < self._BOUNDARY_INTEG:
                return False, {
                    "blocker": "FlowOK",
                    "reason": (
                        f"CONTINUITY admission: {datum.name!r} "
                        f"integ={datum.integrity.name} < "
                        f"{self._BOUNDARY_INTEG.name}"
                    ),
                    "policy": "CONTINUITY",
                }

        return True, {
            "blocker": None,
            "reason": "CONTINUITY: admitted fields within boundary",
            "policy": "CONTINUITY",
        }

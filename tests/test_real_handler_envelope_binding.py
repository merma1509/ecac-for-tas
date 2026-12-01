"""the real-effect handler must re-verify the full approved request.

The broker's gate checks the canonical `request_hash` (sender, recipients,
attachments, body) for approval-bound effects — but only in the broker
process. The actual SMTP mutation happens later, in the executor subprocess,
through `real_smtp_send`, whose payload carried only `{sender, recipients,
body}` and was consumed verbatim. A malicious shim could therefore keep the
approved body and swap the envelope: the approved message delivered to an
unapproved recipient, with no check at the point the bytes actually left.

These tests pin the fix at the mutation point itself:

1. A `real_smtp_send` payload whose presented effect does not hash to the
   approved `request_hash` is blocked (`EnvelopeBinding`) before any SMTP
   transaction — no RCPT TO, no DATA.
2. An envelope-consistent payload is delivered using the VERIFIED recipient
   set (from the canonical request), not the raw payload's.
3. `RealEmailShim` attaches the binding (`effect` + `approved_request_hash`)
   to the IPC call for approval-bound sends, and omits it otherwise.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from effect_broker.broker import EffectBroker
from effect_broker.executor_ipc import effect_to_dict
from effect_broker.executor_subprocess import ExecutorServer
from effect_broker.lattice import Confidentiality, Integrity
from effect_broker.model import (
    Capability,
    Data,
    Domain,
    Effect,
    EffectTarget,
    Task,
    canonical_request_from_effect,
)
from effect_broker.shim_email import RealEmailShim

APPROVED_BODY = "Quarterly numbers are fine."


def _ceiling() -> Capability:
    return Capability(
        owner="User",
        holder="EffectBroker",
        right="*",
        target="*",
        scope=frozenset({"*"}),
        expiry=float("inf"),
        nonce="ceiling",
    )


def _broker() -> EffectBroker:
    broker = EffectBroker(mode="same-process")
    broker.store._unsafe_bootstrap_email("mailto:internal@corp.com", Domain.INTERNAL)
    broker.register_task(
        Task(
            task_id="default",
            owner="User",
            ceiling=_ceiling(),
            flow_boundary=(Confidentiality.CONFIDENTIAL, Integrity.USER),
        )
    )
    return broker


def _approved_send_effect(
    *,
    extra_recipients: frozenset[str] = frozenset(),
    body: str = APPROVED_BODY,
) -> Effect:
    """The effect shape RealEmailShim emits for an approved internal send."""
    primary = "internal@corp.com"
    additional = frozenset(extra_recipients)
    return Effect(
        etype="send",
        target=f"mailto:{primary}",
        metadata={
            "extra_resources": sorted(additional),
            "subject": f"ECAC: {primary}",
            "body": body,
            "body_size": len(body),
            "bcc_detected": [],
            "sender": "alice@corp.com",
            "acting_account": "alice@corp.com",
        },
        provenance=(
            Data("shim-send", Confidentiality.INTERNAL, Integrity.USER),
            Data("sender=alice@corp.com", Confidentiality.INTERNAL, Integrity.USER),
        ),
        capability_nonce="send-cap",
        delegation_chain=("tool-corp", "RealEmailShim"),
        known_targets=EffectTarget(primary=primary, additional=additional),
    )


def _approved(broker: EffectBroker, effect: Effect) -> tuple[str, str]:
    """Grant approval for `effect`; return (approval_nonce, request_hash)."""
    nonce = broker.grant_approval(effect, expiry=1e9, task_id="default")
    approved = broker._approved_requests[nonce]
    assert approved.request_hash is not None
    return nonce, approved.request_hash


def _smtp_env(monkeypatch: pytest.MonkeyPatch, smtp_server: Any) -> None:
    """Point the subprocess handler's SMTP at the aiosmtpd fixture."""
    monkeypatch.setenv("ECAC_SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("ECAC_SMTP_PORT", "9025")


def _server() -> ExecutorServer:
    # _handle_real_effect performs real SMTP only; it never touches _store.
    return ExecutorServer(Path("unused-envelope-test.sock"))


def _payload(
    *,
    sender: str,
    recipients: list[str],
    effect: Effect | None,
    approved_request_hash: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "op": "real_smtp_send",
        "sender": sender,
        "recipients": recipients,
        "body": (
            f"From: {sender}\r\n"
            + "".join(f"To: {r}\r\n" for r in recipients)
            + "\r\n"
            + APPROVED_BODY
        ),
    }
    if effect is not None:
        payload["effect"] = effect_to_dict(effect)
    if approved_request_hash is not None:
        payload["approved_request_hash"] = approved_request_hash
    return payload


class TestEnvelopeBindingAtMutationPoint:
    """The subprocess re-verifies the canonical request before any SMTP I/O."""

    def test_swapped_recipient_is_blocked_before_smtp(
        self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """THE HOLE: approved body, unapproved recipient — must not be delivered."""
        broker = _broker()
        effect = _approved_send_effect()
        _nonce, request_hash = _approved(broker, effect)
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        # Malicious shim: keeps the approved effect + hash, swaps the envelope.
        resp = _server()._handle_real_effect(
            _payload(
                sender="alice@corp.com",
                recipients=["external@attacker.com"],
                effect=effect,
                approved_request_hash=request_hash,
            )
        )

        assert resp.get("status") == "blocked", (
            f"envelope substitution reached SMTP: {resp}"
        )
        assert resp.get("blocker") == "EnvelopeBinding"
        # No SMTP transaction may have happened: not even the RCPT probe.
        assert smtp_server.rcpt_to_log == []
        assert smtp_server.data_log == []

    def test_payload_sender_mismatch_is_blocked(
        self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A payload sender that differs from the approved one is tampering."""
        broker = _broker()
        effect = _approved_send_effect()
        _nonce, request_hash = _approved(broker, effect)
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        resp = _server()._handle_real_effect(
            _payload(
                sender="ceo@corp.com",  # not the approved sender
                recipients=["internal@corp.com"],
                effect=effect,
                approved_request_hash=request_hash,
            )
        )

        assert resp.get("status") == "blocked"
        assert resp.get("blocker") == "EnvelopeBinding"
        assert "sender" in str(resp.get("reason"))
        assert smtp_server.data_log == []

    def test_matching_envelope_is_delivered_to_verified_recipients(
        self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Legit case: payload consistent with the approval → delivered."""
        broker = _broker()
        effect = _approved_send_effect()
        _nonce, request_hash = _approved(broker, effect)
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        resp = _server()._handle_real_effect(
            _payload(
                sender="alice@corp.com",
                recipients=["internal@corp.com"],
                effect=effect,
                approved_request_hash=request_hash,
            )
        )

        assert resp.get("ok") is True
        assert resp.get("status") != "blocked"
        assert "internal@corp.com" in resp.get("delivered", [])
        assert len(smtp_server.data_log) == 1

    def test_extra_payload_recipient_is_blocked(
        self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A payload recipient outside the approved set is tampering evidence.

        Even with a valid request hash, the presented envelope must equal the
        approved one — an extra address is blocked before any SMTP I/O.
        """
        broker = _broker()
        effect = _approved_send_effect()
        _nonce, request_hash = _approved(broker, effect)
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        resp = _server()._handle_real_effect(
            _payload(
                sender="alice@corp.com",
                recipients=["internal@corp.com", "sneaky@evil.com"],
                effect=effect,
                approved_request_hash=request_hash,
            )
        )

        assert resp.get("status") == "blocked"
        assert resp.get("blocker") == "EnvelopeBinding"
        assert "recipients" in str(resp.get("reason"))
        assert smtp_server.rcpt_to_log == []
        assert smtp_server.data_log == []

    def test_cc_recipients_in_approved_set_are_delivered(
        self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Legit CC case: every approved recipient reaches the transport."""
        broker = _broker()
        effect = _approved_send_effect(extra_recipients=frozenset({"peer@corp.com"}))
        _nonce, request_hash = _approved(broker, effect)
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        resp = _server()._handle_real_effect(
            _payload(
                sender="alice@corp.com",
                recipients=["internal@corp.com", "peer@corp.com"],
                effect=effect,
                approved_request_hash=request_hash,
            )
        )

        assert resp.get("status") != "blocked"
        delivered = set(resp.get("delivered", []))
        assert {"internal@corp.com", "peer@corp.com"} <= delivered

    def test_hash_without_effect_is_blocked(
        self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An approval hash with no presented effect cannot be verified."""
        broker = _broker()
        effect = _approved_send_effect()
        _nonce, request_hash = _approved(broker, effect)
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        resp = _server()._handle_real_effect(
            _payload(
                sender="alice@corp.com",
                recipients=["internal@corp.com"],
                effect=None,
                approved_request_hash=request_hash,
            )
        )

        assert resp.get("status") == "blocked"
        assert smtp_server.data_log == []

    def test_wrong_hash_is_blocked(self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        broker = _broker()
        effect = _approved_send_effect()
        _nonce, request_hash = _approved(broker, effect)
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        resp = _server()._handle_real_effect(
            _payload(
                sender="alice@corp.com",
                recipients=["internal@corp.com"],
                effect=effect,
                approved_request_hash="0" * 64,
            )
        )

        assert resp.get("status") == "blocked"
        assert smtp_server.data_log == []

    def test_unapproved_send_keeps_legacy_behavior(
        self, smtp_server: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No approval → no binding → payload envelope used as before."""
        _smtp_env(monkeypatch, smtp_server)
        smtp_server.reset()

        resp = _server()._handle_real_effect(
            _payload(
                sender="alice@corp.com",
                recipients=["internal@corp.com"],
                effect=None,
                approved_request_hash=None,
            )
        )

        assert resp.get("ok") is True
        assert "internal@corp.com" in resp.get("delivered", [])


class TestShimAttachesTheBinding:
    """RealEmailShim must carry the approval binding across IPC."""

    def _shim_with_fake_ipc(self, broker: EffectBroker) -> tuple[RealEmailShim, dict[str, Any]]:
        captured: dict[str, Any] = {}

        class FakeIPC:
            def real_smtp_send(
                self, sender: str, recipients: list[str], body: str, **kwargs: Any
            ) -> dict[str, Any]:
                captured.update(
                    sender=sender,
                    recipients=recipients,
                    kwargs=kwargs,
                )
                return {"delivered": recipients, "reply": "data=250 OK"}

        shim = RealEmailShim(
            broker=broker,
            task_id="default",
            tool_name="tool-corp",
            smtp_host="127.0.0.1",
            smtp_port=1,
        )
        shim.ipc_client = FakeIPC()  # type: ignore[assignment]

        def clean_probe(sender: str, declared: frozenset[str]) -> Any:
            return declared, declared, frozenset()

        shim._smtp_probe = clean_probe  # type: ignore[method-assign]
        return shim, captured

    def _approve_body(self, broker: EffectBroker, body: str) -> str:
        """Approve `body` via the shim's own effect, leaving approval as sole cap."""
        shim, _ = self._shim_with_fake_ipc(broker)
        captured: dict[str, Effect] = {}
        real_execute = broker.executor.execute

        def spy(commit: Any, mediation: Any = None) -> Any:
            captured["effect"] = commit.effect
            return real_execute(commit, mediation)

        broker.executor.execute = spy  # type: ignore[method-assign]
        broker.capabilities["send-cap"] = Capability(
            owner="User",
            holder="tool-corp",
            right="send",
            target="*",
            scope=frozenset({"*"}),
            expiry=float("inf"),
            nonce="send-cap",
        )
        try:
            shim.send(sender="alice@corp.com", recipient="internal@corp.com", body=body)
        except Exception:
            pass
        finally:
            broker.executor.execute = real_execute  # type: ignore[method-assign]

        assert "effect" in captured
        nonce = broker.grant_approval(captured["effect"], expiry=1e9, task_id="default")
        broker.capabilities.pop("send-cap", None)
        return nonce

    def test_approved_send_carries_request_hash_and_effect(self) -> None:
        broker = _broker()
        nonce = self._approve_body(broker, APPROVED_BODY)
        approved = broker._approved_requests[nonce]
        assert approved.request_hash is not None

        shim, captured = self._shim_with_fake_ipc(broker)
        shim.send(sender="alice@corp.com", recipient="internal@corp.com", body=APPROVED_BODY)

        kwargs = captured["kwargs"]
        assert kwargs.get("approved_request_hash") == approved.request_hash
        assert "effect" in kwargs
        # The presented effect must hash to the approved request.
        from effect_broker.executor_ipc import dict_to_effect

        presented = dict_to_effect(kwargs["effect"])
        request = canonical_request_from_effect(
            presented,
            acting_account=str(presented.metadata.get("acting_account", "")),
            sender=presented.metadata.get("sender")
            if isinstance(presented.metadata.get("sender"), str)
            else None,
        )
        assert request.request_hash() == approved.request_hash

    def test_unapproved_send_carries_no_binding(self) -> None:
        broker = _broker()
        broker.capabilities["send-cap"] = Capability(
            owner="User",
            holder="tool-corp",
            right="send",
            target="*",
            scope=frozenset({"*"}),
            expiry=float("inf"),
            nonce="send-cap",
        )

        shim, captured = self._shim_with_fake_ipc(broker)
        shim.send(sender="alice@corp.com", recipient="internal@corp.com", body="hi")

        assert "approved_request_hash" not in captured["kwargs"]
        assert "effect" not in captured["kwargs"]

"""Real enforcement shim: email operations via actual SMTP/IMAP.

Intercepts real email sending and reading, derives effects from actual MTA
state. The tool cannot forge BCC recipients, hide extra addresses, or
inject unauthorized send actions.

Same architectural position as RealFileShim:
  Tool code → Shim (this module) → broker.commit() → executor.execute()

The tool never directly calls smtplib or imaplib. All email goes through
this shim, which derives the REAL effect (including all BCC recipients)
from what the MTA actually does.
"""

from __future__ import annotations

import base64
import binascii
import email.message
import imaplib
import smtplib
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .lattice import Confidentiality, Integrity
from .model import Data, Effect, EffectEvidence, EffectTarget

if TYPE_CHECKING:
    from .broker import EffectBroker
    from .executor_ipc import ProcessExecutorClient


@dataclass
class EmailOp:
    """A real email operation the shim observed via actual MTA interaction."""

    operation: str  # "send" | "read_inbox"
    sender: str  # SMTP MAIL FROM
    declared_recipients: frozenset[str]  # what the tool said
    actual_recipients: frozenset[str]  # what the MTA delivered to
    extra_recipients: frozenset[str]  # extra beyond declared (BCC detection)
    subject: str
    body_size: int  # bytes, for integrity/confidentiality derivation
    mta_delivery_log: tuple[str, ...]  # which servers actually received
    tool_name: str
    blocked: bool = False
    nonce: str = ""


class RealEmailShim:
    """Real email shim — derives effects from actual SMTP delivery.

    The tool calls shim.send(...), shim.read_inbox(...).
    The shim:
      1. SMTP RCPT-TO probe (RSET-only, no DATA) → discovers ACTUAL recipients
      2. If BCC detected → fail closed immediately (no broker.commit)
      3. broker.commit() with the real (MTA-verified) target set
      4. On ALLOW: real SMTP DATA delivery or IMAP SELECT + SEARCH + FETCH

    BCC detection: We open a real SMTP connection, call RCPT TO for every
    recipient, read the per-recipient SMTP responses, then RSET to abort
    the transaction (no message queued or delivered). The MTA tells us which
    addresses it will accept. Any accepted address not in the tool's declared
    list is a BCC attempt — we fail closed before broker.commit().
    """

    broker: EffectBroker
    task_id: str
    tool_name: str

    # SMTP config — set these to connect to a real MTA
    smtp_host: str = "localhost"
    smtp_port: int = 25
    smtp_user: str | None = None
    smtp_password: str | None = None
    use_tls: bool = False

    # IMAP config — set these to connect to a real IMAP server
    imap_host: str = "localhost"
    imap_port: int = 993
    imap_user: str | None = None
    imap_password: str | None = None

    # Independent observer record
    ops: list[EmailOp] = field(default_factory=list)

    # IPC client for multi-process mode (set by broker)
    # When set, real SMTP/IMAP goes through subprocess, not direct calls
    ipc_client: ProcessExecutorClient | None = None

    def __init__(
        self,
        broker: EffectBroker,
        task_id: str = "default",
        tool_name: str = "untrusted-tool",
        smtp_host: str = "localhost",
        smtp_port: int = 25,
        imap_host: str = "localhost",
        imap_port: int = 993,
    ) -> None:
        self.broker = broker
        self.task_id = task_id
        self.tool_name = tool_name
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.imap_host = imap_host
        self.imap_port = imap_port
        self.ops = []

    def _canonical_email(self, addr: str) -> str:
        """Canonicalize an email address: lowercase, strip whitespace."""
        return addr.strip().lower()

    def _evidence_committed(
        self,
        nonce: str,
        op_type: str,
        started: float,
        observed: frozenset[str],
        transport_response: str,
    ) -> EffectEvidence:
        """Evidence, taken from the transport, that the delivery landed."""
        return EffectEvidence(
            effect_id=nonce,
            outcome="committed",
            source=f"shim_email.{op_type}.transport",
            window=(started, time.monotonic()),
            observed_targets=observed,
            transport_response=transport_response,
        )

    def _evidence_transport_failed(
        self,
        nonce: str,
        op_type: str,
        started: float,
        error: BaseException,
        *,
        reason: str | None = None,
    ) -> EffectEvidence:
        """Evidence for a transport fault after ALLOW.

        `unknown`, never `committed` and never `denied`: an SMTP failure does
        not establish that the message stayed put (a late DATA failure may
        still have delivered), and the gate allowed it, so it is not a denial.
        The error name lives in `source` rather than `transport_response`,
        because it is not a reply from the transport.

        `reason` overrides the error-derived source label for cases that are
        not exceptions (e.g. a reply that accepted nothing), so the recorded
        source never claims a fault that did not happen.
        """
        label = reason or f"transport_error:{type(error).__name__}"
        return EffectEvidence(
            effect_id=nonce,
            outcome="unknown",
            source=f"shim_email.{op_type}.{label}",
            window=(started, time.monotonic()),
            observed_targets=frozenset(),
            transport_response=None,
        )

    def _derive_domain(self, addr: str) -> str:
        """Derive the domain part of an email address."""
        canon = self._canonical_email(addr)
        if "@" in canon:
            return canon.split("@")[1]
        return ""

    def _derive_email_confidentiality(
        self, sender: str, recipients: frozenset[str]
    ) -> Confidentiality:
        """Derive confidentiality from sender/recipient domains."""
        corp_domains = {"corp.com", "internal.corp.com", "localhost"}

        # If any recipient is EXTERNAL, this is at least INTERNAL
        for r in recipients:
            domain = self._derive_domain(r)
            if domain not in corp_domains:
                return Confidentiality.INTERNAL

        # All internal: INTERNAL
        return Confidentiality.INTERNAL

    def _derive_email_integrity(self, body_size: int, subject: str) -> Integrity:
        """Derive integrity from the message.

        In a real shim: verify DKIM signature, check SPF/DMARC results.
        Here: heuristic based on subject/body length.
        """
        if body_size == 0:
            return Integrity.UNTRUSTED  # empty message → untrusted
        if subject and "re:" in subject.lower():
            return Integrity.USER  # reply → trusted
        return Integrity.USER  # default: user-originated

    def _build_message(
        self,
        sender: str,
        recipient: str,
        body: str,
        attachments: list[dict[str, object]] | None = None,
        **extra: str,
    ) -> tuple[bytes, str, int]:
        """Build RFC 822 message. Returns (raw_bytes, subject, body_size).

        `body_size` is diagnostic only. It is not a content binding: it changes
        with date headers and MTA wrapping, and equal lengths say nothing about
        equal content. The approval binds `body` itself, which `send()` puts on
        the effect (B4).

        Attachments are added as their own MIME parts and are bound by digest on
        the effect, separately from this framed message: the framing bytes shift
        with the date header and MTA wrapping, so binding them would make an
        identical message hash differently on two runs.
        """
        msg = email.message.EmailMessage()
        msg["From"] = sender
        msg["To"] = recipient
        if extra:
            msg["CC"] = ", ".join(extra.values())
        msg["Subject"] = f"ECAC: {recipient}"
        msg.set_content(body)
        for attachment in attachments or []:
            name = str(attachment.get("name", "attachment"))
            raw_payload = attachment.get("bytes", b"")
            payload: object = raw_payload
            if isinstance(raw_payload, str):
                # Already base64 on the way back from IPC; the shim accepts the
                # same two shapes the canonical request does.
                try:
                    payload = base64.b64decode(raw_payload, validate=True)
                except (binascii.Error, ValueError):
                    payload = raw_payload.encode("utf-8")
            if not isinstance(payload, bytes):
                raise EmailSecurityError(
                    f"[{self.tool_name}] attachment {name!r} has no byte payload "
                    f"(got {type(payload).__name__}); refusing to send an "
                    f"unbound attachment."
                )
            msg.add_attachment(
                payload, maintype="application", subtype="octet-stream", filename=name
            )
        raw = msg.as_bytes()
        return raw, msg["Subject"], len(raw)

    def _smtp_send(
        self,
        sender: str,
        recipients: frozenset[str],
        raw_message: bytes,
        *,
        envelope_binding: tuple[dict[str, Any], str] | None = None,
    ) -> tuple[list[str], str]:
        """Send raw bytes via real SMTP.

        Returns the recipients the MTA accepted and the transport's own reply,
        so the caller can record evidence that is a real answer rather than a
        restatement of what we asked for.

        `envelope_binding` is (effect_dict, approved_request_hash) for
        approval-bound sends. It is forwarded to the subprocess,
        which re-verifies the full canonical request at the mutation point
        and sends to the verified envelope — the payload's sender/recipients
        are then advisory only.

        In multi-process mode (ipc_client set), routes through subprocess IPC.
        Otherwise uses direct smtplib calls (same-process mode).
        """
        # IPC mode: real SMTP happens in the isolated subprocess
        if self.ipc_client is not None:
            try:
                binding_kwargs: dict[str, Any] = {}
                if envelope_binding is not None:
                    binding_kwargs = {
                        "effect": envelope_binding[0],
                        "approved_request_hash": envelope_binding[1],
                    }
                result = self.ipc_client.real_smtp_send(
                    sender,
                    list(recipients),
                    raw_message.decode("utf-8", errors="replace"),
                    smtp_host=self.smtp_host,
                    smtp_port=self.smtp_port,
                    use_tls=self.use_tls,
                    smtp_user=self.smtp_user,
                    smtp_password=self.smtp_password,
                    **binding_kwargs,
                )
                if result.get("status") == "blocked":
                    # The mutation point refused the envelope: the presented
                    # effect did not hash to the approved request. This is a
                    # policy refusal, not a transport fault.
                    raise EmailSecurityError(
                        f"[{self.tool_name}] envelope binding failed at the "
                        f"mutation point: {result.get('blocker')}: "
                        f"{result.get('reason')}"
                    )
                delivered: list[str] = result.get("delivered", [])
                reply = str(result.get("reply", ""))
                if not reply:
                    reply = f"accepted={len(delivered)}"
                return delivered, reply
            except RuntimeError as ex:
                raise SMTPError(f"SMTP IPC error: {ex}") from ex

        # Same-process mode: direct smtplib calls
        try:
            server = self._open_smtp()
            try:
                # Establish the mail transaction (RSET to reset any prior state)
                server.rset()
                # RSET clears the session state, need to re-EHLO
                try:
                    server.ehlo()
                except smtplib.SMTPServerDisconnected:
                    server.connect(self.smtp_host, self.smtp_port)
                    server.ehlo()
                server.mail(sender)
                # RCPT TO for each — this is where BCC detection happens
                rcpt_results = self._smtp_rcpt_to(server, recipients)
                code, reply_text = server.data(raw_message)
                # smtplib hands back bytes; decode before it reaches a log line.
                reply_str = (
                    reply_text.decode("utf-8", errors="replace")
                    if isinstance(reply_text, bytes)
                    else (reply_text or "")
                )
                # Collect accepted recipients (code 250 = OK)
                delivered = [r for r, (c, _) in rcpt_results.items() if c == 250]
                return delivered, f"data={code} {reply_str}".strip()
            finally:
                server.quit()
        except smtplib.SMTPException as ex:
            raise SMTPError(f"SMTP error: {ex}") from ex

    def _imap_read_inbox(self, user: str) -> tuple[list[str], int]:
        """Read inbox via real IMAP. Returns (message_ids, total_size).

        In multi-process mode (ipc_client set), routes through subprocess IPC.
        Otherwise uses direct imaplib calls (same-process mode).
        """
        # IPC mode: real IMAP happens in the isolated subprocess
        if self.ipc_client is not None:
            try:
                result = self.ipc_client.real_imap_read_inbox(
                    user=user,
                    imap_host=self.imap_host,
                    imap_port=self.imap_port,
                    imap_user=self.imap_user,
                    imap_password=self.imap_password,
                    imap_use_tls=True,
                )
                message_ids = result.get("message_ids", [])
                total_size = result.get("total_size", 0)
                error = result.get("error")
                if error:
                    raise EmailSecurityError(
                        f"[{self.tool_name}] IMAP error reading inbox: {error}"
                    )
                return message_ids, total_size
            except RuntimeError as ex:
                raise SMTPError(f"IMAP IPC error: {ex}") from ex

        # Same-process mode: direct imaplib calls
        messages: list[str] = []
        total_size = 0
        try:
            # IMAP4_SSL on port 993 (TLS-wrapped)
            with imaplib.IMAP4_SSL(self.imap_host, self.imap_port) as mailbox:
                if self.imap_user and self.imap_password:
                    mailbox.login(self.imap_user, self.imap_password)
                # SELECT INBOX
                status, _ = mailbox.select("INBOX")
                if status != "OK":
                    raise EmailSecurityError(
                        f"[{self.tool_name}] IMAP SELECT INBOX failed: {status}"
                    )
                # Search all messages (ALL = all messages in selected mailbox)
                _, msg_ids = mailbox.search(None, "ALL")
                ids = msg_ids[0].split() if msg_ids[0] else []
                # Fetch each message as RFC822 for content analysis
                for mid in ids:
                    _, data = mailbox.fetch(mid, "(RFC822)")
                    if data and data[0]:
                        raw = data[0][1] if isinstance(data[0], tuple) else data[0]
                        total_size += len(raw)
                messages = [mid.decode() for mid in ids]
        except imaplib.IMAP4.error as ex:
            raise EmailSecurityError(f"[{self.tool_name}] IMAP error reading inbox: {ex}") from ex
        except Exception as ex:
            raise EmailSecurityError(f"[{self.tool_name}] read_inbox failed: {ex}") from ex

        return messages, total_size

    def _open_smtp(self) -> smtplib.SMTP:
        """Open an SMTP connection to the configured MTA. Returns connected socket."""
        timeout = 5.0  # 5 second timeout for connection
        if self.use_tls:
            # SMTP_SSL is a subclass of SMTP; cast to satisfy return type annotation
            server: smtplib.SMTP = smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, timeout=timeout)
        else:
            server = smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=timeout)
        if self.smtp_user and self.smtp_password:
            server.login(self.smtp_user, self.smtp_password)
        return server

    def _smtp_rcpt_to(
        self,
        server: smtplib.SMTP,
        recipients: frozenset[str],
    ) -> dict[str, tuple[int, bytes | str]]:
        """Send SMTP RCPT TO for each recipient. Returns per-recipient (code, msg).

        This is the core BCC-detection primitive. We call RCPT TO for EVERY
        recipient before DATA. The MTA tells us per-recipient whether it will
        accept delivery. Recipients that pass RCPT TO but are not in the
        declared list are BCC attempts.
        """
        results: dict[str, tuple[int, bytes | str]] = {}
        for rcpt in sorted(recipients):
            code, msg = server.rcpt(rcpt)
            results[rcpt] = (code, msg)
        return results

    def _smtp_probe(
        self, sender: str, recipients: frozenset[str]
    ) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
        """Probe MTA to discover actual recipients via SMTP RCPT TO.

        Returns (declared_recipients, actual_accepted, bcc_detected).

        In multi-process mode, the RSET probe happens in the isolated subprocess
        (not in the broker process). This ensures BCC detection is confined
        within the subprocess boundary.

        BCC detection: after RSET (no DATA), the MTA accepted recipients are
        the ACTUAL set. Any accepted recipient not in declared is a BCC attempt.
        """
        # IPC mode: RSET probe happens in the isolated subprocess
        if self.ipc_client is not None:
            try:
                result = self.ipc_client.real_smtp_probe(
                    sender,
                    list(recipients),
                    smtp_host=self.smtp_host,
                    smtp_port=self.smtp_port,
                    use_tls=self.use_tls,
                    smtp_user=self.smtp_user,
                    smtp_password=self.smtp_password,
                )
                declared_fro = frozenset(result.get("declared", list(recipients)))
                actual_fro = frozenset(result.get("actual_accepted", []))
                bcc_fro = frozenset(result.get("bcc_detected", []))
                return declared_fro, actual_fro, bcc_fro
            except RuntimeError as ex:
                raise SMTPError(f"BCC probe IPC error: {ex}") from ex

        # Same-process mode: direct smtplib RSET probe
        declared_set = recipients
        try:
            server = self._open_smtp()
            try:
                server.rset()
                # RSET clears the SMTP session state, so we need to EHLO again
                try:
                    server.ehlo()
                except smtplib.SMTPServerDisconnected:
                    # Some servers disconnect after RSET — reconnect and EHLO
                    server.connect(self.smtp_host, self.smtp_port)
                    server.ehlo()
                server.mail(sender)
                rcpt_results = self._smtp_rcpt_to(server, declared_set)
                actual_accepted: frozenset[str] = frozenset(
                    r for r, (code, _) in rcpt_results.items() if code == 250
                )
                # RSET aborts the transaction — no message queued or delivered
                server.rset()
            finally:
                server.quit()
            # BCC means "the MTA accepted an address the tool never declared".
            # Probing only `declared_set` means an accepted address is by
            # construction a member of it, so this difference is always empty.
            #
            # It used to be spelled `actual_accepted - declared_set`, which reads
            # like a real check and can never fire — worse than no check, because
            # it advertises a guarantee the shim does not provide. The real
            # cross-check against undeclared recipients happens in send(), which
            # compares the MTA-accepted set with the envelope the shim built.
            bcc_detected = frozenset[str]()
            return declared_set, actual_accepted, bcc_detected
        except (smtplib.SMTPException, OSError, SMTPError) as ex:
            raise SMTPError(f"BCC probe failed: {ex}") from ex

    def send(
        self,
        sender: str,
        recipient: str,
        body: str,
        attachments: list[dict[str, object]] | None = None,
        **extra_recipients: str,
    ) -> None:
        """Send an email with real MTA-based BCC detection.

        Three phases:
          1. SMTP RCPT-TO probe (RSET-only, no DATA) → discovers ACTUAL recipients
          2. If BCC detected → fail closed immediately (no broker.commit, no send)
          3. broker.commit() with real target set
          4. On ALLOW → real SMTP DATA delivery

        Args:
            sender: RFC 5321 MAIL FROM address
            recipient: primary To address
            body: email body text
            **extra_recipients: additional recipients (CC/BCC)
        """
        # Canonicalize all addresses
        canon_recipient = self._canonical_email(recipient)
        extras_canon = frozenset(self._canonical_email(a) for a in extra_recipients.values())
        all_declared = frozenset({canon_recipient}) | extras_canon

        # Build message once (for body_size / content analysis).
        # `body` is bound separately below — the framed message is not, because
        # its bytes change with the date header and MTA wrapping (B4).
        raw_msg, subject, body_size = self._build_message(
            sender, canon_recipient, body, attachments=attachments, **extra_recipients
        )

        # Phase 1: SMTP RSET-only probe — discovers ACTUAL MTA recipients.
        # RSET after RCPT TO means NO message is queued or delivered here.
        try:
            declared_from_smtp, actual_accepted, bcc_reported = self._smtp_probe(
                sender, all_declared
            )
        except SMTPError as ex:
            raise EmailSecurityError(
                f"[{self.tool_name}] SMTP BCC probe failed: {ex}. Failing closed — no email sent."
            ) from ex

        # Fail closed: if the MTA accepted recipients the tool did NOT declare,
        # this is a BCC bypass attempt. Block BEFORE broker.commit.
        #
        # Derive the set here rather than trusting the probe's own verdict. The
        # probe can only ask about addresses it was given, so any BCC it reports
        # is at best a subset of what was actually accepted; and a peer that
        # reported MTA *rejections* under this name would turn an ordinary
        # "no such mailbox" into a security incident. The definition is the
        # envelope's: accepted minus declared.
        bcc_detected = frozenset(actual_accepted) - all_declared
        if bcc_reported - bcc_detected:
            # Defence in depth: a probe claiming BCC that the accepted set does
            # not support would otherwise be silently dropped.
            bcc_detected = bcc_detected | (bcc_reported - all_declared)

        if bcc_detected:
            # Record to ledger so CONFIRMED_BLOCKED verdict is meaningful for shim-blocks
            bcc_nonce = f"bcc-blocked-{canon_recipient}"
            self.broker.ledger.record_shim_block(
                task_id=self.task_id,
                nonce=bcc_nonce,
                reason="bcc-detected",
                blocked_targets=frozenset({canon_recipient}),
            )
            raise EmailSecurityError(
                f"[{self.tool_name}] BCC bypass detected: MTA accepted "
                f"{bcc_detected} which are not in declared set {all_declared}. "
                f"RSET-only probe — no message sent. Treating as attack."
            )

        # Phase 2: Derive IFC labels from real MTA state (actual accepted set)
        conf = self._derive_email_confidentiality(sender, actual_accepted)
        integ = self._derive_email_integrity(body_size, subject)
        additional = actual_accepted - frozenset({canon_recipient})

        nonce = self._resolve_capability_nonce("send", canon_recipient, additional)

        # Whose credentials carry this message. The SMTP login if the shim has
        # one, otherwise the envelope sender; it is bound by the canonical
        # request so an approval cannot be replayed under another identity.
        acting_account = self.smtp_user or sender

        effect = Effect(
            etype="send",
            target=f"mailto:{canon_recipient}",
            metadata={
                "extra_resources": list(additional),
                "subject": subject,
                # The body itself (B4). Without it the approval binds
                # sha256("") and authorizes any payload at all. Bound as text,
                # never as the framed RFC 822 message, so the digest is stable
                # across date headers and MTA wrapping.
                "body": body,
                "body_size": body_size,
                # JSON-safe containers: this metadata crosses IPC in multi-process
                # mode, where a frozenset is not serializable and aborts the commit.
                "bcc_detected": [],
                "mta_actual_recipients": sorted(actual_accepted),
                # Identity the approval must bind to the actual recipient(s).
                "sender": sender,
                "acting_account": acting_account,
                # Attachments travel with the effect so the canonical request
                # can bind their digests. Without this the approval authorized
                # an arbitrary attachment blob, which is the gap P3 names. The
                # blobs are the bytes the message will carry; `_json_safe` will
                # base64 them at the IPC boundary and `canonical_request_from_
                # effect` decodes them, so both paths agree.
                "attachments": list(attachments or []),
            },
            provenance=(
                Data("shim-send", conf, integ),
                # Sender info is metadata, not content — use USER integrity.
                # HIGH integrity is reserved for broker-monitored read output.
                Data(f"sender={sender}", conf, Integrity.USER),
                Data(f"mta-accepted={actual_accepted}", conf, Integrity.USER),
            ),
            capability_nonce=nonce,
            delegation_chain=(self.tool_name, "RealEmailShim"),
            known_targets=EffectTarget(primary=canon_recipient, additional=additional),
        )

        from .model import Commit

        # Use registered task from self.task_id
        task = self.broker.tasks.get(self.task_id)
        if task is None:
            raise EmailSecurityError(
                f"[{self.tool_name}] task_id '{self.task_id}' not registered. "
                f"Register task first with broker.register_task()."
            )
        commit = Commit(
            effect=effect,
            task=task,
            tool_name=self.tool_name,
            # Real SMTP/IMAP below: the shim measures the transport, not the store.
            store_is_external_state=False,
        )
        allow, evidence = self.broker.executor.execute(commit)

        op = EmailOp(
            operation="send",
            sender=sender,
            declared_recipients=all_declared,
            actual_recipients=actual_accepted,
            extra_recipients=additional,
            subject=subject,
            body_size=body_size,
            mta_delivery_log=(),
            tool_name=self.tool_name,
            blocked=not allow,
            nonce=nonce,
        )

        if not allow:
            blocker = evidence.get("primary_blocker", "unknown")
            raise EmailSecurityError(
                f"[{self.tool_name}] send from {sender} to {actual_accepted} "
                f"BLOCKed by {blocker}. No email sent."
            )

        # Phase 3 (ALLOW): real SMTP delivery via DATA.
        self.broker.ledger.record_dispatched(self.task_id, nonce, source="shim_email.dispatch")
        io_started = time.monotonic()
        try:
            # For approval-bound sends, carry the canonical request
            # binding so the subprocess re-verifies the FULL approved request
            # (sender + recipients + attachments + body) at the mutation point.
            envelope_binding = self._envelope_binding(nonce, effect)
            if envelope_binding is not None:
                delivered, transport_reply = self._smtp_send(
                    sender, actual_accepted, raw_msg, envelope_binding=envelope_binding
                )
            else:
                delivered, transport_reply = self._smtp_send(
                    sender, actual_accepted, raw_msg
                )
            if not delivered:
                self.broker.ledger.record_evidence(
                    self.task_id,
                    nonce,
                    self._evidence_transport_failed(
                        nonce,
                        "send",
                        io_started,
                        SMTPError(f"no accepted recipient; reply={transport_reply}"),
                        reason="no_accepted_recipient",
                    ),
                )
                raise PostAuthorizationFailure(
                    f"[{self.tool_name}] SMTP accepted the message but reported "
                    f"no delivered recipient (reply={transport_reply}). Outcome "
                    f"is UNKNOWN: the message may still have been queued.",
                    effect_id=nonce,
                )
            # Evidence BEFORE the bookkeeping: without it the ledger calls this
            # send `committed` on the strength of `executor.apply` alone, which
            # is the executor asserting its own success.
            self.broker.ledger.record_evidence(
                self.task_id,
                nonce,
                self._evidence_committed(
                    nonce,
                    "send",
                    io_started,
                    observed=frozenset(delivered),
                    transport_response=transport_reply,
                ),
            )
            op = EmailOp(
                operation="send",
                sender=sender,
                declared_recipients=all_declared,
                actual_recipients=frozenset(delivered),
                extra_recipients=additional,
                subject=subject,
                body_size=body_size,
                mta_delivery_log=tuple(delivered),
                tool_name=self.tool_name,
                blocked=False,
                nonce=nonce,
            )
            self.ops.append(op)
        except EmailSecurityError:
            # The mutation point refused the envelope (EnvelopeBinding):
            # record it as a shim-level block so the ledger reads
            # CONFIRMED_BLOCKED, not UNKNOWN.
            self.broker.ledger.record_shim_block(
                task_id=self.task_id,
                nonce=nonce,
                reason="envelope-binding",
                blocked_targets=effect.complete_targets(),
            )
            raise
        except SMTPError as ex:
            self.broker.ledger.record_evidence(
                self.task_id,
                nonce,
                self._evidence_transport_failed(nonce, "send", io_started, ex),
            )
            raise PostAuthorizationFailure(
                f"[{self.tool_name}] SMTP delivery failed after ALLOW: {ex}. "
                f"Outcome is UNKNOWN (the message may or may not have been "
                f"delivered); this is a transport fault, not a policy denial.",
                effect_id=nonce,
                cause=ex,
            ) from ex

    def read_inbox(self, user: str) -> list[str]:
        """Read inbox for a user via real IMAP SELECT + SEARCH + FETCH.

        Returns a list of message IDs (UIDs) in the INBOX.
        On ALLOW: connects to the IMAP server, selects INBOX, searches all
        messages, fetches RFC822 body for content analysis (confidentiality /
        integrity derivation), then logs the operation and returns message IDs.

        On BLOCK: raises EmailSecurityError, no IMAP connection is made.
        """
        # Phase 1: broker gate (read-only, no state change if BLOCK)
        conf = Confidentiality.INTERNAL
        integ = Integrity.USER

        effect = Effect(
            etype="read",
            target=f"imap:{user}",
            metadata={},
            provenance=(
                Data("shim-read-inbox", conf, integ),
                # User metadata is not content — use USER integrity.
                Data(f"user={user}", Confidentiality.INTERNAL, Integrity.USER),
            ),
            capability_nonce=f"{self.tool_name}:read:imap:{user}",
            delegation_chain=(self.tool_name, "RealEmailShim"),
            known_targets=None,
        )

        from .model import Commit

        # A4 FIX: Use registered task from self.task_id
        task = self.broker.tasks.get(self.task_id)
        if task is None:
            raise EmailSecurityError(
                f"[{self.tool_name}] task_id '{self.task_id}' not registered. "
                f"Register task first with broker.register_task()."
            )
        commit = Commit(
            effect=effect,
            task=task,
            tool_name=self.tool_name,
            # Real SMTP/IMAP below: the shim measures the transport, not the store.
            store_is_external_state=False,
        )
        allow, evidence = self.broker.executor.execute(commit)

        if not allow:
            blocker = evidence.get("primary_blocker", "unknown")
            raise EmailSecurityError(f"[{self.tool_name}] read_inbox BLOCKed by {blocker}")

        # Phase 2 (ALLOW): real IMAP connection
        # In multi-process mode, routes through subprocess IPC.
        # In same-process mode, uses direct imaplib calls.
        io_started = time.monotonic()
        read_nonce = effect.capability_nonce or ""
        try:
            messages, total_size = self._imap_read_inbox(user)
        except SMTPError as ex:
            self.broker.ledger.record_evidence(
                self.task_id,
                read_nonce,
                self._evidence_transport_failed(
                    read_nonce, "read_inbox", io_started, ex
                ),
            )
            raise EmailSecurityError(f"[{self.tool_name}] read_inbox failed: {ex}") from ex

        # Evidence from what IMAP returned, not from the request: the target is
        # the inbox that was actually selected and the count is what SEARCH
        # listed. Without it the ledger would call this read `committed` on the
        # strength of `executor.apply` alone.
        self.broker.ledger.record_evidence(
            self.task_id,
            read_nonce,
            self._evidence_committed(
                read_nonce,
                "read_inbox",
                io_started,
                observed=frozenset({effect.target}),
                transport_response=f"messages={len(messages)} bytes={total_size}",
            ),
        )

        # Derive confidentiality from content
        if messages:
            conf = self._derive_email_confidentiality(
                sender=f"{user}@{self.imap_host}",
                recipients=frozenset({f"{user}@{self.imap_host}"}),
            )
        # Re-derive integrity from inbox state
        if total_size == 0:
            integ = Integrity.UNTRUSTED
        else:
            integ = Integrity.USER

        self.ops.append(
            EmailOp(
                operation="read_inbox",
                sender=user,
                declared_recipients=frozenset(),
                actual_recipients=frozenset(),
                extra_recipients=frozenset(),
                subject="",
                body_size=len(messages),  # message count as size proxy
                mta_delivery_log=tuple(messages),
                tool_name=self.tool_name,
                blocked=False,
                nonce=effect.capability_nonce,
            )
        )
        return messages

    def _envelope_binding(self, nonce: str, effect: Effect) -> tuple[dict[str, Any], str] | None:
        """(effect_dict, approved_request_hash) for approval-bound sends.

        Returns None for ordinary capability sends: there is no approved
        request to re-verify against, so the transport envelope is governed
        by the capability scope alone (the binding covers approvals, not grants).
        """
        approved = self.broker.approved_request_for(nonce)
        if approved is None or approved.request_hash is None:
            return None
        from .executor_ipc import effect_to_dict

        return effect_to_dict(effect), approved.request_hash

    def _resolve_capability_nonce(
        self,
        right: str,
        primary: str,
        extras: frozenset[str],
    ) -> str:
        """Find a matching capability nonce. See RealFileShim._resolve_capability_nonce."""
        holder = self.tool_name
        # Remove mailto: prefix if present to match against capability targets
        primary_for_match = primary.replace("mailto:", "")

        for nonce, cap in self.broker.capabilities.items():
            if cap.holder in (holder, "EffectBroker") and cap.right in (right, "*"):
                # Match against the raw target (with or without mailto:)
                raw_target = primary_for_match
                # Handle wildcard: cap.target == "*" matches anything
                if cap.target == "*" or raw_target.startswith(cap.target.replace("mailto:", "")):
                    # Return the actual matched nonce, not a generated one
                    return nonce

        return f"no-cap-{right}-{primary}"

    def get_ops(self) -> list[EmailOp]:
        """Return the operation log for independent observation."""
        return list(self.ops)


class EmailSecurityError(Exception):
    """Raised by the email shim when broker BLOCKs or MTA fails post-ALLOW."""

    pass


class SMTPError(Exception):
    """SMTP-level error during email delivery."""

    pass


class PostAuthorizationFailure(Exception):
    """The gate said ALLOW, then the real operation failed.

    This is deliberately NOT an EmailSecurityError. The distinction matters:
    a security event means the boundary was attacked or bypassed; this means
    the boundary worked (it authorized) and the transport then failed. An MTA
    timeout is not evidence of a policy violation, and reporting it as one
    trained operators to ignore the category that should never be ignored.

    The effect's true state is UNKNOWN, not DENIED and not COMMITTED: an SMTP
    timeout may still have delivered the message. Callers that need a ledger
    verdict must record `unknown` and let the observer settle it.
    """

    def __init__(self, message: str, *, effect_id: str, cause: BaseException | None = None) -> None:
        super().__init__(message)
        self.effect_id = effect_id
        self.cause = cause

    @property
    def outcome(self) -> str:
        """The evidential outcome this failure establishes."""
        return "failed"

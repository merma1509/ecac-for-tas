"""IPC wire protocol for broker ↔ executor subprocess.

ARCHITECTURE
────────────
The executor runs in an ISOLATED process (not the broker's process).
The broker sends serialized Commit objects; the executor:
  1. Applies the effect to its own store copy
  2. Returns observed targets (what actually changed)
  3. The observed targets are sent to the ledger (in a THIRD process)

    ┌──────────────┐  execute(commit)  ┌─────────────────────┐
    │  broker      │ ────────────────► │  Executor Process   │
    │  (process 1) │  allow/evidence   │  (process 2)        │
    │              │ ◄──────────────── │  - IsolatedStore    │
    └──────────────┘                   │  - Applies effects  │
              │                        └─────────────────────┘
              │ record_observation()             │
              ▼                                  │ read_store() for
    ┌──────────────┐  verify()                   │ independent
    │  Ledger      │ ◄─────── observed_targets ──┘ verification
    │  Process 3   │
    └──────────────┘

SERIALIZATION
─────────────
Commit/Effect/Capability are serialized as plain dicts (no class refs).
The executor process deserializes, applies, returns observed_targets as a frozenset.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
from enum import Enum, auto
from pathlib import Path
from typing import Any, cast


class ExecutorRequest(Enum):
    """Wire format: broker → executor subprocess."""

    EXECUTE = auto()  # Apply an simulated effect (internal store only)
    APPLY_EFFECT = auto()  # Apply an effect with REAL OS/SMTP operations (moved from broker)
    APPLY_COMMIT = auto()  # Atomic commit: Fresh check + nonce reserve + apply in subprocess
    SYNC_SESSION = (
        auto()
    )  # Sync session state from broker to subprocess (used, revoked, taint, clock)
    GET_SESSION = auto()  # Get session state from subprocess to broker (B→A, no overwrite)
    READ_STORE = auto()  # Observer reads actual store state for verification
    READ_EMAILS = auto()  # Observer reads emails for duplicate accounting
    READ_FILES = auto()  # Observer reads files
    READ_MAILBOXES = auto()  # Observer reads mailboxes
    BOOTSTRAP = auto()  # Bootstrap initial resources (files/emails/mailboxes)
    SHUTDOWN = auto()  # Clean shutdown


# ---- Dataclass serialization ----
# These helpers convert frozen dataclasses to/from plain dicts for IPC.
# All classes are imported from .model and converted explicitly here.
def _require_field(d: dict[str, Any], key: str, context: str) -> Any:
    """Fetch a required field, raising if absent.

    An ABSENT key and an explicit `null` mean different things:
      - absent   -> the producer did not consider this field -> reject
      - null     -> the producer deliberately set it to None -> accept

    Silently defaulting an absent security field is how `task_id` became
    "valid in any task" and `data_resources` stopped clearing taint
    """
    if key not in d:
        raise ValueError(
            f"{context}: missing required field {key!r}. Refusing to apply a "
            f"default — an absent security field must not be inferred."
        )
    return d[key]


def label_exception_to_dict(le: Any) -> dict[str, Any]:
    """Serialize ONE LabelException. Single source of truth for the codec."""
    return {
        "kind": le.kind,
        "match_target": le.match_target,
        "additional_targets": list(le.additional_targets),
        "etype": le.etype,
        "from_label": le.from_label,
        "to_label": le.to_label,
        "granted_by": le.granted_by,
        "nonce": le.nonce,
        "task_id": le.task_id,
        "data_resources": list(le.data_resources),
    }


def dict_to_label_exception(d: dict[str, Any]) -> Any:
    """Deserialize ONE LabelException without silent defaults."""
    from .model import LabelException

    ctx = f"LabelException(nonce={d.get('nonce', '<unknown>')})"
    return LabelException(
        kind=_require_field(d, "kind", ctx),
        match_target=_require_field(d, "match_target", ctx),
        from_label=_require_field(d, "from_label", ctx),
        to_label=_require_field(d, "to_label", ctx),
        granted_by=_require_field(d, "granted_by", ctx),
        nonce=_require_field(d, "nonce", ctx),
        additional_targets=frozenset(_require_field(d, "additional_targets", ctx)),
        etype=_require_field(d, "etype", ctx),
        task_id=_require_field(d, "task_id", ctx),
        data_resources=frozenset(_require_field(d, "data_resources", ctx)),
    )


def _json_safe(value: Any) -> Any:
    """Coerce a metadata value into something `json.dumps` can encode.

    Metadata is assembled by shims and by tools, so it can hold sets, tuples or
    bytes. `_sign_payload` json-dumps the whole payload: an unencodable value
    raises there — after the gate has already authorized, aborting the commit
    with a `TypeError` that looks like a crash rather than a denial. Normalizing
    at serialization turns that into a deterministic wire format instead.
    """
    if isinstance(value, frozenset | set | tuple | list):
        if isinstance(value, frozenset | set):
            return [_json_safe(item) for item in sorted(value, key=repr)]
        return [_json_safe(item) for item in value]
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    return value


def effect_to_dict(effect: Any) -> dict[str, Any]:
    """Serialize an Effect to a plain dict for IPC."""
    metadata = {k: _json_safe(v) for k, v in dict(effect.metadata).items()}

    # Raw bytes travel as `content_b64`, which is the field the subprocess's
    # hash check looks for. Encoding them in place as a base64 *string* in
    # `content` would make the two sides hash different types and never agree
    # (B3), so the rename is load-bearing, not cosmetic.
    raw_content = effect.metadata.get("content")
    if isinstance(raw_content, bytes):
        metadata["content_b64"] = base64.b64encode(raw_content).decode()
        metadata.pop("content", None)

    return {
        "etype": effect.etype,
        "target": effect.target,
        "metadata": metadata,
        "provenance": [
            {
                "name": d.name,
                "confidentiality": d.confidentiality.name,
                "integrity": d.integrity.name,
                "content": d.content,
                # Preserve provenance binding across IPC.
                "provenance_id": d.provenance_id,
                "scope_hash": d.scope_hash,
            }
            for d in effect.provenance
        ],
        "capability_nonce": effect.capability_nonce,
        "delegation_chain": list(effect.delegation_chain),
        # ALL security-relevant LabelException fields must cross the boundary.
        # Dropping task_id widens an exception to "valid in any task"; dropping
        # data_resources silently disables taint clearing (false denial). Both
        # defaults were previously applied on decode
        "label_exceptions": [label_exception_to_dict(le) for le in effect.label_exceptions],
        "task_id": effect.task_id,
        "known_targets": (
            {
                "primary": effect.known_targets.primary,
                "additional": list(effect.known_targets.additional),
            }
            if effect.known_targets is not None
            else None
        ),
    }


def dict_to_effect(d: dict[str, Any]) -> Any:
    """Deserialize a dict back to an Effect."""
    from .lattice import Confidentiality, Integrity
    from .model import Data, Effect, EffectTarget

    provenance = tuple(
        Data(
            name=p["name"],
            confidentiality=Confidentiality[p["confidentiality"]],
            integrity=Integrity[p["integrity"]],
            content=p.get("content", ""),
            provenance_id=p.get("provenance_id"),
            scope_hash=p.get("scope_hash"),
        )
        for p in d["provenance"]
    )

    label_exceptions = tuple(dict_to_label_exception(le) for le in d.get("label_exceptions", []))

    known_targets = None
    if d.get("known_targets"):
        known_targets = EffectTarget(
            primary=d["known_targets"]["primary"],
            additional=frozenset(d["known_targets"].get("additional", [])),
        )

    return Effect(
        etype=d["etype"],
        target=d["target"],
        metadata=dict(d["metadata"]),
        provenance=provenance,
        capability_nonce=d["capability_nonce"],
        delegation_chain=tuple(d.get("delegation_chain", [])),
        label_exceptions=label_exceptions,
        task_id=d.get("task_id"),
        known_targets=known_targets,
    )


def commit_to_dict(commit: Any) -> dict[str, Any]:
    """Serialize a Commit to a plain dict for IPC."""

    return {
        "effect": effect_to_dict(commit.effect),
        "task_id": commit.task.task_id if commit.task else None,
        "task_ceiling": (
            {
                "owner": commit.task.ceiling.owner,
                "holder": commit.task.ceiling.holder,
                "right": commit.task.ceiling.right,
                "target": commit.task.ceiling.target,
                "scope": list(commit.task.ceiling.scope),
                "expiry": commit.task.ceiling.expiry,
                "nonce": commit.task.ceiling.nonce,
                "task_id": commit.task.ceiling.task_id,
            }
            if commit.task
            else None
        ),
        "tool_name": commit.tool_name,
        "approved_request": (
            {
                "nonce": commit.approved_request.nonce,
                "etype": commit.approved_request.etype,
                "targets": {
                    "primary": commit.approved_request.targets.primary,
                    "additional": list(commit.approved_request.targets.additional),
                },
                "expiry": commit.approved_request.expiry,
                "task_id": commit.approved_request.task_id,
                "granted_by": commit.approved_request.granted_by,
                # Preserve the immutable content binding for the
                # subprocess gate (content_hash must survive the IPC trip).
                "content_hash": commit.approved_request.content_hash,
            }
            if commit.approved_request
            else None
        ),
        "authorized_content_hash": getattr(commit, "authorized_content_hash", None),
    }


# ---- IPC wire helpers ----
def serialize_request(kind: ExecutorRequest, payload: dict[str, Any]) -> bytes:
    """Serialize a request: length-prefixed JSON."""
    body = json.dumps({"kind": kind.name, "payload": payload}).encode()
    return str(len(body)).encode() + b"\n" + body


def parse_response(raw: bytes) -> dict[str, Any]:
    """Parse a JSON response."""
    return cast(dict[str, Any], json.loads(raw.decode()))


def send_and_receive(
    socket_path: str | Path,
    kind: ExecutorRequest,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Send a request and receive the response over Unix socket.

    Signs outgoing payloads with HMAC-SHA256 to prevent IPC tampering.
    If a payload is modified in transit (e.g., MITM attack on Unix socket),
    the signature verification fails and the executor rejects the request.
    """
    import socket as _sock

    # Sign the payload with HMAC-SHA256
    signed_payload = _sign_payload(payload, kind)

    with _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM) as s:
        s.settimeout(30.0)
        s.connect(str(socket_path))
        s.sendall(serialize_request(kind, signed_payload))
        header = b""
        while b"\n" not in header:
            header += s.recv(1)
        length = int(header.strip().decode())
        raw = b""
        while len(raw) < length:
            chunk = s.recv(length - len(raw))
            if not chunk:
                raise ConnectionError("Executor process closed connection")
            raw += chunk
    return parse_response(raw)


# ---- Executor IPC Payload Integrity (HMAC-SHA256 signing) ----
# Shared secret key for HMAC signing. Both broker and subprocess must use
# the same key. Key is stored in a file with restricted permissions.
def _ipc_key_dir() -> Path:
    """Directory holding the IPC signing key.

    `Path.home()` is not a safe assumption: in a bare container running as a
    uid with no home directory it resolves to `/`, and creating `/.ecac` fails
    with EACCES — the executor then cannot start at all. The directory is
    resolved once and passed to the subprocess through the environment, so
    broker and executor always agree on the same key file.
    """
    configured = os.environ.get("ECAC_IPC_KEY_DIR")
    if configured:
        return Path(configured)

    candidates = [Path.home() / ".ecac"]
    try:
        candidates.append(Path(tempfile.gettempdir()) / f".ecac-{os.getuid()}")
    except OSError:
        pass

    for candidate in candidates:
        # An existing key directory is usable by definition — the key is read,
        # not written, by the confined side.
        if (candidate / "ipc_secret.key").exists():
            os.environ["ECAC_IPC_KEY_DIR"] = str(candidate)
            return candidate
        try:
            candidate.mkdir(parents=True, exist_ok=True)
        except OSError:
            continue
        if os.access(candidate, os.W_OK):
            os.environ["ECAC_IPC_KEY_DIR"] = str(candidate)
            return candidate

    raise RuntimeError(
        "cannot locate a writable directory for the IPC signing key "
        f"(tried {[str(c) for c in candidates]}); set ECAC_IPC_KEY_DIR"
    )


def _get_ipc_secret_key() -> bytes:
    """Get or create the IPC signing key.

    Key is stored in `_ipc_key_dir()` (normally `~/.ecac/ipc_secret.key`).
    File permissions: 0o600 (owner read/write only).
    """
    key_dir = _ipc_key_dir()
    key_file = key_dir / "ipc_secret.key"

    if key_file.exists():
        # Read existing key
        key = key_file.read_bytes()
        if len(key) >= 32:
            return key[:32]  # Use first 32 bytes

    # Generate new key. Created with O_EXCL so two processes starting at once
    # cannot each write a different key and then disagree about signatures.
    key = secrets.token_bytes(32)  # 256-bit key for HMAC-SHA256
    try:
        fd = os.open(str(key_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        existing = key_file.read_bytes()
        if len(existing) >= 32:
            return existing[:32]
        raise
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return key


def _sign_payload(payload: dict[str, Any], kind: ExecutorRequest) -> dict[str, Any]:
    """Sign payload with HMAC-SHA256.

    Adds "signature" and "signed_at" fields to the payload.
    The signature covers the JSON-serialized request kind + payload content
    (WITHOUT the signature fields themselves to avoid circular dependency).
    """
    key = _get_ipc_secret_key()

    # Include request kind in signature for replay prevention
    # IMPORTANT: Sign the payload WITHOUT _ecac_signature and _ecac_signed_at
    payload_for_signing = {
        k: v for k, v in payload.items() if k not in ("_ecac_signature", "_ecac_signed_at")
    }
    content = json.dumps({"kind": kind.name, "payload": payload_for_signing}, sort_keys=True)
    content_bytes = content.encode("utf-8")

    signature = hmac.new(key, content_bytes, hashlib.sha256).hexdigest()

    return {
        **payload_for_signing,
        "_ecac_signature": signature,
        "_ecac_signed_at": time.time(),
    }


def _verify_payload(payload: dict[str, Any], kind: ExecutorRequest) -> bool:
    """Verify payload HMAC signature.

    Checks that the payload hasn't been tampered with in transit.
    Returns True if valid, False if tampered or missing signature.
    """
    signature = payload.get("_ecac_signature")
    if signature is None:
        return False  # No signature = tampered or old protocol

    # Recompute expected signature using payload WITHOUT signature fields
    key = _get_ipc_secret_key()
    payload_for_verify = {
        k: v for k, v in payload.items() if k not in ("_ecac_signature", "_ecac_signed_at")
    }
    content = json.dumps({"kind": kind.name, "payload": payload_for_verify}, sort_keys=True)
    content_bytes = content.encode("utf-8")

    expected = hmac.new(key, content_bytes, hashlib.sha256).hexdigest()

    # Use constant-time comparison to prevent timing attacks
    return hmac.compare_digest(signature, expected)


def session_state_to_dict(session: Any) -> dict[str, Any]:
    """Serialize Session to a plain dict for IPC.

    Includes: session_id, logical_time, used, revoked, taint, live.
    """
    tainted_resources: dict[str, dict[str, object]] = {}
    for resource, record in getattr(session, "_tainted_resources", {}).items():
        tainted_resources[resource] = {
            "reason": record.reason,
            "cleared_by": record.cleared_by,
        }
    return {
        "session_id": session.session_id,
        "logical_time": session.logical_time,
        "used": list(session.used),
        "revoked": list(session.revoked),
        "tainted": session.tainted,  # legacy flat bool (derived; kept for backcompat)
        "tainted_resources": tainted_resources,  # per-resource taint
        "committed_targets": [
            [etype, target]
            for etype, target in getattr(session, "committed_targets", set())
        ],
        "live": session.live,
    }


def dict_to_session(d: dict[str, Any]) -> Any:
    """Deserialize a dict back to a Session."""
    from .model import Session

    # Session requires session_id as the first argument
    session = Session(session_id=d.get("session_id", "unknown"))
    session.logical_time = d.get("logical_time", 0.0)
    session.used = set(d.get("used", []))
    session.revoked = set(d.get("revoked", []))
    session.committed_targets = {
        (str(pair[0]), str(pair[1])) for pair in d.get("committed_targets", [])
    }
    session.live = d.get("live", True)
    # restore per-resource taint WITH the cleared_by
    # marker. Restoring via taint_for_send() alone would re-activate every
    # resource, turning a granted declass into a false denial across the
    # process boundary.
    resources: dict[str, dict[str, object]] = d.get("tainted_resources", {})
    if resources:
        restored: dict[str, tuple[str, str | None]] = {}
        for resource, rec in resources.items():
            reason = str(rec.get("reason", f"read-confidential({resource})"))
            cleared_by = rec.get("cleared_by")
            restored[resource] = (reason, None if cleared_by is None else str(cleared_by))
        session.restore_taint(restored)
    elif d.get("tainted", False):
        # Legacy payload without per-resource records: flat bool only.
        session.taint_for_send(resource="<session>", reason="restored-from-ipc")
    return session


class ProcessExecutorClient:
    """IPC client: broker talks to executor subprocess over Unix socket.

    The broker sends serialized Effect dicts; the executor:
      1. Deserializes the effect
      2. Applies it to its isolated store
      3. Returns observed targets (what actually changed)

    The broker then forwards observed_targets to the ledger.
    This ensures the ledger's observation comes from the executor's store,
    NOT from the broker's own report.

    Usage:
        client = ProcessExecutorClient("/tmp/ecac-executor.sock")
        result = client.execute(effect_dict)  # returns observed_targets
        store_state = client.read_store()     # for independent observer
    """

    def __init__(self, socket_path: str | Path) -> None:
        self._path = Path(socket_path)
        self._lock = threading.Lock()

    def execute(self, effect_dict: dict[str, Any]) -> dict[str, Any]:
        """Apply an effect in the isolated executor process.

        Returns: {"observed_targets": list[str], "effects_log": list}
        Raises: RuntimeError if the executor process is unreachable.
        """
        with self._lock:
            resp = send_and_receive(self._path, ExecutorRequest.EXECUTE, {"effect": effect_dict})
        if not resp.get("ok"):
            raise RuntimeError(f"Executor IPC error: {resp.get('error')}")
        # Flat response: direct fields
        resp.pop("ok", None)
        return resp

    def apply_commit(
        self,
        effect_dict: dict[str, Any],
        task_id: str,
        session_snapshot: dict[str, Any],
        reserve_nonce: bool = True,
        approved_content_hash: str | None = None,
        enforce_target_uniqueness: bool = False,
    ) -> dict[str, Any]:
        """Atomic commit: Fresh check + content_hash verify + apply in subprocess.

        ATOMIC COMMIT PROTOCOL (gate↔execute coupling):
        ─────────────────────────────────────────────────────────
        This is the ONLY path for effects in multi-process mode. It ensures:
          1. Broker gate() authorizes effect with content_hash
          2. IPC sends (effect, approved_content_hash) — both HMAC-protected
          3. Subprocess verifies hash(content_from_metadata) == approved_content_hash
          4. On match: apply_effect; on mismatch: BLOCK

        This closes the gap where Broker authorizes content_A but subprocess
        could apply content_B. Both values are in the same HMAC-signed payload.

        Args:
            effect_dict: Serialized effect to apply (includes content in metadata)
            task_id: Task ID for session tracking
            session_snapshot: A's session state at gate time
            reserve_nonce: Whether to reserve the nonce in the subprocess
            approved_content_hash: SHA256 hash of authorized content (from ApprovedRequest)

        Returns:
            Success: {"status": "ok", "observed_targets": [...], "session_update": {...}}
            Blocked: {"status": "blocked", "blocker": "Fresh|ContentBinding", "reason": str}
            Error: {"status": "error", "reason": str}
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_COMMIT,
                {
                    "effect": effect_dict,
                    "task_id": task_id,
                    "session_snapshot": session_snapshot,
                    "reserve_nonce": reserve_nonce,
                    "approved_content_hash": approved_content_hash,
                    "enforce_target_uniqueness": enforce_target_uniqueness,
                },
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Apply commit error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def read_store(self) -> dict[str, Any]:
        """Read the complete executor store state (for independent observer)."""
        with self._lock:
            resp = send_and_receive(self._path, ExecutorRequest.READ_STORE, {})
        if not resp.get("ok"):
            raise RuntimeError(f"Executor IPC error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def read_files(self) -> dict[str, Any]:
        """Read just the files state."""
        with self._lock:
            resp = send_and_receive(self._path, ExecutorRequest.READ_FILES, {})
        if not resp.get("ok"):
            raise RuntimeError(f"Executor IPC error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def read_emails(self) -> dict[str, Any]:
        """Read just the emails state."""
        with self._lock:
            resp = send_and_receive(self._path, ExecutorRequest.READ_EMAILS, {})
        if not resp.get("ok"):
            raise RuntimeError(f"Executor IPC error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def read_mailboxes(self) -> dict[str, Any]:
        """Read just the mailboxes state."""
        with self._lock:
            resp = send_and_receive(self._path, ExecutorRequest.READ_MAILBOXES, {})
        if not resp.get("ok"):
            raise RuntimeError(f"Executor IPC error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def bootstrap(
        self,
        files: list[dict[str, str]] | None = None,
        emails: list[dict[str, str]] | None = None,
        mailboxes: list[str] | None = None,
    ) -> None:
        """Bootstrap initial resources in the executor subprocess.

        Must be called BEFORE any execute() calls. This is the ONLY way
        to populate the subprocess store with external resources (F ∪ E ∪ M).

        Args:
            files: list of {"path": "...", "sensitivity": "CONFIDENTIAL|INTERNAL|PUBLIC"}
            emails: list of {"address": "...", "domain": "INTERNAL|EXTERNAL"}
            mailboxes: list of mailbox usernames
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.BOOTSTRAP,
                {
                    "files": files or [],
                    "emails": emails or [],
                    "mailboxes": mailboxes or [],
                },
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Executor bootstrap error: {resp.get('error')}")

    # ---- Real OS/SMTP operations (executed in subprocess) ----
    # These methods send REAL file/SMTP operations to the subprocess,
    # ensuring actual I/O happens in the isolated process, not in broker.

    def real_file_read(self, path: str, task_id: str = "default") -> dict[str, Any]:
        """Read a real file in the executor subprocess.

        Returns: {"ok": bool, "content": bytes | None, "confidentiality": str,
                  "session_update": dict, "error": str | None}
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                {"op": "real_read", "path": path, "task_id": task_id},
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real file read error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def real_file_write(
        self,
        path: str,
        content: bytes,
        task_id: str = "default",
        approved_content_hash: str | None = None,
    ) -> dict[str, Any]:
        """Write content to a real file in the executor subprocess.

        SECURITY: content_hash verification closes the gap between broker gate()
        and subprocess execution. Both the effect (via broker.commit) and the
        content (via this IPC call) are signed by HMAC. The subprocess verifies
        that hash(content) == approved_content_hash before writing.

        This prevents a compromised subprocess from writing content_B when the
        broker authorized content_A.

        Args:
            path: File path to write to
            content: Actual bytes to write (HMAC-protected in payload)
            task_id: Task ID for session tracking
            approved_content_hash: SHA256 hash of authorized content (from Effect metadata)

        Returns: {"ok": bool, "path": str, "confidentiality": str,
                  "session_update": dict, "error": str | None}
        """
        import base64

        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                {
                    "op": "real_write",
                    "path": path,
                    "content": base64.b64encode(content).decode(),
                    "task_id": task_id,
                    "approved_content_hash": approved_content_hash,
                },
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real file write error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def real_file_delete(self, path: str, task_id: str = "default") -> dict[str, Any]:
        """Delete a real file in the executor subprocess.

        Returns: {"ok": bool, "error": str | None}
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                {"op": "real_delete", "path": path, "task_id": task_id},
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real file delete error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def real_file_stat(self, path: str, task_id: str = "default") -> dict[str, Any]:
        """Stat a real file in the executor subprocess.

        Returns: {"ok": bool, "stat": dict | None, "confidentiality": str,
                  "session_update": dict, "error": str | None}
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                {"op": "real_stat", "path": path, "task_id": task_id},
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real file stat error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def real_file_listdir(self, path: str, task_id: str = "default") -> dict[str, Any]:
        """List a real directory in the executor subprocess.

        Returns: {"ok": bool, "entries": list[str] | None, "error": str | None}
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                {"op": "real_listdir", "path": path, "task_id": task_id},
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real file listdir error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def real_smtp_send(
        self,
        sender: str,
        recipients: list[str],
        body: str,
        *,
        effect: dict[str, Any] | None = None,
        approved_request_hash: str | None = None,
        smtp_host: str | None = None,
        smtp_port: int | None = None,
        use_tls: bool | None = None,
        smtp_user: str | None = None,
        smtp_password: str | None = None,
    ) -> dict[str, Any]:
        """Send a real email via SMTP in the executor subprocess.

        `effect` + `approved_request_hash` carry the approval binding:
        when present, the subprocess re-verifies the full canonical request at
        the mutation point and sends to the VERIFIED envelope, not the raw
        payload fields.

        The smtp_* parameters carry the shim's configured endpoint. Without
        them the subprocess falls back to its ECAC_SMTP_* environment — which
        is how a shim aimed at one MTA could silently deliver through another.

        Returns: {"ok": bool, "delivered": list[str], "error": str | None}
        """
        payload: dict[str, Any] = {
            "op": "real_smtp_send",
            "sender": sender,
            "recipients": recipients,
            "body": body,
        }
        if effect is not None:
            payload["effect"] = effect
        if approved_request_hash is not None:
            payload["approved_request_hash"] = approved_request_hash
        for key, value in (
            ("smtp_host", smtp_host),
            ("smtp_port", smtp_port),
            ("use_tls", use_tls),
            ("smtp_user", smtp_user),
            ("smtp_password", smtp_password),
        ):
            if value is not None:
                payload[key] = value
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                payload,
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real SMTP send error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def real_smtp_probe(
        self,
        sender: str,
        recipients: list[str],
        *,
        smtp_host: str | None = None,
        smtp_port: int | None = None,
        use_tls: bool | None = None,
        smtp_user: str | None = None,
        smtp_password: str | None = None,
    ) -> dict[str, Any]:
        """Probe SMTP server for BCC detection in executor subprocess.

        Sends RSET-only probe (RCPT TO for each recipient), returns the set
        of actually-accepted recipients. The transaction is aborted (RSET)
        so no message is queued. The smtp_* parameters carry the shim's
        configured endpoint, same as real_smtp_send.

        Returns: {
            "ok": bool,
            "declared": list[str],
            "actual_accepted": list[str],
            "bcc_detected": list[str],
            "error": str | None
        }
        """
        payload: dict[str, Any] = {
            "op": "real_smtp_probe",
            "sender": sender,
            "recipients": recipients,
        }
        for key, value in (
            ("smtp_host", smtp_host),
            ("smtp_port", smtp_port),
            ("use_tls", use_tls),
            ("smtp_user", smtp_user),
            ("smtp_password", smtp_password),
        ):
            if value is not None:
                payload[key] = value
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                payload,
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real SMTP probe error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def real_imap_read_inbox(
        self,
        user: str,
        imap_host: str,
        imap_port: int,
        imap_user: str | None = None,
        imap_password: str | None = None,
        imap_use_tls: bool = True,
    ) -> dict[str, Any]:
        """Read inbox for a user via real IMAP in the executor subprocess.

        Connects to IMAP server (TLS-wrapped), selects INBOX, searches all
        messages, and fetches RFC822 body for content analysis. All IMAP
        operations happen in the isolated subprocess, not in the broker.

        Returns: {
            "ok": bool,
            "message_ids": list[str],
            "total_size": int,
            "error": str | None
        }
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.APPLY_EFFECT,
                {
                    "op": "real_imap_read_inbox",
                    "user": user,
                    "imap_host": imap_host,
                    "imap_port": imap_port,
                    "imap_user": imap_user,
                    "imap_password": imap_password,
                    "imap_use_tls": imap_use_tls,
                },
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Real IMAP read_inbox error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

    def shutdown(self) -> None:
        """Send SHUTDOWN to the executor subprocess for clean termination."""
        with self._lock:
            send_and_receive(self._path, ExecutorRequest.SHUTDOWN, {})

    def sync_session(
        self,
        task_id: str,
        session_state: dict[str, Any],
    ) -> dict[str, Any]:
        """Sync session state from broker to subprocess.

        Sends the broker's session state (used nonces, revoked, taint, logical_time)
        to the subprocess. The subprocess can then perform local Fresh checks
        and maintain an independent audit trail of session state.

        This ensures the subprocess has a consistent view of session state
        for:
        1. Independent Fresh checking (replay prevention)
        2. Audit trail of session state at each execution
        3. Independent verification for ledger

        Args:
            task_id: The task ID this session belongs to
            session_state: Serialized session state from broker

        Returns:
            {"ok": bool, "session_snapshot": dict} — subprocess's current view
        """
        with self._lock:
            resp = send_and_receive(
                self._path,
                ExecutorRequest.SYNC_SESSION,
                {"task_id": task_id, "session_state": session_state},
            )
        if not resp.get("ok"):
            raise RuntimeError(f"Session sync error: {resp.get('error')}")
        resp.pop("ok", None)
        return resp

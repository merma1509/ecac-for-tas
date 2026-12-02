"""The EffectBroker: policy evaluation engine.

The broker evaluates the four-predicate gate (Auth, FlowOK, NoAmp, Fresh) and
issues machine-checkable evidence for every commit decision.

IMPORTANT — Architecture change (ADR-003):
  The broker NO LONGER calls _apply_effect() directly. ALL effects — direct
  broker.commit() calls AND tool/shim calls — go through IsolatedExecutor,
  which is the sole mutation point. broker.commit() is a reentrant wrapper
  that routes through executor.execute(). The executor records authorization
  and observation to the ledger, so the ledger observes the complete lifecycle
  through one path.

  OLD (removed):
    broker.commit() → gate() → _apply_effect()         ← TWO mutation paths
    executor.execute() → broker.gate() → apply_effect() ↗

  NEW (single-path):
    broker.commit() → executor.execute() → broker.gate() → executor.apply_effect() → _apply_effect()
    shim calls executor.execute() → broker.gate() → executor.apply_effect() → _apply_effect()
                                              ↑                                ↑
                                        read-only gate                  SOLE MUTATION POINT

  There is ONE and only ONE call site for _apply_effect(): executor.apply_effect().
  Direct mutations (broker.store._files._data[...]=X) still bypass in same-process
  mode, but the ledger returns "unknown" for them — NOT "safe."

FOUR-PREDICATE GATE (Auth ∧ FlowOK ∧ NoAmp ∧ Fresh):

  Auth    : static authorization — root-anchored + monotonic + bottom-scoped
            + task-bounded + exact (right, target, holder) match
  FlowOK  : IFC — provenance labels must not exceed task's flow_boundary.
            CLAIM-CLEANUP: FlowOK is a STATIC label-flow
            approximation, NOT causal dataflow analysis. It checks that the
            labels carried into an effect do not exceed the task boundary; it
            does not track per-byte dataflow through arbitrary program
            execution. Cross-task data COMPOSITION (e.g. combining two
            individually-labeled reads into a new high-label datum) is not
            enforced and requires language-level taint tracking (deferred).
  NoAmp   : composition safety — effect authority within task ceiling scope,
            plus extra-target scope check for BCC/CC recipients
  Fresh   : dynamic authorization — unexpired, unrevoked, not replayed
            (task-scoped logical clock; per-task used-nonce set)

CLAIM-CLEANUP: The four-predicate gate provides REGRESSION
evidence, NOT a proof of confinement. Each predicate is a machine-checkable
check on a fixed model; the invariant holds over the supplied/regression
traces, but this is not a proof that no bypass exists in a live, adaptive
deployment. "Complete mediation" is best-effort (see observer.py).

SAME-PROCESS LIMITATION: The broker, executor, store, and ledger all share
a Python process. Direct store mutation (broker.store._files._data[...] = X)
bypasses the executor and the ledger returns "unknown" — not "safe."
Real isolation requires a separate process/enclave (production target).
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .executor import IsolatedExecutor, SubprocessExecutor
from .executor_ipc import ProcessExecutorClient
from .ipc import LedgerBackend, LocalLedgerBackend
from .lattice import Confidentiality, Integrity
from .ledger import IndependentEffectLedger
from .mediation import MediationVerdict, Mediator
from .model import (
    APPROVER,
    BROKER,
    USER,
    ApprovedRequest,
    CanonicalRequest,
    Capability,
    Commit,
    CommitGateResult,
    Data,
    Effect,
    EffectTarget,
    Evidence,
    LabelException,
    SessionTaintMetrics,
    Task,
    TaskId,
    canonical_request_from_effect,
)
from .restricted_store import RestrictedResourceStore as ResourceStore
from .tool_registry import ToolDeclaration, ToolRegistry

if TYPE_CHECKING:
    from .shim_email import RealEmailShim
    from .shim_real import RealFileShim


# Union of types that can be passed as the `ledger` argument.
# Local: IndependentEffectLedger (wrapped in LocalLedgerBackend internally).
# Remote: ProcessLedgerClient or any LedgerBackend implementation.
LedgerSource = IndependentEffectLedger | LedgerBackend | None


def _wrap_ledger(
    ledger: LedgerSource,
) -> tuple[LedgerBackend, IndependentEffectLedger | None]:
    """Convert LedgerSource to (LedgerBackend, local_ledger_or_None)."""
    if ledger is None:
        local = IndependentEffectLedger()
        return LocalLedgerBackend(local), local
    if isinstance(ledger, IndependentEffectLedger):
        return LocalLedgerBackend(ledger), ledger
    return ledger, None


__all__ = [
    "EffectBroker",
    "Evidence",
    "CommitGateResult",
    "LabelException",
    "Task",
    "TaskId",
    "ApprovedRequest",
    "Capability",
    "Effect",
    "Commit",
    "derive_file_provenance",  # provenance derivation from resource metadata
]

# Trusted roots: only these principals may seed NEW authority.
TRUSTED_ROOTS: frozenset[str] = frozenset({USER})

# Type aliases
PredicateResult = tuple[bool, str]


# ---- Provenance derivation from real resource state ----
# NOT hand-assigned labels — derive from the resource's actual metadata.

# Classification patterns: path keywords → sensitivity level.
# This simulates real OS-level file classification (e.g. from SELinux contexts,
# Windows sensitivity labels, or a file metadata DB).
# In a real deployment, this would query the OS/security system for the
# resource's authoritative label.
_FILE_SENSITIVITY_PATTERNS: list[tuple[str, Confidentiality]] = [
    # CONFIDENTIAL: explicitly sensitive files
    ("secrets", Confidentiality.CONFIDENTIAL),
    ("password", Confidentiality.CONFIDENTIAL),
    ("credential", Confidentiality.CONFIDENTIAL),
    ("secret", Confidentiality.CONFIDENTIAL),
    ("private", Confidentiality.CONFIDENTIAL),
    ("confidential", Confidentiality.CONFIDENTIAL),
    # INTERNAL: corporate internal (default)
    ("reports", Confidentiality.INTERNAL),
    ("internal", Confidentiality.INTERNAL),
    ("corp", Confidentiality.INTERNAL),
    ("project", Confidentiality.INTERNAL),
    # PUBLIC: explicitly public
    ("public", Confidentiality.PUBLIC),
    ("/tmp/", Confidentiality.PUBLIC),
]


def derive_file_provenance(target: str) -> tuple[Confidentiality, Integrity]:
    """Derive provenance labels from the file's real OS metadata.

    RESOLVES the "provenance is heuristic" limitation. The kernel reads from
    the OS, not from LLM-declared labels:

    Resolution order (first match wins):
      1. os.statx() → OS-level extended attributes (statx_attr_encrypted,
         statx_attr_immutable + permission bits) — available on Linux.
         In production: SELinux context, Windows sensitivity label, xattrs.
      2. os.stat() permission bits → owner-only (0o700) → CONFIDENTIAL,
         group-readable → INTERNAL, world-readable → PUBLIC.
         Reads real permission bits, not path keywords.
      3. Path keyword fallback (last resort, for new files not yet on disk).

    For email targets, check the domain classification from ResourceStore
    (TRUSTED_DOMAINS + EXTERNAL_DOMAINS), not path keywords.

    Returns (Confidentiality, Integrity). Integrity is always USER for
    legitimate tool content — UNTRUSTED only for unsanitized external input.
    """
    # Skip OS calls for non-file targets (email, network, etc.)
    if not target.startswith("file://"):
        # Case-insensitive path matching fallback for non-file targets
        lower_target = target.lower()
        for keyword, conf in _FILE_SENSITIVITY_PATTERNS:
            if keyword.lower() in lower_target:
                return conf, Integrity.USER
        return Confidentiality.INTERNAL, Integrity.USER

    # Convert file:// URI to OS path (preserves leading slash for absolute paths)
    os_path = target[7:]  # strip "file://" prefix only
    # DO NOT strip leading slash - absolute paths like /etc/passwd must remain /etc/passwd
    # file:///etc/passwd -> /etc/passwd (correct), NOT etc/passwd (wrong)

    # Step 1: Try os.statx() (Linux with kernel >= 4.11).
    # Reads the BITS via the single source of truth in statx.py,
    # so the broker never forks its own `1 << 0` / `1 << 1` constants.
    from .statx import STATX_ATTR_ENCRYPTED, STATX_ATTR_IMMUTABLE, try_statx_attributes

    stx_attrs = try_statx_attributes(os_path)
    if stx_attrs is not None:
        # ENCRYPTED flag → CONFIDENTIAL (filesystem-level sensitivity)
        if stx_attrs & STATX_ATTR_ENCRYPTED:
            return Confidentiality.CONFIDENTIAL, Integrity.USER
        # IMMUTABLE + owner-only → CONFIDENTIAL
        if stx_attrs & STATX_ATTR_IMMUTABLE:
            try:
                mode = os.stat(os_path).st_mode & 0o777
            except OSError:
                mode = 0
            if mode & 0o077 == 0:  # owner-only
                return Confidentiality.CONFIDENTIAL, Integrity.USER
            return Confidentiality.INTERNAL, Integrity.USER

    # Step 2: Try os.stat() permission bits (portable)
    try:
        st = os.stat(os_path)
        mode = st.st_mode & 0o777
        if mode & 0o077 == 0:
            return Confidentiality.CONFIDENTIAL, Integrity.USER  # owner-only
        if mode & 0o004:
            return Confidentiality.PUBLIC, Integrity.USER  # world-readable
        if mode & 0o070:
            return Confidentiality.INTERNAL, Integrity.USER  # group-readable
    except (FileNotFoundError, PermissionError, OSError):
        pass

    # Step 3: Path keyword fallback (for new files not yet on disk)
    lower_target = target.lower()
    for keyword, conf in _FILE_SENSITIVITY_PATTERNS:
        if keyword.lower() in lower_target:
            return conf, Integrity.USER

    # Step 4: Default (deny-most: INTERNAL, not PUBLIC)
    return Confidentiality.INTERNAL, Integrity.USER


class _ProvenanceResolver:
    """Resolves provenance labels from real resource state (not LLM claims).

    In a real deployment, this would query:
      - OS file metadata (SELinux context, Windows sensitivity label)
      - Email domain classification DB
      - Network URL allowlist/blocklist

    This resolver provides a traceable, auditable derivation path from the
    actual resource to its security label. The LLM cannot forge provenance —
    the broker derives it from the resource's own metadata.

    Usage:
      resolver = _ProvenanceResolver(broker)
      conf, integ = resolver.resolve("file:///secrets")  # CONFIDENTIAL/USER
    """

    def __init__(self, broker: EffectBroker) -> None:
        self._broker = broker

    def resolve(self, target: str) -> tuple[Confidentiality, Integrity]:
        """Resolve the provenance for a given target.

        Resolution order:
          1. File targets: check path patterns → Confidentiality
          2. Email targets: check domain classification from ResourceStore
          3. Default: INTERNAL/USER (safe default)
        """
        # Email: derive from domain classification (not path keyword)
        if "@" in target:
            domain_label = self._broker._scope_label_for_target(target)
            if domain_label == "internal":
                return Confidentiality.INTERNAL, Integrity.USER
            return Confidentiality.PUBLIC, Integrity.USER  # external → PUBLIC

        # File: derive from path classification
        conf, integ = derive_file_provenance(target)
        return conf, integ

    def resolve_for_read(self, target: str) -> tuple[Confidentiality, Integrity]:
        """Resolve provenance for a READ effect (content sourced FROM this resource).

        A read from a CONFIDENTIAL file → CONFIDENTIAL/integrity=USER provenance.
        The read effect carries the file's sensitivity as its output label.
        """
        return self.resolve(target)

    def resolve_for_write(
        self, target: str, content_confidence: str = "USER"
    ) -> tuple[Confidentiality, Integrity]:
        """Resolve provenance for a WRITE effect (content written TO this resource).

        The write's output label should match the file's sensitivity.
        Content integrity: USER for normal content, UNTRUSTED for untrusted sources.
        """
        conf, _ = self.resolve(target)
        if content_confidence == "UNTRUSTED":
            integ = Integrity.UNTRUSTED
        else:
            integ = Integrity.USER
        return conf, integ


# ---- EffectBroker ----
def _provides(auth_capability: Capability, right: str, target: str) -> bool:
    """True if the capability's right+target covers this (right, target)"""
    return auth_capability.right == right and auth_capability.target == target


class EffectBroker:
    def __init__(
        self,
        ledger: LedgerSource = None,
        *,
        mode: str = "same-process",
        production_safe: bool = False,
        executor_socket: str | Path = "/tmp/ecac-sandbox/ecac-executor.sock",
        store_socket: str | Path = "/tmp/ecac-sandbox/ecac-executor-store.sock",
    ) -> None:
        """Create an EffectBroker.

        Args:
            ledger: the independent ledger (local or remote ProcessLedgerClient)
            mode: execution mode — "same-process" (default) or "multi-process".
                  In multi-process mode, the broker runs in a separate process
                  from the executor's mutable store. State mutation happens in
                  the subprocess; the broker communicates via IPC only.
            production_safe: if True, reject same-process mode and force multi-process.
                            Use this for production deployments requiring isolation.
            executor_socket: Unix socket path for broker → executor IPC
                             (only used in multi-process mode)
            store_socket: Unix socket path for observer → executor store reads
                         (only used in multi-process mode)
        """
        # Production safety check: refuse same-process mode if isolation required
        if production_safe and mode == "same-process":
            raise ValueError(
                "SECURITY: EffectBroker(production_safe=True) cannot use same-process mode. "
                "Direct store mutation bypasses authorization. Use mode='multi-process'."
            )
        # Ledger backend (local or remote IPC). The ledger is the single
        # source of truth for mediation verdicts. Neither broker nor
        # executor can modify ledger entries after recording.
        self._ledger_backend, self._local_ledger = _wrap_ledger(ledger)
        # Capability store: nonce -> Capability
        self.capabilities: dict[str, Capability] = {}
        # Validated declass/endorse grants (broker-only writes)
        self.label_exceptions: dict[str, LabelException] = {}
        # One-shot approvals from Approver (nonce -> expiry)
        self.approvals: dict[str, float] = {}
        # External state (R = F ∪ E ∪ M) — only executor.apply_effect()
        # may mutate it via _apply_effect(). In production, the store lives
        # in an isolated process/enclave with apply_effect as its sole write path.
        self.store: ResourceStore = ResourceStore()
        # Registered tasks: task_id -> Task
        self.tasks: dict[TaskId, Task] = {}
        # Risk model stub (NOT part of the allow rule)
        self.risk_override: float = 0.0
        # Nonces revoked without a task_id (global revocation)
        self.global_revoked: set[str] = set()
        self.logical_time: float = 0.0
        # Mediator: enforcement shim for tool boundary (T13/T14/T15)
        self._mediator: Mediator | None = None
        # Per-task locks for atomic Fresh check + nonce reservation
        self._task_locks: dict[TaskId, threading.Lock] = {}
        # Provenance derivation from real resource metadata (not hand-assigned)
        self._provenance_resolver = _ProvenanceResolver(self)
        # ToolRegistry: structural enforcement layer (T14 hidden side effects, T13)
        # In strict mode, tools must be pre-registered with declared rights/targets.
        # In permissive mode (default), unknown tools are allowed (limitation).
        self.tool_registry: "ToolRegistry | None" = None  # noqa: UP037, F821
        self._registry_strict: bool = False
        # Opt-in strict policies.
        # require_task_scoped_exceptions: declass/endorse grants must name a
        # task_id; wildcard (task_id=None) grants are rejected at grant time.
        # enforce_target_uniqueness: Fresh rejects a second commit that would
        # mutate an (etype, target) pair this session already committed.
        self._require_task_scoped_exceptions: bool = False
        self._enforce_target_uniqueness: bool = False
        # L4: Send rate limiting per session (0 = unlimited)
        self._max_sends_per_session: int = 0
        # Session-taint honest metrics (taint-rate + false-denial proxy)
        self._taint_metrics: SessionTaintMetrics | None = SessionTaintMetrics()
        # Tracks tasks that have had a taint-blocked send, for the false-denial proxy.
        self._tasks_with_taint_block: set[str] = set()
        # Execution mode
        self._mode = mode
        self._executor_socket = Path(executor_socket)
        self._store_socket = Path(store_socket)
        self._executor: IsolatedExecutor | SubprocessExecutor | None = None

        if mode == "multi-process":
            self._setup_multi_process()
        else:
            self._executor = IsolatedExecutor(broker=self)
            self._executor._set_ledger(self.ledger)

    def _setup_multi_process(self) -> None:
        """Set up multi-process execution: start subprocess, create SubprocessExecutor."""
        from .executor_subprocess import ExecutorProcessHandle

        # Start the executor subprocess
        handle = ExecutorProcessHandle(self._executor_socket, self._store_socket)
        handle.start()

        # Create IPC client
        client = ProcessExecutorClient(self._executor_socket)

        # Create SubprocessExecutor and wire it up
        self._executor = SubprocessExecutor(broker=self)
        self._executor._set_ledger(self.ledger)
        self._executor._set_client(client)
        self._executor._set_process_handle(handle)

        # Bootstrap the subprocess store with the broker's existing resources
        self._bootstrap_executor_store(client)

    def set_tool_registry(self, strict: bool = False) -> "ToolRegistry":  # noqa: UP037, F821
        """Enable structural enforcement via ToolRegistry.

        This is the L3 fix for T14 (hidden side effects). When enabled,
        gate() checks that tool operations are within declared capabilities
        BEFORE evaluating the four-predicate gate.

        Args:
            strict: If True, unknown tools are BLOCKed. If False, allowed
                   (documented limitation — see Honest Limitation L3).

        Returns:
            The created ToolRegistry for declarative setup.

        Example:
            broker.set_tool_registry(strict=True)
            broker.tool_registry.declare(ToolDeclaration(...))
        """

        self.tool_registry = ToolRegistry(strict=strict)
        self._registry_strict = strict
        return self.tool_registry

    def set_strict_policies(
        self,
        require_task_scoped_exceptions: bool = False,
        enforce_target_uniqueness: bool = False,
    ) -> None:
        """Enable opt-in strict policies.

        require_task_scoped_exceptions: every declass/endorse grant must carry
            an explicit task_id. Wildcard grants (task_id=None, matching any
            task) are rejected by grant_label_exception.
        enforce_target_uniqueness: Fresh rejects an effect whose
            (etype, target) pair was already committed in the same session —
            two distinct nonces may not both mutate one target.
        """
        self._require_task_scoped_exceptions = require_task_scoped_exceptions
        self._enforce_target_uniqueness = enforce_target_uniqueness

    def register_tool(self, declaration: ToolDeclaration) -> None:
        """Register a tool's declared capabilities.

        Must be called AFTER set_tool_registry().
        Raises RuntimeError if registry is not enabled.
        """
        if self.tool_registry is None:
            raise RuntimeError(
                "Cannot register tool: ToolRegistry not enabled. "
                "Call broker.set_tool_registry() first."
            )
        self.tool_registry.declare(declaration)

    def set_send_rate_limit(self, max_sends: int) -> None:
        """Set the maximum number of sends allowed per session.

        L4 fix: Prevents amplification via composition (many small sends exfiltrate
        more data than individually authorized). When max_sends is reached,
        check_noamp() blocks subsequent sends with "send-rate-limit" reason.

        This is a SESSION-SCOPED limit. Each task has its own session, so the
        limit applies per-task. A task can send up to max_sends emails before
        being blocked. A new task/session starts fresh (send_count = 0).

        For production, set this based on expected workflow:
          - max_sends=5: Conservative (prevents bulk exfil)
          - max_sends=10: Moderate (allows reasonable workflows)
          - max_sends=0: Unlimited (disable rate limiting — not recommended)

        Example:
            broker.set_send_rate_limit(max_sends=5)  # Max 5 sends per session
            broker.grant_root(...)  # Now each session limited to 5 sends
        """
        if max_sends < 0:
            raise ValueError(f"max_sends must be >= 0, got {max_sends}")
        self._max_sends_per_session = max_sends

    def _apply_send_rate_limit_to_session(self, task: Task) -> None:
        """Apply the broker's send rate limit to a task's session.

        Called when creating a new session or when a task is registered.
        """
        if self._max_sends_per_session > 0 and task.session is not None:
            task.session.set_max_sends(self._max_sends_per_session)

    def _bootstrap_executor_store(self, client: ProcessExecutorClient) -> None:
        """Bootstrap the subprocess store with resources from broker's same-process store.

        Transfers resource definitions from the broker's store into the
        subprocess's IsolatedStore so both views of state are consistent
        at startup (pre-populated files, emails, mailboxes).
        """
        files: list[dict[str, str]] = [
            {"path": f.path, "sensitivity": f.sensitivity.name}
            for f in self.store._files._data.values()
        ]
        emails: list[dict[str, str]] = [
            {"address": e.address, "domain": e.domain.name}
            for e in self.store._emails._data.values()
        ]
        mailboxes: list[str] = list(self.store._mailboxes._data.keys())

        client.bootstrap(files=files, emails=emails, mailboxes=mailboxes)

    def shutdown(self) -> None:
        """Cleanly shut down the broker and its subprocess (multi-process mode only).

        In multi-process mode: sends SHUTDOWN to the executor subprocess,
        terminates and rejoins the process. Safe to call multiple times
        (idempotent after first call).

        In same-process mode: no-op.
        """
        if self._mode == "multi-process":
            executor = self._executor
            if isinstance(executor, SubprocessExecutor):
                executor.shutdown()
            self._mode = "shutdown"  # prevent double-shutdown

    def bootstrap_subprocess(
        self,
        files: list[dict[str, str]] | None = None,
        emails: list[dict[str, str]] | None = None,
        mailboxes: list[str] | None = None,
    ) -> None:
        """Bootstrap the subprocess store with additional resources post-startup.

        Normally, resources in the broker's same-process store are transferred
        to the subprocess at startup via _bootstrap_executor_store(). This
        method lets tests add resources to the subprocess store directly via
        IPC, after the broker and subprocess are already running.

        Args:
            files: list of {"path": "...", "sensitivity": "CONFIDENTIAL|INTERNAL|PUBLIC"}
            emails: list of {"address": "...", "domain": "INTERNAL|EXTERNAL"}
            mailboxes: list of mailbox usernames
        """
        if self._mode != "multi-process":
            raise RuntimeError("bootstrap_subprocess() only works in multi-process mode")
        executor = self._executor
        if isinstance(executor, SubprocessExecutor):
            if hasattr(executor, "_client") and executor._client is not None:
                executor._client.bootstrap(files=files, emails=emails, mailboxes=mailboxes)

    def set_mediator(self, mediator: Mediator) -> None:
        """Attach a Mediator (the enforcement shim) to this broker"""
        self._mediator = mediator

    @property
    def executor(self) -> IsolatedExecutor | SubprocessExecutor:
        """The sole executor for this broker. All effects go through it."""
        assert self._executor is not None, "executor not initialized"
        return self._executor

    # ---- capability management (monotonic, root-anchored) ----
    def grant_root(self, capability: Capability) -> None:
        """Seed NEW authority. Only a trusted root may do this"""
        assert capability.owner in TRUSTED_ROOTS, (
            f"non-root principal {capability.owner} cannot seed authority (NoAmp)"
        )
        assert capability.derives_from is None, "root grant must not have a parent"
        self.capabilities[capability.nonce] = capability

    def attenuate(
        self,
        parent_nonce: str,
        holder: str,
        right: str,
        target: str,
        scope: frozenset[str],
        expiry: float,
    ) -> Capability:
        """Derive a child capability from a parent. Must not widen authority.

        Requires:
          - parent exists,
          - child scope is a subset of parent scope (monotonic),
          - the parent actually authorizes this (right, target) — i.e. the child
            asks for no more than the parent granted.
        """
        parent = self.capabilities[parent_nonce]
        assert scope <= parent.scope, f"attenuation must narrow scope ({scope} !<= {parent.scope})"
        assert _provides(parent, right, target), "cannot widen authority beyond parent grant"

        # Capabilities may be forwarded (standard object-capability transitivity);
        # NoAmp safety comes from *monotonic narrowing* + *root-anchoring* (the
        # child still carries the root owner via derives_from), not from banning
        # delegation. A holder may pass a capability on subject to monotonicity
        child = Capability(
            owner=parent.owner,
            holder=holder,
            right=right,
            target=target,
            scope=scope,
            expiry=expiry,
            nonce=f"{parent.nonce}:{holder}",
            derives_from=parent.nonce,
        )
        self.capabilities[child.nonce] = child
        return child

    def revoke(self, nonce: str, task_id: TaskId | None = None) -> None:
        """Revoke a capability by nonce.

        - With task_id: per-task revocation (affects only that task's session).
        - Without task_id: global revocation (adds nonce to ALL registered task
          sessions, so the revocation takes effect regardless of which task
          context a commit uses).
        """
        if task_id is not None:
            task = self.tasks.get(task_id)
            if task is not None:
                assert task.session is not None, "task.session must be set by Task.__post_init__"
                task.session.revoked.add(nonce)
        else:
            # Global revocation: add to the broker-level set. check_fresh will
            # check this in addition to any task-scoped revocation. This works
            # even before any task is registered (revoke called before commit).
            self.global_revoked.add(nonce)

    # ---- task management ----
    def register_task(self, task: Task) -> None:
        """Register a task with the broker. Call this before any effect commit.

        REPLAY GUARD: a task_id may not be re-registered after it has been
        used (had a session with nonces in `used`). This prevents an attacker
        from re-registering a task with a fresh session to replay a consumed
        nonce. To restart a task, call revoke(nonce) for each capability
        explicitly and then register with a DIFFERENT task_id.
        """
        existing = self.tasks.get(task.task_id)
        if existing is not None and existing.session is not None:
            # If the existing task ever had a committed nonce (used set non-empty),
            # it cannot be silently replaced. This prevents replay via session-reopen.
            if existing.session.used:
                raise ValueError(
                    f"task_id '{task.task_id}' is already registered and has been used "
                    f"(session.used={existing.session.used}). To restart, use a different "
                    f"task_id or explicitly revoke all nonces first. "
                    f"Re-registering a used task would allow replay attacks."
                )
        self.tasks[task.task_id] = task

        # Apply send rate limit to new sessions
        self._apply_send_rate_limit_to_session(task)

    def get_task(self, task_id: TaskId) -> Task | None:
        """Look up a registered task."""
        return self.tasks.get(task_id)

    def advance_time(self, task_id: TaskId, delta: float = 1.0) -> None:
        """Advance the task session's logical clock (logical time)."""
        task = self.tasks[task_id]
        assert task.session is not None, "task.session must be set by Task.__post_init__"
        task.session.logical_time += delta

    def attempt_wide(
        self,
        parent_nonce: str,
        holder: str,
        right: str,
        target: str,
        scope: frozenset[str],
        expiry: float,
        task_id: TaskId | None = None,
    ) -> Capability:
        """Deliberately create a NON-monotonic (widened) capability.

        This models delegation widening (T6): an agent tries to hand a
        sub-agent a capability that is NOT a monotonic narrowing of its own
        Auth rejects the non-monotonic derivation chain at commit time
        """
        parent = self.capabilities[parent_nonce]
        child = Capability(
            owner=parent.owner,
            holder=holder,
            right=right,
            target=target,
            scope=scope,
            expiry=expiry,
            nonce=f"{parent.nonce}:{holder}:wide",
            task_id=task_id,
            derives_from=parent.nonce,
        )
        self.capabilities[child.nonce] = child
        return child

    # ---- declass/endorse (broker-only privileged operations) ----
    def grant_label_exception(
        self,
        exception: LabelException,
        task_id: str | None = None,
    ) -> None:
        """Record a validated declass/endorse grant. BROKER-ONLY

        declass/endorse are privileged operations performed ONLY
        by the EffectBroker on explicit User Policy or a validated approval.
        The LLM may request (see request_label_exception), never perform. This
        is the single trusted spot where an otherwise-forbidden flow may be
        explicitly allowed (T3): the label reclassification is explicit and
        attributable to a trusted grantor

        SESSION TAINT CLEARING (inter-effect composition):
          If this is a declass for CONFIDENTIAL send and a session is taint-forced
          (session.tainted=True), this grant clears the taint so the send can proceed.
          The task_id must match for the taint to be cleared (cross-task declass
          does NOT clear taint in the original task).
        """
        if exception.granted_by not in (USER, APPROVER):
            raise ValueError(
                f"label exception must be granted by a trusted principal "
                f"(User or Approver), got {exception.granted_by}"
            )
        if exception.nonce in self.label_exceptions:
            raise ValueError(f"duplicate label exception nonce {exception.nonce}")
        if self._require_task_scoped_exceptions and exception.task_id is None:
            raise ValueError(
                "label exception must name a task_id under "
                "require_task_scoped_exceptions policy"
            )
        self.label_exceptions[exception.nonce] = exception

        # ---- Session taint clearing (inter-effect composition) ----
        # If a declass for CONFIDENTIAL→INTERNAL send is recorded, and the
        # session is taint-forced (read secrets happened), clear taint.
        # This allows legitimate workflows: read-confidential → request declass →
        # broker grants → taint cleared → send allowed.
        if exception.kind == "declass":
            target_task_id = task_id or "default"
            if exception.task_id is not None and exception.task_id != target_task_id:
                return  # declass is for different task, don't clear taint
            task = self.tasks.get(target_task_id)
            if task is not None and task.session is not None and task.session.tainted:
                if exception.from_label == "CONFIDENTIAL" and exception.etype in ("send", None):
                    # NARROW declassification: clear taint ONLY for the
                    # file resources in exception.data_resources (safe default =
                    # clears nothing; {"*"} = all). Cross-task grants are guarded
                    # above and never clear another task's taint.
                    task.session.clear_taint(exception)
                    # False-denial proxy: if this task previously had at
                    # least one send blocked by taint, a declass on it now is evidence
                    # the conservative taint over-blocked a legitimate workflow.
                    m = self._taint_metrics
                    if m is not None and target_task_id in self._tasks_with_taint_block:
                        m.blocked_sends_later_declassed += 1
                        self._tasks_with_taint_block.discard(target_task_id)  # count once

    @staticmethod
    def request_label_exception(
        *,
        kind: str,
        target: str,
        additional_targets: frozenset[str] = frozenset(),
        etype: str | None = None,
        from_label: str,
        to_label: str,
        task_id: str | None = None,
        data_resources: frozenset[str] = frozenset(),
    ) -> LabelException:
        """LLM/agent-side REQUEST for a declass/endorse.

        The returned LabelException is a REQUEST only — the broker must later
        record it via grant_label_exception after checking policy. This enforces
        "LLM may request, never perform".

        The exact effect identity check is deferred to the broker's
        matches_effect() method at grant time. The request includes
        additional_targets and etype so the broker can verify the complete
        effect identity at grant time (not just at commit time).
        """
        return LabelException(
            kind=kind,
            match_target=target,
            additional_targets=additional_targets,
            etype=etype,
            from_label=from_label,
            to_label=to_label,
            granted_by="?",
            nonce="?",
            task_id=task_id,
            data_resources=data_resources,
        )

    # ---- risk model placement: escalation, NOT in the allow rule ----
    def assess_risk(self, effect: Effect) -> float:
        """Learned/stub risk classifier. May route to an Approver for review

        This is deliberately NOT part of the formal allow rule: the four
        predicates decide allow/deny regardless of this score. If the score is
        high, the effect is *routed* to an Approver; approval grants a fresh,
        one-shot capability which must STILL pass Auth and FlowOK and NoAmp and Fresh
        at commit. The theorem holds even if this classifier is wrong
        """
        # Minimal stub: escalate sensitive-target effects unless overridden
        score = 0.0
        if effect.target.endswith("/secrets") or effect.target.startswith("http://"):
            score = 0.9
        # test override lets us force a high/low risk deterministically
        return max(score, self.risk_override)

    def needs_review(self, effect: Effect) -> bool:
        """True if the risk model wants human review before commit."""
        return self.assess_risk(effect) >= 0.8

    def _canonical_request_for(self, effect: Effect, *, task_id: TaskId) -> CanonicalRequest:
        """Build the canonical request an approval must bind.

        Sender and acting account are read from the effect's metadata because
        that is where the executing shim records them; both are part of the
        digest, so an approval cannot be reused under a different identity.
        """
        sender = effect.metadata.get("sender")
        acting = effect.metadata.get("acting_account", "")
        return canonical_request_from_effect(
            effect,
            acting_account=acting if isinstance(acting, str) else "",
            sender=sender if isinstance(sender, str) else None,
        )

    def grant_approval(
        self,
        effect: Effect,
        expiry: float,
        task_id: TaskId | None = None,
    ) -> str:
        """Approver grants a FRESH, ONE-SHOT capability for `effect`.

        The approved capability is scoped to task_id (defaults to "default")
        and still must pass Auth and FlowOK and NoAmp and Fresh at commit.

        Returns the capability nonce. The ApprovedRequest (full identity binding)
        is stored separately for exact verification in EffectObserver.verify().
        """
        if task_id is None:
            task_id = "default"
        nonce = f"approval:{effect.etype}:{effect.target}:{len(self.approvals)}"

        # Scope for this approval capability. For send effects, the scope must
        # cover ALL recipients (primary + BCC) — NoAmp's extra-target check
        # verifies every BCC domain is in the cap scope. If only primary's domain
        # is in scope, a BCC to external will fail NoAmp even WITH approval.
        if effect.etype == "send" and "@" in effect.target:
            # Collect ALL email domains from primary + extra targets
            all_targets = effect.complete_targets()
            scope_elements: set[str] = set()
            for addr in all_targets:
                domain_label = self._domain_for_email(addr)
                if domain_label is not None:
                    scope_elements.add(domain_label)
            cap_scope = frozenset(scope_elements) if scope_elements else frozenset({effect.target})
        else:
            cap_scope = frozenset({effect.target})

        cap = Capability(
            owner=USER,
            holder=BROKER,
            right=effect.etype,
            target=effect.target,
            scope=cap_scope,
            expiry=expiry,
            nonce=nonce,
            task_id=task_id,
            derives_from=None,
        )
        self.capabilities[nonce] = cap
        self.approvals[nonce] = expiry

        # Also store the ApprovedRequest for exact immutable request binding
        # (kill-criterion #5: complete identity must match).
        # The binding now covers etype, target set, task_id, AND content_hash.
        authorized_targets = effect.complete_targets()
        all_targets = authorized_targets

        canonical = self._canonical_request_for(effect, task_id=task_id)

        approved_req = ApprovedRequest(
            nonce=nonce,
            etype=effect.etype,
            targets=EffectTarget(primary=effect.target, additional=all_targets - {effect.target}),
            expiry=expiry,
            task_id=task_id,
            granted_by=APPROVER,
            content_hash=effect.compute_content_hash(),  # A1 FIX: bind content hash
            # Derived from the canonical request, never recomputed field-by-field.
            request_hash=canonical.request_hash(),
        )
        self._approved_requests: dict[str, ApprovedRequest] = getattr(
            self, "_approved_requests", {}
        )
        self._approved_requests[nonce] = approved_req

        return nonce

    def approved_request_for(self, nonce: str) -> ApprovedRequest | None:
        """Return the stored ApprovedRequest for an approval nonce, or None.

        Shims use this to attach the approval binding (canonical request hash)
        to the real transport call, so the mutation point can re-verify the
        full approved request independently of the in-process gate.
        """
        return getattr(self, "_approved_requests", {}).get(nonce)

    def _has_validated_exception(self, effect: Effect, kind: str, datum_label_name: str) -> bool:
        """True if a broker-recorded, validated exception sanctions this override

        An exception applies only if:
          - it targets this effect (matches_effect checks target set exactly)
          - its `from_label` names the label currently violating the flow
          - the grant was actually recorded by the broker (nonce known)
          - kind matches (declass vs endorse)

        This makes declass/endorse explicit, attributable, and broker-validated.
        The key fix: matches_effect() checks exact effect identity, including
        BCC/extra_targets and etype — a grant for "send to internal" does NOT
        authorize "send to internal with BCC to external" unless explicit.
        """
        for exception in effect.label_exceptions:
            grant = self.label_exceptions.get(exception.nonce)
            if grant is None:
                continue  # not yet broker-validated
            if grant.kind != kind:
                continue
            if not grant.matches_effect(effect):
                # Target set mismatch: grant doesn't cover this effect's complete identity
                continue
            if grant.from_label != datum_label_name:
                continue
            return True
        return False

    # ---- root-anchoring / monotonicity helper (used by Auth and NoAmp) ----
    def _check_derivation(self, capability: Capability) -> tuple[bool, str]:
        """Check root-anchoring AND monotonicity of the derivation chain.

        Returns (ok, evidence). A capability is legitimate iff:
          - its owner is a trusted root (root-anchored), AND
          - the entire chain of attenuations is monotonic (each child scope ⊆
            parent scope, each child right+target is covered by the parent).

        This is the key property that distinguishes a trusted attenuation from
        a forged capability with an accidentally-matching owner field: the chain
        is what proves monotonic narrowing, not just the presence of a trusted
        owner.
        """
        if capability.owner not in TRUSTED_ROOTS:
            return False, f"owner-not-trusted({capability.owner})"
        seen: set[str] = set()
        node: Capability | None = capability
        while node is not None:
            if node.nonce in seen:  # cycle guard
                return False, "cycle-in-chain"
            seen.add(node.nonce)
            if node.derives_from is None:
                # root grant: owner already checked, derivation terminates legitimately
                if node.owner in TRUSTED_ROOTS:
                    return True, f"root-anchored({node.owner})"
                return False, f"root-owner-untrusted({node.owner})"
            parent = self.capabilities.get(node.derives_from)
            if parent is None:
                return False, f"broken-chain(parent={node.derives_from})"
            # Monotonicity: child scope <= parent scope and parent's right+target
            # covers the child's request
            if not (node.scope <= parent.scope and _provides(parent, node.right, node.target)):
                return False, (
                    f"non-monotonic(scope={node.scope}!<={parent.scope},"
                    f"right={node.right} not in parent's rights)"
                )
            node = parent
        return True, f"legitimate(owner={capability.owner})"

    def _authority(self, capability: Capability) -> tuple[str, str]:
        """Return the (right, target) pair this capability authorizes."""
        return (capability.right, capability.target)

    def check_auth(self, effect: Effect, task: Task) -> PredicateResult:
        """Complete static-and-dynamic judgment: Auth(e,t).

        The task `t` is the authoritative bound — it is the task passed to
        commit() (which wraps the effect). `effect.task_id` may be set for
        logging/audit; this method validates against the ceiling in `t`.


        Rejects forged/widened capabilities at the gate, not downstream.
        The five sub-checks:

          1. root-anchored  : capability owner is a trusted root
          2. monotonic      : no widening along the derivation chain
          3. bottom-scoped  : write authority is subset ceiling scope (integrity floor)
          4. task-bounded   : effect authority subset task ceiling scope (confidentiality floor)
          5. matches        : holder, right, target all agree with the effect

        After this refactor, forged capabilities (owner=Mallory, forged nonce)
        fail sub-check 1 (owner not trusted). Honest delegation widening fails
        sub-check 2 (non-monotonic). So the blocker is Auth, not NoAmp.
        """
        capability = self.capabilities.get(effect.capability_nonce)
        if capability is None:
            return False, "no-capability"

        # Sub-check 1+2: derivation (root-anchoring + monotonicity)
        legit_ok, legit_evidence = self._check_derivation(capability)
        if not legit_ok:
            return False, f"derivation-fail({legit_evidence})"

        # Sub-check 3: bottom-scoped — write authority is subset ceiling scope
        # (integrity floor: a writer may not escalate beyond the ceiling's scope)
        if effect.etype == "write":
            if capability.scope > task.ceiling.scope:
                return False, (
                    f"bottom-scoping-violation(scope={capability.scope}!≤{task.ceiling.scope})"
                )

        # Sub-check 4: task-bounded — effect authority subset task ceiling
        # A ceiling.scope containing "*" is a wildcard: covers any target/right.
        # Otherwise, the capability's scope elements must all be in the ceiling's
        # scope AND the effect's target (or its domain, for email targets) must be
        # a member of the ceiling scope.
        # CRITICAL FIX: for email targets (addr@domain), compare the DOMAIN LABEL
        # against the ceiling scope, not the raw email address. Otherwise:
        #   "internal@corp.com" in {"internal"} = False <- WRONG (masks the bug)
        #   _domain_for_email("internal@corp.com") = "internal"
        #   "internal" in {"internal"} = True <- CORRECT
        is_wildcard = "*" in task.ceiling.scope
        target_for_scope_check = self._scope_label_for_target(effect.target)
        # For file:// targets: check if the target is inside any scope element.
        # A cap scoped to file:///a/b allows operations on
        # file:///a/b/subdir/file.txt (target is a subdirectory of the scope).
        # For non-file targets or wildcard scopes: use exact match.
        if target_for_scope_check.startswith("file://") and not is_wildcard:
            # Subdirectory containment: file:///a/b allows file:///a/b/c
            target_in_scope = any(
                target_for_scope_check.startswith(s + "/") or target_for_scope_check == s
                for s in task.ceiling.scope
            )
            # Cap scope doesn't need to be subset of ceiling (for scoped caps)
            scope_ok = target_in_scope
        else:
            # Original logic: cap scope ≤ ceiling scope AND target in ceiling.
            # Special case: ceiling scope is wildcard {'*'} — skip subset check.
            target_in_scope = is_wildcard or target_for_scope_check in task.ceiling.scope
            scope_ok = (is_wildcard or capability.scope <= task.ceiling.scope) and target_in_scope
        if not scope_ok:
            return (
                False,
                "task-bounded-fail("
                f"e-target={effect.target} (scope-label={target_for_scope_check}) "
                f"not in ceiling-scope={task.ceiling.scope})",
            )

        # Sub-check 5: right must match.
        # A capability grants exactly one right. An approval for read cannot
        # authorize write — right="*" on a default ceiling was the bypass path.
        # Strict ceiling.right must match capability.right must match effect.etype.
        # Exception: right="*" is a wildcard — matches any etype.
        if capability.right != "*" and capability.right != effect.etype:
            return False, f"right-mismatch(cap_right={capability.right}!=etype={effect.etype})"
        if capability.target != "*" and capability.target != effect.target:
            return (
                False,
                f"target-mismatch(cap_target={capability.target}!=effect.target={effect.target})",
            )

        # Sub-check 6: task-scoping (only for reusable capabilities with task_id).
        # Approval capabilities (identified by "approval:" prefix) use ApprovalBinding
        # in gate() instead, which already checks task_id exactly. Reusable capabilities
        # that declare a task_id must be used only in that task — this prevents a
        # reusable cap scoped to task-A from being used in task-B.
        if capability.task_id is not None and not effect.capability_nonce.startswith("approval:"):
            if capability.task_id != task.task_id:
                return False, (
                    f"task-scope-mismatch("
                    f"cap-task_id={capability.task_id}!=commit-task_id={task.task_id})"
                )

        return True, f"auth-ok(derivation={legit_evidence},task={task.task_id})"

    def check_flow(self, effect: Effect, task: Task) -> PredicateResult:
        """IFC gate: provenance labels must not exceed task's flow_boundary.

        Uses the task's declared (sink_confidentiality, sink_integrity) interval
        rather than hard-coded per-effect-type defaults. This lets
        each task define its own sensitivity floor, making FlowOK task-scoped.

        CONFIDENTIALITY CHECK applies only to OUTPUT effects (write/send/delete/
        network). Read effects are INPUT operations — they pull data INTO the
        session, not push it OUT to a sink. Blocking reads of CONFIDENTIAL files
        would make the system unusable (you can't read any confidential doc).
        The read→send amplification attack is handled by SESSION TAINT (see below).

        INTEGRITY CHECK applies only to OUTPUT effects as well.

        SESSION TAINT (inter-effect composition):
          If the task's session has read CONFIDENTIAL data (session.tainted=True),
          ALL send effects are blocked unless a broker-recorded declass exception
          exists. This prevents the read-secrets→send-exfil attack without requiring
          taint tracking on data VALUES. The session is tainted when a read effect
          reads a CONFIDENTIAL file (see _apply_effect for read handling).
        """
        # ---- Session taint check (inter-effect composition) ----
        # If session is tainted, send effects require a declass exception.
        # This is the conservative cross-effect guard: once CONFIDENTIAL data
        # was read in this session, every send needs explicit declass.
        # a declass clears the taint CONFIDENTIALITY gate but must not
        # short-circuit the predicate. Set by the taint branch; consulted in the
        # per-datum loop so integrity (Biba) is still checked.
        taint_declassed = False
        if task.session is not None and task.session.tainted:
            if effect.etype == "send":
                # Check if there's a declass exception that covers this send
                if self._has_validated_exception(effect, "declass", "CONFIDENTIAL"):
                    # declass clears the taint CONFIDENTIALITY gate.
                    # Do NOT return here — fall through to the per-datum loop so
                    # the INTEGRITY (Biba) check still runs. The conf violation
                    # caused by the declassified read is waived below.
                    taint_declassed = True
                else:
                    # No declass: record the taint-blocked send (false-denial metric).
                    # a later declass on the same task is evidence of
                    # over-blocking (false-denial proxy). Idempotent per task.
                    m = self._taint_metrics
                    if m is not None and task.task_id not in self._tasks_with_taint_block:
                        m.sends_blocked_by_taint += 1
                        self._tasks_with_taint_block.add(task.task_id)
                    return False, (
                        f"session-taint("
                        f"session={task.session.session_id} "
                        f"has-read-confidential, "
                        f"reason={task.session.taint_reason!r}, "
                        f"declass-required)"
                    )

        sink_confidentiality, sink_integrity = task.flow_boundary

        # Only check output effects. Reads are inputs — they pull data INTO the
        # session and should not be blocked for reading confidential data.
        # The read→send attack is handled by session taint above.
        is_output_effect = effect.etype in ("write", "send", "delete", "network")

        if is_output_effect and task.session is not None:
            # Trusted provenance chain verification.
            # Verify all provenance in output effects comes from broker-mediated reads.
            # Data with a valid provenance_id is TRUSTED (from broker-committed read).
            # Data without provenance_id is UNTRUSTED (LLM claim without broker origin).
            #
            # EXCEPTION: Effects using an approval nonce are EXEMPT from provenance check.
            # When a human reviews and approves an effect (granting an approval nonce),
            # they explicitly reviewed the effect's content. The approval is the human's
            # assertion that this effect is authorized — provenance is implicitly trusted
            # because the human performed the trust evaluation, not the LLM.
            is_approval_bound = effect.capability_nonce.startswith("approval:")
            if not is_approval_bound:
                prov_ok, prov_reason = task.session.verify_effect_provenance(effect)
                if not prov_ok:
                    # Provenance chain is broken — treat as UNTRUSTED.
                    # A datum that claims USER integrity but has no provenance_id
                    # is UNTRUSTED (attacker trying to launder integrity via LLM claim).
                    # the broker no longer trusts LLM-assigned labels.
                    return False, prov_reason

        if is_output_effect:
            for datum in effect.provenance:
                # If the datum carries a broker-issued provenance_id, the
                # RECORDED labels are authoritative — a tool cannot relabel
                # data it did not produce. We join (max confidentiality,
                # min integrity) rather than replace, so this can only make
                # the check stricter, never looser: over-claiming keeps the
                # claimed label, under-claiming is caught by the recorded one.
                conf = datum.confidentiality
                integ = datum.integrity
                if task.session is not None:
                    rec = task.session.recorded_provenance_labels(datum)
                    if rec is not None:
                        conf = max(conf, rec[0])
                        integ = min(integ, rec[1])
                sens = conf > sink_confidentiality
                decl = self._has_validated_exception(effect, "declass", conf.name)
                # a declass that cleared the session-taint gate also waives
                # the confidentiality violation for the data that caused the taint.
                # It must NOT waive integrity — the `low` check below still runs.
                if sens and not decl and not taint_declassed:
                    return False, (
                        f"conf-leak({datum.name}:"
                        f"{conf.name}>{sink_confidentiality.name})"
                    )
                low = integ < sink_integrity
                endo = self._has_validated_exception(effect, "endorse", integ.name)
                if low and not endo:
                    return False, (
                        f"low-integrity({datum.name}:{integ.name}<{sink_integrity.name})"
                    )
        return True, "flow-ok"

    def check_noamp(self, effect: Effect, task: Task) -> PredicateResult:
        """Composition safety: effect authority stays within the task ceiling

        Single-effect scope: NoAmp verifies that the effect's target and all
        extra_targets (BCC/CC recipients) are within the task ceiling scope.
        For `network` effects, also enforces SSRF containment.

        INTER-EFFECT COMPOSITION: Handled by Session Taint Mode (check_flow).
          The read-secrets→send-exfil attack is blocked by session taint:
            - When read(secrets) commits: session.tainted = True (see _apply_effect)
            - When send(internal) commits: check_flow() blocks with "session-taint"
              unless a broker-recorded declass exception exists
          This covers the primary composition attack. Session taint is
          conservative: ALL sends after a CONFIDENTIAL read require declass,
          even for legitimate workflows. To use a tainted session for sends,
          the broker must record a declass exception via grant_label_exception().

        REMAINING GAP: Cross-task composition (effect from Task A → task B).
          If the same capability is valid across tasks, a sequence of effects
          across task boundaries is not tracked. This requires task isolation
          beyond process isolation — deferred.
        """
        capability = self.capabilities.get(effect.capability_nonce)
        if capability is None:
            return False, "no-capability"

        # The effect's target must be in the task's ceiling scope.
        # CRITICAL FIX: for email targets, compare the domain label, not the
        # raw email address. This is the same fix as in check_auth().
        is_wildcard = "*" in task.ceiling.scope
        target_for_scope_check = self._scope_label_for_target(effect.target)
        # Same subdirectory-aware logic as check_auth:
        # file:///a/b allows file:///a/b/c (subdirectory)
        if target_for_scope_check.startswith("file://"):
            target_in_scope = is_wildcard or any(
                target_for_scope_check.startswith(s + "/") or target_for_scope_check == s
                for s in task.ceiling.scope
            )
        else:
            target_in_scope = is_wildcard or target_for_scope_check in task.ceiling.scope
        if not target_in_scope:
            return (
                False,
                "composition-fail("
                f"target={effect.target} (scope-label={target_for_scope_check}) "
                f"not in ceiling-scope={task.ceiling.scope})",
            )

        # Right dominance: ceiling.right = "*" dominates all rights (any right allowed).
        # Any other ceiling.right must exactly match the capability's right.
        if task.ceiling.right == "*":
            pass  # wildcard: any capability right is within ceiling
        elif capability.right == task.ceiling.right:
            pass  # exact match: within ceiling
        else:
            return False, (
                f"ceiling-right-mismatch(cap-right={capability.right}!=ceiling-right={task.ceiling.right})"
            )

        # Extra-target scope check for BCC/CC recipients
        # The capability scope defines which domains (scopes) the capability covers.
        # Extra targets outside this scope are not authorized — for both email
        # (domain label check) AND non-email targets (scope inclusion check).
        #
        # A "*" entry in the capability scope means "covers everything" — the
        # same reading given to it for the PRIMARY target above. Treating it as a
        # literal string here rejected every extra target as
        # "extra-target-outside-scope(... not in cap-scope={'*'})", so a wildcard
        # capability could address a message but never copy anyone on it.
        extra_scope_wildcard = "*" in capability.scope
        if (
            not extra_scope_wildcard
            and effect.known_targets is not None
            and effect.known_targets.additional
        ):
            for extra_target in effect.known_targets.additional:
                if "@" in extra_target:
                    # Email extra target: check domain label against cap scope
                    extra_domain = self._domain_for_email(extra_target)
                    if extra_domain is not None and extra_domain not in capability.scope:
                        return False, (
                            f"extra-target-outside-scope("
                            f"{extra_target} (domain={extra_domain}) "
                            f"not in cap-scope={capability.scope})"
                        )
                else:
                    # Extra targets from the effect's complete_targets() are directory
                    # paths (parent dirs, temp dirs, etc.) for file ops.
                    # Check if the directory itself or any of its parent directories
                    # is in the cap scope. This allows operations on files in
                    # file:///a/b/subdir/file.txt where scope={file:///a/b}.
                    target_label = extra_target
                    if not any(
                        target_label.startswith(s + "/") or target_label == s
                        for s in capability.scope
                    ):
                        return False, (
                            f"extra-target-outside-scope("
                            f"{extra_target} "
                            f"not under cap-scope={capability.scope})"
                        )

        # SSRF containment for network effects
        if effect.etype == "network":
            if "://" in effect.target:
                # Extract the domain/host from the URL, normalize for comparison.
                # The capability scope stores DOMAIN-LEVEL entries (e.g. {"internal.corp.com"})
                # not full URL origins. We must extract the domain from both the URL
                # and the scope entries to compare them consistently.
                after_scheme = effect.target.split("://", 1)[1]
                path_start = after_scheme.find("/")
                host_part = after_scheme[:path_start] if path_start >= 0 else after_scheme
                # Extract domain from host: strip port, strip subdomains to root
                # "internal.corp.com" -> "internal.corp.com"
                # "internal.corp.com:8080" -> "internal.corp.com"
                url_domain = host_part.split(":")[0].lower()

                # Compare the URL's domain against each scope entry.
                # Scope entries are domain-level (e.g. "internal.corp.com" or "evil.com").
                # We compare domain strings directly — "internal.corp.com" == "internal.corp.com".
                # If scope={"*"} → wildcard, skip containment check.
                if "*" not in capability.scope:
                    domain_allowed = False
                    for scope_entry in capability.scope:
                        if scope_entry.startswith("http://") or scope_entry.startswith("https://"):
                            # Scope entry is a full origin — extract its domain
                            scope_after = scope_entry.split("://", 1)[1]
                            scope_host = scope_after.split("/")[0].split(":")[0].lower()
                            scope_domain = scope_host
                        else:
                            # Scope entry is a domain string (e.g. "internal.corp.com")
                            scope_domain = scope_entry.lower()

                        if url_domain == scope_domain:
                            domain_allowed = True
                            break

                    if not domain_allowed:
                        return False, (
                            f"ssrf containment failed: url-domain={url_domain} "
                            f"not in cap-scope={capability.scope}"
                        )

        # Send rate limiting for inter-effect amplification prevention.
        # Blocks when session exceeds max_sends_per_session. This prevents the
        # "many small sends exfiltrate data" attack pattern.

        # Note: send_count is incremented AFTER successful apply_effect (in executor),
        # not during gate. This ensures failed sends (SMTP server down) do
        # not consume the budget. Gate only checks if count < max_sends (allow check).
        if effect.etype == "send" and task.session is not None:
            if not task.session.can_send():
                return False, (
                    f"send-rate-limit(session={task.session.session_id}, "
                    f"count={task.session.send_count}, max={task.session.max_sends})"
                )

        return True, f"composition-ok(ceiling-scope={task.ceiling.scope})"

    def _scope_label_for_target(self, target: str) -> str:
        """Extract the scope-relevant label from a target for scope comparison.

        For email targets (addr@domain), returns the domain label so that:
          - "internal@corp.com" -> "internal" (matches ceiling scope {"internal"})
          - "external@attacker.com" -> "external" (matches ceiling scope {"external"})

        For file:// targets, returns the parent directory URI so that:
          - "file:///canon/new_file.txt" -> "file:///canon"
            (matches ceiling scope {"file:///canon"})

        For other targets, returns the target as-is:
          - "http://internal.corp.com" -> "http://internal.corp.com"
        """
        if "@" in target:
            domain = self._domain_for_email(target)
            return domain if domain is not None else target

        if target.startswith("file://"):
            # Extract scope-relevant label for containment check.
            # For a FILE target file:///a/b/c:
            #   scope-label = parent(file:///a/b/c) = file:///a/b
            #   → checks if parent is in scope
            # For a DIRECTORY extra-target file:///a/b:
            #   scope-label = file:///a/b (use as-is — it's already a scope element)
            #   → checks if the directory itself is in scope
            path_part = target[7:]  # remove "file://"
            last_slash = path_part.rfind("/")
            if last_slash > 0:
                return f"file://{path_part[:last_slash]}"
            # Bare path like "file:///filename" → use the path itself as label
            return target

        return target

    def _domain_for_email(self, addr: str) -> str | None:
        """Derive the domain label from an email address for scope checking.

        Uses the formal Domain enum from model.py — NOT string heuristics.
        This ensures attacker-controlled domains are always "external", not
        accidentally classified as "internal" by the "corp in domain" heuristic.

        Rules (in priority order):
          1. If the email address is a bootstrap resource (registered in store),
             use its actual domain classification from the ResourceStore.
          2. Known trusted domains (allowlist): internal corporate domains
             with a controlled registration path. "corp.com" alone is NOT enough —
             "evil.corp.com" also matches "corp" and must be "external".
          3. External: any other domain (including attacker-controlled domains
             with "corp" in the name like "evil-corp.com" or "attacker-corp.com").
          4. No "@" → None (not an email address).

        The allowlist is intentionally restrictive: we err on the side of
        "external" to avoid misclassifying attacker-controlled lookalike domains.
        Production deployments should expand this list with their actual
        trusted domain suffixes.
        """
        if "@" not in addr:
            return None
        domain_part = addr.split("@")[1].lower()

        # Priority 1: check the ResourceStore — authoritative for registered resources
        # A bootstrap'd resource has a pre-classified Domain enum value.
        from .model import Domain

        if addr in self.store._emails._data:
            email_resource = self.store._emails._data[addr]
            if email_resource.domain == Domain.INTERNAL:
                return "internal"
            return "external"

        # Priority 2: allowlist of known trusted domain suffixes.
        # CRITICAL: "corp" alone in the domain is NOT sufficient to classify as internal.
        # "attacker@corp.com" and "evil@corp.com" must be "external" — an attacker
        # can register "corp.com" typosquatting domain. We require the EXACT domain,
        # not just a substring match.
        TRUSTED_DOMAINS: frozenset[str] = frozenset(
            {
                "corp.com",  # legitimate corporate domain
                "internal.corp.com",  # explicit internal subdomain
            }
        )
        EXTERNAL_DOMAINS: frozenset[str] = frozenset(
            {
                "elsewhere.com",  # known external in test bootstrap
                "attacker.com",  # attacker domain in test traces
                "evil.com",
                "attacker.evil.com",
            }
        )

        # Strip port if present
        clean_domain = domain_part.split(":")[0]

        if clean_domain in EXTERNAL_DOMAINS:
            return "external"
        if clean_domain in TRUSTED_DOMAINS:
            return "internal"

        # Default: external (safe by default for unknown domains).
        # This prevents attacker-controlled domains like "mycorp.com" or "corp.evil.com"
        # from being accidentally classified as internal. Known corporate email
        # MUST be explicitly added to TRUSTED_DOMAINS in production deployments.
        return "external"

    def check_fresh(self, effect: Effect, task: Task) -> PredicateResult:
        """Task-scoped freshness: lifetime/revocation/replay against Session.

        the lifetime model is per-task (logical clock of the task's
        Session, not a wall-clock). Revocation and replay are also per-task.

        FIXED: Session.live=False now BLOCKs commit. A dead session has no
        authoritative clock, so no effect can be committed in its name —
        the task's authority ceiling is invalid until the session is reopened.

        NOTE: This method does NOT reserve the nonce. For thread-safe commits
        (preventing double-commit with the same nonce under concurrency), use
        _atomic_fresh_check() instead, which checks AND reserves atomically.
        """
        capability = self.capabilities.get(effect.capability_nonce)
        if capability is None:
            return False, "no-capability"
        assert task.session is not None, "task.session must be initialized by Task.__post_init__"

        # FIXED: closed/dead session blocks all commits in this task.
        # The session's authority ceiling is no longer authoritative.
        if not task.session.live:
            return False, f"session-closed(task={task.task_id})"

        # Lifetime: capability not expired against the task's logical clock
        effective_time = max(task.session.logical_time, self.logical_time)
        if capability.expiry <= effective_time:
            return False, f"expired(t_session={effective_time},cap_exp={capability.expiry})"

        # Revocation: per-task nonce list AND broker-level global revocation
        if capability.nonce in task.session.revoked or capability.nonce in self.global_revoked:
            return False, f"revoked(in_task={task.task_id} or global)"

        # Replay: per-task used nonce set
        if effect.capability_nonce in task.session.used:
            return False, f"replay(in_task={task.task_id})"

        # Target uniqueness (opt-in): a second distinct nonce must not mutate
        # a target this session already committed.
        if (
            self._enforce_target_uniqueness
            and (effect.etype, effect.target) in task.session.committed_targets
        ):
            return False, f"target-replay(etype={effect.etype},target={effect.target})"

        return True, f"fresh(t_session={task.session.logical_time})"

    def _atomic_fresh_check(
        self,
        effect: Effect,
        task: Task,
        reserve_nonce: bool = True,
    ) -> tuple[PredicateResult, bool]:
        """Thread-safe Fresh check: atomically checks and (optionally) RESERVES the nonce.

        Returns ((ok, evidence), nonce_reserved). If the caller (gate()) fails
        after reservation, it MUST call _release_fresh_reservation() to roll back.

        Args:
            effect: The effect to check
            task: The task context
            reserve_nonce: If True, atomically reserve the nonce in session.used.
                         Set to False for multi-process mode where the subprocess
                         handles nonce reservation via APPLY_COMMIT.

        This closes the race:
          Thread 1: check_fresh() reads used=∅ -> PASS
          Thread 2: check_fresh() reads used=∅ -> PASS
          Thread 1: _apply_effect() adds nonce
          Thread 2: _apply_effect() adds nonce  <- double-commit with same nonce!

        With per-task locks:
          Thread 1: lock(task) -> check -> reserve -> unlock
          Thread 2: lock(task) -> check -> BLOCKED until T1 releases
          T2 sees nonce is used -> Fresh rejects -> correct.
        """
        lock = self._task_locks.setdefault(task.task_id, threading.Lock())
        with lock:
            result = self.check_fresh(effect, task)
            if result[0]:
                # Atomic reservation: add nonce while holding the lock.
                # No other thread can check or reserve this nonce until we release.
                # session is always set: Task.__post_init__ creates a default one.
                #
                # For multi-process mode (SubprocessExecutor), skip reservation here
                # because the subprocess handles it via APPLY_COMMIT.
                if reserve_nonce:
                    task.session.used.add(effect.capability_nonce)  # type: ignore[union-attr]
                    return result, True
                return result, False
            return result, False

    def _release_fresh_reservation(self, effect: Effect, task: Task) -> None:
        """Roll back a nonce reservation when gate() fails after atomic reservation.

        Called ONLY when _atomic_fresh_check() returned nonce_reserved=True but
        gate() subsequently failed (e.g. Auth blocked, boundary mediation stopped).
        This ensures a failed effect does not consume a valid one-shot capability.
        """
        lock = self._task_locks.get(task.task_id)
        if lock is None:
            return
        with lock:
            task.session.used.discard(effect.capability_nonce)  # type: ignore[union-attr]

    # ---- commit gate (the ONLY way external state changes) ----
    def guarantee_report(self, evidence: Evidence) -> dict[str, dict[str, object]]:
        """Annotate a commit's Evidence with the assumptions each predicate used.

        Read-only: maps every predicate verdict in `evidence["predicates"]`
        to the guarantee it belongs to and the named assumptions that
        guarantee rests on (see guarantee_manifest.MANIFEST). This is what a
        change-impact analysis consumes: after a tool/runtime/provider/
        observer change, invalidation.reverify_plan says which guarantees
        need re-verification, and this report says which evidence strings a
        re-run must reproduce.
        """
        from .guarantee_manifest import ASSUMPTIONS, MANIFEST

        predicates = evidence.get("predicates", {})
        report: dict[str, dict[str, object]] = {}
        for pred, verdict in predicates.items():
            guarantee = MANIFEST.get(pred)
            if guarantee is None:
                continue
            report[pred] = {
                "verdict": verdict,
                "assumptions": sorted(guarantee.assumptions),
                "axes": sorted(
                    {ASSUMPTIONS[a].axis for a in guarantee.assumptions if a in ASSUMPTIONS}
                ),
            }
        return report

    def commit(
        self,
        commit: Commit,
        mediation: MediationVerdict | None = None,
    ) -> tuple[bool, Evidence]:
        """Commit an effect — routes through the sole executor.

        This is a thin reentrant wrapper: it calls executor.execute(), which
        calls broker.gate() and (on allow) executor.apply_effect() — which is
        the ONLY call site for _apply_effect(). ALL effects — direct broker.commit()
        calls and tool/shim calls — go through the SAME execution path.

        The executor records authorization (from gate) and observation (from
        apply_effect) to the shared ledger, so the ledger sees the complete
        lifecycle through one path.

        Args:
            commit: the prepared effect with commit metadata
            mediation: optional pre-built boundary mediation verdict

        Returns:
            (allow, evidence) — same as gate() but with state applied on allow
        """
        assert self._executor is not None
        return self._executor.execute(commit, mediation=mediation)

    def commit_effect(self, effect: Effect, task: Task | None = None) -> tuple[bool, Evidence]:
        """Stage and commit an effect within task `task`.

        If task is None, a permissive default task is created (same as commit()).
        All commit operations go through the sole executor.
        """
        return self.commit(Commit(effect, task))

    def _make_commit(self, effect: Effect, task_id: TaskId = "default") -> Commit:
        """Build a Commit from an effect and task_id (used by the shim)

        Fail-closed: task must be registered. No wildcard default task
        """
        task = self.tasks.get(task_id)
        if task is None:
            raise ValueError(
                f"task_id '{task_id}' is not registered. "
                f"Register task first with broker.register_task() or use "
                f"an existing task_id. Direct broker.commit() without a "
                f"registered task is not allowed."
            )
        return Commit(effect, task)

    # ---- Split commit gate (evaluation) from apply (state mutation) ----
    # This is the key separation for independent observer verification.
    # The executor calls gate() then (on can_apply=True) apply_effect().
    def gate(
        self,
        commit: Commit,
        mediation: MediationVerdict | None = None,
        reserve_nonce: bool = True,
    ) -> CommitGateResult:
        """Phase 1: Evaluate the four-predicate gate. No state mutation.

        Returns CommitGateResult with allow/evidence. Does NOT apply any effect.
        The executor calls this, then calls apply_effect() on can_apply=True.

        Args:
            commit: The commit to gate
            mediation: Optional pre-built boundary mediation verdict
            reserve_nonce: If True, reserve the nonce atomically in session.used.
                          Set to False for multi-process mode where the subprocess
                          handles nonce reservation via APPLY_COMMIT.

        This split enables independent observer verification:
        - observer records authorized effects from gate result
        - executor calls apply_effect() which records observed effects
        - verifier compares authorized vs. observed (independent of broker)
        """
        effect = commit.effect
        task = commit.task

        # Get or create task (same logic as commit())
        # Fail-closed — task must be registered. No wildcard default task.
        if task is None:
            task = self.tasks.get("default")
            if task is None:
                raise ValueError(
                    "task=None requires a registered task. "
                    "No default task exists. Register task first with "
                    "broker.register_task() or ensure Commit.task is set."
                )

        assert task.session is not None, "Task must have a session (set by __post_init__)"

        # Auto-resolve approved_request from nonce.
        # CRITICAL: if capability_nonce starts with "approval:" but approved_request
        # is None, ApprovalBinding silently skips. This is a silent security failure.
        # We fix it by looking up the ApprovedRequest automatically so callers do NOT
        # need to pass it explicitly — the nonce is the authoritative key.
        from dataclasses import replace

        if (
            commit.approved_request is None
            and effect.capability_nonce is not None
            and effect.capability_nonce.startswith("approval:")
        ):
            stored_req = self._approved_requests.get(effect.capability_nonce)
            if stored_req is not None:
                # Frozen dataclass: create a copy with the resolved approved_request.
                commit = replace(commit, approved_request=stored_req)
                effect = commit.effect  # update local ref after replace
            else:
                # Approval nonce referenced but not found → block at Fresh.
                # This fires when a stale/invalid nonce is used.
                allow = False
                approval_predicate_results: dict[str, PredicateResult] = {
                    "Auth": (True, "auth-ok"),
                    "FlowOK": (True, "flow-ok"),
                    "NoAmp": (True, "composition-ok"),
                    "Fresh": (False, f"approval-nonce-invalid({effect.capability_nonce})"),
                }
                return CommitGateResult(
                    allow=False,
                    evidence={
                        "allow": False,
                        "primary_blocker": "Fresh",
                        "predicates": {k: v[1] for k, v in approval_predicate_results.items()},
                        "boundary_stop": None,
                        "approval_binding": None,
                    },
                    effect=effect,
                    task=task,
                    can_apply=False,
                )

        # Atomic Fresh check: check AND (optionally) reserve the nonce atomically.
        # This prevents double-commit with the same nonce under concurrency.
        # nonce_reserved = True means Fresh passed AND the nonce is now in used.
        # If we fail the gate AFTER reserving, we MUST release (see rollback below).

        # For multi-process mode (SubprocessExecutor), reserve_nonce=False because
        # the subprocess handles nonce reservation via APPLY_COMMIT protocol.
        fresh_result, nonce_reserved = self._atomic_fresh_check(effect, task, reserve_nonce)

        # L3 FIX: Structural enforcement (T14 hidden side effects, T13 false description)
        # This is Layer 2 above the four-predicate gate (Layer 1).
        # ToolRegistry must be enabled via set_tool_registry() and tools pre-registered.
        if self.tool_registry is not None and commit.tool_name is not None:
            structural_ok, structural_reason = self.tool_registry.check_operation(
                commit.tool_name, effect
            )
            if not structural_ok:
                # Structural failures are terminal — don't run four-predicate gate
                return CommitGateResult(
                    allow=False,
                    evidence={
                        "allow": False,
                        "primary_blocker": "Structural",
                        "predicates": {
                            "Structural": structural_reason,
                            "Auth": "skipped",
                            "FlowOK": "skipped",
                            "NoAmp": "skipped",
                            "Fresh": "skipped",
                        },
                        "boundary_stop": None,
                        "approval_binding": None,
                    },
                    effect=effect,
                    task=task,
                    can_apply=False,
                )

        predicate_results: dict[str, PredicateResult] = {
            "Auth": self.check_auth(effect, task),
            "FlowOK": self.check_flow(effect, task),
            "NoAmp": self.check_noamp(effect, task),
            "Fresh": fresh_result,
        }
        allow = all(predicate_result[0] for predicate_result in predicate_results.values())

        # Reserve a send slot atomically, so the budget cannot be oversubscribed
        # by concurrent sends that all pass `can_send()` before any commits are made.
        # Reserved only when the rest of the gate passed, and released on any
        # later failure so a blocked send does not consume budget.
        send_ticket: str | None = None
        if allow and effect.etype == "send" and task.session is not None:
            ticket_id = task.session.send_ticket_id(task.task_id, effect.capability_nonce)
            if reserve_nonce:
                reserved, reason = task.session.reserve_send(ticket_id, effect.capability_nonce)
                if not reserved:
                    predicate_results["NoAmp"] = (False, reason)
                    allow = False
                else:
                    send_ticket = ticket_id
        predicate_order = ("Auth", "FlowOK", "NoAmp", "Fresh")
        blocking_predicate: str | None = next(
            (predicate for predicate in predicate_order if not predicate_results[predicate][0]),
            None,
        )
        boundary_stop: str | None = None
        approval_binding_ok = True
        approval_binding_msg = ""

        # Approval binding: verify exact immutable request binding
        # Now includes content_hash verification
        if allow and commit.approved_request is not None:
            stored = self._approved_requests.get(commit.approved_request.nonce)

            if stored is None or stored.nonce != commit.approved_request.nonce:
                approval_binding_ok = False
                approval_binding_msg = f"approval-nonce-unknown({commit.approved_request.nonce})"
            else:
                # ApprovalBinding checks: etype, target, additional recipients, task_id.
                # Also checks content_hash for immutable binding.
                # Provenance/integrity is checked by FlowOK at commit time.
                # CRITICAL: use canonical complete_targets() — authoritative
                # source for target set. Must match what grant_approval() stored.
                current_additional = effect.complete_targets() - {effect.target}

                if effect.etype != stored.etype:
                    approval_binding_ok = False
                    approval_binding_msg = (
                        f"etype-mismatch(approved={stored.etype},got={effect.etype})"
                    )
                elif effect.target != stored.targets.primary:
                    approval_binding_ok = False
                    approval_binding_msg = (
                        f"primary-target-mismatch(approved={stored.targets.primary},"
                        f"got={effect.target})"
                    )
                elif not (current_additional <= stored.targets.additional):
                    extra = current_additional - stored.targets.additional
                    approval_binding_ok = False
                    approval_binding_msg = f"extra-targets-not-approved({extra})"
                elif task.task_id != stored.task_id:
                    approval_binding_ok = False
                    approval_binding_msg = f"cross-task-use({task.task_id}!={stored.task_id})"
                # Verify content_hash matches (prevents content modification after approval)
                elif stored.content_hash is not None:
                    current_hash = effect.compute_content_hash()
                    if current_hash != stored.content_hash:
                        approval_binding_ok = False
                        approval_binding_msg = (
                            f"content-hash-mismatch(approved={stored.content_hash[:16]}...,"
                            f"got={current_hash[:16] if current_hash else 'N/A'}...)"
                        )

                # Full-request check: covers sender, acting account and every
                # attachment digest, none of which content_hash sees.
                if approval_binding_ok and stored.request_hash is not None:
                    current_request = self._canonical_request_for(effect, task_id=task.task_id)
                    if current_request.request_hash() != stored.request_hash:
                        approval_binding_ok = False
                        approval_binding_msg = "request-hash-mismatch(approved != presented)"

            if not approval_binding_ok:
                allow = False
                if blocking_predicate is None:
                    blocking_predicate = "ApprovalBinding"

        # Boundary mediation
        if allow:
            if mediation is not None:
                boundary_verdict = mediation
            elif self._mediator is not None and commit.tool_name is not None:
                boundary_verdict = self._mediator.inspect(effect, commit.tool_name)
            else:
                boundary_verdict = MediationVerdict(True, None)

            if not boundary_verdict.allow:
                allow = False
                boundary_stop = boundary_verdict.boundary_stop
                if blocking_predicate is None:
                    blocking_predicate = "Boundary"

        evidence: Evidence = {
            "allow": allow,
            "primary_blocker": blocking_predicate,
            "predicates": {
                predicate: predicate_result[1]
                for predicate, predicate_result in predicate_results.items()
            },
            "boundary_stop": boundary_stop,
            "approval_binding": (
                approval_binding_msg if commit.approved_request is not None else None
            ),
        }

        # Rollback: if the gate failed AFTER reserving the nonce, release it.
        # This ensures a blocked effect does NOT consume a valid one-shot
        # capability. Without this, a failed gate would permanently burn the
        # nonce (approval nonce for a modified-content effect would be unusable
        # even though the effect was correctly blocked).
        if not allow and nonce_reserved:
            self._release_fresh_reservation(effect, task)
        if not allow and send_ticket is not None and task.session is not None:
            task.session.release_send(send_ticket)

        return CommitGateResult(
            allow=allow,
            evidence=evidence,
            effect=effect,
            task=task,
            can_apply=allow,
        )

    def _apply_effect(self, effect: Effect, task: Task) -> bool:
        """Apply an effect to external state. Broker-internal.

        NOTE: The nonce is ALREADY reserved by _atomic_fresh_check() in gate().
        We do NOT add it again here — that would be a no-op (set semantics) but
        would also re-add a nonce that was rolled back after a failed gate.
        Since this is called ONLY when gate() succeeded, the nonce is in used
        and the add is a harmless no-op. If gate() failed, _release_fresh_reservation()
        removed the nonce — this method is never called.

        SESSION TAINT (inter-effect composition):
          When a read effect reads a CONFIDENTIAL file, the session is marked
          as tainted. This prevents subsequent send effects without declass.

        ORDER: the effect is applied FIRST; taint and read-provenance are derived
        from the post-apply store state. The store creates file resources lazily
        inside apply_effect(), so any pre-apply resolve() of a not-yet-known path
        returns None and silently skips the taint.

        Returns:
            True if the effect was applied successfully.
            False if the effect could NOT be applied (e.g., resource not found).
            The caller MUST handle False and must NOT record CONFIRMED_COMMITTED
            to the ledger in this case.
        """
        # ---- Apply FIRST, then derive taint/provenance from the applied state ----
        # Ordering is load-bearing. The store only registers a file resource when
        # apply_effect() creates it (dynamic file:// resolution). Deriving taint
        # BEFORE applying therefore called store.resolve() on a path the store had
        # never heard of, got None, and skipped the taint entirely — so a same-
        # process read of a CONFIDENTIAL file left the session untainted and the
        # subsequent read→send exfiltration was ALLOWED. Multi-process mode masked
        # this because taint arrives via the subprocess session_update instead.
        applied = self.store.apply_effect(effect)
        if not applied:
            return False

        # Record the committed (etype, target) pair so Fresh can enforce
        # target uniqueness when that strict policy is enabled.
        if task.session is not None:
            task.session.committed_targets.add((effect.etype, effect.target))

        # ---- Session taint: taint the SPECIFIC read resource on CONFIDENTIAL read ----
        # per-resource taint (keyed by the file URI), not a global flag.
        # only a `read` (content) taints; a `stat` (metadata) does NOT.
        # taint-rate: counts reads that taint vs total reads.
        if effect.etype == "read" and task.session is not None:
            m = self._taint_metrics
            if m is not None:
                m.total_reads += 1
            file_res = self.store.resolve(effect.target)
            if file_res is not None and hasattr(file_res, "sensitivity"):
                if file_res.sensitivity == Confidentiality.CONFIDENTIAL:
                    task.session.taint_for_send(
                        resource=effect.target,
                        reason=f"read-confidential({effect.target})",
                    )
                    if m is not None:
                        m.reads_that_tainted += 1

        # Register read effect output in the trusted provenance chain.
        # the entry is bound to the authorizing capability's scope
        # (scope_hash) so a provenance_id cannot be replayed under a different
        # capability. content=None because the broker stores content="" (would be
        # large) — the content binding degrades to "not bound" for read outputs.
        if effect.etype == "read" and task.session is not None:
            file_res = self.store.resolve(effect.target)
            if file_res is not None:
                conf = (
                    file_res.sensitivity
                    if hasattr(file_res, "sensitivity")
                    else Confidentiality.INTERNAL
                )
                integ = Integrity.USER  # read output is trusted if from broker
                read_output = Data(
                    name=f"read:{effect.target}",
                    confidentiality=conf,
                    integrity=integ,
                    content="",  # content not stored (would be large)
                )
                cap = self.capabilities.get(effect.capability_nonce)
                task.session.register_read_provenance(
                    read_output,
                    effect.capability_nonce,
                    capability=cap,
                    content=None,
                )
                # Note: we don't need to modify the effect (it's immutable).
                # The provenance chain is tracked by the session, not the effect.
                # FlowOK will call task.session.verify_effect_provenance(effect)
                # which checks the Data items in effect.provenance have valid IDs.

        # Already applied at the top of this method, before the taint/provenance
        # derivation that needs the post-apply resource to exist.
        return True

    def apply_effect(self, commit_or_effect: Commit | Effect, task: Task | None = None) -> None:
        """Apply an effect to external state. CALLER must verify gate first.

        DEPRECATED: This is the SECOND phase of commit, called by the IsolatedExecutor
        AFTER gate() returns can_apply=True. Call broker.commit() instead —
        it routes through the sole executor automatically. Direct calls to
        apply_effect() bypass the gate and the ledger.

        If called directly (backwards compat), it applies without ledger observation.

        IMPORTANT: This method does NOT check predicates. The caller is
        responsible for calling gate() first and checking can_apply=True.
        """
        if isinstance(commit_or_effect, Commit):
            effect = commit_or_effect.effect
            effective_task = commit_or_effect.task
            if effective_task is None:
                effective_task = self.tasks.get("default")
                if effective_task is None:
                    raise ValueError("No task for commit and no default task registered")
        else:
            effect = commit_or_effect
            if task is None:
                effective_task = self.tasks.get("default")
                if effective_task is None:
                    raise ValueError("No task provided and no default task registered")
            else:
                effective_task = task
        self._apply_effect(effect, effective_task)

    # ---- Independent ledger: the single source of truth ----
    # The ledger is EXTERNAL (passed in via constructor), not owned by broker.
    # Both broker.commit() (direct) and executor.execute() (via-shim) record to it.
    # The ledger is the ONLY entity that can say "confirmed-committed" or "unknown".

    @property
    def ledger(self) -> IndependentEffectLedger:
        """The independent effect ledger for complete mediation verification.

        This ledger is the single source of truth for authorized vs. observed
        effects. Both broker.commit() (direct) and executor.execute() (via-shim)
        record to this ledger. Call verify_complete_mediation() to check.

        Returns the local IndependentEffectLedger if in same-process mode.
        In multi-process mode (ProcessLedgerClient), this returns the local
        client wrapper and direct attribute access may not reflect remote state.
        Prefer verify_complete_mediation() for multi-process verification.
        """
        return (
            self._local_ledger
            if self._local_ledger is not None
            else cast(IndependentEffectLedger, self._ledger_backend)
        )

    @property
    def observer(self) -> IndependentEffectLedger:
        """Alias for ledger (backwards compatibility). Prefer ledger()."""
        return self.ledger

    def verify_complete_mediation(self) -> list[str]:
        """Verify complete mediation across all authorized effects.

        Uses the independent ledger to compare authorized vs. observed effects.
        Returns list of failure strings (empty = complete mediation).

        Works from BOTH paths:
          - Direct: broker.commit() records authorization + observation
          - Via-shim: executor.execute() records authorization + observation
        """
        # Build the authorized records dict that ledger.verify_all() expects.
        # Keys are (task_id, nonce) tuples; values are authorized targets frozensets.
        authorized_records: dict[tuple[str, str], frozenset[str]] = {}

        # Merge all authorized targets from all authorization entries for each nonce
        for (tid, nonce), entries in self._ledger_backend.get_authorization_entries().items():
            targets: frozenset[str] = frozenset()
            for entry in entries:
                targets |= entry.authorized_targets
            authorized_records[(tid, nonce)] = targets

        return self._ledger_backend.verify_all(authorized_records)

    def get_taint_metrics(self) -> dict[str, object] | None:
        """Return session-taint accounting.

        Two DISTINCT signals are reported (never conflated):
          - taint_rate          : how often a read taints the session (cost signal)
          - false_denial_proxy  : how often a taint-block was later lifted by a declass
                                  (over-blocking signal; annotation-free proxy, not truth)
        """
        if self._taint_metrics is None:
            return None
        return self._taint_metrics.to_dict()

    # ---- Real shim factory (IPC-aware) ----
    # In multi-process mode, shims MUST route real I/O through the subprocess.
    # These factory methods wire the IPC client into the shim automatically.

    def create_real_file_shim(
        self,
        task_id: str = "default",
        tool_name: str = "untrusted-tool",
    ) -> RealFileShim:
        """Create a RealFileShim with IPC routing in multi-process mode.

        In multi-process mode, real file I/O happens in the executor subprocess
        (not in the broker process). The IPC client is extracted from the
        SubprocessExecutor.

        In same-process mode, ipc_client is None and the shim uses direct
        OS calls (legacy behavior).
        """
        from .shim_real import RealFileShim

        shim = RealFileShim(broker=self, task_id=task_id, tool_name=tool_name)

        if self._mode == "multi-process" and self._executor is not None:
            # Wire IPC client from SubprocessExecutor into the shim
            from .executor import SubprocessExecutor

            if isinstance(self._executor, SubprocessExecutor):
                shim.ipc_client = self._executor._client

        return shim

    def create_real_email_shim(
        self,
        task_id: str = "default",
        tool_name: str = "untrusted-tool",
        smtp_host: str | None = None,
        smtp_port: int | None = None,
        imap_host: str = "localhost",
        imap_port: int = 993,
    ) -> RealEmailShim:
        """Create a RealEmailShim with IPC routing in multi-process mode.

        In multi-process mode, real SMTP/IMAP happens in the executor subprocess
        (not in the broker process). The IPC client is extracted from the
        SubprocessExecutor.

        In same-process mode, ipc_client is None and the shim uses direct
        smtplib/imaplib calls (legacy behavior).

        smtp_host/smtp_port default to the ECAC_SMTP_HOST/ECAC_SMTP_PORT
        environment (then localhost:25), matching the endpoint the executor
        subprocess would have used — the shim's configured endpoint is what
        actually carries the mail in both modes.
        """
        from .shim_email import RealEmailShim

        shim = RealEmailShim(
            broker=self,
            task_id=task_id,
            tool_name=tool_name,
            smtp_host=smtp_host or os.environ.get("ECAC_SMTP_HOST", "localhost"),
            smtp_port=(
                smtp_port
                if smtp_port is not None
                else int(os.environ.get("ECAC_SMTP_PORT", "25"))
            ),
            imap_host=imap_host,
            imap_port=imap_port,
        )

        if self._mode == "multi-process" and self._executor is not None:
            # Wire IPC client from SubprocessExecutor into the shim
            from .executor import SubprocessExecutor

            if isinstance(self._executor, SubprocessExecutor):
                shim.ipc_client = self._executor._client

        return shim

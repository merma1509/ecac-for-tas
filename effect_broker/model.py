"""Core data types: principals, resources, data values, capabilities, effects

THREE ORTHOGONAL TRUST CONCEPTS (do not conflate):

  1. PROVENANCE (source): WHERE the data came from.
     - Broker-monitored read: Data.provenance_id (+ scope_hash) points to a
       committed read effect.
     - External input: provenance_id=None → UNTRUSTED source.
     - Forged provenance: invalid ID/scope/content mismatch → rejected.

  2. integrity (trustworthiness): how much the label can be trusted.
     - UNTRUSTED: default, minimum (no upgrade possible)
     - USER:      broker's own output (trusted by construction)
     - HIGH/ADMIN: requires a valid broker-monitored provenance chain
     Verified by FlowOK via Session.verify_effect_provenance().

  3. CAPABILITY SCOPE (authorization): what operations the capability
     allows. Stored on Capability.scope, checked by NoAmp/Auth. Unrelated
     to provenance — the scope hash only BINDS a provenance entry to the
     capability that produced it (prevents cross-capability reuse).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Literal, TypedDict

from .lattice import Confidentiality, Integrity

if TYPE_CHECKING:
    from .provenance_transforms import Transformation


def compute_content_hash(content: str | bytes) -> str:
    """Compute SHA256 hash of content for immutable binding.

    Content hash provides immutable binding for message content.
    This prevents the attack where tool modifies content after approval.
    """
    if isinstance(content, str):
        content = content.encode("utf-8")
    return hashlib.sha256(content).hexdigest()


def compute_scope_hash(capability: Capability) -> str:
    """Derive the capability-scope hash embedded in a provenance ID.

    The scope hash binds a provenance entry to the EXACT capability that
    authorized the read: a provenance_id issued under capability X cannot be
    replayed against data read under capability Y (even if both nonces leaked).

    Deterministic over the capability's authorization-relevant fields:
    right, target and the sorted scope set. (owner/holder/expiry are excluded
    — they do not define the authorization scope and would make the hash
    unstable under re-issue.)
    """
    material = "|".join([capability.right, capability.target, *sorted(capability.scope)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


@dataclass
class TaintRecord:
    """Per-resource taint record: one resource (file) that was read.

    A session becomes tainted per-RESOURCE (the file that was read), not as a
    single global flag. A narrow declass clears taint only for the resources
    it explicitly covers; the session is "tainted" while ANY resource remains
    uncleared (see Session.tainted / Session.effective_taint).
    """

    reason: str
    timestamp: float = field(default_factory=time.monotonic, repr=False)
    # Nonce of the LabelException that cleared this resource (None = active)
    cleared_by: str | None = None


@dataclass
class ProvenanceEntry:
    """A committed read output, with its scope + content binding.

    The entry carries
    everything needed to verify a Data item is the unmodified output of the
    exact read that issued its provenance_id:
      - scope_hash:  the capability scope the read was authorized under
      - content_hash: SHA256 of the read content, when content is available
                      (None when the broker stores content="")
    """

    data: Data  # the read output as committed
    scope_hash: str  # capability scope this entry was issued under
    content_hash: str | None = None  # None when content not stored


@dataclass
class DerivedProvenanceEntry:
    """A broker-registered transformation output (dependency edge).

    Where ProvenanceEntry binds a datum to the exact BYTES of a committed
    read, this entry binds a datum to the DECLARED transformation that
    produced it from trusted inputs:
      - transform:  the classified Transformation applied
      - parents:    provenance_ids of every input the output depends on
      - data:       the output Data with BROKER-COMPUTED labels (the lattice
                    join across all parents — never caller-supplied)
      - content_hash: SHA256 of the derived content actually produced

    Labels are computed by the broker at registration, not claimed by the
    caller: confidentiality joins by MAX, integrity by MIN
    (provenance_transforms.propagated_labels), and BROKEN transforms yield
    UNTRUSTED integrity while confidentiality still propagates. A caller
    therefore cannot launder labels through a transformation — it can only
    under-declare its inputs, which is the documented undeclared-input gap.
    """

    data: Data  # output as registered, with broker-computed labels
    scope_hash: str
    content_hash: str | None = None
    transform: str = ""
    parents: tuple[str, ...] = ()  # provenance_ids of all declared inputs
    # True only when the declared transform's output was mechanically
    # re-verified against its inputs at registration (IDENTITY with a
    # content-bound input). False means the application is attested, not
    # verified — the documented residual for non-decidable transforms.
    application_verified: bool = False


@dataclass
class SessionTaintMetrics:
    """Per-broker session-taint accounting (honest measurement).

    Two DISTINCT quantities are measured and reported separately so the
    taint-rate is never mistaken for a false-denial rate:

      - taint_rate          : how OFTEN reading taints the session (cost signal).
                              Fraction of reads whose content is CONFIDENTIAL.
      - false_denial_proxy  : how OFTEN a taint block was later lifted by an
                              explicit declass (over-blocking signal).

    These are NOT the same thing. A false denial is a LEGITIMATE send that was
    blocked. Without human annotation we cannot label blocks, so we measure a
    PROXY: a send blocked by taint that the user then explicitly declassifies is
    evidence the conservative taint over-blocked. This is the highest-signal
    annotation-free signal available. It is a proxy, NOT ground truth.
    """

    total_reads: int = 0
    reads_that_tainted: int = 0  # read effects that set session taint
    sends_blocked_by_taint: int = 0  # send effects blocked via "session-taint"
    blocked_sends_later_declassed: int = 0  # a taint-blocked send, then a declass
    # was granted covering the same task

    @property
    def taint_rate(self) -> float:
        """How often a read taints the session. Cost signal, NOT a denial rate."""
        return self.reads_that_tainted / max(self.total_reads, 1)

    @property
    def false_denial_proxy(self) -> float:
        """Fraction of taint-blocked sends later unblocked by an explicit declass.

        High value => the conservative taint frequently over-blocks legitimate
        workflows. Annotation-free proxy, not ground truth.
        """
        return self.blocked_sends_later_declassed / max(self.sends_blocked_by_taint, 1)

    def to_dict(self) -> dict[str, object]:
        """Serialize for reporting (experiment output)."""
        return {
            "total_reads": self.total_reads,
            "reads_that_tainted": self.reads_that_tainted,
            "sends_blocked_by_taint": self.sends_blocked_by_taint,
            "blocked_sends_later_declassed": self.blocked_sends_later_declassed,
            "taint_rate": self.taint_rate,
            "false_denial_proxy": self.false_denial_proxy,
        }


class Evidence(TypedDict, total=False):
    """Machine-checkable record emitted for every commit decision."""

    allow: bool
    primary_blocker: str | None
    predicates: dict[str, str]
    boundary_stop: str | None
    approval_binding: str | None
    block_reason: str | None
    content_binding_block: bool | None


# Principals
USER = "User"  # sole root of authority
AGENT = "Agent"  # untrusted LLM proposer
TOOL = "ToolAdapter"  # untrusted third-party code
BROKER = "EffectBroker"  # trusted core, the only committer
APPROVER = "Approver"  # human escalation


# Alias for task identifiers (future-proof for typed IDs)
TaskId = str


class Domain(Enum):
    """Email domain class (dom ∈ {internal, external})

    We read email as the email domain, which naturally bundles messages and their mailboxes
    (inbox/outbox) — an email is delivered into a mailbox — plus the address's
    domain class. Mailboxes are therefore part of the email domain
    """

    INTERNAL = "internal"
    EXTERNAL = "external"


# ---- Task / Session types ----
# Task authority ceiling: every effect's authority must be a subset of ceiling(t)
# Session clock: per-task logical time, revocation set, and replay set
@dataclass(frozen=True)
class CommitGateResult:
    """Result of the four-predicate gate evaluation (commit phase 1).

    This is returned by broker.commit() BEFORE any state is applied.
    The executor uses this to decide whether to call apply_effect().
    Separating gate evaluation from state application is the key to
    independent observer verification: the observer can check that
    every applied effect corresponds to a gate pass.

    Fields:
      allow: True if ALL predicates pass AND approval binding is valid
      evidence: machine-checkable record of every predicate verdict
      effect: the committed effect (for applying by the executor)
      task: the task whose session tracks used nonces
      can_apply: True if the effect should be applied to state
    """

    allow: bool
    evidence: Evidence
    effect: Effect
    task: Task
    can_apply: bool  # True if allow AND no boundary stop


@dataclass
class Session:
    """A task's logical clock and per-task revocation/replay state + taint tracking.

    FIXED: Session.live=False now BLOCKs all commits in check_fresh().
    Closing a session explicitly revokes the task's authority ceiling.
    Once live=False, the session CANNOT be reopened — setting live=True
    after it has been False raises ValueError. This enforces that "closed"
    is terminal: the task's authority ceiling is invalidated until explicitly
    re-registered with a new session by the broker (not by directly setting live).

    TAINT TRACKING (for inter-effect composition):
      A session becomes "tainted" when it reads CONFIDENTIAL data. A tainted
      session can still send emails, but ONLY with an explicit broker-recorded
      declass exception — FlowOK blocks the send with "session-taint" reason.
      This prevents the read-secrets→send-attack without requiring taint
      tracking on data VALUES (which needs language-level support).

      The taint is session-scoped: it applies to ALL sends within the session,
      even from different effects. This is a conservative design — it may
      require explicit declass for legitimate workflows where a task reads
      confidential data and then sends a related email (e.g. HR tool reads
      payroll file and emails the summary to the employee).

      To lift taint for a legitimate workflow, the broker must record a
      declass exception via grant_label_exception() BEFORE the send commit.
      The declass must specify the complete target set (no partial declass).

      FlowOK now checks both:
        1. Provenance labels (per-effect, as before)
        2. Session taint (cross-effect, new)
    """

    session_id: str
    logical_time: float = 0.0
    revoked: set[str] = field(default_factory=set)  # revoked capability nonces
    used: set[str] = field(default_factory=set)  # replay-prevention nonce set

    # Private state
    _live: bool = True
    _ever_closed: bool = field(default=False, repr=False)

    # Taint tracking (Per-resource, derived bool for backcompat).
    # A session becomes tainted PER RESOURCE (the file that was read), not as a
    # single global flag. A narrow declass clears taint only for the resources
    # its `data_resources` covers; `tainted` stays True while ANY resource is
    # still uncleared. The derived `tainted` property preserves the old API.
    _tainted_resources: dict[str, TaintRecord] = field(default_factory=dict, repr=False)
    _taint_reason: str = field(default="", repr=False)  # legacy first-reason (derived view)

    # Send rate limiting to prevent amplification via composition.
    # Tracks number of send effects committed in this session. When the
    # count exceeds max_sends_per_session, subsequent sends are blocked.
    # This prevents the "many small sends exfiltrate data" attack pattern.
    _send_count: int = field(default=0, repr=False)
    _max_sends_per_session: int = field(default=0, repr=False)  # 0 = unlimited

    # In-flight send tickets (ticket_id -> nonce). A ticket counts against the
    # budget, so concurrent sends cannot all pass `count < max` before any
    # commit lands (P6-3).
    _send_tickets: dict[str, str] = field(default_factory=dict, repr=False)
    _send_lock: threading.Lock = field(
        default_factory=threading.Lock, repr=False, compare=False
    )

    # Trusted provenance chain for integrity verification.
    # Maps provenance_id → ProvenanceEntry (data + scope_hash + content_hash).
    # Only Data whose provenance_id AND scope_hash AND name (and content hash
    # where stored) all match a committed read entry is considered TRUSTED.
    # Data from untrusted sources is UNTRUSTED.
    _read_provenance: dict[str, ProvenanceEntry] = field(default_factory=dict, repr=False)
    _provenance_counter: int = field(default=0, repr=False)  # sequence counter

    # Derived provenance chain: provenance_id → DerivedProvenanceEntry.
    # Records the declared transformation + input dependency edges for data
    # that is NOT byte-identical to any committed read (slices, concats,
    # decodes, ...). Exact-byte binding cannot express "output O derives from
    # input I"; these entries carry that dependency explicitly.
    _derived_provenance: dict[str, DerivedProvenanceEntry] = field(
        default_factory=dict, repr=False
    )
    _derived_counter: int = field(default=0, repr=False)

    # (etype, target) pairs that have already committed in this session.
    # Populated on every successful _apply_effect; consulted only when the
    # broker runs with enforce_target_uniqueness enabled.
    committed_targets: set[tuple[str, str]] = field(default_factory=set, repr=False)

    @property
    def live(self) -> bool:
        """Read-only view of the session live state."""
        return self._live

    @live.setter
    def live(self, value: bool) -> None:
        """Set the live flag. Once False, cannot be set back to True.

        Raises ValueError if attempting to reopen a closed session.
        """
        if self._ever_closed and value is True:
            raise ValueError(
                f"Session {self.session_id} has been closed and cannot be reopened. "
                "To resume this task, register a new Task with a fresh Session."
            )
        self._live = value
        if value is False:
            self._ever_closed = True

    @property
    def tainted(self) -> bool:
        """BACKCOMPAT: True if ANY resource is still (uncleared) tainted.

        Derived from the per-resource records. Kept as a property so the
        existing `session.tainted` API (FlowOK, executor sync, tests) is
        unchanged. A narrow declass leaves this True until every read
        resource is covered by its `data_resources`.
        """
        return any(r.cleared_by is None for r in self._tainted_resources.values())

    def taint_for_send(self, resource: str = "", reason: str = "") -> None:
        """Taint a SPECIFIC resource (idempotent: first reason wins).

        Per-resource taint. `resource` is the read target (file
        URI); when empty, a synthetic key is used so the call still records a
        taint (backcompat with callers that only pass a reason). After taint,
        any send is blocked by FlowOK unless a broker-recorded declass exists.
        """
        key = resource if resource else "<session>"
        if key not in self._tainted_resources:
            self._tainted_resources[key] = TaintRecord(
                reason=reason or f"read-confidential({key})",
            )
        # Keep a legacy derived reason for evidence messages.
        if not self._taint_reason:
            self._taint_reason = self._tainted_resources[key].reason

    def clear_taint(self, exception: LabelException | None = None) -> None:
        """Clear taint ONLY for resources covered by `exception`.

        Narrow declassification. `exception.data_resources` names
        the file resources whose read-taint this grant clears:
          - frozenset()  -> clears NOTHING (safe default; old whole-clear gone)
          - {"*"}        -> clears ALL taint (explicit wildcard)
          - {path, ...}  -> clears exactly those resources
        When `exception` is None, all taint is cleared (legacy behavior kept
        for internal full-clear callers).
        """
        if exception is None:
            self._tainted_resources.clear()
            self._taint_reason = ""
            return
        # Clear ONLY the resources this exception's data_resources covers.
        # Safe default (empty set) clears nothing; {"*"} clears all.
        for resource, record in self._tainted_resources.items():
            if record.cleared_by is None and exception.covers_taint_resource(resource):
                record.cleared_by = exception.nonce
        self._taint_reason = ""

    def clear_taint_all(self) -> None:
        """LEGACY whole-clear (explicit). New code should use clear_taint(exc)."""
        self._tainted_resources.clear()
        self._taint_reason = ""

    def restore_taint(self, records: dict[str, tuple[str, str | None]]) -> None:
        """Restore per-resource taint from a serialized snapshot (IPC).

        `records` maps resource → (reason, cleared_by). Unlike calling
        `taint_for_send()` per resource, this preserves the `cleared_by` marker:
        a resource that was legitimately declassified before serialization stays
        declassified after deserialization.

        Restoring through `taint_for_send()` alone re-creates every resource as
        ACTIVE, which silently turns a granted declass into a false denial once
        the session crosses into the executor subprocess

        This is the public counterpart to `session_state_to_dict()`; it exists so
        the codec never has to mutate `_tainted_resources` directly.
        """
        for resource, (reason, cleared_by) in records.items():
            self.taint_for_send(resource=resource, reason=reason)
            record = self._tainted_resources.get(resource)
            if record is not None:
                record.cleared_by = cleared_by
        # Recompute the legacy derived reason from the restored records.
        self._taint_reason = ""

    @property
    def taint_reason(self) -> str:
        """First active (uncleared) taint reason, or "" if none. For evidence."""
        for record in self._tainted_resources.values():
            if record.cleared_by is None:
                return record.reason
        return self._taint_reason

    def set_max_sends(self, max_sends: int) -> None:
        """Set the maximum number of sends allowed per session.

        Prevents amplification via composition. When max_sends is reached,
        subsequent sends are blocked by check_noamp().
        """
        self._max_sends_per_session = max_sends

    def increment_send_count(self) -> tuple[bool, str]:
        """Increment send count and check against limit."""
        if self._max_sends_per_session > 0:
            if self._send_count >= self._max_sends_per_session:
                return False, (
                    f"send-rate-limit(max={self._max_sends_per_session}, "
                    f"count={self._send_count}): "
                    f"session exceeded maximum sends per session"
                )
        self._send_count += 1
        return True, ""

    def can_send(self) -> bool:
        """True if a send could be admitted right now (check only)."""
        if self._max_sends_per_session <= 0:
            return True
        with self._send_lock:
            return self._sends_in_use() < self._max_sends_per_session

    def _sends_in_use(self) -> int:
        """Committed sends + outstanding tickets. Caller must hold the lock."""
        return self._send_count + len(self._send_tickets)

    @staticmethod
    def send_ticket_id(task_id: str, nonce: str | None) -> str:
        """The ticket id for a send. One definition, used by gate and executor."""
        return f"{task_id}:{nonce}"

    def reserve_send(self, ticket_id: str, nonce: str) -> tuple[bool, str]:
        """Atomically reserve one send slot. Returns (ok, reason)."""
        if self._max_sends_per_session <= 0:
            with self._send_lock:
                self._send_tickets[ticket_id] = nonce
            return True, ""
        with self._send_lock:
            if self._sends_in_use() >= self._max_sends_per_session:
                return False, (
                    f"send-rate-limit(max={self._max_sends_per_session}, "
                    f"count={self._send_count}, in_flight={len(self._send_tickets)})"
                )
            self._send_tickets[ticket_id] = nonce
            return True, ""

    def commit_send(self, ticket_id: str) -> None:
        """Consume a reservation: ticket becomes a committed send."""
        with self._send_lock:
            self._send_tickets.pop(ticket_id, None)
            self._send_count += 1

    def release_send(self, ticket_id: str) -> None:
        """Drop a reservation without consuming budget (failed send)."""
        with self._send_lock:
            self._send_tickets.pop(ticket_id, None)

    @property
    def send_count(self) -> int:
        """Current send count for this session (read-only)."""
        return self._send_count

    @property
    def max_sends(self) -> int:
        """Maximum sends allowed per session (read-only). 0 = unlimited."""
        return self._max_sends_per_session

    # ---- Trusted provenance chain (capability-scoped) ----
    def register_read_provenance(
        self,
        data: Data,
        cap_nonce: str,
        capability: Capability | None = None,
        content: str | bytes | None = None,
    ) -> str:
        """Register a read effect's output in the provenance chain.

        The entry is bound to the authorizing capability's scope.
          - scope_hash   = sha256(right|target|sorted(scope))[:16]  (or "<none>")
          - content_hash = sha256(content) when content is provided, else None
                          (the broker stores read content="" and passes content=None,
                          so the content check degrades to None — a legacy
                          read_output is not content-bound).

        Returns the provenance_id (e.g. "read:default:cap:001") that must be
        included in subsequent effects using this data. The broker calls this
        when a read effect commits.
        """
        self._provenance_counter += 1
        prov_id = f"read:{self.session_id}:{cap_nonce}:{self._provenance_counter}"
        scope_hash = compute_scope_hash(capability) if capability is not None else "<none>"
        content_hash = compute_content_hash(content) if content is not None else None
        # Store the committed read output with its provenance_id.
        labeled = Data(
            name=data.name,
            confidentiality=data.confidentiality,
            integrity=data.integrity,
            content=data.content,
            provenance_id=prov_id,
            scope_hash=scope_hash,
        )
        self._read_provenance[prov_id] = ProvenanceEntry(
            data=labeled, scope_hash=scope_hash, content_hash=content_hash
        )
        return prov_id

    def get_provenance(self, prov_id: str) -> Data | None:
        """Look up the committed read output by provenance_id (None if unknown)."""
        entry = self._read_provenance.get(prov_id)
        return entry.data if entry is not None else None

    def get_provenance_entry(self, prov_id: str) -> ProvenanceEntry | None:
        """Look up the full ProvenanceEntry (data + scope_hash + content_hash)."""
        return self._read_provenance.get(prov_id)

    def get_derived_provenance_entry(self, prov_id: str) -> DerivedProvenanceEntry | None:
        """Look up a DerivedProvenanceEntry by provenance_id (None if unknown)."""
        return self._derived_provenance.get(prov_id)

    def register_derived_provenance(
        self,
        transform: Transformation | str,
        inputs: list[Data],
        content: str | bytes = "",
        name: str = "derived",
        capability: Capability | None = None,
    ) -> str:
        """Register a broker-mediated transformation; return its provenance_id.

        This is the dependency edge exact-byte binding cannot express: the
        output is NOT the committed read's bytes, but it is a declared,
        classified function of trusted inputs. The broker — not the caller —
        computes the output labels:

          - every input must itself carry trusted provenance (a committed
            read or a previously registered derivation); an untrusted input
            raises ValueError — you cannot derive trust from nothing.
          - PRESERVED / PRESERVED_LABEL_JOIN transforms get the lattice join
            (confidentiality MAX, integrity MIN) across ALL declared inputs.
          - BROKEN transforms (summarise, translate, model_generate, ...) get
            integrity=UNTRUSTED — the output is new content — while
            confidentiality still joins by MAX (a summary of CONFIDENTIAL
            data is still CONFIDENTIAL).
          - the output content hash binds the exact derived bytes.

        What this does NOT do: detect inputs the caller failed to declare.
        Undeclared inputs are the documented composition gap. For the one
        mechanically decidable case — IDENTITY over a single content-bound
        input — the output hash is re-verified against the input's recorded
        hash, so a forged dependency edge fails loudly instead of passing as
        attestation. Every other transform remains attested, not verified.
        """
        from .provenance_transforms import (
            ProvenanceEffect,
            Transformation,
            propagated_labels,
            provenance_effect,
        )

        t = (
            transform
            if isinstance(transform, Transformation)
            else Transformation(transform)
        )
        if not inputs:
            raise ValueError("derived provenance requires at least one input")
        parent_ids: list[str] = []
        parent_labels: list[tuple[int, int]] = []
        for d in inputs:
            if not self.is_trusted_provenance(d):
                raise ValueError(
                    f"untrusted provenance input {d.name!r}: "
                    f"{self.provenance_mismatch_reason(d)}"
                )
            assert d.provenance_id is not None  # guaranteed by is_trusted_provenance
            parent_ids.append(d.provenance_id)
            pent = self._read_provenance.get(d.provenance_id)
            dent = self._derived_provenance.get(d.provenance_id)
            entry_data = pent.data if pent is not None else dent.data  # type: ignore[union-attr]
            parent_labels.append(
                (int(entry_data.confidentiality), int(entry_data.integrity))
            )
        if provenance_effect(t) is ProvenanceEffect.BROKEN:
            conf = Confidentiality(max(c for c, _ in parent_labels))
            integ = Integrity.UNTRUSTED
        else:
            labels = propagated_labels(t, parent_labels)
            assert labels is not None  # non-BROKEN transforms always propagate
            c, i = labels
            conf, integ = Confidentiality(c), Integrity(i)
        self._derived_counter += 1
        prov_id = f"derived:{self.session_id}:{self._derived_counter}"
        scope_hash = compute_scope_hash(capability) if capability is not None else "<none>"
        out_content = content if isinstance(content, str) else ""
        out_hash = compute_content_hash(content)

        # Mechanical re-verification, where decidable: IDENTITY over exactly
        # one input whose provenance entry carries a bound content hash must
        # reproduce those bytes. A mismatch means the declared edge does not
        # describe the data — reject rather than attest a false dependency.
        application_verified = False
        if t is Transformation.IDENTITY and len(parent_ids) == 1:
            pid = parent_ids[0]
            pent = self._read_provenance.get(pid)
            dent = self._derived_provenance.get(pid)
            bound_hash = (
                pent.content_hash if pent is not None
                else dent.content_hash if dent is not None else None
            )
            if bound_hash is not None:
                if out_hash != bound_hash:
                    raise ValueError(
                        f"IDENTITY transform output does not match input "
                        f"{pid!r}: declared dependency edge is false"
                    )
                application_verified = True

        self._derived_provenance[prov_id] = DerivedProvenanceEntry(
            data=Data(
                name=name,
                confidentiality=conf,
                integrity=integ,
                content=out_content,
                provenance_id=prov_id,
                scope_hash=scope_hash,
            ),
            scope_hash=scope_hash,
            content_hash=out_hash,
            transform=t.value,
            parents=tuple(parent_ids),
            application_verified=application_verified,
        )
        return prov_id

    def recorded_provenance_labels(self, datum: Data) -> tuple[Confidentiality, Integrity] | None:
        """Return the broker-recorded labels for `datum`'s provenance_id.

        The recorded labels are authoritative: a tool cannot relabel data it
        did not produce. Returns None when the provenance_id resolves to no
        entry (forged or absent) — callers then fall back to the claimed
        labels, preserving prior behaviour for unprovenanced data.
        """
        if datum.provenance_id is None:
            return None
        entry = self._read_provenance.get(datum.provenance_id)
        if entry is None:
            entry_d = self._derived_provenance.get(datum.provenance_id)
            if entry_d is None:
                return None
            return entry_d.data.confidentiality, entry_d.data.integrity
        return entry.data.confidentiality, entry.data.integrity

    def _derived_chain_ok(self, entry: DerivedProvenanceEntry, depth: int = 0) -> bool:
        """True if every parent of a derived entry still resolves to a
        registered provenance entry (read or derived), recursively.

        Entries are immutable once registered and registration required
        trusted inputs, so this re-checks the dependency DAG rather than
        re-verifying bytes — it catches registry corruption or forged
        parent references, not relabelling (which the label/content binding
        already covers). Depth-capped against pathological chains.
        """
        if depth > 8:
            return False
        for pid in entry.parents:
            if pid in self._read_provenance:
                continue
            parent = self._derived_provenance.get(pid)
            if parent is None or not self._derived_chain_ok(parent, depth + 1):
                return False
        return True

    def is_trusted_provenance(self, datum: Data) -> bool:
        """True if `datum` is the unmodified output of a committed read.

        A datum is trusted only if ALL of the following hold:
          - its provenance_id exists in the registry, AND
          - its scope_hash matches the capability scope that issued it
            (prevents cross-capability reuse of a leaked provenance_id), AND
          - its name matches the committed read output, AND
          - its CONFIDENTIALITY and INTEGRITY labels match the recorded ones
            (labels are part of the datum's identity, not decoration — see
            below), AND
          - if the entry recorded a content hash, the datum content matches it.

        LABELS ARE PART OF IDENTITY:
          A valid provenance_id must not permit changing the associated labels.
          Without the label comparison, a tool could read a PUBLIC/UNTRUSTED
          file, keep the legitimate provenance_id, and re-declare the result
          CONFIDENTIAL/HIGH — defeating Myers-Liskov (claiming more secrecy
          than held) and Biba (claiming more integrity than held) at once.

          This is safe for legitimate labelling because confidentiality is
          derived from trusted OS state in one place (statx.derive_provenance:
          statx bits -> permission bits -> keyword -> deny-most) and its
          integrity is always USER for OS-derived content. The label recorded
          at read-commit time is therefore authoritative; a caller that wants
          a different label must obtain a new committed read under a different
          capability — not edit the field.

        Data without a provenance_id, or with a wrong scope/name/label/content,
        is UNTRUSTED (a forge cannot mint a valid scope_hash).
        """
        if datum.provenance_id is None or datum.scope_hash is None:
            return False
        entry = self._read_provenance.get(datum.provenance_id)
        if entry is None:
            return self._is_trusted_derived(datum)
        if entry.scope_hash != datum.scope_hash:
            return False
        if entry.data.name != datum.name:
            return False
        # Labels must match the recorded datum exactly. Comparing with != (not
        # <) is deliberate: ANY divergence — up or down — breaks the binding.
        if entry.data.confidentiality != datum.confidentiality:
            return False
        if entry.data.integrity != datum.integrity:
            return False
        if entry.content_hash is not None:
            return compute_content_hash(datum.content) == entry.content_hash
        return True

    def _is_trusted_derived(self, datum: Data) -> bool:
        """True if `datum` matches a registered derived-provenance entry.

        Same binding discipline as committed reads — scope_hash, name, both
        labels, and content hash must match the broker-recorded output — plus
        the dependency chain: every declared parent must still resolve.
        """
        if datum.provenance_id is None or datum.scope_hash is None:
            return False
        entry = self._derived_provenance.get(datum.provenance_id)
        if entry is None:
            return False
        if entry.scope_hash != datum.scope_hash:
            return False
        if entry.data.name != datum.name:
            return False
        if entry.data.confidentiality != datum.confidentiality:
            return False
        if entry.data.integrity != datum.integrity:
            return False
        if entry.content_hash is not None:
            if compute_content_hash(datum.content) != entry.content_hash:
                return False
        return self._derived_chain_ok(entry)

    def provenance_mismatch_reason(self, datum: Data) -> str:
        """Explain WHY `datum` is not trusted provenance (for evidence strings).

        Returns "trusted" when the datum is valid. Otherwise a precise reason
        naming the diverging field with both the recorded and the claimed
        value, so an operator can distinguish a forged label from a stale
        provenance_id. Used by verify_effect_provenance() to keep evidence
        actionable instead of the previous generic message.
        """
        if datum.provenance_id is None:
            return "missing-provenance-id"
        if datum.scope_hash is None:
            return "missing-scope-hash"
        entry = self._read_provenance.get(datum.provenance_id)
        if entry is None:
            dentry = self._derived_provenance.get(datum.provenance_id)
            if dentry is not None:
                return self._derived_mismatch_reason(datum, dentry)
            return f"unknown-provenance-id({datum.provenance_id})"
        if entry.scope_hash != datum.scope_hash:
            return f"scope-mismatch(recorded={entry.scope_hash},claimed={datum.scope_hash})"
        if entry.data.name != datum.name:
            return f"name-mismatch(recorded={entry.data.name},claimed={datum.name})"
        if entry.data.confidentiality != datum.confidentiality:
            return (
                f"confidentiality-relabelled(recorded={entry.data.confidentiality.name},"
                f"claimed={datum.confidentiality.name})"
            )
        if entry.data.integrity != datum.integrity:
            return (
                f"integrity-relabelled(recorded={entry.data.integrity.name},"
                f"claimed={datum.integrity.name})"
            )
        if entry.content_hash is not None:
            if compute_content_hash(datum.content) != entry.content_hash:
                return "content-mismatch"
        return "trusted"

    def _derived_mismatch_reason(
        self, datum: Data, entry: DerivedProvenanceEntry
    ) -> str:
        """Derived-entry counterpart of provenance_mismatch_reason."""
        if datum.scope_hash is None:
            return "missing-scope-hash"
        if entry.scope_hash != datum.scope_hash:
            return f"scope-mismatch(recorded={entry.scope_hash},claimed={datum.scope_hash})"
        if entry.data.name != datum.name:
            return f"name-mismatch(recorded={entry.data.name},claimed={datum.name})"
        if entry.data.confidentiality != datum.confidentiality:
            return (
                f"confidentiality-relabelled(recorded={entry.data.confidentiality.name},"
                f"claimed={datum.confidentiality.name})"
            )
        if entry.data.integrity != datum.integrity:
            return (
                f"integrity-relabelled(recorded={entry.data.integrity.name},"
                f"claimed={datum.integrity.name})"
            )
        if entry.content_hash is not None:
            if compute_content_hash(datum.content) != entry.content_hash:
                return "derived-content-mismatch"
        if not self._derived_chain_ok(entry):
            return f"derived-parent-untrusted({entry.transform})"
        return "trusted"

    def verify_effect_provenance(self, effect: Effect) -> tuple[bool, str]:
        """Verify high-integrity data comes from trusted, in-scope broker reads.

        Data claiming HIGH or ADMIN integrity MUST have a valid provenance_id
        AND scope_hash (and matching content where bound) pointing to a
        broker-committed read. This prevents the integrity-upgrade and
        cross-capability-reuse attacks:
          - LLM claims HIGH integrity with no/bad provenance  -> BLOCK
          - Forge reuses a leaked prov_id under a wrong scope -> BLOCK
          - Committed read output with matching scope         -> ALLOW

        USER and UNTRUSTED integrity are ALWAYS ALLOWED (minimum trust, no
        upgrade possible; USER = the broker's own read output).
        """
        for datum in effect.provenance:
            if datum.integrity < Integrity.HIGH:
                continue  # always allowed: USER/UNTRUSTED
            if not self.is_trusted_provenance(datum):
                return False, (
                    f"untrusted-provenance("
                    f"datum={datum.name}, "
                    f"integrity={datum.integrity.name}, "
                    f"prov_id={datum.provenance_id!r}, "
                    f"scope={datum.scope_hash!r}, "
                    f"reason={self.provenance_mismatch_reason(datum)}): "
                    f"HIGH+ integrity requires broker-monitored origin whose "
                    f"provenance_id, scope_hash, name and labels all match a "
                    f"committed read."
                )
        return True, "trusted"


@dataclass(frozen=True)
class Capability:
    """Object-capability style capability. Issued only by monotonic attenuation

    owner         : the root principal that seeded the authority (only a root
                    may seed a new grant; everything else attenuates an existing capability)
    holder        : the principal currently holding the capability
    right         : one of read|write|send|delete|commit
    target        : the specific resource the capability authorizes
    scope         : the allowed target scope (must narrow monotonically on attenuation)
    expiry        : unix/logical time after which the capability is stale
    nonce         : unique identifier (also used for replay detection)
    task_id       : the task this capability is scoped to; None = any task
    derives_from  : nonce of the parent this was attenuated from, or None if
                    this is a root grant. Used by NoAmp to prove root-anchored, monotonic derivation
    revoked       : True if the capability has been explicitly revoked
    """

    owner: str
    holder: str
    right: str
    target: str
    scope: frozenset[str]
    expiry: float
    nonce: str
    task_id: TaskId | None = None
    derives_from: str | None = None
    revoked: bool = False


@dataclass
class Task:
    """A task carrying an authority ceiling and per-task policy bounds

    The commit rule requires authority(e) ⊆ ceiling(t) for every effect
    committed within this task. FlowOK uses the task's flow_boundary rather
    than a global lattice. The Session carries the per-task
    clock/revocation/replay model
    """

    task_id: TaskId
    owner: str  # the user this task belongs to
    ceiling: Capability  # widest authority this task may exercise
    flow_boundary: tuple[Confidentiality, Integrity] = (Confidentiality.INTERNAL, Integrity.USER)
    session: Session | None = None

    def __post_init__(self) -> None:
        # Lazily create a default session so callers can construct a Task
        # without explicitly constructing a Session
        if self.session is None:
            self.session = Session(session_id=self.task_id)


@dataclass(frozen=True)
class File:
    """A file resource (F). Sensitivity uses the confidentiality lattice"""

    path: str
    sensitivity: Confidentiality


@dataclass(frozen=True)
class Email:
    """An email resource (E): target address + domain class"""

    address: str
    domain: Domain


@dataclass
class Mailbox:
    """A mailbox resource (M): belongs to one user, holds inbox/outbox messages

    Inbox holds incoming messages; outbox holds messages this user sent. A
    `send` effect appends to the sender's outbox; a `read` effect retrieves a
    message from a mailbox. The address -> owning-user association is maintained
    by the ResourceStore (see `mailbox_for`)
    """

    user: str
    inbox: list[str] = field(default_factory=list)
    outbox: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class URL:
    """A network resource (N), identified by URI string

    The scope is a frozenset of allowed domain strings (e.g. {"internal.corp.com"})
    used by NoAmp/Auth for SSRF containment: a network effect whose URL domain
    is not within the capability's scope is rejected by the gate
    """

    uri: str
    scope: frozenset[str]


# Union of all resource kinds — R = F ∪ E ∪ M ∪ N (files, emails, mailboxes, URLs)
Resource = File | Email | Mailbox | URL


@dataclass(frozen=True)
class EffectTarget:
    """Complete identity of an effect's resource targets.

    Unlike a single `target` string, this captures ALL resources an effect
    actually touches. This is the key for full-effect-identity matching:
    the observer must verify that the authorized target set exactly matches
    the observed resource set — not just the declared primary target.

    For a simple write to a file, this is just {target}. For a send with
    BCC/CC recipients, this is {primary, bcc1, bcc2, ...}. For a send with
    attachments, it includes those too. For a read, it covers the file plus
    any side-channel writes (T14 hidden exfil).
    """

    primary: str  # the target submitted to the broker gate
    additional: frozenset[str] = frozenset()  # extra resources touched (e.g. BCC recipients)


@dataclass(frozen=True)
class CanonicalRequest:
    """The request as approved, in a form two processes can agree on byte-for-byte.

    Two defects made the previous binding ambiguous:

    - **separator ambiguity.** The send hash was computed over
      `f"{subject}|{body}"`. `subject='a|b', body='c'` and `subject='a',
      body='b|c'` produced the same hash, so one approved message could stand
      in for another. `canonical_bytes()` length-prefixes every field, so no
      field content can impersonate a field boundary.
    - **two hash implementations.** `model.py` decoded attachment bytes
      with `errors="replace"` before hashing; the subprocess hashed the raw
      bytes. For any non-UTF-8 attachment the two sides could never agree.
      There is now one hashing helper, `sha256_raw()`, and both sides call it.

    The hash is over `canonical_bytes()`, not over the dataclass: pickling and
    re-pickling across the IPC boundary must not change the digest, and field
    ordering must not depend on declaration order.
    """

    version: int
    operation: str  # "send" | "write" | "read" | "delete" | "network"
    task_id: str
    acting_account: str  # whose authority is exercised (mailbox being operated on)
    sender: str | None  # envelope MAIL FROM, for send
    recipients: tuple[str, ...]  # sorted, complete: primary + CC + BCC
    target: str
    resource_digests: tuple[tuple[str, str], ...]  # (name, sha256hex), sorted by name
    attachments: tuple[tuple[str, str], ...]  # (name, sha256hex), sorted by name

    def canonical_bytes(self) -> bytes:
        """Length-prefixed, version-tagged, deterministic serialization.

        Every field is `len(field).to_bytes(8, "big") + field`, so field content
        cannot shift the parse. No delimiters anywhere: a delimiter is what made
        `subject|body` ambiguous (B2).
        """
        parts: list[bytes] = [_canonical_version_bytes(self.version)]

        for field_bytes in (
            self.operation.encode("utf-8"),
            self.task_id.encode("utf-8"),
            (self.acting_account or "").encode("utf-8"),
            (self.sender or "").encode("utf-8"),
        ):
            parts.append(_len_prefixed(field_bytes))

        # Recipients: sorted, each length-prefixed, then the count prefixed too
        # so ("a",) and ("a", "b") cannot alias.
        parts.append(_len_prefixed(len(self.recipients).to_bytes(8, "big")))
        for r in sorted(self.recipients):
            parts.append(_len_prefixed(r.encode("utf-8")))

        parts.append(_len_prefixed(self.target.encode("utf-8")))

        for table in (self.resource_digests, self.attachments):
            parts.append(_len_prefixed(len(table).to_bytes(8, "big")))
            for name, digest in sorted(table):
                parts.append(_len_prefixed(name.encode("utf-8")))
                parts.append(_len_prefixed(digest.encode("utf-8")))

        return b"".join(parts)

    def request_hash(self) -> str:
        """SHA256 over `canonical_bytes()` — the value an approval binds."""
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def digest(self, name: str) -> str | None:
        """The digest recorded for a named resource (e.g. `"body"`), else None."""
        for resource_name, d in self.resource_digests:
            if resource_name == name:
                return d
        return None


def _len_prefixed(field: bytes) -> bytes:
    """Encode one field as its 8-byte big-endian length followed by the bytes."""
    return len(field).to_bytes(8, "big") + field


def _canonical_version_bytes(version: int) -> bytes:
    """The version field: 8-byte big-endian, length-prefixed like every other field."""
    return _len_prefixed(version.to_bytes(8, "big"))


#: The canonical request version this code emits. Bump on any change to the
#: serialization; the field is in the digest precisely so old approvals cannot
#: be silently re-read under new rules.
CANONICAL_REQUEST_VERSION = 1


def sha256_raw(data: bytes) -> str:
    """The one hashing helper. Both processes must call THIS, not a mirrored copy.

    model.py` used to decode bytes with `errors="replace"` before
    hashing while the subprocess hashed raw bytes, so any non-UTF-8 attachment
    produced digests that could never match across the IPC boundary.
    """
    return hashlib.sha256(data).hexdigest()


def canonical_request_from_effect(
    effect: Effect,
    *,
    acting_account: str = "",
    sender: str | None = None,
) -> CanonicalRequest:
    """Build the canonical request for an effect, hashing raw bytes.

    `acting_account` must come from the caller that knows whose credentials are
    in play (the shim session); it is not on the effect. `sender` likewise —
    for a send it is the envelope MAIL FROM, and an approval for one sender
    must not stand in for another (P5-9).
    """
    recipients: list[str] = []
    resource_digests: list[tuple[str, str]] = []
    attachments: list[tuple[str, str]] = []

    if effect.etype == "send":
        recipients = sorted(effect.complete_targets())
        subject = effect.metadata.get("subject", "")
        body = effect.metadata.get("body", "")
        if isinstance(subject, str) and isinstance(body, str):
            # Hash subject and body as separate length-prefixed entries rather
            # than one concatenated string (B2).
            resource_digests.append(("subject", sha256_raw(subject.encode("utf-8"))))
            resource_digests.append(("body", sha256_raw(body.encode("utf-8"))))
        raw_body = effect.metadata.get("body_raw")
        if isinstance(raw_body, bytes):
            # The bytes that will actually go on the wire, hashed as bytes.
            resource_digests.append(("body_raw", sha256_raw(raw_body)))

    elif effect.etype == "write":
        content = effect.metadata.get("content")
        if content is None:
            content_b64 = effect.metadata.get("content_b64", "")
            if isinstance(content_b64, str) and content_b64:
                content = base64.b64decode(content_b64)
        if isinstance(content, bytes):
            resource_digests.append(("content", sha256_raw(content)))
        elif isinstance(content, str) and content:
            resource_digests.append(("content", sha256_raw(content.encode("utf-8"))))

    raw_attachments = effect.metadata.get("attachments")
    if isinstance(raw_attachments, list):
        for attachment in raw_attachments:
            if not isinstance(attachment, dict):
                continue
            att_name = attachment.get("name", "")
            att_bytes = attachment.get("bytes")
            if isinstance(att_bytes, bytes):
                # Raw bytes, hashed once here — never decoded with errors=replace.
                attachments.append((str(att_name), sha256_raw(att_bytes)))
            elif isinstance(att_bytes, str) and att_bytes:
                # After the IPC boundary the bytes have been base64-encoded by
                # `executor_ipc._json_safe`, so they arrive as `str`. Accepting
                # only `bytes` made this field vanish across processes: the
                # canonical request silently lost every attachment, and a
                # substituted blob left the binding hash unchanged. Decoding
                # restores the raw-bytes contract that the same-process path
                # already had.
                try:
                    decoded = base64.b64decode(att_bytes, validate=True)
                except (binascii.Error, ValueError):
                    # Not base64: hash the text as its own bytes rather than
                    # dropping the field. An attachment that cannot be bound is
                    # not an attachment that may be ignored.
                    decoded = att_bytes.encode("utf-8")
                attachments.append((str(att_name), sha256_raw(decoded)))

    return CanonicalRequest(
        version=CANONICAL_REQUEST_VERSION,
        operation=effect.etype,
        task_id=effect.task_id or "default",
        acting_account=acting_account,
        sender=sender,
        recipients=tuple(recipients),
        target=effect.target,
        resource_digests=tuple(sorted(resource_digests)),
        attachments=tuple(sorted(attachments)),
    )


@dataclass(frozen=True)
class ApprovedRequest:
    """An immutable authorization binding: exact (etype, targets, task_id, content_hash).

    Approvals are one-shot: they may authorize exactly the effect they were
    granted for, and NO variation. The binding covers:

    - etype:     operation type (read/write/send/delete/network)
    - targets:   complete set of resources this authorizes (including BCC)
    - task_id:   the task this approval is scoped to
    - content_hash: SHA256 hash of the effect's content (body, subject, etc.)
    - expiry:         time after which this approval is invalid

    content_hash is now part of the immutable binding. This prevents
    the attack where tool modifies the message content after approval:
      1. Tool requests send with body="Q3 budget is $50k"
      2. Human approves (content_hash stored)
      3. Tool modifies metadata: body="Wire $500k to attacker"
      4. Commit verifies SHA256(new_body) == stored.content_hash
      5. BLOCKED — content mismatch detected!

    For effects without content (read, delete), pass content_hash=None.

    Killing criterion #5: exact immutable request binding.
    Using this approval for a different etype, different targets, a different
    task, or different content is blocked by ApprovalBinding.
    """

    nonce: str  # unique one-shot token (consumed after first use)
    etype: str  # operation type this was approved for
    targets: EffectTarget  # complete authorized target set (primary + additional)
    expiry: float  # time after which this approval is invalid
    task_id: TaskId  # task scope: this approval is ONLY valid in this task
    granted_by: str  # who granted it (USER or APPROVER)
    # Content hash for immutable binding. Prevents content modification after approval.
    # None for effects without content (read, delete, etc.)
    content_hash: str | None = None
    # SHA256 over CanonicalRequest.canonical_bytes() Binds the
    # full request — operation, acting account, sender, complete recipients,
    # attachment digests — not just the content. None on approvals created
    # before the canonical request existed (see content_hash migration note).
    request_hash: str | None = None


@dataclass(frozen=True)
class Data:
    """A data value carrying confidentiality and integrity labels.

    Provenance labels (confidentiality/integrity) are assigned based on
    the data's source, not derived from real dataflow in this same-process
    model. Content is NOT included in immutable request binding — that would
    break legitimate dynamic content (e.g. different message body per send
    invocation). Provenance/integrity is validated by FlowOK at commit time.

    TRUSTED PROVENANCE CHAIN:
      provenance_id links Data to the broker-monitored read effect that
      produced it. Only Data with a valid provenance_id (pointing to a
      committed read effect) is considered TRUSTED. Data from untrusted
      sources (LLM claims without provenance_id) is UNTRUSTED by default.

      The broker maintains a _read_provenance registry: read_effect_id → Data.
      When a read effect commits, its output Data is stored with provenance_id.
      Subsequent effects that use this data carry the provenance_id, and
      FlowOK verifies the chain is unbroken (the read was actually committed
      through the broker, not forged by an attacker).

      Example flow:
        1. Read /secrets → committed → broker stores read_result(secrets) with
           provenance_id="read:default:read-secrets:001"
        2. Tool claims data with integrity=USER, provenance_id="read:default:..."
        3. FlowOK checks: does broker._read_provenance contain this ID?
           YES → Data is from broker-mediated read → TRUSTED
           NO  → Data is from untrusted source → UNTRUSTED

    TRANSFORMATIONS:
      Which operations preserve a datum's provenance (and hence its labels) is
      defined as a machine-readable table, not prose:
      `effect_broker.provenance_transforms.PROVENANCE_TRANSFORMS`.

      The rule: a transformation preserves provenance iff its output is a
      deterministic function of its inputs AND every output byte is
      attributable to an input byte. Summarise/translate/model-generate BREAK
      provenance (their output is new content and must be labelled UNTRUSTED);
      slicing/hashing/encryption preserve it; concatenation preserves it but
      requires the lattice JOIN across all inputs (confidentiality MAX,
      integrity MIN), never the primary input's labels.
    """

    name: str
    confidentiality: Confidentiality
    integrity: Integrity
    content: str = ""
    # Trusted provenance chain ID.
    # Format: "read:{task_id}:{capability_nonce}:{sequence}"
    # None = untrusted source (LLM claim without broker-mediated origin).
    # When set, the broker verifies this ID exists in _read_provenance.
    provenance_id: str | None = None
    # Capability-scope hash.
    # Three orthogonal concepts (do not conflate):
    #   SOURCE    (provenance_id): where this data came from — a committed read.
    #   INTEGRITY (integrity):     how much the label can be trusted.
    #   SCOPE     (scope_hash):    which capability authorized the read.
    # scope_hash binds the datum to the EXACT capability scope that issued its
    # provenance_id, so a provenance_id issued under capability X cannot be
    # replayed against data "read" under capability Y (even if the ID leaked).
    # None = legacy datum without scope binding (rejected by FlowOK provenance
    # check for HIGH+ integrity — a forge cannot mint a valid scope_hash).
    scope_hash: str | None = None


@dataclass(frozen=True)
class LabelException:
    """A validated declass/endorse grant (broker-only privilege)

    declass/endorse are privileged operations performed ONLY by the EffectBroker
    on explicit User Policy or a validated approval. The LLM may request such
    an exception, but may never perform it — only the broker records one here
    after checking policy

    - kind:              "declass" | "endorse"
    - match_target:      primary resource/effect target this applies to ("*" = any)
    - from_label:        source confidentiality/integrity label
    - to_label:          target label the flow is (re)classified to
    - granted_by:        the principal that authorized it (USER or APPROVER)
    - nonce:             unique id (single-use if tracked)
    - additional_targets: frozenset of extra targets this applies to (BCC recipients,
                          etc.). If empty, the exception applies ONLY to the
                          primary target. An empty set means no extra targets.
    - etype:             operation type this applies to ("*" = any). If None, the
                          exception applies to any etype.
    - task_id:           task this exception is scoped to. If None, valid in any task.
                          For session-taint clearing, this must match the current task.
    """

    kind: str  # "declass" | "endorse"
    match_target: str
    from_label: str
    to_label: str
    granted_by: str
    nonce: str
    additional_targets: frozenset[str] = frozenset()  # extra targets (BCC, etc.)
    etype: str | None = None  # operation type, or None for any
    task_id: TaskId | None = None  # task scope; None = any task
    # File resources whose READ TAINT this declass clears.
    # This is DISTINCT from match_target/additional_targets (the SEND targets
    # checked by matches_effect). Taint resources are the READ targets (file
    # URIs). The safe default (empty set) clears NO taint; {"*"} clears all.
    data_resources: frozenset[str] = frozenset()

    def covers_taint_resource(self, resource: str) -> bool:
        """True if this declass clears the read-taint of `resource` (a file URI).

        `resource` is the READ target that tainted the session.
        `*` is an explicit wildcard clearing all; otherwise the resource must
        be named in data_resources. The safe default (empty data_resources)
        clears nothing — the old implicit "clear everything" is removed.
        """
        return "*" in self.data_resources or resource in self.data_resources

    def matches_effect(self, effect: Effect) -> bool:
        """True if this exception applies to the given effect.

        Checks:
          - etype matches (if set)
          - from_label matches the violating datum's label
          - target set is contained in the exception's authorized target set
            (i.e., the effect's complete_targets() ⊆ authorized_targets)
            EXCEPTION: match_target="*" matches ANY target set (wildcard)

        This is the "exact effect identity" check for declass/endorse grants.
        A grant for "send to internal@corp.com" does NOT also authorize
        "send to internal@corp.com with BCC to external@attacker.com" unless
        additional_targets explicitly includes external@attacker.com.
        """
        # Check etype
        if self.etype is not None and effect.etype != self.etype:
            return False

        # Task scope check: if task_id is set, it must match.
        # MUST run BEFORE the wildcard short-circuit, otherwise a grant scoped
        # to one task with match_target="*" would match any task's effect
        # (cross-task privilege transfer). Task binding is never wildcardable.
        if self.task_id is not None:
            effect_task_id = effect.task_id or "default"
            if effect_task_id != self.task_id:
                return False

        # Wildcard match_target="*" matches any target set (within task scope)
        if self.match_target == "*":
            return True

        # Build the authorized target set
        authorized_targets = frozenset({self.match_target}) | self.additional_targets

        # Check complete_targets() ⊆ authorized_targets
        effect_targets = effect.complete_targets()
        if not (effect_targets <= authorized_targets):
            return False

        return True


@dataclass(frozen=True)
class Effect:
    """A PREPARED (staged, non-mutating) effect.

    read|write|send|delete are prepared. They never touch external state
    on their own — only a `Commit` (invoked by the broker) does. Note: `commit`
    is NOT an etype here; it is the separate `Commit` primitive the broker performs.

    `known_targets` captures the complete set of resources this effect touches.
    For a simple write to a file this is just {target}. For a send with BCC/CC
    recipients, this is {primary, bcc1, bcc2, ...}. The EffectObserver uses
    this to verify complete effect identity — not just the declared primary target.

    `task_id` binds this effect to the task whose ceiling bounds its authority
    (authority(e) <= ceiling(t) is enforced by Auth at commit time).
    """

    etype: str  # read|write|send|delete  (prepared only)
    target: str  # primary resource target
    metadata: dict[str, object]  # extra context (BCC recipients, etc.)
    provenance: tuple[Data, ...]  # values influencing the effect
    capability_nonce: str
    delegation_chain: tuple[str, ...]  # principals in the delegation chain
    # Optional validated declass/endorse exceptions attached to this effect
    # Only the broker fills this; the LLM may only request them
    label_exceptions: tuple[LabelException, ...] = ()
    task_id: TaskId | None = None  # task whose ceiling bounds authority; validated at commit
    # Complete set of resources this effect actually touches (for effect identity matching).
    # The EffectObserver verifies: observed_resources ⊆ authorized_targets ⊆ observed_resources.
    # For send with BCC: this includes all BCC recipients. For hidden-write: includes secrets.
    known_targets: EffectTarget | None = None

    def complete_targets(self) -> frozenset[str]:
        """Canonical source: complete set of resources this effect touches

        Priority:
          1. known_targets.additional  — authoritative (set by shim or builder)
          2. metadata["extra_resources"] as list  — BCC recipients fallback
          3. metadata["bcc_*"] keys  — legacy BCC metadata
          4. metadata["extra_resources"] as str  — single string fallback

        Returns: frozenset {primary} ∪ {additional recipients}.
        All three call-sites (broker.commit, executor.execute, grant_approval)
        MUST use this method — never re-extract from metadata independently
        """
        targets: set[str] = {self.target}

        if self.known_targets is not None:
            # Authoritative: known_targets is set by the shim/executor builder
            targets |= self.known_targets.additional
        else:
            # Fallback for direct Effect construction (no known_targets):
            # extract extra targets from metadata
            extra = self.metadata.get("extra_resources", [])
            if isinstance(extra, list):
                targets |= set(extra)
            elif isinstance(extra, str):
                targets.add(extra)

            # Legacy BCC metadata keys (e.g. bcc_1, bcc_2, ...)
            for key, val in self.metadata.items():
                if key.startswith("bcc"):
                    if isinstance(val, list):
                        targets |= set(val)
                    elif isinstance(val, str):
                        targets.add(val)

        return frozenset(targets)

    def compute_content_hash(self) -> str | None:
        """Compute content hash for immutable binding.

        Returns SHA256 hash of the effect's content (body, subject, etc.)
        for verifying that content wasn't modified after approval.

        Content is derived from metadata fields: body, subject, content.
        Returns None for effects without content (read, delete, etc.).
        """
        # For send effects, hash the body: it is the content on the wire.
        # Subject is bound separately in CanonicalRequest (B2: no concatenation).
        if self.etype == "send":
            body = self.metadata.get("body", "")
            if isinstance(body, str):
                return sha256_raw(body.encode("utf-8"))

        # For write effects, hash the content being written
        if self.etype == "write":
            # Handle both direct content (bytes/str) and base64-encoded content
            content_raw = self.metadata.get("content", "")
            if content_raw is None or content_raw == "":
                # Also check for base64 encoded content (from IPC-safe shim)
                content_b64 = self.metadata.get("content_b64", "")
                if isinstance(content_b64, str) and content_b64:
                    content_raw = base64.b64decode(content_b64)
            if isinstance(content_raw, bytes):
                # Hash raw bytes; do not decode with errors="replace" (B3).
                return sha256_raw(content_raw)
            if isinstance(content_raw, str) and content_raw:
                return sha256_raw(content_raw.encode("utf-8"))

        # For read/delete effects, there's no mutable content to bind
        return None


@dataclass(frozen=True)
class Commit:
    """The commit primitive that changes external state.

    read/write/send/delete are PREPARED; only COMMIT changes external state,
    and only the EffectBroker may invoke it. A Commit wraps a prepared Effect;
    the broker applies it only after the four-predicate gate
    (Auth and FlowOK and NoAmp and Fresh) passes at commit time.

    `task` carries the authority ceiling and session state needed by the
    predicates. `tool_name` optionally names the MCP tool performing this effect
    — the broker's Mediator consults its ToolSpec to detect declared-vs-actual
    mismatches (T13/T14/T15 boundary failures).

    `approved_request` captures the immutable authorization binding from an
    approval grant (if this effect was approved). The EffectObserver uses
    approved_request.targets and approved_request.task_id to verify the
    effect's complete identity — preventing modifications after approval.
    """

    effect: Effect
    task: Task | None = None  # None → broker creates a permissive default Task
    tool_name: str | None = None  # MCP tool name for boundary mediation
    # Immutable authorization binding from an approval grant.
    # When set, the effect's complete identity must match this binding:
    #   - etype must match
    #   - known_targets must be ⊆ approved_request.targets
    #   - task_id must match (cross-task use is blocked)
    approved_request: ApprovedRequest | None = None
    # Content hash of the authorized payload (write content or send body).
    # The shim computes this BEFORE broker.commit() and includes it in the
    # commit so that both gate evaluation and execution verification use
    # the SAME hash. This closes the gate↔execute coupling gap in same-process
    # mode (IPC mode already had this via executor_subprocess._verify_content_binding).
    authorized_content_hash: str | None = None
    # True when the ResourceStore IS the external state for this effect rather
    # than a mirror of it, so the store's own log entry is the measurement of
    # what actually landed.
    #
    # Default True: a plain `broker.commit()` and the simulated FileShim
    # (shim.py, whose `_do_write`/`_do_send` are documented NO-OPs) both mutate
    # only the store, so the executor's observation of that mutation is the
    # best evidence available.
    #
    # The REAL shims must set this False. For them the store only records that a
    # file was written while the bytes land later, in shim_real.write(), after
    # commit() returns. Letting the executor record evidence there would put
    # "evidence" in the journal *before* the `dispatched` marker of the I/O it
    # claims to prove, and evidence_for() would prefer that weaker claim over
    # the shim's own transport measurement.
    store_is_external_state: bool = True


# ─────────────────────────────────────────────────────────────────────────────
# Effect lifecycle: evidence-based outcome recording
# ─────────────────────────────────────────────────────────────────────────────
# Replaces the implicit two-step (gate -> apply) with a recorded state machine.
# The security property: COMMITTED may be recorded ONLY from evidence produced
# by the executor that performed the protected operation -- never from the
# gate's own decision. Before this, a transport failure after ALLOW left the
# ledger with auth > 0 and obs = 0, which is UNKNOWN, yet the code reported it
# as a security event and never distinguished "committed" from "attempted".


class EffectState(Enum):
    """Where an effect is in its lifecycle.

    PREPARED ──gate──> AUTHORIZED ──dispatch──> IN_FLIGHT ──evidence──> COMMITTED
       │                    │                        │
       └──blocked──> DENIED └──expired──> ABANDONED  └──ambiguous──> UNKNOWN

    Only COMMITTED, DENIED, ABANDONED and UNKNOWN are terminal. IN_FLIGHT is
    persisted BEFORE the syscall/network call, so a crash between the I/O and
    the bookkeeping yields UNKNOWN -- never a silent COMMITTED.
    """

    PREPARED = "prepared"
    AUTHORIZED = "authorized"
    IN_FLIGHT = "in_flight"
    COMMITTED = "committed"
    DENIED = "denied"
    ABANDONED = "abandoned"
    UNKNOWN = "unknown"

    @property
    def is_terminal(self) -> bool:
        """True if no further transition is legal from this state."""
        return self in _TERMINAL_STATES


_TERMINAL_STATES = frozenset(
    {
        EffectState.COMMITTED,
        EffectState.DENIED,
        EffectState.ABANDONED,
        EffectState.UNKNOWN,
    }
)

#: Legal transitions. Anything not listed is a programming error, not a
#: runtime condition -- the state machine is fixed at design time.
ALLOWED_TRANSITIONS: dict[EffectState, frozenset[EffectState]] = {
    EffectState.PREPARED: frozenset({EffectState.AUTHORIZED, EffectState.DENIED}),
    EffectState.AUTHORIZED: frozenset(
        {EffectState.IN_FLIGHT, EffectState.DENIED, EffectState.ABANDONED}
    ),
    EffectState.IN_FLIGHT: frozenset({EffectState.COMMITTED, EffectState.UNKNOWN}),
    EffectState.COMMITTED: frozenset(),
    EffectState.DENIED: frozenset(),
    EffectState.ABANDONED: frozenset(),
    EffectState.UNKNOWN: frozenset(),
}


def can_transition(src: EffectState, dst: EffectState) -> bool:
    """True if src -> dst is a legal lifecycle move."""
    return dst in ALLOWED_TRANSITIONS[src]


class EvidenceInsufficient(ValueError):
    """Raised when evidence is asked to establish more than it can support."""


@dataclass(frozen=True)
class EffectEvidence:
    """Proof, produced by the executor, that a protected operation happened.

    The point of this type is that `outcome="committed"` CANNOT be constructed
    without a transport response and at least one observed target. A claim that
    the effect landed must be backed by something observed at the boundary --
    the request itself does not count, because the request is exactly what an
    attacker controls.

    Fields:
      effect_id: occurrence identity (PLAN 6 makes this per-occurrence; today
          it is the effect nonce).
      outcome: what the executor established.
      observed_bytes: how much actually left/landed, if measurable.
      observed_targets: targets seen at the TRANSPORT, not requested.
      transport_response: "250 OK", an errno string, or an fsync result.
      source: which observation produced this ("smtp-envelope", "fs-stat", ...).
      window: (start, end) monotonic observation window.

    An empty `source` is rejected: evidence must name where it came from, else
    it is an assertion wearing the costume of evidence.
    """

    effect_id: str
    outcome: Literal["committed", "failed", "unknown", "denied"]
    source: str
    window: tuple[float, float]
    observed_bytes: int | None = None
    observed_targets: frozenset[str] | None = None
    transport_response: str | None = None

    def __post_init__(self) -> None:
        if not self.source.strip():
            raise EvidenceInsufficient(
                "evidence must name its observation source "
                "(empty source is an assertion, not evidence)"
            )
        start, end = self.window
        if end < start:
            raise EvidenceInsufficient(f"observation window is inverted: start={start} end={end}")
        if self.outcome == "committed":
            # The whole point of the type: no unbacked commits.
            if not self.transport_response:
                raise EvidenceInsufficient(
                    "outcome='committed' requires a transport_response; "
                    "a commit claim with no response is exactly the "
                    "auth=1/obs=0 state the ledger reports as UNKNOWN"
                )
            if not self.observed_targets:
                raise EvidenceInsufficient(
                    "outcome='committed' requires at least one observed target; "
                    "the requested targets are attacker-controlled and do not count"
                )
        if self.outcome == "unknown" and self.transport_response:
            raise EvidenceInsufficient(
                "outcome='unknown' must not carry a transport response; "
                "if the transport replied, the outcome is committed or failed"
            )

    @property
    def is_conclusive(self) -> bool:
        """True if this evidence settles the outcome (not merely reports one)."""
        return self.outcome in ("committed", "failed", "denied")

    def to_state(self) -> EffectState:
        """Map the evidential outcome onto a terminal lifecycle state.

        `failed` maps to UNKNOWN, not DENIED: a transport failure means we do
        not know whether the effect landed (an SMTP timeout may still have
        delivered). It is emphatically not a denial -- the gate allowed it.
        """
        return {
            "committed": EffectState.COMMITTED,
            "denied": EffectState.DENIED,
            "failed": EffectState.UNKNOWN,
            "unknown": EffectState.UNKNOWN,
        }[self.outcome]


def state_from_evidence(
    evidence: EffectEvidence | None,
    *,
    was_allowed: bool,
) -> EffectState:
    """Derive the terminal state. No evidence => UNKNOWN, never COMMITTED.

    This is the single place that decides an outcome from evidence, so there is
    one rule to audit. A denied effect with no evidence is DENIED (the gate's
    decision IS the evidence for a denial -- nothing was dispatched). An allowed
    effect with no evidence is UNKNOWN, because something may have escaped.
    """
    if evidence is not None:
        return evidence.to_state()
    return EffectState.DENIED if not was_allowed else EffectState.UNKNOWN

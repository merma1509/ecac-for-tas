# ECAC — Effect-Complete Authority Confinement for Tool Agents

**Executable kernel** for commit-time, effect-complete authority confinement of LLM tool agents.
Every tool-call side effect passes through a four-predicate gate
(`Auth and FlowOK and NoAmp and Fresh`); nothing mutates external state outside the gate.

> **Status:** validated executable model. Machine-checkable predicates, independently falsifiable.
> Working specification — not a production system.

## Invariant

```bash
Commit(e, t)  ==>  Auth(e, t) and FlowOK(e, t) and NoAmp(e, t) and Fresh(e, t)
```

| Predicate | What it checks                                    | Target                                    |
| --------- | ------------------------------------------------- | ----------------------------------------- |
| `Auth`    | Broker holds a root-anchored capability           | No commit without valid authority         |
| `FlowOK`  | No confidentiality leak, no low-integrity control | No forbidden flow without declass/endorse |
| `NoAmp`   | Authority chain is monotonic from `User`          | No authority amplification                |
| `Fresh`   | Capability unexpired, unrevoked, not replayed     | Stale/revoked authority not reused        |

`Fresh` is split from `Auth` because target #4 ("stale/revoked authority cannot be reused")
requires a **time-dependent** check — exactly what `Fresh(e, t)` performs at commit time.

## Architecture

```bash
IndependentEffectLedger  ← records broker.gate() + executor.apply_effect()
     ↑ broker.gate()          ↓ executor.apply_effect()
     ┌────────────────┐  ┌──────────────────────────┐
     │  EffectBroker  │  │  RestrictedResourceStore │
     │  Auth/FlowOK/  │  │  apply_effect() → F ∪ E  │
     │  NoAmp/Fresh   │  │                          │
     └────────────────┘  └──────────────────────────┘
              ↑
        executor.execute()  ← broker.commit() + shim callers unify here
```

**TCOBB (multi-process mode):** `RealFileShim` and `RealEmailShim` are the only code
that calls `open()`, `os.write()`, `smtplib`, `imaplib`. Effects are derived from **real
OS/SMTP state** — the tool cannot forge outcomes.

> **Production:** use `mode="multi-process"`. In `mode="same-process"`, direct store
> mutation bypasses the executor; the ledger returns `UNKNOWN` (never "safe").

## Run

```bash
make all          # lint + typecheck + test + held-out + comparative + experiment
make test         # pytest suite
make held-out     # 8 sealed adversarial traces
make comparative  # ECAC vs 11 baselines
make experiment   # M1–M5, H1–H3, T9–T20
make run          # T1–T20 + R1 traces
```

Or via `dev.sh`:

```bash
./dev.sh setup
./dev.sh test
./dev.sh verify    # full CI gate
```

## Findings

- **The invariant is machine-checkable.** Every commit decision produces per-predicate evidence.
- **Single mutation path.** `RestrictedResourceStore.apply_effect()` is the only call site
  for `_apply_effect()`. Both `broker.commit()` and shim callers unify in `executor.execute()`.
- **TCOBB (multi-process).** RealFileShim/RealEmailShim derive effects from real OS/SMTP state.
- **Real SMTP probe, honest about its reach.** `RCPT TO` probe → RSET → no message
  queued before commit. The probe reports which declared recipients the MTA accepts;
  it cannot see an address it was never asked about, so an undeclared recipient is
  confined by NoAmp and the capability scope, not by the probe. A hidden BCC that
  reached the MTA is caught after the fact by the oracle reading the MTA log.
- **Attachments are part of what an approval binds.** `RealEmailShim.send()` takes
  `attachments`, emits them as real MIME parts, and puts the blobs on the effect so the
  canonical request can bind their digests. The binding survives the IPC boundary: attachment
  bytes are base64-encoded by `_json_safe` there and decoded back in
  `canonical_request_from_effect`, which refuses to drop a field it cannot decode. Swapping a
  blob now moves `request_hash()` in both modes — before this, the multiprocess path silently
  discarded every attachment, so the binding was absent in the most isolated mode of all.
- **NoAmp ≠ Auth.** A forged capability that passes Auth still fails NoAmp (`owner ≠ "User"`)
- **Session Taint Mode.** `read(CONFIDENTIAL file)` taints the session; FlowOK blocks
  subsequent `send` unless a broker-recorded declass exists.
- **ToolRegistry structural enforcement.** Undeclared tool operations raise `SecurityError`
  before reaching the broker gate — closes T14 (hidden write) that the four-predicate gate
  alone cannot catch
- **Held-out evaluation:** 8/8 supplied held-out traces blocked by the gate regression (SHA-256 `e0239fbfa49c1cbe`)
- **Baseline regression:** ECAC's gate blocks all 20 supplied adversarial traces, and every
  comparator in `baselines/` misses at least one. Read this carefully: most comparators are
  **reduced models**, not deployments of the systems they are named after. Each one's enforced
  and omitted mechanisms are declared in `baselines.COMPARATOR_MECHANISMS`; a number here
  therefore measures ECAC's gate against those reduced models, and is regression coverage of
  gate logic on supplied traces — NOT a causal evaluation of mechanism effectiveness, and not a
  claim about the real systems (see "Honest limitations")
- **Matched-conditions comparison vs. the real papers.** `AIDGuard`
  (arXiv:2608.21159) and `Continuity` (arXiv:2609.05269) are rebuilt *faithful* to their
  published mechanisms — canonical request binding, provider-state revalidation, one-effect
  reservations for AID-Guard; assume–guarantee contracts, provenance commitments and finality
  permits for Continuity — not the strawman descriptions an earlier draft used. Under identical
  provisioning (each comparator gets exactly the authority ECAC's Auth would grant), on the same
  20 traces: **ECAC blocks 20/20 by check; AID-Guard 19/20 (7 check, 12 coverage); Continuity
  19/20 (8 check, 11 coverage) — both allow only T1**, for paper-faithful reasons (AID-Guard
  binds approved bytes, not data-flow labels; Continuity declares incomplete IFC itself).
  `block_basis` keeps coverage blocks out of mechanism credit;
  `tests/test_stateful_broker_comparators.py` (23 tests) pins each mechanism and each
  documented blindness.
- **Selective guarantee re-verification.** `guarantee_manifest.py` maps 18 typed assumptions
  to the 5 guarantees; a change delta selects exactly the guarantees whose support sets
  intersect it (`invalidation.py`, `change_experiments.py`). Formal result: completeness of
  selective re-verification holds *conditional on* manifest correctness (H1)
  and delta completeness (H2) — stated and proved, with the change suite as the mechanized
  test of those hypotheses. Measured: full detection at a fraction of full re-verification
  cost; fingerprint matching is cheaper only because it misses Falsifiability violations.
- **Strict policies (opt-in).** `broker.set_strict_policies()` enables
  `require_task_scoped_exceptions` (wildcard declass/endorse grants rejected) and
  `enforce_target_uniqueness` (Fresh rejects a second commit on an already-committed
  `(etype, target)` — propagated across the executor IPC boundary in multi-process mode).
  `LedgerVerdict.REPEATED_COMMIT` reports committed-effect counts exceeding
  one-per-authorization. `register_derived_provenance` mechanically re-verifies IDENTITY
  transforms over content-bound inputs (`application_verified` distinguishes verified from
  attested). All off by default; `tests/test_strict_policies.py` pins them.
- **A block count says _why_ it blocked.** `baselines.block_basis()` labels every comparison
  result `coverage` (denied because no grant covered the operation — a property of the fixture
  setup), `check` (an inspection ran and reached a verdict), or `none` (allowed).
  `summarise_basis()` totals them. Measured here: ECAC 20 by check / 0 by coverage;
  **PACT 0 by check / 14 by coverage** — every PACT denial reads `no capability for
(etype, target)`, so its score measures provisioning, not inspection; CaMeL 4, ChainCaps 3,
  Cordon 3, PathAllowlist 9, OS_Sandbox 4, FORGE 9, Allowlist 2, ArgProv 6, all by check.
  `tests/test_block_basis.py` pins the classification and fails if PACT grows a real check.
- **Adversarial workload regressions:** 17/18 supplied traces blocked; M4 benign correctly allowed
- **Independent oracle (out-of-band).** `effect_broker/oracle.py` re-derives 'did this effect
  occur?' from the real filesystem / real SMTP MTA log, never the broker store — it can refute
  a ledger that claims success the effect did not actually produce.
- **Path/host allowlist baseline (not a sandbox).** `baselines/mode_path_allowlist.py` checks
  target paths and hosts by string comparison. It was previously named
  `mode_conventional_sandbox.py` and described as "seccomp/landlock-style"; it never enforced
  either, so the claim was removed and the file renamed rather than the mechanism implemented.
- **Kernel-enforced sandbox baseline.** `baselines/mode_os_sandbox.py` is the faithful
  conventional-sandbox comparator the rename above left owing: it applies a Landlock ruleset
  (Linux) or a seatbelt profile (macOS) and lets the kernel decide, so a denied path fails
  with the kernel's own errno (`EPERM` on seatbelt, `EACCES` on Landlock) rather than a string
  mismatch. It scores **4/20** — it denies the protected paths and permits every non-file
  effect, because a file sandbox has no notion of recipient, provenance or replay. Where the
  host cannot confine it reports `mechanism="none"` and blocks nothing instead of claiming a
  protection it never observed.
  Every comparator's enforced and omitted mechanisms are listed in
  `baselines.COMPARATOR_MECHANISMS`.
- **Mechanism-level attack regressions.** Each named predicate (Auth/FlowOK/NoAmp/Fresh) is
  exercised by an attack pair (legitimate allowed + attack blocked by that predicate).

## Honest limitations

- **What is kernel-enforced, per platform.** On Linux 5.13+ with the Landlock LSM enabled, the
  executor subprocess applies a Landlock ruleset and _keeps_ the claim only if a selftest
  observes a write outside the permitted directories (`/tmp`, `/var/tmp`, `/dev/shm`, or
  `ECAC_LANDLOCK_WRITE_ROOT` when set) being denied (`EACCES`) **and** a write inside them
  succeeding — a ruleset that denies everything would otherwise read as success. On macOS there is
  **no kernel confinement**: the Python-level restricted-open wrapper and import blocklist are
  hygiene, not a security boundary. `_get_confinement_status()` names what is actually in effect,
  and `ECAC_REQUIRE_CONFINEMENT=1` makes the executor refuse to start where no kernel mechanism
  exists (off by default for local development, on in CI).
- **Read confinement is allowlisted per file, not per directory.** Landlock grants a subtree, so
  listing `/etc` as a read root also granted `/etc/shadow` and `/etc/sudoers`. Measured in a
  container, a confined process read `/etc/shadow` while the status said `restricted-open`. The
  roots no longer include `/etc`; the individual files that are needed are granted by name. If you
  run the executor with `ECAC_REQUIRE_CONFINEMENT=1`, note that **`HOME` must be outside the
  permitted write roots** (`/tmp`, `/var/tmp`, `/dev/shm`): with `HOME=/tmp` the selftest cannot
  observe a denied home read and the executor correctly refuses to start.
- **All tests ≠ real confinement.** Regression evidence, not proven protected-effect confinement
- **No pre-send discovery of an undeclared email recipient.** The RSET probe can only ask about
  recipients the tool declared, so the shim cannot refuse a BCC on its own evidence; the envelope
  arithmetic `accepted - declared` is empty by construction and stays silent for an honest probe.
  Confinement rests on NoAmp plus the capability scope, and a hidden BCC that reached the MTA is
  detected after the fact by the oracle reading the MTA log, not prevented.
- **Same-process isolation is advisory.** Direct store mutation returns `UNKNOWN`. Use multi-process mode.
- **Tool declarations require a trusted manifest.** The structural check is only as strong as
  the trust placed in the tool schema
- **Cross-task data composition not enforced.** Requires language-level taint tracking (deferred)
- **TCB expansion unquantified.** Formal TCB size argument deferred
- **Evaluation metrics (regression scope).** `effect_broker/metrics.py` reports defense
  rate, false positives/negatives, per-predicate contribution, latency percentiles,
  annotation burden, and TCB line count on a fixed labeled scenario set — regression
  metrics on supplied scenarios, not a causal estimate vs adaptive/live attackers.
- **Formal specification** implementation verified in `tests/test_formal_invariants.py`
- **These limitations are pinned, not just asserted.** `tests/test_documented_limitations.py`
  makes the three gaps this code cannot close by writing Python into facts the suite checks:
  same-process store mutation reaching external state with no gate, `socket` remaining
  importable in the subprocess (and never being claimed as confined by
  `_get_confinement_status()`), and envelope-derived occurrences carrying
  `source="smtp-envelope"`. Each test passes _while the gap exists_, so it cannot be mistaken
  for success — and closing a gap breaks the test, which forces this section to be updated
  instead of quietly going stale.

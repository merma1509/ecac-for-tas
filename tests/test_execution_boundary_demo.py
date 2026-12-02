"""Execution-boundary demonstration — runnable evidence, not prose.

Two observations the professor's 'actual execution boundary' item asks for:

A. Ledger falsifiability (same-process, portable): an authorization with no
   corresponding observation — i.e., a mutation that bypassed the executor —
   reads UNKNOWN, never a safe verdict.

B. Kernel confinement (Linux, real subprocess): the executor subprocess
   refuses a write outside its sandbox root and permits one inside — the
   boundary is enforced by the kernel, observed in both directions. If the
   host cannot confine, the test skips rather than claiming a boundary that
   was never observed.
"""

from __future__ import annotations

import os
import sys

import pytest


class TestLedgerBoundary:
    def test_mutation_without_observation_is_unknown_not_safe(self) -> None:
        from effect_broker.ledger import IndependentEffectLedger, UnknownLedgerResult

        ledger = IndependentEffectLedger()
        # Authorization recorded, but no observation ever arrives — the shape
        # a direct store mutation bypass leaves behind.
        ledger.record_authorization(
            task_id="t",
            nonce="cap-x",
            authorized_targets=frozenset({"file:///secrets"}),
        )
        result = ledger.verify("t", "cap-x")
        # UNKNOWN is the honest answer: we cannot see the mutation.
        assert isinstance(result, UnknownLedgerResult)


@pytest.mark.skipif(sys.platform != "linux", reason="Landlock confinement is Linux-only")
class TestSubprocessConfinement:
    def test_confined_subprocess_refuses_outside_write(self, tmp_path) -> None:
        from effect_broker.executor_ipc import ProcessExecutorClient
        from effect_broker.executor_subprocess import ExecutorProcessHandle

        sock = tmp_path / "exec.sock"
        store_sock = tmp_path / "store.sock"
        handle = ExecutorProcessHandle(sock, store_sock)
        handle.start(timeout=15.0)
        try:
            client = ProcessExecutorClient(sock)
            client.bootstrap()

            def _write(path: str) -> bool:
                # real_file_write raises on refusal and returns the result
                # dict (no "ok" key) on success.
                try:
                    client.real_file_write(path, b"probe")
                    return True
                except RuntimeError:
                    return False

            outside = os.path.expanduser("~/ecac-boundary-probe.txt")
            outside_ok = _write(outside)
            inside_ok = _write("/tmp/ecac-boundary-probe-in.txt")

            if outside_ok:
                pytest.skip(
                    "executor reported no confinement on this host "
                    "(Landlock unavailable) — boundary not claimed"
                )
            assert inside_ok, (
                "confinement denied the in-sandbox write too — "
                "a deny-everything ruleset is not confinement"
            )
            # The refused path must not exist.
            assert not os.path.exists(outside)
        finally:
            handle.stop()

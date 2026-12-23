#!/usr/bin/env python3
"""Verify ABI v4 registration, v3/v5/unknown-cap rejection, boundaries, and unload/reload."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_AA.parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import RespError, ValkeyNode  # noqa: E402


def main() -> int:
    src_c = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="aa_abi_mod_") as td:
        so_path = Path(td) / "crdt_abi_probe.so"
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src_c), "-o", str(so_path)],
            check=True,
        )
        # 1. ABI v4 validation, boundary IDs (0, 1, 31, 32, 200, 255), live-key unload guard.
        node = ValkeyNode(aa_enabled=False, extra_args=["--enable-module-command", "yes", "--loadmodule", str(so_path)])
        try:
            node.start()
            with node.client() as c:
                # ABI-01/02: v3 and v5 modules must be rejected (VALKEYMODULE_ERR == 1).
                assert c.cmd("abiprobe.badabi", "3") == 1
                assert c.cmd("abiprobe.badabi", "5") == 1
                # Unknown capability bit (1ULL << 62) must be rejected.
                assert c.cmd("abiprobe.badcap") == 1
                # ABI-03: missing required callbacks rejected.
                for idx in range(4):
                    assert c.cmd("abiprobe.misscb", str(idx)) == 1
                # ABI-04: id=0 and duplicate active id=2 rejected; 1, 31, 32, 200, 255 accepted.
                assert c.cmd("abiprobe.regid", "0") == 1
                assert c.cmd("abiprobe.regid", "2") == 1
                for ok_id in ("1", "31", "32", "200", "255"):
                    assert c.cmd("abiprobe.regid", ok_id) == 0, f"expected id={ok_id} accepted"
                # Live-key unload guard.
                assert c.cmd("abiprobe.set", "k1", "v1") == "OK"
                try:
                    c.cmd("abiprobe.unreg")
                    raise AssertionError("Expected unregister refusal with live CRDT key")
                except RespError as exc:
                    assert "live-crdt-keys" in str(exc), exc
                try:
                    c.cmd("MODULE", "UNLOAD", "crdt_abi_probe")
                    raise AssertionError("Expected MODULE UNLOAD refusal with live CRDT key")
                except RespError as exc:
                    assert "live CRDT keys" in str(exc) or "module-side data" in str(exc), exc
                assert c.cmd("DEL", "k1") == 1
                assert c.cmd("abiprobe.unreg") == "OK"
                # Re-register after unregister succeeds.
                assert c.cmd("abiprobe.rereg", "200", "0") == 0
            log_text = node.read_log()
            assert "incompatible CRDT module ABI version 3 (expected 4)" in log_text, log_text
            assert "incompatible CRDT module ABI version 5 (expected 4)" in log_text, log_text
            assert "unknown capability bits" in log_text, log_text
        finally:
            node.stop()

        # 2. Runtime MODULE LOAD / register under merge-post-gc rejects CAP_REQUIRES_DESTRUCTIVE_REJOIN (1),
        #    while CAP_NONE (0) loads cleanly.
        node2 = ValkeyNode(
            aa_enabled=True,
            deployment_id=1,
            extra_args=["--enable-module-command", "yes", "--aa-fenced-rejoin-policy", "merge-post-gc"],
        )
        try:
            node2.start()
            with node2.client() as c:
                # CAP_REQUIRES_DESTRUCTIVE_REJOIN (1) rejected fail-closed.
                try:
                    c.cmd("MODULE", "LOAD", str(so_path), "200", "1")
                    raise AssertionError("Expected MODULE LOAD reject for destructive-rejoin cap under merge-post-gc")
                except RespError as exc:
                    assert "enable-module-command" not in str(exc), exc
                # CAP_NONE (0) accepted under merge-post-gc.
                assert c.cmd("MODULE", "LOAD", str(so_path), "201", "0") == "OK"
                # Re-registration with CAP_REQUIRES_DESTRUCTIVE_REJOIN fails under merge-post-gc.
                assert c.cmd("abiprobe.rereg", "200", "1") == 1
            log2 = node2.read_log()
            assert "merge-post-gc" in log2, log2
        finally:
            node2.stop()

        print("PASS test_crdt_abi_lifecycle (ABI-01..04 + merge-post-gc load guard)")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Verify ABI v3 registration, wrong-version rejection, and live-key unload guard."""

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
        node = ValkeyNode(aa_enabled=False, extra_args=["--loadmodule", str(so_path)])
        try:
            node.start()
            with node.client() as c:
                # Wrong ABI version must be rejected (VALKEYMODULE_ERR == 1).
                assert c.cmd("abiprobe.badabi") == 1
                # Create a live key holding the CRDT module type.
                assert c.cmd("abiprobe.set", "k1", "v1") == "OK"
                # Unregister and MODULE UNLOAD must both refuse while key exists.
                try:
                    c.cmd("abiprobe.unreg")
                    raise AssertionError("Expected unregister refusal with live CRDT key")
                except RespError:
                    pass
                try:
                    c.cmd("MODULE", "UNLOAD", "crdt_abi_probe")
                    raise AssertionError("Expected MODULE UNLOAD refusal with live CRDT key")
                except RespError:
                    pass
                # Deleting the live key must allow clean unregister.
                assert c.cmd("DEL", "k1") == 1
                assert c.cmd("abiprobe.unreg") == "OK"
            print("PASS test_crdt_abi_lifecycle (4/4 checks)")
            return 0
        finally:
            node.stop()


if __name__ == "__main__":
    raise SystemExit(main())

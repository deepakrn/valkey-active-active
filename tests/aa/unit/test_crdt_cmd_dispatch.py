#!/usr/bin/env python3
"""Verify GET, MGET, TYPE, and non-AA read routing through CRDT module hooks."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_AA.parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import ValkeyNode  # noqa: E402


def main() -> int:
    src_c = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="aa_disp_mod_") as td:
        so_path = Path(td) / "crdt_dispatch_probe.so"
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src_c), "-o", str(so_path)],
            check=True,
        )
        for aa_enabled in (False, True):
            node = ValkeyNode(aa_enabled=aa_enabled, deployment_id=1, extra_args=["--loadmodule", str(so_path)])
            try:
                node.start()
                with node.client() as c:
                    assert c.cmd_str("SET", "plain", "hello") == "OK"
                    assert c.cmd_str("GET", "plain") == "hello"
                    assert c.cmd_str("TYPE", "plain") == "string"
                    assert c.cmd_str("crdtdisp.set", "ck", "42") == "OK"
                    assert c.cmd_str("GET", "ck") == "42"
                    assert c.cmd_str("MGET", "plain", "ck", "missing") == ["hello", "42", None]
                    assert c.cmd_str("TYPE", "ck") == "string"
            finally:
                node.stop()
        print("PASS test_crdt_cmd_dispatch (aa_enabled=False and True)")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Verify CAP_LAZY_GET_REPLY dispatch, TYPE routing, C16 clash tracking, and aa-enabled=no parity."""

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
    with tempfile.TemporaryDirectory(prefix="aa_disp_mod_") as td:
        so_path = Path(td) / "crdt_dispatch_probe.so"
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src_c), "-o", str(so_path)],
            check=True,
        )
        for aa_enabled in (False, True):
            kwargs = {"aa_enabled": aa_enabled, "extra_args": ["--loadmodule", str(so_path)]}
            if aa_enabled:
                kwargs["deployment_id"] = 1
            node = ValkeyNode(**kwargs)
            try:
                node.start()
                with node.client() as c:
                    # Native string unaffected.
                    assert c.cmd_str("SET", "plain", "hello") == "OK"
                    assert c.cmd_str("GET", "plain") == "hello"
                    assert c.cmd_str("TYPE", "plain") == "string"

                    # Non-"string" type with CAP_LAZY_GET_REPLY serves GET/MGET lazily.
                    assert c.cmd_str("crdtdisp.set", "ck", "42") == "OK"
                    assert c.cmd_str("GET", "ck") == "42"
                    assert c.cmd_str("TYPE", "ck") == "widget_maint"

                    # CAP_NONE control does NOT get lazy GET/MGET.
                    assert c.cmd_str("crdtdisp.plain", "pk", "99") == "OK"
                    assert c.cmd_str("TYPE", "pk") == "widget_plain"
                    try:
                        c.cmd_str("GET", "pk")
                        raise AssertionError("Expected WRONGTYPE on CAP_NONE key GET")
                    except RespError as exc:
                        assert "WRONGTYPE" in str(exc), exc
                    assert c.cmd_str("MGET", "plain", "ck", "pk", "missing") == ["hello", "42", None, None]

                    # C16: local CRDT write overwriting a native non-string key increments type clash counter.
                    if aa_enabled:
                        before_clash = int(c.aa_info().get("type_clash_total", c.aa_info().get("aa_type_clash_total", "0")))
                        assert c.cmd_str("CONFIG", "SET", "aa-lww-fallback-on-collections", "yes") == "OK"
                        assert c.cmd("HSET", "hk", "f", "v") == 1
                        assert c.cmd_str("CONFIG", "SET", "aa-lww-fallback-on-collections", "no") == "OK"
                        assert c.cmd_str("crdtdisp.set", "hk", "77") == "OK"
                        info_after = c.aa_info()
                        after_clash = int(info_after.get("type_clash_total", info_after.get("aa_type_clash_total", "0")))
                        assert after_clash == before_clash + 1, f"expected clash {before_clash+1}, got {after_clash}: {info_after}"
            finally:
                node.stop()
        print("PASS test_crdt_cmd_dispatch (CAP-04 + C16 + aa_enabled=False/True)")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

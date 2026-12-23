#!/usr/bin/env python3
"""Verify CRDT GC horizon callback and PN-Counter merge-post-gc config rejection."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_AA.parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    RespError,
    ValkeyNode,
    encode_resp,
    make_test_uuid,
    open_authenticated_aa_peer,
    parse_v_repl2,
    wait_until,
)


def main() -> int:
    src_c = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="aa_gc_mod_") as td:
        so_path = Path(td) / "crdt_gc_probe.so"
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src_c), "-o", str(so_path)],
            check=True,
        )
        node = ValkeyNode(aa_enabled=True, deployment_id=1, extra_args=["--loadmodule", str(so_path)])
        peer_sock = None
        try:
            node.start()
            with node.client() as c:
                # merge-post-gc must be rejected when a PN-Counter-compatible CRDT is registered.
                try:
                    c.cmd("CONFIG", "SET", "aa-fenced-rejoin-policy", "merge-post-gc")
                    raise AssertionError("Expected rejection for merge-post-gc with PN-Counter loaded")
                except RespError:
                    pass
                assert c.cmd_str("SET", "seed", "1") == "OK"
                assert c.cmd_str("gcprobe.set", "pnk") == "OK"
                info = c.aa_info()
                self_sid = info["aa_shard_id"]
                self_hlc = int(info["last_hlc"])
                vr2 = parse_v_repl2(info.get("v_repl2", ""))
                self_off = vr2[self_sid][3]
            peer_id = make_test_uuid(2)
            peer_sock, _ = open_authenticated_aa_peer(node, peer_id, peer_deployment_id=2)
            v_repl = f"{self_sid}={self_off}@{self_hlc},{peer_id}=0@{self_hlc}"
            peer_sock.send_raw(encode_resp("REPLCONF", "aa-ack", peer_id, str(self_hlc), v_repl))
            with node.client() as c:
                wait_until(
                    lambda: c.cmd("gcprobe.stats")[0] >= 1,
                    timeout=3.0,
                    desc="aaCrdtCronGc invokes gc_tombstones callback",
                )
            print("PASS test_crdt_gc_slot_export (2/2 checks)")
            return 0
        finally:
            if peer_sock:
                peer_sock.close()
            node.stop()


if __name__ == "__main__":
    raise SystemExit(main())

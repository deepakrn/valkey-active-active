#!/usr/bin/env python3
"""Verify CRDT GC horizon callback and CAP_REQUIRES_DESTRUCTIVE_REJOIN policy (CAP-01..03)."""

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
    encode_aa_ack_v2,
    encode_resp,
    fmt_ack_v2_entry,
    make_test_uuid,
    open_authenticated_aa_peer,
    parse_v_repl2,
    run_server_expect_exit,
    wait_until,
)


def main() -> int:
    src_c = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="aa_gc_mod_") as td:
        td_path = Path(td)
        so_path = td_path / "crdt_gc_probe.so"
        agnostic_so = td_path / "crdt_agnostic_probe.so"
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src_c), "-o", str(so_path)],
            check=True,
        )
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(Path(__file__).parent / "crdt_agnostic_probe.c"), "-o", str(agnostic_so)],
            check=True,
        )

        # CAP-01: widget_plain (id=201, CAP_NONE) starts and switches to merge-post-gc cleanly.
        node_plain = ValkeyNode(
            aa_enabled=True,
            deployment_id=1,
            extra_args=["--loadmodule", str(so_path), "plain", "--aa-fenced-rejoin-policy", "merge-post-gc"],
        )
        try:
            node_plain.start()
            with node_plain.client() as c:
                assert c.cmd_str("CONFIG", "SET", "aa-fenced-rejoin-policy", "merge-post-gc") == "OK"
        finally:
            node_plain.stop()

        # CAP-02: widget_maint (id=200, CAP_REQUIRES_DESTRUCTIVE_REJOIN) fails startup under merge-post-gc
        #         with generic capability wording (no "pn-counter").
        cap02_dir = td_path / "cap02"
        cap02_dir.mkdir()
        rc, log = run_server_expect_exit(
            cap02_dir,
            deployment_id=1,
            load_crdt=False,
            extra_args=["--loadmodule", str(so_path), "--aa-fenced-rejoin-policy", "merge-post-gc"],
        )
        assert rc == 1, f"expected clean exit rc=1, got {rc}: {log}"
        assert "merge-post-gc" in log.lower(), log
        assert "pn-counter" not in log.lower(), log

        # CAP-03 + GC callback: widget_maint blocks CONFIG SET merge-post-gc; unregistering clears cap so
        # CONFIG SET succeeds; runtime MODULE LOAD of maint is rejected while merge-post-gc is active.
        node = ValkeyNode(
            aa_enabled=True,
            deployment_id=1,
            extra_args=["--enable-module-command", "yes", "--loadmodule", str(so_path)],
        )
        peer_sock = None
        try:
            node.start()
            with node.client() as c:
                try:
                    c.cmd("CONFIG", "SET", "aa-fenced-rejoin-policy", "merge-post-gc")
                    raise AssertionError("Expected rejection for merge-post-gc with widget_maint loaded")
                except RespError as exc:
                    msg = str(exc).lower()
                    assert "merge-post-gc" in msg and "pn-counter" not in msg, exc

                assert c.cmd_str("SET", "seed", "1") == "OK"
                assert c.cmd_str("gcprobe.set", "wk") == "OK"
                info = c.aa_info()
                self_sid = info["aa_shard_id"]
                self_replid = info["aa_origin_replid"]
                self_epoch = int(info["aa_failover_epoch"])
                self_hlc = int(info["last_hlc"])
                vr2 = parse_v_repl2(info.get("v_repl2", ""))
                self_off = vr2[self_sid][3]
            peer_id = make_test_uuid(2)
            peer_replid = "2" * 40
            peer_sock, _ = open_authenticated_aa_peer(node, peer_id, peer_deployment_id=2, replid=peer_replid)
            v_repl = ",".join([
                fmt_ack_v2_entry(self_sid, self_epoch, self_replid, self_off, self_hlc),
                fmt_ack_v2_entry(peer_id, 0, peer_replid, 0, self_hlc),
            ])
            peer_sock.send_raw(encode_aa_ack_v2(peer_id, self_hlc, v_repl, peer_replid, 0))
            with node.client() as c:
                wait_until(
                    lambda: c.cmd("gcprobe.stats")[0] >= 1,
                    timeout=3.0,
                    desc="aaCrdtCronGc invokes gc_tombstones callback",
                )
                # Delete live key, unregister widget_maint -> merge-post-gc now succeeds.
                assert c.cmd("DEL", "wk") == 1
                assert c.cmd_str("gcprobe.unreg") == "OK"
                assert c.cmd_str("CONFIG", "SET", "aa-fenced-rejoin-policy", "merge-post-gc") == "OK"
                # Loading widget_maint (CAP_REQUIRES_DESTRUCTIVE_REJOIN) while merge-post-gc is active fails closed.
                try:
                    c.cmd("MODULE", "LOAD", str(agnostic_so), "maint")
                    raise AssertionError("Expected MODULE LOAD reject for widget_maint under merge-post-gc")
                except RespError as exc:
                    assert "enable-module-command" not in str(exc), exc
                # Loading widget_plain (CAP_NONE) succeeds under merge-post-gc.
                assert c.cmd("MODULE", "LOAD", str(agnostic_so), "plain") == "OK"
            assert "merge-post-gc" in node.read_log().lower()
            print("PASS test_crdt_gc_slot_export (CAP-01..03 + GC callback)")
            return 0
        finally:
            if peer_sock:
                peer_sock.close()
            node.stop()


if __name__ == "__main__":
    raise SystemExit(main())

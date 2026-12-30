#!/usr/bin/env python3
"""E2E tests for PSYNC_AA per-origin replay, origin AOF restart, and failover rotation."""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_FLAG_SPLIT_RECONCILED,
    AA_OP_LWW_BLIND,
    ValkeyNode,
    deployment_mask_bit,
    encode_resp,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    parse_v_repl2,
    wait_until,
)


def _add_bidir(a: ValkeyNode, sa: str, b: ValkeyNode, sb: str) -> None:
    with a.client() as ca, b.client() as cb:
        assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", b.port, sb) == "OK"
        assert cb.cmd("AA", "PEER", "ADD", "127.0.0.1", a.port, sa) == "OK"


def test_psync_per_origin_replay_and_validation() -> None:
    """PSYNC_AA replays only unseen bytes per origin and fails closed on duplicates/omissions."""
    with ValkeyNode(deployment_id=1) as d1, ValkeyNode(deployment_id=2) as d2:
        s1, s2 = d1.fetch_shard_id(), d2.fetch_shard_id()
        _add_bidir(d1, s1, d2, s2)
        with d1.client() as c1, d2.client() as c2:
            wait_until(
                lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="d1-d2 ONLINE",
            )
            for i in range(50):
                c1.cmd("SET", f"p:k{i}", f"val{i}")
            wait_until(lambda: c2.cmd_str("GET", "p:k49") == "val49", timeout=6.0, desc="d2 caught up")
            info1 = c1.aa_info()
            info2 = c2.aa_info()
            r1 = info1["aa_origin_replid"]
            e1 = info1["aa_failover_epoch"]
            r2 = info2["aa_origin_replid"]
            e2 = info2["aa_failover_epoch"]
            off1 = parse_v_repl2(info2["v_repl2"])[s1][3]
            off2 = 0
            # Write one more key so we can test mid-offset replay strictly for (off1, off1_new].
            c1.cmd("SET", "p:after", "mid_val")
            wait_until(lambda: c2.cmd_str("GET", "p:after") == "mid_val", timeout=6.0, desc="p:after replicated")
            off1_new = parse_v_repl2(c2.aa_info()["v_repl2"])[s1][3]
            assert off1_new > off1

        u3 = make_test_uuid(3)

        def send_psync(pairs: list[str]) -> tuple[str, bytes]:
            with d2.client() as c:
                assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", u3, "deployment-id", "3") == "OK"
                c.send_raw(encode_resp("PSYNC_AA", u3, "3" * 40, "0", str(len(pairs)), *pairs))
                line = c.read_line().decode("utf-8", errors="replace")
                trailing = bytes(c._buf)
                c._buf.clear()
                c.sock.settimeout(0.25)
                try:
                    while True:
                        chunk = c.sock.recv(4096)
                        if not chunk:
                            break
                        trailing += chunk
                except OSError:
                    pass
                return line, trailing

        # Caught-up foreign origin gets +CONTINUE_AA with zero trailing bytes.
        rep, trail = send_psync([f"{s2}:{r2}:{e2}:{off2}", f"{s1}:{r1}:{e1}:{off1_new}"])
        assert rep.startswith("+CONTINUE_AA "), rep
        assert trail == b"", f"expected 0 trailing bytes, got {len(trail)}"

        # Mid-offset replays strictly (off1, off1_new] (exactly 1 AAFRAME for p:after).
        rep_mid, trail_mid = send_psync([f"{s2}:{r2}:{e2}:{off2}", f"{s1}:{r1}:{e1}:{off1}"])
        assert rep_mid.startswith("+CONTINUE_AA "), rep_mid
        assert trail_mid.count(b"AAFRAME") == 1 and b"p:after" in trail_mid, f"bad mid replay: {len(trail_mid)} B"

        # Duplicate foreign origin fails closed to +FULLRESYNC_AA.
        rep_dup, _ = send_psync([
            f"{s2}:{r2}:{e2}:{off2}",
            f"{s1}:{r1}:{e1}:{off1_new}",
            f"{s1}:{r1}:{e1}:{off1_new}",
        ])
        assert rep_dup.startswith("+FULLRESYNC_AA "), rep_dup
    print("  PASS test_psync_per_origin_replay_and_validation")


def test_origin_aof_restart_without_bgrewriteaof() -> None:
    """Restarting origin under appendfsync=always without BGREWRITEAOF preserves monotonic offset."""
    with tempfile.TemporaryDirectory(prefix="aa-orig-restart-") as td:
        d1_dir = Path(td) / "d1"
        d1_dir.mkdir()
        u1 = make_test_uuid(1)
        with (
            ValkeyNode(
                data_dir=d1_dir,
                deployment_id=1,
                shard_uuid=u1,
                extra_args=["--appendonly", "yes", "--appendfsync", "always"],
            ) as d1,
            ValkeyNode(deployment_id=2) as d2,
            ValkeyNode(deployment_id=3) as d3,
        ):
            s2, s3 = d2.fetch_shard_id(), d3.fetch_shard_id()
            _add_bidir(d1, u1, d2, s2)
            _add_bidir(d2, s2, d3, s3)
            with d1.client() as c1, d3.client() as c3:
                wait_until(lambda: any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")), timeout=8.0, desc="chain ONLINE")
                for i in range(4):
                    c1.cmd("SET", f"or:pre{i}", f"v{i}")
                wait_until(lambda: c3.cmd_str("GET", "or:pre3") == "v3", timeout=6.0, desc="pre keys synced")
                off_before = parse_v_repl2(c1.aa_info()["v_repl2"])[u1][3]
                assert off_before > 0

        # Restart origin D1 without BGREWRITEAOF while D2/D3 stay online.
        with (
            ValkeyNode(
                data_dir=d1_dir,
                deployment_id=1,
                shard_uuid=u1,
                extra_args=["--appendonly", "yes", "--appendfsync", "always"],
            ) as d1,
            ValkeyNode(deployment_id=2) as d2,
            ValkeyNode(deployment_id=3) as d3,
        ):
            s2, s3 = d2.fetch_shard_id(), d3.fetch_shard_id()
            _add_bidir(d1, u1, d2, s2)
            _add_bidir(d2, s2, d3, s3)
            with d1.client() as c1, d2.client() as c2, d3.client() as c3:
                wait_until(lambda: any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")), timeout=8.0, desc="reconnected")
                c1.cmd("SET", "or:after", "ok")
                vr1 = parse_v_repl2(c1.aa_info()["v_repl2"])[u1]
                assert vr1[3] > off_before, f"offset regressed: {vr1[3]} <= {off_before}"
                assert vr1[4] <= vr1[3]
                wait_until(
                    lambda: c2.cmd_str("GET", "or:after") == "ok" and c3.cmd_str("GET", "or:after") == "ok",
                    timeout=8.0,
                    desc="post-restart write reached d2 and d3",
                )
    print("  PASS test_origin_aof_restart_without_bgrewriteaof")


def _canon_frame_len(hdr: bytes, *sub_args: str) -> int:
    return len(encode_resp("AAFRAME", hdr, *sub_args))


def test_higher_epoch_failover_rotation_behind_hub() -> None:
    """Higher-epoch foreign failover rotates hub backlog cleanly while equal-epoch stays isolated."""
    with ValkeyNode(deployment_id=2) as d2, ValkeyNode(deployment_id=3) as d3:
        s2, s3 = d2.fetch_shard_id(), d3.fetch_shard_id()
        _add_bidir(d2, s2, d3, s3)
        with d2.client() as c2, d3.client() as c3:
            wait_until(
                lambda: any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="d2-d3 ONLINE",
            )
            u1 = make_test_uuid(1)
            ra, rb, rc = "a" * 40, "b" * 40, "c" * 40
            t0 = int(c2.aa_info()["last_hlc"])

            from aa_testlib import open_authenticated_aa_peer
            p1, _ = open_authenticated_aa_peer(d2, u1, peer_deployment_id=1, replid=ra, epoch=1)
            try:
                def send_frame(op, dep, flags, hlc, sid, replid, ep, *sub):
                    dummy = pack_aaframe_hdr_v4(
                        op_type=op, deployment_id=dep, dbid=0, flags=flags,
                        hlc=hlc, shard_id=sid, seen_mask=deployment_mask_bit(dep),
                        failover_epoch=ep, origin_offset=0, origin_replid=replid,
                    )
                    flen = _canon_frame_len(dummy, *sub)
                    hdr = pack_aaframe_hdr_v4(
                        op_type=op, deployment_id=dep, dbid=0, flags=flags,
                        hlc=hlc, shard_id=sid, seen_mask=deployment_mask_bit(dep),
                        failover_epoch=ep, origin_offset=flen, origin_replid=replid,
                    )
                    p1.send_raw(encode_resp("AAFRAME", hdr, *sub))

                # Run A at epoch 1.
                send_frame(AA_OP_LWW_BLIND, 1, 0, t0 + 10, u1, ra, 1, "SET", "fo:k0", "va")
                wait_until(lambda: c2.cmd_str("GET", "fo:k0") == "va" and c3.cmd_str("GET", "fo:k0") == "va",
                           timeout=5.0, desc="fo:k0 applied")
                forks_before = int(c2.aa_info()["fork_detected_total"])

                # Higher-epoch Run B rotates lineage cleanly with zero fork increment.
                send_frame(AA_OP_LWW_BLIND, 1, 0, t0 + 20, u1, rb, 2, "SET", "fo:k1", "vb")
                wait_until(lambda: c2.cmd_str("GET", "fo:k1") == "vb" and c3.cmd_str("GET", "fo:k1") == "vb",
                           timeout=5.0, desc="fo:k1 applied")
                assert int(c2.aa_info()["fork_detected_total"]) == forks_before
                vr2 = parse_v_repl2(c2.aa_info()["v_repl2"])[u1]
                assert vr2[1] == rb and vr2[2] == 2

                # Delayed Run A at lower epoch 0 does not regress Run B.
                send_frame(AA_OP_LWW_BLIND, 1, 0, t0 + 25, u1, ra, 0, "SET", "fo:old", "v_old")
                time.sleep(0.15)
                vr2 = parse_v_repl2(c2.aa_info()["v_repl2"])[u1]
                assert vr2[1] == rb and vr2[2] == 2

                # Equal-epoch distinct Run C triggers fork isolation.
                forks_mid = int(c2.aa_info()["fork_detected_total"])
                send_frame(AA_OP_LWW_BLIND, 1, 0, t0 + 30, u1, rc, 2, "SET", "fo:fork", "vc")
                wait_until(lambda: int(c2.aa_info()["fork_detected_total"]) == forks_mid + 1,
                           timeout=5.0, desc="equal-epoch fork detected")

                # SPLIT_RECONCILED higher-epoch does not rotate lineage.
                send_frame(AA_OP_LWW_BLIND, 1, AA_FLAG_SPLIT_RECONCILED, t0 + 40, u1, rc, 3, "SET", "fo:sp", "vs")
                time.sleep(0.15)
                vr2_after = parse_v_repl2(c2.aa_info()["v_repl2"])[u1]
                assert vr2_after[1] == rb and vr2_after[2] == 2

                # Self-origin higher epoch still zombie-fences self.
                send_frame(AA_OP_LWW_BLIND, 2, 0, t0 + 50, s2, rc, 99, "SET", "fo:z", "1")
                wait_until(lambda: int(c2.aa_info()["aa_zombie_write_fenced"]) == 1,
                           timeout=3.0, desc="self zombie-fenced")
            finally:
                p1.close()
    print("  PASS test_higher_epoch_failover_rotation_behind_hub")


def main() -> int:
    test_psync_per_origin_replay_and_validation()
    test_origin_aof_restart_without_bgrewriteaof()
    test_higher_epoch_failover_rotation_behind_hub()
    print("PASS test_relay_failover_rotation (3/3)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

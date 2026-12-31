#!/usr/bin/env python3
"""Verify remote CRDT merge, classify_delta, maintenance post-conditions, and fail-closed paths."""

from __future__ import annotations

import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_AA.parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_OP_CRDT_DELTA,
    AA_OP_CRDT_STATE,
    AA_OP_LWW_BLIND,
    AA_OP_TOMBSTONE,
    MockAAPeerServer,
    RespError,
    ValkeyNode,
    deployment_mask_bit,
    encode_aa_ack_v2,
    encode_resp,
    fmt_ack_v2_entry,
    hlc_pack,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    parse_v_repl2,
    parse_v_repl2,
    run_server_expect_exit,
    wait_until,
)


def make_maint_frame(mode: int = 0) -> bytes:
    return bytes([0xAA, 0x01, 0x00, 0x00, mode]) + b"\x00" * 11


def build_so(src: Path, out: Path) -> None:
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src), "-o", str(out)],
        check=True,
    )


def _send_and_sync(node: ValkeyNode, mock: MockAAPeerServer, sid: str, dep: int, replid: str, bar_seq: int, *args) -> None:
    mock.send_frame(*args)
    bk = f"__bar:{bar_seq}"
    bh = pack_aaframe_hdr_v4(
        op_type=AA_OP_LWW_BLIND, dbid=0, flags=0, hlc=hlc_pack(int(time.time() * 1000), bar_seq),
        deployment_id=249, shard_id=make_test_uuid(249), seen_mask=0,
        origin_offset=0, origin_replid=f"{249:040x}",
    )
    mock.send_frame("AAFRAME", bh, "SET", bk, str(bar_seq))
    with node.client() as c:
        wait_until(lambda: c.cmd_str("GET", bk) == str(bar_seq), timeout=4.0, desc=f"barrier {bk}")


def _send_bad_via_fresh_peer(node: ValkeyNode, sid: str, dep: int, replid: str, *args) -> None:
    with MockAAPeerServer(sid, peer_deployment_id=dep, peer_replid=replid) as m:
        m.attach(node)
        try:
            m.send_frame(*args)
            m.wait_closed(timeout=3.0)
        finally:
            with node.client() as c:
                c.cmd("AA", "PEER", "DEL", "127.0.0.1", str(m.port))


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aa_merge_mod_") as td:
        td_path = Path(td)
        merge_so = td_path / "crdt_merge_probe.so"
        agnostic_so = td_path / "crdt_agnostic_probe.so"
        build_so(Path(__file__).with_suffix(".c"), merge_so)
        build_so(Path(__file__).parent / "crdt_agnostic_probe.c", agnostic_so)

        # 1. Happy-path delta/state/tombstone test with ABI v4 over genuine MockAAPeerServer.
        with ValkeyNode(aa_enabled=True, deployment_id=1, extra_args=["--loadmodule", str(merge_so)]) as node:
            peer_sid = make_test_uuid(2)
            peer_replid = f"{2:040x}"
            with MockAAPeerServer(peer_sid, peer_deployment_id=2, peer_replid=peer_replid) as mock:
                mock.attach(node)
                with node.client() as c:
                    h1 = pack_aaframe_hdr_v4(
                        op_type=AA_OP_CRDT_DELTA, dbid=0, flags=(2 << 8), hlc=hlc_pack(2000, 1),
                        deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                        origin_offset=1, origin_replid=peer_replid,
                    )
                    mock.send_frame("AAFRAME", h1, "mk", "delta1")
                    wait_until(lambda: c.cmd_str("mergeprobe.stat", "mk") == ["delta1", 1, 0, 0], timeout=4.0, desc="delta1")

                    h2 = pack_aaframe_hdr_v4(
                        op_type=AA_OP_CRDT_STATE, dbid=0, flags=(2 << 8), hlc=hlc_pack(2000, 2),
                        deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                        origin_offset=2, origin_replid=peer_replid,
                    )
                    mock.send_frame("AAFRAME", h2, "mk", "state2")
                    wait_until(lambda: c.cmd_str("mergeprobe.stat", "mk") == ["state2", 1, 1, 0], timeout=4.0, desc="state2")

                    h3 = pack_aaframe_hdr_v4(
                        op_type=AA_OP_TOMBSTONE, dbid=0, flags=0, hlc=hlc_pack(2000, 3),
                        deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                        origin_offset=3, origin_replid=peer_replid,
                    )
                    mock.send_frame("AAFRAME", h3, "DEL", "mk")
                    wait_until(lambda: c.cmd_str("mergeprobe.stat", "mk") == ["state2", 1, 1, 1], timeout=4.0, desc="tombstone")

        # 2. BAD-06 (C1): No CRDT module loaded -> AA_OP_CRDT_DELTA and AA_OP_CRDT_STATE fail closed.
        with ValkeyNode(aa_enabled=True, deployment_id=1) as node_nomod:
            peer_sid = make_test_uuid(2)
            peer_replid = f"{2:040x}"
            for op in (AA_OP_CRDT_DELTA, AA_OP_CRDT_STATE):
                h = pack_aaframe_hdr_v4(
                    op_type=op, dbid=0, flags=(200 << 8), hlc=hlc_pack(3000, 1),
                    deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                    origin_offset=1, origin_replid=peer_replid,
                )
                _send_bad_via_fresh_peer(node_nomod, peer_sid, 2, peer_replid, "AAFRAME", h, "k", "payload")
            with node_nomod.client() as c:
                vr2_str = c.aa_info()["v_repl2"]
                vr2 = parse_v_repl2(vr2_str) if vr2_str else {}
                assert peer_sid not in vr2 or vr2[peer_sid][3] == 0, f"v_repl2 advanced on C1 fail: {vr2}"
                assert "no crdt module" in node_nomod.read_log().lower()

        # 3. Synthetic type-agnostic probe (id=200 widget_maint, id=201 widget_plain).
        node_ag = ValkeyNode(
            aa_enabled=True,
            deployment_id=1,
            extra_args=["--enable-module-command", "yes", "--loadmodule", str(agnostic_so)],
        )
        p2 = None
        try:
            node_ag.start()
            now_ms = int(time.time() * 1000)
            p2_sid = make_test_uuid(2)
            p2_replid = f"{2:040x}"
            p3_sid = make_test_uuid(3)
            p3_replid = f"{3:040x}"
            p4_sid = make_test_uuid(4)
            p2, _ = open_authenticated_aa_peer(node_ag, p2_sid, peer_deployment_id=2, replid=p2_replid)
            bar_n = [1]

            def mk_hdr(op, cid, hlc, dep, sid, replid, off):
                return pack_aaframe_hdr_v4(
                    op_type=op, dbid=0, flags=(cid << 8), hlc=hlc,
                    deployment_id=dep, shard_id=sid, seen_mask=deployment_mask_bit(dep),
                    origin_offset=off, origin_replid=replid,
                )

            def send_ok_frame(mock, op, cid, key, payload, hlc, dep, sid, replid, off):
                h = mk_hdr(op, cid, hlc, dep, sid, replid, off)
                bar_n[0] += 1
                _send_and_sync(node_ag, mock, sid, dep, replid, bar_n[0], "AAFRAME", h, key, payload)

            def expect_bad(op, cid, key, payload, hlc, dep, sid, replid, off, extra=()):
                h = mk_hdr(op, cid, hlc, dep, sid, replid, off)
                _send_bad_via_fresh_peer(node_ag, make_test_uuid(250), dep, replid, "AAFRAME", h, key, payload, *extra)

            with node_ag.client() as c, MockAAPeerServer(make_test_uuid(249), peer_deployment_id=2, peer_replid=p2_replid) as mock_ok:
                mock_ok.attach(node_ag)
                # Seed live widget_maint key with expiry.
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, "wk", "v1", hlc_pack(now_ms, 1), 2, p4_sid, p2_replid, 1)
                assert c.cmd("PEXPIRE", "wk", "600000") == 1
                meta_before = c.cmd_str("AA", "META", "wk")
                assert c.cmd("PTTL", "wk") > 500000

                # BAD-04: empty payload rejected on id=200 and id=201 (classify_delta=NULL).
                vr_bad_before = parse_v_repl2(c.aa_info()["v_repl2"])
                expect_bad(AA_OP_CRDT_DELTA, 200, "wk", b"", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2)
                expect_bad(AA_OP_CRDT_DELTA, 201, "pk", b"", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2)

                # BAD-05: unknown/inactive crdt_type_id (0, 32, 255) on delta & state.
                for bad_id in (0, 32, 255):
                    expect_bad(AA_OP_CRDT_DELTA, bad_id, "wk", "x", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2)
                    expect_bad(AA_OP_CRDT_STATE, bad_id, "wk", "x", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2)

                # BAD-07 (C9): wrong arity on AA_OP_CRDT_DELTA (1, 3, 4) and AA_OP_CRDT_STATE (3).
                h_ar = mk_hdr(AA_OP_CRDT_DELTA, 200, hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2)
                _send_bad_via_fresh_peer(node_ag, make_test_uuid(250), 2, p2_replid, "AAFRAME", h_ar, "wk")
                _send_bad_via_fresh_peer(node_ag, make_test_uuid(250), 2, p2_replid, "AAFRAME", h_ar, "wk", "x", "PXAT", "9999999999")
                h_st = mk_hdr(AA_OP_CRDT_STATE, 200, hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2)
                _send_bad_via_fresh_peer(node_ag, make_test_uuid(250), 2, p2_replid, "AAFRAME", h_st, "wk", "x", "PXAT")
                vr_bad_after = parse_v_repl2(c.aa_info()["v_repl2"])
                assert vr_bad_after.get(p2_sid, (2, "0" * 40, 0, 0, 0)) == (2, "0" * 40, 0, 0, 0), vr_bad_after
                assert vr_bad_after.get(p4_sid) == vr_bad_before.get(p4_sid)
                assert c.cmd_str("AA", "META", "wk") == meta_before
                assert c.cmd("PTTL", "wk") > 0
                assert c.cmd_str("TYPE", "wk") == "widget_maint"

                # BAD-08: integer-encoded payload decoded cleanly via getDecodedObject.
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, "ik", "12345", hlc_pack(now_ms, 3), 2, p4_sid, p2_replid, 3)
                assert c.cmd_str("widget.stat", "ik")[0] == "12345"

                # BAD-09: out-of-range classify_delta return values coerced to INVALID.
                for bad_cls in (b"BAD_CLASS_2", b"BAD_CLASS_NEG5", b"BAD_CLASS_99", b"BAD_DELTA", b"\xaa\x01\x00\x00short"):
                    expect_bad(AA_OP_CRDT_DELTA, 200, "wk", bad_cls, hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4)

                # FAIL-01/02/03: VALKEYMODULE_ERR on mutation, state, and maintenance leaves dedup/key untouched.
                expect_bad(AA_OP_CRDT_DELTA, 200, "wk", "FAIL_APPLY", hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4)
                expect_bad(AA_OP_CRDT_STATE, 200, "wk", "FAIL_APPLY", hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4)
                expect_bad(AA_OP_CRDT_DELTA, 200, "wk", make_maint_frame(1), hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4)
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, "wk", "v1", hlc_pack(now_ms, 4), 2, p4_sid, p2_replid, 4)

                # FAIL-04: MAINTENANCE post-condition violations.
                vr_f4_create = c.aa_info()["v_repl2"]
                expect_bad(AA_OP_CRDT_DELTA, 200, "missing_k", make_maint_frame(2), hlc_pack(now_ms, 5), 2, p2_sid, p2_replid, 5)
                assert parse_v_repl2(c.aa_info()["v_repl2"]).get(p2_sid) == parse_v_repl2(vr_f4_create).get(p2_sid)
                for off_idx, (key_f, mode_f) in enumerate((
                    ("wk_del", 3),
                    ("wk_meta", 4),
                    ("wk_exp", 5),
                    ("wk_swap", 6),
                ), start=6):
                    send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, key_f, "seed", hlc_pack(now_ms, off_idx), 2, p4_sid, p2_replid, off_idx)
                    assert c.cmd("PEXPIRE", key_f, "600000") == 1
                    vr_f4_k = parse_v_repl2(c.aa_info()["v_repl2"])
                    expect_bad(AA_OP_CRDT_DELTA, 200, key_f, make_maint_frame(mode_f), hlc_pack(now_ms, off_idx + 10), 2, p2_sid, p2_replid, off_idx + 10)
                    assert parse_v_repl2(c.aa_info()["v_repl2"]).get(p2_sid) == vr_f4_k.get(p2_sid)
                assert "maintenance post-condition violated" in node_ag.read_log()

                # Register and retire p3 via authenticated peer + disconnect + AA STREAM RETIRE.
                p3, _ = open_authenticated_aa_peer(node_ag, p3_sid, peer_deployment_id=3, replid=p3_replid)
                self_info = c.aa_info()
                self_sid = self_info["aa_shard_id"]
                self_replid = self_info["aa_origin_replid"]
                self_epoch = int(self_info["aa_failover_epoch"])
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 201, "pk", "pv1", hlc_pack(now_ms, 10), 3, p3_sid, p3_replid, 1)
                ack_hlc = hlc_pack(now_ms, 10)
                p3.send_raw(encode_aa_ack_v2(p3_sid, ack_hlc, fmt_ack_v2_entry(self_sid, self_epoch, self_replid, 0, ack_hlc), p3_replid, 0))
                wait_until(lambda: f"{self_sid}=" in c.aa_info().get("origin_stable_horizon", ""), timeout=3.0, desc="p3 ack registered")
                p3.close()
                wait_until(lambda: _try_retire(c, p3_sid), timeout=3.0, desc="AA STREAM RETIRE p3")

                # Verify STALE-03: open retired writer sending FAIL_APPLY does NOT extend retired_hlc.
                lineage_path = node_ag.data_dir / "aa-lineage.conf"
                def read_retired_hlcs():
                    out = {}
                    for line in lineage_path.read_text(encoding="utf-8").splitlines():
                        if line.startswith("retired_writers "):
                            val = line.split(" ", 1)[1].strip()
                            if val and val != "-":
                                for ent in val.split(","):
                                    dep, ep, tag, rhlc, _so = ent.split("@")
                                    out[(int(dep), int(ep), tag)] = int(rhlc)
                    return out
                rw_before = read_retired_hlcs()
                assert len(rw_before) >= 1
                retire_hlc = max(rw_before.values())
                higher_hlc = retire_hlc + (1000 << 16)
                expect_bad(AA_OP_CRDT_DELTA, 201, "pk", "FAIL_APPLY", higher_hlc, 3, p4_sid, p3_replid, 2)
                assert read_retired_hlcs() == rw_before

                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 201, "pk", "ok_ext", higher_hlc, 3, p4_sid, p3_replid, 2)
                rw_ext = read_retired_hlcs()
                assert any(v == higher_hlc for v in rw_ext.values()), rw_ext

                # MAINT-03..06 and STALE-01/02.
                meta_before = c.cmd_str("AA", "META", "wk")
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, "wk", make_maint_frame(0), retire_hlc, 3, p3_sid, p3_replid, 2)
                assert c.cmd("widget.stat", "wk")[1] == 1
                assert c.cmd_str("AA", "META", "wk") == meta_before
                assert c.cmd("PTTL", "wk") > 0
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, "wk", make_maint_frame(0), retire_hlc, 3, p3_sid, p3_replid, 2)
                assert c.cmd("widget.stat", "wk")[1] == 1
                assert c.cmd("DEL", "gone_w") == 0
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, "gone_w", make_maint_frame(0), retire_hlc, 3, p3_sid, p3_replid, 3)
                assert c.cmd("EXISTS", "gone_w") == 0
                lost_before = int(c.aa_info()["lww_remote_lost_total"])
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 200, "gone_w", "revive", retire_hlc, 3, p3_sid, p3_replid, 4)
                send_ok_frame(mock_ok, AA_OP_CRDT_DELTA, 201, "gone_p", "revive", retire_hlc, 3, p3_sid, p3_replid, 5)
                send_ok_frame(mock_ok, AA_OP_CRDT_STATE, 200, "gone_s", "revive", retire_hlc, 3, p3_sid, p3_replid, 6)
                assert c.cmd("EXISTS", "gone_w") == 0
                assert c.cmd("EXISTS", "gone_p") == 0
                assert c.cmd("EXISTS", "gone_s") == 0
                assert int(c.aa_info()["lww_remote_lost_total"]) >= lost_before + 3

                # FAIL-06: aa_outbound_peer socket (p2) sending AAFRAME is rejected/disconnected without -ERR echo or v_repl2 advance.
                vr_before_str = c.aa_info()["v_repl2"]
                vr_before = parse_v_repl2(vr_before_str) if vr_before_str else {}
                off_before = vr_before[p2_sid][3] if p2_sid in vr_before else 0
                bad_h = pack_aaframe_hdr_v4(
                    op_type=AA_OP_CRDT_DELTA, dbid=0, flags=(200 << 8), hlc=hlc_pack(now_ms + 200, 1),
                    deployment_id=2, shard_id=p2_sid, seen_mask=deployment_mask_bit(2),
                    origin_offset=off_before + 1, origin_replid=p2_replid,
                )
                p2.send_raw(encode_resp("AAFRAME", bad_h, "wk", "BAD_DELTA"))
                readable, _, _ = select.select([p2.sock], [], [], 0.2)
                if readable:
                    echo = p2.sock.recv(4096)
                    assert b"-ERR" not in echo, f"Unexpected -ERR echo on reply_off=1 socket: {echo!r}"
                vr_after_str = c.aa_info()["v_repl2"]
                vr_after = parse_v_repl2(vr_after_str) if vr_after_str else {}
                off_after = vr_after[p2_sid][3] if p2_sid in vr_after else 0
                assert off_after == off_before

                # CAP-05: unregister last CRDT module -> next CRDT frame fails closed.
                assert c.cmd("DEL", "wk", "wk_meta", "wk_exp", "wk_swap", "missing_k", "ik", "pk") >= 6
                assert c.cmd_str("widget.unreg") == "OK"
                expect_bad(AA_OP_CRDT_DELTA, 200, "wk", "x", hlc_pack(now_ms + 300, 1), 2, p2_sid, p2_replid, 99)
        finally:
            if p2:
                p2.close()
            node_ag.stop()

        # 4. BAD-06 (C1): AOF containing AA_OP_CRDT_DELTA replayed without CRDT module exits cleanly (rc=1).
        aof_dir = td_path / "bad06_aof"
        aof_dir.mkdir()
        with ValkeyNode(
            data_dir=aof_dir, aa_enabled=True, deployment_id=1,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--loadmodule", str(agnostic_so)],
        ) as node_aof:
            with node_aof.client() as c:
                assert c.cmd_str("widget.set", "ak", "av") == "OK"
        rc_aof, log_aof = run_server_expect_exit(
            aof_dir, deployment_id=1, load_crdt=False,
            extra_args=["--appendonly", "yes", "--appendfsync", "always"],
        )
        assert rc_aof == 1 and "no crdt module" in log_aof.lower(), (rc_aof, log_aof)

        # 5. FAIL-07 (A-B1): under appendfsync always, failed frame O followed by gap frame O+1
        #    must NEVER advance durable_offset past offset.
        f7_dir = td_path / "fail07_dur"
        f7_dir.mkdir()
        with ValkeyNode(
            data_dir=f7_dir, aa_enabled=True, deployment_id=1,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--loadmodule", str(agnostic_so)],
        ) as node_f7:
            f7_sid = make_test_uuid(7)
            f7_replid = f"{7:040x}"
            with MockAAPeerServer(f7_sid, peer_deployment_id=7, peer_replid=f7_replid) as mock_f7:
                mock_f7.attach(node_f7)
                now_f7 = int(time.time() * 1000)

                def build_f7_frame(payload: str, seq: int, origin_offset: int) -> bytes:
                    hdr = pack_aaframe_hdr_v4(
                        op_type=AA_OP_CRDT_DELTA, dbid=0, flags=(200 << 8),
                        hlc=hlc_pack(now_f7, seq), deployment_id=7, shard_id=f7_sid,
                        seen_mask=deployment_mask_bit(7), origin_offset=origin_offset, origin_replid=f7_replid,
                    )
                    return encode_resp("AAFRAME", hdr, "fk", payload)

                off1 = len(build_f7_frame("ok1", 1, 0))
                f_ok1 = build_f7_frame("ok1", 1, off1)
                fail_len = len(build_f7_frame("FAIL_APPLY", 2, 0))
                f_fail = build_f7_frame("FAIL_APPLY", 2, off1 + fail_len)
                ok2_len = len(build_f7_frame("ok2", 3, 0))
                off_ok2 = off1 + fail_len + ok2_len
                f_ok2 = build_f7_frame("ok2", 3, off_ok2)
                seq0 = mock_f7.connections
                mock_f7.send_raw(f_ok1 + f_fail + f_ok2)
                with node_f7.client() as cf7:
                    wait_until(
                        lambda: int(cf7.aa_info()["aa_crdt_apply_fail_total"]) >= 1,
                        timeout=3.0, desc="FAIL-07 icr_peer apply failure recorded",
                    )
                    time.sleep(0.15)
                    assert (cf7.cmd_str("widget.stat", "fk") or [None])[0] == "ok1"
                    mock_f7.wait_connected(min_conns=seq0 + 1, timeout=6.0)
                    mock_f7.send_raw(f_ok2)
                    wait_until(
                        lambda: (cf7.cmd_str("widget.stat", "fk") or [None])[0] == "ok2",
                        timeout=3.0, desc="FAIL-07 gap frame ok2 applied after reconnect",
                    )
                    wait_until(
                        lambda: f7_sid in parse_v_repl2(cf7.aa_info()["v_repl2"])
                        and parse_v_repl2(cf7.aa_info()["v_repl2"])[f7_sid][4] >= off1,
                        timeout=3.0, desc="FAIL-07 durable_offset reached off1",
                    )
                    time.sleep(0.15)
                    parsed = parse_v_repl2(cf7.aa_info()["v_repl2"])
                    _dep, _rep, _ep, cur_off, cur_dur = parsed[f7_sid]
                    assert cur_off == off1 and cur_dur == off1, parsed
                    aof_files = list((f7_dir / "appendonlydir").glob("*.incr.aof"))
                    aof_size_before = sum(p.stat().st_size for p in aof_files)
                    f_bad = build_f7_frame("BAD_DELTA", 4, off_ok2 + len(build_f7_frame("BAD_DELTA", 4, 0)))
                    mock_f7.send_raw(f_bad)
                    time.sleep(0.15)
                    assert sum(p.stat().st_size for p in aof_files) == aof_size_before

        print("PASS test_crdt_remote_merge (MAINT-03..06, STALE-01..03, BAD-04..09, FAIL-01..04/06/07, CAP-05)")
        return 0


def _try_retire(c, sid: str) -> bool:
    try:
        return c.cmd_str("AA", "STREAM", "RETIRE", sid) == "OK"
    except RespError:
        return False


if __name__ == "__main__":
    raise SystemExit(main())

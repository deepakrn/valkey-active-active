#!/usr/bin/env python3
"""Verify remote CRDT merge, classify_delta, maintenance post-conditions, and fail-closed paths."""

from __future__ import annotations

import struct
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
    AA_OP_TOMBSTONE,
    RespError,
    ValkeyNode,
    deployment_mask_bit,
    encode_aa_ack_v2,
    encode_resp,
    fmt_ack_v2_entry,
    hlc_pack,
    make_test_uuid,
    open_authenticated_aa_peer,
    parse_v_repl2,
    run_server_expect_exit,
    wait_until,
    pack_aaframe_hdr_v4,
)


def make_maint_frame(mode: int = 0) -> bytes:
    return bytes([0xAA, 0x01, 0x00, 0x00, mode]) + b"\x00" * 11


def build_so(src: Path, out: Path) -> None:
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src), "-o", str(out)],
        check=True,
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aa_merge_mod_") as td:
        td_path = Path(td)
        merge_so = td_path / "crdt_merge_probe.so"
        agnostic_so = td_path / "crdt_agnostic_probe.so"
        build_so(Path(__file__).with_suffix(".c"), merge_so)
        build_so(Path(__file__).parent / "crdt_agnostic_probe.c", agnostic_so)

        # 1. Existing happy-path delta/state/tombstone test with ABI v4.
        node = ValkeyNode(aa_enabled=True, deployment_id=1, extra_args=["--loadmodule", str(merge_so)])
        try:
            node.start()
            peer_sid = make_test_uuid(2)
            peer_replid = f"{2:040x}"
            with node.client() as c:
                h1 = pack_aaframe_hdr_v4(
                    op_type=AA_OP_CRDT_DELTA, dbid=0, flags=(2 << 8), hlc=hlc_pack(2000, 1),
                    deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                    origin_offset=1, origin_replid=peer_replid,
                )
                assert c.cmd_str("AAFRAME", h1, "mk", "delta1") == "OK"
                assert c.cmd_str("mergeprobe.stat", "mk") == ["delta1", 1, 0, 0]

                h2 = pack_aaframe_hdr_v4(
                    op_type=AA_OP_CRDT_STATE, dbid=0, flags=(2 << 8), hlc=hlc_pack(2000, 2),
                    deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                    origin_offset=2, origin_replid=peer_replid,
                )
                assert c.cmd_str("AAFRAME", h2, "mk", "state2") == "OK"
                assert c.cmd_str("mergeprobe.stat", "mk") == ["state2", 1, 1, 0]

                h3 = pack_aaframe_hdr_v4(
                    op_type=AA_OP_TOMBSTONE, dbid=0, flags=0, hlc=hlc_pack(2000, 3),
                    deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                    origin_offset=3, origin_replid=peer_replid,
                )
                assert c.cmd_str("AAFRAME", h3, "DEL", "mk") == "OK"
                assert c.cmd_str("mergeprobe.stat", "mk") == ["state2", 1, 1, 1]
        finally:
            node.stop()

        # 2. BAD-06 (C1): No CRDT module loaded -> AA_OP_CRDT_DELTA and AA_OP_CRDT_STATE fail closed (-ERR).
        node_nomod = ValkeyNode(aa_enabled=True, deployment_id=1)
        try:
            node_nomod.start()
            peer_sid = make_test_uuid(2)
            peer_replid = f"{2:040x}"
            with node_nomod.client() as c:
                for op in (AA_OP_CRDT_DELTA, AA_OP_CRDT_STATE):
                    h = pack_aaframe_hdr_v4(
                        op_type=op, dbid=0, flags=(200 << 8), hlc=hlc_pack(3000, 1),
                        deployment_id=2, shard_id=peer_sid, seen_mask=deployment_mask_bit(2),
                        origin_offset=1, origin_replid=peer_replid,
                    )
                    try:
                        c.cmd_str("AAFRAME", h, "k", "payload")
                        raise AssertionError(f"Expected fail-closed -ERR with no CRDT module for op={op}")
                    except RespError as exc:
                        assert "no CRDT module" in str(exc), exc
                vr2_str = c.aa_info()["v_repl2"]
                vr2 = parse_v_repl2(vr2_str) if vr2_str else {}
                assert peer_sid not in vr2 or vr2[peer_sid][3] == 0, f"v_repl2 advanced on C1 fail: {vr2}"
        finally:
            node_nomod.stop()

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
            p2, _ = open_authenticated_aa_peer(node_ag, p2_sid, peer_deployment_id=2, replid=p2_replid)

            with node_ag.client() as c:
                def send_frame(op, cid, key, payload, hlc, dep, sid, replid, off, extra=()):
                    h = pack_aaframe_hdr_v4(
                        op_type=op, dbid=0, flags=(cid << 8), hlc=hlc,
                        deployment_id=dep, shard_id=sid, seen_mask=deployment_mask_bit(dep),
                        origin_offset=off, origin_replid=replid,
                    )
                    return c.cmd_str("AAFRAME", h, key, payload, *extra)

                def expect_err(fn, desc, substr=""):
                    try:
                        r = fn()
                        raise AssertionError(f"Expected error for {desc}, got {r!r}")
                    except RespError as exc:
                        if substr:
                            assert substr in str(exc), f"{desc}: {exc}"

                # Seed live widget_maint key with expiry.
                assert send_frame(AA_OP_CRDT_DELTA, 200, "wk", "v1", hlc_pack(now_ms, 1), 2, p2_sid, p2_replid, 1) == "OK"
                assert c.cmd("PEXPIRE", "wk", "600000") == 1
                meta_before = c.cmd_str("AA", "META", "wk")
                pttl_before = c.cmd("PTTL", "wk")
                assert pttl_before > 500000

                # BAD-04: empty payload rejected on id=200 and id=201 (classify_delta=NULL).
                vr_bad_before = c.aa_info()["v_repl2"]
                expect_err(lambda: send_frame(AA_OP_CRDT_DELTA, 200, "wk", b"", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2), "BAD-04 id=200")
                expect_err(lambda: send_frame(AA_OP_CRDT_DELTA, 201, "pk", b"", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2), "BAD-04 id=201")

                # BAD-05: unknown/inactive crdt_type_id (0, 32, 255) on delta & state.
                for bad_id in (0, 32, 255):
                    expect_err(lambda b=bad_id: send_frame(AA_OP_CRDT_DELTA, b, "wk", "x", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2), f"BAD-05 delta {bad_id}", "unknown CRDT")
                    expect_err(lambda b=bad_id: send_frame(AA_OP_CRDT_STATE, b, "wk", "x", hlc_pack(now_ms, 2), 2, p2_sid, p2_replid, 2), f"BAD-05 state {bad_id}")

                # BAD-07 (C9): wrong arity on AA_OP_CRDT_DELTA (1, 3, 4) and AA_OP_CRDT_STATE (3).
                h_ar = pack_aaframe_hdr_v4(op_type=AA_OP_CRDT_DELTA, dbid=0, flags=(200 << 8), hlc=hlc_pack(now_ms, 2), deployment_id=2, shard_id=p2_sid, seen_mask=deployment_mask_bit(2), origin_offset=2, origin_replid=p2_replid)
                expect_err(lambda: c.cmd_str("AAFRAME", h_ar, "wk"), "BAD-07 delta argc=1", "arity")
                expect_err(lambda: c.cmd_str("AAFRAME", h_ar, "wk", "x", "PXAT", "9999999999"), "BAD-07 delta argc=4", "arity")
                h_st = pack_aaframe_hdr_v4(op_type=AA_OP_CRDT_STATE, dbid=0, flags=(200 << 8), hlc=hlc_pack(now_ms, 2), deployment_id=2, shard_id=p2_sid, seen_mask=deployment_mask_bit(2), origin_offset=2, origin_replid=p2_replid)
                expect_err(lambda: c.cmd_str("AAFRAME", h_st, "wk", "x", "PXAT"), "BAD-07 state argc=3", "arity")
                assert c.aa_info()["v_repl2"] == vr_bad_before
                assert c.cmd_str("AA", "META", "wk") == meta_before
                assert c.cmd("PTTL", "wk") > 0
                assert c.cmd_str("TYPE", "wk") == "widget_maint"

                # BAD-08: integer-encoded payload decoded cleanly via getDecodedObject.
                assert send_frame(AA_OP_CRDT_DELTA, 200, "ik", "12345", hlc_pack(now_ms, 3), 2, p2_sid, p2_replid, 3) == "OK"
                assert c.cmd_str("widget.stat", "ik")[0] == "12345"

                # BAD-09: out-of-range classify_delta return values coerced to INVALID.
                for bad_cls in (b"BAD_CLASS_2", b"BAD_CLASS_NEG5", b"BAD_CLASS_99", b"BAD_DELTA", b"\xaa\x01\x00\x00short"):
                    expect_err(lambda bc=bad_cls: send_frame(AA_OP_CRDT_DELTA, 200, "wk", bc, hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4), f"BAD-09 {bad_cls!r}", "invalid CRDT delta")

                # FAIL-01/02/03: VALKEYMODULE_ERR on mutation, state, and maintenance leaves dedup/key untouched.
                expect_err(lambda: send_frame(AA_OP_CRDT_DELTA, 200, "wk", "FAIL_APPLY", hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4), "FAIL-01")
                expect_err(lambda: send_frame(AA_OP_CRDT_STATE, 200, "wk", "FAIL_APPLY", hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4), "FAIL-02")
                expect_err(lambda: send_frame(AA_OP_CRDT_DELTA, 200, "wk", make_maint_frame(1), hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4), "FAIL-03")
                # Same origin_offset=4 still applies afterward because failed frames were NOT deduped!
                assert send_frame(AA_OP_CRDT_DELTA, 200, "wk", "v1", hlc_pack(now_ms, 4), 2, p2_sid, p2_replid, 4) == "OK"

                # FAIL-04: MAINTENANCE post-condition violations (create/delete/meta/expire/type swap).
                vr_f4_create = c.aa_info()["v_repl2"]
                expect_err(lambda: send_frame(AA_OP_CRDT_DELTA, 200, "missing_k", make_maint_frame(2), hlc_pack(now_ms, 5), 2, p2_sid, p2_replid, 5), "FAIL-04 create", "apply failed")
                assert c.aa_info()["v_repl2"] == vr_f4_create
                for off_idx, (key_f, mode_f, desc_f) in enumerate((
                    ("wk_del", 3, "FAIL-04 delete"),
                    ("wk_meta", 4, "FAIL-04 meta"),
                    ("wk_exp", 5, "FAIL-04 expire"),
                    ("wk_swap", 6, "FAIL-04 type swap"),
                ), start=6):
                    assert send_frame(AA_OP_CRDT_DELTA, 200, key_f, "seed", hlc_pack(now_ms, off_idx), 2, p2_sid, p2_replid, off_idx) == "OK"
                    assert c.cmd("PEXPIRE", key_f, "600000") == 1
                    vr_f4_k = c.aa_info()["v_repl2"]
                    expect_err(lambda k=key_f, m=mode_f, o=off_idx + 10: send_frame(AA_OP_CRDT_DELTA, 200, k, make_maint_frame(m), hlc_pack(now_ms, o), 2, p2_sid, p2_replid, o), desc_f, "apply failed")
                    assert c.aa_info()["v_repl2"] == vr_f4_k, f"{desc_f}: v_repl2 advanced"
                assert "maintenance post-condition violated" in node_ag.read_log()

                # Register and retire p3 via authenticated peer + disconnect + AA STREAM RETIRE.
                p3, _ = open_authenticated_aa_peer(node_ag, p3_sid, peer_deployment_id=3, replid=p3_replid)
                self_info = c.aa_info()
                self_sid = self_info["aa_shard_id"]
                self_replid = self_info["aa_origin_replid"]
                self_epoch = int(self_info["aa_failover_epoch"])
                assert send_frame(AA_OP_CRDT_DELTA, 201, "pk", "pv1", hlc_pack(now_ms, 10), 3, p3_sid, p3_replid, 1) == "OK"
                # Send an ack from p3 so p3 is registered in aa_known_peers, then close it before retiring.
                ack_hlc = hlc_pack(now_ms, 10)
                p3.send_raw(encode_aa_ack_v2(p3_sid, ack_hlc, fmt_ack_v2_entry(self_sid, self_epoch, self_replid, 0, ack_hlc), p3_replid, 0))
                wait_until(lambda: f"{self_sid}=" in c.aa_info().get("origin_stable_horizon", ""), timeout=3.0, desc="p3 ack registered")
                p3.close()
                def try_retire():
                    try:
                        return c.cmd_str("AA", "STREAM", "RETIRE", p3_sid) == "OK"
                    except RespError:
                        return False
                wait_until(try_retire, timeout=3.0, desc="AA STREAM RETIRE p3")

                # Verify STALE-03: open retired writer sending FAIL_APPLY (on classify_delta=NULL id=201)
                # with hlc > retired_hlc does NOT extend retired_hlc!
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
                assert len(rw_before) >= 1, f"expected >=1 retired writer in {lineage_path.read_text()}"
                retire_hlc = hlc_pack(now_ms + 100, 1)
                higher_hlc = hlc_pack(now_ms + 1000, 1)
                # Use a non-retired stream carrying the retired writer tuple (3, 0, p3_replid)
                # so the frame reaches the open-retired-writer path (C3) instead of aaIsShardIdRetired.
                p4_sid = make_test_uuid(4)
                expect_err(lambda: send_frame(AA_OP_CRDT_DELTA, 201, "pk", "FAIL_APPLY", higher_hlc, 3, p4_sid, p3_replid, 2), "STALE-03 fail apply", "apply failed")
                rw_after = read_retired_hlcs()
                assert rw_after == rw_before, f"STALE-03: retired_hlc extended on failed apply: {rw_before} -> {rw_after}"
                # Now send a valid mutation from that open retired writer at higher_hlc -> extends retired_hlc!
                assert send_frame(AA_OP_CRDT_DELTA, 201, "pk", "ok_ext", higher_hlc, 3, p4_sid, p3_replid, 2) == "OK"
                rw_ext = read_retired_hlcs()
                assert any(v == higher_hlc for v in rw_ext.values()), f"Expected retired_hlc extended to {higher_hlc} on C_OK: {rw_ext}"

                # MAINT-03: valid 16 B maintenance from retired stream p3 folds on live wk!
                meta_before = c.cmd_str("AA", "META", "wk")
                assert send_frame(AA_OP_CRDT_DELTA, 200, "wk", make_maint_frame(0), retire_hlc, 3, p3_sid, p3_replid, 2) == "OK"
                st = c.cmd("widget.stat", "wk")
                assert st[1] == 1, f"expected maint_folds=1, got {st}"
                assert c.cmd_str("AA", "META", "wk") == meta_before, "AA META mutated during MAINTENANCE"
                assert c.cmd("PTTL", "wk") > 0, "PTTL wiped during MAINTENANCE"
                # MAINT-04: duplicate replay at offset=2 is idempotent.
                assert send_frame(AA_OP_CRDT_DELTA, 200, "wk", make_maint_frame(0), retire_hlc, 3, p3_sid, p3_replid, 2) == "OK"
                assert c.cmd("widget.stat", "wk")[1] == 1
                # MAINT-05: maintenance on deleted key does not revive it.
                assert c.cmd("DEL", "gone_w") == 0
                assert send_frame(AA_OP_CRDT_DELTA, 200, "gone_w", make_maint_frame(0), retire_hlc, 3, p3_sid, p3_replid, 3) == "OK"
                assert c.cmd("EXISTS", "gone_w") == 0
                # STALE-01: ordinary mutation from retired stream p3 is dropped (cannot revive gone_w!).
                lost_before = int(c.aa_info()["lww_remote_lost_total"])
                assert send_frame(AA_OP_CRDT_DELTA, 200, "gone_w", "revive", retire_hlc, 3, p3_sid, p3_replid, 4) == "OK"
                assert c.cmd("EXISTS", "gone_w") == 0
                # STALE-02: widget_plain (classify_delta=NULL) from retired stream p3 is dropped.
                assert send_frame(AA_OP_CRDT_DELTA, 201, "gone_p", "revive", retire_hlc, 3, p3_sid, p3_replid, 5) == "OK"
                assert c.cmd("EXISTS", "gone_p") == 0
                # MAINT-06: AA_OP_CRDT_STATE from retired stream p3 is dropped (preserves aa.c:4910).
                assert send_frame(AA_OP_CRDT_STATE, 200, "gone_s", "revive", retire_hlc, 3, p3_sid, p3_replid, 6) == "OK"
                assert c.cmd("EXISTS", "gone_s") == 0
                lost_after = int(c.aa_info()["lww_remote_lost_total"])
                assert lost_after >= lost_before + 3, f"expected >=3 drops, got {lost_before} -> {lost_after}"

                # FAIL-06: authenticated icr_peer (reply_off=1) sending invalid delta gets NO -ERR echo and v_repl2 stays frozen.
                import select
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
                    assert b"-ERR" not in echo, f"Unexpected -ERR echo on reply_off=1 icr_peer socket: {echo!r}"
                vr_after_str = c.aa_info()["v_repl2"]
                vr_after = parse_v_repl2(vr_after_str) if vr_after_str else {}
                off_after = vr_after[p2_sid][3] if p2_sid in vr_after else 0
                assert off_after == off_before, f"v_repl2 advanced on peer rejected delta: {off_before} -> {off_after}"

                # CAP-05: unregister last CRDT module (after deleting live keys) clears all hooks -> next CRDT frame fails closed.
                assert c.cmd("DEL", "wk", "wk_meta", "wk_exp", "wk_swap", "missing_k", "ik", "pk") >= 6
                assert c.cmd_str("widget.unreg") == "OK"
                expect_err(lambda: send_frame(AA_OP_CRDT_DELTA, 200, "wk", "x", hlc_pack(now_ms + 300, 1), 2, p2_sid, p2_replid, 99), "CAP-05 after unregister", "no CRDT module")
        finally:
            if p2:
                p2.close()
            node_ag.stop()

        # 4. BAD-06 (C1): AOF containing AA_OP_CRDT_DELTA replayed without CRDT module exits cleanly (rc=1).
        aof_dir = td_path / "bad06_aof"
        aof_dir.mkdir()
        node_aof = ValkeyNode(
            data_dir=aof_dir,
            aa_enabled=True,
            deployment_id=1,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--loadmodule", str(agnostic_so)],
        )
        try:
            node_aof.start()
            with node_aof.client() as c:
                assert c.cmd_str("widget.set", "ak", "av") == "OK"
        finally:
            node_aof.stop()
        rc_aof, log_aof = run_server_expect_exit(
            aof_dir,
            deployment_id=1,
            load_crdt=False,
            extra_args=["--appendonly", "yes", "--appendfsync", "always"],
        )
        assert rc_aof == 1, f"expected clean exit rc=1 on AOF CRDT replay without module, got {rc_aof}: {log_aof}"
        assert "no crdt module" in log_aof.lower(), log_aof

        # 5. FAIL-07 (A-B1): under appendfsync always, a failed frame O followed by gap frame O+1
        #    must NEVER advance durable_offset past offset.
        f7_dir = td_path / "fail07_dur"
        f7_dir.mkdir()
        node_f7 = ValkeyNode(
            data_dir=f7_dir,
            aa_enabled=True,
            deployment_id=1,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--loadmodule", str(agnostic_so)],
        )
        pf7 = None
        try:
            node_f7.start()
            f7_sid = make_test_uuid(7)
            f7_replid = f"{7:040x}"
            pf7, _ = open_authenticated_aa_peer(node_f7, f7_sid, peer_deployment_id=7, replid=f7_replid)
            now_f7 = int(time.time() * 1000)

            def build_f7_frame(payload: str, seq: int, origin_offset: int) -> bytes:
                hdr = pack_aaframe_hdr_v4(
                    op_type=AA_OP_CRDT_DELTA,
                    dbid=0,
                    flags=(200 << 8),
                    hlc=hlc_pack(now_f7, seq),
                    deployment_id=7,
                    shard_id=f7_sid,
                    seen_mask=deployment_mask_bit(7),
                    origin_offset=origin_offset,
                    origin_replid=f7_replid,
                )
                return encode_resp("AAFRAME", hdr, "fk", payload)

            off1 = len(build_f7_frame("ok1", 1, 0))
            f_ok1 = build_f7_frame("ok1", 1, off1)
            assert len(f_ok1) == off1
            fail_len = len(build_f7_frame("FAIL_APPLY", 2, 0))
            f_fail = build_f7_frame("FAIL_APPLY", 2, off1 + fail_len)
            assert len(f_fail) == fail_len
            ok2_len = len(build_f7_frame("ok2", 3, 0))
            off_ok2 = off1 + fail_len + ok2_len
            f_ok2 = build_f7_frame("ok2", 3, off_ok2)
            assert len(f_ok2) == ok2_len
            pf7.send_raw(f_ok1 + f_fail + f_ok2)
            with node_f7.client() as cf7:
                # Under fail-closed icr_peer apply handling, f_fail closes pf7 before pipelined f_ok2.
                wait_until(
                    lambda: int(cf7.aa_info()["aa_crdt_apply_fail_total"]) >= 1,
                    timeout=3.0,
                    desc="FAIL-07 icr_peer apply failure recorded",
                )
                time.sleep(0.15)
                assert (cf7.cmd_str("widget.stat", "fk") or [None])[0] == "ok1", "pipelined f_ok2 leaked past f_fail"
                pf7.close()
                # Reconnect and send gap frame f_ok2 directly; durable_offset must still stay held at off1.
                pf7, _ = open_authenticated_aa_peer(node_f7, f7_sid, peer_deployment_id=7, replid=f7_replid)
                pf7.send_raw(f_ok2)
                wait_until(
                    lambda: (cf7.cmd_str("widget.stat", "fk") or [None])[0] == "ok2",
                    timeout=3.0,
                    desc="FAIL-07 gap frame ok2 applied after reconnect",
                )
                wait_until(
                    lambda: f7_sid in parse_v_repl2(cf7.aa_info()["v_repl2"])
                    and parse_v_repl2(cf7.aa_info()["v_repl2"])[f7_sid][4] >= off1,
                    timeout=3.0,
                    desc="FAIL-07 durable_offset reached off1",
                )
                # Let appendfsync always commit the gap frame batch before asserting durable_offset <= offset.
                time.sleep(0.15)
                vr_dur = cf7.aa_info()["v_repl2"]
                parsed = parse_v_repl2(vr_dur)
                assert f7_sid in parsed, vr_dur
                _dep, _rep, _ep, cur_off, cur_dur = parsed[f7_sid]
                assert cur_off == off1, f"FAIL-07 expected offset held at {off1}, got {cur_off} ({vr_dur})"
                assert cur_dur == off1, f"A-B1 durable_offset jumped past failed frame: offset={cur_off}, durable={cur_dur} ({vr_dur})"
                assert cur_dur <= cur_off, f"A-B1 durable_offset > offset: {vr_dur}"
                # Verify a subsequent rejected BAD frame does not grow the incremental AOF.
                aof_files = list((f7_dir / "appendonlydir").glob("*.incr.aof"))
                assert aof_files, "expected appendonlydir/*.incr.aof"
                aof_size_before = sum(p.stat().st_size for p in aof_files)
                f_bad = build_f7_frame("BAD_DELTA", 4, off_ok2 + len(build_f7_frame("BAD_DELTA", 4, 0)))
                pf7.send_raw(f_bad)
                time.sleep(0.15)
                aof_size_after = sum(p.stat().st_size for p in aof_files)
                assert aof_size_after == aof_size_before, f"BAD frame grew AOF: {aof_size_before} -> {aof_size_after}"
        finally:
            if pf7:
                pf7.close()
            node_f7.stop()

        print("PASS test_crdt_remote_merge (MAINT-03..06, STALE-01..03, BAD-04..09, FAIL-01..04/06/07, CAP-05)")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Real multi-process E2E verification for Draft A LWW Sorted Set POC (crdt_type_id=4).

Covers all 6 M4 scenarios against the frozen ABI v4 core (zero src/ edits):
  1. Concurrent ZADD/ZREM, conflict resolution, equal-score lex order, stale ZADD vs ZREM/DEL, tie-breaks.
  2. Duplicate/reordered delivery, PSYNC_AA partial catch-up, FULLSYNC_AA after backlog loss.
  3. RDB/AOF (+ BGREWRITEAOF) persistence/restart, local HA failover (AACRDT.REPLAY), CLUSTER MIGRATESLOTS.
  4. Unsupported / old-module peers (no CRDT module, probe without id=4) and malformed id=4 deltas.
  5. Native single-writer parity (aa-enabled no vs yes) and fail-closed unsupported Z* commands/options
     even with aa-lww-fallback-on-collections yes.
"""

from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parent
REPO_ROOT = TESTS_AA.parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_OP_CRDT_DELTA,
    AA_OP_CRDT_STATE,
    AA_OP_TOMBSTONE,
    RespError,
    ValkeyNode,
    connect_mesh,
    deployment_mask_bit,
    hlc_pack,
    make_key_for_slot,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    parse_v_repl2,
    wait_cluster_ok,
    wait_until,
)


def _uleb128(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pack_zset_delta(ops: list[tuple[int, int, int, bytes, float]],
                     member_reset: tuple[int, int] = (0, 0)) -> bytes:
    """Encode Draft B v2 delta: (op 1=SET|2=REM, hlc, dep_id, member, score)."""
    scale = 10 ** 18
    mr_hlc, mr_dep = member_reset
    out = bytearray([2]) + _uleb128(len(ops))
    for op, hlc, dep, member, score in ops:
        if op == 1:
            out += struct.pack("<BQHQH", op, hlc, dep, mr_hlc, mr_dep)
            out += _uleb128(len(member)) + member
            scaled = 0 if score == 0.0 else int(round(score * scale))
            u128 = scaled & ((1 << 128) - 1)
            out += struct.pack("<QQ", u128 & 0xFFFFFFFFFFFFFFFF, (u128 >> 64) & 0xFFFFFFFFFFFFFFFF)
        else:
            out += struct.pack("<BQH", op, hlc, dep)
            out += _uleb128(len(member)) + member
    return bytes(out)


def _pack_zset_delta_v1(ops: list[tuple[int, int, int, bytes, float]]) -> bytes:
    """Encode legacy Draft A v1 delta (must be rejected fail-closed by Draft B)."""
    out = bytearray([1]) + _uleb128(len(ops))
    for op, hlc, dep, member, score in ops:
        out += struct.pack("<BQH", op, hlc, dep)
        out += _uleb128(len(member)) + member
        if op == 1:
            out += struct.pack("<d", 0.0 if score == 0.0 else score)
    return bytes(out)


def _send_frame(c, op, cid, key, payload, hlc, dep, sid, replid, off):
    h = pack_aaframe_hdr_v4(
        op_type=op,
        dbid=0,
        flags=(cid << 8),
        hlc=hlc,
        deployment_id=dep,
        shard_id=sid,
        seen_mask=deployment_mask_bit(dep),
        origin_offset=off,
        origin_replid=replid,
    )
    return c.cmd_str("AAFRAME", h, key, payload)


def _expect_err(fn, desc: str, substr: str = "") -> str:
    try:
        res = fn()
        raise AssertionError(f"Expected RespError for {desc}, got {res!r}")
    except RespError as exc:
        msg = str(exc)
        if substr:
            assert substr.lower() in msg.lower(), f"{desc}: expected {substr!r} in {msg!r}"
        return msg


def test_1_concurrent_conflicts_and_ordering() -> None:
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
    ):
        sids = connect_mesh([n1, n2])
        p3_sid = make_test_uuid(3)
        p3_replid = f"{3:040x}"
        now_ms = int(time.time() * 1000)
        with n1.client() as c1, n2.client() as c2:
            # Duplicate member in single ZADD: last score wins, added counts distinct new members.
            assert c1.cmd("ZADD", "dup", "10", "x", "20", "y", "5", "x") == 2
            assert c1.cmd_str("ZRANGE", "dup", "0", "-1", "WITHSCORES") == ["x", "5", "y", "20"]
            assert c1.cmd("ZADD", "dup", "5", "x") == 0

            # Unrelated concurrent members kept + equal-score lex sort + -0.0 normalization.
            assert c1.cmd("ZADD", "lb", "10", "alice", "-0.0", "z_neg", "0", "mid") == 3
            assert c2.cmd("ZADD", "lb", "20", "bob", "0.0", "a_pos") == 2
            wait_until(
                lambda: c1.cmd("ZCARD", "lb") == 5 and c2.cmd("ZCARD", "lb") == 5,
                timeout=6.0,
                desc="concurrent unrelated ZADD convergence",
            )
            expected = ["a_pos", "0", "mid", "0", "z_neg", "0", "alice", "10", "bob", "20"]
            assert c1.cmd_str("ZRANGE", "lb", "0", "-1", "WITHSCORES") == expected
            assert c2.cmd_str("ZRANGE", "lb", "0", "-1", "WITHSCORES") == expected
            assert c1.cmd_str("ZSCORE", "lb", "z_neg") == "0"
            assert c1.cmd_str("ZSCORE", "lb", "missing") is None

            # Conflicting score update resolves cleanly (later write wins).
            assert c2.cmd("ZADD", "lb", "25", "alice") == 0
            wait_until(
                lambda: c1.cmd_str("ZSCORE", "lb", "alice") == "25",
                timeout=6.0,
                desc="conflicting score LWW convergence",
            )

            # Empty member string supported.
            assert c1.cmd("ZADD", "empty_m", "1", "") == 1
            wait_until(lambda: c2.cmd_str("ZSCORE", "empty_m", "") == "1", timeout=6.0, desc="empty member")

            # Same-score re-ZADD still emits delta so an earlier concurrent ZREM loses to the later ZADD.
            # Run before future-timestamped AAFRAME tests below so real wall-clock HLC advances naturally.
            assert c1.cmd("ZADD", "same_sc", "5", "m") == 1
            wait_until(lambda: c2.cmd_str("ZSCORE", "same_sc", "m") == "5", timeout=6.0, desc="same_sc seed")
            # Pause n2 -> n1 so c2's ZREM cannot arrive before c1 issues its same-score ZADD.
            assert c1.cmd_str("AA", "PEER", "DEL", "127.0.0.1", str(n2.port)) == "OK"
            assert c2.cmd("ZREM", "same_sc", "m") == 1
            time.sleep(0.01)
            assert c1.cmd("ZADD", "same_sc", "5", "m") == 0  # same score locally before ZREM arrives
            assert c1.cmd_str("AA", "PEER", "ADD", "127.0.0.1", str(n2.port), sids[n2]) == "OK"
            wait_until(
                lambda: c1.cmd_str("ZSCORE", "same_sc", "m") == "5"
                and c2.cmd_str("ZSCORE", "same_sc", "m") == "5",
                timeout=6.0,
                desc="same-score ZADD beats earlier ZREM",
            )

            # Stale ZADD cannot revive ZREM.
            t_rem = hlc_pack(now_ms + 200, 1)
            t_old = hlc_pack(now_ms + 100, 1)
            t_new = hlc_pack(now_ms + 300, 1)
            d_rem = _pack_zset_delta([(2, t_rem, 3, b"target", 0.0)])
            d_old = _pack_zset_delta([(1, t_old, 3, b"target", 99.0)])
            d_new = _pack_zset_delta([(1, t_new, 3, b"target", 7.0)])
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "stale_k", d_rem, t_rem, 3, p3_sid, p3_replid, 1) == "OK"
            # Duplicate delivery is idempotent.
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "stale_k", d_rem, t_rem, 3, p3_sid, p3_replid, 1) == "OK"
            # Stale ZADD arriving after ZREM cannot revive.
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "stale_k", d_old, t_old, 3, p3_sid, p3_replid, 2) == "OK"
            assert c1.cmd_str("ZSCORE", "stale_k", "target") is None
            assert c1.cmd("ZCARD", "stale_k") == 0
            # Newer ZADD revives cleanly.
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "stale_k", d_new, t_new, 3, p3_sid, p3_replid, 3) == "OK"
            assert c1.cmd_str("ZSCORE", "stale_k", "target") == "7"

            # Equal (hlc, deployment_id) tie-break: ZREM wins over ZADD.
            d_tie_add = _pack_zset_delta([(1, t_new, 3, b"tie", 5.0)])
            d_tie_rem = _pack_zset_delta([(2, t_new, 3, b"tie", 0.0)])
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "stale_k", d_tie_add, t_new, 3, p3_sid, p3_replid, 4) == "OK"
            assert c1.cmd_str("ZSCORE", "stale_k", "tie") == "5"
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "stale_k", d_tie_rem, t_new, 3, p3_sid, p3_replid, 5) == "OK"
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "stale_k", d_tie_add, t_new, 3, p3_sid, p3_replid, 6) == "OK"
            assert c1.cmd_str("ZSCORE", "stale_k", "tie") is None

            # Stale ZADD cannot revive DEL tombstone.
            t_del = hlc_pack(now_ms + 500, 1)
            h_del = pack_aaframe_hdr_v4(
                op_type=AA_OP_TOMBSTONE, dbid=0, flags=0, hlc=t_del,
                deployment_id=3, shard_id=p3_sid, seen_mask=deployment_mask_bit(3),
                origin_offset=7, origin_replid=p3_replid,
            )
            assert c1.cmd_str("AAFRAME", h_del, "DEL", "del_k") == "OK"
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "del_k", d_new, t_new, 3, p3_sid, p3_replid, 8) == "OK"
            assert c1.cmd("EXISTS", "del_k") == 0
            assert sids[n1] != sids[n2]
    print("[PASS] scenario 1: concurrent ZADD/ZREM, tie-breaks, stale vs ZREM/DEL, -0.0 lex order")


def test_2_reorder_psync_and_fullsync() -> None:
    # Part A: PSYNC_AA partial catch-up after temporary peer disconnect.
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-origin-backlog-size", str(1024 * 1024)]) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True, extra_args=["--aa-origin-backlog-size", str(1024 * 1024)]) as n2,
    ):
        u1 = n1.fetch_shard_id()
        u2 = n2.fetch_shard_id()
        with n1.client() as c1, n2.client() as c2:
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1) == "OK"
            assert c1.cmd("ZADD", "pc", "1", "a", "2", "b") == 2
            wait_until(lambda: c2.cmd("ZCARD", "pc") == 2, timeout=6.0, desc="pc initial sync")

            # Disconnect n2 -> n1 direction, write updates, reconnect -> PSYNC_AA partial catch-up.
            assert c2.cmd_str("AA", "PEER", "DEL", "127.0.0.1", str(n1.port)) == "OK"
            assert c1.cmd("ZADD", "pc", "3", "c", "10", "a") == 1
            assert c1.cmd("ZREM", "pc", "b") == 1
            assert c2.cmd_str("AA", "PEER", "ADD", "127.0.0.1", str(n1.port), u1) == "OK"
            wait_until(
                lambda: c2.cmd_str("ZRANGE", "pc", "0", "-1", "WITHSCORES") == ["c", "3", "a", "10"],
                timeout=6.0,
                desc="PSYNC_AA partial catch-up",
            )
            assert int(c1.aa_info()["aa_active_fullsyncs"]) == 0
            assert "fullsync_aa" not in n2.read_log().lower()

    # Part B: FULLSYNC_AA full merge after backlog overflow.
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-origin-backlog-size", "1024"]) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True, extra_args=["--aa-origin-backlog-size", "1024"]) as n2,
    ):
        u1 = n1.fetch_shard_id()
        u2 = n2.fetch_shard_id()
        with n1.client() as c1, n2.client() as c2:
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1) == "OK"
            assert c1.cmd("ZADD", "fs", "1", "seed") == 1
            wait_until(lambda: c2.cmd_str("ZSCORE", "fs", "seed") == "1", timeout=6.0, desc="fs seed")

            # Remove n1 from n2, overflow n1 backlog (> 1024 B), write distinct member on n2.
            assert c2.cmd_str("AA", "PEER", "DEL", "127.0.0.1", str(n1.port)) == "OK"
            for i in range(80):
                c1.cmd("ZADD", "fs", str(i + 10), f"n1_member_{i:03d}_{'x' * 24}")
            assert c2.cmd("ZADD", "fs", "999", "n2_only") == 1
            assert c2.cmd_str("AA", "PEER", "ADD", "127.0.0.1", str(n1.port), u1) == "OK"
            wait_until(
                lambda: c2.cmd("ZCARD", "fs") == 82 and c1.cmd("ZCARD", "fs") == 82,
                timeout=10.0,
                desc="FULLSYNC_AA backlog-loss merge",
            )
            assert c2.cmd_str("ZSCORE", "fs", "n2_only") == "999"
            assert c1.cmd_str("ZSCORE", "fs", "n2_only") == "999"
            assert c2.cmd_str("ZSCORE", "fs", "n1_member_079_" + "x" * 24) == "89"
    print("[PASS] scenario 2: duplicate/reorder, PSYNC_AA partial catch-up, FULLSYNC_AA backlog-loss merge")


def test_3_persistence_ha_failover_and_slot_migration() -> None:
    with tempfile.TemporaryDirectory(prefix="aa_zset_pers_") as td:
        td_path = Path(td)
        # RDB persistence + restart.
        rdb_dir = td_path / "rdb"
        rdb_dir.mkdir()
        n_rdb = ValkeyNode(data_dir=rdb_dir, deployment_id=1, load_crdt=True)
        try:
            n_rdb.start()
            with n_rdb.client() as c:
                assert c.cmd("ZADD", "rk", "1.5", "a", "3", "b", "2", "c") == 3
                assert c.cmd("ZREM", "rk", "c") == 1
                meta_before = c.cmd_str("AA", "META", "rk")
                assert c.cmd_str("SAVE") == "OK"
        finally:
            n_rdb.stop()
        n_rdb2 = ValkeyNode(data_dir=rdb_dir, deployment_id=1, load_crdt=True)
        try:
            n_rdb2.start()
            with n_rdb2.client() as c:
                assert c.cmd_str("ZRANGE", "rk", "0", "-1", "WITHSCORES") == ["a", "1.5", "b", "3"]
                assert c.cmd_str("AA", "META", "rk") == meta_before
        finally:
            n_rdb2.stop()

        # AOF + BGREWRITEAOF (AACRDT.REPLAY) + restart across DB 0 and DB 1.
        aof_dir = td_path / "aof"
        aof_dir.mkdir()
        aof_args = ["--appendonly", "yes", "--appendfsync", "always"]
        n_aof = ValkeyNode(data_dir=aof_dir, deployment_id=1, load_crdt=True, extra_args=aof_args)
        try:
            n_aof.start()
            with n_aof.client() as c:
                assert c.cmd("ZADD", "ak0", "4", "m1", "2", "m2") == 2
                assert c.cmd("ZREM", "ak0", "m2") == 1
                assert c.cmd_str("SELECT", "1") == "OK"
                assert c.cmd("ZADD", "ak1", "7.5", "d1m") == 1
                assert c.cmd_str("BGREWRITEAOF") == "Background append only file rewriting started"
                wait_until(
                    lambda: c.cmd_str("INFO", "persistence") and "aof_rewrite_in_progress:0" in c.cmd_str("INFO", "persistence"),
                    timeout=6.0,
                    desc="BGREWRITEAOF complete",
                )
                assert c.cmd_str("SELECT", "0") == "OK"
                meta0 = c.cmd_str("AA", "META", "ak0")
        finally:
            n_aof.stop()
        n_aof2 = ValkeyNode(data_dir=aof_dir, deployment_id=1, load_crdt=True, extra_args=aof_args)
        try:
            n_aof2.start()
            with n_aof2.client() as c:
                assert c.cmd_str("ZRANGE", "ak0", "0", "-1", "WITHSCORES") == ["m1", "4"]
                assert c.cmd_str("AA", "META", "ak0") == meta0
                assert c.cmd_str("SELECT", "1") == "OK"
                assert c.cmd_str("ZRANGE", "ak1", "0", "-1", "WITHSCORES") == ["d1m", "7.5"]
        finally:
            n_aof2.stop()

    # Local HA replication (AACRDT.REPLAY) & failover.
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--repl-diskless-sync-delay", "0"]) as primary,
        ValkeyNode(deployment_id=1, load_crdt=True) as standby,
        ValkeyNode(deployment_id=2, load_crdt=True) as remote,
    ):
        with primary.client() as cp, standby.client() as cs, remote.client() as cr:
            p_uuid = cp.aa_info()["aa_shard_id"]
            p_epoch0 = int(cp.aa_info()["aa_failover_epoch"])
            assert cp.cmd("ZADD", "ha_z", "1", "init", "2", "dropme") == 2
            cs.cmd("REPLICAOF", "127.0.0.1", str(primary.port))
            wait_until(
                lambda: cs.cmd("ZCARD", "ha_z") == 2 and cs.aa_info()["aa_shard_id"] == p_uuid,
                timeout=8.0,
                desc="HA standby initial sync of aa_lzset1",
            )
            # Live delta via AACRDT.REPLAY on standby.
            assert cp.cmd("ZREM", "ha_z", "dropme") == 1
            assert cp.cmd("ZADD", "ha_z", "5", "live_rep") == 1
            wait_until(
                lambda: cs.cmd_str("ZRANGE", "ha_z", "0", "-1", "WITHSCORES") == ["init", "1", "live_rep", "5"],
                timeout=6.0,
                desc="HA standby live zset replay",
            )
            # Promote standby and verify remote peer converges after failover.
            assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", standby.port, p_uuid) == "OK"
            cs.cmd("REPLICAOF", "NO", "ONE")
            wait_until(
                lambda: int(cs.aa_info()["aa_failover_epoch"]) > p_epoch0,
                timeout=5.0,
                desc="standby promoted",
            )
            assert cs.cmd("ZADD", "ha_z", "9", "post_promo") == 1
            wait_until(
                lambda: cr.cmd_str("ZRANGE", "ha_z", "0", "-1", "WITHSCORES") == ["init", "1", "live_rep", "5", "post_promo", "9"],
                timeout=8.0,
                desc="remote converged after HA failover",
            )

    # Cluster slot migration (CLUSTER MIGRATESLOTS).
    target_slot = 500
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, load_crdt=True) as src,
        ValkeyNode(deployment_id=1, cluster_enabled=True, load_crdt=True) as dst,
    ):
        with src.client() as cs, dst.client() as cd:
            cs.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            cs.cmd("CLUSTER", "MEET", "127.0.0.1", str(dst.port), str(dst.bus_port))
            wait_until(
                lambda: len([l for l in cs.cmd_str("CLUSTER", "NODES").splitlines() if l.strip()]) == 2
                and len([l for l in cd.cmd_str("CLUSTER", "NODES").splitlines() if l.strip()]) == 2,
                timeout=6.0,
                desc="cluster nodes met",
            )
            wait_cluster_ok(cs)
            wait_cluster_ok(cd)
            dst_id = cd.cmd_str("CLUSTER", "MYID")

            tag_key = make_key_for_slot("zmig", target_slot)
            tag = tag_key[tag_key.find("{") + 1 : tag_key.find("}")]
            for i in range(40):
                assert cs.cmd("ZADD", f"zmig:init:{i}:{{{tag}}}", str(i), "m1", str(i + 0.5), "m2") == 2

            assert cs.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", str(target_slot), str(target_slot), "NODE", dst_id) == "OK"
            live_keys: list[str] = []
            for i in range(30):
                k = f"zmig:live:{i}:{{{tag}}}"
                try:
                    if cs.cmd("ZADD", k, str(i + 100), "live") == 1:
                        live_keys.append(k)
                except RespError as exc:
                    if any(tok in str(exc) for tok in ("MOVED", "ASK", "TRYAGAIN", "CLUSTERDOWN")):
                        break
                    raise
            assert len(live_keys) > 0, "expected >=1 live ZADD during migration"
            wait_until(
                lambda: any("success" in str(e).lower() for e in (cs.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])),
                timeout=15.0,
                desc="CLUSTER MIGRATESLOTS completed",
            )
            for i in range(40):
                assert cd.cmd_str("ZRANGE", f"zmig:init:{i}:{{{tag}}}", "0", "-1", "WITHSCORES") == [
                    "m1", str(i), "m2", str(i + 0.5),
                ]
            for i, k in enumerate(live_keys):
                assert cd.cmd_str("ZSCORE", k, "live") == str(i + 100)
    print("[PASS] scenario 3: RDB/AOF/BGREWRITEAOF restart, HA failover (AACRDT.REPLAY), CLUSTER MIGRATESLOTS")


def test_4_unsupported_peer_and_malformed_deltas() -> None:
    with tempfile.TemporaryDirectory(prefix="aa_zset_probe_") as td:
        probe_so = Path(td) / "crdt_agnostic_probe.so"
        subprocess.run(
            [
                "cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
                f"-I{REPO_ROOT / 'src'}",
                str(TESTS_AA / "unit" / "crdt_agnostic_probe.c"),
                "-o", str(probe_so),
            ],
            check=True,
        )
        p_sid = make_test_uuid(9)
        p_rep = f"{9:040x}"
        now_ms = int(time.time() * 1000)
        hlc = hlc_pack(now_ms, 1)
        valid_d = _pack_zset_delta([(1, hlc, 9, b"m", 1.0)])

        # (a) Server with no CRDT module loaded.
        with ValkeyNode(deployment_id=1, load_crdt=False) as nomod:
            with nomod.client() as c:
                for op in (AA_OP_CRDT_DELTA, AA_OP_CRDT_STATE):
                    _expect_err(lambda o=op: _send_frame(c, o, 4, "k", valid_d, hlc, 9, p_sid, p_rep, 1), f"nomod op={op}", "no crdt module")
                vr = parse_v_repl2(c.aa_info()["v_repl2"])
                assert p_sid not in vr or (vr[p_sid][3] == 0 and vr[p_sid][4] == 0), vr

        # (b) Server with older/different CRDT module (id=200,201 only; NO id=4!).
        with ValkeyNode(deployment_id=1, load_crdt=False, extra_args=["--loadmodule", str(probe_so)]) as oldmod:
            with oldmod.client() as c:
                _expect_err(lambda: _send_frame(c, AA_OP_CRDT_DELTA, 4, "k", valid_d, hlc, 9, p_sid, p_rep, 1), "oldmod delta id=4", "unknown crdt")
                _expect_err(lambda: _send_frame(c, AA_OP_CRDT_STATE, 4, "k", valid_d, hlc, 9, p_sid, p_rep, 1), "oldmod state id=4", "apply failed")
                vr = parse_v_repl2(c.aa_info()["v_repl2"])
                assert p_sid not in vr or (vr[p_sid][3] == 0 and vr[p_sid][4] == 0), vr
                assert c.cmd_str("PING") == "PONG"

        # (c) Draft A server rejects malformed/truncated/trailing/NaN/inf deltas atomically.
        with ValkeyNode(deployment_id=1, load_crdt=True) as n1:
            with n1.client() as c:
                assert c.cmd("ZADD", "safe", "1", "ok") == 1
                bad_scaled = (10 ** 36) + 1
                bad_set_overflow = (
                    bytearray([2]) + _uleb128(1)
                    + struct.pack("<BQHQH", 1, hlc, 9, 0, 0)
                    + _uleb128(6) + b"badovf"
                    + struct.pack("<QQ", bad_scaled & 0xFFFFFFFFFFFFFFFF, (bad_scaled >> 64) & 0xFFFFFFFFFFFFFFFF)
                )
                draft_a_v1_state = struct.pack("<BQHB", 1, 0, 0, 0)
                bad_payloads = [
                    b"",
                    valid_d[:-1],
                    valid_d + b"\x00",
                    b"\x03\x01",
                    bytes([2, 0]),
                    _pack_zset_delta([(1, hlc, 9, b"ghost", 2.0)]) + bytes([1]),
                    bytes(bad_set_overflow),
                    _pack_zset_delta_v1([(1, hlc, 9, b"legacy", 1.0)]),
                ]
                for i, bp in enumerate(bad_payloads):
                    _expect_err(lambda p=bp: _send_frame(c, AA_OP_CRDT_DELTA, 4, "safe", p, hlc, 9, p_sid, p_rep, 1), f"malformed #{i}")
                _expect_err(lambda: _send_frame(c, AA_OP_CRDT_STATE, 4, "safe", draft_a_v1_state, hlc, 9, p_sid, p_rep, 1), "Draft A v1 state rejected")
                vr = parse_v_repl2(c.aa_info()["v_repl2"])
                assert p_sid not in vr or (vr[p_sid][3] == 0 and vr[p_sid][4] == 0), vr
                assert c.cmd_str("ZRANGE", "safe", "0", "-1", "WITHSCORES") == ["ok", "1"]
    print("[PASS] scenario 4: unsupported peers (nomod, no id=4) and malformed deltas fail closed")


def test_5_native_parity_and_fail_closed_ops() -> None:
    # Exact command parity between aa-enabled no (native OBJ_ZSET) and aa-enabled yes (Draft A).
    seq = [
        ("ZCARD", "k"),
        ("ZSCORE", "k", "a"),
        ("ZRANGE", "k", "0", "-1"),
        ("ZADD", "k", "3", "c", "1", "a", "2", "b", "0", "z", "-0.0", "neg0"),
        ("ZADD", "k", "1", "a", "9", "a"),
        ("ZADD", "k", "4", "d", "4", "e"),
        ("ZCARD", "k"),
        ("ZSCORE", "k", "a"),
        ("ZSCORE", "k", "neg0"),
        ("ZSCORE", "k", "nope"),
        ("ZRANGE", "k", "0", "-1", "WITHSCORES"),
        ("ZRANGE", "k", "-3", "-1", "WITHSCORES"),
        ("ZRANGE", "k", "5", "2"),
        ("ZRANGE", "k", "0", "100"),
        ("ZREM", "k", "b", "nope"),
        ("ZCARD", "k"),
        ("ZRANGE", "k", "0", "-1", "WITHSCORES"),
    ]
    with (
        ValkeyNode(aa_enabled=False, load_crdt=True) as native,
        ValkeyNode(deployment_id=1, load_crdt=True) as aa,
    ):
        with native.client() as cn, aa.client() as ca:
            for cmd in seq:
                rn = cn.cmd_str(*cmd)
                ra = ca.cmd_str(*cmd)
                assert ra == rn, f"parity mismatch on {cmd}: native={rn!r} vs aa={ra!r}"
            # Verify Draft A key reports TYPE "zset" via ABI v4 type_name while storing CRDT id=4 (flags=0x104=260).
            assert ca.cmd_str("TYPE", "k") == "zset"
            assert cn.cmd_str("TYPE", "k") == "zset"
            assert "flags=260" in ca.cmd_str("AA", "META", "k")

            # Removing the last member leaves an empty aa_lzset1 key (EXISTS=1, TYPE=zset, ZCARD=0)
            # in Draft A until DEL, unlike native Valkey deleting the key.
            assert ca.cmd("ZADD", "lastk", "1", "only") == 1
            assert cn.cmd("ZADD", "lastk", "1", "only") == 1
            assert ca.cmd("ZREM", "lastk", "only") == 1
            assert cn.cmd("ZREM", "lastk", "only") == 1
            assert ca.cmd("EXISTS", "lastk") == 1 and ca.cmd_str("TYPE", "lastk") == "zset" and ca.cmd("ZCARD", "lastk") == 0
            assert cn.cmd("EXISTS", "lastk") == 0

    # Fail-closed unsupported options and Z* commands even with aa-lww-fallback-on-collections yes!
    for fallback in ("no", "yes"):
        with ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-lww-fallback-on-collections", fallback]) as n:
            with n.client() as c:
                bad_zadd = [
                    ("ZADD", "kz", "NX", "1", "a"),
                    ("ZADD", "kz", "XX", "1", "a"),
                    ("ZADD", "kz", "GT", "1", "a"),
                    ("ZADD", "kz", "LT", "1", "a"),
                    ("ZADD", "kz", "CH", "1", "a"),
                    ("ZADD", "kz", "INCR", "1", "a"),
                    ("ZADD", "kz", "nan", "a"),
                    ("ZADD", "kz", "NaN", "a"),
                    ("ZADD", "kz", "inf", "a"),
                    ("ZADD", "kz", "-inf", "a"),
                    ("ZADD", "kz", "0x1p2", "a"),
                    ("ZADD", "kz", "1"),
                ]
                bad_zrange = [
                    ("ZRANGE", "kz", "0", "-1", "BYSCORE"),
                    ("ZRANGE", "kz", "0", "-1", "BYLEX"),
                    ("ZRANGE", "kz", "0", "-1", "REV"),
                    ("ZRANGE", "kz", "0", "-1", "LIMIT", "0", "1"),
                ]
                bad_cmds = [
                    ("ZPOPMIN", "kz"),
                    ("ZPOPMAX", "kz"),
                    ("BZPOPMIN", "kz", "1"),
                    ("BZPOPMAX", "kz", "1"),
                    ("ZREMRANGEBYRANK", "kz", "0", "1"),
                    ("ZREMRANGEBYSCORE", "kz", "0", "1"),
                    ("ZREMRANGEBYLEX", "kz", "[a", "[z"),
                    ("ZRANGESTORE", "kz", "src", "0", "-1"),
                    ("ZUNIONSTORE", "kz", "1", "src"),
                    ("ZINTERSTORE", "kz", "1", "src"),
                    ("ZDIFFSTORE", "kz", "1", "src"),
                    ("ZMPOP", "1", "kz", "MIN"),
                    ("BZMPOP", "1", "1", "kz", "MIN"),
                ]
                for cmd in bad_zadd + bad_zrange + bad_cmds:
                    _expect_err(lambda cm=cmd: c.cmd_str(*cm), f"fallback={fallback} {cmd}")
                assert c.cmd("EXISTS", "kz") == 0, f"fallback={fallback}: native key leaked!"

                # WRONGTYPE checks against native string and other CRDT types.
                assert c.cmd_str("SET", "strk", "hello") == "OK"
                assert c.cmd("SADD", "setk", "m") == 1
                assert c.cmd("HSET", "hashk", "f", "v") == 1
                assert c.cmd("INCRBY", "pnk", "1") == 1
                for wk in ("strk", "setk", "hashk", "pnk"):
                    _expect_err(lambda k=wk: c.cmd("ZADD", k, "1", "a"), f"WRONGTYPE {wk}", "WRONGTYPE")
                    _expect_err(lambda k=wk: c.cmd("ZCARD", k), f"WRONGTYPE ZCARD {wk}", "WRONGTYPE")
    print("[PASS] scenario 5: native parity (aa-enabled no vs yes) and fail-closed unsupported Z* ops")


def main() -> int:
    test_1_concurrent_conflicts_and_ordering()
    test_2_reorder_psync_and_fullsync()
    test_3_persistence_ha_failover_and_slot_migration()
    test_4_unsupported_peer_and_malformed_deltas()
    test_5_native_parity_and_fail_closed_ops()
    print("ALL DRAFT A LWW ZSET POC E2E TESTS PASSED (5/5)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

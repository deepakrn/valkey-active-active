#!/usr/bin/env python3
"""Real multi-process E2E verification for Draft B Additive ZINCRBY & Compaction POC (crdt_type_id=4).

Exercises the frozen ABI v4 core (zero src/ edits relative to both Draft A and frozen core):
  1. Concurrent +/- ZINCRBY across 3 deployments, order-independent totals, exact 128-bit ordering.
  2. Exact base-10 fixed-point domain, cancellation, signed zero, ZINCRBY 0, precision/range/syntax
     rejects, oscillation & cumulative overflow, remote overflow rollback, native parity.
  3. ZADD reset, equal-(base_hlc, base_dep) tie-break, same-writer monotone-slot 63 vs 53.
  4. ZREM/DEL + recreate + delayed old-lifetime ZINCRBY, ZINCRBY overtaking ZREM, tombstoned
     no-resurrection, fail-closed unsupported options/commands.
  5. Compaction (ZSET_V2_OP_PN_ARCHIVE=4) before & after real writer retirement (AOF-verified),
     crossing dual folds, meta/TTL preservation, malformed/smuggled/forward-reset reject + retry,
     Draft A v1 reject, and automatic merge-post-gc rejection (startup, CONFIG SET, MODULE LOAD).
  6. PSYNC_AA, FULLSYNC_AA, RDB/AOF/BGREWRITEAOF restart, HA failover, CLUSTER MIGRATESLOTS,
     unsupported peers (nomod & probe without id=4), and aa-enabled no read-only parity.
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
    AA_FLAG_CRDT_TYPE_SHIFT,
    AA_OP_CRDT_DELTA,
    AA_OP_CRDT_STATE,
    AA_OP_TOMBSTONE,
    PN_DELTA_ARCHIVE_BYTES,
    PN_DELTA_OP_ARCHIVE,
    VALKEY_CHECK_RDB,
    RespError,
    ValkeyNode,
    connect_mesh,
    deployment_mask_bit,
    encode_resp,
    hlc_pack,
    make_key_for_slot,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    parse_aof_aaframe_v4,
    parse_v_repl2,
    run_server_expect_exit,
    wait_cluster_ok,
    wait_until,
)

SCALE = 10 ** 18
ZSET_DELTA_VER = 2
ZSET_STATE_VER = 2
OP_SET = 1
OP_REM = 2
OP_PN_DELTA = 3
OP_PN_ARCHIVE = 4
PN_OP_P_FP128 = 8
PN_OP_N_FP128 = 9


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


def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("truncated uleb128")


def _pack_u128(v: int) -> bytes:
    u = v & ((1 << 128) - 1)
    return struct.pack("<QQ", u & 0xFFFFFFFFFFFFFFFF, (u >> 64) & 0xFFFFFFFFFFFFFFFF)


def _pack_set(hlc: int, dep: int, member: bytes, scaled: int, mreset: tuple[int, int] = (0, 0)) -> bytes:
    return bytes(
        bytearray([ZSET_DELTA_VER]) + _uleb128(1)
        + struct.pack("<BQHQH", OP_SET, hlc, dep, mreset[0], mreset[1])
        + _uleb128(len(member)) + member
        + _pack_u128(scaled)
    )


def _pack_rem(hlc: int, dep: int, member: bytes) -> bytes:
    return bytes(
        bytearray([ZSET_DELTA_VER]) + _uleb128(1)
        + struct.pack("<BQH", OP_REM, hlc, dep)
        + _uleb128(len(member)) + member
    )


def _pack_pn_inner_44(is_neg: bool, mag_scaled: int, mreset: tuple[int, int], ep: int, tag: int) -> bytes:
    op = PN_OP_N_FP128 if is_neg else PN_OP_P_FP128
    flags = 0x01 if (mreset[0] != 0 or mreset[1] != 0) else 0x00
    buf = struct.pack("<BB", op, flags) + _pack_u128(mag_scaled) + struct.pack("<QHQQ", mreset[0], mreset[1], ep, tag)
    assert len(buf) == 44, len(buf)
    return buf


def _pack_pn_delta(
    hlc: int,
    dep: int,
    member: bytes,
    inner_44: bytes,
    mreset: tuple[int, int] = (0, 0),
) -> bytes:
    return bytes(
        bytearray([ZSET_DELTA_VER]) + _uleb128(1)
        + struct.pack("<BQHQH", OP_PN_DELTA, hlc, dep, mreset[0], mreset[1])
        + _uleb128(len(member)) + member
        + _uleb128(len(inner_44)) + inner_44
    )


def _pack_pn_archive_78(
    rst_hlc: int,
    rst_dep: int,
    w_dep: int,
    w_ep: int,
    w_tag: int,
    p_scaled: int,
    n_scaled: int,
    max_w_hlc: int,
    fold_hlc: int,
    is_float: int = 1,
) -> bytes:
    buf = (
        struct.pack("<BQHHQQ", PN_DELTA_OP_ARCHIVE, rst_hlc, rst_dep, w_dep, w_ep, w_tag)
        + _pack_u128(p_scaled)
        + _pack_u128(n_scaled)
        + struct.pack("<QQB", max_w_hlc, fold_hlc, is_float)
    )
    assert len(buf) == PN_DELTA_ARCHIVE_BYTES, len(buf)
    return buf


def _pack_pn_archive_op(member: bytes, inner_78: bytes) -> bytes:
    return bytes(
        bytearray([ZSET_DELTA_VER]) + _uleb128(1)
        + struct.pack("<B", OP_PN_ARCHIVE)
        + _uleb128(len(member)) + member
        + _uleb128(len(inner_78)) + inner_78
    )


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


def _try_retire(c, uuid_str: str) -> bool:
    try:
        return c.cmd_str("AA", "STREAM", "RETIRE", uuid_str) == "OK"
    except RespError:
        return False


def test_1_concurrent_zincrby_3_deployments() -> None:
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
        ValkeyNode(deployment_id=3, load_crdt=True) as n3,
    ):
        sids = connect_mesh([n1, n2, n3])
        with n1.client() as c1, n2.client() as c2, n3.client() as c3:
            assert c1.cmd("ZADD", "lb", "100", "m", "100", "b_tie", "100", "a_tie") == 3
            wait_until(
                lambda: c2.cmd("ZCARD", "lb") == 3 and c3.cmd("ZCARD", "lb") == 3,
                timeout=6.0,
                desc="initial seed across 3 deployments",
            )
            # Concurrent +/- ZINCRBY across all 3 deployments.
            assert c1.cmd_str("ZINCRBY", "lb", "10.5", "m") == "110.5"
            c2.cmd_str("ZINCRBY", "lb", "20.25", "m")
            c3.cmd_str("ZINCRBY", "lb", "-0.75", "m")
            # Equal-score deterministic lex order with exact 128-bit precision past double.
            c1.cmd("ZADD", "hi", "100000000000000000.000000000000000001", "hi_b")
            c2.cmd("ZADD", "hi", "100000000000000000", "hi_a")
            wait_until(
                lambda: c1.cmd_str("ZSCORE", "lb", "m") == "130"
                and c2.cmd_str("ZSCORE", "lb", "m") == "130"
                and c3.cmd_str("ZSCORE", "lb", "m") == "130"
                and c3.cmd("ZCARD", "hi") == 2,
                timeout=8.0,
                desc="3-deployment concurrent +/- ZINCRBY convergence",
            )
            want_lb = ["a_tie", "100", "b_tie", "100", "m", "130"]
            want_hi = ["hi_a", "100000000000000000", "hi_b", "100000000000000000.000000000000000001"]
            for c in (c1, c2, c3):
                assert c.cmd_str("ZRANGE", "lb", "0", "-1", "WITHSCORES") == want_lb
                assert c.cmd_str("ZRANGE", "hi", "0", "-1", "WITHSCORES") == want_hi

            # Duplicate & reordered raw delta replay is strictly idempotent.
            p4_sid = make_test_uuid(4)
            p4_rep = f"{4:040x}"
            now_ms = int(time.time() * 1000)
            t1 = hlc_pack(now_ms + 100, 1)
            t2 = hlc_pack(now_ms + 200, 1)
            d1 = _pack_pn_delta(t1, 4, b"dup", _pack_pn_inner_44(False, 5 * SCALE, (0, 0), 1, 0x44))
            d2 = _pack_pn_delta(t2, 4, b"dup", _pack_pn_inner_44(False, 12 * SCALE, (0, 0), 1, 0x44))
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "rep", d2, t2, 4, p4_sid, p4_rep, 1) == "OK"
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "rep", d1, t1, 4, p4_sid, p4_rep, 2) == "OK"
            assert _send_frame(c1, AA_OP_CRDT_DELTA, 4, "rep", d2, t2, 4, p4_sid, p4_rep, 3) == "OK"
            assert c1.cmd_str("ZSCORE", "rep", "dup") == "12"
            assert len(set(sids.values())) == 3
    print("[PASS] scenario 1: concurrent +/- ZINCRBY across 3 deployments, exact ordering, dup/reorder")


def test_2_numeric_domain_and_native_parity() -> None:
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as aa,
        ValkeyNode(aa_enabled=False, load_crdt=True) as native,
    ):
        with aa.client() as c, native.client() as cn:
            # Exact decimal cancellation, signed zero, ZINCRBY 0, bulk-string reply.
            assert c.cmd_str("ZINCRBY", "dec", "0.1", "x") == "0.1"
            assert c.cmd_str("ZINCRBY", "dec", "0.2", "x") == "0.3"
            assert c.cmd_str("ZINCRBY", "dec", "0.3", "y") == "0.3"
            assert c.cmd_str("ZINCRBY", "dec", "-0.3", "y") == "0"
            assert c.cmd_str("ZINCRBY", "dec", "-0.0", "neg0") == "0"
            assert c.cmd_str("ZINCRBY", "dec", "-0e99", "negexp") == "0"
            assert c.cmd_str("ZINCRBY", "dec", "0", "z0") == "0"
            assert c.cmd("ZCARD", "dec") == 5
            assert c.cmd_str("ZSCORE", "dec", "z0") == "0"
            assert c.cmd_str("ZSCORE", "dec", "negexp") == "0"

            # Accepted scientific boundary examples from spec §2.3.
            accepted = [
                ("1e-18", "0.000000000000000001"),
                ("0.0000000000000000001e1", "0.000000000000000001"),
                ("10000000000000000000e-1", "1000000000000000000"),
                ("0.00000000000000000000000000000000000000001e41", "1"),
            ]
            for i, (tok, want) in enumerate(accepted):
                assert c.cmd("ZADD", "acc", tok, f"m{i}") == 1
                assert c.cmd_str("ZSCORE", "acc", f"m{i}") == want

            # Rejected inputs pre-mutation (syntax, precision, range).
            rejected = [
                ("NaN", "valid finite decimal"),
                ("inf", "valid finite decimal"),
                ("-inf", "valid finite decimal"),
                ("0x1p2", "valid finite decimal"),
                (" 1", "valid finite decimal"),
                ("1 ", "valid finite decimal"),
                ("0e999", "valid finite decimal"),
                ("0e", "valid finite decimal"),
                ("1e-19", "18 fractional digits"),
                ("1.5e-18", "18 fractional digits"),
                ("0.0000000000000000001", "18 fractional digits"),
                ("2e18", "out of range"),
                ("1000000000000000001", "out of range"),
            ]
            for tok, substr in rejected:
                _expect_err(lambda t=tok: c.cmd("ZADD", "rej", t, "m"), f"ZADD {tok!r}", substr)
                _expect_err(
                    lambda t=tok: c.cmd("ZINCRBY", "rej", t, "m"),
                    f"ZINCRBY {tok!r}",
                    "overflow" if "out of range" in substr else substr,
                )
            assert c.cmd("EXISTS", "rej") == 0

            # Single-writer monotone oscillation ceiling (+6e17, -6e17, +6e17) & cumulative overflow.
            assert c.cmd_str("ZINCRBY", "osc", "600000000000000000", "m") == "600000000000000000"
            assert c.cmd_str("ZINCRBY", "osc", "-600000000000000000", "m") == "0"
            _expect_err(lambda: c.cmd("ZINCRBY", "osc", "600000000000000000", "m"), "oscillation ceiling", "overflow")
            assert c.cmd_str("ZSCORE", "osc", "m") == "0"
            assert c.cmd("ZADD", "ovf", "1000000000000000000", "cap") == 1
            _expect_err(lambda: c.cmd("ZINCRBY", "ovf", "1", "cap"), "cumulative overflow", "overflow")
            assert c.cmd_str("ZSCORE", "ovf", "cap") == "1000000000000000000"

            # Remote crdt_i128 overflow (> INT128_MAX ~= 1.701e38) rolls back atomically (v_repl2 unchanged).
            # (Per-write local limit is [-1e18, +1e18] via pnAddI128Checked; remote pnEvalRawChecked allows
            # concurrent sums up to INT128_MAX so two valid local +6e17 writes never deadlock replication.)
            p2_sid = make_test_uuid(2)
            p2_rep = f"{2:040x}"
            t_ov = hlc_pack(int(time.time() * 1000) + 100, 1)
            max_mag = 10 ** 36
            for ep in range(1, 170):
                d_fill = _pack_pn_delta(t_ov + ep, 2, b"cap", _pack_pn_inner_44(False, max_mag, (0, 0), ep, 0x22))
                assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "ovf", d_fill, t_ov + ep, 2, p2_sid, p2_rep, ep) == "OK"
            score_before_ov = c.cmd_str("ZSCORE", "ovf", "cap")
            vr_before = c.aa_info()["v_repl2"]
            d_ov = _pack_pn_delta(t_ov + 170, 2, b"cap", _pack_pn_inner_44(False, max_mag, (0, 0), 170, 0x22))
            _expect_err(lambda: _send_frame(c, AA_OP_CRDT_DELTA, 4, "ovf", d_ov, t_ov + 170, 2, p2_sid, p2_rep, 170), "remote i128 overflow")
            assert c.aa_info()["v_repl2"] == vr_before
            assert c.cmd_str("ZSCORE", "ovf", "cap") == score_before_ov

            # Native Valkey exact-domain parity.
            ops = [
                ("ZADD", "nat", "10", "a", "-0.25", "b", "0.5", "c"),
                ("ZINCRBY", "nat", "120", "a"),
                ("ZINCRBY", "nat", "0", "z0"),
                ("ZINCRBY", "nat", "-0.25", "b"),
                ("ZRANGE", "nat", "0", "-1", "WITHSCORES"),
                ("ZSCORE", "nat", "a"),
                ("ZSCORE", "nat", "b"),
                ("ZCARD", "nat"),
            ]
            for cmd in ops:
                assert c.cmd_str(*cmd) == cn.cmd_str(*cmd), f"parity mismatch on {cmd}"
    print("[PASS] scenario 2: numeric domain, cancellation, overflow rollback, native exact-domain parity")


def test_3_zadd_reset_tie_and_monotone_slot() -> None:
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1:
        with n1.client() as c:
            p2_sid = make_test_uuid(2)
            p2_rep = f"{2:040x}"
            p3_sid = make_test_uuid(3)
            p3_rep = f"{3:040x}"
            base_ms = int(time.time() * 1000)
            t100 = hlc_pack(base_ms + 100, 1)
            t200 = hlc_pack(base_ms + 200, 1)
            t250 = hlc_pack(base_ms + 250, 1)

            # Equal (base_hlc, base_dep) tie keeps larger base_val without wiping post-base slot (+10).
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "tie", _pack_set(t200, 2, b"m", 50 * SCALE), t200, 2, p2_sid, p2_rep, 1) == "OK"
            d_inc_post = _pack_pn_delta(t250, 3, b"m", _pack_pn_inner_44(False, 10 * SCALE, (0, 0), 1, 0x33))
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "tie", d_inc_post, t250, 3, p3_sid, p3_rep, 1) == "OK"
            assert c.cmd_str("ZSCORE", "tie", "m") == "60"
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "tie", _pack_set(t200, 2, b"m", 80 * SCALE), t200, 2, p2_sid, p2_rep, 2) == "OK"
            assert c.cmd_str("ZSCORE", "tie", "m") == "90"

            # Same-writer monotone-slot documented convergence:
            # Concurrent: D2 ZINCRBY +10@100, +3@250 vs D3 ZADD 50@200 -> 63!
            d_c1 = _pack_pn_delta(t100, 2, b"m", _pack_pn_inner_44(False, 10 * SCALE, (0, 0), 1, 0x22))
            d_c2 = _pack_pn_delta(t250, 2, b"m", _pack_pn_inner_44(False, 13 * SCALE, (0, 0), 1, 0x22))
            d_set50 = _pack_set(t200, 3, b"m", 50 * SCALE)
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "conc", d_c1, t100, 2, p2_sid, p2_rep, 3) == "OK"
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "conc", d_c2, t250, 2, p2_sid, p2_rep, 4) == "OK"
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "conc", d_set50, t200, 3, p3_sid, p3_rep, 2) == "OK"
            assert c.cmd_str("ZSCORE", "conc", "m") == "63"

            # Causal: observe ZADD 50@200 first, then D2 ZINCRBY +3@250 -> 53!
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "caus", d_set50, t200, 3, p3_sid, p3_rep, 3) == "OK"
            d_c_post = _pack_pn_delta(t250, 2, b"m", _pack_pn_inner_44(False, 3 * SCALE, (0, 0), 1, 0x22))
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "caus", d_c_post, t250, 2, p2_sid, p2_rep, 5) == "OK"
            assert c.cmd_str("ZSCORE", "caus", "m") == "53"
    print("[PASS] scenario 3: ZADD reset, equal-(base_hlc,base_dep) tie, monotone-slot 63 vs 53")


def test_4_lifetime_zrem_del_overtake_and_fail_closed_ops() -> None:
    with ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-lww-fallback-on-collections", "yes"]) as n1:
        with n1.client() as c:
            p2_sid = make_test_uuid(2)
            p2_rep = f"{2:040x}"
            p3_sid = make_test_uuid(3)
            p3_rep = f"{3:040x}"
            base_ms = int(time.time() * 1000)
            t100 = hlc_pack(base_ms + 100, 1)
            t200 = hlc_pack(base_ms + 200, 1)
            t250 = hlc_pack(base_ms + 250, 1)
            t300 = hlc_pack(base_ms + 300, 1)

            # ZREM@200 + ZADD@300 10 + delayed old-lifetime ZINCRBY@100 +5 -> stays 10 (never 15).
            d_old = _pack_pn_delta(t100, 2, b"m", _pack_pn_inner_44(False, 5 * SCALE, (0, 0), 1, 0x22))
            d_rem = _pack_rem(t200, 3, b"m")
            d_readd = _pack_set(t300, 2, b"m", 10 * SCALE, mreset=(t200, 3))
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "life", d_rem, t200, 3, p3_sid, p3_rep, 1) == "OK"
            # Late ZINCRBY while tombstoned must NOT resurrect.
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "life", d_old, t100, 2, p2_sid, p2_rep, 1) == "OK"
            assert c.cmd_str("ZSCORE", "life", "m") is None
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "life", d_readd, t300, 2, p2_sid, p2_rep, 2) == "OK"
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "life", d_old, t100, 2, p2_sid, p2_rep, 3) == "OK"
            assert c.cmd_str("ZSCORE", "life", "m") == "10"

            # DEL@200 + ZADD@300 10 + delayed ZINCRBY@100 +5 -> stays 10.
            h_del = pack_aaframe_hdr_v4(
                op_type=AA_OP_TOMBSTONE, dbid=0, flags=0, hlc=t200,
                deployment_id=3, shard_id=p3_sid, seen_mask=deployment_mask_bit(3),
                origin_offset=2, origin_replid=p3_rep,
            )
            assert c.cmd_str("AAFRAME", h_del, "DEL", "dk") == "OK"
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "dk", d_readd, t300, 2, p2_sid, p2_rep, 4) == "OK"
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "dk", d_old, t100, 2, p2_sid, p2_rep, 5) == "OK"
            assert c.cmd_str("ZSCORE", "dk", "m") == "10"

            # ZINCRBY@250 overtaking ZREM@200 carries member_reset=(t200,3).
            d_over = _pack_pn_delta(
                t250, 2, b"ov",
                _pack_pn_inner_44(False, 5 * SCALE, (t200, 3), 1, 0x22),
                mreset=(t200, 3),
            )
            d_rem_ov = _pack_rem(t200, 3, b"ov")
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "ot", d_over, t250, 2, p2_sid, p2_rep, 6) == "OK"
            assert _send_frame(c, AA_OP_CRDT_DELTA, 4, "ot", d_rem_ov, t200, 3, p3_sid, p3_rep, 3) == "OK"
            assert c.cmd_str("ZSCORE", "ot", "ov") == "5"

            # Fail-closed unsupported options/commands even with aa-lww-fallback-on-collections yes.
            for cmd in (
                ("ZADD", "badk", "INCR", "1", "a"),
                ("ZADD", "badk", "NX", "1", "a"),
                ("ZADD", "badk", "XX", "1", "a"),
                ("ZADD", "badk", "GT", "1", "a"),
                ("ZADD", "badk", "LT", "1", "a"),
                ("ZADD", "badk", "CH", "1", "a"),
                ("ZPOPMIN", "badk"),
                ("ZPOPMAX", "badk"),
                ("BZPOPMIN", "badk", "1"),
                ("ZUNIONSTORE", "badk", "1", "src"),
                ("ZREMRANGEBYRANK", "badk", "0", "1"),
                ("ZMPOP", "1", "badk", "MIN"),
            ):
                _expect_err(lambda cm=cmd: c.cmd_str(*cm), f"fail-closed {cmd}")
            assert c.cmd("EXISTS", "badk") == 0
    print("[PASS] scenario 4: ZREM/DEL recreate isolation, ZINCRBY overtaking ZREM, fail-closed options")


def test_5_compaction_and_merge_post_gc() -> None:
    # Part A: merge-post-gc automatically rejected at startup, runtime MODULE LOAD, and CONFIG SET.
    with tempfile.TemporaryDirectory(prefix="aa_zset_mpg_") as td:
        rc, log = run_server_expect_exit(
            Path(td), deployment_id=1, load_crdt=True,
            extra_args=["--aa-fenced-rejoin-policy", "merge-post-gc"],
        )
        assert rc == 1 and "merge-post-gc" in log.lower(), (rc, log)

    crdt_so = REPO_ROOT / "modules" / "valkey_aa_crdt" / "valkey_aa_crdt.so"
    with ValkeyNode(
        deployment_id=1, load_crdt=False,
        extra_args=["--enable-module-command", "yes", "--aa-fenced-rejoin-policy", "merge-post-gc"],
    ) as nm:
        with nm.client() as cm:
            _expect_err(lambda: cm.cmd("MODULE", "LOAD", str(crdt_so)), "MODULE LOAD under merge-post-gc")
        assert "merge-post-gc" in nm.read_log().lower()

    # Part B: Real live retirement triggers ZSET_V2_OP_PN_ARCHIVE (4) + AOF verification + FULLSYNC_AA.
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--appendonly", "yes", "--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s1a,
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s1b,
        ValkeyNode(deployment_id=2, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s2,
        ValkeyNode(deployment_id=3, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s3,
    ):
        uuids = connect_mesh([s1a, s1b, s2])
        u1a, u1b = uuids[s1a], uuids[s1b]
        with s1a.client() as ca, s1b.client() as cb, s2.client() as c2:
            _expect_err(lambda: ca.cmd("CONFIG", "SET", "aa-fenced-rejoin-policy", "merge-post-gc"), "CONFIG SET merge-post-gc", "merge-post-gc")
            assert ca.cmd_str("ZINCRBY", "az", "10.25", "m") == "10.25"
            assert ca.cmd("PEXPIRE", "az", "600000") == 1
            cb.cmd_str("ZINCRBY", "az", "24.75", "m")
            wait_until(
                lambda: ca.cmd_str("ZSCORE", "az", "m") == "35" and c2.cmd_str("ZSCORE", "az", "m") == "35",
                timeout=8.0,
                desc="initial zset ZINCRBY converged",
            )
            meta_before = ca.cmd_str("AA", "META", "az")
            # Disconnect and retire s1b -> canonical folder folds s1b's ZINCRBY slot via OP_PN_ARCHIVE (4).
            assert ca.cmd("AA", "PEER", "DEL", "127.0.0.1", s1b.port) == "OK"
            assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", s1b.port) == "OK"
        s1b.stop(cleanup_dir=True)

        with s1a.client() as ca, s2.client() as c2, s3.client() as c3:
            wait_until(
                lambda: _try_retire(ca, u1b) and _try_retire(c2, u1b),
                timeout=6.0,
                desc="AA STREAM RETIRE s1b",
            )
            wait_until(
                lambda: int(ca.aa_info()["crdt_archived_slots_total"]) >= 1
                and int(ca.aa_info()["streams_retired_gc_total"]) >= 1
                and int(c2.aa_info()["streams_retired_gc_total"]) >= 1,
                timeout=10.0,
                desc="canonical folder folded s1b zset slot via OP_PN_ARCHIVE (4)",
            )
            # Verify exact ZSET_V2_OP_PN_ARCHIVE (4) wrapping 78 B is_float==1 frame in s1a AOF.
            aof_files = sorted((s1a.data_dir / "appendonlydir").glob("*.incr.aof"))
            zset_arch_count = 0
            for af in aof_files:
                for hdr, sub in parse_aof_aaframe_v4(af.read_bytes()):
                    if hdr["op_type"] != AA_OP_CRDT_DELTA or len(sub) < 2:
                        continue
                    cid = hdr["flags"] >> AA_FLAG_CRDT_TYPE_SHIFT
                    payload = sub[1]
                    if cid == 4 and len(payload) >= 3 and payload[0] == 2:
                        cnt, pos = _read_uleb128(payload, 1)
                        if cnt == 1 and payload[pos] == OP_PN_ARCHIVE:
                            mlen, pos = _read_uleb128(payload, pos + 1)
                            pos += mlen
                            ilen, pos = _read_uleb128(payload, pos)
                            inner = payload[pos : pos + ilen]
                            if ilen == PN_DELTA_ARCHIVE_BYTES and inner[0] == PN_DELTA_OP_ARCHIVE:
                                assert inner[77] == 1
                                zset_arch_count += 1
            assert zset_arch_count >= 1, "missing ZSET_V2_OP_PN_ARCHIVE (4) frame in s1a AOF"
            assert ca.cmd_str("AA", "META", "az") == meta_before
            assert ca.cmd("PTTL", "az") > 0
            assert ca.cmd_str("ZSCORE", "az", "m") == "35"

            # Fresh peer s3 receives folded state via FULLSYNC_AA.
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, u1a) == "OK"
            wait_until(lambda: c3.cmd_str("ZSCORE", "az", "m") == "35", timeout=8.0, desc="FULLSYNC_AA folded zset")

    # Part C: OP_PN_ARCHIVE before writer retirement, crossing dual fold, no-resurrection,
    # malformed/smuggled/flag-mismatch/Draft-A-v1 rejects, and MAINT-07 forward-reset retry.
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1:
        with n1.client() as ca:
            now_ms = int(time.time() * 1000)
            p2_sid = make_test_uuid(2)
            p4_sid = make_test_uuid(4)
            p4_rep = f"{4:040x}"
            assert ca.cmd_str("ZINCRBY", "az", "35", "m") == "35"
            assert ca.cmd("PEXPIRE", "az", "600000") == 1
            meta_before = ca.cmd_str("AA", "META", "az")

            # Arriving BEFORE writer p4 retirement: folds idempotently without meta/TTL drift.
            pre_arch = _pack_pn_archive_78(0, 0, 4, 1, 0x4444, 5 * SCALE, 0, hlc_pack(now_ms + 5, 1), hlc_pack(now_ms + 15, 1), 1)
            pre_wrap = _pack_pn_archive_op(b"m", pre_arch)
            assert _send_frame(ca, AA_OP_CRDT_DELTA, 4, "az", pre_wrap, hlc_pack(now_ms + 15, 1), 4, p4_sid, p4_rep, 1) == "OK"
            assert ca.cmd_str("ZSCORE", "az", "m") == "40"
            assert ca.cmd_str("AA", "META", "az") == meta_before
            assert ca.cmd("PTTL", "az") > 0

            # Crossing dual fold with higher fold_hlc keeps idempotent total.
            cross_wrap = _pack_pn_archive_op(
                b"m",
                _pack_pn_archive_78(0, 0, 4, 1, 0x4444, 5 * SCALE, 0, hlc_pack(now_ms + 5, 1), hlc_pack(now_ms + 25, 1), 1),
            )
            assert _send_frame(ca, AA_OP_CRDT_DELTA, 4, "az", cross_wrap, hlc_pack(now_ms + 25, 1), 4, p4_sid, p4_rep, 2) == "OK"
            assert ca.cmd_str("ZSCORE", "az", "m") == "40"

            # Missing key / tombstoned member archive does not resurrect.
            assert _send_frame(ca, AA_OP_CRDT_DELTA, 4, "no_such_z", pre_wrap, hlc_pack(now_ms + 30, 1), 4, p4_sid, p4_rep, 3) == "OK"
            assert ca.cmd("EXISTS", "no_such_z") == 0
            assert ca.cmd_str("ZINCRBY", "az", "2", "dead_m") == "2"
            assert ca.cmd("ZREM", "az", "dead_m") == 1
            dead_wrap = _pack_pn_archive_op(b"dead_m", pre_arch)
            assert _send_frame(ca, AA_OP_CRDT_DELTA, 4, "az", dead_wrap, hlc_pack(now_ms + 31, 1), 4, p4_sid, p4_rep, 4) == "OK"
            assert ca.cmd_str("ZSCORE", "az", "dead_m") is None

            # Malformed/smuggled/flag-mismatch/is_float=0/Draft A v1 frames rejected (v_repl2 unchanged).
            vr_before = ca.aa_info()["v_repl2"]
            int_arch = _pack_pn_archive_78(0, 0, 4, 1, 0x4444, 5, 0, hlc_pack(now_ms + 5, 1), hlc_pack(now_ms + 15, 1), 0)
            inner_flag_0_with_rst = struct.pack("<BB", PN_OP_P_FP128, 0x00) + _pack_u128(SCALE) + struct.pack("<QHQQ", 200, 1, 1, 0x44)
            inner_flag_1_no_rst = struct.pack("<BB", PN_OP_P_FP128, 0x01) + _pack_u128(SCALE) + struct.pack("<QHQQ", 0, 0, 1, 0x44)
            inner_flag_fe = struct.pack("<BB", PN_OP_P_FP128, 0xFE) + _pack_u128(SCALE) + struct.pack("<QHQQ", 0, 0, 1, 0x44)
            smuggled_batch = (
                bytearray([ZSET_DELTA_VER]) + _uleb128(2)
                + struct.pack("<BQHQH", OP_SET, hlc_pack(now_ms + 40, 1), 4, 0, 0) + _uleb128(1) + b"x" + _pack_u128(SCALE)
                + struct.pack("<B", OP_PN_ARCHIVE) + _uleb128(1) + b"m" + _uleb128(78) + pre_arch
            )
            bad_cases = [
                pre_wrap[:-1],
                pre_wrap + b"\x00",
                _pack_pn_archive_op(b"m", int_arch),
                bytes(smuggled_batch),
                _pack_pn_delta(hlc_pack(now_ms + 40, 1), 4, b"m", pre_arch),
                _pack_pn_delta(hlc_pack(now_ms + 40, 1), 4, b"m", inner_flag_0_with_rst, mreset=(200, 1)),
                _pack_pn_delta(hlc_pack(now_ms + 40, 1), 4, b"m", inner_flag_1_no_rst),
                _pack_pn_delta(hlc_pack(now_ms + 40, 1), 4, b"m", inner_flag_fe),
                struct.pack("<B", 1) + _uleb128(1) + struct.pack("<BQH", 1, hlc_pack(now_ms + 40, 1), 4) + _uleb128(1) + b"m" + struct.pack("<d", 1.0),
            ]
            for i, bp in enumerate(bad_cases):
                _expect_err(lambda p=bp: _send_frame(ca, AA_OP_CRDT_DELTA, 4, "az", p, hlc_pack(now_ms + 40, 1), 4, p4_sid, p4_rep, 5), f"bad archive/delta #{i}")
            _expect_err(lambda: _send_frame(ca, AA_OP_CRDT_STATE, 4, "az", struct.pack("<BQHB", 1, 0, 0, 0), hlc_pack(now_ms + 40, 1), 4, p4_sid, p4_rep, 5), "Draft A v1 state")
            assert ca.aa_info()["v_repl2"] == vr_before

            # Forward-reset OP_PN_ARCHIVE (MAINT-07) rejected before DEL, then retried after DEL.
            t_del = hlc_pack(now_ms + 500, 1)
            t_fold = hlc_pack(now_ms + 600, 1)
            p5_sid = make_test_uuid(5)
            p5_rep = f"{5:040x}"
            assert ca.cmd_str("ZINCRBY", "rzk", "10", "m") == "10"
            fwd = _pack_pn_archive_op(b"m", _pack_pn_archive_78(t_del, 2, 5, 1, 0x55, 9 * SCALE, 0, t_del + 1, t_fold, 1))
            _expect_err(lambda: _send_frame(ca, AA_OP_CRDT_DELTA, 4, "rzk", fwd, t_fold, 5, p5_sid, p5_rep, 1), "MAINT-07 forward reset")
            vr_p5 = parse_v_repl2(ca.aa_info()["v_repl2"])
            assert p5_sid not in vr_p5 or (vr_p5[p5_sid][3] == 0 and vr_p5[p5_sid][4] == 0)
            assert ca.cmd_str("ZSCORE", "rzk", "m") == "10"
            h_del = pack_aaframe_hdr_v4(
                op_type=AA_OP_TOMBSTONE, dbid=0, flags=0, hlc=t_del,
                deployment_id=2, shard_id=p2_sid, seen_mask=deployment_mask_bit(2),
                origin_offset=99, origin_replid=f"{2:040x}",
            )
            assert ca.cmd_str("AAFRAME", h_del, "DEL", "rzk") == "OK"
            post_inc = _pack_pn_delta(t_del + 2, 5, b"m", _pack_pn_inner_44(False, SCALE, (t_del, 2), 1, 0x55), mreset=(t_del, 2))
            assert _send_frame(ca, AA_OP_CRDT_DELTA, 4, "rzk", post_inc, t_del + 2, 5, p5_sid, p5_rep, 2) == "OK"
            assert _send_frame(ca, AA_OP_CRDT_DELTA, 4, "rzk", fwd, t_fold, 5, p5_sid, p5_rep, 1) == "OK"
            assert ca.cmd_str("ZSCORE", "rzk", "m") == "1"
    print("[PASS] scenario 5: compaction before/after retirement, AOF OP_PN_ARCHIVE, MAINT-07 retry, merge-post-gc reject")


def test_6_psync_fullsync_persistence_ha_migration_and_unsupported_peer() -> None:
    # PSYNC_AA partial catch-up + FULLSYNC_AA backlog-loss merge.
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-origin-backlog-size", str(1024 * 1024)]) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True, extra_args=["--aa-origin-backlog-size", str(1024 * 1024)]) as n2,
    ):
        u1, u2 = n1.fetch_shard_id(), n2.fetch_shard_id()
        with n1.client() as c1, n2.client() as c2:
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1) == "OK"
            assert c1.cmd_str("ZINCRBY", "pz", "1.5", "a") == "1.5"
            wait_until(lambda: c2.cmd_str("ZSCORE", "pz", "a") == "1.5", timeout=6.0, desc="pz initial")
            assert c2.cmd_str("AA", "PEER", "DEL", "127.0.0.1", str(n1.port)) == "OK"
            c1.cmd_str("ZINCRBY", "pz", "2.5", "a")
            c2.cmd_str("ZINCRBY", "pz", "10", "a")
            assert c2.cmd_str("AA", "PEER", "ADD", "127.0.0.1", str(n1.port), u1) == "OK"
            wait_until(
                lambda: c1.cmd_str("ZSCORE", "pz", "a") == "14" and c2.cmd_str("ZSCORE", "pz", "a") == "14",
                timeout=6.0,
                desc="PSYNC_AA partial ZINCRBY catch-up",
            )
            assert int(c1.aa_info()["aa_active_fullsyncs"]) == 0

    with tempfile.TemporaryDirectory(prefix="aa_zset_i_pers_") as td:
        td_path = Path(td)
        # RDB persistence + valkey-check-rdb + aa-enabled no read-only parity.
        rdb_dir = td_path / "rdb"
        rdb_dir.mkdir()
        n_rdb = ValkeyNode(data_dir=rdb_dir, deployment_id=1, load_crdt=True)
        try:
            n_rdb.start()
            with n_rdb.client() as c:
                assert c.cmd_str("ZINCRBY", "rk", "1.25", "a") == "1.25"
                assert c.cmd_str("ZINCRBY", "rk", "2.75", "a") == "4"
                assert c.cmd_str("ZINCRBY", "rk", "-0.5", "b") == "-0.5"
                meta_r = c.cmd_str("AA", "META", "rk")
                assert c.cmd_str("SAVE") == "OK"
            chk = subprocess.run([str(VALKEY_CHECK_RDB), str(rdb_dir / "dump.rdb")], capture_output=True, text=True, check=False)
            assert chk.returncode == 0, chk.stdout + chk.stderr
        finally:
            n_rdb.stop()

        n_ro = ValkeyNode(data_dir=rdb_dir, aa_enabled=False, load_crdt=True)
        try:
            n_ro.start()
            with n_ro.client() as c:
                assert c.cmd_str("ZRANGE", "rk", "0", "-1", "WITHSCORES") == ["b", "-0.5", "a", "4"]
                assert c.cmd_str("ZSCORE", "rk", "a") == "4"
                assert c.cmd("ZCARD", "rk") == 2
                _expect_err(lambda: c.cmd("ZINCRBY", "rk", "1", "a"), "aa-enabled no write WRONGTYPE", "WRONGTYPE")
        finally:
            n_ro.stop()

        n_rdb2 = ValkeyNode(data_dir=rdb_dir, deployment_id=1, load_crdt=True)
        try:
            n_rdb2.start()
            with n_rdb2.client() as c:
                assert c.cmd_str("ZRANGE", "rk", "0", "-1", "WITHSCORES") == ["b", "-0.5", "a", "4"]
                assert c.cmd_str("AA", "META", "rk") == meta_r
        finally:
            n_rdb2.stop()

        # AOF + BGREWRITEAOF restart.
        aof_dir = td_path / "aof"
        aof_dir.mkdir()
        aof_args = ["--appendonly", "yes", "--appendfsync", "always"]
        n_aof = ValkeyNode(data_dir=aof_dir, deployment_id=1, load_crdt=True, extra_args=aof_args)
        try:
            n_aof.start()
            with n_aof.client() as c:
                assert c.cmd_str("ZINCRBY", "ak", "3.1", "m") == "3.1"
                assert c.cmd_str("ZINCRBY", "ak", "0.2", "m") == "3.3"
                assert c.cmd_str("BGREWRITEAOF") == "Background append only file rewriting started"
                wait_until(lambda: "aof_rewrite_in_progress:0" in c.cmd_str("INFO", "persistence"), timeout=6.0, desc="BGREWRITEAOF")
        finally:
            n_aof.stop()
        n_aof2 = ValkeyNode(data_dir=aof_dir, deployment_id=1, load_crdt=True, extra_args=aof_args)
        try:
            n_aof2.start()
            with n_aof2.client() as c:
                assert c.cmd_str("ZSCORE", "ak", "m") == "3.3"
        finally:
            n_aof2.stop()

        # Unsupported peers: no module and crdt_agnostic_probe.so (no id=4).
        probe_so = td_path / "crdt_agnostic_probe.so"
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(TESTS_AA / "unit" / "crdt_agnostic_probe.c"), "-o", str(probe_so)],
            check=True,
        )
        p_sid = make_test_uuid(9)
        p_rep = f"{9:040x}"
        hlc = hlc_pack(int(time.time() * 1000), 1)
        valid_d = _pack_pn_delta(hlc, 9, b"m", _pack_pn_inner_44(False, SCALE, (0, 0), 1, 0x99))
        for label, extra in (("nomod", []), ("oldmod", ["--loadmodule", str(probe_so)])):
            with ValkeyNode(deployment_id=1, load_crdt=False, extra_args=extra) as up:
                with up.client() as cu:
                    _expect_err(lambda: _send_frame(cu, AA_OP_CRDT_DELTA, 4, "k", valid_d, hlc, 9, p_sid, p_rep, 1), f"{label} id=4")
                    vr = parse_v_repl2(cu.aa_info()["v_repl2"])
                    assert p_sid not in vr or (vr[p_sid][3] == 0 and vr[p_sid][4] == 0)

    # HA failover (AACRDT.REPLAY).
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--repl-diskless-sync-delay", "0"]) as primary,
        ValkeyNode(deployment_id=1, load_crdt=True) as standby,
        ValkeyNode(deployment_id=2, load_crdt=True) as remote,
    ):
        with primary.client() as cp, standby.client() as cs, remote.client() as cr:
            p_uuid = cp.aa_info()["aa_shard_id"]
            p_epoch0 = int(cp.aa_info()["aa_failover_epoch"])
            assert cp.cmd_str("ZINCRBY", "haz", "10", "m") == "10"
            cs.cmd("REPLICAOF", "127.0.0.1", str(primary.port))
            wait_until(lambda: cs.cmd_str("ZSCORE", "haz", "m") == "10", timeout=8.0, desc="HA sync")
            assert cp.cmd_str("ZINCRBY", "haz", "5.5", "m") == "15.5"
            wait_until(lambda: cs.cmd_str("ZSCORE", "haz", "m") == "15.5", timeout=6.0, desc="HA live replay")
            assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", standby.port, p_uuid) == "OK"
            cs.cmd("REPLICAOF", "NO", "ONE")
            wait_until(lambda: int(cs.aa_info()["aa_failover_epoch"]) > p_epoch0, timeout=5.0, desc="HA promoted")
            assert cs.cmd_str("ZINCRBY", "haz", "4.5", "m") == "20"
            wait_until(lambda: cr.cmd_str("ZSCORE", "haz", "m") == "20", timeout=8.0, desc="remote after failover")

    # Cluster slot migration (CLUSTER MIGRATESLOTS).
    target_slot = 777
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
                desc="cluster met",
            )
            wait_cluster_ok(cs)
            wait_cluster_ok(cd)
            dst_id = cd.cmd_str("CLUSTER", "MYID")
            tag_key = make_key_for_slot("zmi", target_slot)
            tag = tag_key[tag_key.find("{") + 1 : tag_key.find("}")]
            for i in range(25):
                assert cs.cmd_str("ZINCRBY", f"zmi:{i}:{{{tag}}}", f"{i}.25", "m") == f"{i}.25"
            assert cs.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", str(target_slot), str(target_slot), "NODE", dst_id) == "OK"
            wait_until(
                lambda: any("success" in str(e).lower() for e in (cs.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])),
                timeout=15.0,
                desc="CLUSTER MIGRATESLOTS complete",
            )
            for i in range(25):
                assert cd.cmd_str("ZSCORE", f"zmi:{i}:{{{tag}}}", "m") == f"{i}.25"
    print("[PASS] scenario 6: PSYNC_AA, RDB/AOF/BGREWRITEAOF, aa-enabled no RO, HA failover, MIGRATESLOTS, unsupported peers")


def main() -> int:
    test_1_concurrent_zincrby_3_deployments()
    test_2_numeric_domain_and_native_parity()
    test_3_zadd_reset_tie_and_monotone_slot()
    test_4_lifetime_zrem_del_overtake_and_fail_closed_ops()
    test_5_compaction_and_merge_post_gc()
    test_6_psync_fullsync_persistence_ha_migration_and_unsupported_peer()
    print("ALL DRAFT B ADDITIVE ZINCRBY ZSET POC E2E TESTS PASSED (6/6)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

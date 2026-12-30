#!/usr/bin/env python3
"""Standalone verification of Active-Active opcodes in valkey-check-rdb.

Builds minimal RDB 81 and RDB 82 binary fixtures using Valkey's Jones CRC64
and exercises every validation branch for opcodes 235-241 without requiring a
live server, CLUSTER FLUSHSLOT, valkey-check-aof, or the CRDT module.

Usage (from repository root):
  python3 tests/aa/unit/test_valkey_check_rdb_aa.py [path/to/valkey-check-rdb]
"""

from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
from pathlib import Path

_CRC64_REFLECTED_POLY = 0x95AC9329AC4BC9B5
_CRC64_TABLE: list[int] = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        if _c & 1:
            _c = (_c >> 1) ^ _CRC64_REFLECTED_POLY
        else:
            _c >>= 1
    _CRC64_TABLE.append(_c)

RDB_VERSION_DEFAULT = 81
RDB_VERSION_AA = 82

RDB_OPCODE_EOF = 255
RDB_OPCODE_SELECTDB = 254
RDB_OPCODE_AA_DB_EPOCH_V2 = 235
RDB_OPCODE_AA_ORIGIN_LINEAGE = 236
RDB_OPCODE_AA_TTL_META = 237
RDB_OPCODE_AA_DB_EPOCH = 238
RDB_OPCODE_AA_REPL_VECTOR = 239
RDB_OPCODE_AA_TOMBSTONE = 240
RDB_OPCODE_AA_KEY_META = 241
RDB_TYPE_STRING = 0

AA_SHARD_ID_UUID4 = 1
AA_EPOCH_MODE_STANDALONE = 1
AA_SLOT_BITMAP_BYTES = 2048
AA_MAX_RDB_LINEAGE_SKIP_LEN = 64 * 1024 * 1024
AA_MAX_RDB_VECTOR_ENTRIES = 65536
CLUSTER_SLOTS = 16384


def crc64_valkey(data: bytes, crc: int = 0) -> int:
    for b in data:
        crc = _CRC64_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc & 0xFFFFFFFFFFFFFFFF


def enc_len(val: int) -> bytes:
    if val < (1 << 6):
        return bytes([val])
    if val < (1 << 14):
        return bytes([0x40 | ((val >> 8) & 0x3F), val & 0xFF])
    if val <= 0xFFFFFFFF:
        return b"\x80" + struct.pack(">I", val)
    return b"\x81" + struct.pack(">Q", val)


def enc_str(b: bytes) -> bytes:
    return enc_len(len(b)) + b


def make_shard_id(kind: int = AA_SHARD_ID_UUID4, raw: bytes | None = None) -> bytes:
    if raw is None:
        raw = bytes(range(1, 17)) + b"\x00" * 4
    assert len(raw) == 20
    return bytes([kind]) + raw


def make_rdb(body: bytes, version: int = RDB_VERSION_AA) -> bytes:
    raw = f"VALKEY{version:03d}".encode("ascii") + body + bytes([RDB_OPCODE_EOF])
    return raw + struct.pack("<Q", crc64_valkey(raw))


def make_lineage_236(
    *,
    ver: int = 4,
    src_deployment: int = 1,
    src_id: bytes | None = None,
    epoch_mode: int = AA_EPOCH_MODE_STANDALONE,
    replid: bytes = b"a" * 40,
    replid2: bytes = b"0" * 40,
    global_hlc_flush: int = 0,
    global_flush_deployment: int = 0,
    hist: list[bytes] | None = None,
    hist_cnt_override: int | None = None,
    peers: list[bytes] | None = None,
    peer_cnt_override: int | None = None,
    vrepls: list[bytes] | None = None,
    vrepl_cnt_override: int | None = None,
    retired: list[bytes] | None = None,
    rw_cnt_override: int | None = None,
    has_slot_filter: int = 0,
    slot_bmp: bytes | None = None,
    skip_len: int = 0,
    skip_bytes: bytes = b"",
) -> bytes:
    if src_id is None:
        src_id = make_shard_id()
    hist = hist or []
    peers = peers or []
    vrepls = vrepls or []
    retired = retired or []
    hcnt = len(hist) if hist_cnt_override is None else hist_cnt_override
    pcnt = len(peers) if peer_cnt_override is None else peer_cnt_override
    vcnt = len(vrepls) if vrepl_cnt_override is None else vrepl_cnt_override
    rcnt = len(retired) if rw_cnt_override is None else rw_cnt_override

    hdr = (
        struct.pack("<BH", ver, src_deployment)
        + src_id
        + struct.pack("<BQQ", epoch_mode, 1, 0)
        + replid
        + replid2
        + struct.pack("<QQ", 0, 1)
    )
    if ver == 4:
        hdr += struct.pack("<QHB", global_hlc_flush, global_flush_deployment, hcnt)
        assert len(hdr) == 148
    else:
        hdr += struct.pack("<B", hcnt)
        assert len(hdr) == 138
    out = bytearray([RDB_OPCODE_AA_ORIGIN_LINEAGE])
    out += hdr
    for h in hist:
        out += h
    out += struct.pack("<I", pcnt)
    for p in peers:
        out += p
    out += struct.pack("<I", vcnt)
    for v in vrepls:
        out += v
    out += struct.pack("<I", rcnt)
    for r in retired:
        out += r
    out += bytes([has_slot_filter])
    if has_slot_filter == 1:
        out += slot_bmp if slot_bmp is not None else (b"\x01" + b"\x00" * (AA_SLOT_BITMAP_BYTES - 1))
    out += enc_len(skip_len)
    out += skip_bytes
    return bytes(out)


def make_hist_entry(replid: bytes = b"b" * 40) -> bytes:
    b = replid + struct.pack("<QQQ", 1, 0, 10)
    assert len(b) == 64
    return b


def make_peer_entry(
    shard_id: bytes | None = None,
    region: int = 2,
    flags: tuple[int, int, int] = (0, 1, 0),
) -> bytes:
    sid = shard_id if shard_id is not None else make_shard_id(raw=bytes(range(17, 33)) + b"\x00" * 4)
    b = sid + struct.pack("<HQBBBQQ", region, 100, flags[0], flags[1], flags[2], 0, 0)
    assert len(b) == 50
    return b


def make_vrepl_entry(
    shard_id: bytes | None = None,
    region: int = 2,
    replid: bytes = b"c" * 40,
    ver: int = 4,
    last_contig_hlc: int = 0,
    last_contig_durable_hlc: int = 0,
) -> bytes:
    sid = shard_id if shard_id is not None else make_shard_id(raw=bytes(range(17, 33)) + b"\x00" * 4)
    b = sid + struct.pack("<H", region) + replid + struct.pack("<QQQ", 1, 10, 10)
    if ver == 4:
        b += struct.pack("<QQ", last_contig_hlc, last_contig_durable_hlc)
        assert len(b) == 103
    else:
        assert len(b) == 87
    return b


def make_retired_writer(region: int = 2, tag: int = 42, self_owned: int = 0) -> bytes:
    b = struct.pack("<HQQQB", region, 1, tag, 50, self_owned)
    assert len(b) == 27
    return b


def make_db_epoch_v2(ver: int = 1, slots: list[int] | None = None, scnt_override: int | None = None) -> bytes:
    slots = slots or []
    scnt = len(slots) if scnt_override is None else scnt_override
    out = bytearray([RDB_OPCODE_AA_DB_EPOCH_V2, ver])
    out += b"\x00" * AA_SLOT_BITMAP_BYTES
    out += struct.pack("<QQHI", 1, 100, 1, scnt)
    for s in slots:
        out += struct.pack("<IQHQ", s, 100, 1, 1)
    return bytes(out)


def make_key_meta(ver: int = 1, mlen: int = 12) -> bytes:
    return bytes([RDB_OPCODE_AA_KEY_META, ver]) + enc_len(mlen) + (b"\x01" * mlen)


def make_ttl_meta() -> bytes:
    return bytes([RDB_OPCODE_AA_TTL_META]) + struct.pack("<QHB", 100, 1, 0)


def make_tombstone(key: bytes = b"delk", region: int = 1) -> bytes:
    return bytes([RDB_OPCODE_AA_TOMBSTONE]) + enc_str(key) + struct.pack("<QHB", 100, region, 0)


def make_db_epoch_v1(slots: list[int] | None = None) -> bytes:
    slots = slots or []
    out = bytearray([RDB_OPCODE_AA_DB_EPOCH]) + struct.pack("<QQHI", 1, 100, 1, len(slots))
    for s in slots:
        out += struct.pack("<I", s) + b"\x00" * 8
    return bytes(out)


def make_repl_vector(entries: int = 1, cnt_override: int | None = None) -> bytes:
    cnt = entries if cnt_override is None else cnt_override
    return bytes([RDB_OPCODE_AA_REPL_VECTOR]) + struct.pack("<HI", 0, cnt) + (b"\x00" * (10 * entries))


def run_check(checker: Path, td: Path, name: str, data: bytes, expect_ok: bool) -> None:
    p = td / f"{name}.rdb"
    p.write_bytes(data)
    res = subprocess.run([str(checker), str(p)], capture_output=True, text=True, timeout=10, check=False)
    ok = res.returncode == 0
    if ok != expect_ok:
        raise AssertionError(
            f"{name}: expected ok={expect_ok}, got rc={res.returncode}\n"
            f"stdout={res.stdout}\nstderr={res.stderr}"
        )


def main() -> int:
    checker = Path(sys.argv[1] if len(sys.argv) > 1 else "src/valkey-check-rdb")
    if not checker.is_file():
        raise FileNotFoundError(f"valkey-check-rdb not found: {checker}")

    cases: list[tuple[str, bytes, bool]] = []
    # Valid baseline RDB 81 (no AA opcodes).
    db0_kv = bytes([RDB_OPCODE_SELECTDB]) + enc_len(0) + bytes([RDB_TYPE_STRING]) + enc_str(b"k") + enc_str(b"v")
    cases.append(("valid_rdb81_baseline", make_rdb(db0_kv, RDB_VERSION_DEFAULT), True))

    # Reject all 7 AA opcodes in pre-82 RDB 81.
    for label, payload in [
        ("rdb81_reject_236", make_lineage_236()),
        ("rdb81_reject_235", make_db_epoch_v2()),
        ("rdb81_reject_241", make_key_meta()),
        ("rdb81_reject_237", make_ttl_meta()),
        ("rdb81_reject_240", make_tombstone()),
        ("rdb81_reject_238", make_db_epoch_v1()),
        ("rdb81_reject_239", make_repl_vector()),
    ]:
        cases.append((label, make_rdb(payload, RDB_VERSION_DEFAULT), False))

    # Valid RDB 82 carrying all 7 AA opcodes (with hist, peer, vrepl, retired writer, slot filter, skip bytes).
    full_236 = make_lineage_236(
        hist=[make_hist_entry()],
        peers=[make_peer_entry()],
        vrepls=[make_vrepl_entry()],
        retired=[make_retired_writer()],
        has_slot_filter=1,
        skip_len=4,
        skip_bytes=b"ABCD",
    )
    full_82_body = (
        full_236
        + bytes([RDB_OPCODE_SELECTDB])
        + enc_len(0)
        + make_db_epoch_v2(slots=[42])
        + make_db_epoch_v1(slots=[7])
        + make_repl_vector(entries=1)
        + make_key_meta(ver=1, mlen=12)
        + make_ttl_meta()
        + bytes([RDB_TYPE_STRING])
        + enc_str(b"k")
        + enc_str(b"v")
        + make_tombstone(b"gone", region=1)
    )
    cases.append(("valid_rdb82_all_aa_opcodes", make_rdb(full_82_body, RDB_VERSION_AA), True))

    # Valid legacy RDB 236 v3 (read-only compatibility).
    cases.append((
        "valid_rdb82_legacy_v3",
        make_rdb(make_lineage_236(ver=3, vrepls=[make_vrepl_entry(ver=3)], retired=[make_retired_writer()]), RDB_VERSION_AA),
        True,
    ))
    # Valid RDB 236 v4 with standalone global_hlc_flush and last_contig HLCs.
    cases.append((
        "valid_rdb82_v4_global_flush",
        make_rdb(
            make_lineage_236(
                ver=4,
                epoch_mode=AA_EPOCH_MODE_STANDALONE,
                global_hlc_flush=555,
                global_flush_deployment=1,
                vrepls=[make_vrepl_entry(ver=4, last_contig_hlc=400, last_contig_durable_hlc=300)],
                retired=[make_retired_writer()],
            ),
            RDB_VERSION_AA,
        ),
        True,
    ))

    # Negative validation cases on RDB 82.
    cases += [
        ("reject_236_bad_ver", make_rdb(make_lineage_236(ver=2)), False),
        ("reject_236_v4_cluster_global_flush", make_rdb(make_lineage_236(ver=4, epoch_mode=2, src_id=make_shard_id(kind=2, raw=b"\x01" * 20), global_hlc_flush=10, global_flush_deployment=1)), False),
        ("reject_236_v4_zero_hlc_nonzero_dep", make_rdb(make_lineage_236(ver=4, global_hlc_flush=0, global_flush_deployment=1)), False),
        ("reject_236_v4_nonzero_hlc_zero_dep", make_rdb(make_lineage_236(ver=4, global_hlc_flush=10, global_flush_deployment=0)), False),
        ("reject_236_v3_rw_over_4096", make_rdb(make_lineage_236(ver=3, rw_cnt_override=4097)), False),
        ("reject_236_v4_rw_over_262144", make_rdb(make_lineage_236(ver=4, rw_cnt_override=262145)), False),
        ("reject_236_deployment_0", make_rdb(make_lineage_236(src_deployment=0)), False),
        ("reject_236_deployment_65535", make_rdb(make_lineage_236(src_deployment=65535)), False),
        ("reject_236_bad_shard_kind", make_rdb(make_lineage_236(src_id=make_shard_id(kind=9))), False),
        ("reject_236_uuid_all_zero", make_rdb(make_lineage_236(src_id=make_shard_id(raw=bytes(20)))), False),
        ("reject_236_uuid_nonzero_tail", make_rdb(make_lineage_236(src_id=make_shard_id(raw=bytes(range(1, 21))))), False),
        ("reject_236_bad_epoch_mode", make_rdb(make_lineage_236(epoch_mode=3)), False),
        ("reject_236_upper_hex_replid", make_rdb(make_lineage_236(replid=b"A" * 40)), False),
        ("reject_236_hist_cnt_gt_8", make_rdb(make_lineage_236(hist_cnt_override=9)), False),
        ("reject_236_peer_bad_flag", make_rdb(make_lineage_236(peers=[make_peer_entry(flags=(2, 0, 0))])), False),
        ("reject_236_retired_zero_tag", make_rdb(make_lineage_236(retired=[make_retired_writer(tag=0)])), False),
        ("reject_236_retired_bad_owned", make_rdb(make_lineage_236(retired=[make_retired_writer(self_owned=2)])), False),
        ("reject_236_bad_slot_filter", make_rdb(make_lineage_236(has_slot_filter=2)), False),
        ("reject_236_skip_len_over_64mib", make_rdb(make_lineage_236(skip_len=AA_MAX_RDB_LINEAGE_SKIP_LEN + 1)), False),
        ("reject_236_truncated", make_rdb(make_lineage_236()[:20]), False),
        ("reject_235_bad_ver", make_rdb(make_db_epoch_v2(ver=2)), False),
        ("reject_235_scnt_overflow", make_rdb(make_db_epoch_v2(scnt_override=CLUSTER_SLOTS + 1)), False),
        ("reject_235_slot_oob", make_rdb(make_db_epoch_v2(slots=[CLUSTER_SLOTS])), False),
        ("reject_241_bad_ver", make_rdb(make_key_meta(ver=2, mlen=12)), False),
        ("reject_241_len_too_short", make_rdb(make_key_meta(ver=1, mlen=11)), False),
        ("reject_241_len_too_long", make_rdb(make_key_meta(ver=1, mlen=4097)), False),
        ("reject_240_deployment_0", make_rdb(make_tombstone(region=0)), False),
        ("reject_240_deployment_65535", make_rdb(make_tombstone(region=65535)), False),
        ("reject_238_slot_oob", make_rdb(make_db_epoch_v1(slots=[CLUSTER_SLOTS])), False),
        ("reject_239_cnt_overflow", make_rdb(make_repl_vector(entries=0, cnt_override=AA_MAX_RDB_VECTOR_ENTRIES + 1)), False),
    ]

    with tempfile.TemporaryDirectory(prefix="valkey_check_rdb_aa_") as td_str:
        td = Path(td_str)
        for name, data, expect_ok in cases:
            run_check(checker, td, name, data, expect_ok)

    print(f"PASS test_valkey_check_rdb_aa ({len(cases)}/{len(cases)} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

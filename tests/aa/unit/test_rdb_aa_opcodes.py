#!/usr/bin/env python3
"""Focused RDB 82 AA opcodes (235, 237, 240, 241) persistence test."""

from __future__ import annotations

from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    RDB_OPCODE_AA_DB_EPOCH_V2,
    RDB_OPCODE_AA_KEY_META,
    RDB_OPCODE_AA_TOMBSTONE,
    RDB_OPCODE_AA_TTL_META,
    ValkeyNode,
    _rdb_skip_len_or_enc,
    _rdb_skip_string,
    rdb_find_opcode_after_preamble,
    rdb_preamble_has_opcode,
)


def _parse_kv(raw: str) -> dict[str, int]:
    parts = raw.split()
    out: dict[str, int] = {}
    for p in parts[1:]:
        k, v = p.split("=", 1)
        out[k] = int(v)
    return out


def _walk_valkey081_opcodes(buf: bytes) -> set[int]:
    assert buf[:9] == b"VALKEY081", f"expected VALKEY081, got {buf[:9]!r}"
    pos = 9
    seen: set[int] = set()
    while pos < len(buf):
        op = buf[pos]
        pos += 1
        seen.add(op)
        if op == 255:
            break
        elif op == 250:  # AUX
            pos = _rdb_skip_string(buf, pos)
            pos = _rdb_skip_string(buf, pos)
        elif op == 254:  # SELECTDB
            pos, _, _ = _rdb_skip_len_or_enc(buf, pos)
        elif op == 251:  # RESIZEDB
            pos, _, _ = _rdb_skip_len_or_enc(buf, pos)
            pos, _, _ = _rdb_skip_len_or_enc(buf, pos)
        elif op == 252:  # EXPIRETIME_MS
            pos += 8
        elif op == 0:  # RDB_TYPE_STRING
            pos = _rdb_skip_string(buf, pos)
            pos = _rdb_skip_string(buf, pos)
        else:
            raise AssertionError(f"unexpected opcode/type {op} at offset {pos - 1}")
    return seen


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aa-rdb-ops-") as td:
        root = Path(td)
        off_dir = root / "off"
        on_dir = root / "on"
        off_dir.mkdir()
        on_dir.mkdir()

        # 1. aa-enabled no emits VALKEY081 with zero AA opcodes.
        with ValkeyNode(data_dir=off_dir, aa_enabled=False) as n:
            with n.client() as c:
                c.cmd("SET", "plain", "v")
                c.cmd("SET", "expk", "v", "PX", "600000")
                c.cmd("SET", "delk", "v")
                c.cmd("DEL", "delk")
                c.cmd("SAVE")
        rdb_off = (off_dir / "dump.rdb").read_bytes()
        ops_off = _walk_valkey081_opcodes(rdb_off)
        aa_ops = {235, 236, 237, 238, 239, 240, 241}
        assert not (ops_off & aa_ops), f"unexpected AA opcodes in VALKEY081: {ops_off & aa_ops}"
        print("  PASS default_off_emits_valkey081_no_aa_opcodes")

        # 2. aa-enabled yes emits VALKEY082 with 241, 237, 240, and 235 after FLUSHDB.
        with ValkeyNode(data_dir=on_dir, deployment_id=1) as n:
            with n.client() as c:
                c.cmd("SET", "live", "v1")
                c.cmd("SET", "ttlk", "v2")
                c.cmd("PEXPIRE", "ttlk", "600000")
                c.cmd("SET", "gone", "v3")
                c.cmd("DEL", "gone")
                live_meta_before = c.cmd_str("AA", "META", "live")
                ttl_meta_before = c.cmd_str("AA", "META", "ttlk")
                tomb_meta_before = c.cmd_str("AA", "META", "gone")
                assert live_meta_before.startswith("live hlc="), live_meta_before
                assert "ttl_hlc=" in ttl_meta_before, ttl_meta_before
                assert tomb_meta_before.startswith("tombstone hlc="), tomb_meta_before
                ttl_kv = _parse_kv(ttl_meta_before)
                tomb_kv = _parse_kv(tomb_meta_before)
                c.cmd("SAVE")
                rdb_on = (on_dir / "dump.rdb").read_bytes()
                assert rdb_on[:9] == b"VALKEY082", f"expected VALKEY082, got {rdb_on[:9]!r}"
                assert rdb_preamble_has_opcode(rdb_on, 236), "missing opcode 236"
                assert rdb_find_opcode_after_preamble(rdb_on, RDB_OPCODE_AA_KEY_META), "missing opcode 241"
                ttl_marker = bytes([RDB_OPCODE_AA_TTL_META]) + struct.pack(
                    "<QHB", ttl_kv["ttl_hlc"], ttl_kv["ttl_deployment"], ttl_kv["persisted"]
                )
                assert ttl_marker in rdb_on, "missing exact opcode 237 TTL_META entry"
                tomb_marker = (
                    bytes([RDB_OPCODE_AA_TOMBSTONE, 4])
                    + b"gone"
                    + struct.pack("<QHB", tomb_kv["hlc"], tomb_kv["deployment"], tomb_kv["flags"])
                )
                assert tomb_marker in rdb_on, "missing exact opcode 240 TOMBSTONE entry"

        # 3. Restart preserves key meta, TTL meta, and tombstone verbatim.
        with ValkeyNode(data_dir=on_dir, deployment_id=1) as n2:
            with n2.client() as c:
                assert c.cmd_str("GET", "live") == "v1"
                assert c.cmd_str("GET", "ttlk") == "v2"
                assert c.cmd("GET", "gone") is None
                assert c.cmd_str("AA", "META", "live") == live_meta_before
                assert c.cmd_str("AA", "META", "ttlk") == ttl_meta_before
                assert c.cmd_str("AA", "META", "gone") == tomb_meta_before
                # Emit DB_EPOCH_V2 (235) via FLUSHDB, then save a fresh key and reload.
                c.cmd("FLUSHDB")
                c.cmd("SET", "afterflush", "ok")
                af_meta = c.cmd_str("AA", "META", "afterflush")
                c.cmd("SAVE")
        rdb_flushed = (on_dir / "dump.rdb").read_bytes()
        assert rdb_find_opcode_after_preamble(rdb_flushed, RDB_OPCODE_AA_DB_EPOCH_V2), "missing opcode 235 after FLUSHDB"
        with ValkeyNode(data_dir=on_dir, deployment_id=1) as n3:
            with n3.client() as c:
                assert c.cmd_str("GET", "afterflush") == "ok"
                assert c.cmd_str("AA", "META", "afterflush") == af_meta
                assert c.cmd("GET", "live") is None
        print("  PASS aa_enabled_persists_opcodes_235_237_240_241")

    print("PASS test_rdb_aa_opcodes (2/2)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

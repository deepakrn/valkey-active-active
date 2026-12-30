#!/usr/bin/env python3
"""Focused RDB opcode 236 v3 loader, reload rotation, and validation test."""

from __future__ import annotations

from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    RDB_OPCODE_AA_ORIGIN_LINEAGE,
    ValkeyNode,
    crc64_valkey,
    find_rdb_opcode_236_skip_len_offset,
    parse_lineage_conf_v3,
    run_server_expect_exit,
)


def resign_rdb(buf: bytes) -> bytes:
    assert buf[-9] == 0xFF
    body = buf[:-8]
    return body + struct.pack("<Q", crc64_valkey(body))


def find_236_offset(buf: bytes) -> int:
    # Skip 9-byte header + AUX / MODULE_AUX / FUNCTION2 to locate opcode 236.
    pos = 9
    from aa_testlib import _rdb_skip_string
    while pos < len(buf):
        op = buf[pos]
        if op == RDB_OPCODE_AA_ORIGIN_LINEAGE:
            return pos
        pos += 1
        if op == 250:
            pos = _rdb_skip_string(buf, pos)
            pos = _rdb_skip_string(buf, pos)
        elif op == 245:
            pos = _rdb_skip_string(buf, pos)
        else:
            raise AssertionError(f"unexpected opcode {op} before 236 at {pos - 1}")
    raise AssertionError("opcode 236 not found")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aa-rdb236-load-") as td:
        d = Path(td)
        with ValkeyNode(data_dir=d, deployment_id=1) as n:
            sid = n.fetch_shard_id()
            with n.client() as c:
                c.cmd("SET", "k:r", "v1")
                assert int(c.aa_info()["aa_failover_epoch"]) == 0
                c.cmd("SAVE")
                rdb_good = (d / "dump.rdb").read_bytes()
                assert c.cmd("DEBUG", "RELOAD") == "OK"
                assert int(c.aa_info()["aa_failover_epoch"]) == 1
                assert c.cmd_str("GET", "k:r") == "v1"
                c.cmd("SAVE")
            lin = parse_lineage_conf_v3(n.lineage_path())
            assert int(lin["failover_epoch"]) == 1 and lin["shard_id"] == sid
            print("  PASS debug_reload_rotates_epoch_and_persists")

        # 1. Restart with valid saved snapshot succeeds and keeps rotated epoch.
        with ValkeyNode(data_dir=d, deployment_id=1) as n2:
            with n2.client() as c:
                assert c.cmd_str("GET", "k:r") == "v1"
                assert int(c.aa_info()["aa_failover_epoch"]) == 1
        print("  PASS restart_preserves_loaded_lineage")

        # 2. Bad opcode 236 version (ver=2) fails closed.
        off236 = find_236_offset(rdb_good)
        bad_ver = bytearray(rdb_good)
        bad_ver[off236 + 1] = 2
        (d / "dump.rdb").write_bytes(resign_rdb(bytes(bad_ver)))
        rc, _ = run_server_expect_exit(d, deployment_id=1)
        assert rc == 1, f"expected rc=1 on RDB 236 ver=2, got {rc}"

        # 3. Bad non-hex40 replid fails closed.
        bad_hex = bytearray(rdb_good)
        r1_off = off236 + 1 + 1 + 2 + 21 + 1 + 8 + 8
        bad_hex[r1_off] = ord("Z")
        (d / "dump.rdb").write_bytes(resign_rdb(bytes(bad_hex)))
        rc, _ = run_server_expect_exit(d, deployment_id=1)
        assert rc == 1, f"expected rc=1 on bad hex40 replid, got {rc}"

        # 4. Region mismatch fails closed.
        bad_reg = bytearray(rdb_good)
        bad_reg[off236 + 2 : off236 + 4] = struct.pack("<H", 9)
        (d / "dump.rdb").write_bytes(resign_rdb(bytes(bad_reg)))
        rc, _ = run_server_expect_exit(d, deployment_id=1)
        assert rc == 1, f"expected rc=1 on region mismatch, got {rc}"

        # 5. Oversized skip_len (64 MiB + 1) fails closed.
        sk_off, _ = find_rdb_opcode_236_skip_len_offset(rdb_good)
        oversized = rdb_good[:sk_off] + b"\x80" + struct.pack(">I", 64 * 1024 * 1024 + 1) + rdb_good[sk_off + 1 :]
        (d / "dump.rdb").write_bytes(resign_rdb(oversized))
        rc, _ = run_server_expect_exit(d, deployment_id=1)
        assert rc == 1, f"expected rc=1 on oversized skip_len, got {rc}"
        print("  PASS malformed_236_fails_closed")

    print("PASS test_rdb_236_load (3/3)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Portable smoke test for aa_fhash1 AACRDT.REPLAY delta handling and RDB save/reload.

Run from repository root after building valkey-server and modules/valkey_aa_crdt/valkey_aa_crdt.so:
  python3 tests/aa/unit/test_crdt_hash_replay_rdb.py
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

TESTS_AA_DIR = Path(__file__).resolve().parent.parent
if str(TESTS_AA_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_AA_DIR))

import aa_testlib  # noqa: E402


def main() -> int:
    # aa_enabled=False lets an admin client invoke AACRDT.REPLAY directly.
    node = aa_testlib.ValkeyNode(deployment_id=1, aa_enabled=False, load_crdt=True)
    node.start()
    try:
        client = node.client()
        # v2 HASH_DELTA_SET (0x11): raw_op=0x11, reset_hlc=0, reset_orig=0, count=1, field="f", val="v"
        payload = struct.pack("<BQHB", 0x11, 0, 0, 1) + b"\x01f\x01v"
        assert client.cmd("AACRDT.REPLAY", "3", "0", "1000", "1", "hkey", payload, "1", "0" * 40) == "OK"
        mem = client.cmd("MEMORY", "USAGE", "hkey")
        assert isinstance(mem, int) and mem > 0, mem

        # Corrupt payload must fail closed without mutating the key.
        try:
            client.cmd("AACRDT.REPLAY", "3", "0", "1001", "1", "hkey", b"\xff", "1", "0" * 40)
            raise AssertionError("Expected corrupt AACRDT.REPLAY to fail")
        except aa_testlib.RespError as exc:
            assert "AACRDT.REPLAY failed" in str(exc), str(exc)

        # Verify RDB save & reload exercises both hashRdbSave and hashRdbLoad.
        assert client.cmd("SAVE") == "OK"
        assert client.cmd("DEBUG", "RELOAD") == "OK"
        assert client.cmd("EXISTS", "hkey") == 1
        assert client.cmd("TYPE", "hkey") == "hash"
        assert client.cmd("HGET", "hkey", "f") == b"v"
        print("[PASS] test_crdt_hash_replay_rdb")
        return 0
    finally:
        node.stop()


if __name__ == "__main__":
    raise SystemExit(main())

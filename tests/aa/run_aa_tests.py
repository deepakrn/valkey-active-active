#!/usr/bin/env python3
"""Automated regression and fault-injection suite for Valkey Active-Active.

Exercises real `valkey-server`, `valkey-check-rdb`, and `valkey_aa_crdt.so`
processes over loopback TCP inside isolated temporary directories.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Callable, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aa_testlib import (  # noqa: E402
    AA_EPOCH_MODE_CLUSTER,
    AA_EPOCH_MODE_STANDALONE,
    AA_FLAG_CRDT_TYPE_SHIFT,
    AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
    AA_FLAG_HAS_VAL_HLC,
    AA_FLAG_LOCAL_HA_REPL,
    AA_FLAG_SPLIT_RECONCILED,
    AA_FRAME_HDR_V4_LEN,
    AA_LINEAGE_RDB_PEER_BYTES,
    AA_LINEAGE_RDB_RETIRED_WRITER_BYTES,
    AA_LINEAGE_RDB_VREPL_BYTES,
    AA_MAX_DEPLOYMENT_OVERFLOW,
    AA_OP_CRDT_DELTA,
    AA_OP_CRDT_STATE,
    AA_OP_DB_EPOCH,
    AA_OP_LWW_BLIND,
    AA_OP_ORIGIN_LINEAGE,
    AA_OP_TOMBSTONE,
    AA_OP_TTL_ONLY,
    AA_REPLID_SIZE,
    AA_SEEN_MASK_MAX_DEPLOYMENT,
    AA_SHARD_ID_CLUSTER_HEX40,
    AA_SHARD_ID_UUID4,
    CRDT_UNIT_TEST,
    PN_DELTA_ARCHIVE_BYTES,
    PN_DELTA_OP_ARCHIVE,
    RDB_OPCODE_AA_DB_EPOCH_V2,
    RDB_OPCODE_AA_KEY_META,
    RDB_OPCODE_AA_ORIGIN_LINEAGE,
    RDB_OPCODE_AA_TOMBSTONE,
    RDB_OPCODE_AA_TTL_META,
    VALKEY_CHECK_AOF,
    VALKEY_CHECK_RDB,
    RespClient,
    RespError,
    ValkeyNode,
    WirePeerServer,
    alloc_free_port,
    child_pids,
    connect_mesh,
    crc16_slot,
    crc64_valkey,
    defunct_child_pids,
    encode_resp,
    find_rdb_opcode_236_skip_len_offset,
    generate_test_tls_certs,
    hlc_pack,
    is_valid_cluster_shard_id,
    is_valid_shard_id,
    is_valid_uuid_v4,
    make_key_for_slot,
    make_test_cluster_shard_id,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v1,
    pack_aaframe_hdr_v2,
    pack_aaframe_hdr_v3,
    pack_aaframe_hdr_v4,
    parse_aof_aaframe_v4,
    parse_lineage_conf_v3,
    parse_rdb_opcode_236_v3,
    parse_v_repl2,
    percentile,
    rdb_find_opcode_after_preamble,
    rdb_preamble_has_opcode,
    read_resp_command_from_sock,
    deployment_mask_bit,
    run_server_expect_exit,
    shard_id_to_kind_raw,
    temp_aa_files,
    unpack_aaframe_hdr_v4,
    verify_binaries_exist,
    wait_cluster_ok,
    wait_until,
)


def replconf_aa_handshake(
    c: RespClient,
    shard_id: str,
    deployment_id: int,
    *,
    id_option: str = "deployment-id",
) -> None:
    assert (
        c.cmd(
            "REPLCONF",
            "aa-proto", "4",
            "aa-peer", shard_id,
            id_option, str(deployment_id),
        )
        == "OK"
    )


def fetch_fullsync_rdb(
    node: ValkeyNode,
    peer_uuid: str,
    peer_deployment: int,
    peer_replid: str = "a" * AA_REPLID_SIZE,
    peer_epoch: int = 0,
    slots: str | None = None,
) -> tuple[str, bytes]:
    with node.client(timeout=15.0) as fs:
        replconf_aa_handshake(fs, peer_uuid, peer_deployment)
        args = ["FULLSYNC_AA", peer_uuid, peer_replid, str(peer_epoch)]
        if slots is not None:
            args += ["SLOTS", slots]
        fs.send_raw(encode_resp(*args))
        return fs.read_raw_bulk_no_crlf()


def parse_lineage_conf(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        k, v = line.split(" ", 1)
        out[k] = v
    return out


def fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def len_bytes(data: bytes) -> bytes:
    return uleb128(len(data)) + data


def expect_resp_error(fn: Callable[[], object], substr: str | None = None, desc: str = "command") -> str:
    try:
        res = fn()
    except RespError as exc:
        msg = str(exc)
        if substr is not None and substr.lower() not in msg.lower():
            raise AssertionError(f"{desc}: expected error containing {substr!r}, got {msg!r}")
        return msg
    raise AssertionError(f"{desc}: expected RespError, got {res!r}")


# ============================================================================
# Protocol, Lineage, Fencing & Backpressure Tests
# ============================================================================


def test_vanilla_ha_replica_gets_rdb81_and_capa_aa_gets_rdb82() -> None:
    """Vanilla Valkey 9.2.0 HA replica receives VALKEY081; capa aa replica receives VALKEY082."""
    with ValkeyNode(deployment_id=1, extra_args=["--repl-diskless-sync-delay", "0"]) as primary:
        with primary.client() as cp:
            assert cp.cmd("SET", "ha:v", "1") == "OK"

        def fetch_rdb_magic(extra_capa: Sequence[str]) -> bytes:
            with primary.client(timeout=10.0) as c:
                assert c.cmd("REPLCONF", "capa", "eof", "capa", "psync2", *extra_capa) == "OK"
                assert c.cmd("REPLCONF", "version", "9.2.0") == "OK"
                c.send_raw(encode_resp("PSYNC", "?", "-1"))
                full_line = c.read_line().decode("utf-8", errors="replace")
                assert full_line.startswith("+FULLRESYNC "), f"expected +FULLRESYNC, got {full_line!r}"
                bulk_hdr = c.read_line()
                assert bulk_hdr.startswith(b"$"), f"expected $ bulk RDB header, got {bulk_hdr!r}"
                return c._read_exact(9)

        assert fetch_rdb_magic([]) == b"VALKEY081", "vanilla Valkey 9.2.0 replica must receive VALKEY081"
        assert fetch_rdb_magic(["capa", "aa"]) == b"VALKEY082", "capa aa replica must receive VALKEY082"


def test_inline_ttl_del_convergence() -> None:
    """Inline-TTL LWW_BLIND (HAS_VAL_HLC) never resurrects a DEL newer than val_hlc, and applies TTL on losing val_hlc."""
    with (
        ValkeyNode(deployment_id=1) as n1,
        ValkeyNode(deployment_id=2) as n2,
    ):
        u1 = make_test_uuid(201)
        u2 = make_test_uuid(202)
        base = hlc_pack(int(time.time() * 1000) + 100, 1)
        val_hlc = base
        del_hlc = base + 100
        ttl_hlc = base + 200
        exp_ms = int(time.time() * 1000) + 60000

        def make_hdr(op: int, reg: int, hlc: int, uid: str, rid_ch: str, off: int, flags: int = 0) -> bytes:
            return pack_aaframe_hdr_v4(
                op, deployment_id=reg, dbid=0, flags=flags, hlc=hlc,
                shard_id=uid, origin_replid=rid_ch * AA_REPLID_SIZE, origin_offset=off,
            )

        with n1.client() as c1, n2.client() as c2:
            h_set = make_hdr(AA_OP_LWW_BLIND, 1, val_hlc, u1, "1", 1)
            h_del = make_hdr(AA_OP_TOMBSTONE, 2, del_hlc, u2, "2", 1)
            h_ttl = make_hdr(AA_OP_LWW_BLIND, 1, ttl_hlc, u1, "1", 2, flags=AA_FLAG_HAS_VAL_HLC)
            val_hlc_le = struct.pack("<Q", val_hlc)

            # n1: SET@base -> TTL@base+200 (val_hlc=base) -> DEL@base+100
            assert c1.cmd("AAFRAME", h_set, "SET", "ttl:del", "v") == "OK"
            assert c1.cmd("AAFRAME", h_ttl, val_hlc_le, "SET", "ttl:del", "v", "PXAT", str(exp_ms)) == "OK"
            assert c1.cmd("AAFRAME", h_del, "DEL", "ttl:del") == "OK"

            # n2: SET@base -> DEL@base+100 -> TTL@base+200 (val_hlc=base)
            assert c2.cmd("AAFRAME", h_set, "SET", "ttl:del", "v") == "OK"
            assert c2.cmd("AAFRAME", h_del, "DEL", "ttl:del") == "OK"
            assert c2.cmd("AAFRAME", h_ttl, val_hlc_le, "SET", "ttl:del", "v", "PXAT", str(exp_ms)) == "OK"

            assert c1.cmd("GET", "ttl:del") is None and c1.cmd_str("AA", "META", "ttl:del").startswith("tombstone ")
            assert c2.cmd("GET", "ttl:del") is None and c2.cmd_str("AA", "META", "ttl:del").startswith("tombstone ")

            # Sibling: SET "b"@base+150 vs inline-TTL for "a"@base+100 with ttl_hlc=base+300 keeps "b" AND applies TTL.
            h_b = make_hdr(AA_OP_LWW_BLIND, 2, base + 150, u2, "2", 2)
            h_a_ttl = make_hdr(AA_OP_LWW_BLIND, 1, base + 300, u1, "1", 3, flags=AA_FLAG_HAS_VAL_HLC)
            assert c1.cmd("AAFRAME", h_b, "SET", "ttl:sib", "b") == "OK"
            assert c1.cmd("AAFRAME", h_a_ttl, struct.pack("<Q", base + 100), "SET", "ttl:sib", "a", "PXAT", str(exp_ms)) == "OK"
            assert c1.cmd_str("GET", "ttl:sib") == "b"
            assert int(c1.cmd("PTTL", "ttl:sib")) > 0


TESTS: List[Tuple[str, Callable[[], None]]] = [
    ("vanilla-ha-rdb81", test_vanilla_ha_replica_gets_rdb81_and_capa_aa_gets_rdb82),
    ("inline-ttl-del-convergence", test_inline_ttl_del_convergence),
]




def main() -> int:
    parser = argparse.ArgumentParser(description="Run Valkey Active-Active regression tests")
    parser.add_argument("--filter", default="", help="Only run tests whose ID or name contains this substring")
    args = parser.parse_args()

    verify_binaries_exist(require_check_rdb=False, require_check_aof=False, require_crdt_module=False)
    selected = [
        (cid, fn)
        for cid, fn in TESTS
        if not args.filter or args.filter.lower() in cid.lower() or args.filter.lower() in fn.__name__.lower()
    ]
    if not selected:
        print(f"No tests matched filter {args.filter!r}", file=sys.stderr)
        return 2

    t0 = time.monotonic()
    passed = 0
    failed: List[Tuple[str, str, str]] = []
    for cid, fn in selected:
        st = time.monotonic()
        try:
            fn()
            dt = time.monotonic() - st
            print(f"[PASS] {cid:12s} {fn.__name__} ({dt:.2f}s)")
            passed += 1
        except Exception as exc:  # noqa: BLE001
            dt = time.monotonic() - st
            tb = traceback.format_exc()
            print(f"[FAIL] {cid:12s} {fn.__name__} ({dt:.2f}s): {exc}")
            failed.append((cid, fn.__name__, tb))

    total_dt = time.monotonic() - t0
    print(f"\nSummary: {passed}/{len(selected)} passed, {len(failed)} failed in {total_dt:.2f}s")
    if failed:
        print("\nFailure tracebacks:")
        for cid, name, tb in failed:
            print(f"--- {cid} {name} ---\n{tb}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

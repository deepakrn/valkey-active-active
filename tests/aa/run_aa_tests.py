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
    MockAAPeerServer,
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
    encode_aa_ack_v2,
    encode_resp,
    fmt_ack_v2_entry,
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

            with (
                MockAAPeerServer(u2, peer_deployment_id=2) as inj1,
                MockAAPeerServer(u1, peer_deployment_id=1) as inj2,
            ):
                inj1.attach(n1)
                inj2.attach(n2)
                # n1: SET@base -> TTL@base+200 (val_hlc=base) -> DEL@base+100
                inj1.send_frame("AAFRAME", h_set, "SET", "ttl:del", "v")
                inj1.send_frame("AAFRAME", h_ttl, val_hlc_le, "SET", "ttl:del", "v", "PXAT", str(exp_ms))
                inj1.send_frame("AAFRAME", h_del, "DEL", "ttl:del")

                # n2: SET@base -> DEL@base+100 -> TTL@base+200 (val_hlc=base)
                inj2.send_frame("AAFRAME", h_set, "SET", "ttl:del", "v")
                inj2.send_frame("AAFRAME", h_del, "DEL", "ttl:del")
                inj2.send_frame("AAFRAME", h_ttl, val_hlc_le, "SET", "ttl:del", "v", "PXAT", str(exp_ms))

                # Sibling: SET "b"@base+150 vs inline-TTL for "a"@base+100 with ttl_hlc=base+300 keeps "b" AND applies TTL.
                h_b = make_hdr(AA_OP_LWW_BLIND, 2, base + 150, u2, "2", 2)
                h_a_ttl = make_hdr(AA_OP_LWW_BLIND, 1, base + 300, u1, "1", 3, flags=AA_FLAG_HAS_VAL_HLC)
                inj1.send_frame("AAFRAME", h_b, "SET", "ttl:sib", "b")
                inj1.send_frame("AAFRAME", h_a_ttl, struct.pack("<Q", base + 100), "SET", "ttl:sib", "a", "PXAT", str(exp_ms))
                wait_until(
                    lambda: c1.cmd("GET", "ttl:del") is None
                    and c1.cmd_str("AA", "META", "ttl:del").startswith("tombstone ")
                    and c2.cmd("GET", "ttl:del") is None
                    and c2.cmd_str("AA", "META", "ttl:del").startswith("tombstone ")
                    and c1.cmd_str("GET", "ttl:sib") == "b"
                    and int(c1.cmd("PTTL", "ttl:sib")) > 0,
                    timeout=5.0,
                    desc="inline TTL + DEL convergence",
                )


def test_rdb_version_81_default_off_parity() -> None:
    """aa-enabled no emits VALKEY081 with zero AA opcodes (incl. 237/240); aa-enabled yes emits VALKEY082."""
    from aa_testlib import _rdb_skip_len_or_enc, _rdb_skip_string

    with ValkeyNode(aa_enabled=False) as plain:
        with plain.client() as c:
            c.cmd("SET", "p:s", "hello")
            c.cmd("SET", "p:ttl", "expiring", "PX", "60000")
            c.cmd("SET", "p:del", "gone")
            c.cmd("DEL", "p:del")
            c.cmd("HSET", "p:h", "f1", "v1")
            c.cmd("SADD", "p:set", "m1", "m2")
            c.cmd("SAVE")
        rdb_path = plain.data_dir / "dump.rdb"
        rdb_bytes = rdb_path.read_bytes()
        assert rdb_bytes[:9] == b"VALKEY081", f"expected VALKEY081 magic when aa-enabled no, got {rdb_bytes[:9]!r}"
        assert not rdb_preamble_has_opcode(rdb_bytes, RDB_OPCODE_AA_ORIGIN_LINEAGE), "unexpected opcode 236 in v81 RDB"
        assert not rdb_find_opcode_after_preamble(rdb_bytes, RDB_OPCODE_AA_DB_EPOCH_V2), "unexpected opcode 235 in v81 RDB"
        assert not rdb_find_opcode_after_preamble(rdb_bytes, RDB_OPCODE_AA_KEY_META), "unexpected opcode 241 in v81 RDB"
        # Structurally walk top-level opcodes to prove none of 235..241 (incl. 237 TTL_META and 240 TOMBSTONE) appear.
        aa_opcodes = {235, 236, 237, 238, 239, 240, 241}
        seen_ops: list[int] = []
        pos = 9
        while pos < len(rdb_bytes):
            op = rdb_bytes[pos]
            pos += 1
            seen_ops.append(op)
            assert op not in aa_opcodes, f"unexpected AA opcode {op} in VALKEY081 RDB"
            if op == 255:  # EOF
                break
            if op == 250:  # AUX
                pos = _rdb_skip_string(rdb_bytes, pos)
                pos = _rdb_skip_string(rdb_bytes, pos)
            elif op == 254:  # SELECTDB
                pos, _db, _ = _rdb_skip_len_or_enc(rdb_bytes, pos)
            elif op == 251:  # RESIZEDB
                pos, _d1, _ = _rdb_skip_len_or_enc(rdb_bytes, pos)
                pos, _d2, _ = _rdb_skip_len_or_enc(rdb_bytes, pos)
            elif op == 252:  # EXPIRETIME_MS
                pos += 8
            elif op == 253:  # EXPIRETIME
                pos += 4
            elif op == 0:  # STRING
                pos = _rdb_skip_string(rdb_bytes, pos)
                pos = _rdb_skip_string(rdb_bytes, pos)
            elif op in (13, 16, 20):  # LISTPACK hash / LISTPACK set
                pos = _rdb_skip_string(rdb_bytes, pos)
                pos = _rdb_skip_string(rdb_bytes, pos)
            elif op == 2:  # SET
                pos = _rdb_skip_string(rdb_bytes, pos)
                pos, cnt, _ = _rdb_skip_len_or_enc(rdb_bytes, pos)
                assert cnt is not None
                for _ in range(cnt):
                    pos = _rdb_skip_string(rdb_bytes, pos)
            elif op == 4:  # HASH
                pos = _rdb_skip_string(rdb_bytes, pos)
                pos, cnt, _ = _rdb_skip_len_or_enc(rdb_bytes, pos)
                assert cnt is not None
                for _ in range(cnt * 2):
                    pos = _rdb_skip_string(rdb_bytes, pos)
            else:
                raise AssertionError(f"unexpected opcode {op} while walking VALKEY081 RDB (seen={seen_ops})")
        assert seen_ops and seen_ops[-1] == 255, f"VALKEY081 RDB did not end with EOF (seen={seen_ops})"
        assert RDB_OPCODE_AA_TOMBSTONE not in seen_ops and RDB_OPCODE_AA_TTL_META not in seen_ops
        chk = subprocess.run([str(VALKEY_CHECK_RDB), str(rdb_path)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"valkey-check-rdb failed on VALKEY081 RDB: {chk.stdout} {chk.stderr}"

    with ValkeyNode(deployment_id=1) as aa:
        with aa.client() as c:
            c.cmd("SET", "a:s", "hello")
            c.cmd("SAVE")
        aa_rdb = (aa.data_dir / "dump.rdb").read_bytes()
        assert aa_rdb[:9] == b"VALKEY082", f"expected VALKEY082 magic when aa-enabled yes, got {aa_rdb[:9]!r}"


def test_corrupt_aof_hdr_crc_and_valkey_check_rdb_235_236() -> None:
    # Part A: real RDB with opcodes 236 and 235 passes valkey-check-rdb.
    with ValkeyNode(deployment_id=1, cluster_enabled=True) as n1:
        with n1.client() as c:
            c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c)
            k = make_key_for_slot("ck", 42)
            c.cmd("SET", k, "v")
            c.cmd("CLUSTER", "FLUSHSLOT", "42")
            c.cmd("SAVE")
        rdb_path = n1.data_dir / "dump.rdb"
        rdb_data = rdb_path.read_bytes()
        assert rdb_find_opcode_after_preamble(rdb_data, RDB_OPCODE_AA_ORIGIN_LINEAGE), "missing opcode 236"
        assert rdb_find_opcode_after_preamble(rdb_data, RDB_OPCODE_AA_DB_EPOCH_V2), "missing opcode 235"
        chk = subprocess.run([str(VALKEY_CHECK_RDB), str(rdb_path)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"valkey-check-rdb failed on 236/235 RDB: {chk.stdout} {chk.stderr}"

    # Part B: corrupt CRC64 on AOF #HDR (with trailing `;` and `--aof-integrity-check yes`)
    # containing ;vrepl2:9=...:99:999:999 must be rejected by both valkey-check-aof and valkey-server.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        aof_args = [
            "--appendonly", "yes",
            "--appendfsync", "always",
            "--aof-use-rdb-preamble", "yes",
            "--aof-integrity-check", "yes",
        ]
        n1 = ValkeyNode(data_dir=d, deployment_id=1, extra_args=aof_args)
        try:
            n1.start()
            with n1.client() as c:
                c.cmd("SET", "hdr:k", "1")
        finally:
            n1.stop(cleanup_dir=False)

        aof_dir = d / "appendonlydir"
        incr = sorted(aof_dir.glob("*.incr.aof"))[-1]
        poison_hdr = (
            f"#HDR:v1;len:0;vrepl2:9={'f' * 40}:99:999:999;checksum:0000000000000000;\r\n"
        ).encode("ascii")
        incr.write_bytes(incr.read_bytes() + poison_hdr)

        manifest = next(aof_dir.glob("*.manifest"))
        chk = subprocess.run([str(VALKEY_CHECK_AOF), str(manifest)], capture_output=True, text=True, check=False)
        assert chk.returncode != 0, f"valkey-check-aof accepted corrupt #HDR CRC64: {chk.stdout} {chk.stderr}"

        n1 = ValkeyNode(data_dir=d, deployment_id=1, extra_args=aof_args)
        try:
            n1.start(wait_ready=False)
            deadline = time.monotonic() + 5.0
            ready = False
            exited_rc = None
            while time.monotonic() < deadline:
                exited_rc = n1.proc.poll() if n1.proc is not None else -1
                if exited_rc is not None:
                    break
                try:
                    with n1.client(timeout=1.0) as c:
                        if c.cmd("PING") == "PONG":
                            ready = True
                            break
                except RespError as exc:
                    if "LOADING" in str(exc):
                        time.sleep(0.05)
                        continue
                    raise
                except OSError:
                    time.sleep(0.05)
            assert exited_rc == 1, (
                f"expected clean integrity-check exit rc=1 on corrupt AOF #HDR, got rc={exited_rc}, ready={ready}: "
                f"{n1.read_log_tail()}"
            )
            corrupt_log = n1.read_log().lower()
            assert "aof-integrity-check" in corrupt_log or "checksum" in corrupt_log, (
                f"expected integrity-check error log on corrupt AOF #HDR, got: {n1.read_log_tail()}"
            )
        finally:
            n1.stop(cleanup_dir=False)


def test_aof_preamble_enforcement_and_bgrewrite_tombstones() -> None:
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        rc, log = run_server_expect_exit(
            d / "bad",
            deployment_id=1,
            extra_args=["--appendonly", "yes", "--aof-use-rdb-preamble", "no"],
        )
        assert rc == 1, f"expected clean exit rc=1 when aof-use-rdb-preamble is no, got rc={rc}: {log}"
        assert "aof-use-rdb-preamble" in log.lower()

        good_dir = d / "good"
        aof_args = [
            "--appendonly", "yes",
            "--appendfsync", "always",
            "--aof-use-rdb-preamble", "yes",
            "--aof-integrity-check", "yes",
        ]
        n1 = ValkeyNode(data_dir=good_dir, deployment_id=1, load_crdt=True, extra_args=aof_args)
        try:
            n1.start()
            with n1.client() as c:
                c.cmd("SET", "aof:live", "alive")
                c.cmd("SET", "aof:tomb", "gone")
                c.cmd("DEL", "aof:tomb")
                assert "tombstone" in c.cmd_str("AA", "META", "aof:tomb")
                # Bump failover_epoch via SAVE + DEBUG RELOAD so lineage restore is non-tautological.
                c.cmd("SAVE")
                c.cmd("DEBUG", "RELOAD")
                epoch_bumped = int(c.aa_info()["aa_failover_epoch"])
                assert epoch_bumped > 0, f"expected epoch > 0 after DEBUG RELOAD, got {epoch_bumped}"
                # Populate CRDT keys in DB 1, 7, and 15 to verify DB 1..15 CRDT AOF rewrite & AA META survival.
                meta_live = c.cmd_str("AA", "META", "aof:live")
                assert c.cmd("SELECT", "1") == "OK"
                assert c.cmd("INCRBY", "db1:pn", "42") == 42
                meta_db1 = c.cmd_str("AA", "META", "db1:pn")
                assert c.cmd("SELECT", "7") == "OK"
                assert c.cmd("SADD", "db7:os", "m1", "m2") == 2
                meta_db7 = c.cmd_str("AA", "META", "db7:os")
                assert c.cmd("SELECT", "15") == "OK"
                assert c.cmd("HSET", "db15:hs", "f1", "v1") == 1
                meta_db15 = c.cmd_str("AA", "META", "db15:hs")
                assert c.cmd("SELECT", "0") == "OK"
                replid1 = c.aa_info()["aa_origin_replid"]
                c.cmd("BGREWRITEAOF")
                wait_until(
                    lambda: "aof_rewrite_in_progress:0" in c.cmd_str("INFO", "persistence"),
                    timeout=8.0,
                    desc="BGREWRITEAOF completion",
                )
            # Confirm AA_OP_ORIGIN_LINEAGE frame with #HDR ... checksum:<n>;\r\n written to .incr.aof tail.
            aof_dir = good_dir / "appendonlydir"
            incr_files = sorted(aof_dir.glob("*.incr.aof"))
            assert incr_files, "missing .incr.aof after BGREWRITEAOF"
            tail_bytes = b"".join(p.read_bytes() for p in incr_files)
            hdr_matches = list(re.finditer(rb"#HDR:v1;[^\r\n]*;checksum:(\d+);\r\n", tail_bytes))
            assert hdr_matches, (
                f"missing full #HDR:v1;...;checksum:<digits>;\\r\\n header in .incr.aof: {tail_bytes!r}"
            )
            info1_pre = c1_uuid = None
            with n1.client() as ci:
                info1_pre = ci.aa_info()
                c1_uuid = info1_pre["aa_shard_id"]
            parsed_frames = parse_aof_aaframe_v4(tail_bytes)
            lin_frames = [(h, sub) for (h, sub) in parsed_frames if h["op_type"] == AA_OP_ORIGIN_LINEAGE]
            assert lin_frames, f"structurally parsed AA_OP_ORIGIN_LINEAGE (0x07) frame missing: {parsed_frames!r}"
            lin_hdr, lin_sub = lin_frames[-1]
            assert lin_hdr["ver"] == 4 and lin_sub[0] == b"LINEAGE", f"unexpected 0x07 frame: {lin_hdr} {lin_sub}"
            assert lin_hdr["hlc"] >= int(info1_pre["last_hlc"]), (
                f"0x07 hlc {lin_hdr['hlc']} behind pre-rewrite last_hlc {info1_pre['last_hlc']}"
            )
            assert int(lin_sub[1]) == epoch_bumped, f"0x07 epoch mismatch: {lin_sub!r} != {epoch_bumped}"
            assert f"{c1_uuid}@1={replid1}:{epoch_bumped}:".encode("ascii") in lin_sub[2], (
                f"0x07 v_repl2 missing shard {c1_uuid}@1 tuple: {lin_sub[2]!r}"
            )

            # Append a #HDR-protected 0x07 v3 frame carrying a HIGHER epoch, a shard-2 v_repl2 NOT present in
            # base.aof or aa-lineage.conf, AND a higher HLC simulating a backward wall-clock step across restart;
            # downgrade aa-lineage.conf failover_epoch to 0 with valid CRC64.
            probe_epoch = epoch_bumped + 7
            probe_hlc = hlc_pack(max(int(lin_hdr["hlc"] >> 16), int(time.time() * 1000)) + 60000, 42)
            probe_uuid2 = make_test_uuid(202)
            probe_replid2 = "2" * AA_REPLID_SIZE
            probe_v2 = f"{probe_uuid2}@2={probe_replid2}:9:777:555"
            last_incr = incr_files[-1]
            base_cksum = int(hdr_matches[-1].group(1))
            hdr_07 = pack_aaframe_hdr_v4(
                AA_OP_ORIGIN_LINEAGE,
                deployment_id=1,
                dbid=0,
                flags=0,
                hlc=probe_hlc,
                shard_id=c1_uuid,
                failover_epoch=probe_epoch,
                origin_offset=lin_hdr["origin_offset"],
                origin_replid=replid1,
            )
            frame_07 = encode_resp("AAFRAME", hdr_07, "LINEAGE", str(probe_epoch), probe_v2)
            hdr_prefix = f"#HDR:v1;len:{len(frame_07)};checksum:".encode("ascii")
            new_cksum = crc64_valkey(hdr_prefix, base_cksum)
            new_cksum = crc64_valkey(b";\r\n", new_cksum)
            new_cksum = crc64_valkey(frame_07, new_cksum)
            last_incr.write_bytes(
                last_incr.read_bytes() + hdr_prefix + f"{new_cksum};\r\n".encode("ascii") + frame_07
            )

            # Verify valkey-check-aof accepts the manifest + integrity-checked base/incr files (incl. 0x07).
            manifest = next(aof_dir.glob("*.manifest"))
            chk = subprocess.run([str(VALKEY_CHECK_AOF), str(manifest)], capture_output=True, text=True, check=False)
            assert chk.returncode == 0, f"valkey-check-aof failed ({chk.returncode}): {chk.stdout} {chk.stderr}"

            # Downgrade aa-lineage.conf failover_epoch to 0 (with valid CRC64) so restart MUST replay 0x07.
            raw_lin_lines = n1.lineage_path().read_text(encoding="utf-8").splitlines(keepends=True)
            body_lines = []
            for ln in raw_lin_lines:
                if ln.startswith("checksum "):
                    continue
                if ln.startswith("failover_epoch "):
                    body_lines.append("failover_epoch 0\n")
                else:
                    body_lines.append(ln)
            body_bytes = "".join(body_lines).encode("utf-8")
            lin_ck = crc64_valkey(body_bytes, 0)
            n1.lineage_path().write_bytes(body_bytes + f"checksum {lin_ck:016x}\n".encode("ascii"))
        finally:
            n1.stop(cleanup_dir=False)

        # Restart and confirm tombstone, AA META, 0x07 epoch/v_repl2 restore, and DB 1/7/15 CRDT keys.
        n1 = ValkeyNode(data_dir=good_dir, deployment_id=1, load_crdt=True, extra_args=aof_args)
        try:
            n1.start()
            with n1.client() as c:
                assert c.cmd_str("GET", "aof:live") == "alive"
                assert c.cmd_str("AA", "META", "aof:live") == meta_live
                assert c.cmd("GET", "aof:tomb") is None
                assert "tombstone" in c.cmd_str("AA", "META", "aof:tomb")
                info_after = c.aa_info()
                assert int(info_after["aa_failover_epoch"]) == probe_epoch, (
                    f"0x07 did not restore failover_epoch={probe_epoch} over stale aa-lineage.conf: {info_after}"
                )
                assert int(info_after["last_hlc"]) > probe_hlc, (
                    f"0x07 did not advance last_hlc past high-water mark {probe_hlc}: {info_after}"
                )
                assert probe_v2.rsplit(":", 1)[0] + ":" in info_after.get("v_repl2", ""), (
                    f"0x07 did not restore {probe_v2!r} (epoch/replid/offset) into v_repl2: {info_after.get('v_repl2')!r}"
                )
                assert c.cmd("SET", "aof:post_hlc", "ok") == "OK"
                post_meta = c.cmd_str("AA", "META", "aof:post_hlc")
                post_hlc_m = re.search(r"hlc=(\d+)", post_meta)
                assert post_hlc_m and int(post_hlc_m.group(1)) > probe_hlc, (
                    f"post-restart write HLC regressed behind 0x07 high-water mark {probe_hlc}: {post_meta!r}"
                )
                assert c.cmd("SELECT", "1") == "OK"
                assert c.cmd_str("GET", "db1:pn") == "42"
                assert c.cmd_str("AA", "META", "db1:pn") == meta_db1
                assert c.cmd("SELECT", "7") == "OK"
                assert sorted(c.cmd_str("SMEMBERS", "db7:os")) == ["m1", "m2"]
                assert c.cmd_str("AA", "META", "db7:os") == meta_db7
                assert c.cmd("SELECT", "15") == "OK"
                assert c.cmd_str("HGET", "db15:hs", "f1") == "v1"
                assert c.cmd_str("AA", "META", "db15:hs") == meta_db15
        finally:
            n1.stop(cleanup_dir=False)


def test_aof_fsync_always_sigkill_recovery() -> None:
    """Real AOF_FSYNC_ALWAYS + SIGKILL crash recovery (no graceful SIGTERM)."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        aof_args = [
            "--appendonly", "yes",
            "--appendfsync", "always",
            "--aof-use-rdb-preamble", "yes",
            "--aof-integrity-check", "yes",
        ]
        n1 = ValkeyNode(data_dir=d, deployment_id=1, load_crdt=True, extra_args=aof_args)
        n1.start()
        try:
            with n1.client() as c:
                for i in range(200):
                    assert c.cmd("SET", f"sk:live:{i}", f"v{i}") == "OK"
                for i in range(20):
                    assert c.cmd("SET", f"sk:tomb:{i}", "gone") == "OK"
                    assert c.cmd("DEL", f"sk:tomb:{i}") == 1
                assert c.cmd("INCRBY", "sk:pn", "99") == 99
                assert c.cmd("SADD", "sk:os", "a", "b") == 2
                assert c.cmd("HSET", "sk:hs", "f", "val") == 1
            # Abrupt SIGKILL with zero graceful shutdown flush.
            assert n1.proc is not None
            os.kill(n1.proc.pid, signal.SIGKILL)
            rc = n1.proc.wait(timeout=5.0)
            assert rc == -signal.SIGKILL, f"expected SIGKILL death, got rc={rc}"
        finally:
            n1.stop(cleanup_dir=False)

        manifest = next((d / "appendonlydir").glob("*.manifest"))
        chk = subprocess.run([str(VALKEY_CHECK_AOF), str(manifest)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"valkey-check-aof failed post-SIGKILL: {chk.stdout} {chk.stderr}"

        n1 = ValkeyNode(data_dir=d, deployment_id=1, load_crdt=True, extra_args=aof_args)
        try:
            n1.start()
            with n1.client() as c:
                for i in range(200):
                    assert c.cmd_str("GET", f"sk:live:{i}") == f"v{i}", f"lost sk:live:{i} after SIGKILL"
                for i in range(20):
                    assert c.cmd("GET", f"sk:tomb:{i}") is None
                    assert c.cmd_str("AA", "META", f"sk:tomb:{i}").startswith("tombstone "), (
                        f"lost tombstone sk:tomb:{i} after SIGKILL"
                    )
                assert c.cmd_str("GET", "sk:pn") == "99"
                assert sorted(c.cmd_str("SMEMBERS", "sk:os")) == ["a", "b"]
                assert c.cmd_str("HGET", "sk:hs", "f") == "val"
        finally:
            n1.stop(cleanup_dir=False)


def test_per_peer_isolated_auth_and_metrics() -> None:
    with (
        ValkeyNode(deployment_id=1, extra_args=["--primaryauth", "unrelated_primary_pw"]) as n1,
        ValkeyNode(
            deployment_id=2,
            auth_user="peeruser",
            auth_pass="peerpass",
            extra_args=["--requirepass", "peerpass", "--user", "peeruser", "on", ">peerpass", "+@all", "~*"],
        ) as n2,
    ):
        u2 = n2.fetch_shard_id()
        with n1.client() as c1, n2.client() as c2:
            # Wrong password increments auth failure counter and sets last_error.
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2, "AUTH", "peeruser", "wrongpw") == "OK"
            wait_until(
                lambda: int(c1.aa_info()["aa_peer_auth_failures_total"]) >= 1
                and any("last_error=auth-failed" in s for s in c1.cmd_str("AA", "PEER", "LIST")),
                timeout=6.0,
                desc="auth failure metric + last_error",
            )
            assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", n2.port) == "OK"

            # Correct per-peer AUTH connects cleanly despite unrelated primaryauth.
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2, "AUTH", "peeruser", "peerpass") == "OK"
            c2.cmd("AUTH", "peeruser", "peerpass")
            c2.cmd("SET", "auth:ok", "yes")
            wait_until(lambda: c1.cmd_str("GET", "auth:ok") == "yes", timeout=6.0, desc="authenticated sync")



def test_rdb_merge_rejects_missing_keymeta() -> None:
    # Generate a real Valkey RDB with a plain string key and NO AA keymeta (no opcode 241).
    with ValkeyNode(aa_enabled=False) as plain:
        with plain.client() as cp:
            cp.cmd("SET", "nometa:k", "badval")
            cp.cmd("SAVE")
        plain_rdb = (plain.data_dir / "dump.rdb").read_bytes()
    assert not rdb_find_opcode_after_preamble(plain_rdb, 241)

    u1 = make_test_uuid(1)

    def serve_plain_rdb(conn, _idx: int) -> None:
        buf = bytearray()
        while True:
            argv = read_resp_command_from_sock(conn, buf)
            cmd = argv[0].decode("ascii", errors="replace").upper()
            if cmd == "PING":
                conn.sendall(b"+PONG\r\n")
            elif cmd == "REPLCONF":
                if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                    conn.sendall(b"+OK 3\r\n")
                else:
                    conn.sendall(b"+OK\r\n")
            elif cmd == "PSYNC_AA":
                hdr = f"+FULLRESYNC_AA {u1} {'a' * 40} 0 0 SYNC 1 {u1}:{'a' * 40}:0:0\r\n${len(plain_rdb)}\r\n"
                conn.sendall(hdr.encode("ascii") + plain_rdb)
                return
            else:
                conn.sendall(b"+OK\r\n")

    with WirePeerServer(serve_plain_rdb) as wp, ValkeyNode(deployment_id=2) as n2:
        with n2.client() as c2:
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u1) == "OK"
            wait_until(
                lambda: "missing valid aakeymeta" in n2.read_log().lower(),
                timeout=5.0,
                desc="RDB merge failure logged for !has_meta",
            )
            assert c2.cmd("GET", "nometa:k") is None
            assert c2.cmd("PING") == "PONG"



def test_filtered_slot_fullsync_non_wipe() -> None:
    """Slot-filtered FULLSYNC_AA clears/replaces ONLY requested slots; unrelated slots stay untouched."""
    s_sync, s_keep = 100, 9000
    k_new = make_key_for_slot("newS", s_sync)
    k_old = make_key_for_slot("oldS", s_sync)
    k_keep = make_key_for_slot("keepK", s_keep)
    k_other = make_key_for_slot("otherK", s_keep)
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as n1,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as n2,
    ):
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1)
            wait_cluster_ok(c2)
            c1.cmd("SET", k_new, "from_n1_slot100")
            c1.cmd("SET", k_other, "should_not_leak")
            c2.cmd("SET", k_old, "stale_slot100_on_n2")
            c2.cmd("SET", k_keep, "must_survive_slot9000")

            info1 = c1.aa_info()
            u1_f = info1["aa_shard_id"]
            u2_f = n2.fetch_shard_id()
            hdr, rdb_bytes = fetch_fullsync_rdb(
                n1, u2_f, 2, peer_replid=info1["aa_origin_replid"], peer_epoch=int(info1["aa_failover_epoch"]), slots=str(s_sync)
            )
            assert hdr.startswith("+FULLRESYNC_AA")

            def serve_filtered(conn, _idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        conn.sendall(f"{hdr}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with WirePeerServer(serve_filtered) as wp:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u1_f) == "OK"
                wait_until(
                    lambda: c2.cmd_str("GET", k_new) == "from_n1_slot100",
                    timeout=6.0,
                    desc="filtered slot 100 imported",
                )
                assert c2.cmd_str("GET", k_keep) == "must_survive_slot9000", "unrelated slot 9000 was wiped!"
                assert c2.cmd("GET", k_other) is None, "unrequested slot 9000 leaked from sender"
                assert c2.cmd_str("GET", k_old) == "stale_slot100_on_n2", "non-destructive merge wiped slot 100"

        # Now test destructive slot-filtered replace: clears slot 100 ONLY, leaves slot 9000 untouched.
        with ValkeyNode(
            deployment_id=3,
            cluster_enabled=True,
            extra_args=["--aa-fenced-rejoin-policy", "destructive"],
        ) as n3:
            u3_f = n3.fetch_shard_id()
            with n1.client() as c1, n3.client() as c3:
                c3.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c3)
                c3.cmd("SET", k_old, "stale_slot100_on_n3")
                c3.cmd("SET", k_keep, "must_survive_slot9000_on_n3")
                info1 = c1.aa_info()
                u1_f = info1["aa_shard_id"]
                hdr3, rdb3 = fetch_fullsync_rdb(
                    n1, u3_f, 3, peer_replid=info1["aa_origin_replid"], peer_epoch=int(info1["aa_failover_epoch"]), slots=str(s_sync)
                )
                assert hdr3.startswith("+FULLRESYNC_AA")
                loaded_once = threading.Event()

                def serve_filtered_destructive(conn, idx: int) -> None:
                    buf = bytearray()
                    while True:
                        argv = read_resp_command_from_sock(conn, buf)
                        cmd = argv[0].decode("ascii", errors="replace").upper()
                        if cmd == "PING":
                            conn.sendall(b"+PONG\r\n")
                        elif cmd == "REPLCONF":
                            if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                                conn.sendall(b"+OK 3\r\n")
                            else:
                                conn.sendall(b"+OK\r\n")
                        elif cmd == "PSYNC_AA":
                            if idx == 1:
                                conn.sendall(f"{hdr3}\r\n${len(rdb3)}\r\n".encode("ascii") + rdb3)
                                loaded_once.wait(timeout=5.0)
                                return
                            elif b"?" in argv:
                                conn.sendall(f"{hdr3}\r\n${len(rdb3)}\r\n".encode("ascii") + rdb3)
                                return
                            else:
                                conn.sendall(b"-AAFENCED FULLSYNC_AA required\r\n")
                                return
                        else:
                            conn.sendall(b"+OK\r\n")

                with WirePeerServer(serve_filtered_destructive) as wp3:
                    assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", wp3.port, u1_f) == "OK"
                    wait_until(
                        lambda: c3.cmd_str("GET", k_new) == "from_n1_slot100",
                        timeout=6.0,
                        desc="initial filtered sync on n3",
                    )
                    loaded_once.set()
                    wait_until(
                        lambda: c3.cmd("GET", k_old) is None,
                        timeout=10.0,
                        desc="destructive slot-filtered FULLSYNC_AA cleared stale slot 100 key",
                    )
                    assert c3.cmd_str("GET", k_new) == "from_n1_slot100", (
                        "destructive slot-filtered FULLSYNC_AA failed to re-import slot 100 key!"
                    )
                    assert c3.cmd_str("GET", k_keep) == "must_survive_slot9000_on_n3", (
                        "destructive slot-filtered FULLSYNC_AA wiped unrelated slot 9000!"
                    )
                    assert c3.cmd("GET", k_other) is None, "unrequested slot 9000 leaked into n3"



def test_fullsync_concurrency_cap_and_rlen_dos_cap() -> None:
    """Verify aa-max-concurrent-fullsyncs=2 and receiver rlen anti-DoS cap."""
    # Part A: Server caps concurrent FULLSYNC_AA senders at 2 and rejects the 3rd with -TRYAGAIN.
    with ValkeyNode(
        deployment_id=1,
        extra_args=["--aa-max-concurrent-fullsyncs", "2"],
    ) as n1:
        with n1.client(timeout=15.0) as c1:
            big_val = "x" * 1024
            for base in range(0, 10000, 500):
                res = c1.cmd_pipeline([("SET", f"cap:k:{i}", big_val) for i in range(base, base + 500)])
                assert all(r == "OK" for r in res)

            # Open 2 FULLSYNC_AA sockets and intentionally DO NOT drain their receive buffers so they stay active.
            u2c, u3c, u4c = make_test_uuid(2), make_test_uuid(3), make_test_uuid(4)
            s1 = n1.client(timeout=5.0)
            s2 = n1.client(timeout=5.0)
            s3 = n1.client(timeout=5.0)
            try:
                replconf_aa_handshake(s1, u2c, 2)
                replconf_aa_handshake(s2, u3c, 3)
                replconf_aa_handshake(s3, u4c, 4)
                s1.send_raw(encode_resp("FULLSYNC_AA", u2c, "2" * 40, "0"))
                s2.send_raw(encode_resp("FULLSYNC_AA", u3c, "3" * 40, "0"))
                wait_until(
                    lambda: int(c1.aa_info()["aa_active_fullsyncs"]) == 2,
                    timeout=5.0,
                    desc="2 active FULLSYNC_AA senders",
                )
                s3.send_raw(encode_resp("FULLSYNC_AA", u4c, "4" * 40, "0"))
                line = s3.read_line().decode("utf-8", errors="replace")
                assert line.startswith("-TRYAGAIN max concurrent FULLSYNC_AA"), f"expected -TRYAGAIN cap, got {line!r}"
                assert int(c1.aa_info()["aa_active_fullsyncs"]) == 2
            finally:
                s1.close()
                s2.close()
                s3.close()
            wait_until(
                lambda: int(c1.aa_info()["aa_active_fullsyncs"]) == 0,
                timeout=6.0,
                desc="active FULLSYNC_AA count drained to 0 after disconnect",
            )

    # Part B: Receiver enforces aa-max-fullsync-rdb-bytes and rejects rlen > cap, rlen == 0, rlen == -1.
    u1_dos = make_test_uuid(1)
    for bad_rlen in (2048, 0, -1):
        def serve_bad_rlen(conn, _idx: int, blen: int = bad_rlen) -> None:
            buf = bytearray()
            while True:
                argv = read_resp_command_from_sock(conn, buf)
                cmd = argv[0].decode("ascii", errors="replace").upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "REPLCONF":
                    if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                        conn.sendall(b"+OK 3\r\n")
                    else:
                        conn.sendall(b"+OK\r\n")
                elif cmd == "PSYNC_AA":
                    hdr = f"+FULLRESYNC_AA {u1_dos} {'a' * 40} 0 0 SYNC 1 {u1_dos}:{'a' * 40}:0:0\r\n${blen}\r\n"
                    conn.sendall(hdr.encode("ascii"))
                    time.sleep(0.2)
                    return
                else:
                    conn.sendall(b"+OK\r\n")

        with (
            WirePeerServer(serve_bad_rlen) as wp,
            ValkeyNode(
                deployment_id=2,
                extra_args=["--aa-max-fullsync-rdb-bytes", "1024"],
            ) as n2,
        ):
            with n2.client() as c2:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u1_dos) == "OK"
                wait_until(
                    lambda blen=bad_rlen: any("last_error=fullsync-rdb-too-large" in s for s in c2.cmd_str("AA", "PEER", "LIST"))
                    and f"payload size={blen} (cap=1024)" in n2.read_log(),
                    timeout=5.0,
                    desc=f"rlen={bad_rlen} rejected by anti-DoS cap",
                )
                assert c2.cmd("PING") == "PONG"



def test_fullsync_fault_recovery_and_cleanup() -> None:
    """Mid-RECV_RDB disconnect, corrupt Phase-B EOF CRC64, and sender child SIGKILL leave 0 zombies/temp files."""
    budget_args = [
        "--aa-fullsync-load-budget-us", "2000",
        "--aa-fullsync-load-max-keys", "256",
    ]
    with ValkeyNode(deployment_id=1, extra_args=budget_args) as sender:
        u_s = sender.fetch_shard_id()
        u_r = make_test_uuid(2)
        with sender.client(timeout=15.0) as cs:
            for base in range(0, 6000, 500):
                res = cs.cmd_pipeline([("SET", f"flt:k:{i}", "x" * 128) for i in range(base, base + 500)])
                assert all(r == "OK" for r in res)
            info1 = cs.aa_info()
        hdr, valid_rdb = fetch_fullsync_rdb(
            sender, u_r, 2, peer_replid=info1["aa_origin_replid"], peer_epoch=int(info1["aa_failover_epoch"])
        )
        assert hdr.startswith("+FULLRESYNC_AA") and len(valid_rdb) > 1000

        # 1) Mid-stream disconnect (half RDB) followed by corrupt EOF CRC64, then clean recovery.
        corrupt_rdb = valid_rdb[:-1] + bytes([valid_rdb[-1] ^ 0xFF])
        attempts: list[int] = []

        def fault_handler(conn, idx: int) -> None:
            buf = bytearray()
            while True:
                argv = read_resp_command_from_sock(conn, buf)
                cmd = argv[0].decode("ascii", errors="replace").upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "REPLCONF":
                    if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                        conn.sendall(b"+OK 3\r\n")
                    else:
                        conn.sendall(b"+OK\r\n")
                elif cmd == "PSYNC_AA":
                    attempts.append(idx)
                    if idx == 1:
                        half = valid_rdb[: len(valid_rdb) // 2]
                        conn.sendall(f"{hdr}\r\n${len(valid_rdb)}\r\n".encode("ascii") + half)
                        return
                    if idx == 2:
                        conn.sendall(f"{hdr}\r\n${len(corrupt_rdb)}\r\n".encode("ascii") + corrupt_rdb)
                        return
                    conn.sendall(f"{hdr}\r\n${len(valid_rdb)}\r\n".encode("ascii") + valid_rdb)
                    time.sleep(2.0)
                    return
                else:
                    conn.sendall(b"+OK\r\n")

        with WirePeerServer(fault_handler) as wp, ValkeyNode(deployment_id=2, shard_uuid=u_r, extra_args=budget_args) as recv:
            with recv.client(timeout=10.0) as cr:
                assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u_s) == "OK"
                wait_until(
                    lambda: len(attempts) >= 3
                    and any("state=9 " in s for s in cr.cmd_str("AA", "PEER", "LIST"))
                    and cr.cmd_str("GET", "flt:k:5999") == "x" * 128,
                    timeout=15.0,
                    desc="recovery after mid-RECV_RDB disconnect + corrupt EOF CRC64",
                )
            assert "eof verify failed" in recv.read_log().lower() or "checksum" in recv.read_log().lower()
            assert recv.proc is not None
            assert not defunct_child_pids(recv.proc.pid), "defunct child left on receiver"
            assert not temp_aa_files(recv.data_dir), f"leftover temp-aa files on receiver: {temp_aa_files(recv.data_dir)}"

        # 2) Sender child SIGKILL: seed incompressible ~38 MiB so forked RDB child lives long enough to catch deterministically.
        with sender.client(timeout=15.0) as cs:
            assert cs.cmd("CONFIG", "SET", "aa-max-concurrent-fullsyncs", "4") == "OK"
            rand_blocks = [os.urandom(65536) for _ in range(16)]
            for base in range(0, 600, 20):
                res = cs.cmd_pipeline(
                    [("SET", f"flt:big:{i}", rand_blocks[i % len(rand_blocks)]) for i in range(base, base + 20)]
                )
                assert all(r == "OK" for r in res)
            assert sender.proc is not None
            killed = False
            for attempt in range(3):
                u_kill = make_test_uuid(90 + attempt)
                raw_fs = socket.create_connection(("127.0.0.1", sender.port), timeout=5.0)
                try:
                    raw_fs.sendall(
                        encode_resp("REPLCONF", "aa-proto", "4", "aa-peer", u_kill, "region-id", str(90 + attempt))
                    )
                    raw_fs.recv(64)
                    raw_fs.sendall(encode_resp("FULLSYNC_AA", u_kill, "9" * 40, "0"))
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        kids = child_pids(sender.proc.pid)
                        if kids:
                            os.kill(kids[0], signal.SIGKILL)
                            killed = True
                            break
                        time.sleep(0.0005)
                    time.sleep(0.15)
                finally:
                    raw_fs.close()
                if killed:
                    break
            assert killed, "failed to observe and SIGKILL forked FULLSYNC_AA child across 3 attempts"
            wait_until(
                lambda: int(cs.aa_info()["aa_active_fullsyncs"]) == 0,
                timeout=6.0,
                desc="aa_active_fullsyncs drained to 0 after child SIGKILL/disconnect",
            )
            assert cs.cmd("PING") == "PONG"
            wait_until(
                lambda: not defunct_child_pids(sender.proc.pid) and not temp_aa_files(sender.data_dir),
                timeout=4.0,
                desc="0 defunct children and 0 leftover temp-aa-* files on sender",
            )



def test_uuid_lifecycle_and_v1_lineage_refusal() -> None:
    """UUIDv4 auto-gen, persistence, conflict refusal, and legacy lineage refusal."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td) / "node"
        # 1) Empty boot auto-generates valid lowercase RFC 4122 UUIDv4.
        n = ValkeyNode(data_dir=d, deployment_id=1)
        try:
            n.start()
            with n.client() as c:
                info = c.aa_info()
                gen_uuid = info["aa_shard_id"]
                assert is_valid_uuid_v4(gen_uuid), f"invalid auto-generated UUIDv4: {gen_uuid!r}"
                assert info["aa_deployment_id"] == "1"
                assert info["aa_region_id"] == "1"
                assert info["aa_proto_version"] == "4"
                assert n.lineage_path().read_text(encoding="utf-8").startswith("# AA-LINEAGE-V3\n")
        finally:
            n.stop(cleanup_dir=False)

        # 2) Restart preserves exact auto-generated UUID.
        n = ValkeyNode(data_dir=d, deployment_id=1)
        try:
            n.start()
            assert n.fetch_shard_id() == gen_uuid, "restart changed persisted shard_uuid"
        finally:
            n.stop(cleanup_dir=False)

        # 3) Conflicting --aa-shard-uuid and --aa-deployment-id refuse startup cleanly.
        wrong_uuid = make_test_uuid(999)
        assert wrong_uuid != gen_uuid
        rc_u, log_u = run_server_expect_exit(d, deployment_id=1, shard_uuid=wrong_uuid)
        assert rc_u == 1, f"expected rc=1 on conflicting --aa-shard-uuid, got {rc_u}: {log_u[-400:]}"
        rc_r, log_r = run_server_expect_exit(d, deployment_id=2)
        assert rc_r == 1, f"expected rc=1 on conflicting --aa-deployment-id, got {rc_r}: {log_r[-400:]}"
        rc_inv, log_inv = run_server_expect_exit(Path(td) / "inv", deployment_id=1, shard_uuid="NOT-A-UUID")
        assert rc_inv == 1, f"expected rc=1 on invalid --aa-shard-uuid, got {rc_inv}: {log_inv[-400:]}"

        # 4) Legacy # AA-LINEAGE-V1 and # AA-LINEAGE-V2 files refuse startup cleanly.
        for magic in (
            b"# AA-LINEAGE-V1\norigin_id 1\nfailover_epoch 0\n",
            b"# AA-LINEAGE-V2\nversion 2\nregion_id 1\nshard_uuid " + make_test_uuid(1).encode() + b"\nfailover_epoch 0\n",
        ):
            tag = "v1" if b"V1" in magic else "v2"
            vdir = Path(td) / tag
            vdir.mkdir()
            ck = crc64_valkey(magic, 0)
            (vdir / "aa-lineage.conf").write_bytes(magic + f"checksum {ck:016x}\n".encode("ascii"))
            rc_v, log_v = run_server_expect_exit(vdir, deployment_id=1)
            assert rc_v == 1, f"expected rc=1 on {tag}, got {rc_v}: {log_v[-400:]}"
            assert "aa-lineage-v3" in log_v.lower() or f"aa-lineage-{tag}" in log_v.lower()





def test_mesh_v2_hop_overflow_and_v1_gate() -> None:
    # 3-node mesh covering seen_mask bit indices (region 1, 64) and >=65 overflow relay (region 65).
    with (
        ValkeyNode(deployment_id=1) as n1,
        ValkeyNode(deployment_id=64) as n2,
        ValkeyNode(deployment_id=65) as n3,
    ):
        sids = connect_mesh([n1, n2, n3])
        u1 = sids[n1]
        u42 = make_test_uuid(42)
        u65 = make_test_uuid(65)
        u66 = make_test_uuid(66)
        with n1.client() as c1, n2.client() as c2, n3.client() as c3:
            # Verify obsolete hop-slot option is rejected as an unrecognized REPLCONF option.
            with n1.client() as cr_chk:
                expect_resp_error(
                    lambda: cr_chk.cmd("REPLCONF", "hop-slot", "1"),
                    "unrecognized",
                    "obsolete hop-slot rejected",
                )

            # Full 3-node convergence across regions 1, 64 (bit 63), and 65 (overflow trailer).
            c1.cmd("SET", "mesh:k1", "v1")
            c3.cmd("SET", "mesh:k3", "v3")
            wait_until(lambda: c2.cmd_str("GET", "mesh:k1") == "v1", desc="n1->n2 mesh:k1")
            wait_until(lambda: c3.cmd_str("GET", "mesh:k1") == "v1", desc="n1->n3 mesh:k1")
            wait_until(lambda: c1.cmd_str("GET", "mesh:k3") == "v3", desc="n3->n1 mesh:k3")
            wait_until(lambda: c2.cmd_str("GET", "mesh:k3") == "v3", desc="n3->n2 mesh:k3")

            # Verify +CONTINUE_AA incremental resume matches exact shard lineage tuple.
            info1 = c1.aa_info()
            replid1 = info1["aa_origin_replid"]
            epoch1 = info1["aa_failover_epoch"]
            vr2 = parse_v_repl2(info1.get("v_repl2", ""))
            self_off = vr2[u1][3] if u1 in vr2 else 0
            with n1.client() as cr:
                replconf_aa_handshake(cr, u42, 42)
                cr.send_raw(
                    encode_resp(
                        "PSYNC_AA", u42, replid1, epoch1, "1", f"{u1}:{replid1}:{epoch1}:{self_off}"
                    )
                )
                reply = cr.read_line().decode("utf-8")
                assert reply.startswith(f"+CONTINUE_AA {u1} {replid1} {epoch1} 1 "), f"unexpected reply: {reply}"

            # Inject AAFRAME v4 with seen_mask bit 0 (self deployment_id=1) set -> must be dropped.
            now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
            mask_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=65,
                dbid=0,
                flags=0,
                hlc=now_hlc,
                seen_mask=deployment_mask_bit(1),
                shard_id=u65,
                origin_replid="a" * AA_REPLID_SIZE,
                origin_offset=100,
            )
            with MockAAPeerServer(u65, peer_deployment_id=65, peer_replid="a" * AA_REPLID_SIZE) as inj:
                inj.attach(n1)
                inj.send_frame("AAFRAME", mask_hdr, "SET", "loop:drop", "bad")
                bar_hdr = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=65, dbid=0, flags=0, hlc=now_hlc + 10,
                    shard_id=u65, origin_replid="a" * AA_REPLID_SIZE, origin_offset=0,
                )
                inj.send_frame("AAFRAME", bar_hdr, "SET", "loop:bar", "ok")
                wait_until(lambda: c1.cmd_str("GET", "loop:bar") == "ok", timeout=5.0, desc="loop:drop barrier")
                assert c1.cmd("GET", "loop:drop") is None

                # AAFRAME v1 (24 B), v2 (80 B), and v3 (96 B) are unconditionally rejected under proto v4
                # (and restricted to peer links on normal clients under NEW-S1).
                v1_hdr = pack_aaframe_hdr_v1(AA_OP_LWW_BLIND, origin_id=60, dbid=0, flags=0, hlc=now_hlc + 2)
                v2_hdr = pack_aaframe_hdr_v2(
                    AA_OP_LWW_BLIND, origin_id=60, dbid=0, flags=0, hlc=now_hlc + 3,
                    origin_replid="c" * AA_REPLID_SIZE, origin_offset=1,
                )
                v3_hdr = pack_aaframe_hdr_v3(
                    AA_OP_LWW_BLIND, deployment_id=60, dbid=0, flags=0, hlc=now_hlc + 4,
                    shard_uuid=u66, origin_replid="d" * AA_REPLID_SIZE, origin_offset=1,
                )
                for vh, vk in ((v1_hdr, "v1:k"), (v2_hdr, "v2:k"), (v3_hdr, "v3:k")):
                    expect_resp_error(
                        lambda h=vh, k=vk: c1.cmd("AAFRAME", h, "SET", k, "val"),
                        "NOPERM",
                        f"normal client {vk} rejected",
                    )
                    inj.send_frame("AAFRAME", vh, "SET", vk, "val")
                bar2_hdr = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=65, dbid=0, flags=0, hlc=now_hlc + 11,
                    shard_id=u65, origin_replid="a" * AA_REPLID_SIZE, origin_offset=0,
                )
                inj.send_frame("AAFRAME", bar2_hdr, "SET", "loop:bar2", "ok")
                wait_until(lambda: c1.cmd_str("GET", "loop:bar2") == "ok", timeout=5.0, desc="v1/v2/v3 barrier")
                assert c1.cmd("GET", "v1:k") is None
                assert c1.cmd("GET", "v2:k") is None
                assert c1.cmd("GET", "v3:k") is None

            # Odd-length deployment_overflow trailer must close authorized peer connection.
            bad_ov_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=66,
                dbid=0,
                flags=AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
                hlc=now_hlc + 1,
                shard_id=u66,
                origin_replid="b" * AA_REPLID_SIZE,
                origin_offset=101,
            )
            with MockAAPeerServer(u66, peer_deployment_id=66, peer_replid="b" * AA_REPLID_SIZE) as bad_inj:
                bad_inj.attach(n1)
                bad_inj.send_raw(encode_resp("AAFRAME", bad_ov_hdr, b"\x01\x02\x03", "SET", "x", "y"))
                bad_inj.wait_closed(timeout=3.0)
                assert c1.cmd("GET", "x") is None

def test_hlc_borrow_exhaustion_and_dedup_key() -> None:
    with ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--aa-max-hlc-borrow-ms", "0",
            "--aa-max-clock-skew-ms", "5000",
        ],
    ) as n1:
        u2 = make_test_uuid(2)
        with n1.client() as c:
            ahead_hlc = hlc_pack(int(time.time() * 1000) + 2500, 65534)
            hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=2,
                dbid=0,
                flags=0,
                hlc=ahead_hlc,
                shard_id=u2,
                origin_replid="d" * AA_REPLID_SIZE,
                origin_offset=500,
            )
            with MockAAPeerServer(u2, peer_deployment_id=2, peer_replid="d" * AA_REPLID_SIZE) as inj:
                inj.attach(n1)
                inj.send_frame("AAFRAME", hdr, "SET", "hlc:future", "1")
                wait_until(lambda: c.cmd_str("GET", "hlc:future") == "1", timeout=5.0, desc="hlc:future applied")
                err = expect_resp_error(lambda: c.cmd("SET", "hlc:local", "1"), "borrow budget", "borrow exhaustion")
                assert err.startswith("TRYAGAIN"), f"expected TRYAGAIN, got {err!r}"
                assert c.cmd("GET", "hlc:local") is None, "borrow-exhausted SET mutated DB"
                assert int(c.aa_info()["borrow_stalls_total"]) >= 1

                inj.send_frame("AAFRAME", hdr, "SET", "hlc:dup_drop", "bad")
                hdr_split = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND,
                    deployment_id=2,
                    dbid=0,
                    flags=AA_FLAG_SPLIT_RECONCILED,
                    hlc=ahead_hlc,
                    shard_id=u2,
                    origin_replid="d" * AA_REPLID_SIZE,
                    origin_offset=500,
                )
                inj.send_frame("AAFRAME", hdr_split, "SET", "hlc:split_ok", "good")
                hdr_off2 = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND,
                    deployment_id=2,
                    dbid=0,
                    flags=0,
                    hlc=ahead_hlc,
                    shard_id=u2,
                    origin_replid="d" * AA_REPLID_SIZE,
                    origin_offset=501,
                )
                inj.send_frame("AAFRAME", hdr_off2, "SET", "hlc:off2_ok", "good")
                wait_until(
                    lambda: c.cmd_str("GET", "hlc:split_ok") == "good"
                    and c.cmd_str("GET", "hlc:off2_ok") == "good",
                    timeout=5.0,
                    desc="split and off2 applied",
                )
                assert c.cmd("GET", "hlc:dup_drop") is None

def test_skew_rejection_emits_aa_skew_and_preserves_cursor() -> None:
    with ValkeyNode(
        deployment_id=1,
        extra_args=["--aa-max-clock-skew-ms", "2000"],
    ) as n1:
        u1 = n1.fetch_shard_id()
        u2 = make_test_uuid(2)
        with n1.client() as obs, MockAAPeerServer(u2, peer_deployment_id=2, peer_replid="e" * AA_REPLID_SIZE) as peer:
            peer.attach(n1)
            before_info = obs.aa_info()
            before_skew = int(before_info["skew_rejections_total"])
            before_vrepl = before_info.get("v_repl", "")

            far_hlc = hlc_pack(int(time.time() * 1000) + 60000, 0)
            hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=2,
                dbid=0,
                flags=0,
                hlc=far_hlc,
                shard_id=u2,
                origin_replid="e" * AA_REPLID_SIZE,
                origin_offset=999,
            )
            peer.send_raw(encode_resp("AAFRAME", hdr, "SET", "skew:bad", "1"))
            skew_cmd = peer.read_reply()
            assert isinstance(skew_cmd, list) and len(skew_cmd) == 4, f"expected aa-skew cmd, got {skew_cmd!r}"
            assert skew_cmd[0].upper() == b"REPLCONF"
            assert skew_cmd[1].lower() == b"aa-skew"
            assert skew_cmd[2].decode("ascii") == u1
            assert int(skew_cmd[3]) == far_hlc
            peer.wait_closed(timeout=3.0)
            # Connection should be closed by server after skew rejection.
            wait_until(
                lambda: obs.cmd("GET", "skew:bad") is None
                and int(obs.aa_info()["skew_rejections_total"]) > before_skew,
                desc="skew counter incremented",
            )
            after_info = obs.aa_info()
            assert after_info.get("v_repl", "") == before_vrepl, "v_repl cursor corrupted by skew frame"

def test_durable_hold_bounds_and_fsync_progress() -> None:
    # Outbound hold queue cap and release drain.
    with (
        ValkeyNode(
            deployment_id=1,
            extra_args=[
                "--aa-sim-fsync-hold", "yes",
                "--aa-max-outbound-hold-bytes", "1024",
            ],
        ) as n1,
        ValkeyNode(deployment_id=2) as n2,
    ):
        connect_mesh([n1, n2])
        with n1.client() as c1, n2.client() as c2:
            hit_cap = False
            for i in range(40):
                try:
                    c1.cmd("SET", f"hold:{i}", "x" * 120)
                except RespError as exc:
                    assert "hold cap" in str(exc).lower(), f"unexpected error: {exc}"
                    hit_cap = True
                    break
            assert hit_cap, "expected aa_max_outbound_hold_bytes cap error"
            assert int(c1.aa_info()["outbound_hold_bytes"]) > 0
            # Held frames must not have reached n2 yet.
            time.sleep(0.2)
            assert c2.cmd("GET", "hold:0") is None
            # Releasing hold drains queued frames cleanly to n2.
            c1.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "no")
            wait_until(lambda: int(c1.aa_info()["outbound_hold_bytes"]) == 0, desc="hold queue drained")
            wait_until(lambda: c2.cmd_str("GET", "hold:0") == "x" * 120, desc="held frame replicated")

    # AOF fsync ALWAYS and EVERYSEC advance durable watermark without control deadlock.
    for mode in ("always", "everysec"):
        with (
            ValkeyNode(
                deployment_id=1,
                extra_args=["--appendonly", "yes", "--appendfsync", mode, "--aof-use-rdb-preamble", "yes"],
            ) as n1,
            ValkeyNode(deployment_id=2) as n2,
        ):
            connect_mesh([n1, n2])
            with n1.client() as c1, n2.client() as c2:
                for i in range(20):
                    c1.cmd("SET", f"dur:{mode}:{i}", str(i))
                wait_until(
                    lambda: c2.cmd_str("GET", f"dur:{mode}:19") == "19",
                    timeout=6.0,
                    desc=f"{mode} replication convergence",
                )
                wait_until(
                    lambda: int(c1.aa_info()["durable_hlc_watermark"]) > 0
                    and int(c1.aa_info()["outbound_hold_bytes"]) == 0,
                    timeout=6.0,
                    desc=f"{mode} durable watermark advanced and hold queue drained",
                )
                # Control socket AA INFO remains responsive (no deadlock).
                assert c1.cmd("PING") == "PONG"

def test_primary_non_suppression_and_atomic_exec() -> None:
    # Atomic EXEC abort when outbound hold cap is hit or fenced.
    with ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--aa-sim-fsync-hold", "yes",
            "--aa-max-outbound-hold-bytes", "512",
        ],
    ) as n1:
        with n1.client() as c_tx, n1.client() as c_fill:
            # Queue MULTI+SET before filling hold cap, then verify EXEC aborts atomically.
            assert c_tx.cmd("MULTI") == "OK"
            assert c_tx.cmd("SET", "exec:atomic", "should_not_exist") == "QUEUED"
            for i in range(15):
                try:
                    c_fill.cmd("SET", f"fill:{i}", "y" * 160)
                except RespError:
                    break
            assert int(c_fill.aa_info()["outbound_hold_bytes"]) > 0
            expect_resp_error(lambda: c_tx.cmd("EXEC"), "hold cap", "EXEC at hold cap")
            assert c_fill.cmd("GET", "exec:atomic") is None
            # Also verify a write queued after cap is hit fails immediately inside MULTI.
            assert c_tx.cmd("MULTI") == "OK"
            expect_resp_error(lambda: c_tx.cmd("SET", "exec:atomic2", "no"), "hold cap", "SET in MULTI at cap")
            c_tx.cmd("DISCARD")

    # Local primary -> replica replication keeps exact AA metadata (no HLC re-minting).
    with (
        ValkeyNode(deployment_id=1, extra_args=["--repl-diskless-sync-delay", "0"]) as primary,
        ValkeyNode(deployment_id=1) as replica,
    ):
        with primary.client() as cp, replica.client() as cr:
            cp.cmd("SET", "ha:k1", "ha_v1")
            p_meta = cp.cmd_str("AA", "META", "ha:k1")
            cr.cmd("REPLICAOF", "127.0.0.1", str(primary.port))
            wait_until(lambda: cr.cmd_str("GET", "ha:k1") == "ha_v1", timeout=6.0, desc="HA replica sync")
            r_meta = cr.cmd_str("AA", "META", "ha:k1")
            assert r_meta == p_meta, f"replica re-minted meta: primary={p_meta!r} replica={r_meta!r}"
            # Subsequent live write propagates cleanly via AAFRAME without suppression.
            cp.cmd("SET", "ha:k2", "ha_v2")
            p_meta2 = cp.cmd_str("AA", "META", "ha:k2")
            wait_until(lambda: cr.cmd_str("GET", "ha:k2") == "ha_v2", timeout=6.0, desc="HA live write sync")
            assert cr.cmd_str("AA", "META", "ha:k2") == p_meta2




def parse_info_aa(c: RespClient) -> dict[str, str]:
    raw = c.cmd_str("INFO", "replication_aa")
    out: dict[str, str] = {}
    for line in raw.splitlines():
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        out[k] = v
    return out

def wait_cluster_nodes(c: RespClient, count: int, timeout: float = 8.0) -> None:
    wait_until(
        lambda: len([ln for ln in c.cmd_str("CLUSTER", "NODES").splitlines() if ln.strip()]) == count,
        timeout=timeout,
        desc=f"cluster node count == {count}",
    )

def setup_cme_primary_replica(p: ValkeyNode, r: ValkeyNode, assign_slots: bool = True) -> tuple[str, str]:
    with p.client() as cp, r.client() as cr:
        if assign_slots:
            cp.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
        cp.cmd("CLUSTER", "MEET", "127.0.0.1", str(r.port), str(r.bus_port))
        wait_cluster_nodes(cp, 2)
        wait_cluster_nodes(cr, 2)
        p_id = cp.cmd_str("CLUSTER", "MYID")
        r_id = cr.cmd_str("CLUSTER", "MYID")
        wait_until(
            lambda: p_id in cr.cmd_str("CLUSTER", "NODES") and "handshake" not in cr.cmd_str("CLUSTER", "NODES"),
            timeout=8.0,
            desc="replica learned primary node ID (no handshake)",
        )
        wait_cluster_ok(cp)
        assert cr.cmd("CLUSTER", "REPLICATE", p_id) == "OK"
        wait_until(
            lambda: "master_link_status:up" in cr.cmd_str("INFO", "replication"),
            timeout=8.0,
            desc="CME replica link up",
        )
        return p_id, r_id

def test_ha_uuid_inheritance_and_failover() -> None:
    """HA standby inherits primary shard_uuid/deployment_id, refuses mismatches, and keeps UUID across promotion."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        with (
            ValkeyNode(deployment_id=1, extra_args=["--repl-diskless-sync-delay", "0"]) as primary,
            ValkeyNode(deployment_id=1) as standby,
            ValkeyNode(deployment_id=2) as remote,
        ):
            p_info_0 = None
            with primary.client() as cp:
                cp.cmd("SET", "ha:init", "v1")
                p_info_0 = cp.aa_info()
            p_uuid = p_info_0["aa_shard_id"]
            p_epoch_0 = int(p_info_0["aa_failover_epoch"])
            p_replid_0 = p_info_0["aa_origin_replid"]
            r_uuid = remote.fetch_shard_id()

            # Cross-region HA attach must fail closed.
            with ValkeyNode(deployment_id=2) as wrong_reg:
                with wrong_reg.client() as cw:
                    wrong_reg_uuid = cw.aa_info()["aa_shard_id"]
                    assert wrong_reg_uuid != p_uuid
                    cw.cmd("REPLICAOF", "127.0.0.1", str(primary.port))
                    wait_until(
                        lambda: "refusing rdb 236 load from different deployment_id=1" in wrong_reg.read_log().lower(),
                        timeout=6.0,
                        desc="cross-deployment HA replica attach refused",
                    )
                    assert parse_lineage_conf(wrong_reg.lineage_path()).get("shard_id") == wrong_reg_uuid

            # Pinned-UUID mismatch HA attach must fail closed even when replica.
            pinned_uuid = make_test_uuid(777)
            with ValkeyNode(deployment_id=1, shard_uuid=pinned_uuid) as wrong_pin:
                with wrong_pin.client() as cw:
                    cw.cmd("REPLICAOF", "127.0.0.1", str(primary.port))
                    wait_until(
                        lambda: "contradicting pinned aa-shard-uuid=" in wrong_pin.read_log().lower(),
                        timeout=6.0,
                        desc="pinned-UUID mismatch HA replica attach refused",
                    )
                    assert parse_lineage_conf(wrong_pin.lineage_path()).get("shard_id") == pinned_uuid

            # Unpinned standby inherits exact primary shard_uuid and deployment_id.
            with standby.client() as cs, remote.client() as cr:
                old_standby_uuid = cs.aa_info()["aa_shard_id"]
                assert old_standby_uuid != p_uuid
                cs.cmd("REPLICAOF", "127.0.0.1", str(primary.port))
                wait_until(
                    lambda: cs.cmd_str("GET", "ha:init") == "v1"
                    and cs.aa_info()["aa_shard_id"] == p_uuid,
                    timeout=8.0,
                    desc="HA standby inherited primary shard_uuid",
                )
                assert cs.aa_info()["aa_deployment_id"] == "1"
                assert cs.aa_info()["aa_region_id"] == "1"
                assert old_standby_uuid not in cs.aa_info().get("v_repl2", "")

                # Promote standby: keeps exact shard_uuid, bumps failover_epoch, rotates origin_replid.
                assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", standby.port, p_uuid) == "OK"
                cs.cmd("REPLICAOF", "NO", "ONE")
                wait_until(
                    lambda: int(cs.aa_info()["aa_failover_epoch"]) > p_epoch_0
                    and cs.aa_info()["aa_origin_replid"] != p_replid_0,
                    timeout=5.0,
                    desc="promoted standby bumped epoch and rotated replid",
                )
                promoted_info = cs.aa_info()
                assert promoted_info["aa_shard_id"] == p_uuid, "failover changed shard_uuid!"
                assert promoted_info["aa_deployment_id"] == "1"
                assert promoted_info["aa_region_id"] == "1"
                # Remote peer syncs / continues seamlessly over shard_uuid after promotion.
                assert cs.cmd("SET", "ha:after", "promoted") == "OK"
                wait_until(lambda: cr.cmd_str("GET", "ha:after") == "promoted", timeout=8.0, desc="remote converged after failover")
                # Also verify direct +CONTINUE_AA resume using preserved shard_uuid + new epoch/replid.
                p_vr2 = parse_v_repl2(cs.aa_info().get("v_repl2", ""))
                s_off = p_vr2[p_uuid][3]
                new_r = promoted_info["aa_origin_replid"]
                new_e = promoted_info["aa_failover_epoch"]
                with standby.client() as c_res:
                    replconf_aa_handshake(c_res, r_uuid, 2)
                    c_res.send_raw(encode_resp("PSYNC_AA", r_uuid, "b" * 40, "0", "1", f"{p_uuid}:{new_r}:{new_e}:{s_off}"))
                    rep = c_res.read_line().decode("utf-8", errors="replace")
                    assert rep.startswith(f"+CONTINUE_AA {p_uuid} {new_r} {new_e} 1 "), f"expected +CONTINUE_AA post-failover, got {rep!r}"

def test_cme_native_shard_id_and_epoch_reuse() -> None:
    """INFO aa and AA INFO match CLUSTER MYSHARDID, epoch_mode cluster forbids failover_epoch, replica uses nodeEpoch."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--repl-diskless-sync-delay", "0"]) as p,
        ValkeyNode(deployment_id=1, cluster_enabled=True) as r,
    ):
        setup_cme_primary_replica(p, r)
        with p.client() as cp, r.client() as cr:
            my_sid = cp.cmd_str("CLUSTER", "MYSHARDID")
            assert is_valid_cluster_shard_id(my_sid), f"invalid cluster shard_id: {my_sid!r}"
            aa_p = cp.aa_info()
            info_p = parse_info_aa(cp)
            for d in (aa_p, info_p):
                assert d["aa_shard_id"] == my_sid
                assert d["aa_shard_id_kind"] == "cluster_hex40"
                assert d["aa_epoch_source"] == "cluster_config_epoch"
                assert d["aa_proto_version"] == "4"
                assert d["aa_topology_fenced"] == "0"
                assert d["aa_duplicate_shard_id_total"] == "0"
                assert d["aa_overflow_drop_total"] == "0"
            lin_p = parse_lineage_conf_v3(p.lineage_path())
            assert lin_p["epoch_mode"] == "cluster"
            assert lin_p["shard_id"] == my_sid
            assert "failover_epoch" not in lin_p and "prev_failover_epoch" not in lin_p

            # Bump primary configEpoch -> replica has myself->configEpoch == 0 yet aa_failover_epoch follows primary!
            cp.cmd("CLUSTER", "BUMPEPOCH")
            wait_until(
                lambda: int(cr.aa_info()["aa_failover_epoch"]) >= 1
                and int(parse_info_aa(cr)["aa_failover_epoch"]) == int(cp.aa_info()["aa_failover_epoch"]),
                timeout=8.0,
                desc="CME replica reports primary configEpoch via nodeEpoch(myself)",
            )
            p_ep = int(cp.aa_info()["aa_failover_epoch"])
            assert p_ep >= 1
            assert cr.aa_info()["aa_shard_id"] == my_sid
            assert parse_info_aa(cr)["aa_shard_id"] == my_sid
            assert int(cr.aa_info()["aa_failover_epoch"]) == p_ep
            assert int(parse_info_aa(cr)["aa_failover_epoch"]) == p_ep

def test_cme_failover_force_and_takeover_epoch_history() -> None:
    """FORCE and TAKEOVER capture exact pre-bump prev_epoch, no double-bump, no self-fence, primary rejects failover."""
    # Subtest A: CLUSTER FAILOVER FORCE
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--repl-diskless-sync-delay", "0", "--cluster-node-timeout", "2000"]) as p1,
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "2000"]) as r1,
    ):
        with p1.client() as cp_init:
            cp_init.cmd("CLUSTER", "SET-CONFIG-EPOCH", "2")
        setup_cme_primary_replica(p1, r1)
        with p1.client() as cp, r1.client() as cr:
            pre_ep = int(cp.aa_info()["aa_failover_epoch"])
            pre_replid = cp.aa_info()["aa_origin_replid"]
            sid = cp.aa_info()["aa_shard_id"]
            assert pre_ep >= 2
            wait_until(lambda: int(cr.aa_info()["aa_failover_epoch"]) == pre_ep, timeout=6.0, desc="replica synced epoch")
            assert cp.cmd("SET", make_key_for_slot("fo", 10), "before") == "OK"
            # Verify failing CLUSTER FAILOVER on a primary doesn't leak takeover_pending.
            expect_resp_error(lambda: cp.cmd("CLUSTER", "FAILOVER", "FORCE"), desc="failover on primary rejected")

            assert cr.cmd("CLUSTER", "FAILOVER", "FORCE") == "OK"
            wait_until(
                lambda: "master" in [ln for ln in cr.cmd_str("CLUSTER", "NODES").splitlines() if "myself" in ln][0],
                timeout=8.0,
                desc="r1 promoted via FORCE",
            )
            info_r = cr.aa_info()
            assert info_r["aa_topology_fenced"] == "0", f"FORCE self-fenced: {info_r}"
            assert info_r["aa_shard_id"] == sid
            assert info_r["aa_origin_replid"] != pre_replid
            assert int(info_r["aa_failover_epoch"]) == pre_ep + 1, (
                f"FORCE double-bumped epoch: {pre_ep} -> {info_r['aa_failover_epoch']}"
            )
            assert int(info_r["aa_prev_failover_epoch"]) == pre_ep, (
                f"FORCE wrong prev_epoch: expected {pre_ep}, got {info_r['aa_prev_failover_epoch']}"
            )
            assert cr.cmd("SET", make_key_for_slot("fo", 11), "after") == "OK"

    # Subtest B: CLUSTER FAILOVER TAKEOVER after primary dies + abort check
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--repl-diskless-sync-delay", "0", "--cluster-node-timeout", "1500"]) as p2,
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "1500"]) as r2,
    ):
        setup_cme_primary_replica(p2, r2)
        with p2.client() as cp, r2.client() as cr:
            cp.cmd("CLUSTER", "BUMPEPOCH")
            pre_ep = int(cp.aa_info()["aa_failover_epoch"])
            pre_replid = cp.aa_info()["aa_origin_replid"]
            sid = cp.aa_info()["aa_shard_id"]
            wait_until(lambda: int(cr.aa_info()["aa_failover_epoch"]) == pre_ep, timeout=6.0, desc="r2 epoch synced")
            assert p2.proc is not None
            os.kill(p2.proc.pid, signal.SIGSTOP)
            try:
                assert cr.cmd("CLUSTER", "FAILOVER", "TAKEOVER") == "OK"
                wait_until(
                    lambda: "master" in [ln for ln in cr.cmd_str("CLUSTER", "NODES").splitlines() if "myself" in ln][0],
                    timeout=8.0,
                    desc="r2 promoted via TAKEOVER",
                )
                info_r = cr.aa_info()
                assert info_r["aa_topology_fenced"] == "0", f"TAKEOVER self-fenced against PFAIL old_primary: {info_r}"
                assert info_r["aa_shard_id"] == sid
                assert info_r["aa_origin_replid"] != pre_replid
                assert int(info_r["aa_failover_epoch"]) == pre_ep + 1, (
                    f"TAKEOVER double-bumped epoch: {pre_ep} -> {info_r['aa_failover_epoch']}"
                )
                assert int(info_r["aa_prev_failover_epoch"]) == pre_ep, (
                    f"TAKEOVER wrong prev_epoch: expected {pre_ep}, got {info_r['aa_prev_failover_epoch']}"
                )
                assert cr.cmd("SET", make_key_for_slot("to", 12), "ok") == "OK"
            finally:
                os.kill(p2.proc.pid, signal.SIGCONT)




def rewrite_rdb_with_crc64(rdb_bytes: bytes, new_body: bytes) -> bytes:
    """Replace RDB payload before trailing 8-byte CRC64 and recompute checksum."""
    assert len(rdb_bytes) >= 17 and rdb_bytes[:9] == b"VALKEY082"
    ck = crc64_valkey(new_body, 0)
    return new_body + struct.pack("<Q", ck)

def encode_rdb_len(val: int) -> bytes:
    if val < 64:
        return bytes([val])
    if val < 16384:
        return bytes([0x40 | ((val >> 8) & 0x3F), val & 0xFF])
    if val < (1 << 32):
        return b"\x80" + struct.pack(">I", val)
    return b"\x81" + struct.pack(">Q", val)

def patch_rdb_236_v3(
    rdb_bytes: bytes,
    *,
    src_deployment_id: int | None = None,
    src_shard_id: str | None = None,
    epoch_mode: int | None = None,
    failover_epoch: int | None = None,
    extra_peers: list[bytes] | None = None,
    extra_vrepls: list[bytes] | None = None,
) -> bytes:
    """Patch selected opcode 236 (v3) fields in a real VALKEY082 RDB and recompute CRC64."""
    meta = parse_rdb_opcode_236_v3(rdb_bytes)
    body = bytearray(rdb_bytes[:-8])
    start = int(meta["start"])
    if src_deployment_id is not None:
        struct.pack_into("<H", body, start + 1, src_deployment_id)
    if src_shard_id is not None:
        kind, raw = shard_id_to_kind_raw(src_shard_id)
        body[start + 3] = kind
        body[start + 4 : start + 24] = raw
    if epoch_mode is not None:
        body[start + 24] = epoch_mode
    if failover_epoch is not None:
        struct.pack_into("<Q", body, start + 25, failover_epoch)
    if extra_vrepls:
        v_off = int(meta["vrepl_cnt_off"])
        v_end = int(meta["vrepls_off"]) + int(meta["vrepl_cnt"]) * int(meta["vrepl_bytes"])
        struct.pack_into("<I", body, v_off, int(meta["vrepl_cnt"]) + len(extra_vrepls))
        body[v_end:v_end] = b"".join(extra_vrepls)
    if extra_peers:
        p_off = int(meta["peer_cnt_off"])
        p_end = int(meta["peers_off"]) + int(meta["peer_cnt"]) * AA_LINEAGE_RDB_PEER_BYTES
        struct.pack_into("<I", body, p_off, int(meta["peer_cnt"]) + len(extra_peers))
        body[p_end:p_end] = b"".join(extra_peers)
    if extra_peers or extra_vrepls:
        # Preserve skip_len when 0 (unset); otherwise adjust it by the inserted byte delta.
        delta = len(body) - (len(rdb_bytes) - 8)
        if int(meta["skip_val"] or 0) > 0:
            new_meta = parse_rdb_opcode_236_v3(bytes(body) + b"\x00" * 8)
            ss = int(new_meta["skip_start"])
            sl = int(new_meta["skip_len_bytes"])
            body[ss : ss + sl] = encode_rdb_len(int(meta["skip_val"]) + delta)
    return rewrite_rdb_with_crc64(rdb_bytes, bytes(body))

def _replace_shard_id_in_nodes_conf(nodes_conf: Path, old_sid: str, new_sid: str) -> None:
    txt = nodes_conf.read_text(encoding="utf-8")
    assert old_sid in txt, f"old shard_id {old_sid} not found in {nodes_conf}:\n{txt}"
    nodes_conf.write_text(txt.replace(old_sid, new_sid), encoding="utf-8")

def test_fenced_primary_rejects_writes_scripts_and_exec() -> None:
    with ValkeyNode(deployment_id=1) as n1:
        with n1.client() as c:
            c.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "yes")
            # Writes and scripts must be rejected specifically by the AA fence.
            expect_resp_error(lambda: c.cmd("SET", "f:1", "v"), "AAFENCED_ZOMBIE", "fenced SET")
            expect_resp_error(lambda: c.cmd("EVAL", "return 1", "0"), "AAFENCED_ZOMBIE", "fenced EVAL")
            expect_resp_error(lambda: c.cmd("EVALSHA", "0" * 40, "0"), "AAFENCED_ZOMBIE", "fenced EVALSHA")
            expect_resp_error(lambda: c.cmd("FCALL", "nofunc", "0"), "AAFENCED_ZOMBIE", "fenced FCALL")
            # Queue MULTI+SET while unfenced, then fence on a second connection and verify EXEC aborts.
            with n1.client() as c_admin:
                c_admin.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "no")
                assert c.cmd("MULTI") == "OK"
                assert c.cmd("SET", "f:exec", "bad") == "QUEUED"
                c_admin.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "yes")
                expect_resp_error(lambda: c.cmd("EXEC"), "AAFENCED_ZOMBIE", "fenced EXEC")
                assert c.cmd("GET", "f:exec") is None
                # Also verify SET queued inside MULTI while already fenced is rejected immediately.
                assert c.cmd("MULTI") == "OK"
                expect_resp_error(lambda: c.cmd("SET", "f:exec2", "bad"), "AAFENCED_ZOMBIE", "fenced SET inside MULTI")
                c.cmd("DISCARD")
            # Verify MULTI was discarded (next command executes immediately, not QUEUED).
            assert c.cmd("PING") == "PONG"
            # Read-only and admin inspection commands still succeed.
            assert c.cmd_str("CONFIG", "GET", "aa-debug-sim-fenced") == ["aa-debug-sim-fenced", "yes"]
            assert "aa_zombie_write_fenced:0" in c.cmd_str("AA", "INFO")
            assert "server" in c.cmd_str("INFO", "server").lower()
            # READONLY must not be blocked by the AA fence (standalone returns cluster-disabled).
            try:
                assert c.cmd("READONLY") == "OK"
            except RespError as exc:
                assert "cluster support disabled" in str(exc).lower(), f"unexpected READONLY error: {exc}"
            # Unfencing restores writes.
            c.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "no")
            assert c.cmd("SET", "f:ok", "1") == "OK"

def test_non_empty_boot_mismatch_deployment_shard_id_and_epoch_mode() -> None:
    """Standalone/CME boot mismatch matrix, retired self, pre-cluster flags, and DEBUG RELOAD."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        root = Path(td)

        # 1) cluster-enabled yes + --aa-shard-uuid exits BEFORE writing nodes.conf.
        d_pre = root / "pre_cluster"
        rc, _ = run_server_expect_exit(d_pre, deployment_id=1, cluster_enabled=True, shard_uuid=make_test_uuid(1))
        assert rc == 1 and not (d_pre / "nodes.conf").exists(), "aa-shard-uuid wrote nodes.conf before exit!"

        # 2) --aa-proto-version 1/2/3, --aa-allow-v1-compat yes, unknown --aa-hop-slot.
        for bad_args in (
            ["--aa-proto-version", "1"],
            ["--aa-proto-version", "2"],
            ["--aa-proto-version", "3"],
            ["--aa-allow-v1-compat", "yes"],
            ["--aa-hop-slot", "0"],
        ):
            rc_b, _ = run_server_expect_exit(root / f"bad_{'_'.join(bad_args).replace('-', '')}", deployment_id=1, extra_args=bad_args)
            assert rc_b == 1, f"expected rc=1 for {bad_args}, got {rc_b}"

        # 3) Standalone epoch_mode standalone refused under cluster-enabled yes.
        d_st = root / "st"
        ns = ValkeyNode(data_dir=d_st, deployment_id=1)
        try:
            ns.start()
            with ns.client() as cs:
                cs.cmd("SET", "k", "v")
                cs.cmd("SAVE")
                st_sid = cs.aa_info()["aa_shard_id"]
                st_rid = cs.aa_info()["aa_origin_replid"]
                st_ep = int(cs.aa_info()["aa_failover_epoch"])
            st_rdb = (d_st / "dump.rdb").read_bytes()
            st_lin = (d_st / "aa-lineage.conf").read_bytes()
        finally:
            ns.stop(cleanup_dir=False)
        rc_s2c, _ = run_server_expect_exit(d_st, deployment_id=1, cluster_enabled=True)
        assert rc_s2c == 1, "standalone lineage booted under cluster-enabled yes"

        # 4) Self in retired_writers refuses boot.
        tag = fnv1a64(st_rid.encode("ascii"))
        rw_body = []
        for ln in st_lin.decode("utf-8").splitlines(keepends=True):
            if ln.startswith("checksum "):
                continue
            if ln.startswith("retired_writers "):
                rw_body.append(f"retired_writers 1@{st_ep}@{tag:016x}@100@1\n")
            else:
                rw_body.append(ln)
        rwb = "".join(rw_body).encode("utf-8")
        (d_st / "aa-lineage.conf").write_bytes(rwb + f"checksum {crc64_valkey(rwb, 0):016x}\n".encode("ascii"))
        rc_rw, _ = run_server_expect_exit(d_st, deployment_id=1)
        assert rc_rw == 1, "boot allowed self in retired_writers"
        (d_st / "aa-lineage.conf").write_bytes(st_lin)

        # 5) Swapped RDB 236 (deployment_id, shard_id, epoch_mode) refused on boot and DEBUG RELOAD.
        for label, kw in (
            ("rdb_deployment", {"src_deployment_id": 9}),
            ("rdb_shard", {"src_shard_id": make_test_uuid(999)}),
            ("rdb_mode", {"epoch_mode": AA_EPOCH_MODE_CLUSTER}),
        ):
            bad_rdb = patch_rdb_236_v3(st_rdb, **kw)
            (d_st / "dump.rdb").write_bytes(bad_rdb)
            rc_r, _ = run_server_expect_exit(d_st, deployment_id=1)
            assert rc_r == 1, f"expected rc=1 on swapped {label}"
        (d_st / "dump.rdb").write_bytes(st_rdb)
        ns = ValkeyNode(data_dir=d_st, deployment_id=1)
        try:
            ns.start()
            with ns.client() as cs:
                (d_st / "dump.rdb").write_bytes(patch_rdb_236_v3(st_rdb, src_shard_id=make_test_uuid(888)))
                expect_resp_error(
                    lambda: cs.cmd("DEBUG", "RELOAD", "NOSAVE"),
                    "Error trying to load the RDB dump",
                    "DEBUG RELOAD NOSAVE swapped RDB 236",
                )
                assert "Refusing RDB 236 reload with shard_id=" in ns.read_log(), (
                    "missing shard_id refusal log on swapped RDB 236 DEBUG RELOAD NOSAVE"
                )
        finally:
            ns.stop(cleanup_dir=False)

        # 6) CME epoch_mode cluster refused under cluster-enabled no, and swapped nodes.conf shard_id refused.
        d_cm = root / "cm"
        nc = ValkeyNode(data_dir=d_cm, deployment_id=1, cluster_enabled=True)
        try:
            nc.start()
            cm_sid = nc.fetch_shard_id()
            with nc.client() as cc:
                cc.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(cc)
                cc.cmd("SET", "k", "v")
                cc.cmd("SAVE")
        finally:
            nc.stop(cleanup_dir=False)
        rc_c2s, _ = run_server_expect_exit(d_cm, deployment_id=1, cluster_enabled=False)
        assert rc_c2s == 1, "CME lineage booted under cluster-enabled no"
        saved_nc = (d_cm / "nodes.conf").read_text(encoding="utf-8")
        _replace_shard_id_in_nodes_conf(d_cm / "nodes.conf", cm_sid, make_test_cluster_shard_id(777))
        rc_sw, _ = run_server_expect_exit(d_cm, deployment_id=1, cluster_enabled=True)
        assert rc_sw == 1, "CME booted with mismatched nodes.conf shard_id"
        (d_cm / "nodes.conf").write_text(saved_nc, encoding="utf-8")

        # 7) Swapped AOF 0x07 (mismatched shard_id) refused on boot.
        d_aof = root / "aof_swap"
        na = ValkeyNode(
            data_dir=d_aof, deployment_id=1,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--aof-use-rdb-preamble", "yes"],
        )
        try:
            na.start()
            with na.client() as ca:
                ca.cmd("SET", "ak", "1")
                aof_rid = ca.aa_info()["aa_origin_replid"]
        finally:
            na.stop(cleanup_dir=False)
        incr = sorted((d_aof / "appendonlydir").glob("*.incr.aof"))[-1]
        bad_07_hdr = pack_aaframe_hdr_v4(
            AA_OP_ORIGIN_LINEAGE, deployment_id=1, dbid=0, flags=0, hlc=hlc_pack(int(time.time() * 1000), 1),
            shard_id=make_test_uuid(555), failover_epoch=0, origin_offset=0, origin_replid=aof_rid,
        )
        incr.write_bytes(incr.read_bytes() + encode_resp("AAFRAME", bad_07_hdr, "LINEAGE", "0", ""))
        rc_aof, _ = run_server_expect_exit(
            d_aof, deployment_id=1,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--aof-use-rdb-preamble", "yes"],
        )
        assert rc_aof == 1, "swapped AOF 0x07 shard_id booted instead of exiting 1"




def test_persisted_force_fullsync_across_restart() -> None:
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d2 = Path(td) / "n2"
        with ValkeyNode(deployment_id=1) as n1:
            u1 = n1.fetch_shard_id()
            n2 = ValkeyNode(data_dir=d2, deployment_id=2)
            try:
                n2.start()
                u2 = n2.fetch_shard_id()
                with n1.client() as c1, n2.client() as c2:
                    c1.cmd("SET", "boot:k", "hello")
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1) == "OK"
                    wait_until(lambda: c2.cmd_str("GET", "boot:k") == "hello", desc="initial sync")
                    assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2) == "OK"
                    wait_until(lambda: c1.cmd("AA", "EJECT", u2) == "OK", desc="eject peer 2")
                    assert u2 in parse_lineage_conf(n1.lineage_path()).get("fenced_peers", "").split(",")

                # Restart n2 and force a reconnect against fenced peer 1 so n2 hits -AAFENCED.
                n2.stop(cleanup_dir=False)
                n2 = ValkeyNode(data_dir=d2, deployment_id=2)
                n2.start()
                with n1.client() as cr, n2.client() as c2_info:
                    r2 = c2_info.aa_info()["aa_origin_replid"]
                    replconf_aa_handshake(cr, u2, 2)
                    cr.send_raw(encode_resp("PSYNC_AA", u2, r2, "0", "0"))
                    err = cr.read_line().decode("utf-8")
                    assert err.startswith("-AAFENCED"), f"expected -AAFENCED, got {err!r}"

                with n1.client() as c1_seed:
                    c1_seed.cmd("SET", "sync:marker", "loaded_once")
                seen_cmds: list[list[bytes]] = []
                marker_loaded = threading.Event()
                got_incremental_before_fence = threading.Event()

                def fenced_handler(conn, idx: int) -> None:
                    buf = bytearray()
                    while True:
                        argv = read_resp_command_from_sock(conn, buf)
                        cmd = argv[0].decode("ascii", errors="replace").upper()
                        seen_cmds.append(argv)
                        if cmd == "PING":
                            conn.sendall(b"+PONG\r\n")
                        elif cmd == "REPLCONF":
                            if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                                conn.sendall(b"+OK 3\r\n")
                            else:
                                conn.sendall(b"+OK\r\n")
                        elif cmd == "PSYNC_AA":
                            if idx == 1:
                                hdr, rdb = fetch_fullsync_rdb(n1, u2, 2)
                                conn.sendall(f"{hdr}\r\n${len(rdb)}\r\n".encode("ascii") + rdb)
                                marker_loaded.wait(timeout=5.0)
                                return
                            else:
                                if b"?" not in argv:
                                    got_incremental_before_fence.set()
                                conn.sendall(b"-AAFENCED FULLSYNC_AA required\r\n")
                                return
                        else:
                            conn.sendall(b"+OK\r\n")

                with WirePeerServer(fenced_handler) as wp:
                    with n2.client() as c2:
                        assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u1) == "OK"
                        wait_until(
                            lambda: c2.cmd_str("GET", "sync:marker") == "loaded_once",
                            timeout=6.0,
                            desc="sync:marker loaded (proves has_synced_once == 1)",
                        )
                        marker_loaded.set()
                        wait_until(
                            lambda: got_incremental_before_fence.is_set()
                            and n2.lineage_path().exists()
                            and u1
                            in parse_lineage_conf(n2.lineage_path()).get("force_fullsync_peers", "").split(","),
                            timeout=6.0,
                            desc="incremental PSYNC_AA hit -AAFENCED and persisted force_fullsync_peers",
                        )
                n2.stop(cleanup_dir=False)
                seen_cmds.clear()

                post_sync_hold = threading.Event()

                def post_restart_handler(conn, _idx: int) -> None:
                    buf = bytearray()
                    while True:
                        argv = read_resp_command_from_sock(conn, buf)
                        cmd = argv[0].decode("ascii", errors="replace").upper()
                        seen_cmds.append(argv)
                        if cmd == "PING":
                            conn.sendall(b"+PONG\r\n")
                        elif cmd == "REPLCONF":
                            if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                                conn.sendall(b"+OK 3\r\n")
                            else:
                                conn.sendall(b"+OK\r\n")
                        elif cmd == "PSYNC_AA":
                            hdr, rdb = fetch_fullsync_rdb(n1, u2, 2)
                            conn.sendall(f"{hdr}\r\n${len(rdb)}\r\n".encode("ascii") + rdb)
                            post_sync_hold.wait(timeout=5.0)
                            return
                        else:
                            conn.sendall(b"+OK\r\n")

                try:
                    with WirePeerServer(post_restart_handler) as wp_after:
                        n2 = ValkeyNode(data_dir=d2, deployment_id=2)
                        n2.start()
                        conf = parse_lineage_conf(n2.lineage_path())
                        assert u1 in conf.get("force_fullsync_peers", "").split(","), f"lost after restart: {conf}"
                        with n2.client() as c2:
                            ff_before = c2.aa_info().get("force_fullsync_peers", "")
                            assert u1 in ff_before.split(","), (
                                f"AA INFO force_fullsync_peers missing peer {u1} post-restart: {ff_before!r}"
                            )
                            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp_after.port, u1) == "OK"
                            wait_until(
                                lambda: any(
                                    argv[0].upper() == b"PSYNC_AA" and b"?" in argv
                                    for argv in seen_cmds
                                ),
                                timeout=5.0,
                                desc="persisted force_fullsync triggered PSYNC_AA ? after restart",
                            )
                            wait_until(
                                lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                                timeout=6.0,
                                desc="post-restart FULLSYNC_AA reached ONLINE",
                            )
                            wait_until(
                                lambda: c2.aa_info().get("force_fullsync_peers") == "-",
                                timeout=3.0,
                                desc="force_fullsync_peers cleared to '-' after FULLSYNC_AA completion",
                            )
                finally:
                    post_sync_hold.set()
            finally:
                n2.stop(cleanup_dir=False)




def test_t4_ring_orphan_and_split_reconciled() -> None:
    """Multi-hop orphan injection verifies v_repl isolation and AA_FLAG_SPLIT_RECONCILED relay."""
    with (
        ValkeyNode(
            deployment_id=1,
            extra_args=["--aa-origin-backlog-size", "1024", "--aa-max-total-backlog-bytes", "65536"],
        ) as n1,
        ValkeyNode(deployment_id=2) as n2,
    ):
        u1 = n1.fetch_shard_id()
        u3 = make_test_uuid(3)
        u9 = make_test_uuid(9)
        with n1.client() as c1, n2.client() as c2:
            cap, _ = open_authenticated_aa_peer(n1, u3, peer_deployment_id=3)
            try:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1) == "OK"
                wait_until(lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")), desc="n2 online")
                orig_replid1 = c1.aa_info()["aa_origin_replid"]
                now_hlc = hlc_pack(int(time.time() * 1000) + 50, 1)

                # 1) Self-UUID orphan (shard_id=u1, foreign replid="f"*40) must NOT poison v_repl2[u1]
                #    and must re-broadcast with AA_FLAG_SPLIT_RECONCILED.
                orphan_self = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND,
                    deployment_id=1,
                    dbid=0,
                    flags=0,
                    hlc=now_hlc,
                    shard_id=u1,
                    origin_replid="f" * AA_REPLID_SIZE,
                    origin_offset=50,
                )
                with MockAAPeerServer(make_test_uuid(250), peer_deployment_id=250) as inj_self:
                    inj_self.attach(n1)
                    inj_self.send_frame("AAFRAME", orphan_self, "SET", "orp:self", "reconciled")
                    wait_until(lambda: c2.cmd_str("GET", "orp:self") == "reconciled", timeout=5.0, desc="self orphan relayed")
                    assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", inj_self.port) == "OK"
                info1 = c1.aa_info()
                assert int(info1["fork_detected_total"]) >= 1
                assert int(info1["fork_sibling_merged_total"]) >= 1
                assert ("f" * AA_REPLID_SIZE) not in info1.get("v_repl2", ""), (
                    f"self orphan poisoned v_repl2: {info1.get('v_repl2')}"
                )
                assert orig_replid1 in info1.get("v_repl2", "") or info1["aa_origin_replid"] == orig_replid1

                saw_split_self = False
                cap.sock.settimeout(2.0)
                for _ in range(10):
                    reply = cap.read_reply()
                    if isinstance(reply, list) and len(reply) >= 2 and reply[0].upper() == b"AAFRAME":
                        hdr_bytes = reply[1]
                        if len(hdr_bytes) == AA_FRAME_HDR_V4_LEN:
                            h = unpack_aaframe_hdr_v4(hdr_bytes)
                            if h["shard_id"] == u1 and (h["flags"] & AA_FLAG_SPLIT_RECONCILED):
                                saw_split_self = True
                                break
                assert saw_split_self, "relayed self-UUID orphan lacked AA_FLAG_SPLIT_RECONCILED"

                # 2) Foreign orphan (shard u9, deployment=9: establish replid "1"*40 via icr_peer, then conflicting "2"*40 at epoch=0).
                f1 = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND,
                    deployment_id=9,
                    dbid=0,
                    flags=0,
                    hlc=now_hlc + 1,
                    shard_id=u9,
                    origin_replid="1" * AA_REPLID_SIZE,
                    origin_offset=10,
                )
                f2 = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND,
                    deployment_id=9,
                    dbid=0,
                    flags=0,
                    hlc=now_hlc + 2,
                    shard_id=u9,
                    origin_replid="2" * AA_REPLID_SIZE,
                    origin_offset=10,
                )
                with MockAAPeerServer(u9, peer_deployment_id=9, peer_replid="1" * AA_REPLID_SIZE) as p9:
                    p9.attach(n1)
                    p9.send_raw(encode_resp("AAFRAME", f1, "SET", "orp:f1", "a"))
                    p9.send_raw(encode_resp("AAFRAME", f2, "SET", "orp:f2", "b"))
                    wait_until(lambda: c2.cmd_str("GET", "orp:f2") == "b", timeout=5.0, desc="foreign orphan relayed")
                    assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", p9.port) == "OK"
                # Foreign orphan is re-emitted under self shard_id=u1 / server.replid with AA_FLAG_SPLIT_RECONCILED
                # so it never poisons foreign stream u9's canonical backlog.
                saw_split_foreign = False
                for _ in range(10):
                    reply = cap.read_reply()
                    if isinstance(reply, list) and len(reply) >= 2 and reply[0].upper() == b"AAFRAME":
                        hdr_bytes = reply[1]
                        if len(hdr_bytes) == AA_FRAME_HDR_V4_LEN:
                            h = unpack_aaframe_hdr_v4(hdr_bytes)
                            if (
                                h["shard_id"] == u1
                                and h["deployment_id"] == 9
                                and h["origin_replid"] == orig_replid1
                                and (h["flags"] & AA_FLAG_SPLIT_RECONCILED)
                                and b"orp:f2" in reply
                            ):
                                saw_split_foreign = True
                                break
                assert saw_split_foreign, "relayed foreign orphan lacked AA_FLAG_SPLIT_RECONCILED (re-emitted as self)"
            finally:
                cap.close()




def pack_rdb_peer_v3(shard_id: str, deployment_id: int, acked_hlc: int = 0) -> bytes:
    kind, raw = shard_id_to_kind_raw(shard_id)
    out = struct.pack("<B20sHQBBBQ Q".replace(" ", ""), kind, raw, deployment_id, acked_hlc, 1, 0, 0, 0, 0)
    assert len(out) == AA_LINEAGE_RDB_PEER_BYTES
    return out

def pack_rdb_vrepl_v3(
    shard_id: str,
    deployment_id: int,
    replid: str,
    epoch: int = 0,
    offset: int = 0,
    dur: int = 0,
    last_contig_hlc: int = 0,
    last_contig_durable_hlc: int = 0,
) -> bytes:
    kind, raw = shard_id_to_kind_raw(shard_id)
    out = struct.pack(
        "<B20sH40sQQQQQ",
        kind,
        raw,
        deployment_id,
        replid.encode("ascii"),
        epoch,
        offset,
        dur,
        last_contig_hlc,
        last_contig_durable_hlc,
    )
    assert len(out) == AA_LINEAGE_RDB_VREPL_BYTES
    return out

def test_paced_emergency_tombstone_gc() -> None:
    with (
        ValkeyNode(
            deployment_id=1,
            extra_args=[
                "--aa-max-tombstone-bytes", "1",
                "--aa-eject-cooldown-ms", "8000",
                "--aa-emergency-eject-min-silence-ms", "1500",
                "--aa-peer-eject-timeout-ms", "600000",
            ],
        ) as n1,
    ):
        # Register peers 2 and 3 as active_in_quorum via authenticated PSYNC_AA + aa-ack, then stay silent.
        u1 = n1.fetch_shard_id()
        u2 = make_test_uuid(2)
        u3 = make_test_uuid(3)
        with n1.client() as _ic:
            r1 = _ic.aa_info()["aa_origin_replid"]
        r2 = f"{2:040x}"
        r3 = f"{3:040x}"
        now_hlc = hlc_pack(int(time.time() * 1000), 1)
        p2, _ = open_authenticated_aa_peer(n1, u2, peer_deployment_id=2)
        p3, _ = open_authenticated_aa_peer(n1, u3, peer_deployment_id=3)
        try:
            with n1.client() as c1:
                v2_str = ",".join([
                    fmt_ack_v2_entry(u1, 0, r1, 0, now_hlc),
                    fmt_ack_v2_entry(u2, 0, r2, 0, now_hlc),
                    fmt_ack_v2_entry(u3, 0, r3, 0, now_hlc),
                ])
                v3_str = ",".join([
                    fmt_ack_v2_entry(u1, 0, r1, 0, now_hlc + 1),
                    fmt_ack_v2_entry(u2, 0, r2, 0, now_hlc + 1),
                    fmt_ack_v2_entry(u3, 0, r3, 0, now_hlc + 1),
                ])
                p2.send_raw(encode_aa_ack_v2(u2, now_hlc, v2_str, r2, 0))
                p3.send_raw(encode_aa_ack_v2(u3, now_hlc + 1, v3_str, r3, 0))
                wait_until(
                    lambda: f"{u1}=" in c1.aa_info().get("origin_stable_horizon", "")
                    and int(c1.aa_info()["stable_horizon_hlc"]) > 0,
                    timeout=3.0,
                    desc="authenticated peer acks registered",
                )
                c1.cmd("SET", "gc:k1", "v")
                c1.cmd("DEL", "gc:k1")
                assert int(c1.aa_info()["tombstone_mem_bytes"]) >= 1

                # Before min-silence (1500ms), zero peers should be ejected.
                time.sleep(0.4)
                fenced_early = []
                if n1.lineage_path().exists():
                    fenced_early = [
                        x for x in parse_lineage_conf(n1.lineage_path()).get("fenced_peers", "").split(",") if x and x != "-"
                    ]
                assert len(fenced_early) == 0, f"ejected before min silence: {fenced_early}"

                # After min-silence (1500ms) and well within cooldown (8000ms), AT MOST ONE peer is ejected.
                wait_until(
                    lambda: n1.lineage_path().exists()
                    and len(
                        [
                            x
                            for x in parse_lineage_conf(n1.lineage_path()).get("fenced_peers", "").split(",")
                            if x and x != "-"
                        ]
                    )
                    >= 1,
                    timeout=4.0,
                    desc="first emergency ejection",
                )
                time.sleep(0.6)
                fenced_after = [
                    x for x in parse_lineage_conf(n1.lineage_path()).get("fenced_peers", "").split(",") if x and x != "-"
                ]
                assert len(fenced_after) == 1, f"expected <=1 peer ejected within cooldown, got {fenced_after}"
        finally:
            p2.close()
            p3.close()

def test_rejoin_quarantine_dump_and_self_fence_quorum_loss() -> None:
    # Part A: self-fence on quorum loss after silence > tau_eject / 2.
    with ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--aa-self-fence-on-quorum-loss", "yes",
            "--aa-peer-eject-timeout-ms", "1000",
        ],
    ) as n1:
        u1 = n1.fetch_shard_id()
        u2 = make_test_uuid(2)
        p2, _ = open_authenticated_aa_peer(n1, u2, peer_deployment_id=2)
        try:
            with n1.client() as c1:
                r1_q = c1.aa_info()["aa_origin_replid"]
                r2_q = f"{2:040x}"
                now_hlc = hlc_pack(int(time.time() * 1000), 1)
                p2.send_raw(encode_aa_ack_v2(u2, now_hlc, fmt_ack_v2_entry(u1, 0, r1_q, 0, now_hlc), r2_q, 0))
                wait_until(
                    lambda: f"{u1}=" in c1.aa_info().get("origin_stable_horizon", ""),
                    timeout=3.0,
                    desc="peer 2 ack registered",
                )
                assert c1.cmd("SET", "q:before", "ok") == "OK"
                wait_until(
                    lambda: c1.aa_info().get("aa_self_fenced_quorum_loss") == "1",
                    timeout=5.0,
                    desc="self-fence on quorum loss",
                )
                expect_resp_error(lambda: c1.cmd("SET", "q:after", "blocked"), "AAFENCED_ZOMBIE", "self-fenced SET")
                assert c1.cmd("AA", "RESET-LINEAGE", "FORCE") == "OK"
                assert c1.aa_info().get("aa_self_fenced_quorum_loss") == "0"
                assert c1.cmd("SET", "q:after", "ok") == "OK"
        finally:
            p2.close()

    # Part B: pre-wipe quarantine dump created during forced destructive rejoin.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        dump_path = Path(td) / "quarantine.rdb"
        with ValkeyNode(deployment_id=1) as n1:
            u1 = n1.fetch_shard_id()
            u2 = make_test_uuid(2)
            with n1.client() as c1:
                c1.cmd("SET", "src:k", "from_src")
            hdr, rdb_bytes = fetch_fullsync_rdb(n1, u2, 2, peer_replid="c" * 40, peer_epoch=0)
            assert hdr.startswith("+FULLRESYNC_AA")

            def rejoin_handler(conn, idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        if idx == 1:
                            conn.sendall(f"{hdr}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                            return
                        elif b"?" in argv:
                            conn.sendall(f"{hdr}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                            return
                        else:
                            conn.sendall(b"-AAFENCED FULLSYNC_AA required\r\n")
                            return
                    else:
                        conn.sendall(b"+OK\r\n")

            with (
                WirePeerServer(rejoin_handler) as wp,
                ValkeyNode(
                    deployment_id=2,
                    shard_uuid=u2,
                    extra_args=[
                        "--aa-fenced-rejoin-policy", "destructive",
                        "--aa-fenced-rejoin-dump-path", str(dump_path),
                    ],
                ) as n2,
            ):
                with n2.client() as c2:
                    c2.cmd("SET", "local:quarantined", "keep_in_dump")
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u1) == "OK"
                    wait_until(
                        lambda: dump_path.exists() and dump_path.stat().st_size > 0,
                        timeout=6.0,
                        desc="pre-wipe quarantine dump created",
                    )
                res = subprocess.run(
                    [str(VALKEY_CHECK_RDB), str(dump_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert res.returncode == 0, f"quarantine dump failed check-rdb: {res.stdout} {res.stderr}"
                q_dir = Path(td) / "verify_q"
                q_dir.mkdir()
                (q_dir / "dump.rdb").write_bytes(dump_path.read_bytes())
                with ValkeyNode(data_dir=q_dir, aa_enabled=False) as q_node:
                    with q_node.client() as cq:
                        assert cq.cmd_str("GET", "local:quarantined") == "keep_in_dump"

    # Part C: unwritable quarantine dump path fails closed without wiping local data.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        bad_dump = Path(td) / "nonexistent_dir" / "quarantine.rdb"
        with ValkeyNode(deployment_id=1) as n1:
            u1 = n1.fetch_shard_id()
            u2 = make_test_uuid(2)
            with ValkeyNode(deployment_id=1, shard_uuid=u1) as n_empty:
                hdr_empty, rdb_empty = fetch_fullsync_rdb(n_empty, u2, 2, peer_replid="c" * 40, peer_epoch=0)
            with n1.client() as c1:
                c1.cmd("SET", "src:k", "from_src")
            hdr_c, rdb_c = fetch_fullsync_rdb(n1, u2, 2, peer_replid="c" * 40, peer_epoch=0)

            def rejoin_handler_c(conn, idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        if idx == 1:
                            conn.sendall(f"{hdr_empty}\r\n${len(rdb_empty)}\r\n".encode("ascii") + rdb_empty)
                        elif b"?" in argv:
                            conn.sendall(f"{hdr_c}\r\n${len(rdb_c)}\r\n".encode("ascii") + rdb_c)
                        else:
                            conn.sendall(b"-AAFENCED FULLSYNC_AA required\r\n")
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with (
                WirePeerServer(rejoin_handler_c) as wp,
                ValkeyNode(
                    deployment_id=2,
                    shard_uuid=u2,
                    extra_args=[
                        "--aa-fenced-rejoin-policy", "destructive",
                        "--aa-fenced-rejoin-dump-path", str(bad_dump),
                    ],
                ) as n2,
            ):
                with n2.client() as c2:
                    c2.cmd("SET", "local:keep", "must_survive")
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u1) == "OK"
                    wait_until(
                        lambda: any("rejoin-dump-failed" in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                        timeout=6.0,
                        desc="unwritable quarantine dump reported rejoin-dump-failed",
                    )
                    assert c2.cmd_str("GET", "local:keep") == "must_survive"
                    assert c2.cmd("GET", "src:k") is None

def test_vector_gc_3deployment_anti_resurrection() -> None:
    """A/B advance while C lags on shard A -> tombstone NOT purged -> delayed write cannot resurrect."""
    with ValkeyNode(
        deployment_id=1,
        extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
    ) as n1:
        u1 = n1.fetch_shard_id()
        u2 = make_test_uuid(2)
        u3 = make_test_uuid(3)
        pb, _ = open_authenticated_aa_peer(n1, u2, peer_deployment_id=2)
        pc, _ = open_authenticated_aa_peer(n1, u3, peer_deployment_id=3)
        try:
            with n1.client() as c1:
                assert c1.cmd("SET", "gc3:k", "live_v1") == "OK"
                assert c1.cmd("DEL", "gc3:k") == 1
                meta_s = c1.cmd_str("AA", "META", "gc3:k")
                assert meta_s.startswith("tombstone "), f"expected tombstone, got {meta_s!r}"
                t_hlc = int(meta_s.split("hlc=", 1)[1].split(" ", 1)[0])
                lag_hlc = max(1, t_hlc - 100000)
                adv_hlc = t_hlc + 100000

                r1_gc = c1.aa_info()["aa_origin_replid"]
                r2_gc = "2" * AA_REPLID_SIZE
                r3_gc = "3" * AA_REPLID_SIZE
                pb_v = ",".join([
                    fmt_ack_v2_entry(u1, 0, r1_gc, 10, adv_hlc),
                    fmt_ack_v2_entry(u2, 0, r2_gc, 0, adv_hlc),
                    fmt_ack_v2_entry(u3, 0, r3_gc, 0, adv_hlc),
                ])
                pc_v_lag = ",".join([
                    fmt_ack_v2_entry(u1, 0, r1_gc, 0, lag_hlc),
                    fmt_ack_v2_entry(u2, 0, r2_gc, 0, adv_hlc),
                    fmt_ack_v2_entry(u3, 0, r3_gc, 0, adv_hlc),
                ])
                pb.send_raw(encode_aa_ack_v2(u2, adv_hlc, pb_v, r2_gc, 0))
                pc.send_raw(encode_aa_ack_v2(u3, adv_hlc, pc_v_lag, r3_gc, 0))
                time.sleep(0.5)
                info = c1.aa_info()
                osh = dict(item.split("=", 1) for item in info.get("origin_stable_horizon", "").split(",") if "=" in item)
                assert int(osh.get(u1, "0")) <= lag_hlc, f"shard 1 horizon jumped past lagging peer C: {info}"
                assert int(info["tombstone_count"]) >= 1, "tombstone prematurely purged while C lagged on shard 1"
                assert c1.cmd_str("AA", "META", "gc3:k").startswith("tombstone ")

                # Delayed lower-HLC write from C (region 3) must NOT resurrect gc3:k.
                late_hdr = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND,
                    deployment_id=3,
                    dbid=0,
                    flags=0,
                    hlc=t_hlc - 1000,
                    shard_id=u3,
                    origin_replid="3" * AA_REPLID_SIZE,
                    origin_offset=1,
                )
                with MockAAPeerServer(u2, peer_deployment_id=2, peer_replid=r2_gc) as inj:
                    inj.attach(n1)
                    fr0 = int(c1.aa_info()["frames_recv_total"])
                    inj.send_frame("AAFRAME", late_hdr, "SET", "gc3:k", "zombie_resurrect")
                    wait_until(lambda: int(c1.aa_info()["frames_recv_total"]) > fr0, timeout=5.0, desc="late frame processed")
                    assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", inj.port) == "OK"
                assert c1.cmd("GET", "gc3:k") is None, "lagging peer write resurrected tombstoned key"

                pc.send_raw(encode_aa_ack_v2(u3, adv_hlc, pb_v, r3_gc, 0))
                wait_until(
                    lambda: int(c1.aa_info()["tombstone_count"]) == 0,
                    timeout=5.0,
                    desc="vector GC purged tombstone once all peers advanced past t_hlc",
                )
        finally:
            pb.close()
            pc.close()

def test_vector_gc_split_socket_anti_resurrection() -> None:
    """Delayed Socket 2 write cannot resurrect tombstone even after Socket 1 acks T+100000."""
    with ValkeyNode(
        deployment_id=1,
        extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
    ) as node_a, ValkeyNode(
        deployment_id=2,
        extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
    ) as node_b:
        hold_b_to_a = threading.Event()
        release_b_to_a = threading.Event()
        held_chunks: list[bytes] = []
        held_lock = threading.Lock()
        stop_proxy = threading.Event()
        proxy_port = alloc_free_port()

        listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen_sock.bind(("127.0.0.1", proxy_port))
        listen_sock.listen(4)
        listen_sock.settimeout(0.2)

        def forward_a_to_b(src: socket.socket, dst: socket.socket) -> None:
            try:
                while not stop_proxy.is_set():
                    try:
                        data = src.recv(4096)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass

        def forward_b_to_a(src: socket.socket, dst: socket.socket) -> None:
            try:
                while not stop_proxy.is_set():
                    try:
                        data = src.recv(4096)
                    except socket.timeout:
                        if not (hold_b_to_a.is_set() and not release_b_to_a.is_set()):
                            with held_lock:
                                if held_chunks:
                                    for ch in held_chunks:
                                        dst.sendall(ch)
                                    held_chunks.clear()
                        continue
                    if not data:
                        break
                    if hold_b_to_a.is_set() and not release_b_to_a.is_set():
                        with held_lock:
                            held_chunks.append(data)
                        continue
                    with held_lock:
                        if held_chunks:
                            for ch in held_chunks:
                                dst.sendall(ch)
                            held_chunks.clear()
                    dst.sendall(data)
            except OSError:
                pass

        def accept_proxy() -> None:
            while not stop_proxy.is_set():
                try:
                    c_sock, _ = listen_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    u_sock = socket.create_connection(("127.0.0.1", node_b.port), timeout=5.0)
                except OSError:
                    c_sock.close()
                    continue
                c_sock.settimeout(0.1)
                u_sock.settimeout(0.1)
                threading.Thread(target=forward_a_to_b, args=(c_sock, u_sock), daemon=True).start()
                threading.Thread(target=forward_b_to_a, args=(u_sock, c_sock), daemon=True).start()

        proxy_t = threading.Thread(target=accept_proxy, daemon=True)
        proxy_t.start()
        sock1: RespClient | None = None
        try:
            u_a = node_a.fetch_shard_id()
            u_b = node_b.fetch_shard_id()
            with node_a.client() as ca, node_b.client() as cb:
                assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", proxy_port, u_b) == "OK"
                wait_until(
                    lambda: any("state=9 " in s for s in ca.cmd_str("AA", "PEER", "LIST")),
                    timeout=6.0,
                    desc="Socket 2 (A pulling B through proxy) ONLINE",
                )
                b_info = cb.aa_info()
                b_replid = b_info["aa_origin_replid"]
                b_epoch = int(b_info["aa_failover_epoch"])
                sock1, _ = open_authenticated_aa_peer(node_a, u_b, peer_deployment_id=2, replid=b_replid, epoch=b_epoch)

                hold_b_to_a.set()
                time.sleep(0.05)
                assert cb.cmd("SET", "sk", "old") == "OK"
                b_vr2 = parse_v_repl2(cb.aa_info().get("v_repl2", ""))
                off_b = b_vr2[u_b][3] if u_b in b_vr2 else 0
                assert off_b > 0, f"expected B self offset > 0, got {b_vr2!r}"
                time.sleep(0.01)
                assert ca.cmd("SET", "sk", "v1") == "OK"
                assert ca.cmd("DEL", "sk") == 1
                meta_a = ca.cmd_str("AA", "META", "sk")
                assert meta_a.startswith("tombstone "), f"expected tombstone on A, got {meta_a!r}"
                t_hlc = int(meta_a.split("hlc=", 1)[1].split(" ", 1)[0])
                a_info_s = ca.aa_info()
                a_replid_s = a_info_s["aa_origin_replid"]
                a_epoch_s = int(a_info_s["aa_failover_epoch"])
                a_vr2 = parse_v_repl2(a_info_s.get("v_repl2", ""))
                off_a = a_vr2[u_a][3] if u_a in a_vr2 else 0

                adv_hlc = t_hlc + 100000
                sk_v = ",".join([
                    fmt_ack_v2_entry(u_a, a_epoch_s, a_replid_s, off_a, adv_hlc),
                    fmt_ack_v2_entry(u_b, b_epoch, b_replid, off_b, adv_hlc),
                ])
                sock1.send_raw(encode_aa_ack_v2(u_b, adv_hlc, sk_v, b_replid, b_epoch))
                time.sleep(0.4)
                info_held = ca.aa_info()
                osh = dict(item.split("=", 1) for item in info_held.get("origin_stable_horizon", "").split(",") if "=" in item)
                assert u_b in osh and int(osh[u_b]) < t_hlc, (
                    f"stream {u_b} horizon missing or advanced while Socket 2 held (off_b={off_b}): {info_held}"
                )
                assert int(info_held["tombstone_count"]) >= 1, "tombstone purged while Socket 2 held"
                assert ca.cmd_str("AA", "META", "sk").startswith("tombstone ")

                release_b_to_a.set()

                def a_received_off_b() -> bool:
                    vr = parse_v_repl2(ca.aa_info().get("v_repl2", ""))
                    return u_b in vr and vr[u_b][3] >= off_b

                wait_until(a_received_off_b, timeout=6.0, desc=f"A received B offset >= {off_b}")
                assert ca.cmd("GET", "sk") is None, "delayed Socket 2 write resurrected tombstoned key sk!"
                wait_until(
                    lambda: int(ca.aa_info()["tombstone_count"]) == 0,
                    timeout=5.0,
                    desc="tombstone purged once Socket 2 delivered off_b",
                )
        finally:
            release_b_to_a.set()
            stop_proxy.set()
            if sock1 is not None:
                sock1.close()
            try:
                listen_sock.close()
            except OSError:
                pass
            proxy_t.join(timeout=2.0)

def test_vector_gc_3node_idle_origin_liveness() -> None:
    """3 live ValkeyNodes with shard 3 completely idle still echo <u3>=0@hlc and purge tombstones."""
    with (
        ValkeyNode(deployment_id=1, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as n1,
        ValkeyNode(deployment_id=2, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as n2,
        ValkeyNode(deployment_id=3, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as n3,
    ):
        uuids = connect_mesh([n1, n2, n3])
        u3 = uuids[n3]
        with n1.client() as c1, n3.client() as c3:
            assert c1.cmd("SET", "idle:k", "v1") == "OK"
            assert c1.cmd("DEL", "idle:k") == 1
            assert int(c1.aa_info()["tombstone_count"]) >= 1
            c3_vr2 = parse_v_repl2(c3.aa_info().get("v_repl2", ""))
            if u3 in c3_vr2:
                assert c3_vr2[u3][3] == 0, f"expected idle shard 3 offset 0, got {c3_vr2!r}"

            def horizons_ready() -> bool:
                info = c1.aa_info()
                osh = dict(item.split("=", 1) for item in info.get("origin_stable_horizon", "").split(",") if "=" in item)
                return (
                    int(info.get("stable_horizon_hlc", "0")) > 0
                    and int(osh.get(u3, "0")) > 0
                    and int(info.get("tombstone_count", "1")) == 0
                )

            wait_until(
                horizons_ready,
                timeout=8.0,
                desc="3-node idle-origin GC liveness (B echoed 3=0@hlc, stable_horizon_hlc > 0, tombstones drained)",
            )

def test_cross_deployment_duplicate_shard_id_no_zombie_fence() -> None:
    """All cross-region duplicate shard_id surfaces reject with DUPLICATE_SHARD_ID and never zombie-fence."""
    with ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--aa-fenced-rejoin-policy", "destructive"]) as n1:
        with n1.client() as c1:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1)
            sid1 = c1.aa_info()["aa_shard_id"]
            rid1 = c1.aa_info()["aa_origin_replid"]
            assert c1.cmd("SET", make_key_for_slot("dup", 1), "survive") == "OK"

            # 1) REPLCONF both option orders + existing peer region mismatch.
            for args in (
                ("REPLCONF", "aa-proto", "4", "aa-peer", sid1, "region-id", "2"),
                ("REPLCONF", "aa-proto", "4", "region-id", "2", "aa-peer", sid1),
            ):
                with n1.client() as cp:
                    expect_resp_error(lambda a=args: cp.cmd(*a), "DUPLICATE_SHARD_ID", f"REPLCONF {args}")
            assert c1.aa_info()["aa_zombie_write_fenced"] == "0"

            # 2) Registered peer sid_p in region 2 presenting region 3 rejected at REPLCONF before PSYNC_AA/FULLSYNC_AA.
            sid_p = make_test_cluster_shard_id(22)
            p2, _ = open_authenticated_aa_peer(n1, sid_p, peer_deployment_id=2)
            p2.close()
            with n1.client() as cp:
                expect_resp_error(
                    lambda: cp.cmd("REPLCONF", "aa-proto", "4", "aa-peer", sid_p, "region-id", "3"),
                    "DUPLICATE_SHARD_ID",
                    "existing peer region mismatch REPLCONF",
                )

            # 4) Raw AAFRAME v4 carrying self sid1 with deployment_id=2 and epoch 99:
            #    normal client gets -NOPERM; authorized peer closes link without fencing.
            dup_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, deployment_id=2, dbid=0, flags=0,
                hlc=hlc_pack(int(time.time() * 1000) + 10, 1),
                shard_id=sid1, failover_epoch=99, origin_offset=1, origin_replid=rid1,
            )
            with n1.client() as cf:
                expect_resp_error(
                    lambda: cf.cmd("AAFRAME", dup_hdr, "SET", make_key_for_slot("dup", 2), "bad"),
                    "NOPERM",
                    "normal client duplicate AAFRAME rejected",
                )
            with MockAAPeerServer(make_test_cluster_shard_id(252), peer_deployment_id=252) as dup_inj:
                dup_inj.attach(n1)
                dup_inj.send_raw(encode_resp("AAFRAME", dup_hdr, "SET", make_key_for_slot("dup", 2), "bad"))
                dup_inj.wait_closed(timeout=3.0)
                assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", dup_inj.port) == "OK"
            assert c1.cmd("GET", make_key_for_slot("dup", 2)) is None
            assert c1.aa_info()["aa_zombie_write_fenced"] == "0"

            # 5) rdbPeekPreambleAA() destructive FULLSYNC_AA preamble with same sid1, deployment=2, epoch=99.
            before_dup = int(c1.aa_info()["aa_duplicate_shard_id_total"])
            _hdr, real_rdb = fetch_fullsync_rdb(n1, make_test_cluster_shard_id(33), 33)
            bad_pre_rdb = patch_rdb_236_v3(real_rdb, src_deployment_id=2, src_shard_id=sid1, failover_epoch=99)
            peer_wire_id = make_test_cluster_shard_id(44)
            bad_hdr = f"+FULLRESYNC_AA {peer_wire_id} {'4' * 40} 99 0 SYNC 1 {peer_wire_id}:{'4' * 40}:99:0\r\n${len(bad_pre_rdb)}\r\n"

            def serve_bad(conn, _idx: int, hdr_s: str = bad_hdr, payload: bytes = bad_pre_rdb) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        conn.sendall(hdr_s.encode("ascii") + payload)
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with WirePeerServer(serve_bad) as wp:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, peer_wire_id) == "OK"
                wait_until(
                    lambda: int(c1.aa_info()["aa_duplicate_shard_id_total"]) > before_dup,
                    timeout=6.0,
                    desc="preamble DUPLICATE_SHARD_ID detected",
                )
                assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", wp.port) == "OK"
            assert c1.cmd_str("GET", make_key_for_slot("dup", 1)) == "survive"
            assert c1.aa_info()["aa_zombie_write_fenced"] == "0"

            # 6) RDB 236 is_merge peers[] and vrepls[] carrying self sid1 with deployment=2.
            for label, kwargs in (
                ("peers[]", {"extra_peers": [pack_rdb_peer_v3(sid1, 2)]}),
                ("vrepls[]", {"extra_vrepls": [pack_rdb_vrepl_v3(sid1, 2, rid1, 99, 10, 10)]}),
            ):
                b_dup = int(c1.aa_info()["aa_duplicate_shard_id_total"])
                src_id = make_test_cluster_shard_id(55 if label == "peers[]" else 56)
                m_rdb = patch_rdb_236_v3(real_rdb, src_deployment_id=5, src_shard_id=src_id, **kwargs)
                m_hdr = f"+FULLRESYNC_AA {src_id} {'5' * 40} 0 0 SYNC 1 {src_id}:{'5' * 40}:0:0\r\n${len(m_rdb)}\r\n"
                with WirePeerServer(lambda conn, _i, h=m_hdr, r=m_rdb: serve_bad(conn, _i, h, r)) as wp:
                    assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, src_id) == "OK"
                    wait_until(
                        lambda bd=b_dup: int(c1.aa_info()["aa_duplicate_shard_id_total"]) > bd,
                        timeout=6.0,
                        desc=f"is_merge {label} DUPLICATE_SHARD_ID detected",
                    )
                    assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", wp.port) == "OK"
                assert c1.aa_info()["aa_zombie_write_fenced"] == "0"
                assert c1.cmd("SET", make_key_for_slot("dup", 3), "still_ok") == "OK"

            # 7) RDB 236 header src_shard_id colliding with already-known peer sid_p (region 2) at region 3
            #    must be rejected in rdbPeekPreambleAA() before destructive emptyData().
            b_dup_hdr = int(c1.aa_info()["aa_duplicate_shard_id_total"])
            hdr_kp_rdb = patch_rdb_236_v3(real_rdb, src_deployment_id=3, src_shard_id=sid_p, failover_epoch=99)
            hdr_kp_wire = f"+FULLRESYNC_AA {sid_p} {'2' * 40} 99 0 SYNC 1 {sid_p}:{'2' * 40}:99:0\r\n${len(hdr_kp_rdb)}\r\n"
            with WirePeerServer(lambda conn, _i, h=hdr_kp_wire, r=hdr_kp_rdb: serve_bad(conn, _i, h, r)) as wp:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, sid_p) == "OK"
                wait_until(
                    lambda bd=b_dup_hdr: int(c1.aa_info()["aa_duplicate_shard_id_total"]) > bd,
                    timeout=6.0,
                    desc="RDB 236 header src_shard_id known-peer cross-deployment DUPLICATE_SHARD_ID rejected",
                )
                assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", wp.port) == "OK"
            assert c1.cmd_str("GET", make_key_for_slot("dup", 1)) == "survive"
            assert c1.aa_info()["aa_zombie_write_fenced"] == "0"




def _try_retire(c: RespClient, uuid_str: str) -> bool:
    try:
        return c.cmd("AA", "STREAM", "RETIRE", uuid_str) == "OK"
    except RespError as exc:
        if "active" in str(exc).lower():
            return False
        raise

def test_stream_retire_and_gc_no_resurrection() -> None:
    """AA STREAM RETIRE enforces preconditions, returns -AARETIRED, GCs stream past retired_hlc, and resists ack resurrection."""
    with (
        ValkeyNode(deployment_id=1, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s1a,
        ValkeyNode(deployment_id=1, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s1b,
        ValkeyNode(deployment_id=2, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s2,
    ):
        uuids = connect_mesh([s1a, s1b, s2])
        u1a, u1b, u2 = uuids[s1a], uuids[s1b], uuids[s2]
        with s1a.client() as ca, s1b.client() as cb, s2.client() as c2:
            # Preconditions: reject self, unknown, and still-active peer.
            expect_resp_error(lambda: ca.cmd("AA", "STREAM", "RETIRE", u1a), "self", "retire self")
            expect_resp_error(lambda: ca.cmd("AA", "STREAM", "RETIRE", make_test_uuid(888)), "unknown", "retire unknown")
            expect_resp_error(lambda: ca.cmd("AA", "STREAM", "RETIRE", u1b), "active", "retire active link")

            assert cb.cmd("SET", "ret:from1b", "bye") == "OK"
            wait_until(lambda: c2.cmd_str("GET", "ret:from1b") == "bye", timeout=6.0, desc="s1b write replicated")
            assert ca.cmd("SET", "ret:tomb", "v") == "OK"
            assert ca.cmd("DEL", "ret:tomb") == 1

            # Remove links to s1b on both survivors, then retire s1b.
            assert ca.cmd("AA", "PEER", "DEL", "127.0.0.1", s1b.port) == "OK"
            assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", s1b.port) == "OK"
        s1b.stop(cleanup_dir=True)

        with s1a.client() as ca, s2.client() as c2:
            # Wait briefly so outbound socket closes cleanly before AA STREAM RETIRE.
            wait_until(
                lambda: _try_retire(ca, u1b) and _try_retire(c2, u1b),
                timeout=6.0,
                desc="AA STREAM RETIRE succeeded on both survivors",
            )
            assert u1b in parse_lineage_conf(s2.lineage_path()).get("retired_streams", "")

            # Reconnect using retired u1b must return -AARETIRED and close.
            with s2.client() as cr_ret:
                expect_resp_error(
                    lambda: cr_ret.cmd("REPLCONF", "aa-proto", "4", "aa-peer", u1b, "region-id", "1"),
                    "AARETIRED",
                    "retired stream rejected on REPLCONF aa-peer",
                )

            # Delayed AAFRAME from retired u1b while still retired must be dropped.
            late_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=1,
                dbid=0,
                flags=0,
                hlc=hlc_pack(int(time.time() * 1000) + 50, 1),
                shard_id=u1b,
                origin_replid="b" * AA_REPLID_SIZE,
                origin_offset=99,
            )
            # Re-use u1a briefly as MockAAPeerServer so we do not leak a phantom active_in_quorum peer into s2.
            assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", s1a.port) == "OK"
            with MockAAPeerServer(u1a, peer_deployment_id=1) as inj:
                inj.attach(s2)
                fr0 = int(c2.aa_info()["frames_recv_total"])
                inj.send_frame("AAFRAME", late_hdr, "SET", "ret:zombie", "bad")
                wait_until(lambda: int(c2.aa_info()["frames_recv_total"]) > fr0, timeout=5.0, desc="retired frame processed")
                assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", inj.port) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, u1a) == "OK"
            assert c2.cmd("GET", "ret:zombie") is None

            # Tombstones and retired stream descriptor GC cleanly once global_floor_hlc > retired_hlc.
            wait_until(
                lambda: int(s2_info["streams_retired_gc_total"]) >= 1
                and int(s2_info["tombstone_count"]) == 0
                and u1b not in parse_v_repl2(s2_info.get("v_repl2", ""))
                and not any(u1b in line for line in c2.cmd_str("AA", "STREAM", "LIST"))
                if (s2_info := c2.aa_info())
                else False,
                timeout=8.0,
                desc="retired stream s1b GC'd from v_repl2 and AA STREAM LIST",
            )
            assert c2.cmd("GET", "ret:tomb") is None
            wait_until(
                lambda: int(ca.aa_info()["streams_retired_gc_total"]) >= 1
                and int(ca.aa_info()["tombstone_count"]) == 0,
                timeout=8.0,
                desc="s1a also GC'd retired stream s1b",
            )
            # Post-GC stale REPLCONF aa-ack from authenticated peer u1a referencing u1b must NOT resurrect u1b.
            spoof_hlc = hlc_pack(int(time.time() * 1000) + 1000, 1)
            s2_info_r = c2.aa_info()
            s2_replid_r = s2_info_r["aa_origin_replid"]
            s2_epoch_r = int(s2_info_r["aa_failover_epoch"])
            p_1a, _ = open_authenticated_aa_peer(s2, u1a, peer_deployment_id=1)
            try:
                spoof_v = ",".join([
                    fmt_ack_v2_entry(u2, s2_epoch_r, s2_replid_r, 0, spoof_hlc),
                    fmt_ack_v2_entry(u1b, 0, "b" * AA_REPLID_SIZE, 1, spoof_hlc),
                ])
                p_1a.send_raw(encode_aa_ack_v2(u1a, spoof_hlc, spoof_v, f"{1:040x}", 0))
                time.sleep(0.2)
            finally:
                p_1a.close()
            assert u1b not in c2.aa_info().get("origin_stable_horizon", ""), "post-GC aa-ack resurrected u1b in osh"
            assert not any(u1b in line for line in c2.cmd_str("AA", "STREAM", "LIST")), "post-GC aa-ack resurrected u1b"




def test_lineage_conf_fail_closed_and_cluster_reset_epoch() -> None:
    # Part A: CME mode uses `# AA-LINEAGE-V3` with `epoch_mode cluster` (no failover_epoch field),
    # adopts native CLUSTER MYSHARDID, and CLUSTER RESET HARD assigns a new shard_id and epoch 0.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        n1 = ValkeyNode(data_dir=d, deployment_id=1, cluster_enabled=True)
        try:
            n1.start()
            s1 = n1.fetch_shard_id()
            lin_path = n1.lineage_path()
            assert lin_path.exists(), "aa-lineage.conf not created on startup"
            parsed = parse_lineage_conf_v3(lin_path)
            assert parsed["epoch_mode"] == "cluster"
            assert parsed["shard_id"] == s1 and is_valid_cluster_shard_id(s1)
            with n1.client() as c:
                assert c.cmd_str("CLUSTER", "MYSHARDID") == s1
                c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c)
                c.cmd("SET", make_key_for_slot("lin", 1), "v")
                c.cmd("CLUSTER", "BUMPEPOCH")
                assert int(c.aa_info()["aa_failover_epoch"]) >= 1
                c.cmd("SAVE")
                c.cmd("CLUSTER", "FLUSHSLOT", "1")
                c.cmd("CLUSTER", "RESET", "HARD")
                s1_new = c.cmd_str("CLUSTER", "MYSHARDID")
                assert s1_new != s1 and is_valid_cluster_shard_id(s1_new)
                assert c.aa_info()["aa_shard_id"] == s1_new
                assert int(c.aa_info()["aa_failover_epoch"]) == 0
                c.cmd("SAVE")
            saved_lin = lin_path.read_bytes()
        finally:
            n1.stop(cleanup_dir=False)

        # 1) Missing aa-lineage.conf on non-empty CME data dir must refuse boot.
        lin_path.unlink()
        rc_miss, log_miss = run_server_expect_exit(d, deployment_id=1, cluster_enabled=True)
        assert rc_miss == 1, f"expected rc=1 with missing aa-lineage.conf on non-empty data dir, got {rc_miss}: {log_miss}"
        assert "aa-lineage.conf" in log_miss.lower() or "lineage" in log_miss.lower()

        # 2) Corrupt aa-lineage.conf (bad checksum / forbidden failover_epoch in cluster mode) must refuse boot.
        corrupt = saved_lin.replace(b"epoch_mode cluster\n", b"epoch_mode cluster\nfailover_epoch 9\n")
        lin_path.write_bytes(corrupt)
        rc_bad, log_bad = run_server_expect_exit(d, deployment_id=1, cluster_enabled=True)
        assert rc_bad == 1, f"expected rc=1 with corrupt aa-lineage.conf, got {rc_bad}: {log_bad}"

        # 3) Non-merge RDB 236 reload with valid aa-lineage.conf must NOT self-eject shard_id.
        lin_path.write_bytes(saved_lin)
        n1_reload = ValkeyNode(data_dir=d, deployment_id=1, cluster_enabled=True)
        try:
            n1_reload.start()
            with n1_reload.client() as c:
                fenced = parse_lineage_conf(n1_reload.lineage_path()).get("fenced_peers", "").split(",")
                assert s1_new not in fenced, f"non-merge RDB 236 self-ejected shard {s1_new}: {fenced}"
                c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c)
                assert c.cmd("SET", make_key_for_slot("ok", 1), "alive") == "OK"
        finally:
            n1_reload.stop(cleanup_dir=False)

    # Part B: Standalone mode uses `epoch_mode standalone`, persists failover_epoch across restart,
    # and refuses boot on tampered failover_epoch.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        ds = Path(td)
        ns = ValkeyNode(data_dir=ds, deployment_id=1)
        try:
            ns.start()
            with ns.client() as cs:
                cs.cmd("SET", "st:k", "v")
                cs.cmd("SAVE")
                cs.cmd("DEBUG", "RELOAD")
                ep_st = int(cs.aa_info()["aa_failover_epoch"])
                assert ep_st > 0
                cs.cmd("SAVE")
            parsed_st = parse_lineage_conf_v3(ns.lineage_path())
            assert parsed_st["epoch_mode"] == "standalone"
            assert int(parsed_st["failover_epoch"]) == ep_st
            saved_st = ns.lineage_path().read_bytes()
        finally:
            ns.stop(cleanup_dir=False)

        ns = ValkeyNode(data_dir=ds, deployment_id=1)
        try:
            ns.start()
            with ns.client() as cs:
                assert int(cs.aa_info()["aa_failover_epoch"]) == ep_st
        finally:
            ns.stop(cleanup_dir=False)

        ns.lineage_path().write_bytes(saved_st.replace(b"failover_epoch ", b"failover_epoch 9"))
        rc_st, _ = run_server_expect_exit(ds, deployment_id=1)
        assert rc_st == 1, f"expected rc=1 on corrupt standalone failover_epoch, got {rc_st}"

def test_cluster_flushslot_scoped_and_equal_hlc_tiebreak() -> None:
    s1, s2 = 123, 4567
    k1 = make_key_for_slot("fsA", s1)
    k2 = make_key_for_slot("fsB", s2)
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as n1,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as n2,
    ):
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1)
            wait_cluster_ok(c2)
        connect_mesh([n1, n2])
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("SET", k1, "drop_me")
            c1.cmd("SET", k2, "keep_me")
            wait_until(lambda: c2.cmd_str("GET", k1) == "drop_me" and c2.cmd_str("GET", k2) == "keep_me")

            assert c1.cmd("CLUSTER", "FLUSHSLOT", str(s1)) == "OK"
            assert c1.cmd("GET", k1) is None
            assert c1.cmd_str("GET", k2) == "keep_me"
            wait_until(lambda: c2.cmd("GET", k1) is None, timeout=6.0, desc="FLUSHSLOT replicated")
            assert c2.cmd_str("GET", k2) == "keep_me", "FLUSHSLOT wiped unrelated slot on peer"

            # Equal-HLC aaHlcCompare tie-breaking: region 10 < 15 < 20 wins deterministically.
            tie_hlc = hlc_pack(int(time.time() * 1000) + 50, 7)
            k_tie = make_key_for_slot("tie", s1)
            hdr_low = pack_aaframe_hdr_v4(
                AA_OP_DB_EPOCH, deployment_id=10, dbid=0, flags=0, hlc=tie_hlc, shard_id=make_test_uuid(10),
                origin_replid="1" * 40, origin_offset=1,
            )
            hdr_key_mid = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, deployment_id=15, dbid=0, flags=0, hlc=tie_hlc, shard_id=make_test_uuid(15),
                origin_replid="3" * 40, origin_offset=2,
            )
            hdr_high = pack_aaframe_hdr_v4(
                AA_OP_DB_EPOCH, deployment_id=20, dbid=0, flags=0, hlc=tie_hlc, shard_id=make_test_uuid(20),
                origin_replid="2" * 40, origin_offset=1,
            )
            with MockAAPeerServer(make_test_cluster_shard_id(254), peer_deployment_id=254) as inj:
                inj.attach(n1)
                inj.send_frame("AAFRAME", hdr_low, "flushslot", str(s1))
                inj.send_frame("AAFRAME", hdr_key_mid, "SET", k_tie, "mid")
                wait_until(lambda: c1.cmd_str("GET", k_tie) == "mid", timeout=5.0, desc="tie mid applied")
                inj.send_frame("AAFRAME", hdr_high, "flushslot", str(s1))
                wait_until(lambda: c1.cmd("GET", k_tie) is None, timeout=5.0, desc="equal-HLC higher origin flushslot won")




def test_slot_filtered_fullsync_preserves_known_peers() -> None:
    s1, s2 = 100, 9000
    k1 = make_key_for_slot("slotA", s1)
    k2 = make_key_for_slot("slotB", s2)
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as n1,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as n2,
    ):
        u1 = n1.fetch_shard_id()
        u2 = n2.fetch_shard_id()
        u99 = make_test_uuid(99)
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1)
            wait_cluster_ok(c2)
            c1.cmd("SET", k1, "in_100")
            c1.cmd("SET", k2, "in_9000")

            # Invalid RLE bitmap must fail closed.
            with n1.client() as fs_bad:
                replconf_aa_handshake(fs_bad, u2, 2)
                expect_resp_error(
                    lambda: fs_bad.cmd("FULLSYNC_AA", u2, "a" * 40, "0", "SLOTS", "100-50,bad"),
                    "invalid slots",
                    "bad SLOTS RLE",
                )

            # Seed peer 99 in n2's known_peers (fenced) before importing slot-filtered RDB.
            n2_info_99 = c2.aa_info()
            now_hlc = hlc_pack(int(time.time() * 1000), 1)
            p99, _ = open_authenticated_aa_peer(n2, u99, peer_deployment_id=99)
            try:
                p99.send_raw(
                    encode_aa_ack_v2(
                        u99,
                        now_hlc,
                        fmt_ack_v2_entry(u2, int(n2_info_99["aa_failover_epoch"]), n2_info_99["aa_origin_replid"], 0, now_hlc),
                        f"{99:040x}",
                        0,
                    )
                )
                wait_until(
                    lambda: c2.cmd("AA", "EJECT", u99) == "OK",
                    timeout=3.0,
                    desc="peer 99 registered and ejected",
                )
            finally:
                p99.close()
            assert u99 in parse_lineage_conf(n2.lineage_path()).get("fenced_peers", "").split(",")

            # Fetch real slot-100 filtered RDB from n1.
            info1 = c1.aa_info()
            hdr, rdb_bytes = fetch_fullsync_rdb(
                n1, u2, 2, peer_replid=info1["aa_origin_replid"], peer_epoch=int(info1["aa_failover_epoch"]), slots=str(s1)
            )
            assert hdr.startswith("+FULLRESYNC_AA")

            # Verify valkey-check-rdb accepts the filtered RDB.
            with tempfile.NamedTemporaryFile(suffix=".rdb", delete=False) as tf:
                tf.write(rdb_bytes)
                tmp_rdb = Path(tf.name)
            try:
                chk = subprocess.run([str(VALKEY_CHECK_RDB), str(tmp_rdb)], capture_output=True, text=True, check=False)
                assert chk.returncode == 0, f"valkey-check-rdb failed: {chk.stdout} {chk.stderr}"
            finally:
                tmp_rdb.unlink(missing_ok=True)

            # Serve the exact filtered RDB bytes to n2 and verify only slot 100 landed and peer 99 survived.
            def serve_filtered(conn, _idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        conn.sendall(f"{hdr}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with WirePeerServer(serve_filtered) as wp:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u1) == "OK"
                wait_until(lambda: c2.cmd_str("GET", k1) == "in_100", timeout=6.0, desc="slot 100 imported")
                assert c2.cmd("GET", k2) is None, "unrequested slot 9000 leaked into FULLSYNC_AA SLOTS"
                fenced = parse_lineage_conf(n2.lineage_path()).get("fenced_peers", "").split(",")
                assert u99 in fenced, f"slot-filtered FULLSYNC_AA overwrote aa_known_peers: {fenced}"

def test_rdb_merge_preserves_local_durable_offset() -> None:
    with ValkeyNode(deployment_id=1) as n1, ValkeyNode(deployment_id=2) as n2:
        u1 = n1.fetch_shard_id()
        u2 = n2.fetch_shard_id()
        with n1.client() as c1, n2.client() as c2:
            for i in range(5):
                c1.cmd("SET", f"loc:{i}", "val")
            before_info = c1.aa_info()
            before_vr2 = parse_v_repl2(before_info.get("v_repl2", ""))
            before_dur = before_vr2[u1][4] if u1 in before_vr2 else 0
            assert before_dur > 0, f"expected local durable_offset > 0, got {before_info.get('v_repl2')}"

            # Build real RDB from n2 (which has n1 offset = 0 or absent) and merge into n1.
            c2.cmd("SET", "rem:k", "from_n2")
            hdr, rdb_bytes = fetch_fullsync_rdb(
                n2, u1, 1, peer_replid=before_info["aa_origin_replid"], peer_epoch=int(before_info["aa_failover_epoch"])
            )

            def serve_n2(conn, _idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        conn.sendall(f"{hdr}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with WirePeerServer(serve_n2) as wp:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u2) == "OK"
                wait_until(lambda: c1.cmd_str("GET", "rem:k") == "from_n2", timeout=6.0, desc="merge from n2")
            after_vr2 = parse_v_repl2(c1.aa_info().get("v_repl2", ""))
            after_dur = after_vr2[u1][4] if u1 in after_vr2 else 0
            assert after_dur >= before_dur, f"local durable_offset overwritten: {before_dur} -> {after_dur}"

def test_cluster_migrateslots_tail_fence_drain() -> None:
    """Real CLUSTER MIGRATESLOTS with concurrent writes verifying in-band SYNCSLOTS TAIL-FENCE drain."""
    target_slot = 500
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as src,
        ValkeyNode(deployment_id=1, cluster_enabled=True) as dst,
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

            # Seed keys in slot 500 (same hash tag forces all keys into slot 500).
            tag_key = make_key_for_slot("mig", target_slot)
            tag = tag_key[tag_key.find("{") + 1 : tag_key.find("}")]
            for i in range(500):
                cs.cmd("SET", f"mig:init:{i}:{{{tag}}}", f"init:{i}")

            # Reject external client attempting CLUSTER SYNCSLOTS TAIL-FENCE directly.
            expect_resp_error(
                lambda: cd.cmd("CLUSTER", "SYNCSLOTS", "TAIL-FENCE", "1", "0"),
                "slot",
                "direct client SYNCSLOTS TAIL-FENCE rejected",
            )

            assert cs.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", str(target_slot), str(target_slot), "NODE", dst_id) == "OK"
            # Stream concurrent writes into slot 500 while migration executes.
            written_keys: list[str] = []
            for i in range(100):
                k = f"mig:live:{i}:{{{tag}}}"
                try:
                    if cs.cmd("SET", k, f"live:{i}") == "OK":
                        written_keys.append(k)
                except RespError as exc:
                    if "MOVED" in str(exc) or "ASK" in str(exc) or "TRYAGAIN" in str(exc) or "CLUSTERDOWN" in str(exc):
                        break
                    raise

            assert len(written_keys) > 0, "expected at least one concurrent write during CLUSTER MIGRATESLOTS"
            wait_until(
                lambda: any(
                    "success" in str(entry).lower()
                    for entry in (cs.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])
                ),
                timeout=15.0,
                desc="CLUSTER MIGRATESLOTS completed successfully",
            )
            wait_until(
                lambda: any(
                    dst_id in line and "myself" in line and f" {target_slot}" in line
                    for line in cd.cmd_str("CLUSTER", "NODES").splitlines()
                ),
                timeout=5.0,
                desc="dst owns slot 500",
            )
            # Verify all seeded keys AND all ACKed concurrent writes exist intact on dst.
            for i in range(500):
                assert cd.cmd_str("GET", f"mig:init:{i}:{{{tag}}}") == f"init:{i}", f"missing mig:init:{i} on dst"
            for idx, k in enumerate(written_keys):
                assert cd.cmd_str("GET", k) == f"live:{idx}", f"concurrent write {k} lost during TAIL-FENCE drain"

def test_tls_required_and_replconf_pr5447_security() -> None:
    """TLS-required negative test, real TLS handshake test, and PR #5447 REPLCONF aa-* checks."""
    # Part A: TLS required by default (no --aa-allow-insecure-plaintext), symmetric inbound & outbound.
    with (
        ValkeyNode(deployment_id=1, allow_insecure_plaintext=False) as n1,
        ValkeyNode(deployment_id=2, allow_insecure_plaintext=False) as n2,
    ):
        u2_tls = n2.fetch_shard_id()
        with n1.client() as c1:
            expect_resp_error(
                lambda: c1.cmd("REPLCONF", "aa-peer", u2_tls),
                "tls required",
                "default-off plaintext inbound REPLCONF aa-peer rejected",
            )
            def_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=2,
                dbid=0,
                flags=0,
                hlc=hlc_pack(int(time.time() * 1000), 1),
                shard_id=u2_tls,
                origin_replid="2" * AA_REPLID_SIZE,
                origin_offset=1,
            )
            expect_resp_error(
                lambda: c1.cmd("AAFRAME", def_hdr, "SET", "tls:defplain", "bad"),
                "NOPERM",
                "default-off plaintext inbound AAFRAME rejected",
            )
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2_tls) == "OK"
            wait_until(
                lambda: int(c1.aa_info()["aa_peer_tls_failures_total"]) >= 1
                and any("last_error=tls-required" in s for s in c1.cmd_str("AA", "PEER", "LIST")),
                timeout=6.0,
                desc="plaintext peer rejected with tls-required",
            )

    # Part B: Real TLS peer handshake + replication with self-signed certs in temp dir.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_tls_") as td:
        ca_crt, srv_crt, srv_key, ssl_ctx = generate_test_tls_certs(Path(td))
        p1 = alloc_free_port()
        p2 = alloc_free_port()
        tls_args = [
            "--tls-replication", "yes",
            "--tls-ca-cert-file", str(ca_crt),
            "--tls-cert-file", str(srv_crt),
            "--tls-key-file", str(srv_key),
            "--tls-auth-clients", "yes",
        ]
        with (
            ValkeyNode(
                deployment_id=1,
                allow_insecure_plaintext=False,
                tls_port=p1,
                tls_ssl_ctx=ssl_ctx,
                extra_args=["--tls-port", str(p1)] + tls_args,
            ) as t1,
            ValkeyNode(
                deployment_id=2,
                allow_insecure_plaintext=False,
                tls_port=p2,
                tls_ssl_ctx=ssl_ctx,
                extra_args=["--tls-port", str(p2)] + tls_args,
            ) as t2,
        ):
            ut1 = t1.fetch_shard_id()
            ut2 = t2.fetch_shard_id()
            u9_tls = make_test_uuid(9)
            with t1.client() as c1, t2.client() as c2:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", p2, ut2) == "OK"
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", p1, ut1) == "OK"
                wait_until(
                    lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST"))
                    and any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="TLS AA mesh ONLINE",
                )
                c1.cmd("SET", "tls:k", "encrypted_ok")
                wait_until(lambda: c2.cmd_str("GET", "tls:k") == "encrypted_ok", timeout=6.0, desc="TLS replication")
                assert int(c1.aa_info()["aa_peer_tls_failures_total"]) == 0
                assert int(c2.aa_info()["aa_peer_tls_failures_total"]) == 0

                # Inbound plaintext AA commands on dual-port (port + tls-port) must reject with -ERR TLS required.
                with t1.client(use_tls=False) as cp_plain:
                    r1_id = c1.aa_info()["aa_origin_replid"]
                    expect_resp_error(
                        lambda: cp_plain.cmd("REPLCONF", "aa-peer", u9_tls),
                        "tls required",
                        "plaintext REPLCONF aa-peer rejected",
                    )
                    expect_resp_error(
                        lambda: cp_plain.cmd("REPLCONF", "region-id", "9"),
                        "tls required",
                        "plaintext REPLCONF region-id rejected",
                    )
                    expect_resp_error(
                        lambda: cp_plain.cmd("PSYNC_AA", u9_tls, r1_id, "0", "?"),
                        "tls required",
                        "plaintext PSYNC_AA rejected",
                    )
                    expect_resp_error(
                        lambda: cp_plain.cmd("FULLSYNC_AA", u9_tls, r1_id, "0"),
                        "tls required",
                        "plaintext FULLSYNC_AA rejected",
                    )
                    p_hdr = pack_aaframe_hdr_v4(
                        AA_OP_LWW_BLIND,
                        deployment_id=9,
                        dbid=0,
                        flags=0,
                        hlc=hlc_pack(int(time.time() * 1000), 1),
                        shard_id=u9_tls,
                        origin_replid="9" * AA_REPLID_SIZE,
                        origin_offset=1,
                    )
                    expect_resp_error(
                        lambda: cp_plain.cmd("AAFRAME", p_hdr, "SET", "tls:plain", "bad"),
                        "NOPERM",
                        "plaintext AAFRAME rejected",
                    )
                assert c1.cmd("GET", "tls:plain") is None

            # Dual-port cluster node must reject plaintext CLUSTER SYNCSLOTS ESTABLISH (-ERR TLS required).
            p_cl = alloc_free_port()
            cl_tls_args = ["--tls-port", str(p_cl)] + tls_args
            with ValkeyNode(
                deployment_id=1,
                cluster_enabled=True,
                allow_insecure_plaintext=False,
                tls_port=p_cl,
                tls_ssl_ctx=ssl_ctx,
                extra_args=cl_tls_args,
            ) as tcl:
                with tcl.client(use_tls=False) as cp_plain:
                    expect_resp_error(
                        lambda: cp_plain.cmd(
                            "CLUSTER", "SYNCSLOTS", "ESTABLISH",
                            "NAME", "a" * 40, "SLOTSRANGE", "0", "0",
                        ),
                        "tls required",
                        "plaintext CLUSTER SYNCSLOTS ESTABLISH rejected",
                    )

            # Negative mTLS check: peer signed by an untrusted CA must fail TLS handshake.
            untrusted_ca, untrusted_crt, untrusted_key, untrusted_ctx = generate_test_tls_certs(Path(td) / "untrusted")
            p3 = alloc_free_port()
            untrusted_args = [
                "--tls-port", str(p3),
                "--tls-replication", "yes",
                "--tls-ca-cert-file", str(untrusted_ca),
                "--tls-cert-file", str(untrusted_crt),
                "--tls-key-file", str(untrusted_key),
                "--tls-auth-clients", "yes",
            ]
            with ValkeyNode(
                deployment_id=3,
                allow_insecure_plaintext=False,
                tls_port=p3,
                tls_ssl_ctx=untrusted_ctx,
                extra_args=untrusted_args,
            ) as t3_bad:
                ut3 = t3_bad.fetch_shard_id()
                with t1.client() as c1:
                    assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", p3, ut3) == "OK"
                    wait_until(
                        lambda: int(c1.aa_info()["aa_peer_tls_failures_total"]) >= 1
                        and any("127.0.0.1:" + str(p3) in s and "state=9 " not in s for s in c1.cmd_str("AA", "PEER", "LIST")),
                        timeout=6.0,
                        desc="untrusted CA peer rejected by mTLS",
                    )

    # Part C: REPLCONF aa-* negative, auth, unknown-key, and post-handshake checks.
    u2_sec = make_test_uuid(2)
    u99_sec = make_test_uuid(99)
    with ValkeyNode(aa_enabled=False) as off:
        with off.client() as c:
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-proto", "4"), "not enabled", "aa-proto when aa off")
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-peer", u2_sec), "not enabled", "aa-peer when aa off")
            expect_resp_error(lambda: c.cmd("REPLCONF", "region-id", "2"), "not enabled", "region-id when aa off")
            expect_resp_error(lambda: c.cmd("REPLCONF", "hop-slot", "1"), "unrecognized", "hop-slot removed")
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-ack", u2_sec, "1", "none"), "not enabled", "aa-ack when aa off")
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-skew", u2_sec, "1"), "not enabled", "aa-skew when aa off")
            expect_resp_error(
                lambda: c.cmd("REPLCONF", "aa-moved", "1", "127.0.0.1", "6379", "1"),
                "not enabled",
                "aa-moved when aa off",
            )

    with ValkeyNode(deployment_id=1) as n1:
        u1_sec = n1.fetch_shard_id()
        with n1.client() as c:
            # REPLCONF aa-peer alone must NOT grant icr_peer privilege for aa-ack/aa-skew/aa-moved.
            replconf_aa_handshake(c, u2_sec, 2)
            expect_resp_error(
                lambda: c.cmd("REPLCONF", "aa-ack", u2_sec, "100", f"{u1_sec}=0@100"),
                "authenticated aa peer",
                "unauth aa-ack after aa-peer only",
            )
            expect_resp_error(
                lambda: c.cmd("REPLCONF", "aa-skew", u2_sec, "100"),
                "authenticated aa peer",
                "unauth aa-skew after aa-peer only",
            )
            expect_resp_error(
                lambda: c.cmd("REPLCONF", "aa-moved", "1", "127.0.0.1", "6379", "1"),
                "authenticated aa peer",
                "unauth aa-moved after aa-peer only",
            )
            # Validation of pre-sync options.
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-proto", "3"), "unsupported aa-proto", "aa-proto 3 rejected")
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-proto", "99"), "unsupported aa-proto", "bad aa-proto")
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-peer", "not-a-uuid"), "invalid", "bad aa-peer")
            expect_resp_error(
                lambda: c.cmd("REPLCONF", "aa-peer", "00000000-0000-0000-0000-000000000000"),
                "invalid",
                "zero aa-peer uuid",
            )
            expect_resp_error(lambda: c.cmd("REPLCONF", "region-id", "0"), "invalid region-id", "region-id=0")
            expect_resp_error(lambda: c.cmd("REPLCONF", "region-id", "65535"), "invalid region-id", "region-id=65535")
            expect_resp_error(lambda: c.cmd("REPLCONF", "hop-slot", "1"), "unrecognized", "hop-slot removed")
            expect_resp_error(lambda: c.cmd("REPLCONF", "replid", "NOTHEX"), "invalid replid", "uppercase/short replid")
            expect_resp_error(lambda: c.cmd("REPLCONF", "epoch", "-1"), "invalid epoch", "negative epoch")
            expect_resp_error(lambda: c.cmd("REPLCONF", "aa-slots", "90-10"), "invalid aa-slots", "bad aa-slots")

        # Post-handshake checks on authenticated peer socket (unknown key / bad aa-moved / aa-proto post-handshake).
        p_auth, _ = open_authenticated_aa_peer(n1, u2_sec, peer_deployment_id=2)
        try:
            with n1.client() as obs:
                before_info = obs.aa_info()
                before_skew = int(before_info["skew_rejections_total"])
                before_reroute = int(before_info["aa_router_reroutes_total"])
                p_auth.send_raw(encode_resp("REPLCONF", "aa-ack", u2_sec, "100", f"{u1_sec}=0@100", "bogus", "1"))
                p_auth.send_raw(encode_resp("REPLCONF", "aa-moved", "16384", "127.0.0.1", "6379", "1"))
                p_auth.send_raw(encode_resp("REPLCONF", "aa-moved", "1", "bad host", "6379", "1"))
                p_auth.send_raw(encode_resp("REPLCONF", "aa-moved", "1", "127.0.0.1", "0", "1"))
                p_auth.send_raw(encode_resp("REPLCONF", "aa-skew", u99_sec, "123"))  # mismatched uuid
                time.sleep(0.2)
                after_info = obs.aa_info()
                assert int(after_info["aa_proto_version"]) == 4, "post-handshake aa-proto 99 altered aa_proto_version"
                assert int(after_info["skew_rejections_total"]) == before_skew, "mismatched aa-skew accepted"
                assert int(after_info["aa_router_reroutes_total"]) == before_reroute, "invalid aa-moved accepted"
                assert int(after_info["stable_horizon_hlc"]) == 0, "unknown trailing key in aa-ack mutated horizon"
                p_auth.send_raw(encode_resp("REPLCONF", "aa-skew", u2_sec, "12345"))
                p_auth.send_raw(encode_resp("REPLCONF", "aa-moved", "5", "127.0.0.1", "6380", "2"))
                wait_until(
                    lambda: int(obs.aa_info()["skew_rejections_total"]) == before_skew + 1
                    and int(obs.aa_info()["aa_router_reroutes_total"]) == before_reroute + 1,
                    timeout=3.0,
                    desc="valid authenticated aa-skew/aa-moved accepted",
                )
                # Under NEW-S1, post-handshake REPLCONF aa-proto on aa_outbound_peer disconnects without altering aa_proto_version.
                p_auth.send_raw(encode_resp("REPLCONF", "aa-proto", "99"))
                try:
                    p_auth.read_reply()
                    raise AssertionError("expected disconnect on outbound REPLCONF aa-proto 99")
                except (ConnectionError, OSError):
                    pass
                assert int(obs.aa_info()["aa_proto_version"]) == 4
        finally:
            p_auth.close()

def test_pipelined_fullsync_dup_guard_and_wait_replconf_backoff() -> None:
    """Pipelined FULLSYNC_AA ordering, duplicate guard, -ERR boom backoff, and valkey-check-rdb v2 checks."""
    with ValkeyNode(deployment_id=1) as n1:
        u1 = n1.fetch_shard_id()
        u9 = make_test_uuid(9)
        with n1.client() as c1:
            assert c1.cmd("SET", "pipe:seed", "v1") == "OK"
            r1 = c1.aa_info()["aa_origin_replid"]

        # 1) Pipeline REPLCONF + FULLSYNC_AA in ONE send_raw().
        with n1.client(timeout=10.0) as cp:
            payload = encode_resp("REPLCONF", "aa-proto", "4", "aa-peer", u9, "region-id", "9") + encode_resp(
                "FULLSYNC_AA", u9, "9" * 40, "0"
            )
            cp.send_raw(payload)
            first_line = cp.read_line()
            assert first_line == b"+OK", f"expected exact +OK before +FULLRESYNC_AA, got {first_line!r}"
            hdr, rdb_bytes = cp.read_raw_bulk_no_crlf()
            assert hdr.startswith(f"+FULLRESYNC_AA {u1} {r1} "), f"unexpected header: {hdr!r}"
            assert rdb_bytes[:9] == b"VALKEY082", f"expected VALKEY082, got {rdb_bytes[:9]!r}"

            # 2) valkey-check-rdb prints Active-Active RDB version 82 detected & rejects forged skip_len > 64 MiB.
            with tempfile.NamedTemporaryFile(suffix=".rdb", delete=False) as tf:
                tf.write(rdb_bytes)
                good_rdb = Path(tf.name)
            try:
                chk_ok = subprocess.run([str(VALKEY_CHECK_RDB), str(good_rdb)], capture_output=True, text=True, check=False)
                assert chk_ok.returncode == 0, f"valkey-check-rdb failed: {chk_ok.stdout} {chk_ok.stderr}"
                out_ok = chk_ok.stdout + chk_ok.stderr
                assert "Active-Active RDB version 82 detected" in out_ok, f"missing AA RDB version message: {out_ok!r}"
                assert "Future RDB version 82" not in out_ok, f"stale Future message emitted: {out_ok!r}"

                skip_off, skip_len = find_rdb_opcode_236_skip_len_offset(rdb_bytes)
                forged_len = b"\x80" + struct.pack(">I", 65 * 1024 * 1024)
                forged_rdb = rdb_bytes[:skip_off] + forged_len + rdb_bytes[skip_off + skip_len :]
                good_rdb.write_bytes(forged_rdb)
                chk_bad = subprocess.run([str(VALKEY_CHECK_RDB), str(good_rdb)], capture_output=True, text=True, check=False)
                out_bad = chk_bad.stdout + chk_bad.stderr
                assert chk_bad.returncode != 0, f"valkey-check-rdb accepted skip_len > 64 MiB: {out_bad!r}"
                assert "Invalid AA lineage skip length" in out_bad, f"unexpected error for forged skip_len: {out_bad!r}"
            finally:
                good_rdb.unlink(missing_ok=True)

            # 3) Under NEW-S1, duplicate FULLSYNC_AA on online aa_outbound_peer disconnects cleanly
            #    without injecting -TRYAGAIN or +OK mid-stream.
            cp.send_raw(encode_resp("FULLSYNC_AA", u9, "9" * 40, "0"))
            try:
                cp.read_reply()
                raise AssertionError("expected disconnect on duplicate FULLSYNC_AA from online aa_outbound_peer")
            except (ConnectionError, OSError):
                pass
            with n1.client() as c1:
                assert c1.cmd("SET", "pipe:after", "clean") == "OK"

    # 4) WAIT_REPLCONF -ERR boom causes backoff and records last_error.
    conn_times: list[float] = []

    def err_replconf_handler(conn, _idx: int) -> None:
        buf = bytearray()
        while True:
            argv = read_resp_command_from_sock(conn, buf)
            cmd = argv[0].decode("ascii", errors="replace").upper()
            if cmd == "PING":
                conn_times.append(time.monotonic())
                conn.sendall(b"+PONG\r\n")
            elif cmd == "REPLCONF":
                conn.sendall(b"-ERR boom\r\n")
                return
            else:
                conn.sendall(b"+OK\r\n")

    with WirePeerServer(err_replconf_handler) as wp, ValkeyNode(deployment_id=2) as n2:
        with n2.client() as c2:
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, make_test_uuid(1)) == "OK"
            wait_until(
                lambda: any("-ERR boom" in s for s in c2.cmd_str("AA", "PEER", "LIST"))
                and len(conn_times) >= 2,
                timeout=8.0,
                desc="WAIT_REPLCONF -ERR boom recorded last_error and retried with backoff",
            )
            dt = conn_times[1] - conn_times[0]
            assert dt >= 0.08, f"expected backoff >= 80ms after -ERR boom, got {dt * 1000:.1f}ms"

def test_multi_shard_same_deployment_scale_out() -> None:
    """Two shards in region 1 + region 65 share deployment=1 AA META without zombie fencing."""
    with (
        ValkeyNode(deployment_id=1) as s1a,
        ValkeyNode(deployment_id=1) as s1b,
        ValkeyNode(deployment_id=65) as s2,
    ):
        uuids = connect_mesh([s1a, s1b, s2])
        u1a, u1b = uuids[s1a], uuids[s1b]
        assert u1a != u1b
        with s1a.client() as ca, s1b.client() as cb, s2.client() as c2:
            assert ca.cmd("SET", "mr:k1a", "from_1a") == "OK"
            assert cb.cmd("SET", "mr:k1b", "from_1b") == "OK"
            wait_until(
                lambda: c2.cmd_str("GET", "mr:k1a") == "from_1a"
                and c2.cmd_str("GET", "mr:k1b") == "from_1b"
                and cb.cmd_str("GET", "mr:k1a") == "from_1a"
                and ca.cmd_str("GET", "mr:k1b") == "from_1b",
                timeout=8.0,
                desc="multi-shard same-region convergence with overflow region 65",
            )
            assert "deployment=1 " in c2.cmd_str("AA", "META", "mr:k1a")
            assert "deployment=1 " in c2.cmd_str("AA", "META", "mr:k1b")
            vr2 = parse_v_repl2(c2.aa_info().get("v_repl2", ""))
            assert u1a in vr2 and vr2[u1a][0] == 1 and vr2[u1a][3] > 0
            assert u1b in vr2 and vr2[u1b][0] == 1 and vr2[u1b][3] > 0
            assert c2.aa_info()["aa_zombie_write_fenced"] == "0"
            assert ca.aa_info()["aa_zombie_write_fenced"] == "0"
            assert cb.aa_info()["aa_zombie_write_fenced"] == "0"

def test_migrateslots_tail_fence_hlc_bump() -> None:
    """CLUSTER MIGRATESLOTS TAIL-FENCE advances destination HLC strictly past migrated max_hlc."""
    target_slot = 600
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--aa-max-clock-skew-ms", "10000"]) as src,
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=["--aa-max-clock-skew-ms", "10000"]) as dst,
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

            tag_key = make_key_for_slot("mb", target_slot)
            tag = tag_key[tag_key.find("{") + 1 : tag_key.find("}")]
            # Inject a high-HLC key (+3000ms ahead) in slot 600 on src.
            future_hlc = hlc_pack(int(time.time() * 1000) + 3000, 42)
            hi_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=2,
                dbid=0,
                flags=0,
                hlc=future_hlc,
                shard_id=make_test_uuid(200),
                origin_replid="2" * AA_REPLID_SIZE,
                origin_offset=1,
            )
            hi_key = f"mb:hi:{{{tag}}}"
            with MockAAPeerServer(make_test_uuid(200), peer_deployment_id=200) as inj:
                inj.attach(src)
                inj.send_frame("AAFRAME", hi_hdr, "SET", hi_key, "high")
                wait_until(lambda: cs.cmd_str("GET", hi_key) == "high", timeout=5.0, desc="hi_key applied on src")
                assert cs.cmd("AA", "PEER", "DEL", "127.0.0.1", inj.port) == "OK"
            assert cs.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", str(target_slot), str(target_slot), "NODE", dst_id) == "OK"
            wait_until(
                lambda: any(
                    "success" in str(entry).lower()
                    for entry in (cs.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])
                ),
                timeout=15.0,
                desc="CLUSTER MIGRATESLOTS completed",
            )
            wait_until(lambda: cd.cmd_str("GET", hi_key) == "high", timeout=5.0, desc="hi_key on dst")
            post_key = f"mb:post:{{{tag}}}"
            assert cd.cmd("SET", post_key, "after") == "OK"
            post_meta = cd.cmd_str("AA", "META", post_key)
            post_hlc = int(post_meta.split("hlc=", 1)[1].split(" ", 1)[0])
            assert post_hlc > future_hlc, f"dst HLC did not advance past migrated max_hlc: {post_hlc} <= {future_hlc}"

def test_fenced_node_blocks_admin_mutating_cmds() -> None:
    """Zombie-fenced cluster node rejects CLUSTER FLUSHSLOT, CLUSTER SYNCSLOTS ESTABLISH, and non-AOF AAFRAME."""
    with ValkeyNode(deployment_id=1, cluster_enabled=True) as n1:
        with n1.client() as c:
            c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c)
            c.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "yes")
            expect_resp_error(
                lambda: c.cmd("CLUSTER", "FLUSHSLOT", "0"),
                "AAFENCED_ZOMBIE",
                "fenced CLUSTER FLUSHSLOT",
            )
            expect_resp_error(
                lambda: c.cmd("CLUSTER", "SYNCSLOTS", "ESTABLISH", "NAME", "a" * 40, "SLOTSRANGE", "0", "0"),
                "AAFENCED_ZOMBIE",
                "fenced CLUSTER SYNCSLOTS ESTABLISH",
            )
            f_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND,
                deployment_id=2,
                dbid=0,
                flags=0,
                hlc=hlc_pack(int(time.time() * 1000), 1),
                shard_id=make_test_uuid(222),
                origin_replid="2" * AA_REPLID_SIZE,
                origin_offset=1,
            )
            expect_resp_error(
                lambda: c.cmd("AAFRAME", f_hdr, "SET", "zf:k", "bad"),
                "AAFENCED_ZOMBIE",
                "fenced non-AOF AAFRAME from normal client",
            )
            assert c.cmd("PING") == "PONG"
            assert "aa_zombie_write_fenced:" in c.cmd_str("AA", "INFO")
            assert c.cmd_str("CONFIG", "GET", "aa-debug-sim-fenced") == ["aa-debug-sim-fenced", "yes"]

def test_cme_cluster_reset_fenced_blocked_and_unfenced_new_shard() -> None:
    """Zombie fence blocks 9 CLUSTER cmds; unfenced HARD/SOFT + REPLICATE NO ONE rotate once with 0 bogus retired."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d1 = Path(td) / "n1"
        n1 = ValkeyNode(data_dir=d1, deployment_id=1, cluster_enabled=True, extra_args=["--repl-diskless-sync-delay", "0"])
        n2 = ValkeyNode(deployment_id=2, cluster_enabled=True)
        try:
            n1.start()
            n2.start()
            with n1.client() as c1, n2.client() as c2:
                c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c1)
                wait_cluster_ok(c2)
                nid1 = c1.cmd_str("CLUSTER", "MYID")

                # Subtest A: Zombie fence blocks all 8 cluster mutating subcommands.
                c1.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "yes")
                for cmd_args in (
                    ("CLUSTER", "FLUSHSLOT", "0"),
                    ("CLUSTER", "SYNCSLOTS", "ESTABLISH", "NAME", "a" * 40, "SLOTSRANGE", "0", "0"),
                    ("CLUSTER", "RESET", "SOFT"),
                    ("CLUSTER", "RESET", "HARD"),
                    ("CLUSTER", "REPLICATE", nid1),
                    ("CLUSTER", "FAILOVER"),
                    ("CLUSTER", "BUMPEPOCH"),
                    ("CLUSTER", "SET-CONFIG-EPOCH", "5"),
                    ("CLUSTER", "SETSLOT", "0", "NODE", nid1),
                ):
                    expect_resp_error(lambda a=cmd_args: c1.cmd(*a), "AAFENCED_ZOMBIE", f"fenced {' '.join(cmd_args[:2])}")
                c1.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "no")

                # Subtest B: Unfenced primary CLUSTER RESET SOFT preserves epoch, rotates replid once, clears state.
                c1.cmd("CLUSTER", "BUMPEPOCH")
                k_rs5 = make_key_for_slot("rs", 5)
                c1.cmd("SET", k_rs5, "v", "PX", "60000")
                c1.cmd("DEL", k_rs5)
                c1.cmd("DEL", make_key_for_slot("rs", 6))
                c1.cmd("CLUSTER", "FLUSHSLOT", "7")
                assert int(c1.aa_info()["tombstone_count"]) >= 1
                sid0 = c1.aa_info()["aa_shard_id"]
                rid0 = c1.aa_info()["aa_origin_replid"]
                ep0 = int(c1.aa_info()["aa_failover_epoch"])
                assert ep0 >= 1
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, n2.fetch_shard_id()) == "OK"
                wait_until(lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST")), timeout=6.0, desc="peer up")

                assert c1.cmd("CLUSTER", "RESET", "SOFT") == "OK"
                sid1 = c1.aa_info()["aa_shard_id"]
                rid1 = c1.aa_info()["aa_origin_replid"]
                assert sid1 != sid0 and c1.cmd_str("CLUSTER", "MYSHARDID") == sid1
                assert rid1 != rid0
                assert c1.aa_info()["aa_origin_replid2"] == "-", "SOFT reset double-rotated replid"
                assert int(c1.aa_info()["aa_failover_epoch"]) == ep0, "SOFT reset changed epoch"
                lin_soft = parse_lineage_conf_v3(n1.lineage_path())
                assert lin_soft["shard_id"] == sid1
                assert lin_soft["retired_writers_parsed"] == [], f"bogus retired_writers after SOFT: {lin_soft}"
                assert int(c1.aa_info()["tombstone_count"]) == 0
                assert int(c1.aa_info()["ttl_meta_count"]) == 0
                assert c1.cmd_str("AA", "PEER", "LIST") == []

                # Save pre-HARD-reset RDB 236 carrying sid1 to verify post-HARD refusal.
                # Valkey holds cluster_state:fail for cluster_node_timeout (5s) after a reset minority window.
                c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c1, timeout=10.0)
                c1.cmd("SET", make_key_for_slot("pre", 1), "old")
                c1.cmd("SAVE")
                pre_reset_rdb = (d1 / "dump.rdb").read_bytes()

                # Unfenced primary CLUSTER RESET HARD resets epoch to 0, rotates once, clears state.
                c1.cmd("CLUSTER", "BUMPEPOCH")
                k_rh5 = make_key_for_slot("rh", 5)
                c1.cmd("SET", k_rh5, "v", "PX", "60000")
                c1.cmd("DEL", k_rh5)
                c1.cmd("DEL", make_key_for_slot("pre", 1))
                assert int(c1.aa_info()["tombstone_count"]) >= 1
                assert c1.cmd("CLUSTER", "RESET", "HARD") == "OK"
                sid2 = c1.aa_info()["aa_shard_id"]
                rid2 = c1.aa_info()["aa_origin_replid"]
                assert sid2 != sid1 and c1.cmd_str("CLUSTER", "MYSHARDID") == sid2
                assert rid2 != rid1
                assert c1.aa_info()["aa_origin_replid2"] == "-", "HARD reset double-rotated replid"
                assert int(c1.aa_info()["aa_failover_epoch"]) == 0
                lin_hard = parse_lineage_conf_v3(n1.lineage_path())
                assert lin_hard["shard_id"] == sid2 and lin_hard["retired_writers_parsed"] == []
                assert int(c1.aa_info()["tombstone_count"]) == 0
                assert int(c1.aa_info()["ttl_meta_count"]) == 0
                assert c1.cmd_str("AA", "PEER", "LIST") == []

                # Refuse pre-reset RDB 236 on DEBUG RELOAD NOSAVE (rejected inside rdbLoad before lineage mutation).
                (d1 / "dump.rdb").write_bytes(pre_reset_rdb)
                expect_resp_error(
                    lambda: c1.cmd("DEBUG", "RELOAD", "NOSAVE"),
                    "Error trying to load the RDB dump",
                    "pre-reset RDB 236 refused",
                )
                assert "Refusing RDB 236 reload with shard_id=" in n1.read_log(), (
                    "missing shard_id refusal log on pre-reset RDB 236 DEBUG RELOAD NOSAVE"
                )

            # Restart cleanly after HARD reset.
            n1.stop(cleanup_dir=False)
            (d1 / "dump.rdb").unlink(missing_ok=True)
            n1 = ValkeyNode(data_dir=d1, deployment_id=1, cluster_enabled=True)
            n1.start()
            assert n1.fetch_shard_id() == sid2

                # Subtest C: Replica CLUSTER REPLICATE NO ONE rotates shard_id & replid once with 0 bogus retired_writers.
            with n1.client() as c1:
                c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c1, timeout=10.0)
            with ValkeyNode(deployment_id=1, cluster_enabled=True) as rep:
                setup_cme_primary_replica(n1, rep, assign_slots=False)
                with rep.client() as cr:
                    rep_sid_before = cr.aa_info()["aa_shard_id"]
                    rep_rid_before = cr.aa_info()["aa_origin_replid"]
                    assert rep_sid_before == sid2
                    assert cr.cmd("CLUSTER", "REPLICATE", "NO", "ONE") == "OK"
                    rep_sid_after = cr.aa_info()["aa_shard_id"]
                    assert rep_sid_after != rep_sid_before
                    assert cr.cmd_str("CLUSTER", "MYSHARDID") == rep_sid_after
                    assert cr.aa_info()["aa_origin_replid"] != rep_rid_before
                    assert cr.aa_info()["aa_origin_replid2"] == "-", "REPLICATE NO ONE double-rotated replid"
                    assert parse_lineage_conf_v3(rep.lineage_path())["retired_writers_parsed"] == []
        finally:
            n1.stop(cleanup_dir=False)
            n2.stop(cleanup_dir=True)

def test_intra_deployment_multi_primary_shard_id_refusal() -> None:
    """Boot exits on duplicate live primaries, boots with master,fail 0-slot, runtime MEET sets aa_topology_fenced."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d1 = Path(td) / "n1"
        d2 = Path(td) / "n2"
        n1 = ValkeyNode(data_dir=d1, deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "2000"])
        n2 = ValkeyNode(data_dir=d2, deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "2000"])
        try:
            n1.start()
            n2.start()
            with n1.client() as c1, n2.client() as c2:
                c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c1)
                sid1 = c1.cmd_str("CLUSTER", "MYSHARDID")
                sid2 = c2.cmd_str("CLUSTER", "MYSHARDID")
                nid2 = c2.cmd_str("CLUSTER", "MYID")
                p2_port, p2_bus = n2.port, n2.bus_port
                # Create a key with short TTL on n1 before topology fence to verify expiration stays alive.
                k_exp = make_key_for_slot("exp", 5)
                assert c1.cmd("SET", k_exp, "die", "PX", "2000") == "OK"
            n2.stop(cleanup_dir=False)

            # Edit n2's nodes.conf and aa-lineage.conf to share n1's shard_id (valid single-node boot!).
            _replace_shard_id_in_nodes_conf(d2 / "nodes.conf", sid2, sid1)
            lin2_text = (d2 / "aa-lineage.conf").read_text(encoding="utf-8")
            lin2_body = []
            for ln in lin2_text.splitlines(keepends=True):
                if ln.startswith("checksum "):
                    continue
                lin2_body.append(f"shard_id {sid1}\n" if ln.startswith("shard_id ") else ln)
            b2 = "".join(lin2_body).encode("utf-8")
            (d2 / "aa-lineage.conf").write_bytes(b2 + f"checksum {crc64_valkey(b2, 0):016x}\n".encode("ascii"))

            n2 = ValkeyNode(data_dir=d2, port=p2_port, deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "2000"])
            n2.start()

            # Runtime CLUSTER MEET triggers aa_topology_fenced=1 (NOT aa_zombie_write_fenced).
            with n1.client() as c1, n2.client() as c2:
                assert c2.cmd_str("CLUSTER", "MYSHARDID") == sid1
                c1.cmd("CLUSTER", "MEET", "127.0.0.1", str(n2.port), str(n2.bus_port))
                wait_until(
                    lambda: c1.aa_info()["aa_topology_fenced"] == "1",
                    timeout=8.0,
                    desc="runtime CLUSTER MEET set aa_topology_fenced=1",
                )
                assert c1.aa_info()["aa_zombie_write_fenced"] == "0"
                expect_resp_error(lambda: c1.cmd("SET", make_key_for_slot("tf", 1), "x"), "DUPLICATE_SHARD_ID", "topo SET")
                nid1 = c1.cmd_str("CLUSTER", "MYID")
                for blocked_cmd in (
                    ("CLUSTER", "FLUSHSLOT", "0"),
                    ("CLUSTER", "SYNCSLOTS", "ESTABLISH", "NAME", "a" * 40, "SLOTSRANGE", "0", "0"),
                    ("CLUSTER", "FAILOVER"),
                    ("CLUSTER", "BUMPEPOCH"),
                    ("CLUSTER", "SET-CONFIG-EPOCH", "99"),
                    ("CLUSTER", "SETSLOT", "0", "NODE", nid1),
                ):
                    expect_resp_error(
                        lambda bc=blocked_cmd: c1.cmd(*bc),
                        "DUPLICATE_SHARD_ID",
                        f"topo {' '.join(blocked_cmd[:2])}",
                    )
                # Recovery inspection stays open while topology-fenced.
                assert nid2 in c1.cmd_str("CLUSTER", "NODES")
                with n1.client() as cp:
                    expect_resp_error(
                        lambda: cp.cmd("REPLCONF", "aa-proto", "4", "aa-peer", make_test_cluster_shard_id(88), "region-id", "2"),
                        "DUPLICATE_SHARD_ID",
                        "topo REPLCONF",
                    )
                # AA RESET-LINEAGE FORCE must NOT clear aa_topology_fenced.
                assert c1.cmd("AA", "RESET-LINEAGE", "FORCE") == "OK"
                assert c1.aa_info()["aa_topology_fenced"] == "1"
                # Active expiration still runs while topology-fenced.
                wait_until(lambda: c1.cmd("EXISTS", k_exp) == 0, timeout=5.0, desc="expire alive while topology-fenced")

                # Resolving via CLUSTER FORGET auto-clears aa_topology_fenced.
                assert c1.cmd("CLUSTER", "FORGET", nid2) == "OK"
                wait_until(
                    lambda: c1.aa_info()["aa_topology_fenced"] == "0",
                    timeout=6.0,
                    desc="aa_topology_fenced auto-cleared on CLUSTER FORGET",
                )
                assert c1.cmd("SET", make_key_for_slot("tf", 1), "ok") == "OK"
        finally:
            n1.stop(cleanup_dir=False)
            n2.stop(cleanup_dir=False)

        # Boot refusal with duplicate live primaries in nodes.conf.
        nc = (d1 / "nodes.conf").read_text(encoding="utf-8")
        fake_id = "f" * 40
        dup_line = f"{fake_id} 127.0.0.1:6399@16399 master - 0 0 1 connected 9000\n"
        # Copy shard_id syntax from myself line if present.
        for ln in nc.splitlines():
            if "myself" in ln and sid1 in ln:
                dup_line = ln.replace(ln.split()[0], fake_id, 1).replace("myself,", "").replace("myself ", "")
                dup_line = re.sub(r" \d+-\d+", "", dup_line)
                dup_line = re.sub(r" 127\.0\.0\.1:\d+@\d+", " 127.0.0.1:6399@16399", dup_line) + "\n"
                break
        (d1 / "nodes.conf").write_text(dup_line + nc, encoding="utf-8")
        rc_dup, log_dup = run_server_expect_exit(d1, deployment_id=1, cluster_enabled=True)
        assert rc_dup == 1, f"expected rc=1 on duplicate live primaries in nodes.conf, got {rc_dup}: {log_dup[-400:]}"

        # Post-failover `master,fail` 0-slot predecessor boots cleanly.
        fail_line = dup_line.replace("master", "master,fail", 1)
        (d1 / "nodes.conf").write_text(fail_line + nc, encoding="utf-8")
        n1_ok = ValkeyNode(data_dir=d1, deployment_id=1, cluster_enabled=True)
        try:
            n1_ok.start()
            assert n1_ok.client().aa_info()["aa_topology_fenced"] == "0"
        finally:
            n1_ok.stop(cleanup_dir=False)

def test_deployment_mask_1_64_and_overflow_65_plus_offset_invariance() -> None:
    """1..64 seen_mask, 65+ overflow sidecar replay on PSYNC_AA (shared with FULLSYNC_AA), R1 orphan, 65th cap, rejects."""
    # Part A: 4-hop overflow sidecar (67 -> 65 -> 2 -> 3 -> 66 -> 65) + offset invariance.
    with ValkeyNode(deployment_id=2) as n2, ValkeyNode(deployment_id=3) as n3:
        s2 = n2.fetch_shard_id()
        s3 = n3.fetch_shard_id()
        u67 = make_test_uuid(67)
        u65 = make_test_uuid(65)
        u66 = make_test_uuid(66)
        with n2.client() as c2, n3.client() as c3:
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, s2) == "OK"
            wait_until(lambda: any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")), timeout=6.0, desc="n3 online")
            cap66, _ = open_authenticated_aa_peer(n2, u66, peer_deployment_id=66)
            try:
                now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
                hdr_plain = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=67, dbid=0, flags=0, hlc=now_hlc,
                    shard_id=u67, origin_offset=0, origin_replid="6" * AA_REPLID_SIZE,
                )
                canon_len = len(encode_resp("AAFRAME", hdr_plain, "SET", "ov:hop", "ok"))
                hdr_ov = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=67, dbid=0, flags=AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, hlc=now_hlc,
                    shard_id=u67, origin_offset=canon_len, origin_replid="6" * AA_REPLID_SIZE,
                )
                ov_bytes = struct.pack("<H", 65)
                with MockAAPeerServer(u67, peer_deployment_id=67, peer_replid="6" * AA_REPLID_SIZE) as p67:
                    p67.attach(n2)
                    p67.send_raw(encode_resp("AAFRAME", hdr_ov, ov_bytes, "SET", "ov:hop", "ok"))
                    # origin_offset must equal canonical length (overflow excluded!).
                    wait_until(
                        lambda: u67 in parse_v_repl2(c2.aa_info()["v_repl2"])
                        and parse_v_repl2(c2.aa_info()["v_repl2"])[u67][3] == canon_len,
                        timeout=4.0,
                        desc="u67 canonical origin_offset recorded excluding overflow",
                    )
                wait_until(lambda: c3.cmd_str("GET", "ov:hop") == "ok", timeout=6.0, desc="ov:hop reached n3")

                # Live outbound cap66 receives frame with overflow containing 65 & 67 (or self=2 in seen_mask).
                cap66.sock.settimeout(2.0)
                msg = cap66.read_reply()
                assert isinstance(msg, list) and msg[0].upper() == b"AAFRAME"
                mh = unpack_aaframe_hdr_v4(msg[1])
                assert (mh["seen_mask"] & deployment_mask_bit(2)) != 0
                assert (mh["flags"] & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0
                ov_list = struct.unpack(f"<{len(msg[2]) // 2}H", msg[2])
                assert 65 in ov_list, f"intermediate region 65 lost from overflow: {ov_list}"
                assert mh["origin_offset"] == canon_len
            finally:
                cap66.close()

            # PSYNC_AA replay from offset 0: n65 must NOT get ov:hop (sidecar preserved 65), while n66 MUST get it.
            with n2.client() as p65, n2.client() as p66:
                replconf_aa_handshake(p65, u65, 65)
                p65.send_raw(encode_resp("PSYNC_AA", u65, "6" * 40, "0", "1", f"{u67}:{'6' * 40}:0:0"))
                assert p65.read_line().startswith(b"+CONTINUE_AA")
                p65.sock.settimeout(0.5)
                try:
                    got65 = p65.read_reply()
                    raise AssertionError(f"PSYNC_AA sidecar looped ov:hop back to region 65: {got65!r}")
                except (socket.timeout, TimeoutError):
                    pass

                replconf_aa_handshake(p66, u66, 66)
                p66.send_raw(encode_resp("PSYNC_AA", u66, "6" * 40, "0", "1", f"{u67}:{'6' * 40}:0:0"))
                assert p66.read_line().startswith(b"+CONTINUE_AA")
                p66.sock.settimeout(2.0)
                got66 = p66.read_reply()
                assert isinstance(got66, list) and b"ov:hop" in got66

    # Part B: R1 orphan re-emit for R65 sets bit 0 (self=1), NOT bit for R65.
    with ValkeyNode(deployment_id=1) as n1:
        u1 = n1.fetch_shard_id()
        u65 = make_test_uuid(65)
        cap2, _ = open_authenticated_aa_peer(n1, make_test_uuid(2), peer_deployment_id=2)
        try:
            with n1.client() as c1:
                now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
                f1 = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=65, dbid=0, flags=0, hlc=now_hlc,
                    shard_id=u65, origin_replid="1" * AA_REPLID_SIZE, origin_offset=10,
                )
                f2 = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=65, dbid=0, flags=0, hlc=now_hlc + 1,
                    shard_id=u65, origin_replid="2" * AA_REPLID_SIZE, origin_offset=10,
                )
                with MockAAPeerServer(u65, peer_deployment_id=65, peer_replid="1" * AA_REPLID_SIZE) as p65:
                    p65.attach(n1)
                    p65.send_raw(encode_resp("AAFRAME", f1, "SET", "or:a", "1"))
                    p65.send_raw(encode_resp("AAFRAME", f2, "SET", "or:b", "2"))
                    cap2.sock.settimeout(2.0)
                    saw_orphan = False
                    for _ in range(10):
                        r = cap2.read_reply()
                        if isinstance(r, list) and r[0].upper() == b"AAFRAME" and b"or:b" in r:
                            rh = unpack_aaframe_hdr_v4(r[1])
                            assert (rh["flags"] & AA_FLAG_SPLIT_RECONCILED) != 0
                            assert (rh["seen_mask"] & deployment_mask_bit(1)) != 0
                            saw_orphan = True
                            break
                    assert saw_orphan, "R1 orphan re-emit for R65 missing seen_mask bit 0"
        finally:
            cap2.close()

    # Part C: 65th overflow region auto-upgrades to the canonical 8,192-byte bitmap trailer
    # and relays cleanly to both 1..64 and >=65 peers without disconnecting or dropping frames.
    with ValkeyNode(deployment_id=129) as n129:
        cap_low, _ = open_authenticated_aa_peer(n129, make_test_uuid(2), peer_deployment_id=2)
        cap_high, _ = open_authenticated_aa_peer(n129, make_test_uuid(130), peer_deployment_id=130)
        try:
            with n129.client() as c129:
                ov64 = struct.pack(f"<{AA_MAX_DEPLOYMENT_OVERFLOW}H", *range(65, 65 + AA_MAX_DEPLOYMENT_OVERFLOW))
                hdr_cap = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=200, dbid=0, flags=AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
                    hlc=hlc_pack(int(time.time() * 1000) + 10, 1),
                    shard_id=make_test_uuid(200), origin_offset=1, origin_replid="a" * AA_REPLID_SIZE,
                )
                with MockAAPeerServer(make_test_uuid(200), peer_deployment_id=200) as inj:
                    inj.attach(n129)
                    inj.send_frame("AAFRAME", hdr_cap, ov64, "SET", "cap:k", "val")
                    wait_until(lambda: c129.cmd_str("GET", "cap:k") == "val", timeout=5.0, desc="cap:k applied")
                for peer_sock, label in ((cap_low, "1..64 peer"), (cap_high, ">=65 peer")):
                    peer_sock.sock.settimeout(2.0)
                    rargs = peer_sock.read_reply()
                    assert isinstance(rargs, list) and rargs[0] == b"AAFRAME", f"{label}: got {rargs!r}"
                    rh = unpack_aaframe_hdr_v4(rargs[1])
                    assert (rh["flags"] & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0, label
                    bmp = rargs[2]
                    assert len(bmp) == 8192, f"{label}: expected 8192 B bitmap, got {len(bmp)}"
                    assert (bmp[129 >> 3] & (1 << (129 & 7))) != 0, f"{label}: self bit 129 missing"
                    assert (bmp[65 >> 3] & (1 << (65 & 7))) != 0, f"{label}: origin bit 65 missing"
                assert int(c129.aa_info()["aa_overflow_drop_total"]) == 0
                assert c129.cmd_str("GET", "cap:k") == "val"
        finally:
            cap_low.close()
            cap_high.close()

    # Part D: Malformed overflow, non-zero reserved[3], and non-wire overflow rejections.
    with ValkeyNode(deployment_id=1) as n1:
        with n1.client() as c1:
            now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
            res_hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, deployment_id=2, dbid=0, flags=0, hlc=now_hlc,
                shard_id=make_test_uuid(2), origin_replid="a" * 40, origin_offset=1, reserved=b"\x01\x00\x00",
            )
            expect_resp_error(lambda: c1.cmd("AAFRAME", res_hdr, "SET", "r:bad", "1"), "NOPERM", "normal client non-zero reserved[3]")
            with MockAAPeerServer(make_test_uuid(2), peer_deployment_id=2) as inj:
                inj.attach(n1)
                inj.send_frame("AAFRAME", res_hdr, "SET", "r:bad", "1")
                ok_bar = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=2, dbid=0, flags=0, hlc=now_hlc + 5,
                    shard_id=make_test_uuid(2), origin_replid="a" * 40, origin_offset=0,
                )
                inj.send_frame("AAFRAME", ok_bar, "SET", "r:bar", "ok")
                wait_until(lambda: c1.cmd_str("GET", "r:bar") == "ok", timeout=5.0, desc="reserved[3] barrier")
                assert c1.cmd("GET", "r:bad") is None
                assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", inj.port) == "OK"

            for bad_ov in (
                b"",
                b"\x41",
                struct.pack("<65H", *range(65, 130)),
                struct.pack("<H", 64),
                struct.pack("<H", 65535),
                struct.pack("<HH", 65, 65),
            ):
                bh = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=2, dbid=0, flags=AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
                    hlc=now_hlc + 1, shard_id=make_test_uuid(2), origin_replid="a" * 40, origin_offset=1,
                )
                with MockAAPeerServer(make_test_uuid(2), peer_deployment_id=2) as bad_inj:
                    bad_inj.attach(n1)
                    bad_inj.send_raw(encode_resp("AAFRAME", bh, bad_ov, "SET", "ov:bad", "1"))
                    bad_inj.wait_closed(timeout=3.0)
                    assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", bad_inj.port) == "OK"
            assert c1.cmd("GET", "ov:bad") is None

    # Non-wire overflow inside AOF exits 1.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        da = Path(td)
        na = ValkeyNode(data_dir=da, deployment_id=1, extra_args=["--appendonly", "yes", "--aof-use-rdb-preamble", "yes"])
        try:
            na.start()
            with na.client() as ca:
                ca.cmd("SET", "k", "1")
        finally:
            na.stop(cleanup_dir=False)
        incr = sorted((da / "appendonlydir").glob("*.incr.aof"))[-1]
        nw_hdr = pack_aaframe_hdr_v4(
            AA_OP_LWW_BLIND, deployment_id=2, dbid=0, flags=AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
            hlc=hlc_pack(int(time.time() * 1000) + 10, 1),
            shard_id=make_test_uuid(2), origin_replid="a" * 40, origin_offset=1,
        )
        incr.write_bytes(incr.read_bytes() + encode_resp("AAFRAME", nw_hdr, struct.pack("<H", 65), "SET", "nw", "1"))
        rc_nw, _ = run_server_expect_exit(da, deployment_id=1, extra_args=["--appendonly", "yes", "--aof-use-rdb-preamble", "yes"])
        assert rc_nw == 1, "non-wire AA_FLAG_HAS_DEPLOYMENT_OVERFLOW in AOF did not fail closed"



# --- test_aacrdt_replay_non_admin_rejected (edddfdcf7:tests/aa/run_aa_tests.py:L2939-L2978) ---
def test_aacrdt_replay_non_admin_rejected() -> None:
    """AACRDT.REPLAY must reject non-admin ACL users with NOPERM."""
    with ValkeyNode(
        deployment_id=1,
        load_crdt=True,
        extra_args=["--user", "nonadmin", "on", ">nopw", "+@read", "+@write", "-@admin", "~*"],
    ) as n1:
        with n1.client() as c_user:
            assert c_user.cmd("AUTH", "nonadmin", "nopw") == "OK"
            expect_resp_error(
                lambda: c_user.cmd("AACRDT.REPLAY", "1", "5", "100", "2", "k:bad", b"dummy"),
                "NOPERM",
                "non-admin AACRDT.REPLAY",
            )
        with n1.client() as c_admin:
            # Admin passes ACL check (no NOPERM); in AA mode, direct client AACRDT.REPLAY is gated as non-convergent.
            expect_resp_error(
                lambda: c_admin.cmd("AACRDT.REPLAY", "1", "5", "not_a_num", "2", "k:bad", b"dummy"),
                "not convergent",
                "admin AACRDT.REPLAY passes ACL (reaches AA command gate)",
            )
    # With aa-enabled no, confirm admin reaches AACRDT.REPLAY arg validation while non-admin still gets NOPERM.
    with ValkeyNode(
        aa_enabled=False,
        load_crdt=True,
        extra_args=["--user", "nonadmin", "on", ">nopw", "+@read", "+@write", "-@admin", "~*"],
    ) as plain:
        with plain.client() as c_user:
            assert c_user.cmd("AUTH", "nonadmin", "nopw") == "OK"
            expect_resp_error(
                lambda: c_user.cmd("AACRDT.REPLAY", "1", "5", "100", "2", "k:bad", b"dummy"),
                "NOPERM",
                "non-admin AACRDT.REPLAY (aa off)",
            )
        with plain.client() as c_admin:
            expect_resp_error(
                lambda: c_admin.cmd("AACRDT.REPLAY", "1", "5", "not_a_num", "2", "k:bad", b"dummy"),
                "invalid AACRDT.REPLAY args",
                "admin AACRDT.REPLAY passes ACL (aa off)",
            )


# --- test_pncounter_128bit_and_overflow_e2e (edddfdcf7:tests/aa/run_aa_tests.py:L1696-L1793) ---
def test_pncounter_128bit_and_overflow_e2e() -> None:
    # Run ASan + UBSan C unit test suite covering 128-bit codecs, overflow, OR-Set, and Hash.
    res = subprocess.run([str(CRDT_UNIT_TEST)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"crdt_unit_test failed ({res.returncode}):\n{res.stdout}\n{res.stderr}"

    # Live 3-node E2E genuinely exceeding UINT64_MAX (3 * INT64_MAX = 27670116110564327421 > 2^64 - 1)
    # over live AAFRAME, PLUS FULLSYNC_AA/RDB sync to a 4th node and valkey-check-rdb verification.
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
        ValkeyNode(deployment_id=3, load_crdt=True) as n3,
        ValkeyNode(deployment_id=4, load_crdt=True) as n4,
    ):
        i64_max = 9223372036854775807
        expected_u128 = 3 * i64_max
        assert expected_u128 > (1 << 64) - 1, "test value must genuinely exceed UINT64_MAX"
        expected = str(expected_u128)
        with n1.client() as c1, n2.client() as c2, n3.client() as c3:
            c1.cmd("INCRBY", "pn:big", str(i64_max))
            c2.cmd("INCRBY", "pn:big", str(i64_max))
            c3.cmd("INCRBY", "pn:big", str(i64_max))
        connect_mesh([n1, n2, n3])
        with n1.client() as c1, n2.client() as c2, n3.client() as c3, n4.client() as c4:
            wait_until(
                lambda: c1.cmd_str("GET", "pn:big") == expected
                and c2.cmd_str("GET", "pn:big") == expected
                and c3.cmd_str("GET", "pn:big") == expected,
                timeout=6.0,
                desc="3*INT64_MAX (>UINT64_MAX) live AAFRAME convergence",
            )
            # Sync fresh 4th node via FULLSYNC_AA + RDB and confirm exact >2^64 value survives.
            u1_pn = n1.fetch_shard_id()
            assert c4.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1_pn) == "OK"
            wait_until(
                lambda: c4.cmd_str("GET", "pn:big") == expected,
                timeout=6.0,
                desc="3*INT64_MAX FULLSYNC_AA/RDB transfer to n4",
            )
            c1.cmd("SAVE")
            rdb_chk = subprocess.run(
                [str(VALKEY_CHECK_RDB), str(n1.data_dir / "dump.rdb")],
                capture_output=True,
                text=True,
                check=False,
            )
            assert rdb_chk.returncode == 0, f"valkey-check-rdb failed on >2^64 PN RDB: {rdb_chk.stdout} {rdb_chk.stderr}"
            # Local INCRBY replies are bounded to signed 64-bit integer range (INT64_MAX).
            expect_resp_error(lambda: c1.cmd("INCRBY", "pn:big", "100"), "overflow", "INT64 reply cap")
            assert c1.cmd_str("GET", "pn:big") == expected
            # Valid small v2 PN delta via live AAFRAME v3 must reply "OK" and increment past expected.
            ok_delta = struct.pack(
                "<BB16sQHQQ",
                5,  # PN_DELTA_OP_P_INT128
                0,
                (7).to_bytes(16, "little"),
                0,
                0,
                0,
                0,
            )
            ok_hdr = pack_aaframe_hdr_v4(
                AA_OP_CRDT_DELTA,
                deployment_id=8,
                dbid=0,
                flags=1 << 8,
                hlc=hlc_pack(int(time.time() * 1000) + 10, 1),
                shard_id=make_test_uuid(8),
                origin_replid="8" * 40,
                origin_offset=1,
            )
            expected_plus_7 = str(expected_u128 + 7)
            with MockAAPeerServer(make_test_uuid(8), peer_deployment_id=8, peer_replid="8" * 40) as inj:
                inj.attach(n1)
                inj.send_frame("AAFRAME", ok_hdr, "pn:big", ok_delta)
                wait_until(lambda: c1.cmd_str("GET", "pn:big") == expected_plus_7, timeout=5.0, desc="pn:big +7 applied")
                # Inject an overflowing v2 PN delta (INT128_MAX) -> server must fail closed and close peer link.
                over_val = (1 << 127) - 1
                delta = struct.pack(
                    "<BB16sQHQQ",
                    5,  # PN_DELTA_OP_P_INT128
                    0,
                    over_val.to_bytes(16, "little"),
                    0,
                    0,
                    0,
                    0,
                )
                hdr = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA,
                    deployment_id=9,
                    dbid=0,
                    flags=1 << 8,  # crdt_type_id = 1 (PN-Counter)
                    hlc=hlc_pack(int(time.time() * 1000) + 11, 1),
                    shard_id=make_test_uuid(9),
                    origin_replid="9" * 40,
                    origin_offset=1,
                )
                inj.send_frame("AAFRAME", hdr, "pn:big", delta)
                inj.wait_closed(timeout=3.0)
            assert c1.cmd_str("GET", "pn:big") == expected_plus_7, "overflow wrapped or corrupted PN-Counter"

# --- test_sticky_zombie_fence_and_crdt_borrow_gate (edddfdcf7:tests/aa/run_aa_tests.py:L1916-L2048) ---
def test_sticky_zombie_fence_and_crdt_borrow_gate() -> None:
    # Part A: PSYNC_AA with higher self shard_uuid epoch emits raw -AAFENCED_ZOMBIE, sets sticky
    # zombie_fenced persisted across restart, blocks CONFIG SET aa-sim-fenced no, and clears
    # only via AA RESET-LINEAGE FORCE.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        n1 = ValkeyNode(data_dir=d, deployment_id=1, extra_args=["--enable-protected-configs", "yes"])
        try:
            n1.start()
            with n1.client() as c, n1.client() as peer:
                info1 = c.aa_info()
                r1 = info1["aa_origin_replid"]
                u1 = info1["aa_shard_id"]
                # Plaintext self-shard zombie-fence requires aa-peer-user under NEW-S1.
                replconf_aa_handshake(peer, u1, 1)
                expect_resp_error(
                    lambda: peer.cmd("PSYNC_AA", u1, r1, "5", "0"),
                    "NOPERM",
                    "plaintext self-shard PSYNC_AA without aa-peer-user",
                )
                assert c.cmd("CONFIG", "SET", "aa-peer-user", "aap") == "OK"
                assert c.cmd("ACL", "SETUSER", "aap", "on", ">aappass", "+@all") == "OK"
                assert peer.cmd("AUTH", "aap", "aappass") == "OK"
                peer.send_raw(encode_resp("PSYNC_AA", u1, r1, "5", "0"))
                raw_reply = peer.read_line().decode("utf-8")
                assert raw_reply.startswith("-AAFENCED_ZOMBIE "), f"expected raw -AAFENCED_ZOMBIE, got {raw_reply!r}"
                assert not raw_reply.startswith("-ERR "), f"double error prefix: {raw_reply!r}"
                # Cannot clear zombie fence via runtime CONFIG SET aa-debug-sim-fenced no.
                expect_resp_error(
                    lambda: c.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "no"),
                    "zombie-fenced",
                    "clear zombie fence via CONFIG SET",
                )
                expect_resp_error(lambda: c.cmd("SET", "zf:k", "bad"), "AAFENCED_ZOMBIE", "zombie-fenced SET")
                assert "aa_zombie_write_fenced:1" in c.cmd_str("AA", "INFO")
                assert parse_lineage_conf(n1.lineage_path()).get("zombie_fenced") == "1"
        finally:
            n1.stop(cleanup_dir=False)

        # Restart must keep sticky zombie fence intact.
        n1 = ValkeyNode(data_dir=d, deployment_id=1)
        try:
            n1.start()
            with n1.client() as c:
                assert "aa_zombie_write_fenced:1" in c.cmd_str("AA", "INFO")
                expect_resp_error(
                    lambda: c.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "no"),
                    "zombie-fenced",
                    "post-restart clear zombie fence",
                )
                expect_resp_error(lambda: c.cmd("SET", "zf:k2", "bad"), "AAFENCED_ZOMBIE", "post-restart SET")
                assert c.cmd("AA", "RESET-LINEAGE", "FORCE") == "OK"
                assert "aa_zombie_write_fenced:0" in c.cmd_str("AA", "INFO")
                assert c.cmd("SET", "zf:ok", "1") == "OK"
                assert parse_lineage_conf(n1.lineage_path()).get("zombie_fenced") == "0"
        finally:
            n1.stop(cleanup_dir=False)

    # Part B: RDB 236 merge with same shard_uuid and higher failover_epoch sets sticky zombie_fenced.
    with (
        tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td_e,
        ValkeyNode(deployment_id=1) as lo_node,
    ):
        lo_uuid = lo_node.fetch_shard_id()
        de = Path(td_e)
        n_e = ValkeyNode(data_dir=de, deployment_id=1, shard_uuid=lo_uuid)
        try:
            n_e.start()
            with n_e.client() as ce:
                ce.cmd("SAVE")
                ce.cmd("DEBUG", "RELOAD")
                ce.cmd("SAVE")
        finally:
            n_e.stop(cleanup_dir=False)
        n_e = ValkeyNode(data_dir=de, deployment_id=1, shard_uuid=lo_uuid)
        try:
            n_e.start()
            with n_e.client() as ce:
                hi_epoch = int(ce.aa_info()["aa_failover_epoch"])
                hi_replid = ce.aa_info()["aa_origin_replid"]
            hdr_hi, rdb_hi = fetch_fullsync_rdb(n_e, make_test_uuid(9), 9, peer_replid="a" * 40, peer_epoch=0)
        finally:
            n_e.stop(cleanup_dir=False)
        assert hi_epoch > 0, "failed to produce RDB 236 with failover_epoch > 0"

        u9_z = make_test_uuid(9)
        hdr_hi_wire = hdr_hi.replace(f"+FULLRESYNC_AA {lo_uuid} ", f"+FULLRESYNC_AA {u9_z} ", 1)

        def serve_hi_rdb(conn, _idx: int) -> None:
            buf = bytearray()
            while True:
                argv = read_resp_command_from_sock(conn, buf)
                cmd = argv[0].decode("ascii", errors="replace").upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "REPLCONF":
                    if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                        conn.sendall(b"+OK 3\r\n")
                    else:
                        conn.sendall(b"+OK\r\n")
                elif cmd == "PSYNC_AA":
                    conn.sendall(f"{hdr_hi_wire}\r\n${len(rdb_hi)}\r\n".encode("ascii") + rdb_hi)
                    return
                else:
                    conn.sendall(b"+OK\r\n")

        with WirePeerServer(serve_hi_rdb) as wp, lo_node.client() as cl:
            assert cl.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, u9_z) == "OK"
            wait_until(
                lambda: parse_lineage_conf(lo_node.lineage_path()).get("zombie_fenced") == "1",
                timeout=6.0,
                desc=f"RDB 236 merge zombie fence (epoch={hi_epoch}, replid={hi_replid})",
            )
            assert "aa_zombie_write_fenced:1" in cl.cmd_str("AA", "INFO")
            expect_resp_error(
                lambda: cl.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "no"),
                "zombie-fenced",
                "RDB 236 zombie fence blocks CONFIG SET",
            )

    # Part C: CRDT commands also enforce pre-mutation HLC borrow gate cleanly.
    with ValkeyNode(
        deployment_id=1,
        load_crdt=True,
        extra_args=["--aa-max-hlc-borrow-ms", "0", "--aa-max-clock-skew-ms", "5000"],
    ) as n1:
        with n1.client() as c:
            assert c.cmd("INCRBY", "bc", "1") == 1
            ahead = hlc_pack(int(time.time() * 1000) + 2500, 65534)
            hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, deployment_id=2, dbid=0, flags=0, hlc=ahead, shard_id=make_test_uuid(2),
                origin_replid="d" * 40, origin_offset=1,
            )
            with MockAAPeerServer(make_test_uuid(2), peer_deployment_id=2) as inj:
                inj.attach(n1)
                inj.send_frame("AAFRAME", hdr, "SET", "bc:fut", "1")
                wait_until(lambda: c.cmd_str("GET", "bc:fut") == "1", timeout=5.0, desc="bc:fut applied")
            expect_resp_error(lambda: c.cmd("INCRBY", "bc", "5"), "borrow budget", "CRDT INCRBY borrow gate")
            expect_resp_error(lambda: c.cmd("SADD", "bs", "x"), "borrow budget", "CRDT SADD borrow gate")
            expect_resp_error(lambda: c.cmd("HSET", "bh", "f", "v"), "borrow budget", "CRDT HSET borrow gate")
            assert c.cmd_str("GET", "bc") == "1"
            assert c.cmd("SMEMBERS", "bs") == []
            assert c.cmd("HGETALL", "bh") == []


# ============================================================================
# Zero-Freeze, Vector GC, Durability, Migration & Security Tests
# ============================================================================


# --- test_orset_concurrent_srem_vs_del_and_del_deployment (edddfdcf7:tests/aa/run_aa_tests.py:L1796-L1867) ---
def test_orset_concurrent_srem_vs_del_and_del_deployment() -> None:
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
    ):
        connect_mesh([n1, n2])
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("SADD", "os:k", "alpha", "beta")
            wait_until(lambda: sorted(c2.cmd_str("SMEMBERS", "os:k")) == ["alpha", "beta"])
            c1.cmd("SREM", "os:k", "alpha")
            c2.cmd("SADD", "os:k", "alpha", "gamma")
            wait_until(
                lambda: sorted(c1.cmd_str("SMEMBERS", "os:k")) == sorted(c2.cmd_str("SMEMBERS", "os:k"))
                and "gamma" in c1.cmd_str("SMEMBERS", "os:k"),
                timeout=6.0,
                desc="OR-Set add-wins convergence",
            )
            # Equal-HLC tombstone reset (from remote region 3) vs concurrent SADD convergence.
            tie_hlc = hlc_pack(int(time.time() * 1000) + 20, 5)
            tomb_hdr = pack_aaframe_hdr_v4(
                AA_OP_TOMBSTONE, deployment_id=3, dbid=0, flags=0, hlc=tie_hlc, shard_id=make_test_uuid(3),
                origin_replid="3" * 40, origin_offset=10,
            )
            with (
                MockAAPeerServer(make_test_uuid(3), peer_deployment_id=3) as inj1,
                MockAAPeerServer(make_test_uuid(3), peer_deployment_id=3) as inj2,
            ):
                inj1.attach(n1)
                inj2.attach(n2)
                inj1.send_frame("AAFRAME", tomb_hdr, "DEL", "os:k")
                inj2.send_frame("AAFRAME", tomb_hdr, "DEL", "os:k")
                wait_until(
                    lambda: c1.cmd("SMEMBERS", "os:k") == [] and c2.cmd("SMEMBERS", "os:k") == [],
                    timeout=5.0,
                    desc="OR-Set tombstone reset",
                )
                # Re-add after reset and verify clean convergence.
                c1.cmd("SADD", "os:k", "reborn")
                wait_until(lambda: c2.cmd_str("SMEMBERS", "os:k") == ["reborn"], timeout=6.0, desc="post-DEL re-add")

                # Out-of-order ORSET_DELTA_REM_V2 (opcode 4) arriving before matching ADD_V2 (opcode 3)
                # must preserve (dot_hlc, dot_deployment, dot_epoch, dot_replid_tag) and prevent resurrection.
                dot_hlc = hlc_pack(int(time.time() * 1000) + 40, 2)
                dot_orig = 5
                dot_epoch = 7
                dot_replid = "5" * AA_REPLID_SIZE
                dot_tag = fnv1a64(dot_replid.encode("ascii"))
                mem = b"late_m"
                rem_delta = (
                    struct.pack("<BQH", 4, 0, 0)
                    + uleb128(1)
                    + len_bytes(mem)
                    + uleb128(1)
                    + struct.pack("<QHQQ", dot_hlc, dot_orig, dot_epoch, dot_tag)
                )
                add_delta = struct.pack("<BQH", 3, 0, 0) + uleb128(1) + len_bytes(mem)
                rem_hdr = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA,
                    deployment_id=dot_orig,
                    dbid=0,
                    flags=2 << 8,  # CRDT_TYPE_ORSET
                    hlc=dot_hlc + 1,
                    shard_id=make_test_uuid(dot_orig),
                    failover_epoch=dot_epoch,
                    origin_offset=100,
                    origin_replid=dot_replid,
                )
                add_hdr = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA,
                    deployment_id=dot_orig,
                    dbid=0,
                    flags=2 << 8,  # CRDT_TYPE_ORSET
                    hlc=dot_hlc,
                    shard_id=make_test_uuid(dot_orig),
                    failover_epoch=dot_epoch,
                    origin_offset=99,
                    origin_replid=dot_replid,
                )
                fr0 = int(c1.aa_info()["frames_recv_total"])
                inj1.send_frame("AAFRAME", rem_hdr, "os:ooo", rem_delta)
                inj1.send_frame("AAFRAME", add_hdr, "os:ooo", add_delta)
                wait_until(lambda: int(c1.aa_info()["frames_recv_total"]) >= fr0 + 2, timeout=5.0, desc="os:ooo frames applied")
                assert "late_m" not in c1.cmd_str("SMEMBERS", "os:ooo"), "out-of-order REM_V2 resurrected member"


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def test_hash_equal_hlc_reset_tiebreak_and_hsetex() -> None:
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
    ):
        connect_mesh([n1, n2])
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("HSET", "hs:k", "f1", "v1")
            c1.cmd("HINCRBY", "hs:k", "cnt", "5")
            c2.cmd("HINCRBY", "hs:k", "cnt", "7")
            c1.cmd("HSETEX", "hs:k", "EX", "60", "FIELDS", "1", "tf", "tv")
            wait_until(
                lambda: c1.cmd_str("HGET", "hs:k", "cnt") == "12"
                and c2.cmd_str("HGET", "hs:k", "cnt") == "12"
                and c2.cmd_str("HGET", "hs:k", "tf") == "tv"
                and c2.cmd("HTTL", "hs:k", "FIELDS", "1", "tf")[0] > 0,
                timeout=6.0,
                desc="Hash HINCRBY + HSETEX convergence",
            )

            # Equal-HLC reset tie-break across remote regions 3 < 4 regardless of arrival order.
            tie_hlc = hlc_pack(int(time.time() * 1000) + 50, 3)
            tomb_o3 = pack_aaframe_hdr_v4(
                AA_OP_TOMBSTONE, deployment_id=3, dbid=0, flags=0, hlc=tie_hlc, shard_id=make_test_uuid(3),
                origin_replid="3" * 40, origin_offset=20,
            )
            tomb_o4 = pack_aaframe_hdr_v4(
                AA_OP_TOMBSTONE, deployment_id=4, dbid=0, flags=0, hlc=tie_hlc, shard_id=make_test_uuid(4),
                origin_replid="4" * 40, origin_offset=20,
            )
            with (
                MockAAPeerServer(make_test_uuid(255), peer_deployment_id=255) as inj1,
                MockAAPeerServer(make_test_uuid(256), peer_deployment_id=256) as inj2,
            ):
                inj1.attach(n1)
                inj2.attach(n2)
                fr1 = int(c1.aa_info()["frames_recv_total"])
                fr2 = int(c2.aa_info()["frames_recv_total"])
                inj1.send_frame("AAFRAME", tomb_o4, "DEL", "hs:k")
                inj1.send_frame("AAFRAME", tomb_o3, "DEL", "hs:k")
                inj2.send_frame("AAFRAME", tomb_o3, "DEL", "hs:k")
                inj2.send_frame("AAFRAME", tomb_o4, "DEL", "hs:k")
                wait_until(
                    lambda: int(c1.aa_info()["frames_recv_total"]) >= fr1 + 2
                    and int(c2.aa_info()["frames_recv_total"]) >= fr2 + 2,
                    timeout=5.0,
                    desc="hs:k equal-HLC tombstones applied",
                )
            assert c1.cmd("HGETALL", "hs:k") == []
            assert c2.cmd("HGETALL", "hs:k") == []
            m1 = c1.cmd_str("AA", "META", "hs:k")
            m2 = c2.cmd_str("AA", "META", "hs:k")
            assert (m1.startswith("live ") or m1.startswith("tombstone ")) and "deployment=4" in m1, (
                f"expected winning deployment=4 on n1, got {m1!r}"
            )
            assert (m2.startswith("live ") or m2.startswith("tombstone ")) and "deployment=4" in m2, (
                f"expected winning deployment=4 on n2, got {m2!r}"
            )

def test_hincrbyfloat_nan_rollback() -> None:
    """HINCRBYFLOAT nan/inf must roll back atomically without leaving keys, wiping HF_STR, or resurrecting tombstones."""
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1:
        with n1.client() as c:
            # 1) Missing key stays absent.
            expect_resp_error(lambda: c.cmd("HINCRBYFLOAT", "hf:miss", "f", "nan"), "not a valid float", "missing key nan")
            assert c.cmd("EXISTS", "hf:miss") == 0

            # 2) Existing HF_STR field value untouched.
            assert c.cmd("HSET", "hf:str", "f", "12.5") == 1
            expect_resp_error(lambda: c.cmd("HINCRBYFLOAT", "hf:str", "f", "nan"), "not a valid float", "HF_STR nan")
            assert c.cmd_str("HGET", "hf:str", "f") == "12.5"
            expect_resp_error(lambda: c.cmd("HINCRBYFLOAT", "hf:str", "f", "inf"), "not a valid float", "HF_STR inf")
            assert c.cmd_str("HGET", "hf:str", "f") == "12.5"

            # 3) Field with HSETEX TTL preserves both value and TTL after failed nan increment.
            assert c.cmd("HSETEX", "hf:ttl", "EX", "60", "FIELDS", "1", "f", "3.25") == 1
            expect_resp_error(lambda: c.cmd("HINCRBYFLOAT", "hf:ttl", "f", "nan"), "not a valid float", "TTL field nan")
            assert c.cmd_str("HGET", "hf:ttl", "f") == "3.25"
            assert c.cmd("HTTL", "hf:ttl", "FIELDS", "1", "f")[0] > 10

            # 4) Tombstoned field stays deleted (not resurrected) after failed nan increment.
            assert c.cmd("HSET", "hf:tomb", "f", "7.0") == 1
            assert c.cmd("HDEL", "hf:tomb", "f") == 1
            expect_resp_error(lambda: c.cmd("HINCRBYFLOAT", "hf:tomb", "f", "nan"), "not a valid float", "tomb field nan")
            assert c.cmd("HGET", "hf:tomb", "f") is None
            assert c.cmd("HLEN", "hf:tomb") == 0

def test_hash_pn_base_and_archive() -> None:
    """HSET base '42' + HINCRBY 5 converges to 47 on both nodes, and Hash OP_ARCHIVE preserves AA META hlc."""
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
    ):
        connect_mesh([n1, n2])
        with n1.client() as c1, n2.client() as c2:
            assert c1.cmd("HSET", "hpn:k", "f", "42") == 1
            wait_until(lambda: c2.cmd_str("HGET", "hpn:k", "f") == "42", timeout=6.0, desc="HSET 42 replicated")
            assert c1.cmd("HINCRBY", "hpn:k", "f", "5") == 47
            wait_until(lambda: c2.cmd_str("HGET", "hpn:k", "f") == "47", timeout=6.0, desc="HINCRBY 5 kept base 42")
            assert c1.cmd_str("HGET", "hpn:k", "f") == "47"

            # Hash-wrapped 78 B OP_ARCHIVE with high fold_hlc must NOT advance whole-key aaKeyMeta.hlc.
            meta_before = c2.cmd_str("AA", "META", "hpn:k")
            hlc_before = int(meta_before.split("hlc=", 1)[1].split(" ", 1)[0])
            fold_hlc = hlc_before + hlc_pack(500, 1)
            arch_inner = struct.pack(
                "<BQHHQQ16s16sQQB",
                PN_DELTA_OP_ARCHIVE,
                0,
                0,
                9,
                0,
                0xCAFEBABE12345678,
                (0).to_bytes(16, "little"),
                (0).to_bytes(16, "little"),
                hlc_before,
                fold_hlc,
                0,
            )
            assert len(arch_inner) == PN_DELTA_ARCHIVE_BYTES
            h_payload = (
                bytes([0x13])
                + struct.pack("<QH", 0, 0)
                + _encode_uleb128(1)
                + b"f"
                + _encode_uleb128(len(arch_inner))
                + arch_inner
            )
            h_hdr = pack_aaframe_hdr_v4(
                AA_OP_CRDT_DELTA,
                deployment_id=1,
                dbid=0,
                flags=(3 << AA_FLAG_CRDT_TYPE_SHIFT),
                hlc=fold_hlc,
                shard_id=n1.fetch_shard_id(),
                origin_replid=c1.aa_info()["aa_origin_replid"],
                origin_offset=99999,
            )
            with MockAAPeerServer(make_test_uuid(257), peer_deployment_id=257) as inj:
                inj.attach(n2)
                fr0 = int(c2.aa_info()["frames_recv_total"])
                inj.send_frame("AAFRAME", h_hdr, "hpn:k", h_payload)
                wait_until(lambda: int(c2.aa_info()["frames_recv_total"]) > fr0, timeout=5.0, desc="hash OP_ARCHIVE applied")
            meta_after = c2.cmd_str("AA", "META", "hpn:k")
            hlc_after = int(meta_after.split("hlc=", 1)[1].split(" ", 1)[0])
            assert hlc_after == hlc_before, f"Hash OP_ARCHIVE bumped whole-key hlc: {hlc_before} -> {hlc_after}"
            assert c2.cmd_str("HGET", "hpn:k", "f") == "47"


def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("truncated ULEB128")

def test_crdt_common_aof_rewrite_db1_15_and_meta() -> None:
    """Exercise crdtCommonAofRewrite() on DB 1, 7, 15 via aa-enabled no + aof-use-rdb-preamble no."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        # Seed DB 1, 7, 15 CRDT keys while aa-enabled yes so AA META is stamped, then SAVE dump.rdb.
        n1 = ValkeyNode(data_dir=d, deployment_id=1, load_crdt=True)
        try:
            n1.start()
            with n1.client() as c:
                assert c.cmd("SELECT", "1") == "OK"
                assert c.cmd("INCRBY", "db1:pn", "42") == 42
                meta_db1 = c.cmd_str("AA", "META", "db1:pn")
                assert c.cmd("SELECT", "7") == "OK"
                assert c.cmd("SADD", "db7:os", "m1", "m2") == 2
                meta_db7 = c.cmd_str("AA", "META", "db7:os")
                assert c.cmd("SELECT", "15") == "OK"
                assert c.cmd("HSET", "db15:hs", "f1", "v1") == 1
                meta_db15 = c.cmd_str("AA", "META", "db15:hs")
                assert c.cmd("SELECT", "0") == "OK"
                assert c.cmd("SAVE") == "OK"
        finally:
            n1.stop(cleanup_dir=False)

        # Restart with aa-enabled no + appendonly no first so Valkey loads dump.rdb (DB 1/7/15 populated),
        # then disable RDB preamble and enable AOF + BGREWRITEAOF so crdtCommonAofRewrite() executes (NOT rdbSaveRio()).
        n_off = ValkeyNode(
            data_dir=d,
            aa_enabled=False,
            load_crdt=True,
            extra_args=["--appendonly", "no", "--aof-use-rdb-preamble", "no"],
        )
        try:
            n_off.start()
            with n_off.client() as c:
                assert c.cmd("SELECT", "1") == "OK"
                assert c.cmd_str("GET", "db1:pn") == "42"
                assert c.cmd("CONFIG", "SET", "aof-use-rdb-preamble", "no") == "OK"
                assert c.cmd("CONFIG", "SET", "appendonly", "yes") == "OK"
                wait_until(
                    lambda: "aof_rewrite_in_progress:0" in c.cmd_str("INFO", "persistence"),
                    timeout=8.0,
                    desc="initial text-only AOF rewrite completion",
                )
                assert c.cmd("BGREWRITEAOF")
                wait_until(
                    lambda: "aof_rewrite_in_progress:0" in c.cmd_str("INFO", "persistence"),
                    timeout=8.0,
                    desc="text-only BGREWRITEAOF completion",
                )
        finally:
            n_off.stop(cleanup_dir=False)

        aof_dir = d / "appendonlydir"
        base_files = sorted(aof_dir.glob("*.base.aof"))
        assert base_files, f"missing .base.aof in {aof_dir}"
        base_bytes = base_files[-1].read_bytes()
        assert base_bytes[:5] not in (b"REDIS", b"VALKE"), (
            f"expected text-only AOF (no RDB preamble), got {base_bytes[:16]!r}"
        )
        assert base_bytes.count(b"AACRDT.REPLAY") == 3, (
            f"expected 3 AACRDT.REPLAY commands for DB 1/7/15, got {base_bytes.count(b'AACRDT.REPLAY')}: {base_bytes[:400]!r}"
        )
        for db_marker in (b"SELECT\r\n$1\r\n1\r\n", b"SELECT\r\n$1\r\n7\r\n", b"SELECT\r\n$2\r\n15\r\n"):
            assert db_marker in base_bytes, f"missing {db_marker!r} in rewritten text AOF"

        # Remove dump.rdb so the AA-on restart MUST load from the rewritten text AOF.
        (d / "dump.rdb").unlink(missing_ok=True)
        n_on = ValkeyNode(
            data_dir=d,
            deployment_id=1,
            load_crdt=True,
            extra_args=["--appendonly", "yes", "--aof-use-rdb-preamble", "yes"],
        )
        try:
            n_on.start()
            with n_on.client() as c:
                assert c.cmd("SELECT", "1") == "OK"
                assert c.cmd_str("GET", "db1:pn") == "42"
                assert c.cmd_str("AA", "META", "db1:pn") == meta_db1
                assert c.cmd("SELECT", "7") == "OK"
                assert sorted(c.cmd_str("SMEMBERS", "db7:os")) == ["m1", "m2"]
                assert c.cmd_str("AA", "META", "db7:os") == meta_db7
                assert c.cmd("SELECT", "15") == "OK"
                assert c.cmd_str("HGET", "db15:hs", "f1") == "v1"
                assert c.cmd_str("AA", "META", "db15:hs") == meta_db15
        finally:
            n_on.stop(cleanup_dir=False)

def test_immutable_aa_enabled_and_obj_module_dup_safety() -> None:
    with ValkeyNode(aa_enabled=False) as plain:
        with plain.client() as c:
            expect_resp_error(lambda: c.cmd("CONFIG", "SET", "aa-enabled", "yes"), desc="immutable aa-enabled")

    # In AA mode, COPY is rejected as non-convergent.
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1:
        with n1.client() as c:
            c.cmd("INCRBY", "dup:pn", "5")
            c.cmd("SADD", "dup:set", "a", "b")
            c.cmd("HSET", "dup:hash", "f1", "v1")
            for src, dst in (("dup:pn", "dup:pn2"), ("dup:set", "dup:set2"), ("dup:hash", "dup:hash2")):
                expect_resp_error(lambda src=src, dst=dst: c.cmd("COPY", src, dst), "not convergent", f"AA COPY {src}")
            c.cmd("SAVE")
            assert c.cmd_str("GET", "dup:pn") == "5"
            assert sorted(c.cmd_str("SMEMBERS", "dup:set")) == ["a", "b"]
            assert c.cmd_str("HGET", "dup:hash", "f1") == "v1"

    # Exercise OBJ_MODULE deep-copy independence across all three CRDT types (non-AA mode).
    with ValkeyNode(aa_enabled=False, load_crdt=True) as n_copy:
        with n_copy.client() as c:
            c.cmd("INCRBY", "dup:pn", "5")
            c.cmd("SADD", "dup:set", "a", "b")
            c.cmd("HSET", "dup:hash", "f1", "v1")
            for src, dst in (("dup:pn", "dup:pn2"), ("dup:set", "dup:set2"), ("dup:hash", "dup:hash2")):
                assert c.cmd("COPY", src, dst) == 1, f"COPY {src} -> {dst} failed"
            c.cmd("INCRBY", "dup:pn", "10")
            c.cmd("SADD", "dup:set", "c")
            c.cmd("HSET", "dup:hash", "f1", "v2")
            c.cmd("SAVE")
            assert c.cmd_str("GET", "dup:pn") == "15"
            assert c.cmd_str("GET", "dup:pn2") == "5"
            assert sorted(c.cmd_str("SMEMBERS", "dup:set")) == ["a", "b", "c"]
            assert sorted(c.cmd_str("SMEMBERS", "dup:set2")) == ["a", "b"]
            assert c.cmd_str("HGET", "dup:hash", "f1") == "v2"
            assert c.cmd_str("HGET", "dup:hash2", "f1") == "v1"

def test_crdt_ttl_pxat_without_hlc_remint() -> None:
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
    ):
        connect_mesh([n1, n2])
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("HSET", "ttl:h", "f1", "v1")
            c1.cmd("SADD", "ttl:s", "m1")
            c1.cmd("INCRBY", "ttl:pn", "3")
            for k in ("ttl:h", "ttl:s", "ttl:pn"):
                assert c1.cmd("PEXPIRE", k, "60000") == 1
                m1 = c1.cmd_str("AA", "META", k)
                wait_until(
                    lambda k=k: c2.cmd("PTTL", k) > 1000,
                    timeout=6.0,
                    desc=f"TTL replicated for {k}",
                )
                m2 = c2.cmd_str("AA", "META", k)
                assert m1 == m2, f"meta re-minted for {k}: n1={m1!r} n2={m2!r}"

def test_crdt_archived_base_live_compaction() -> None:
    """Retiring a shard that incremented PN-Counter and HF_PN triggers 78 B OP_ARCHIVE and survives FULLSYNC_AA/RDB."""
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--appendonly", "yes", "--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s1a,
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s1b,
        ValkeyNode(deployment_id=2, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s2,
        ValkeyNode(deployment_id=3, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]) as s3,
    ):
        uuids = connect_mesh([s1a, s1b, s2])
        u1a, u1b, u2 = uuids[s1a], uuids[s1b], uuids[s2]
        with s1a.client() as ca, s1b.client() as cb, s2.client() as c2:
            assert ca.cmd("INCRBY", "arch:pn", "10") == 10
            assert cb.cmd("INCRBY", "arch:pn", "25") in (25, 35)
            assert ca.cmd("HINCRBY", "arch:h", "f", "7") == 7
            assert cb.cmd("HINCRBY", "arch:h", "f", "13") in (13, 20)
            wait_until(
                lambda: ca.cmd_str("GET", "arch:pn") == "35"
                and c2.cmd_str("GET", "arch:pn") == "35"
                and ca.cmd_str("HGET", "arch:h", "f") == "20"
                and c2.cmd_str("HGET", "arch:h", "f") == "20",
                timeout=8.0,
                desc="initial PN + HF_PN converged across 3 shards",
            )
            assert ca.cmd("AA", "PEER", "DEL", "127.0.0.1", s1b.port) == "OK"
            assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", s1b.port) == "OK"
        s1b.stop(cleanup_dir=True)

        with s1a.client() as ca, s2.client() as c2, s3.client() as c3:
            wait_until(
                lambda: _try_retire(ca, u1b) and _try_retire(c2, u1b),
                timeout=6.0,
                desc="AA STREAM RETIRE s1b on s1a and s2",
            )
            wait_until(
                lambda: int(ca.aa_info()["crdt_archived_slots_total"]) >= 2
                and int(ca.aa_info()["streams_retired_gc_total"]) >= 1
                and int(c2.aa_info()["streams_retired_gc_total"]) >= 1,
                timeout=10.0,
                desc="canonical folder folded s1b PN + HF_PN slots via OP_ARCHIVE and c2 GC'd",
            )
            # Verify canonical folder persisted exact 78 B OP_ARCHIVE (op=7, is_float=0) for raw PN and HF_PN.
            aof_files = sorted((s1a.data_dir / "appendonlydir").glob("*.incr.aof"))
            assert aof_files, "expected incremental AOF files on canonical folder s1a"
            raw_archive_count = 0
            hash_archive_count = 0
            for af in aof_files:
                for hdr, sub in parse_aof_aaframe_v4(af.read_bytes()):
                    if hdr["op_type"] != AA_OP_CRDT_DELTA or len(sub) < 2:
                        continue
                    cid = hdr["flags"] >> AA_FLAG_CRDT_TYPE_SHIFT
                    payload = sub[1]
                    if cid == 1 and len(payload) == PN_DELTA_ARCHIVE_BYTES and payload[0] == PN_DELTA_OP_ARCHIVE:
                        assert payload[77] == 0
                        raw_archive_count += 1
                    elif cid == 3 and payload and (payload[0] & 0x1F) == 0x13:
                        # HASH_DELTA_PN_DELTA | v2 (0x13): [1..8] reset_hlc, [9..10] reset_deployment, uleb128 flen, field, uleb128 plen, inner.
                        pos = 11
                        flen, pos = _read_uleb128(payload, pos)
                        pos += flen
                        plen, pos = _read_uleb128(payload, pos)
                        inner = payload[pos : pos + plen]
                        if len(inner) == PN_DELTA_ARCHIVE_BYTES and inner[0] == PN_DELTA_OP_ARCHIVE:
                            assert inner[77] == 0
                            hash_archive_count += 1
            assert raw_archive_count >= 1, "missing 78 B raw PN OP_ARCHIVE frame in s1a AOF"
            assert hash_archive_count >= 1, "missing 78 B Hash-wrapped OP_ARCHIVE frame in s1a AOF"
            assert ca.cmd_str("GET", "arch:pn") == "35"
            assert ca.cmd_str("HGET", "arch:h", "f") == "20"
            assert c2.cmd_str("GET", "arch:pn") == "35"
            assert c2.cmd_str("HGET", "arch:h", "f") == "20"

            # Fresh 4th node syncs via FULLSYNC_AA/RDB and verifies folded values + valkey-check-rdb.
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, u1a) == "OK"
            wait_until(
                lambda: c3.cmd_str("GET", "arch:pn") == "35" and c3.cmd_str("HGET", "arch:h", "f") == "20",
                timeout=8.0,
                desc="folded archived_base survived FULLSYNC_AA to s3",
            )
            ca.cmd("SAVE")
            chk = subprocess.run(
                [str(VALKEY_CHECK_RDB), str(s1a.data_dir / "dump.rdb")],
                capture_output=True,
                text=True,
                check=False,
            )
            assert chk.returncode == 0, f"valkey-check-rdb failed on archived_base RDB: {chk.stdout} {chk.stderr}"

def test_same_deployment_tiebreak_3deployment_convergence() -> None:
    """Identical (hlc, deployment_id=1) collisions converge identically across R2 and R3 regardless of arrival order."""
    with (
        ValkeyNode(deployment_id=2, load_crdt=True) as r2,
        ValkeyNode(deployment_id=3, load_crdt=True) as r3,
    ):
        u1a = make_test_uuid(101)
        u1b = make_test_uuid(102)
        tie_hlc = hlc_pack(int(time.time() * 1000) + 100, 7)
        h_a = pack_aaframe_hdr_v4(
            AA_OP_LWW_BLIND, deployment_id=1, dbid=0, flags=0, hlc=tie_hlc, shard_id=u1a,
            origin_replid="1" * AA_REPLID_SIZE, origin_offset=1,
        )
        h_b = pack_aaframe_hdr_v4(
            AA_OP_LWW_BLIND, deployment_id=1, dbid=0, flags=0, hlc=tie_hlc, shard_id=u1b,
            origin_replid="2" * AA_REPLID_SIZE, origin_offset=1,
        )
        h_tomb = pack_aaframe_hdr_v4(
            AA_OP_TOMBSTONE, deployment_id=1, dbid=0, flags=0, hlc=tie_hlc, shard_id=u1b,
            origin_replid="2" * AA_REPLID_SIZE, origin_offset=2,
        )
        with r2.client() as c2, r3.client() as c3:
            with (
                MockAAPeerServer(make_test_uuid(258), peer_deployment_id=258) as inj2,
                MockAAPeerServer(make_test_uuid(259), peer_deployment_id=259) as inj3,
            ):
                inj2.attach(r2)
                inj3.attach(r3)
                # Opposite arrival order for equal-length "alpha" vs "bravo" at (tie_hlc, deployment_id=1) -> "bravo" wins.
                inj2.send_frame("AAFRAME", h_a, "SET", "tie:str", "alpha")
                inj2.send_frame("AAFRAME", h_b, "SET", "tie:str", "bravo")
                inj3.send_frame("AAFRAME", h_b, "SET", "tie:str", "bravo")
                inj3.send_frame("AAFRAME", h_a, "SET", "tie:str", "alpha")

                # Opposite arrival order for SET vs DEL at (tie_hlc, deployment_id=1) -> DEL wins!
                inj2.send_frame("AAFRAME", h_a, "SET", "tie:del", "alive")
                inj2.send_frame("AAFRAME", h_tomb, "DEL", "tie:del")
                inj3.send_frame("AAFRAME", h_tomb, "DEL", "tie:del")
                inj3.send_frame("AAFRAME", h_a, "SET", "tie:del", "alive")

                # Opposite arrival order for CRDT PN-Counter vs live SET at (tie_hlc, deployment_id=1) -> CRDT wins!
                pn_delta = struct.pack("<BB16sQHQQ", 5, 0, (42).to_bytes(16, "little"), 0, 0, 0, 0)
                h_crdt = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA, deployment_id=1, dbid=0, flags=(1 << AA_FLAG_CRDT_TYPE_SHIFT),
                    hlc=tie_hlc, shard_id=u1b, origin_replid="2" * AA_REPLID_SIZE, origin_offset=3,
                )
                inj2.send_frame("AAFRAME", h_a, "SET", "tie:crdt", "plain")
                inj2.send_frame("AAFRAME", h_crdt, "tie:crdt", pn_delta)
                inj3.send_frame("AAFRAME", h_crdt, "tie:crdt", pn_delta)
                inj3.send_frame("AAFRAME", h_a, "SET", "tie:crdt", "plain")
                wait_until(
                    lambda: c2.cmd_str("GET", "tie:str") == "bravo"
                    and c3.cmd_str("GET", "tie:str") == "bravo"
                    and c2.cmd("GET", "tie:del") is None
                    and c3.cmd("GET", "tie:del") is None
                    and c2.cmd_str("AA", "META", "tie:del").startswith("tombstone ")
                    and c3.cmd_str("AA", "META", "tie:del").startswith("tombstone ")
                    and c2.cmd_str("GET", "tie:crdt") == "42"
                    and c3.cmd_str("GET", "tie:crdt") == "42",
                    timeout=5.0,
                    desc="same-deployment equal-HLC tie-breaks",
                )

            assert int(c2.aa_info()["same_deployment_tie_total"]) >= 1
            assert int(c2.aa_info()["same_region_tie_total"]) >= 1
            assert int(c3.aa_info()["same_deployment_tie_total"]) >= 1
            assert int(c3.aa_info()["same_region_tie_total"]) >= 1

def test_mixed_type_set_crdt_convergence() -> None:
    """Losing non-CRDT SET vs live CRDT resets identically across live AAFRAME and FULLSYNC_AA."""
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as r_live,
        ValkeyNode(deployment_id=2, load_crdt=True) as r_sync,
        ValkeyNode(deployment_id=3, load_crdt=True) as r_set,
    ):
        u1 = make_test_uuid(501)
        u2 = make_test_uuid(502)
        u3 = make_test_uuid(503)
        base = hlc_pack(int(time.time() * 1000) - 200, 1)

        def mk_hdr(op: int, reg: int, hlc: int, uid: str, ch: str, off: int, flags: int = 0) -> bytes:
            return pack_aaframe_hdr_v4(
                op, deployment_id=reg, dbid=0, flags=flags, hlc=hlc,
                shard_id=uid, origin_replid=ch * AA_REPLID_SIZE, origin_offset=off,
            )

        # OR-Set Op1: SADD mt:s x @ (base, R1); Op2: SET mt:s "old" @ (base+100, R2); Op3: SADD mt:s y @ (base+200, R3).
        add_x = struct.pack("<BQH", 3, 0, 0) + _encode_uleb128(1) + _encode_uleb128(1) + b"x"
        add_y = struct.pack("<BQH", 3, 0, 0) + _encode_uleb128(1) + _encode_uleb128(1) + b"y"
        h_s_x = mk_hdr(AA_OP_CRDT_DELTA, 1, base, u1, "1", 1, flags=2 << AA_FLAG_CRDT_TYPE_SHIFT)
        h_s_set = mk_hdr(AA_OP_LWW_BLIND, 2, base + 100, u2, "2", 1)
        h_s_y = mk_hdr(AA_OP_CRDT_DELTA, 3, base + 200, u3, "3", 1, flags=2 << AA_FLAG_CRDT_TYPE_SHIFT)

        # PN-Counter state: base=100 @ (base+5, R1), slot +5 @ (base+20, R3), losing SET "old" @ (base+10, R2).
        # Seed via AA_OP_CRDT_STATE (raw AA_OP_CRDT_DELTA intentionally resets past a local string base).
        pn_state = (
            struct.pack("<BBQH", 3, 0x02, 0, 0)
            + struct.pack("<QH16s", base + 5, 1, (100).to_bytes(16, "little"))
            + struct.pack("<H", 1)
            + struct.pack(
                "<HQQQQ16s16s",
                3, 0, 0x3333333333333333, base + 20, 0,
                (5).to_bytes(16, "little"), (0).to_bytes(16, "little"),
            )
        )
        h_pn_state = mk_hdr(AA_OP_CRDT_STATE, 3, base + 20, u3, "3", 2, flags=1 << AA_FLAG_CRDT_TYPE_SHIFT)
        h_pn_set = mk_hdr(AA_OP_LWW_BLIND, 2, base + 10, u2, "2", 2)

        with r_live.client() as cl, r_sync.client() as cs, r_set.client() as cr:
            with (
                MockAAPeerServer(make_test_uuid(260), peer_deployment_id=260) as il,
                MockAAPeerServer(make_test_uuid(261), peer_deployment_id=261) as isy,
                MockAAPeerServer(make_test_uuid(262), peer_deployment_id=262) as ir,
            ):
                il.attach(r_live)
                isy.attach(r_sync)
                ir.attach(r_set)
                # r_live applies losing SET via live AAFRAME after CRDT writes.
                il.send_frame("AAFRAME", h_s_x, "mt:s", add_x)
                il.send_frame("AAFRAME", h_s_y, "mt:s", add_y)
                wait_until(lambda: sorted(cl.cmd_str("SMEMBERS", "mt:s")) == ["x", "y"], timeout=5.0, desc="mt:s xy")
                il.send_frame("AAFRAME", h_s_set, "SET", "mt:s", "old")
                wait_until(lambda: cl.cmd_str("SMEMBERS", "mt:s") == ["y"], timeout=5.0, desc="live AAFRAME reset OR-Set")

                il.send_frame("AAFRAME", h_pn_state, "mt:pn", pn_state)
                wait_until(lambda: cl.cmd_str("GET", "mt:pn") == "105", timeout=5.0, desc="mt:pn 105")
                il.send_frame("AAFRAME", h_pn_set, "SET", "mt:pn", "old")
                wait_until(lambda: cl.cmd_str("GET", "mt:pn") == "5", timeout=5.0, desc="live AAFRAME reset PN base")

                # r_sync holds CRDTs and receives losing SETs via FULLSYNC_AA (aaMergeRdbEntry).
                isy.send_frame("AAFRAME", h_s_x, "mt:s", add_x)
                isy.send_frame("AAFRAME", h_s_y, "mt:s", add_y)
                isy.send_frame("AAFRAME", h_pn_state, "mt:pn", pn_state)
                ir.send_frame("AAFRAME", h_s_set, "SET", "mt:s", "old")
                ir.send_frame("AAFRAME", h_pn_set, "SET", "mt:pn", "old")
                wait_until(
                    lambda: cs.cmd_str("GET", "mt:pn") == "105"
                    and sorted(cs.cmd_str("SMEMBERS", "mt:s")) == ["x", "y"]
                    and cr.cmd_str("GET", "mt:s") == "old"
                    and cr.cmd_str("GET", "mt:pn") == "old",
                    timeout=5.0,
                    desc="r_sync and r_set seeded",
                )

            u_rset = r_set.fetch_shard_id()
            assert cs.cmd("AA", "PEER", "ADD", "127.0.0.1", r_set.port, u_rset) == "OK"
            wait_until(
                lambda: any("state=9 " in s for s in cs.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="FULLSYNC_AA mixed-type SET vs CRDT converged",
            )
            assert cs.cmd_str("SMEMBERS", "mt:s") == ["y"], "FULLSYNC_AA diverged from live AAFRAME on OR-Set"
            assert cs.cmd_str("GET", "mt:pn") == "5", "FULLSYNC_AA diverged from live AAFRAME on PN-Counter"

def _pack_pn_archive_78(
    reset_hlc: int,
    reset_dep: int,
    writer_dep: int,
    writer_epoch: int,
    replid_tag: int,
    p_val: int,
    n_val: int,
    max_writer_hlc: int,
    fold_hlc: int,
    is_float: int = 0,
) -> bytes:
    buf = struct.pack(
        "<BQHHQQQQQQQQB",
        7,
        reset_hlc,
        reset_dep,
        writer_dep,
        writer_epoch,
        replid_tag,
        p_val & 0xFFFFFFFFFFFFFFFF,
        (p_val >> 64) & 0xFFFFFFFFFFFFFFFF,
        n_val & 0xFFFFFFFFFFFFFFFF,
        (n_val >> 64) & 0xFFFFFFFFFFFFFFFF,
        max_writer_hlc,
        fold_hlc,
        is_float,
    )
    assert len(buf) == 78, len(buf)
    return buf


def test_retired_writer_maintenance_vs_stale_and_bad_e2e() -> None:
    """MAINT-01/02/07, STALE-01, BAD-01/02/03/05, and N2 3-node OP_ARCHIVE-vs-DEL retry."""
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1, \
         ValkeyNode(deployment_id=2, load_crdt=True) as n2, \
         ValkeyNode(deployment_id=3, load_crdt=True) as n3:
        now_ms = int(time.time() * 1000)
        p2_sid = n2.fetch_shard_id()
        p2_replid = f"{2:040x}"
        p4_sid = make_test_uuid(4)
        p4_replid = f"{4:040x}"

        with n1.client() as c1, n2.client() as c2, n3.client() as c3:
            assert c1.cmd("INCRBY", "pn", "10") == 10
            assert c1.cmd("PEXPIRE", "pn", "600000") == 1
            meta_pn_before = c1.cmd_str("AA", "META", "pn")
            assert c1.cmd("HINCRBY", "hh", "cnt", "5") == 5
            assert c1.cmd("PEXPIRE", "hh", "600000") == 1
            meta_hh_before = c1.cmd_str("AA", "META", "hh")
            assert c1.cmd("HSET", "lp", "f", "v") == 1

            p4_sock, _ = open_authenticated_aa_peer(n1, p4_sid, peer_deployment_id=4, replid=p4_replid)
            n1_info_p4 = c1.aa_info()
            self_sid = n1_info_p4["aa_shard_id"]
            p4_hlc = hlc_pack(now_ms, 1)
            p4_sock.send_raw(
                encode_aa_ack_v2(
                    p4_sid,
                    p4_hlc,
                    fmt_ack_v2_entry(self_sid, int(n1_info_p4["aa_failover_epoch"]), n1_info_p4["aa_origin_replid"], 0, p4_hlc),
                    p4_replid,
                    0,
                )
            )
            wait_until(lambda: f"{self_sid}=" in c1.aa_info().get("origin_stable_horizon", ""), timeout=3.0, desc="p4 registered")
            p4_sock.close()

            def _try_retire() -> bool:
                try:
                    return c1.cmd_str("AA", "STREAM", "RETIRE", p4_sid) == "OK"
                except RespError:
                    return False

            wait_until(_try_retire, timeout=3.0, desc="AA STREAM RETIRE p4")

            with MockAAPeerServer(make_test_uuid(263), peer_deployment_id=263) as inj1, \
                 MockAAPeerServer(make_test_uuid(264), peer_deployment_id=264) as inj3:
                inj1.attach(n1)
                inj3.attach(n3)
                now_ms = int(time.time() * 1000)

                def _send_wait(peer, client, op, cid, key, payload, hlc, dep, sid, replid, off):
                    fr0 = int(client.aa_info()["frames_recv_total"])
                    h = pack_aaframe_hdr_v4(
                        op_type=op, dbid=0, flags=(cid << 8), hlc=hlc,
                        deployment_id=dep, shard_id=sid, seen_mask=deployment_mask_bit(dep),
                        origin_offset=off, origin_replid=replid,
                    )
                    peer.send_frame("AAFRAME", h, key, payload)
                    wait_until(lambda: int(client.aa_info()["frames_recv_total"]) > fr0, timeout=5.0, desc=f"frame {key} processed")

                clash_before = int(c1.aa_info()["type_clash_total"])
                # MAINT-01: valid 78 B PN OP_ARCHIVE from retired stream p4 folds cleanly without meta/TTL/clash drift.
                arch_pn = _pack_pn_archive_78(0, 0, 4, 1, 0x4444, 7, 0, hlc_pack(now_ms + 10, 1), hlc_pack(now_ms + 20, 1), 0)
                _send_wait(inj1, c1, AA_OP_CRDT_DELTA, 1, "pn", arch_pn, hlc_pack(now_ms + 20, 1), 4, p4_sid, p4_replid, 1)
                assert c1.cmd_str("GET", "pn") == "17"
                assert c1.cmd_str("AA", "META", "pn") == meta_pn_before
                assert c1.cmd("PTTL", "pn") > 0

                # MAINT-02: Hash-wrapped 78 B OP_ARCHIVE (0x13) from retired stream p4 folds live HF_PN,
                # skips listpack hash and missing key without resurrection.
                hash_arch = struct.pack("<BQH", 0x13, 0, 0) + _encode_uleb128(3) + b"cnt" + _encode_uleb128(78) + arch_pn
                _send_wait(inj1, c1, AA_OP_CRDT_DELTA, 3, "hh", hash_arch, hlc_pack(now_ms + 21, 1), 4, p4_sid, p4_replid, 2)
                assert c1.cmd_str("HGET", "hh", "cnt") == "12"
                assert c1.cmd_str("AA", "META", "hh") == meta_hh_before
                assert c1.cmd("PTTL", "hh") > 0
                _send_wait(inj1, c1, AA_OP_CRDT_DELTA, 3, "lp", hash_arch, hlc_pack(now_ms + 22, 1), 4, p4_sid, p4_replid, 3)
                assert c1.cmd_str("HGET", "lp", "f") == "v"
                _send_wait(inj1, c1, AA_OP_CRDT_DELTA, 3, "missing_hh", hash_arch, hlc_pack(now_ms + 23, 1), 4, p4_sid, p4_replid, 4)
                assert c1.cmd("EXISTS", "missing_hh") == 0
                assert int(c1.aa_info()["type_clash_total"]) == clash_before

                # STALE-01: create gone_pn, delete via AA_OP_TOMBSTONE at T_del, then send ordinary PN
                # deltas from retired stream p4 at both < T_del and > T_del; neither may revive gone_pn.
                stale_ms = int(time.time() * 1000)
                assert c1.cmd("INCRBY", "gone_pn", "5") == 5
                t_gone_del = hlc_pack(stale_ms + 200, 1)
                h_gone_del = pack_aaframe_hdr_v4(
                    op_type=AA_OP_TOMBSTONE, dbid=0, flags=0, hlc=t_gone_del,
                    deployment_id=2, shard_id=p2_sid, seen_mask=deployment_mask_bit(2),
                    origin_offset=1, origin_replid=p2_replid,
                )
                fr_gd = int(c1.aa_info()["frames_recv_total"])
                inj1.send_frame("AAFRAME", h_gone_del, "DEL", "gone_pn")
                wait_until(lambda: int(c1.aa_info()["frames_recv_total"]) > fr_gd, timeout=5.0, desc="gone_pn DEL")
                assert c1.cmd("EXISTS", "gone_pn") == 0
                lost_before = int(c1.aa_info()["lww_remote_lost_total"])
                stale_pn_before = struct.pack("<BBQQQHQQ", 5, 0, 99, 0, 0, 0, 1, 0x4444)
                assert len(stale_pn_before) == 44
                _send_wait(inj1, c1, AA_OP_CRDT_DELTA, 1, "gone_pn", stale_pn_before, hlc_pack(stale_ms + 150, 1), 4, p4_sid, p4_replid, 5)
                assert c1.cmd("EXISTS", "gone_pn") == 0
                stale_pn_after = struct.pack("<BBQQQHQQ", 5, 0, 77, 0, 0, 0, 1, 0x4444)
                _send_wait(inj1, c1, AA_OP_CRDT_DELTA, 1, "gone_pn", stale_pn_after, hlc_pack(stale_ms + 300, 1), 4, p4_sid, p4_replid, 6)
                assert c1.cmd("EXISTS", "gone_pn") == 0
                assert int(c1.aa_info()["lww_remote_lost_total"]) >= lost_before + 2

                # BAD-01/02/03/05: spoofed, truncated, trailing, is_float=2, Hash trailing/nested, unknown id=255.
                vr_bad_before = c1.aa_info()["v_repl2"]
                bad_cases = [
                    (1, b"\x07garbage"),
                    (1, arch_pn[:77]),
                    (1, arch_pn + b"\x00"),
                    (1, arch_pn[:77] + b"\x02"),
                    (3, hash_arch + b"\x00"),
                    (3, struct.pack("<BQH", 0x13, 0, 0) + _encode_uleb128(3) + b"cnt" + _encode_uleb128(len(hash_arch)) + hash_arch),
                    (255, b"opaque"),
                ]
                for cid, bad_payload in bad_cases:
                    with MockAAPeerServer(make_test_uuid(265), peer_deployment_id=265) as bad_inj:
                        bad_inj.attach(n1)
                        hb = pack_aaframe_hdr_v4(
                            op_type=AA_OP_CRDT_DELTA, dbid=0, flags=(cid << 8), hlc=hlc_pack(now_ms + 40, 1),
                            deployment_id=4, shard_id=p4_sid, seen_mask=deployment_mask_bit(4),
                            origin_offset=7, origin_replid=p4_replid,
                        )
                        bad_inj.send_frame("AAFRAME", hb, "pn", bad_payload)
                        bad_inj.wait_closed(timeout=3.0)
                        assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", bad_inj.port) == "OK"
                vr_bad_after = parse_v_repl2(c1.aa_info()["v_repl2"])
                vr_bad_pre = parse_v_repl2(vr_bad_before)
                assert vr_bad_after.get(p4_sid) == vr_bad_pre.get(p4_sid)
                assert vr_bad_after.get(p2_sid) == vr_bad_pre.get(p2_sid)

                # N2 (3-node OP_ARCHIVE-vs-DEL retry):
                n2_ms = int(time.time() * 1000)
                t_del = hlc_pack(n2_ms + 500, 1)
                t_fold = hlc_pack(n2_ms + 600, 1)
                assert c3.cmd("INCRBY", "rkey", "10") == 10
                n1_sid = self_sid
                n1_replid = f"{1:040x}"
                fwd_arch = _pack_pn_archive_78(t_del, 2, 1, 1, 0x1111, 9, 0, t_del + 1, t_fold, 0)
                with MockAAPeerServer(make_test_uuid(266), peer_deployment_id=266) as fwd_inj:
                    fwd_inj.attach(n3)
                    hf = pack_aaframe_hdr_v4(
                        op_type=AA_OP_CRDT_DELTA, dbid=0, flags=(1 << 8), hlc=t_fold,
                        deployment_id=1, shard_id=n1_sid, seen_mask=deployment_mask_bit(1),
                        origin_offset=1, origin_replid=n1_replid,
                    )
                    fwd_inj.send_frame("AAFRAME", hf, "rkey", fwd_arch)
                    fwd_inj.wait_closed(timeout=3.0)
                    assert c3.cmd("AA", "PEER", "DEL", "127.0.0.1", fwd_inj.port) == "OK"
                vr_n2_after = parse_v_repl2(c3.aa_info()["v_repl2"])
                assert n1_sid not in vr_n2_after or (vr_n2_after[n1_sid][3] == 0 and vr_n2_after[n1_sid][4] == 0), (
                    f"N2 forward OP_ARCHIVE advanced v_repl2: {vr_n2_after}"
                )
                assert c3.cmd_str("GET", "rkey") == "10"
                h_del = pack_aaframe_hdr_v4(
                    op_type=AA_OP_TOMBSTONE, dbid=0, flags=0, hlc=t_del,
                    deployment_id=2, shard_id=p2_sid, seen_mask=deployment_mask_bit(2),
                    origin_offset=1, origin_replid=p2_replid,
                )
                fr_d = int(c3.aa_info()["frames_recv_total"])
                inj3.send_frame("AAFRAME", h_del, "DEL", "rkey")
                wait_until(lambda: int(c3.aa_info()["frames_recv_total"]) > fr_d, timeout=5.0, desc="rkey DEL")
                post_inc = struct.pack("<BBQQQHQQ", 5, 1, 1, 0, t_del, 2, 1, 0x1111)
                _send_wait(inj3, c3, AA_OP_CRDT_DELTA, 1, "rkey", post_inc, t_del + 2, 1, n1_sid, n1_replid, 2)
                # Retry the exact same OP_ARCHIVE frame from D1 (same offset=1) -> succeeds cleanly!
                _send_wait(inj3, c3, AA_OP_CRDT_DELTA, 1, "rkey", fwd_arch, t_fold, 1, n1_sid, n1_replid, 1)
                assert c3.cmd_str("GET", "rkey") == "1"
                assert c2.cmd_str("PING") == "PONG"


def test_premature_unfence_blocked_and_merge_post_gc_rejected() -> None:
    # Part A: startup refuses merge-post-gc when PN-Counter CRDT module is loaded.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        rc, log = run_server_expect_exit(
            Path(td),
            deployment_id=1,
            load_crdt=True,
            extra_args=["--aa-fenced-rejoin-policy", "merge-post-gc"],
        )
        assert rc == 1, f"expected clean exit rc=1 with merge-post-gc + CRDT, got rc={rc}: {log}"
        assert "merge-post-gc" in log.lower(), log

    # Part A2: runtime MODULE LOAD of valkey_aa_crdt.so under merge-post-gc is rejected fail-closed.
    crdt_so = Path(__file__).resolve().parents[2] / "modules" / "valkey_aa_crdt" / "valkey_aa_crdt.so"
    with ValkeyNode(
        deployment_id=1,
        load_crdt=False,
        extra_args=["--enable-module-command", "yes", "--aa-fenced-rejoin-policy", "merge-post-gc"],
    ) as nm:
        with nm.client() as cm:
            expect_resp_error(
                lambda: cm.cmd("MODULE", "LOAD", str(crdt_so)),
                "",
                "runtime MODULE LOAD valkey_aa_crdt.so rejected under merge-post-gc",
            )
        nmlog = nm.read_log().lower()
        assert "merge-post-gc" in nmlog and "enable-module-command" not in nmlog, nmlog

    # Part B: runtime CONFIG SET rejected + all premature unfence paths blocked until sync-gen matches.
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1:
        u1 = n1.fetch_shard_id()
        u2 = make_test_uuid(2)
        p2, _ = open_authenticated_aa_peer(n1, u2, peer_deployment_id=2, replid="b" * AA_REPLID_SIZE)
        try:
            with n1.client() as c1:
                expect_resp_error(
                    lambda: c1.cmd("CONFIG", "SET", "aa-fenced-rejoin-policy", "merge-post-gc"),
                    "merge-post-gc",
                    "merge-post-gc runtime reject",
                )
                r2 = "b" * AA_REPLID_SIZE
                n1_info_sg = c1.aa_info()
                r1_sg = n1_info_sg["aa_origin_replid"]
                e1_sg = int(n1_info_sg["aa_failover_epoch"])
                now_hlc = hlc_pack(int(time.time() * 1000), 1)
                p2.send_raw(encode_aa_ack_v2(u2, now_hlc, fmt_ack_v2_entry(u1, e1_sg, r1_sg, 0, now_hlc), r2, 0))
                wait_until(
                    lambda: f"{u1}=" in c1.aa_info().get("origin_stable_horizon", ""),
                    timeout=3.0,
                    desc="peer 2 registered via authenticated PSYNC_AA + aa-ack",
                )
                assert c1.cmd("AA", "EJECT", u2) == "OK"

                # 1) Incremental PSYNC_AA must fail with -AAFENCED.
                with n1.client() as cp:
                    replconf_aa_handshake(cp, u2, 2)
                    cp.send_raw(encode_resp("PSYNC_AA", u2, r2, "0", "0"))
                    assert cp.read_line().decode("utf-8").startswith("-AAFENCED")

                # 2) PSYNC_AA ? sends RDB but must NOT unfence yet (pending_sync_gen becomes 1).
                with n1.client() as cp:
                    replconf_aa_handshake(cp, u2, 2)
                    cp.send_raw(encode_resp("PSYNC_AA", u2, r2, "0", "?"))
                    hdr, _ = cp.read_raw_bulk_no_crlf()
                    assert hdr.startswith("+FULLRESYNC_AA")
                with n1.client() as cp:
                    replconf_aa_handshake(cp, u2, 2)
                    cp.send_raw(encode_resp("PSYNC_AA", u2, r2, "0", "0"))
                    assert cp.read_line().decode("utf-8").startswith("-AAFENCED"), "premature unfence after PSYNC_AA ?"

                # 3) FULLSYNC_AA sends RDB but must NOT unfence yet (pending_sync_gen becomes 2).
                with n1.client() as cp:
                    replconf_aa_handshake(cp, u2, 2)
                    cp.send_raw(encode_resp("FULLSYNC_AA", u2, r2, "0"))
                    hdr, _ = cp.read_raw_bulk_no_crlf()
                    assert hdr.startswith("+FULLRESYNC_AA")
                    assert "SYNCGEN 2" in hdr, f"expected SYNCGEN 2 in header, got {hdr!r}"
                    # Wrong sync-gen (1 instead of 2) must keep peer fenced.
                    cp.send_raw(
                        encode_aa_ack_v2(u2, now_hlc + 1, fmt_ack_v2_entry(u1, e1_sg, r1_sg, 0, now_hlc + 1), r2, 0, sync_gen=1)
                    )
                    time.sleep(0.1)
                    with n1.client() as cp_chk:
                        replconf_aa_handshake(cp_chk, u2, 2)
                        cp_chk.send_raw(encode_resp("PSYNC_AA", u2, r2, "0", "0"))
                        assert cp_chk.read_line().decode("utf-8").startswith("-AAFENCED"), "premature unfence on stale sync-gen"

                    # 4) Matching sync-gen (2) unfences peer 2 cleanly.
                    cp.send_raw(
                        encode_aa_ack_v2(u2, now_hlc + 2, fmt_ack_v2_entry(u1, e1_sg, r1_sg, 0, now_hlc + 2), r2, 0, sync_gen=2)
                    )
                    wait_until(
                        lambda: u2 not in parse_lineage_conf(n1.lineage_path()).get("fenced_peers", "").split(","),
                        timeout=3.0,
                        desc="peer 2 unfenced on matching sync-gen 2",
                    )
                info1 = c1.aa_info()
                r1 = info1["aa_origin_replid"]
                e1 = info1["aa_failover_epoch"]
                with n1.client() as cp:
                    replconf_aa_handshake(cp, u2, 2)
                    cp.send_raw(encode_resp("PSYNC_AA", u2, r2, "0", "1", f"{u1}:{r1}:{e1}:0"))
                    assert cp.read_line().decode("utf-8").startswith("+CONTINUE_AA")
        finally:
            p2.close()

def test_fetch_missing_orphan_pn_and_fullsync_crdt() -> None:
    """AA_FETCH_MISSING rejects non-strings, foreign-orphan PN preserves deployment_id, FULLSYNC_AA merges SET vs CRDT."""
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-origin-backlog-size", "1024"]) as n1,
        ValkeyNode(deployment_id=2, load_crdt=True) as n2,
    ):
        u1 = n1.fetch_shard_id()
        u3 = make_test_uuid(303)
        u9 = make_test_uuid(309)
        with n1.client() as c1, n2.client() as c2:
            # Non-string AA_FETCH_MISSING returns -ERR without crashing.
            assert c1.cmd("HSET", "fm:h", "f", "v") == 1
            assert c1.cmd("SADD", "fm:s", "m") == 1
            assert c1.cmd("INCRBY", "fm:pn", "3") == 3
            for k in ("fm:h", "fm:s", "fm:pn"):
                expect_resp_error(lambda key=k: c1.cmd("AA_FETCH_MISSING", key), "string", f"AA_FETCH_MISSING {k}")
            assert c1.cmd("PING") == "PONG"

            # Foreign-orphan PN-Counter delta preserves deployment_id=9 on SPLIT_RECONCILED so no double-count occurs.
            cap, _ = open_authenticated_aa_peer(n1, u3, peer_deployment_id=3)
            try:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1) == "OK"
                wait_until(lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")), timeout=6.0, desc="n2 online")
                now_hlc = hlc_pack(int(time.time() * 1000) + 100, 1)
                tag2 = 0x123456789ABCDEF0
                d1 = struct.pack("<BB16sQHQQ", 5, 0, (5).to_bytes(16, "little"), 0, 0, 0, 0x1111111111111111)
                d2 = struct.pack("<BB16sQHQQ", 5, 0, (7).to_bytes(16, "little"), 0, 0, 0, tag2)
                f1 = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA, deployment_id=9, dbid=0, flags=(1 << AA_FLAG_CRDT_TYPE_SHIFT),
                    hlc=now_hlc, shard_id=u9, origin_replid="1" * AA_REPLID_SIZE, origin_offset=10,
                )
                f2 = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA, deployment_id=9, dbid=0, flags=(1 << AA_FLAG_CRDT_TYPE_SHIFT),
                    hlc=now_hlc + 1, shard_id=u9, origin_replid="2" * AA_REPLID_SIZE, origin_offset=10,
                )
                with MockAAPeerServer(u9, peer_deployment_id=9, peer_replid="1" * AA_REPLID_SIZE) as p9:
                    p9.attach(n1)
                    p9.send_raw(encode_resp("AAFRAME", f1, "orp:pn", d1))
                    p9.send_raw(encode_resp("AAFRAME", f2, "orp:pn", d2))
                    wait_until(lambda: c2.cmd_str("GET", "orp:pn") == "12", timeout=6.0, desc="n2 received orp:pn=12")
                # Re-injecting the original deployment_id=9 frame on n2 must NOT double-count (12 -> 19).
                with MockAAPeerServer(make_test_uuid(267), peer_deployment_id=267) as inj2:
                    inj2.attach(n2)
                    fr0 = int(c2.aa_info()["frames_recv_total"])
                    inj2.send_frame("AAFRAME", f2, "orp:pn", d2)
                    wait_until(lambda: int(c2.aa_info()["frames_recv_total"]) > fr0, timeout=5.0, desc="n2 dup frame")
                assert c2.cmd_str("GET", "orp:pn") == "12", "foreign-orphan SPLIT_RECONCILED double-counted PN-Counter!"

                saw_reg9 = False
                cap.sock.settimeout(2.0)
                for _ in range(15):
                    reply = cap.read_reply()
                    if isinstance(reply, list) and len(reply) >= 3 and reply[0].upper() == b"AAFRAME":
                        if len(reply[1]) == AA_FRAME_HDR_V4_LEN and b"orp:pn" in reply:
                            h = unpack_aaframe_hdr_v4(reply[1])
                            if (h["flags"] & AA_FLAG_SPLIT_RECONCILED) and h["deployment_id"] == 9:
                                saw_reg9 = True
                                break
                assert saw_reg9, "foreign-orphan PN SPLIT_RECONCILED frame did not preserve deployment_id=9"
            finally:
                cap.close()

    # FULLSYNC_AA with ordinary SET vs local CRDT (both cmp > 0 and cmp < 0) converges without retry loop.
    with (
        ValkeyNode(deployment_id=1, load_crdt=True) as s1,
        ValkeyNode(deployment_id=2, load_crdt=True) as s2,
    ):
        u_s1 = s1.fetch_shard_id()
        u_f1 = make_test_uuid(401)
        u_f2 = make_test_uuid(402)
        now_ms = int(time.time() * 1000)
        with s1.client() as c1, s2.client() as c2:
            # s1 holds plain strings: mc:gt newer than s2's CRDT, mc:lt older than s2's CRDT.
            # Seed with foreign UUIDs (distinct from u_s1/u_s2) and timestamps within default clock skew.
            h_gt_s = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, deployment_id=3, dbid=0, flags=0, hlc=hlc_pack(now_ms + 300, 1),
                shard_id=u_f1, origin_replid="3" * AA_REPLID_SIZE, origin_offset=1,
            )
            h_lt_s = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, deployment_id=3, dbid=0, flags=0, hlc=hlc_pack(now_ms - 500, 1),
                shard_id=u_f1, origin_replid="3" * AA_REPLID_SIZE, origin_offset=2,
            )
            with (
                MockAAPeerServer(make_test_uuid(268), peer_deployment_id=268) as inj1,
                MockAAPeerServer(make_test_uuid(269), peer_deployment_id=269) as inj2,
            ):
                inj1.attach(s1)
                inj2.attach(s2)
                inj1.send_frame("AAFRAME", h_gt_s, "SET", "mc:gt", "str_wins")
                inj1.send_frame("AAFRAME", h_lt_s, "SET", "mc:lt", "str_loses")
                wait_until(
                    lambda: c1.cmd_str("GET", "mc:gt") == "str_wins" and c1.cmd_str("GET", "mc:lt") == "str_loses",
                    timeout=5.0,
                    desc="s1 seeded",
                )

                pn_10 = struct.pack("<BB16sQHQQ", 5, 0, (10).to_bytes(16, "little"), 0, 0, 0, 0)
                pn_20 = struct.pack("<BB16sQHQQ", 5, 0, (20).to_bytes(16, "little"), 0, 0, 0, 0)
                h_gt_c = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA, deployment_id=4, dbid=0, flags=(1 << AA_FLAG_CRDT_TYPE_SHIFT),
                    hlc=hlc_pack(now_ms - 200, 1), shard_id=u_f2, origin_replid="4" * AA_REPLID_SIZE, origin_offset=1,
                )
                h_lt_c = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA, deployment_id=4, dbid=0, flags=(1 << AA_FLAG_CRDT_TYPE_SHIFT),
                    hlc=hlc_pack(now_ms + 100, 1), shard_id=u_f2, origin_replid="4" * AA_REPLID_SIZE, origin_offset=2,
                )
                inj2.send_frame("AAFRAME", h_gt_c, "mc:gt", pn_10)
                inj2.send_frame("AAFRAME", h_lt_c, "mc:lt", pn_20)
                wait_until(
                    lambda: c2.cmd_str("GET", "mc:gt") == "10" and c2.cmd_str("GET", "mc:lt") == "20",
                    timeout=5.0,
                    desc="s2 seeded",
                )

            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", s1.port, u_s1) == "OK"
            wait_until(
                lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="FULLSYNC_AA SET vs CRDT completed cleanly",
            )
            assert c2.cmd_str("GET", "mc:gt") == "str_wins"
            assert c2.cmd_str("GET", "mc:lt") == "20"

def test_split_reconciled_pn_no_double_count() -> None:
    """Foreign-orphan PN-Counter re-emits idempotent AA_OP_CRDT_STATE so direct+relayed+FULLSYNC_AA sum to 5."""
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-origin-backlog-size", "1024"]) as r1,
        ValkeyNode(deployment_id=2, load_crdt=True) as r2,
        ValkeyNode(deployment_id=3, load_crdt=True) as r3,
    ):
        u1 = r1.fetch_shard_id()
        u2 = r2.fetch_shard_id()
        u4 = make_test_uuid(404)
        u9 = make_test_uuid(409)
        with r1.client() as c1, r2.client() as c2, r3.client() as c3:
            cap, _ = open_authenticated_aa_peer(r1, u4, peer_deployment_id=4)
            try:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", r1.port, u1) == "OK"
                wait_until(lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")), timeout=6.0, desc="r2 online")
                now_hlc = hlc_pack(int(time.time() * 1000) + 100, 1)
                # Establish u9 stream with replid "1"*40 at offset 10, then trigger orphan with replid "2"*40 (eff_tag=0).
                f1 = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=9, dbid=0, flags=0,
                    hlc=now_hlc, shard_id=u9, origin_replid="1" * AA_REPLID_SIZE, origin_offset=10,
                )
                d_pn5 = struct.pack("<BB16sQHQQ", 5, 0, (5).to_bytes(16, "little"), 0, 0, 0, 0)
                f2 = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA, deployment_id=9, dbid=0, flags=(1 << AA_FLAG_CRDT_TYPE_SHIFT),
                    hlc=now_hlc + 1, shard_id=u9, origin_replid="2" * AA_REPLID_SIZE, origin_offset=10,
                )
                with MockAAPeerServer(u9, peer_deployment_id=9, peer_replid="1" * AA_REPLID_SIZE) as p9:
                    p9.attach(r1)
                    p9.send_raw(encode_resp("AAFRAME", f1, "SET", "sr:base", "ok"))
                    p9.send_raw(encode_resp("AAFRAME", f2, "sr:pn", d_pn5))
                    wait_until(lambda: c2.cmd_str("GET", "sr:pn") == "5", timeout=6.0, desc="r2 received relayed sr:pn=5")

                # Deliver original f2 directly onto r2 (different stream envelope from relay): must stay 5, NOT 10.
                with MockAAPeerServer(make_test_uuid(270), peer_deployment_id=270) as inj2:
                    inj2.attach(r2)
                    fr2 = int(c2.aa_info()["frames_recv_total"])
                    inj2.send_frame("AAFRAME", f2, "sr:pn", d_pn5)
                    wait_until(lambda: int(c2.aa_info()["frames_recv_total"]) > fr2, timeout=5.0, desc="r2 direct dup")
                assert c1.cmd_str("GET", "sr:pn") == "5"
                assert c2.cmd_str("GET", "sr:pn") == "5", "SPLIT_RECONCILED PN-Counter double-counted on direct+relayed arrival!"

                # Verify relayed wire frame is idempotent AA_OP_CRDT_STATE with AA_FLAG_SPLIT_RECONCILED and deployment_id=9.
                saw_state = False
                cap.sock.settimeout(2.0)
                for _ in range(15):
                    reply = cap.read_reply()
                    if isinstance(reply, list) and len(reply) >= 3 and reply[0].upper() == b"AAFRAME":
                        if len(reply[1]) == AA_FRAME_HDR_V4_LEN and b"sr:pn" in reply:
                            h = unpack_aaframe_hdr_v4(reply[1])
                            if (
                                h["op_type"] == AA_OP_CRDT_STATE
                                and (h["flags"] & AA_FLAG_SPLIT_RECONCILED)
                                and h["deployment_id"] == 9
                            ):
                                saw_state = True
                                break
                assert saw_state, "foreign-orphan CRDT delta was not re-emitted as AA_OP_CRDT_STATE w/ SPLIT_RECONCILED + deployment_id=9"

                # Fresh r3 FULLSYNC_AA from r2 (and r1 merge) must remain 5.
                assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", r2.port, u2) == "OK"
                wait_until(lambda: c3.cmd_str("GET", "sr:pn") == "5", timeout=6.0, desc="r3 synced sr:pn=5")
                with MockAAPeerServer(make_test_uuid(271), peer_deployment_id=271) as inj3:
                    inj3.attach(r3)
                    fr3 = int(c3.aa_info()["frames_recv_total"])
                    inj3.send_frame("AAFRAME", f2, "sr:pn", d_pn5)
                    wait_until(lambda: int(c3.aa_info()["frames_recv_total"]) > fr3, timeout=5.0, desc="r3 direct dup")
                assert c3.cmd_str("GET", "sr:pn") == "5", "FULLSYNC_AA + direct orphan double-counted PN-Counter!"
            finally:
                cap.close()

def test_post_promotion_pre_closure_orphan_crdt_delta_reemitted() -> None:
    """Live orphaned AA_OP_CRDT_DELTA arriving pre-closure after promotion is applied and re-emitted SPLIT_RECONCILED."""
    with (
        ValkeyNode(
            deployment_id=1, load_crdt=True,
            extra_args=["--repl-diskless-sync-delay", "0", "--aa-peer-eject-timeout-ms", "600000"],
        ) as primary,
        ValkeyNode(
            deployment_id=1, load_crdt=True,
            extra_args=["--aa-peer-eject-timeout-ms", "600000"],
        ) as standby,
    ):
        with primary.client() as cp, standby.client() as cs:
            assert cp.cmd("INCRBY", "po:pn", "5") == 5
            p_info = cp.aa_info()
            sid = p_info["aa_shard_id"]
            old_ep = int(p_info["aa_failover_epoch"])
            old_rid = p_info["aa_origin_replid"]
            cutover_off = parse_v_repl2(p_info["v_repl2"])[sid][3]
            cs.cmd("REPLICAOF", "127.0.0.1", str(primary.port))
            wait_until(
                lambda: cs.cmd_str("GET", "po:pn") == "5" and cs.aa_info()["aa_shard_id"] == sid,
                timeout=8.0,
                desc="standby synced primary po:pn=5 and inherited shard_id",
            )
            pre_promo_rid = cs.aa_info()["aa_origin_replid"]
            cs.cmd("REPLICAOF", "NO", "ONE")
            wait_until(
                lambda: int(cs.aa_info()["aa_failover_epoch"]) > old_ep
                and cs.aa_info()["aa_origin_replid"] != pre_promo_rid,
                timeout=6.0,
                desc="standby promoted with bumped epoch and rotated replid",
            )
            # Keep silent capture peer cap3 in region 3 connected so global_floor_hlc stays <= retired_hlc.
            # Request offset 0 on the post-promotion replid (v_repl2[sid] still holds the pre-promotion cutover offset).
            s_info = cs.aa_info()
            new_rid = s_info["aa_origin_replid"]
            new_ep = s_info["aa_failover_epoch"]
            cap3 = standby.client(timeout=5.0)
            try:
                replconf_aa_handshake(cap3, make_test_uuid(303), 3)
                cap3.send_raw(encode_resp("PSYNC_AA", make_test_uuid(303), "3" * 40, "0", "1", f"{sid}:{new_rid}:{new_ep}:0"))
                rep = cap3.read_line().decode("utf-8", errors="replace")
                assert rep.startswith(f"+CONTINUE_AA {sid} "), f"expected +CONTINUE_AA on post-promo replid off=0, got {rep!r}"
                rw_pre = parse_lineage_conf_v3(standby.lineage_path())["retired_writers_parsed"]
                old_tag = fnv1a64(pre_promo_rid.encode("ascii"))
                matching_pre = [x for x in rw_pre if x[0] == 1 and x[1] == old_ep and x[2] == old_tag]
                assert matching_pre, f"expected retired writer for promoted old epoch: {rw_pre}"
                pre_retired_hlc = matching_pre[0][3]
                orphan_hlc = max(pre_retired_hlc + 1000, hlc_pack(int(time.time() * 1000) + 50, 1))
                pn_plus_7 = struct.pack("<BB16sQHQQ", 5, 0, (7).to_bytes(16, "little"), 0, 0, 0, 0)
                orp_hdr = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA,
                    deployment_id=1,
                    dbid=0,
                    flags=(1 << AA_FLAG_CRDT_TYPE_SHIFT),
                    hlc=orphan_hlc,
                    shard_id=sid,
                    failover_epoch=old_ep,
                    origin_offset=cutover_off + 200,
                    origin_replid=pre_promo_rid,
                )
                with MockAAPeerServer(make_test_uuid(272), peer_deployment_id=272) as inj:
                    inj.attach(standby)
                    inj.send_frame("AAFRAME", orp_hdr, "po:pn", pn_plus_7)
                    wait_until(lambda: cs.cmd_str("GET", "po:pn") == "12", timeout=5.0, desc="pre-closure orphan applied")
                cap3.sock.settimeout(2.0)
                saw_split = False
                for _ in range(10):
                    msg = cap3.read_reply()
                    if isinstance(msg, list) and len(msg) >= 3 and msg[0].upper() == b"AAFRAME" and b"po:pn" in msg:
                        mh = unpack_aaframe_hdr_v4(msg[1])
                        if (mh["flags"] & AA_FLAG_SPLIT_RECONCILED) != 0 and mh["deployment_id"] == 1:
                            saw_split = True
                            break
                assert saw_split, "pre-closure live orphaned AA_OP_CRDT_DELTA was not re-emitted with SPLIT_RECONCILED"
                rw_post = parse_lineage_conf_v3(standby.lineage_path())["retired_writers_parsed"]
                matching_post = [x for x in rw_post if x[0] == 1 and x[1] == old_ep and x[2] == old_tag]
                assert matching_post and matching_post[0][3] >= orphan_hlc, (
                    f"retired_hlc did not extend to cover pre-closure orphan ({orphan_hlc}): {matching_post}"
                )
            finally:
                cap3.close()


def test_zero_freeze_fullsync_latency_and_convergence() -> None:
    """Load >=20,000 keys, assert AA INFO slice counters, LOADING_RDB, conflicting Phase-B, big keys & cleanup."""
    num_keys = 22000
    mid_writes = 200
    flush_slot = 777
    flush_tag_key = make_key_for_slot("zff", flush_slot)
    flush_tag = flush_tag_key[flush_tag_key.find("{") + 1 : flush_tag_key.find("}")]
    budget_args = [
        "--aa-fullsync-load-budget-us", "2000",
        "--aa-fullsync-load-max-keys", "256",
    ]
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, extra_args=budget_args) as sender,
        ValkeyNode(deployment_id=2, cluster_enabled=True, extra_args=budget_args) as receiver,
    ):
        with sender.client(timeout=15.0) as cs, receiver.client(timeout=15.0) as cr:
            cs.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            cr.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(cs)
            wait_cluster_ok(cr)
            batch = 500
            for base in range(0, num_keys, batch):
                end = min(base + batch, num_keys)
                cmds = [("SET", f"zf:init:{i}", f"val:{i:06d}") for i in range(base, end)]
                res = cs.cmd_pipeline(cmds)
                assert all(r == "OK" for r in res)
            flush_cmds = [("SET", f"zf:flush:{i}:{{{flush_tag}}}", f"fl{i}") for i in range(20)]
            assert all(r == "OK" for r in cs.cmd_pipeline(flush_cmds))
            assert cs.cmd("DBSIZE") == num_keys + 20

        stop_evt = threading.Event()
        saw_loading_rdb = threading.Event()
        sender_lat_ms: list[float] = []
        receiver_lat_ms: list[float] = []
        probe_errors: list[str] = []

        def probe_loop(node: ValkeyNode, out: list[float], tag: str) -> None:
            idx = 0
            try:
                with node.client(timeout=5.0) as c:
                    while not stop_evt.is_set():
                        op = idx % 3
                        t0 = time.perf_counter()
                        if op == 0:
                            r = c.cmd("PING")
                            assert r == "PONG", f"{tag} PING got {r!r}"
                        elif op == 1:
                            c.cmd("GET", f"zf:init:{idx % num_keys}")
                        else:
                            r = c.cmd("SET", f"zf:probe:{tag}:{idx % 50}", str(idx))
                            assert r == "OK", f"{tag} SET got {r!r}"
                        out.append((time.perf_counter() - t0) * 1000.0)
                        idx += 1
                        time.sleep(0.002)
            except Exception as exc:  # noqa: BLE001
                probe_errors.append(f"{tag}: {exc!r}")

        def state_poller() -> None:
            try:
                with receiver.client(timeout=5.0) as cp:
                    while not stop_evt.is_set():
                        if any("state=8 " in s for s in cp.cmd_str("AA", "PEER", "LIST")):
                            saw_loading_rdb.set()
                            return
                        time.sleep(0.002)
            except Exception:  # noqa: BLE001
                pass

        t_s = threading.Thread(target=probe_loop, args=(sender, sender_lat_ms, "sender"), daemon=True)
        t_r = threading.Thread(target=probe_loop, args=(receiver, receiver_lat_ms, "receiver"), daemon=True)
        t_st = threading.Thread(target=state_poller, daemon=True)
        t_s.start()
        t_r.start()
        t_st.start()
        sync_t0 = time.monotonic()
        u_sender = sender.fetch_shard_id()
        u_receiver = receiver.fetch_shard_id()
        try:
            with sender.client(timeout=10.0) as cs, receiver.client(timeout=10.0) as cr:
                assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", sender.port, u_sender) == "OK"
                # Stream conflicting writes, DELs, FLUSHSLOT, and mid-Phase-B keys on sender.
                for i in range(50):
                    assert cs.cmd("SET", f"zf:init:{i}", f"conflict:{i}") == "OK"
                for i in range(50, 100):
                    assert cs.cmd("DEL", f"zf:init:{i}") == 1
                assert cs.cmd("CLUSTER", "FLUSHSLOT", str(flush_slot)) == "OK"
                for i in range(mid_writes):
                    assert cs.cmd("SET", f"zf:mid:{i}", f"m{i}") == "OK"
                    if i % 20 == 0:
                        time.sleep(0.002)
                # Wait for receiver link ONLINE and full convergence.
                wait_until(
                    lambda: any("state=9 " in s for s in cr.cmd_str("AA", "PEER", "LIST")),
                    timeout=30.0,
                    interval=0.02,
                    desc="receiver FULLSYNC_AA reached ONLINE",
                )
                wait_until(
                    lambda: cr.cmd_str("GET", f"zf:init:{num_keys - 1}") == f"val:{num_keys - 1:06d}"
                    and cr.cmd_str("GET", f"zf:mid:{mid_writes - 1}") == f"m{mid_writes - 1}"
                    and cr.cmd("GET", f"zf:flush:0:{{{flush_tag}}}") is None,
                    timeout=15.0,
                    interval=0.05,
                    desc="initial + conflicting Phase-B writes + FLUSHSLOT converged on receiver",
                )
                sync_dt = time.monotonic() - sync_t0
                # Also connect sender -> receiver for reverse convergence of zf:probe:receiver:*.
                assert cs.cmd("AA", "PEER", "ADD", "127.0.0.1", receiver.port, u_receiver) == "OK"
                stop_evt.set()
                t_s.join(timeout=3.0)
                t_r.join(timeout=3.0)
                t_st.join(timeout=3.0)

                # Verify AA INFO slice counters and LOADING_RDB observation.
                r_info = cr.aa_info()
                load_slices = int(r_info.get("fullsync_load_slices", "0"))
                load_keys = int(r_info.get("fullsync_load_keys", "0"))
                load_max_us = int(r_info.get("fullsync_load_max_slice_us", "0"))
                assert load_slices >= 5, f"expected fullsync_load_slices >= 5, got {load_slices} ({r_info})"
                assert load_keys >= num_keys, f"expected fullsync_load_keys >= {num_keys}, got {load_keys}"
                assert saw_loading_rdb.is_set(), "never observed peer state=8 (LOADING_RDB) during active probes"

                # Verify 100% of initial, conflicting, deleted, flushed, and mid-Phase-B keys.
                from aa_testlib import crc16_slot as _crc16_slot
                for base in range(0, num_keys, 1000):
                    end = min(base + 1000, num_keys)
                    got = cr.cmd_pipeline([("GET", f"zf:init:{i}") for i in range(base, end)])
                    for off, val in enumerate(got):
                        k_idx = base + off
                        if _crc16_slot(f"zf:init:{k_idx}") == flush_slot:
                            assert val is None, f"FLUSHSLOT key zf:init:{k_idx} (slot {flush_slot}) survived: {val!r}"
                        elif k_idx < 50:
                            exp = f"conflict:{k_idx}".encode("ascii")
                            assert val == exp, f"conflict mismatch zf:init:{k_idx}: got {val!r} != {exp!r}"
                        elif k_idx < 100:
                            assert val is None, f"deleted zf:init:{k_idx} resurrected: {val!r}"
                        else:
                            exp = f"val:{k_idx:06d}".encode("ascii")
                            assert val == exp, f"missing/mismatch zf:init:{k_idx}: got {val!r} != {exp!r}"
                flush_got = cr.cmd_pipeline([("GET", f"zf:flush:{i}:{{{flush_tag}}}") for i in range(20)])
                assert all(v is None for v in flush_got), f"FLUSHSLOT keys survived on receiver: {flush_got!r}"
                mid_got = cr.cmd_pipeline([("GET", f"zf:mid:{i}") for i in range(mid_writes)])
                for i, val in enumerate(mid_got):
                    exp = f"m{i}".encode("ascii")
                    assert val == exp, f"missing/mismatch zf:mid:{i}: got {val!r} != {exp!r}"

                # Reverse convergence check for receiver probe writes.
                wait_until(
                    lambda: any("state=9 " in s for s in cs.cmd_str("AA", "PEER", "LIST")),
                    timeout=10.0,
                    desc="sender reverse link ONLINE",
                )
                probe_expect = cr.cmd_pipeline([("GET", f"zf:probe:receiver:{i}") for i in range(50)])
                wait_until(
                    lambda: cs.cmd_pipeline([("GET", f"zf:probe:receiver:{i}") for i in range(50)]) == probe_expect,
                    timeout=10.0,
                    desc="zf:probe:receiver:* reverse converged to sender",
                )
                assert sender.proc is not None and receiver.proc is not None
                assert not defunct_child_pids(sender.proc.pid), "defunct child left on sender"
                assert not defunct_child_pids(receiver.proc.pid), "defunct child left on receiver"
                assert not temp_aa_files(sender.data_dir), f"leftover temp-aa files on sender: {temp_aa_files(sender.data_dir)}"
                assert not temp_aa_files(receiver.data_dir), f"leftover temp-aa files on receiver: {temp_aa_files(receiver.data_dir)}"
        finally:
            stop_evt.set()
            t_s.join(timeout=3.0)
            t_r.join(timeout=3.0)
            t_st.join(timeout=3.0)

        assert not probe_errors, f"probe errors during FULLSYNC_AA: {probe_errors}"
        assert len(sender_lat_ms) >= 5 and len(receiver_lat_ms) >= 5, (
            f"too few probes collected: sender={len(sender_lat_ms)} receiver={len(receiver_lat_ms)}"
        )
        s_p50 = percentile(sender_lat_ms, 50)
        s_p95 = percentile(sender_lat_ms, 95)
        s_p99 = percentile(sender_lat_ms, 99)
        s_max = max(sender_lat_ms)
        r_p50 = percentile(receiver_lat_ms, 50)
        r_p95 = percentile(receiver_lat_ms, 95)
        r_p99 = percentile(receiver_lat_ms, 99)
        r_max = max(receiver_lat_ms)
        print(
            f"  [LATENCY] zero-freeze FULLSYNC_AA ({num_keys} init + {mid_writes} mid keys, {sync_dt:.2f}s, "
            f"slices={load_slices}, load_keys={load_keys}, max_slice_us={load_max_us}): "
            f"sender n={len(sender_lat_ms)} p50={s_p50:.2f}ms p95={s_p95:.2f}ms p99={s_p99:.2f}ms max={s_max:.2f}ms | "
            f"receiver n={len(receiver_lat_ms)} p50={r_p50:.2f}ms p95={r_p95:.2f}ms p99={r_p99:.2f}ms max={r_max:.2f}ms"
        )
        assert s_max < 50.0, f"sender max latency {s_max:.2f}ms >= 50.0ms"
        assert r_max < 50.0, f"receiver max latency {r_max:.2f}ms >= 50.0ms"

    # Big-key / large CRDT Hash sub-test (10 MiB string + 50k-field CRDT Hash).
    big_str_len = 10 * 1024 * 1024
    big_payload = (b"0123456789abcdef" * (big_str_len // 16))
    big_hash_fields = 50000
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=budget_args) as bs,
        ValkeyNode(deployment_id=2, load_crdt=True, extra_args=budget_args) as br,
    ):
        with bs.client(timeout=20.0) as cs:
            assert cs.cmd("SET", "big:str", big_payload) == "OK"
            for base in range(0, big_hash_fields, 1000):
                args: list[str] = ["HSET", "big:hash"]
                for i in range(base, min(base + 1000, big_hash_fields)):
                    args.append(f"f{i}")
                    args.append(f"v{i}")
                cs.cmd(*args)
            assert cs.cmd("HLEN", "big:hash") == big_hash_fields

        big_stop = threading.Event()
        big_lat_ms: list[float] = []
        big_probe_errors: list[str] = []

        def big_probe() -> None:
            try:
                with br.client(timeout=10.0) as cp:
                    while not big_stop.is_set():
                        t0 = time.perf_counter()
                        assert cp.cmd("PING") == "PONG"
                        big_lat_ms.append((time.perf_counter() - t0) * 1000.0)
                        time.sleep(0.005)
            except Exception as exc:  # noqa: BLE001
                big_probe_errors.append(repr(exc))

        bt = threading.Thread(target=big_probe, daemon=True)
        bt.start()
        u_bs = bs.fetch_shard_id()
        try:
            with br.client(timeout=30.0) as cr:
                assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", bs.port, u_bs) == "OK"
                wait_until(
                    lambda: any("state=9 " in s for s in cr.cmd_str("AA", "PEER", "LIST"))
                    and cr.cmd("STRLEN", "big:str") == big_str_len
                    and cr.cmd("HLEN", "big:hash") == big_hash_fields,
                    timeout=30.0,
                    interval=0.05,
                    desc="big-key 10MiB string + 50k CRDT hash synced",
                )
                assert cr.cmd("GET", "big:str") == big_payload
                assert cr.cmd_str("HGET", "big:hash", "f0") == "v0"
                assert cr.cmd_str("HGET", "big:hash", f"f{big_hash_fields - 1}") == f"v{big_hash_fields - 1}"
        finally:
            big_stop.set()
            bt.join(timeout=3.0)
        assert not big_probe_errors, f"big_probe thread failed: {big_probe_errors}"
        assert len(big_lat_ms) >= 1, "big_probe recorded zero latency samples"
        assert bs.proc is not None and br.proc is not None
        assert not defunct_child_pids(bs.proc.pid) and not defunct_child_pids(br.proc.pid)
        assert not temp_aa_files(bs.data_dir) and not temp_aa_files(br.data_dir)
        print(
            f"  [LATENCY] zero-freeze big-key (10MiB str + {big_hash_fields} CRDT hash fields): "
            f"receiver n={len(big_lat_ms)} p50={percentile(big_lat_ms, 50):.2f}ms "
            f"p99={percentile(big_lat_ms, 99):.2f}ms max={max(big_lat_ms) if big_lat_ms else 0.0:.2f}ms"
        )


def test_cme_non_failover_epoch_bump_case1_psync() -> None:
    """Non-failover configEpoch bump keeps +CONTINUE_AA, advances old-epoch v_repl, handles restart+ASM, and owner-folds."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d1 = Path(td) / "r1"
        r1 = ValkeyNode(
            data_dir=d1,
            deployment_id=2,  # Non-canonical region (> 1) so owning primary MUST fold its own slot!
            cluster_enabled=True,
            load_crdt=True,
            extra_args=["--appendonly", "yes", "--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
        )
        r2 = ValkeyNode(
            deployment_id=1,  # Canonical region (< 2)
            cluster_enabled=True,
            load_crdt=True,
            extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
        )
        try:
            r1.start()
            r2.start()
            with r1.client() as c1, r2.client() as c2:
                c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c1)
                wait_cluster_ok(c2)
                c1.cmd("CLUSTER", "BUMPEPOCH")
                ep1 = int(c1.aa_info()["aa_failover_epoch"])
                assert ep1 >= 1
            sids = connect_mesh([r1, r2])
            sid1, sid2 = sids[r1], sids[r2]
            with r1.client() as c1, r2.client() as c2:
                replid1 = c1.aa_info()["aa_origin_replid"]
                assert c1.cmd("SET", "cb:k1", "v1") == "OK"
                assert c1.cmd("INCRBY", "cb:pn", "10") == 10
                assert c1.cmd("HINCRBY", "cb:h", "f", "7") == 7
                wait_until(
                    lambda: c2.cmd_str("GET", "cb:k1") == "v1"
                    and c2.cmd_str("GET", "cb:pn") == "10"
                    and c2.cmd_str("HGET", "cb:h", "f") == "7",
                    timeout=8.0,
                    desc="initial CME writes converged",
                )
                off_after_ep1 = parse_v_repl2(c1.aa_info().get("v_repl2", ""))[sid1][3]

                # BUMPEPOCH (non-failover): meet a peer with higher configEpoch so Valkey BUMPEPOCH genuinely advances ep1 -> ep2.
                with ValkeyNode(deployment_id=2, cluster_enabled=True) as ep_peer:
                    with ep_peer.client() as cep:
                        cep.cmd("CLUSTER", "SET-CONFIG-EPOCH", str(ep1 + 1))
                        c1.cmd("CLUSTER", "MEET", "127.0.0.1", str(ep_peer.port), str(ep_peer.bus_port))
                        wait_cluster_nodes(c1, 2)
                        wait_until(lambda: int(c1.cmd_str("CLUSTER", "INFO").split("cluster_current_epoch:")[1].splitlines()[0]) >= ep1 + 1, timeout=6.0, desc="gossip currentEpoch")
                        c1.cmd("CLUSTER", "BUMPEPOCH")
                        c1.cmd("CLUSTER", "FORGET", cep.cmd_str("CLUSTER", "MYID"))
                ep2 = int(c1.aa_info()["aa_failover_epoch"])
                assert ep2 > ep1, f"expected ep2 > ep1, got {ep1} -> {ep2}"
                assert c1.aa_info()["aa_origin_replid"] == replid1
                rw_list = parse_lineage_conf_v3(r1.lineage_path())["retired_writers_parsed"]
                assert any(reg == 2 and wep == ep1 and owned == 1 for reg, wep, _tag, _hlc, owned in rw_list), (
                    f"missing self_owned retired writer for ep1={ep1}: {rw_list}"
                )

                # Non-canonical owning primary r1 (region 2) folds its own retired slot via OP_ARCHIVE
                # (run BEFORE synthetic peers connect so they don't pin global_floor_hlc=0).
                assert c1.cmd("SET", "cb:k2", "v2") == "OK"
                wait_until(lambda: c2.cmd_str("GET", "cb:k2") == "v2", timeout=8.0, desc="post-bump write converged")
                wait_until(
                    lambda: int(c1.aa_info()["crdt_archived_slots_total"]) >= 2,
                    timeout=10.0,
                    desc="non-canonical owner r1 folded own (2, ep1, H(replid1)) PN + HF_PN slots via OP_ARCHIVE",
                )
                assert c1.cmd_str("GET", "cb:pn") == "10" and c2.cmd_str("GET", "cb:pn") == "10"
                assert c1.cmd_str("HGET", "cb:h", "f") == "7" and c2.cmd_str("HGET", "cb:h", "f") == "7"

                # Case 1 +CONTINUE_AA using pre-bump ep1 and same replid1.
                with r1.client() as cr:
                    replconf_aa_handshake(cr, make_test_cluster_shard_id(77), 3)
                    cr.send_raw(
                        encode_resp(
                            "PSYNC_AA", make_test_cluster_shard_id(77), "7" * 40, "0", "1",
                            f"{sid1}:{replid1}:{ep1}:{off_after_ep1}",
                        )
                    )
                    rep = cr.read_line().decode("utf-8", errors="replace")
                    assert rep.startswith(f"+CONTINUE_AA {sid1} {replid1} {ep2} 1 "), (
                        f"expected Case 1 +CONTINUE_AA after BUMPEPOCH, got {rep!r}"
                    )

                # Delayed old-epoch frame on same replid still advances foreign v_repl cursor.
                syn_sid = make_test_cluster_shard_id(91)
                syn_rid = "9" * AA_REPLID_SIZE
                now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
                tmp_a = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=9, dbid=0, flags=0, hlc=now_hlc,
                    shard_id=syn_sid, failover_epoch=5, origin_offset=0, origin_replid=syn_rid,
                )
                canon_a = len(encode_resp("AAFRAME", tmp_a, "SET", "vr:a", "1"))
                h_hi = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=9, dbid=0, flags=0, hlc=now_hlc,
                    shard_id=syn_sid, failover_epoch=5, origin_offset=canon_a, origin_replid=syn_rid,
                )
                tmp_hdr = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=9, dbid=0, flags=0, hlc=now_hlc + 1,
                    shard_id=syn_sid, failover_epoch=4, origin_offset=0, origin_replid=syn_rid,
                )
                canon_len = len(encode_resp("AAFRAME", tmp_hdr, "SET", "vr:b", "2"))
                h_lo = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, deployment_id=9, dbid=0, flags=0, hlc=now_hlc + 1,
                    shard_id=syn_sid, failover_epoch=4, origin_offset=canon_a + canon_len, origin_replid=syn_rid,
                )
                with MockAAPeerServer(syn_sid, peer_deployment_id=9, peer_replid=syn_rid, epoch=5) as p_syn:
                    p_syn.attach(r1)
                    p_syn.send_raw(encode_resp("AAFRAME", h_hi, "SET", "vr:a", "1"))
                    wait_until(
                        lambda: syn_sid in parse_v_repl2(c1.aa_info()["v_repl2"])
                        and parse_v_repl2(c1.aa_info()["v_repl2"])[syn_sid][3] == canon_a,
                        timeout=4.0,
                        desc="syn_sid initial frame advanced v_repl",
                    )
                    p_syn.send_raw(encode_resp("AAFRAME", h_lo, "SET", "vr:b", "2"))
                    wait_until(
                        lambda: parse_v_repl2(c1.aa_info()["v_repl2"])[syn_sid][3] == canon_a + canon_len,
                        timeout=4.0,
                        desc="older-epoch frame on same replid advanced v_repl cursor",
                    )

                # Post-bump write + peer ack progress (lineage_ok) converges without FULLSYNC_AA.
                assert c1.cmd("SET", "cb:k3", "v3") == "OK"
                wait_until(lambda: c2.cmd_str("GET", "cb:k3") == "v3", timeout=8.0, desc="post-bump cb:k3 converged")
                assert int(c1.aa_info()["aa_active_fullsyncs"]) == 0
                assert c2.aa_info()["v_repl2"].find(f"{sid1}@2={replid1}:") != -1, (
                    f"unexpected replid/FULLSYNC_AA after non-failover bump: {c2.aa_info()['v_repl2']}"
                )

                # Restart between write at ep2 and non-failover BUMPEPOCH (ep2 -> ep3) still restores aa_emitted_at_epoch & retires ep2.
                assert c1.cmd("INCRBY", "cb:pn", "5") == 15
                c1.cmd("SAVE")
            r1.stop(cleanup_dir=False)

            r1 = ValkeyNode(
                data_dir=d1,
                deployment_id=2,
                cluster_enabled=True,
                load_crdt=True,
                extra_args=["--appendonly", "yes", "--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
            )
            r1.start()
            with r1.client() as c1, r2.client() as c2:
                assert c2.cmd("AA", "PEER", "LIST") is not None
                with ValkeyNode(deployment_id=2, cluster_enabled=True) as ep_peer2:
                    with ep_peer2.client() as cep2:
                        cep2.cmd("CLUSTER", "SET-CONFIG-EPOCH", str(ep2 + 1))
                        c1.cmd("CLUSTER", "MEET", "127.0.0.1", str(ep_peer2.port), str(ep_peer2.bus_port))
                        wait_cluster_nodes(c1, 2)
                        wait_until(lambda: int(c1.cmd_str("CLUSTER", "INFO").split("cluster_current_epoch:")[1].splitlines()[0]) >= ep2 + 1, timeout=6.0, desc="gossip currentEpoch 2")
                        c1.cmd("CLUSTER", "BUMPEPOCH")
                        c1.cmd("CLUSTER", "FORGET", cep2.cmd_str("CLUSTER", "MYID"))
                ep3 = int(c1.aa_info()["aa_failover_epoch"])
                assert ep3 > ep2, f"expected ep3 > ep2, got {ep2} -> {ep3}"
                rw_after = parse_lineage_conf_v3(r1.lineage_path())["retired_writers_parsed"]
                assert any(reg == 2 and wep == ep2 and owned == 1 for reg, wep, _tag, _hlc, owned in rw_after), (
                    f"restart between write & bump failed to retire ep2={ep2}: {rw_after}"
                )
                # Real ASM slot migration (CLUSTER MIGRATESLOTS) triggers bump cleanly too.
                with ValkeyNode(deployment_id=2, cluster_enabled=True, load_crdt=True) as r1_peer:
                    with r1_peer.client() as cp:
                        c1.cmd("CLUSTER", "MEET", "127.0.0.1", str(r1_peer.port), str(r1_peer.bus_port))
                        wait_cluster_nodes(c1, 2)
                        wait_cluster_nodes(cp, 2)
                        wait_cluster_ok(c1)
                        peer_id = cp.cmd_str("CLUSTER", "MYID")
                        slot = 321
                        c1.cmd("SET", make_key_for_slot("asm", slot), "v")
                        assert c1.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", str(slot), str(slot), "NODE", peer_id) == "OK"
                        wait_until(
                            lambda: any("success" in str(e).lower() for e in (c1.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])),
                            timeout=12.0,
                            desc="ASM migration completed",
                        )
                        assert int(cp.aa_info()["aa_failover_epoch"]) >= ep3
        finally:
            r1.stop(cleanup_dir=False)
            r2.stop(cleanup_dir=True)

def test_cme_boot_empty_configepoch_zero() -> None:
    """Fresh CME configEpoch==0 supports CRDT writes, stamps epoch=0 on wire/v_repl2, and bumps 0->1 cleanly."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, load_crdt=True) as n1,
        ValkeyNode(deployment_id=2, cluster_enabled=True, load_crdt=True) as n2,
    ):
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1)
            wait_cluster_ok(c2)
            assert int(c1.aa_info()["aa_failover_epoch"]) == 0
            assert c1.cmd("INCRBY", "z:pn", "5") == 5
            assert c1.cmd("SADD", "z:os", "a") == 1
            assert c1.cmd("HINCRBY", "z:h", "cnt", "3") == 3
        sids = connect_mesh([n1, n2])
        sid1 = sids[n1]
        with n1.client() as c1, n2.client() as c2:
            wait_until(
                lambda: c2.cmd_str("GET", "z:pn") == "5"
                and c2.cmd_str("SMEMBERS", "z:os") == ["a"]
                and c2.cmd_str("HGET", "z:h", "cnt") == "3",
                timeout=8.0,
                desc="configEpoch==0 CRDT writes replicated",
            )
            vr2 = parse_v_repl2(c2.aa_info()["v_repl2"])
            assert vr2[sid1][2] == 0, f"expected v_repl2 epoch==0, got {vr2[sid1]}"

            # Explicit literal epoch=0 PN delta via AAFRAME v4.
            pn0 = struct.pack("<BB16sQHQQ", 5, 0, (9).to_bytes(16, "little"), 0, 0, 0, 0)
            h0 = pack_aaframe_hdr_v4(
                AA_OP_CRDT_DELTA, deployment_id=7, dbid=0, flags=1 << AA_FLAG_CRDT_TYPE_SHIFT,
                hlc=hlc_pack(int(time.time() * 1000) + 10, 1), shard_id=make_test_cluster_shard_id(7),
                failover_epoch=0, origin_offset=1, origin_replid="7" * AA_REPLID_SIZE,
            )
            with MockAAPeerServer(make_test_cluster_shard_id(7), peer_deployment_id=7, peer_replid="7" * AA_REPLID_SIZE) as inj:
                inj.attach(n1)
                inj.send_frame("AAFRAME", h0, "z:pn0", pn0)
                wait_until(lambda: c1.cmd_str("GET", "z:pn0") == "9", timeout=5.0, desc="z:pn0 applied")

            # Bump 0 -> 1 and confirm subsequent writes replicate and old epoch 0 was retired with self_owned=1.
            c1.cmd("CLUSTER", "BUMPEPOCH")
            assert int(c1.aa_info()["aa_failover_epoch"]) == 1
            rw = parse_lineage_conf_v3(n1.lineage_path())["retired_writers_parsed"]
            assert any(reg == 1 and wep == 0 and owned == 1 for reg, wep, _t, _h, owned in rw), (
                f"expected retired writer for epoch 0 -> 1, got {rw}"
            )
            assert c1.cmd("INCRBY", "z:pn", "7") == 12
            wait_until(lambda: c2.cmd_str("GET", "z:pn") == "12", timeout=8.0, desc="post 0->1 bump converged")

def test_cross_mode_cme_and_standalone_peering() -> None:
    """40-hex CME node and 36-char UUIDv4 standalone node peer cleanly with disjoint aaShardId kinds."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True, load_crdt=True) as cme,
        ValkeyNode(deployment_id=2, cluster_enabled=False, load_crdt=True) as std,
    ):
        with cme.client() as cc:
            cc.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(cc)
        sids = connect_mesh([cme, std])
        c_sid, s_sid = sids[cme], sids[std]
        assert len(c_sid) == 40 and is_valid_cluster_shard_id(c_sid)
        assert len(s_sid) == 36 and is_valid_uuid_v4(s_sid)
        with cme.client() as cc, std.client() as cs:
            assert cc.aa_info()["aa_shard_id_kind"] == "cluster_hex40"
            assert cs.aa_info()["aa_shard_id_kind"] == "uuid4"
            assert cc.cmd("SET", "xm:str1", "from_cme") == "OK"
            assert cs.cmd("SET", "xm:str2", "from_std") == "OK"
            assert cc.cmd("INCRBY", "xm:pn", "11") == 11
            assert cs.cmd("INCRBY", "xm:pn", "17") in (17, 28)
            assert cc.cmd("SADD", "xm:os", "a") == 1
            assert cs.cmd("SADD", "xm:os", "b") == 1
            wait_until(
                lambda: cs.cmd_str("GET", "xm:str1") == "from_cme"
                and cc.cmd_str("GET", "xm:str2") == "from_std"
                and cc.cmd_str("GET", "xm:pn") == "28"
                and cs.cmd_str("GET", "xm:pn") == "28"
                and sorted(cc.cmd_str("SMEMBERS", "xm:os")) == ["a", "b"]
                and sorted(cs.cmd_str("SMEMBERS", "xm:os")) == ["a", "b"],
                timeout=8.0,
                desc="cross-mode CME + standalone convergence",
            )
            vr_c = parse_v_repl2(cc.aa_info()["v_repl2"])
            assert c_sid in vr_c and s_sid in vr_c
            cc.cmd("SAVE")
            chk = subprocess.run([str(VALKEY_CHECK_RDB), str(cme.data_dir / "dump.rdb")], capture_output=True, text=True, check=False)
            assert chk.returncode == 0, f"valkey-check-rdb failed on cross-mode RDB: {chk.stdout} {chk.stderr}"

def test_v3_contract_edge_regressions() -> None:
    """(a) Mid-bump crash + R1->R2 fold; (b) rogue 3rd 0-slot primary; (c) -AAOVERFLOW_CAP backoff; (d) save-error rollback/abort."""
    # (a) Mid-bump crash (nodes.conf bumped 1->2 while aa-lineage.conf stayed behind) + R1->R2 HA fold.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d1 = Path(td) / "r1"
        r1 = ValkeyNode(
            data_dir=d1, deployment_id=2, cluster_enabled=True, load_crdt=True,
            extra_args=["--repl-diskless-sync-delay", "0", "--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
        )
        r2 = ValkeyNode(
            deployment_id=1, cluster_enabled=True, load_crdt=True,
            extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
        )
        try:
            r1.start()
            r2.start()
            with r1.client() as c1, r2.client() as c2:
                c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c1)
                wait_cluster_ok(c2)
                c1.cmd("CLUSTER", "BUMPEPOCH")
                assert int(c1.aa_info()["aa_failover_epoch"]) == 1
                assert c1.cmd("INCRBY", "mb:pn", "11") == 11
                c1.cmd("SAVE")
                rid1 = c1.aa_info()["aa_origin_replid"]
            r1.stop(cleanup_dir=False)

            # Simulate crash strictly between clusterSaveConfigSync(2) and aaOnConfigEpochBump(1,2).
            nc_path = d1 / "nodes.conf"
            nc = nc_path.read_text(encoding="utf-8")
            nc_bumped = re.sub(r"(myself,master - 0 0 )1( connected)", r"\g<1>2\g<2>", nc)
            assert nc_bumped != nc, f"failed to bump epoch in nodes.conf:\n{nc}"
            nc_bumped = re.sub(r"vars currentEpoch 1", "vars currentEpoch 2", nc_bumped)
            nc_path.write_text(nc_bumped, encoding="utf-8")

            r1 = ValkeyNode(
                data_dir=d1, deployment_id=2, cluster_enabled=True, load_crdt=True,
                extra_args=["--repl-diskless-sync-delay", "0", "--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
            )
            r1.start()
            rw = parse_lineage_conf_v3(r1.lineage_path())["retired_writers_parsed"]
            assert any(reg == 2 and wep == 1 and owned == 1 for reg, wep, _t, _h, owned in rw), (
                f"mid-bump crash boot did not stage self_owned=1 retired writer for (2,1): {rw}"
            )
            with ValkeyNode(
                deployment_id=2, cluster_enabled=True, load_crdt=True,
                extra_args=["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"],
            ) as rep:
                setup_cme_primary_replica(r1, rep, assign_slots=False)
                with rep.client() as cr, r2.client() as c2:
                    assert cr.cmd("CLUSTER", "FAILOVER", "FORCE") == "OK"
                    wait_until(
                        lambda: "master" in [ln for ln in cr.cmd_str("CLUSTER", "NODES").splitlines() if "myself" in ln][0],
                        timeout=8.0,
                        desc="R1->R2 failover complete",
                    )
                    rep_sid = cr.aa_info()["aa_shard_id"]
                    r2_sid = c2.aa_info()["aa_shard_id"]
                    assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", r2.port, r2_sid) == "OK"
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", rep.port, rep_sid) == "OK"
                    wait_until(
                        lambda: any("state=9 " in s for s in cr.cmd_str("AA", "PEER", "LIST"))
                        and any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                        timeout=6.0,
                        desc="promoted R2 and region 1 peered ONLINE",
                    )
                    # Emit one post-failover write so promoted R2's own origin_stable_horizon advances past retired_hlc.
                    assert cr.cmd("SET", make_key_for_slot("kick", 1), "1") == "OK"
                    wait_until(
                        lambda: int(cr.aa_info()["crdt_archived_slots_total"]) >= 1,
                        timeout=10.0,
                        desc="promoted R2 inherited self_owned=1 and folded (2,1,H(R1))",
                    )
                    assert cr.cmd_str("GET", "mb:pn") == "11" and c2.cmd_str("GET", "mb:pn") == "11"
        finally:
            r1.stop(cleanup_dir=False)
            r2.stop(cleanup_dir=True)

    # (b) Rogue 3rd 0-slot lower-epoch primary is NOT excluded by aa_failover_former_primary grace.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d_p = Path(td) / "p"
        d_r = Path(td) / "r"
        d_rogue = Path(td) / "rogue"
        with (
            ValkeyNode(data_dir=d_p, deployment_id=1, cluster_enabled=True, extra_args=["--repl-diskless-sync-delay", "0", "--cluster-node-timeout", "5000"]) as p,
            ValkeyNode(data_dir=d_r, deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "5000"]) as r,
        ):
            with p.client() as cp_init:
                cp_init.cmd("CLUSTER", "SET-CONFIG-EPOCH", "1")
            setup_cme_primary_replica(p, r)
            with p.client() as cp, r.client() as cr:
                sid = cp.aa_info()["aa_shard_id"]
                wait_until(lambda: int(cr.aa_info()["aa_failover_epoch"]) == 1, timeout=8.0, desc="replica ep=1")
            rogue_port = alloc_free_port()
            rogue_node = ValkeyNode(data_dir=d_rogue, port=rogue_port, deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "5000"])
            rogue_node.start()
            try:
                old_rg_sid = rogue_node.fetch_shard_id()
                rogue_node.stop(cleanup_dir=False)
                _replace_shard_id_in_nodes_conf(d_rogue / "nodes.conf", old_rg_sid, sid)
                rg_lin = (d_rogue / "aa-lineage.conf").read_text(encoding="utf-8")
                rg_body = "".join(
                    (f"shard_id {sid}\n" if ln.startswith("shard_id ") else ln)
                    for ln in rg_lin.splitlines(keepends=True)
                    if not ln.startswith("checksum ")
                ).encode("utf-8")
                (d_rogue / "aa-lineage.conf").write_bytes(rg_body + f"checksum {crc64_valkey(rg_body, 0):016x}\n".encode("ascii"))
                rogue_node = ValkeyNode(data_dir=d_rogue, port=rogue_port, deployment_id=1, cluster_enabled=True, extra_args=["--cluster-node-timeout", "5000"])
                rogue_node.start()
                with r.client() as cr:
                    assert cr.cmd("CLUSTER", "FAILOVER", "FORCE") == "OK"
                    wait_until(
                        lambda: "master" in [ln for ln in cr.cmd_str("CLUSTER", "NODES").splitlines() if "myself" in ln][0],
                        timeout=6.0,
                        desc="r promoted",
                    )
                    assert cr.aa_info()["aa_topology_fenced"] == "0"
                    cr.cmd("CLUSTER", "MEET", "127.0.0.1", str(rogue_node.port), str(rogue_node.bus_port))
                    wait_until(
                        lambda: cr.aa_info()["aa_topology_fenced"] == "1",
                        timeout=6.0,
                        desc="rogue 3rd 0-slot lower-epoch primary triggered aa_topology_fenced",
                    )
            finally:
                rogue_node.stop(cleanup_dir=False)

    # (c) -AAOVERFLOW_CAP triggers jittered backoff with 0 fork storm.
    times: list[float] = []

    def ovcap_handler(conn, _idx: int) -> None:
        buf = bytearray()
        while True:
            argv = read_resp_command_from_sock(conn, buf)
            cmd = argv[0].decode("ascii", errors="replace").upper()
            if cmd == "PING":
                times.append(time.monotonic())
                conn.sendall(b"+PONG\r\n")
            elif cmd == "REPLCONF":
                if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                    conn.sendall(b"+OK 3\r\n")
                else:
                    conn.sendall(b"+OK\r\n")
            elif cmd == "PSYNC_AA":
                conn.sendall(b"-AAOVERFLOW_CAP path exceeds 64 deployments >=65\r\n")
                return
            else:
                conn.sendall(b"+OK\r\n")

    with WirePeerServer(ovcap_handler) as wp, ValkeyNode(deployment_id=65) as n65:
        with n65.client() as c:
            assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, make_test_uuid(66)) == "OK"
            wait_until(
                lambda: any("last_error=overflow-cap" in s for s in c.cmd_str("AA", "PEER", "LIST"))
                and len(times) >= 2,
                timeout=8.0,
                desc="-AAOVERFLOW_CAP recorded last_error=overflow-cap and backed off",
            )
            assert times[1] - times[0] >= 0.08, f"tight storm on -AAOVERFLOW_CAP: {(times[1] - times[0]) * 1000:.1f}ms"
            assert int(c.aa_info()["aa_active_fullsyncs"]) == 0
            assert n65.proc is not None and not defunct_child_pids(n65.proc.pid)

    # (d) clusterSaveConfigSync() failure rolls back configEpoch; clusterReset() save failure aborts exit(1).
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        cfg_dir = Path(td) / "cfg"
        cfg_dir.mkdir()
        cfg_file = cfg_dir / "nodes.conf"
        n_sv = ValkeyNode(
            data_dir=Path(td) / "data",
            deployment_id=1,
            cluster_enabled=True,
            extra_args=["--cluster-config-file", str(cfg_file)],
        )
        try:
            n_sv.start()
            with n_sv.client() as c:
                c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c)
                c.cmd("CLUSTER", "BUMPEPOCH")
                ep_before = int(c.aa_info()["aa_failover_epoch"])
                assert ep_before == 1
                assert c.cmd("SET", make_key_for_slot("sv", 1), "val") == "OK"
                # Meet a higher-epoch peer so the second BUMPEPOCH genuinely enters clusterSaveConfigSync().
                with ValkeyNode(deployment_id=1, cluster_enabled=True) as hi_peer:
                    with hi_peer.client() as ch:
                        ch.cmd("CLUSTER", "SET-CONFIG-EPOCH", str(ep_before + 1))
                        c.cmd("CLUSTER", "MEET", "127.0.0.1", str(hi_peer.port), str(hi_peer.bus_port))
                        wait_cluster_nodes(c, 2)
                        wait_until(
                            lambda: int(c.cmd_str("CLUSTER", "INFO").split("cluster_current_epoch:")[1].splitlines()[0]) >= ep_before + 1,
                            timeout=6.0,
                            desc="sv node learned currentEpoch >= ep_before + 1",
                        )
                        c.cmd("CLUSTER", "FORGET", ch.cmd_str("CLUSTER", "MYID"))
                os.chmod(cfg_file, 0o444)
                os.chmod(cfg_dir, 0o555)
                try:
                    c.cmd("CLUSTER", "BUMPEPOCH")
                    assert "Failed to persist nodes.conf on configEpoch bump; rolling back" in n_sv.read_log(), (
                        f"BUMPEPOCH did not trigger clusterSaveConfigSync() rollback path:\n{n_sv.read_log_tail(800)}"
                    )
                    assert int(c.aa_info()["aa_failover_epoch"]) == ep_before, (
                        f"configEpoch not rolled back on clusterSaveConfigSync() failure: {ep_before} -> {c.aa_info()['aa_failover_epoch']}"
                    )
                    assert parse_lineage_conf_v3(n_sv.lineage_path())["retired_writers_parsed"] == []
                    # Delete the key written for the BUMPEPOCH rollback check so Valkey allows CLUSTER RESET HARD.
                    assert c.cmd("DEL", make_key_for_slot("sv", 1)) == 1
                    # CLUSTER RESET HARD with unwritable nodes.conf must fail closed with exit(1).
                    try:
                        c.cmd("CLUSTER", "RESET", "HARD")
                        raise AssertionError("CLUSTER RESET HARD returned OK despite unwritable nodes.conf!")
                    except (ConnectionError, OSError):
                        pass
                    rc_rst = n_sv.wait_exit(timeout=5.0)
                    assert rc_rst == 1, f"expected exit(1) on CLUSTER RESET save failure, got {rc_rst}"
                finally:
                    os.chmod(cfg_dir, 0o755)
                    if cfg_file.exists():
                        os.chmod(cfg_file, 0o644)
        finally:
            n_sv.stop(cleanup_dir=False)

def test_deployment_id_compat_and_conflicts() -> None:
    """Check the single identity setting separately from wire and storage compatibility."""
    from aa_testlib import VALKEY_SERVER

    def _parse_kv(raw: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for ln in raw.splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                out[k] = v
        return out

    with tempfile.TemporaryDirectory(prefix="valkey_aa_depid_") as td:
        base = Path(td)

        # 1) Disabled mode unchanged (defaults to "0"; ignores conflicting ID flags).
        with ValkeyNode(data_dir=base / "dis_def", aa_enabled=False) as ndef:
            with ndef.client() as c:
                assert c.cmd_str("CONFIG", "GET", "aa-enabled") == ["aa-enabled", "no"]
                assert c.cmd_str("CONFIG", "GET", "aa-deployment-id") == ["aa-deployment-id", "0"]
        with ValkeyNode(
            data_dir=base / "dis",
            aa_enabled=False,
            extra_args=["--aa-deployment-id", "1", "--aa-deployment-id", "2"],
        ) as ndis:
            with ndis.client() as c:
                assert c.cmd_str("CONFIG", "GET", "aa-enabled") == ["aa-enabled", "no"]
                assert c.cmd_str("CONFIG", "GET", "aa-deployment-id") == ["aa-deployment-id", "2"]

        # Only aa-deployment-id configures the writer. A wire token is not a startup option.
        obsolete = ("aa-region-id", "aa-origin-id")
        for name in obsolete:
            conf = base / f"{name}.conf"
            conf.write_text(f"aa-enabled yes\naa-deployment-id 7\n{name} 7\n", encoding="utf-8")
            for args in ([str(conf)], ["--aa-enabled", "yes", f"--{name}", "7"]):
                res = subprocess.run(
                    [str(VALKEY_SERVER), *args, "--bind", "127.0.0.1", "--port", str(alloc_free_port()), "--dir", str(base)],
                    capture_output=True, text=True, timeout=5,
                )
                error = res.stdout + res.stderr
                assert res.returncode != 0 and name in error and "Bad directive" in error, error

        # A rewritten config must still select the same deployment on restart.
        rw_dir = base / "rewrite"
        rw_dir.mkdir()
        rw_conf = rw_dir / "valkey.conf"
        rw_port = alloc_free_port()
        rw_conf.write_text(
            f'port {rw_port}\nbind 127.0.0.1\ndir {rw_dir}\nsave ""\nappendonly no\n'
            'aa-enabled yes\naa-deployment-id 7\n', encoding="utf-8",
        )
        for attempt in range(2):
            proc = subprocess.Popen([str(VALKEY_SERVER), str(rw_conf)], stdout=subprocess.DEVNULL)
            try:
                wait_until(lambda: _can_ping(rw_port), timeout=6.0, desc="deployment ID restart")
                with RespClient("127.0.0.1", rw_port) as c:
                    assert c.cmd_str("CONFIG", "GET", "aa-deployment-id") == ["aa-deployment-id", "7"]
                    for name in obsolete:
                        assert c.cmd_str("CONFIG", "GET", name) == []
                    expect_resp_error(lambda: c.cmd("CONFIG", "SET", "aa-deployment-id", "6"), "immutable")
                    if attempt == 0:
                        assert c.cmd_str("CONFIG", "REWRITE") == "OK"
            finally:
                proc.terminate()
                proc.wait(timeout=5)
        directives = [line.split() for line in rw_conf.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert [row for row in directives if row[0] == "aa-deployment-id"] == [["aa-deployment-id", "7"]]
        assert not any(row[0] in obsolete for row in directives)

        # Repeated identical IDs are harmless. Conflicting IDs must not silently change ownership.
        with ValkeyNode(deployment_id=9, extra_args=["--aa-deployment-id", "9"]) as node:
            with node.client() as c:
                assert c.cmd_str("CONFIG", "GET", "aa-deployment-id") == ["aa-deployment-id", "9"]
        neg_args_list = [
            ["--aa-deployment-id", "1", "--aa-deployment-id", "2"],
            ["--aa-deployment-id", "0", "--aa-deployment-id", "2"],
            ["--aa-deployment-id", "2", "--aa-deployment-id", "0"],
        ]
        for idx, extra in enumerate(neg_args_list):
            d_n = base / f"neg_{idx}"
            d_n.mkdir(parents=True, exist_ok=True)
            res = subprocess.run(
                [str(VALKEY_SERVER), "--port", str(alloc_free_port()), "--bind", "127.0.0.1",
                 "--dir", str(d_n), "--save", "", "--aa-enabled", "yes"] + extra,
                capture_output=True, text=True, timeout=5,
            )
            assert res.returncode != 0 and "Conflicting" in (res.stdout + res.stderr), (extra, res.returncode, res.stderr)

        for bad, expect_msg in (
            ("0", "Invalid aa-deployment-id=0"),
            ("65535", "aa-deployment-id"),
            ("-1", "aa-deployment-id"),
            ("abc", "aa-deployment-id"),
        ):
            d_b = base / f"bad_{bad}"
            d_b.mkdir(parents=True, exist_ok=True)
            res = subprocess.run(
                [str(VALKEY_SERVER), "--port", str(alloc_free_port()), "--bind", "127.0.0.1",
                 "--dir", str(d_b), "--save", "", "--aa-enabled", "yes", "--aa-deployment-id", bad],
                capture_output=True, text=True, timeout=5,
            )
            out_b = res.stdout + res.stderr
            assert res.returncode != 0 and expect_msg in out_b, (bad, res.returncode, out_b)

        # Conf-file repeated param + conf-vs-CLI override conflict.
        dc = base / "dup_conf"
        dc.mkdir(parents=True, exist_ok=True)
        dcp = dc / "valkey.conf"
        dcp.write_text(f'port {alloc_free_port()}\ndir {dc}\nsave ""\naa-enabled yes\naa-deployment-id 3\naa-deployment-id 4\n', encoding="utf-8")
        r_dc = subprocess.run([str(VALKEY_SERVER), str(dcp)], capture_output=True, text=True, timeout=5)
        assert r_dc.returncode != 0 and "Conflicting" in (r_dc.stdout + r_dc.stderr), r_dc.stderr
        dcp.write_text(f'port {alloc_free_port()}\ndir {dc}\nsave ""\naa-enabled yes\naa-deployment-id 3\n', encoding="utf-8")
        r_ov = subprocess.run([str(VALKEY_SERVER), str(dcp), "--aa-deployment-id", "4"], capture_output=True, text=True, timeout=5)
        assert r_ov.returncode != 0 and "Conflicting" in (r_ov.stdout + r_ov.stderr), r_ov.stderr

        # 5) NEG-05: CRC-valid unknown key `deployment_id 1` inside # AA-LINEAGE-V3 must fail closed.
        uk_dir = base / "lin_uk"
        with ValkeyNode(data_dir=uk_dir, deployment_id=1) as n_uk:
            raw_lin = n_uk.lineage_path().read_bytes()
        body_uk = raw_lin.rsplit(b"checksum ", 1)[0].replace(b"region_id 1\n", b"deployment_id 1\n")
        (uk_dir / "aa-lineage.conf").write_bytes(body_uk + f"checksum {crc64_valkey(body_uk):016x}\n".encode("ascii"))
        rc_uk, _ = run_server_expect_exit(uk_dir, deployment_id=1)
        assert rc_uk == 1, f"expected rc=1 on unknown V3 key deployment_id, got {rc_uk}"

        # 6) MV-03 (mTLS *11 and *13 with $13 deployment-id in both orders) + NEG-03/04 + OBS-01.
        import ssl as _ssl
        tls_dir = base / "tls"
        tls_dir.mkdir(parents=True, exist_ok=True)
        ca_key, ca_crt = tls_dir / "ca.key", tls_dir / "ca.crt"
        srv_key, srv_csr, srv_crt = tls_dir / "server.key", tls_dir / "server.csr", tls_dir / "server.crt"
        ext_cfg = tls_dir / "ext.cnf"
        ext_cfg.write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
            encoding="utf-8",
        )
        # Include CA:TRUE and keyCertSign/cRLSign so Python 3.13 strict X.509 verification passes.
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
             "-out", str(ca_crt), "-days", "1", "-subj", "/CN=ValkeyAA-TestCA",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key),
             "-out", str(srv_csr), "-subj", "/CN=127.0.0.1"],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
             "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(ext_cfg)],
            check=True, capture_output=True,
        )
        ssl_ctx = _ssl.create_default_context(cafile=str(ca_crt))
        ssl_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
        tp1 = alloc_free_port()
        tls_args = [
            "--tls-port", str(tp1), "--tls-replication", "yes",
            "--tls-ca-cert-file", str(ca_crt), "--tls-cert-file", str(srv_crt),
            "--tls-key-file", str(srv_key), "--tls-auth-clients", "yes",
        ]
        with ValkeyNode(
            deployment_id=1, allow_insecure_plaintext=False, tls_port=tp1, tls_ssl_ctx=ssl_ctx, extra_args=tls_args
        ) as nt:
            self_sid = nt.fetch_shard_id()
            p_sid = make_test_uuid(202)
            p_repl = "b" * AA_REPLID_SIZE
            # Raw *11 and *13 with $13\r\ndeployment-id\r\n, both aa-peer-first and deployment-id-first.
            raw_cmds = [
                (
                    b"*11\r\n$8\r\nREPLCONF\r\n$8\r\naa-proto\r\n$1\r\n4\r\n"
                    + f"$7\r\naa-peer\r\n${len(p_sid)}\r\n{p_sid}\r\n".encode()
                    + b"$13\r\ndeployment-id\r\n$1\r\n2\r\n"
                    + f"$6\r\nreplid\r\n$40\r\n{p_repl}\r\n$5\r\nepoch\r\n$1\r\n1\r\n".encode()
                ),
                (
                    b"*13\r\n$8\r\nREPLCONF\r\n$8\r\naa-proto\r\n$1\r\n4\r\n"
                    + b"$13\r\ndeployment-id\r\n$1\r\n2\r\n"
                    + f"$7\r\naa-peer\r\n${len(p_sid)}\r\n{p_sid}\r\n".encode()
                    + f"$6\r\nreplid\r\n$40\r\n{p_repl}\r\n$5\r\nepoch\r\n$1\r\n1\r\n".encode()
                    + b"$8\r\naa-slots\r\n$5\r\n0-100\r\n"
                ),
            ]
            for raw in raw_cmds:
                with nt.client(use_tls=True) as ct:
                    ct.send_raw(raw)
                    rl = ct.read_line()
                    assert rl == b"+OK", rl
            # Plaintext still rejected.
            with nt.client(use_tls=False) as cp:
                expect_resp_error(lambda: cp.cmd("REPLCONF", "deployment-id", "2"), "TLS required", "plaintext deployment-id")
            # NEG-03: same-cmd, split-cmd conflicts, and aa-peer collision both orders.
            for seq in (
                [("REPLCONF", "deployment-id", "2", "region-id", "3")],
                [("REPLCONF", "region-id", "3", "deployment-id", "2")],
                [("REPLCONF", "deployment-id", "2"), ("REPLCONF", "region-id", "3")],
                [("REPLCONF", "deployment-id", "2"), ("REPLCONF", "deployment-id", "3")],
            ):
                with nt.client(use_tls=True) as ct:
                    if len(seq) == 2:
                        assert ct.cmd(*seq[0]) == "OK"
                    expect_resp_error(lambda a=seq[-1]: ct.cmd(*a), "conflicting", f"REPLCONF conflict {seq}")
            for dup_args in (
                ("REPLCONF", "aa-peer", self_sid, "deployment-id", "9"),
                ("REPLCONF", "deployment-id", "9", "aa-peer", self_sid),
            ):
                with nt.client(use_tls=True) as ct:
                    expect_resp_error(lambda a=dup_args: ct.cmd(*a), "DUPLICATE_SHARD_ID", f"dup {dup_args}")
            # NEG-04: bad $9 length framing for "deployment-id".
            with nt.client(use_tls=True) as ct:
                ct.send_raw(b"*3\r\n$8\r\nREPLCONF\r\n$9\r\ndeployment-id\r\n$1\r\n2\r\n")
                assert ct.read_line().startswith(b"-")
            # OBS-01: canonical == alias parity and field order across AA INFO & INFO replication_aa.
            with nt.client() as ct:
                ct.cmd("SET", "obs:k", "v")
                ct.cmd("PEXPIRE", "obs:k", "60000")
                aa_raw = ct.cmd_str("AA", "INFO")
                info_raw = ct.cmd_str("INFO", "replication_aa")
                aa_kv, info_kv = _parse_kv(aa_raw), _parse_kv(info_raw)
                for canon, alias in (
                    ("aa_deployment_id", "aa_region_id"),
                    ("same_deployment_tie_total", "same_region_tie_total"),
                    ("deployment_stable_horizon", "region_stable_horizon"),
                ):
                    assert aa_kv[canon] == aa_kv[alias] == info_kv[canon] == info_kv[alias], (canon, alias)
                keys = [ln.split(":", 1)[0] for ln in aa_raw.splitlines() if ":" in ln]
                tc = keys.index("type_clash_total")
                assert keys[tc + 1] == "outbound_hold_bytes" and keys[tc + 2] == "aa_backlog_total_bytes"
                meta = ct.cmd_str("AA", "META", "obs:k")
                assert "deployment=1" in meta and "ttl_deployment=1" in meta, meta

        # 7) MV-06: two independent standalone deployments (1, 2) on 127.0.0.1.
        with ValkeyNode(deployment_id=1) as d1, ValkeyNode(deployment_id=2) as d2:
            connect_mesh([d1, d2])
            with d1.client() as c1, d2.client() as c2:
                c1.cmd("SET", "mv06:k", "from1")
                c2.cmd("SET", "mv06:k2", "from2")
                wait_until(
                    lambda: c2.cmd_str("GET", "mv06:k") == "from1" and c1.cmd_str("GET", "mv06:k2") == "from2",
                    timeout=6.0,
                    desc="mv06 bidirectional replicate",
                )
                plist = c1.cmd_str("AA", "PEER", "LIST")
                assert any("deployment=" in ln for ln in plist), plist
                slist = c1.cmd_str("AA", "STREAM", "LIST")
                assert any("deployment=2" in ln for ln in slist), slist
                info_rep = c1.cmd_str("INFO", "replication_aa")
                assert "peer0:" in info_rep and "deployment=" in info_rep, info_rep
                # Verify deterministic equal-HLC tie-break (deployment 2 beats deployment 1).
                tie_hlc = hlc_pack(int(time.time() * 1000) + 1000, 7)
                sid1 = d1.fetch_shard_id()
                sid2 = d2.fetch_shard_id()
                h1 = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 1, 0, 0, tie_hlc, shard_id=sid1, origin_replid="1" * AA_REPLID_SIZE, origin_offset=1000)
                h2 = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, tie_hlc, shard_id=sid2, origin_replid="2" * AA_REPLID_SIZE, origin_offset=1000)
                with MockAAPeerServer(make_test_uuid(273), peer_deployment_id=273) as inj:
                    inj.attach(d1)
                    inj.send_frame("AAFRAME", h1, "SET", "mv06:tie", "win1")
                    inj.send_frame("AAFRAME", h2, "SET", "mv06:tie", "win2")
                    wait_until(lambda: c1.cmd_str("GET", "mv06:tie") == "win2", timeout=5.0, desc="mv06 tie win2")


def _build_canon_lww_frame(
    dep_id: int,
    flags: int,
    hlc: int,
    shard_id: str,
    replid: str,
    epoch: int,
    prev_off: int,
    *sub_args: str,
) -> Tuple[bytes, bytes, int]:
    """Pack a canonical AAFRAME v4 SET frame and compute its exact end offset."""
    dummy = pack_aaframe_hdr_v4(
        AA_OP_LWW_BLIND,
        dep_id,
        0,
        flags,
        hlc,
        shard_id=shard_id,
        failover_epoch=epoch,
        origin_offset=0,
        origin_replid=replid,
    )
    canon_len = len(encode_resp("AAFRAME", dummy, *sub_args))
    end_off = prev_off + canon_len
    hdr = pack_aaframe_hdr_v4(
        AA_OP_LWW_BLIND,
        dep_id,
        0,
        flags,
        hlc,
        shard_id=shard_id,
        failover_epoch=epoch,
        origin_offset=end_off,
        origin_replid=replid,
    )
    raw = encode_resp("AAFRAME", hdr, *sub_args)
    assert len(raw) == canon_len
    return hdr, raw, end_off


def test_bug1_relayed_hub_and_spoke_diamond_and_fsync_chain() -> None:
    """Bug 1: relayed frames advance contiguous v_repl offset, GC horizons, and survive diamond/gap/fsync chains."""
    # (a) 3-node hub-and-spoke: D1 <-> Hub D2 <-> Spoke D3 (no direct D1 <-> D3 link).
    gc_args = ["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]
    with (
        ValkeyNode(deployment_id=1, extra_args=gc_args) as d1,
        ValkeyNode(deployment_id=2, extra_args=gc_args) as d2,
        ValkeyNode(deployment_id=3, extra_args=gc_args) as d3,
    ):
        u1, u2, u3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
        with d1.client() as c1, d2.client() as c2, d3.client() as c3:
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, u2) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, u1) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, u3) == "OK"
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, u2) == "OK"
            for cc, expected in ((c1, 1), (c2, 2), (c3, 1)):
                wait_until(
                    lambda cc=cc, expected=expected: sum(1 for s in cc.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == expected,
                    timeout=6.0,
                    desc="hub-and-spoke links ONLINE",
                )

            assert c1.cmd("SET", "hns:live", "v1") == "OK"
            assert c1.cmd("SET", "hns:tomb", "gone") == "OK"
            assert c1.cmd("DEL", "hns:tomb") == 1
            # One more write on D1 advances D1's last_contig_hlc strictly past hns:tomb's delete_hlc
            # so Hub D2's GC condition (global_floor_hlc > delete_hlc) fires deterministically.
            time.sleep(0.01)
            assert c1.cmd("SET", "hns:advance", "1") == "OK"
            # D3 emits one write so D1 learns u3 via relay (bidirectional Bug 1 coverage);
            # idle non-adjacent peer ack forwarding remains Track 2 item B1.
            assert c3.cmd("SET", "hns:d3", "from_d3") == "OK"
            d1_vr2 = parse_v_repl2(c1.aa_info().get("v_repl2", ""))
            d3_self_vr2 = parse_v_repl2(c3.aa_info().get("v_repl2", ""))
            off1 = d1_vr2[u1][3]
            off3 = d3_self_vr2[u3][3]
            replid1 = d1_vr2[u1][1]
            epoch1 = d1_vr2[u1][2]
            assert off1 > 0 and off3 > 0

            def spoke_and_hub_ready() -> bool:
                if c3.cmd_str("GET", "hns:live") != "v1" or c3.cmd("GET", "hns:tomb") is not None:
                    return False
                if c1.cmd_str("GET", "hns:d3") != "from_d3":
                    return False
                vr3 = parse_v_repl2(c3.aa_info().get("v_repl2", ""))
                vr1 = parse_v_repl2(c1.aa_info().get("v_repl2", ""))
                if u1 not in vr3 or vr3[u1][3] != off1:
                    return False
                if u3 not in vr1 or vr1[u3][3] != off3:
                    return False
                info2 = c2.aa_info()
                osh2 = dict(item.split("=", 1) for item in info2.get("origin_stable_horizon", "").split(",") if "=" in item)
                return (
                    int(osh2.get(u1, "0")) > 0
                    and int(info2.get("stable_horizon_hlc", "0")) > 0
                    and int(info2.get("tombstone_count", "1")) == 0
                )

            wait_until(
                spoke_and_hub_ready,
                timeout=8.0,
                desc="D3 advanced v_repl2[D1], Hub D2 horizon[D1] > 0 & global_floor > 0 & GC tombstones",
            )
            assert int(c2.aa_info()["aa_dedup_evictions_total"]) == 0
            assert int(c3.aa_info()["aa_dedup_evictions_total"]) == 0

            # Direct failover D3 -> D1 PSYNC_AA with D3's relayed v_repl2[D1] tuple must
            # return incremental +CONTINUE_AA (not +FULLRESYNC_AA). Note: AA PEER ADD on a
            # brand-new link still starts with link->has_synced_once == 0 (outside Track 1).
            with d1.client() as psync_c:
                psync_c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", u3, "deployment-id", "3")
                psync_c.send_raw(encode_resp("PSYNC_AA", u3, "1", f"{u1}:{replid1}:{epoch1}:{off1}"))
                reply = psync_c.read_line().decode("ascii", errors="replace")
                assert reply.startswith("+CONTINUE_AA "), f"expected incremental +CONTINUE_AA on D3->D1 failover, got {reply!r}"
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, u1) == "OK"
            wait_until(
                lambda: sum(1 for s in c3.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == 2,
                timeout=6.0,
                desc="direct failover link D3->D1 ONLINE",
            )
            assert c1.cmd("SET", "hns:post", "ok") == "OK"
            wait_until(lambda: c3.cmd_str("GET", "hns:post") == "ok", timeout=6.0, desc="hns:post replicated")

    # (b) Diamond race (relayed Frame 1 beats direct copy), losing relayed Frame 2, and gap hold (Frame 4 then 3).
    with ValkeyNode(deployment_id=3) as n3:
        u1 = make_test_uuid(11)
        u2 = make_test_uuid(12)
        r1 = "1" * AA_REPLID_SIZE
        r2 = "2" * AA_REPLID_SIZE
        with (
            MockAAPeerServer(u2, peer_deployment_id=2, peer_replid=r2, epoch=1) as p_relay,
            MockAAPeerServer(u1, peer_deployment_id=1, peer_replid=r1, epoch=1) as p_direct,
        ):
            p_relay.attach(n3)
            p_direct.attach(n3)
            with n3.client() as c3:
                base_ms = int(time.time() * 1000)
                _, f1_raw, off1 = _build_canon_lww_frame(1, 0, hlc_pack(base_ms + 1000, 1), u1, r1, 1, 0, "SET", "dia:k", "win1")
                p_relay.send_raw(f1_raw)
                wait_until(
                    lambda: c3.cmd_str("GET", "dia:k") == "win1"
                    and parse_v_repl2(c3.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == off1,
                    timeout=5.0,
                    desc="relayed Frame 1 advanced v_repl2[u1]",
                )
                assert int(c3.aa_info()["aa_dedup_evictions_total"]) == 0

                # Direct duplicate of Frame 1 with mutated payload must be dropped by contiguous coverage.
                hdr1_dup = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, 1, 0, 0, hlc_pack(base_ms + 1500, 1),
                    shard_id=u1, failover_epoch=1, origin_offset=off1, origin_replid=r1,
                )
                p_direct.send_raw(encode_resp("AAFRAME", hdr1_dup, "SET", "dia:k", "bad_dup"))
                # Same-socket barrier with origin_offset=0 bypasses both aaAdvanceVReplEx and
                # aaDedupInsert (keeping seen_entries NULL) while proving p_direct processed hdr1_dup.
                hdr1_bar = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, 1, 0, 0, hlc_pack(base_ms + 1501, 1),
                    shard_id=u1, failover_epoch=1, origin_offset=0, origin_replid=r1,
                )
                p_direct.send_raw(encode_resp("AAFRAME", hdr1_bar, "SET", "dia:dup1_barrier", "ok"))
                wait_until(lambda: c3.cmd_str("GET", "dia:dup1_barrier") == "ok", timeout=5.0, desc="p_direct hdr1_dup barrier applied")
                assert c3.cmd_str("GET", "dia:k") == "win1"

                # Losing relayed Frame 2 (older HLC on dia:k) still advances v_repl2[u1] contiguously.
                _, f2_raw, off2 = _build_canon_lww_frame(1, 0, hlc_pack(base_ms + 500, 1), u1, r1, 1, off1, "SET", "dia:k", "lose2")
                p_relay.send_raw(f2_raw)
                wait_until(
                    lambda: parse_v_repl2(c3.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == off2,
                    timeout=5.0,
                    desc="losing relayed Frame 2 advanced v_repl2[u1]",
                )
                assert c3.cmd_str("GET", "dia:k") == "win1"

                # Gap: deliver Frame 4 before Frame 3; offset must hold at off2 until Frame 3 arrives.
                _, f3_raw, off3 = _build_canon_lww_frame(1, 0, hlc_pack(base_ms + 1100, 1), u1, r1, 1, off2, "SET", "dia:gap3", "v3")
                _, f4_raw, off4 = _build_canon_lww_frame(1, 0, hlc_pack(base_ms + 1200, 1), u1, r1, 1, off3, "SET", "dia:gap4", "v4")
                p_relay.send_raw(f4_raw)
                wait_until(lambda: c3.cmd_str("GET", "dia:gap4") == "v4", timeout=5.0, desc="gap Frame 4 applied")
                assert parse_v_repl2(c3.aa_info().get("v_repl2", ""))[u1][3] == off2

                p_direct.send_raw(f3_raw)
                wait_until(
                    lambda: c3.cmd_str("GET", "dia:gap3") == "v3"
                    and parse_v_repl2(c3.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == off3,
                    timeout=5.0,
                    desc="Frame 3 closed gap to off3",
                )
                # Replayed Frame 4 with mutated key must still be dropped by the FIFO dedup ring.
                hdr4_dup = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, 1, 0, 0, hlc_pack(base_ms + 1200, 1),
                    shard_id=u1, failover_epoch=1, origin_offset=off4, origin_replid=r1,
                )
                p_relay.send_raw(encode_resp("AAFRAME", hdr4_dup, "SET", "dia:gap4_dup", "bad"))
                p_relay.send_raw(encode_resp("AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 1, 0, 0, hlc_pack(base_ms + 1201, 1),
                                        shard_id=u1, failover_epoch=1, origin_offset=off4 + 200, origin_replid=r1),
                    "SET", "dia:barrier", "ok",
                ))
                wait_until(lambda: c3.cmd_str("GET", "dia:barrier") == "ok", timeout=5.0, desc="barrier applied")
                assert c3.cmd("GET", "dia:gap4_dup") is None

    # (c) 4-node appendfsync always chain: D1 -> D2 -> D3 -> D4.
    aof_args = [
        "--appendonly", "yes",
        "--appendfsync", "always",
        "--aof-use-rdb-preamble", "yes",
        "--aof-integrity-check", "yes",
    ]
    with tempfile.TemporaryDirectory(prefix="valkey_aa_chain_") as td:
        d4_dir = Path(td) / "d4"
        with (
            ValkeyNode(data_dir=Path(td) / "d1", deployment_id=1, extra_args=aof_args) as d1,
            ValkeyNode(data_dir=Path(td) / "d2", deployment_id=2, extra_args=aof_args) as d2,
            ValkeyNode(data_dir=Path(td) / "d3", deployment_id=3, extra_args=aof_args) as d3,
        ):
            d4 = ValkeyNode(data_dir=d4_dir, deployment_id=4, extra_args=aof_args)
            d4.start()
            try:
                u1, u2, u3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
                with d1.client() as c1, d2.client() as c2, d3.client() as c3, d4.client() as c4:
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, u1) == "OK"
                    assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, u2) == "OK"
                    assert c4.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, u3) == "OK"
                    for cc in (c2, c3, c4):
                        wait_until(
                            lambda cc=cc: any("state=9 " in s for s in cc.cmd_str("AA", "PEER", "LIST")),
                            timeout=6.0,
                            desc="fsync chain link ONLINE",
                        )
                    for i in range(5):
                        assert c1.cmd("SET", f"chain:k{i}", f"v{i}") == "OK"
                    d1_off = parse_v_repl2(c1.aa_info()["v_repl2"])[u1][3]
                    for cc, name in ((c2, "D2"), (c3, "D3"), (c4, "D4")):
                        wait_until(
                            lambda cc=cc: cc.cmd_str("GET", "chain:k4") == "v4"
                            and parse_v_repl2(cc.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == d1_off
                            and parse_v_repl2(cc.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[4] == d1_off,
                            timeout=8.0,
                            desc=f"{name} contiguous offset == durable_offset == {d1_off}",
                        )
                d4.stop(cleanup_dir=False)
                with d1.client() as c1:
                    d1_replid = c1.aa_info()["aa_origin_replid"]
                    d1_epoch = int(c1.aa_info()["aa_failover_epoch"])
                    assert c1.cmd("SET", "chain:post", "after_restart") == "OK"
                d4 = ValkeyNode(data_dir=d4_dir, deployment_id=4, extra_args=aof_args)
                d4.start()
                u4 = d4.fetch_shard_id()
                with d4.client() as c4, d3.client() as psync_c:
                    vr4 = parse_v_repl2(c4.aa_info()["v_repl2"])
                    assert u1 in vr4 and vr4[u1][3] == d1_off and vr4[u1][4] == d1_off, (
                        f"D4 did not recover durable v_repl2[u1]={d1_off} from AOF: {vr4!r}"
                    )
                    psync_c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", u4, "deployment-id", "4")
                    psync_c.send_raw(encode_resp("PSYNC_AA", u4, "1", f"{u1}:{d1_replid}:{d1_epoch}:{d1_off}"))
                    reply = psync_c.read_line().decode("ascii", errors="replace")
                    assert reply.startswith("+CONTINUE_AA "), (
                        f"expected incremental +CONTINUE_AA on D4->D3 post-restart sync, got {reply!r}"
                    )
                    assert c4.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, u3) == "OK"
                    wait_until(lambda: c4.cmd_str("GET", "chain:post") == "after_restart", timeout=8.0, desc="D4 post-restart catchup")
            finally:
                d4.stop(cleanup_dir=False)


def test_bug2_sustained_dedup_fifo_and_config_resize() -> None:
    """Bug 2: sustained > aa-dedup-max-entries in-order (0 evictions) & out-of-order FIFO wrap + CONFIG SET resize."""
    with ValkeyNode(deployment_id=1, extra_args=["--aa-dedup-max-entries", "1024"]) as n1:
        u2 = make_test_uuid(21)
        u3 = make_test_uuid(22)
        r2 = "a" * AA_REPLID_SIZE
        r3 = "b" * AA_REPLID_SIZE
        r3_orphan = "c" * AA_REPLID_SIZE

        with n1.client() as c1:
            # Config validation: reject out-of-range values, accept [1024, 16777216].
            for bad, expect_msg in (
                ("0", "between 1024 and 16777216 inclusive"),
                ("1023", "between 1024 and 16777216 inclusive"),
                ("16777217", "between 1024 and 16777216 inclusive"),
                ("18446744073709551615", "CONFIG SET failed"),
            ):
                expect_resp_error(
                    lambda bad=bad: c1.cmd("CONFIG", "SET", "aa-dedup-max-entries", bad),
                    expect_msg,
                    f"CONFIG SET aa-dedup-max-entries {bad}",
                )
            assert c1.cmd("CONFIG", "SET", "aa-dedup-max-entries", "16777216") == "OK"
            assert c1.cmd("CONFIG", "SET", "aa-dedup-max-entries", "1024") == "OK"

        # Part (a): > 2,500 contiguous in-order frames on live icr_peer -> 0 evictions, 0 disconnects.
        with MockAAPeerServer(u2, peer_deployment_id=2, peer_replid=r2, epoch=1) as p_in:
            p_in.attach(n1)
            with n1.client() as c1:
                base_hlc = hlc_pack(int(time.time() * 1000), 1)
                off = 0
                batch = bytearray()
                for i in range(2600):
                    _, raw, off = _build_canon_lww_frame(2, 0, base_hlc + i, u2, r2, 1, off, "SET", f"io:{i}", f"v{i}")
                    batch.extend(raw)
                    if (i + 1) % 200 == 0:
                        p_in.send_raw(bytes(batch))
                        batch.clear()
                if batch:
                    p_in.send_raw(bytes(batch))
                wait_until(
                    lambda: c1.cmd_str("GET", "io:2599") == "v2599"
                    and parse_v_repl2(c1.aa_info().get("v_repl2", "")).get(u2, (0, "", 0, 0, 0))[3] == off,
                    timeout=10.0,
                    desc="2600 in-order frames applied",
                )
                assert int(c1.aa_info()["aa_dedup_evictions_total"]) == 0
                _, raw_last, off_last = _build_canon_lww_frame(2, 0, base_hlc + 2600, u2, r2, 1, off, "SET", "io:2600", "alive")
                p_in.send_raw(raw_last)
                wait_until(lambda: c1.cmd_str("GET", "io:2600") == "alive", timeout=5.0, desc="in-order peer stayed connected")
                assert int(c1.aa_info()["aa_dedup_evictions_total"]) == 0

        # Part (b): > 2,500 out-of-order / SPLIT_RECONCILED / foreign-orphan frames past cap=1024 -> FIFO evict, 0 disconnects.
        with MockAAPeerServer(u3, peer_deployment_id=3, peer_replid=r3, epoch=1) as p_ooo:
            p_ooo.attach(n1)
            with n1.client() as c1:
                base_hlc = hlc_pack(int(time.time() * 1000), 1)
                off = 0
                last_offs: list[tuple[str, int, int]] = []
                batch = bytearray()
                total_ooo = 2601
                for i in range(total_ooo):
                    # +1 byte gap before every frame keeps v->offset == 0 so every frame enters the FIFO ring.
                    if i % 10 == 3:
                        flags, repl = AA_FLAG_SPLIT_RECONCILED, r3
                    elif i % 10 == 7:
                        flags, repl = 0, r3_orphan
                    else:
                        flags, repl = 0, r3
                    _, raw, off = _build_canon_lww_frame(3, flags, base_hlc + i, u3, repl, 1, off + 1, "SET", f"ooo:{i}", f"v{i}")
                    last_offs.append((repl, flags, off))
                    batch.extend(raw)
                    if (i + 1) % 200 == 0:
                        p_ooo.send_raw(bytes(batch))
                        batch.clear()
                if batch:
                    p_ooo.send_raw(bytes(batch))
                wait_until(lambda: c1.cmd_str("GET", f"ooo:{total_ooo - 1}") == f"v{total_ooo - 1}", timeout=10.0, desc="2601 ooo frames applied")
                info_b = c1.aa_info()
                expected_ev = total_ooo - 1024
                assert int(info_b["aa_dedup_evictions_total"]) == expected_ev, (
                    f"expected {expected_ev} FIFO evictions, got {info_b['aa_dedup_evictions_total']}"
                )
                assert int(info_b["fork_detected_total"]) > 0, (
                    f"expected foreign-orphan frames (i % 10 == 7) to bump fork_detected_total, got {info_b.get('fork_detected_total')}"
                )
                assert "Dedup table cap reached" not in n1.read_log()

                # Part (c): runtime CONFIG SET grow (1024 -> 2048, lazy: 0 evictions) and shrink (2048 -> 1024, +1024 evictions).
                assert c1.cmd("CONFIG", "SET", "aa-dedup-max-entries", "2048") == "OK"
                assert int(c1.aa_info()["aa_dedup_evictions_total"]) == expected_ev

                ev_before_grow = expected_ev
                batch.clear()
                for i in range(total_ooo, total_ooo + 1024):
                    _, raw, off = _build_canon_lww_frame(3, 0, base_hlc + i, u3, r3, 1, off + 1, "SET", f"ooo:{i}", f"v{i}")
                    last_offs.append((r3, 0, off))
                    batch.extend(raw)
                    if (i + 1) % 200 == 0:
                        p_ooo.send_raw(bytes(batch))
                        batch.clear()
                if batch:
                    p_ooo.send_raw(bytes(batch))
                last_idx = total_ooo + 1024 - 1
                wait_until(lambda: c1.cmd_str("GET", f"ooo:{last_idx}") == f"v{last_idx}", timeout=10.0, desc="1024 grow frames applied")
                assert int(c1.aa_info()["aa_dedup_evictions_total"]) == ev_before_grow

                assert c1.cmd("CONFIG", "SET", "aa-dedup-max-entries", "1024") == "OK"
                assert int(c1.aa_info()["aa_dedup_evictions_total"]) == ev_before_grow + 1024

                # Newest entry (last_idx) survives shrink -> duplicate dropped.
                s_repl, s_flags, s_off = last_offs[last_idx]
                p_ooo.send_raw(encode_resp(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 3, 0, s_flags, base_hlc + last_idx,
                                        shard_id=u3, failover_epoch=1, origin_offset=s_off, origin_replid=s_repl),
                    "SET", "ooo:survive_dup", "bad",
                ))
                # Entry total_ooo - 1 was the newest entry evicted by shrinking 2048 -> 1024 -> retry applies!
                e_repl, e_flags, e_off = last_offs[total_ooo - 1]
                p_ooo.send_raw(encode_resp(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 3, 0, e_flags, base_hlc + last_idx + 1,
                                        shard_id=u3, failover_epoch=1, origin_offset=e_off, origin_replid=e_repl),
                    "SET", "ooo:evicted_reapply", "yes",
                ))
                wait_until(lambda: c1.cmd_str("GET", "ooo:evicted_reapply") == "yes", timeout=5.0, desc="evicted entry reapplied & peer alive")
                assert c1.cmd("GET", "ooo:survive_dup") is None


def _build_canon_aaframe(
    op_type: int,
    dep_id: int,
    dbid: int,
    flags: int,
    hlc: int,
    shard_id: str,
    replid: str,
    epoch: int,
    prev_off: int,
    *sub_args: Any,
    seen_mask: int = 0,
) -> Tuple[bytes, bytes, int]:
    """Pack any canonical AAFRAME v4 frame and return (hdr, wire_bytes, end_offset)."""
    dummy = pack_aaframe_hdr_v4(
        op_type,
        dep_id,
        dbid,
        flags,
        hlc,
        seen_mask=seen_mask,
        shard_id=shard_id,
        failover_epoch=epoch,
        origin_offset=0,
        origin_replid=replid,
    )
    canon_len = len(encode_resp("AAFRAME", dummy, *sub_args))
    end_off = prev_off + canon_len
    hdr = pack_aaframe_hdr_v4(
        op_type,
        dep_id,
        dbid,
        flags,
        hlc,
        seen_mask=seen_mask,
        shard_id=shard_id,
        failover_epoch=epoch,
        origin_offset=end_off,
        origin_replid=replid,
    )
    raw = encode_resp("AAFRAME", hdr, *sub_args)
    assert len(raw) == canon_len
    return hdr, raw, end_off


class _TcpGateProxy:
    """Loopback TCP forwarder with a toggleable drop gate for gossip-lag tests."""

    def __init__(self, target_host: str, target_port: int, block_all: bool = False):
        self.target_host = target_host
        self.target_port = target_port
        self.block_all = block_all
        self.blocked = threading.Event()
        self.blocked_ips: set[str] = set()
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("0.0.0.0", 0))
        self._srv.listen(32)
        self._srv.settimeout(0.2)
        self.port = self._srv.getsockname()[1]
        self._sockets: list[socket.socket] = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> "_TcpGateProxy":
        self._thread.start()
        return self

    def block(self, ip: str | None = None) -> None:
        if ip is not None:
            self.blocked_ips.add(ip)
        if self.block_all or ip is None:
            self.blocked.set()

    def _is_blocked(self, peer_ip: str) -> bool:
        return self.blocked.is_set() or (peer_ip in self.blocked_ips)

    def _track(self, s: socket.socket) -> None:
        with self._lock:
            self._sockets.append(s)

    def _pipe(self, src: socket.socket, dst: socket.socket, peer_ip: str) -> None:
        src.settimeout(0.1)
        while not self._stop.is_set():
            try:
                data = src.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            if self._is_blocked(peer_ip):
                continue
            try:
                dst.sendall(data)
            except OSError:
                break

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                cli, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                up = socket.create_connection((self.target_host, self.target_port), timeout=2.0)
            except OSError:
                cli.close()
                continue
            peer_ip = addr[0]
            self._track(cli)
            self._track(up)
            threading.Thread(target=self._pipe, args=(cli, up, peer_ip), daemon=True).start()
            threading.Thread(target=self._pipe, args=(up, cli, peer_ip), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._lock:
            for s in self._sockets:
                try:
                    s.close()
                except OSError:
                    pass
            self._sockets.clear()
        self._thread.join(timeout=1.0)

    def __enter__(self) -> "_TcpGateProxy":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.close()


def _setup_two_shard_cluster(
    s2a: ValkeyNode,
    s2b: ValkeyNode,
    split_slot: int = 8192,
) -> tuple[str, str]:
    with s2a.client() as ca, s2b.client() as cb:
        ca.cmd("CLUSTER", "ADDSLOTSRANGE", "0", str(split_slot - 1))
        cb.cmd("CLUSTER", "ADDSLOTSRANGE", str(split_slot), "16383")
        ca.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
        wait_cluster_nodes(ca, 2)
        wait_cluster_nodes(cb, 2)
        wait_cluster_ok(ca)
        wait_cluster_ok(cb)
        return ca.cmd_str("CLUSTER", "MYID"), cb.cmd_str("CLUSTER", "MYID")


def test_slot_filter_asymmetric_relay_and_gc() -> None:
    """Asymmetric CME shard filters unowned writes/tombstones/ttl_meta, keeps DBs lazy, relays, and GCs."""
    gc_args = ["--aa-peer-eject-timeout-ms", "600000", "--aa-max-tombstone-bytes", "0"]
    cme_args = gc_args + ["--cluster-databases", "16"]
    with (
        ValkeyNode(deployment_id=1, extra_args=gc_args) as d1,
        ValkeyNode(deployment_id=2, cluster_enabled=True, extra_args=cme_args) as s2a,
        ValkeyNode(deployment_id=2, cluster_enabled=True, extra_args=cme_args) as s2b,
        ValkeyNode(deployment_id=3, extra_args=gc_args) as d3,
    ):
        _setup_two_shard_cluster(s2a, s2b)
        u1, u2a, u3 = d1.fetch_shard_id(), s2a.fetch_shard_id(), d3.fetch_shard_id()
        with d1.client() as c1, s2a.client() as ca, d3.client() as c3:
            # Multi-hop relay topology: D1 <-> s2a <-> D3 (no direct D1 <-> D3 link).
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", s2a.port, u2a) == "OK"
            assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, u1) == "OK"
            assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, u3) == "OK"
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", s2a.port, u2a) == "OK"
            for cc, expect in ((c1, 1), (ca, 2), (c3, 1)):
                wait_until(
                    lambda cc=cc, expect=expect: sum(1 for s in cc.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == expect,
                    timeout=8.0,
                    desc="asymmetric relay mesh ONLINE",
                )

            k_own_live = make_key_for_slot("ownlive", 100)
            k_own_ttl = make_key_for_slot("ownttl", 100)
            k_own_del = make_key_for_slot("owndel", 100)
            k_un_live = make_key_for_slot("unlive", 9000)
            k_un_ttl = make_key_for_slot("unttl", 9000)
            k_un_del = make_key_for_slot("undel", 9000)

            assert c1.cmd("SET", k_own_live, "owned_v") == "OK"
            assert c1.cmd("SET", k_own_ttl, "owned_ttl") == "OK"
            assert c1.cmd("PEXPIRE", k_own_ttl, "600000") == 1
            assert c1.cmd("SET", k_own_del, "gone_own") == "OK"
            assert c1.cmd("DEL", k_own_del) == 1

            assert c1.cmd("SET", k_un_live, "unowned_v") == "OK"
            assert c1.cmd("SET", k_un_ttl, "unowned_ttl") == "OK"
            assert c1.cmd("PEXPIRE", k_un_ttl, "600000") == 1
            assert c1.cmd("SET", k_un_del, "gone_un") == "OK"
            assert c1.cmd("DEL", k_un_del) == 1

            # Advance D1's contiguous HLC past the owned tombstone, and write one key
            # each on s2a and D3 so all active streams report non-zero origin horizons
            # and the global causal floor advances deterministically.
            time.sleep(0.01)
            k_adv = make_key_for_slot("adv", 100)
            assert c1.cmd("SET", k_adv, "1") == "OK"
            k_sa_self = make_key_for_slot("saself", 100)
            assert ca.cmd("SET", k_sa_self, "s") == "OK"
            k_d3_self = make_key_for_slot("d3self", 9000)
            assert c3.cmd("SET", k_d3_self, "d3") == "OK"
            d1_off = parse_v_repl2(c1.aa_info()["v_repl2"])[u1][3]

            last_state = {}

            def converged() -> bool:
                info_a = ca.aa_info()
                vr_a = parse_v_repl2(info_a.get("v_repl2", ""))
                vr_3 = parse_v_repl2(c3.aa_info().get("v_repl2", ""))
                osh_a = dict(item.split("=", 1) for item in info_a.get("origin_stable_horizon", "").split(",") if "=" in item)
                last_state.clear()
                last_state.update({
                    "own_live": ca.cmd_str("GET", k_own_live),
                    "adv": ca.cmd_str("GET", k_adv),
                    "d3_un_live": c3.cmd_str("GET", k_un_live),
                    "d3_un_pttl": c3.cmd("PTTL", k_un_ttl),
                    "d3_un_del": c3.cmd("GET", k_un_del),
                    "d1_off": d1_off,
                    "vr_a_u1": vr_a.get(u1),
                    "vr_3_u1": vr_3.get(u1),
                    "osh_a_u1": osh_a.get(u1),
                    "sh_a": info_a.get("stable_horizon_hlc"),
                    "tombs": info_a.get("tombstone_count"),
                    "ttls": info_a.get("ttl_meta_count"),
                    "filt": info_a.get("aa_slot_filtered_total"),
                    "lost": info_a.get("lww_remote_lost_total"),
                })
                return (
                    last_state["own_live"] == "owned_v"
                    and last_state["adv"] == "1"
                    and last_state["d3_un_live"] == "unowned_v"
                    and last_state["d3_un_pttl"] > 0
                    and last_state["d3_un_del"] is None
                    and u1 in vr_a
                    and vr_a[u1][3] == d1_off
                    and u1 in vr_3
                    and vr_3[u1][3] == d1_off
                    and int(osh_a.get(u1, "0")) > 0
                    and int(info_a.get("stable_horizon_hlc", "0")) > 0
                    and int(info_a.get("tombstone_count", "1")) == 0
                )

            try:
                wait_until(converged, timeout=10.0, desc="asymmetric filtering, relay, cursor advance, and GC")
            except AssertionError as exc:
                raise AssertionError(f"{exc}: {last_state}") from exc

            # s2a holds only owned keys/ttl_meta and zero unowned state.
            assert ca.cmd("DBSIZE") == 4
            aa_raw = ca.cmd_str("AA", "INFO")
            rep_raw = ca.cmd_str("INFO", "replication_aa")
            aa_kv = dict(ln.split(":", 1) for ln in aa_raw.splitlines() if ":" in ln)
            rep_kv = dict(ln.split(":", 1) for ln in rep_raw.splitlines() if ":" in ln)
            assert int(aa_kv["ttl_meta_count"]) == 1
            assert int(aa_kv["tombstone_count"]) == 0
            assert int(aa_kv["aa_slot_filtered_total"]) >= 5
            assert int(aa_kv["lww_remote_lost_total"]) == 0

            # Telemetry parity and adjacency checks (aa_slot_filtered_total right after frames_recv_total).
            assert aa_kv["aa_slot_filtered_total"] == rep_kv["aa_slot_filtered_total"]
            aa_keys = [ln.split(":", 1)[0] for ln in aa_raw.splitlines() if ":" in ln]
            rep_keys = [ln.split(":", 1)[0] for ln in rep_raw.splitlines() if ":" in ln]
            assert aa_keys[aa_keys.index("frames_recv_total") + 1] == "aa_slot_filtered_total"
            assert rep_keys[rep_keys.index("frames_recv_total") + 1] == "aa_slot_filtered_total"
            tc = aa_keys.index("type_clash_total")
            assert aa_keys[tc + 1] == "outbound_hold_bytes" and aa_keys[tc + 2] == "aa_backlog_total_bytes"

            # Verify lazy DB creation: unowned frame targeting dbid=5 does not instantiate db5.
            filt_before = int(ca.aa_info()["aa_slot_filtered_total"])
            with MockAAPeerServer(make_test_uuid(199), peer_deployment_id=4, peer_replid="4" * AA_REPLID_SIZE, epoch=1) as p_db5:
                p_db5.attach(s2a)
                h_db5 = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, 4, 5, 0, hlc_pack(int(time.time() * 1000) + 100, 1),
                    shard_id=make_test_uuid(199), failover_epoch=1, origin_offset=10, origin_replid="4" * AA_REPLID_SIZE,
                )
                p_db5.send_raw(encode_resp("AAFRAME", h_db5, "SET", k_un_live, "lazy_skip"))
                wait_until(
                    lambda: int(ca.aa_info()["aa_slot_filtered_total"]) == filt_before + 1,
                    timeout=5.0,
                    desc="unowned db5 frame filtered",
                )
                assert "db5:" not in ca.cmd_str("INFO", "keyspace")
                assert int(ca.aa_info()["tombstone_count"]) == 0
                assert int(ca.aa_info()["ttl_meta_count"]) == 1


def test_slot_filter_cme_ha_replica_gossip_lag_and_bookmark() -> None:
    """CME HA replica keeps 1x RAM/AOF with exact v_repl bookmarks, resists gossip lag, and survives failover."""
    aof_args = ["--appendonly", "yes", "--appendfsync", "always", "--repl-diskless-sync-delay", "0", "--cluster-node-timeout", "30000"]
    # Part (a): real CME 2-shard + HA replica r2b with gossip-lag proxy, flushdb, and failover promotion.
    s2a_real_bus = alloc_free_port()
    s2b_real_bus = alloc_free_port()
    r2b_real_bus = alloc_free_port()
    with (
        _TcpGateProxy("127.0.0.1", s2a_real_bus) as s2a_bus_proxy,
        _TcpGateProxy("127.0.0.1", s2b_real_bus) as s2b_bus_proxy,
        _TcpGateProxy("127.0.0.2", r2b_real_bus, block_all=True) as r2b_bus_proxy,
    ):
        with (
            ValkeyNode(deployment_id=1) as d1,
            ValkeyNode(
                deployment_id=2,
                cluster_enabled=True,
                extra_args=[
                    "--cluster-port", str(s2a_real_bus),
                    "--cluster-announce-bus-port", str(s2a_bus_proxy.port),
                    "--cluster-node-timeout", "30000",
                ],
            ) as s2a,
            ValkeyNode(
                deployment_id=2,
                cluster_enabled=True,
                extra_args=[
                    "--cluster-port", str(s2b_real_bus),
                    "--cluster-announce-bus-port", str(s2b_bus_proxy.port),
                    "--repl-diskless-sync-delay", "0",
                    "--cluster-node-timeout", "30000",
                ],
            ) as s2b,
        ):
            r2b = ValkeyNode(
                deployment_id=2,
                cluster_enabled=True,
                extra_args=aof_args + [
                    "--bind", "127.0.0.2",
                    "--bind-source-addr", "127.0.0.2",
                    "--cluster-port", str(r2b_real_bus),
                    "--cluster-announce-ip", "127.0.0.2",
                    "--cluster-announce-bus-port", str(r2b_bus_proxy.port),
                ],
            )
            r2b.start(wait_ready=False)
            try:
                def _r2b_ready() -> bool:
                    try:
                        with RespClient("127.0.0.2", r2b.port, timeout=1.0) as rc:
                            return rc.cmd("PING") == "PONG"
                    except OSError:
                        return False

                wait_until(_r2b_ready, timeout=10.0, desc="r2b ready on 127.0.0.2")
                with s2a.client() as ca, s2b.client() as cb, RespClient("127.0.0.2", r2b.port, timeout=5.0) as cr:
                    ca.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
                    cb.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
                    # Meet primaries directly on their real bus ports before adding r2b via proxy ports.
                    ca.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b_real_bus))
                    wait_cluster_nodes(ca, 2)
                    wait_cluster_nodes(cb, 2)
                    wait_cluster_ok(ca)
                    wait_cluster_ok(cb)
                    s2a_id = ca.cmd_str("CLUSTER", "MYID")
                    s2b_id = cb.cmd_str("CLUSTER", "MYID")
                    cr.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b_bus_proxy.port))
                    wait_cluster_nodes(cr, 3)
                    wait_cluster_nodes(cb, 3)
                    wait_cluster_nodes(ca, 3)
                    assert cr.cmd("CLUSTER", "REPLICATE", s2b_id) == "OK"
                    wait_until(
                        lambda: "master_link_status:up" in cr.cmd_str("INFO", "replication"),
                        timeout=8.0,
                        desc="r2b linked to s2b",
                    )

                u1, u2a, u2b = d1.fetch_shard_id(), s2a.fetch_shard_id(), s2b.fetch_shard_id()
                with d1.client() as c1, s2a.client() as ca, s2b.client() as cb, RespClient("127.0.0.2", r2b.port, timeout=5.0) as cr:
                    # Peer D1 with both shards of D2 so s2a satisfies W_target[D1] during MIGRATESLOTS.
                    assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", s2a.port, u2a) == "OK"
                    assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, u1) == "OK"
                    assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", s2b.port, u2b) == "OK"
                    assert cb.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, u1) == "OK"
                    wait_until(
                        lambda: any("state=9 " in s for s in ca.cmd_str("AA", "PEER", "LIST"))
                        and any("state=9 " in s for s in cb.cmd_str("AA", "PEER", "LIST"))
                        and sum(1 for s in c1.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == 2,
                        timeout=8.0,
                        desc="D1 <-> s2a & s2b ONLINE",
                    )

                    k_own = make_key_for_slot("haown", 9000)
                    k_un = make_key_for_slot("haun", 100)
                    k_un_del = make_key_for_slot("haundel", 100)
                    k_un_ttl = make_key_for_slot("haunttl", 100)
                    assert c1.cmd("SET", k_own, "v_own") == "OK"
                    for i in range(5):
                        assert c1.cmd("SET", f"{k_un}:{i}", "u" * 256) == "OK"
                    assert c1.cmd("SET", k_un_ttl, "t") == "OK"
                    assert c1.cmd("PEXPIRE", k_un_ttl, "600000") == 1
                    assert c1.cmd("SET", k_un_del, "d") == "OK"
                    assert c1.cmd("DEL", k_un_del) == 1
                    d1_off = parse_v_repl2(c1.aa_info()["v_repl2"])[u1][3]

                    wait_until(
                        lambda: cb.cmd("DBSIZE") == 1
                        and cr.cmd("DBSIZE") == 1
                        and parse_v_repl2(cb.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == d1_off
                        and parse_v_repl2(cr.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == d1_off,
                        timeout=8.0,
                        desc="r2b kept 1x RAM while tracking exact v_repl2[D1] via 0x07 bookmarks",
                    )
                    assert int(cb.aa_info()["tombstone_count"]) == 0
                    assert int(cb.aa_info()["ttl_meta_count"]) == 0
                    assert int(cr.aa_info()["tombstone_count"]) == 0
                    assert int(cr.aa_info()["ttl_meta_count"]) == 0

                    # Verify r2b's AOF contains 0x07 bookmark frames and zero raw unowned slot-100 payloads.
                    def aof_has_bookmark() -> bool:
                        aof_files = sorted((r2b.data_dir / "appendonlydir").glob("*.incr.aof"))
                        if not aof_files:
                            return False
                        saw = False
                        for af in aof_files:
                            for hdr, sub in parse_aof_aaframe_v4(af.read_bytes()):
                                if hdr["op_type"] == AA_OP_ORIGIN_LINEAGE:
                                    saw = True
                                elif hdr["op_type"] in (AA_OP_LWW_BLIND, AA_OP_TOMBSTONE, AA_OP_TTL_ONLY) and len(sub) >= 2:
                                    assert not sub[1].startswith(b"haun"), f"unowned payload leaked into r2b AOF: {sub!r}"
                        return saw

                    wait_until(aof_has_bookmark, timeout=5.0, desc="AA_OP_ORIGIN_LINEAGE bookmark persisted in r2b AOF")

                    # FLUSHDB from D1 purges owned slot 9000 on both s2b and r2b (replica resolves to primary).
                    assert c1.cmd("FLUSHDB") == "OK"
                    wait_until(
                        lambda: cb.cmd("DBSIZE") == 0 and cr.cmd("DBSIZE") == 0,
                        timeout=8.0,
                        desc="FLUSHDB purged owned keys on primary s2b and replica r2b",
                    )

                    # Block cluster-bus gossip solely for r2b (127.0.0.2) before migrating slot 500
                    # from s2a -> s2b so the primaries complete MIGRATESLOTS while r2b's slot map stays stale.
                    s2a_bus_proxy.block("127.0.0.2")
                    s2b_bus_proxy.block("127.0.0.2")
                    r2b_bus_proxy.block()
                    lag_slot = 500
                    k_lag = make_key_for_slot("galag", lag_slot)
                    assert ca.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", str(lag_slot), str(lag_slot), "NODE", s2b_id) == "OK"
                    wait_until(
                        lambda: any(
                            s2b_id in ln and "myself" in ln and f" {lag_slot}" in ln
                            for ln in cb.cmd_str("CLUSTER", "NODES").splitlines()
                        ),
                        timeout=10.0,
                        desc="s2b owns migrated slot 500",
                    )
                    r2b_nodes = cr.cmd_str("CLUSTER", "NODES")
                    s2a_line = next(ln for ln in r2b_nodes.splitlines() if ln.startswith(s2a_id))
                    assert f" {lag_slot}" not in next(ln for ln in r2b_nodes.splitlines() if ln.startswith(s2b_id)), (
                        f"expected r2b gossip view to lag behind slot {lag_slot} migration: {r2b_nodes}"
                    )
                    assert "0-8191" in s2a_line, s2a_line

                    # Write to slot 500 via D1; s2b owns it and forwards AA_FLAG_LOCAL_HA_REPL to r2b.
                    # r2b trusts primary and applies 100% despite stale slot map.
                    assert c1.cmd("SET", f"{k_lag}:1", "after_mig_1") == "OK"
                    assert c1.cmd("SET", f"{k_lag}:2", "after_mig_2") == "OK"
                    assert c1.cmd("SET", f"{k_un}:post", "unowned_after") == "OK"
                    d1_off_post = parse_v_repl2(c1.aa_info()["v_repl2"])[u1][3]
                    d1_rid = c1.aa_info()["aa_origin_replid"]
                    d1_ep = int(c1.aa_info()["aa_failover_epoch"])
                    wait_until(
                        lambda: cb.cmd_str("GET", f"{k_lag}:1") == "after_mig_1"
                        and cb.cmd_str("GET", f"{k_lag}:2") == "after_mig_2"
                        and cr.cmd("DBSIZE") == 2
                        and parse_v_repl2(cr.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == d1_off_post,
                        timeout=8.0,
                        desc="r2b applied 100% of slot-500 writes despite gossip lag and tracked unowned bookmark",
                    )
                    assert int(cr.aa_info()["aa_slot_filtered_total"]) == 0
                    assert int(cr.aa_info()["lww_remote_lost_total"]) == 0

                    # Promote r2b (TAKEOVER works with blocked bus) and confirm PSYNC_AA continues incrementally.
                    assert cr.cmd("CLUSTER", "FAILOVER", "TAKEOVER") == "OK"
                    wait_until(lambda: "role:master" in cr.cmd_str("INFO", "replication"), timeout=8.0, desc="r2b promoted")
                    r2b_vr = parse_v_repl2(cr.aa_info()["v_repl2"])
                    assert r2b_vr[u1][3] == d1_off_post, r2b_vr
                    r2b_sid = cr.aa_info()["aa_shard_id"]
                    with d1.client() as psync_c:
                        psync_c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", r2b_sid, "deployment-id", "2")
                        psync_c.send_raw(encode_resp("PSYNC_AA", r2b_sid, "1", f"{u1}:{d1_rid}:{d1_ep}:{r2b_vr[u1][3]}"))
                        reply = psync_c.read_line().decode("ascii", errors="replace")
                        assert reply.startswith("+CONTINUE_AA "), f"expected +CONTINUE_AA after r2b failover, got {reply!r}"
            finally:
                r2b.stop()

    # Part (b): standalone HA replica accepts valid AA_OP_ORIGIN_LINEAGE bookmark and drops mismatch without crash.
    with ValkeyNode(deployment_id=1) as seed_p:
        with seed_p.client() as csp:
            csp.cmd("SAVE")
            p_sid = seed_p.fetch_shard_id()
            p_replid = csp.aa_info()["aa_origin_replid"]
            rdb_bytes = (seed_p.data_dir / "dump.rdb").read_bytes()

    sent_bookmark = threading.Event()
    send_mismatch = threading.Event()
    u_d2 = make_test_uuid(202)
    r_d2 = "b" * AA_REPLID_SIZE

    def fake_ha_primary(conn: socket.socket, _idx: int) -> None:
        buf = bytearray()
        conn.settimeout(5.0)
        while True:
            try:
                argv = read_resp_command_from_sock(conn, buf)
            except (OSError, EOFError, ValueError):
                return
            if not argv:
                return
            op = argv[0].upper()
            if op == b"PING":
                conn.sendall(b"+PONG\r\n")
            elif op == b"REPLCONF":
                conn.sendall(b"+OK\r\n")
            elif op == b"PSYNC":
                conn.sendall(f"+FULLRESYNC {p_replid} 0\r\n${len(rdb_bytes)}\r\n".encode() + rdb_bytes)
                hdr_ok = pack_aaframe_hdr_v4(
                    AA_OP_ORIGIN_LINEAGE, 1, 0, AA_FLAG_LOCAL_HA_REPL,
                    hlc_pack(int(time.time() * 1000) + 50, 1),
                    shard_id=p_sid, failover_epoch=0, origin_offset=0, origin_replid=p_replid,
                )
                v2_entry = f"{u_d2}@2={r_d2}:1:256:128"
                conn.sendall(encode_resp("AAFRAME", hdr_ok, "LINEAGE", "0", v2_entry))
                sent_bookmark.set()
                send_mismatch.wait(timeout=5.0)
                if send_mismatch.is_set():
                    hdr_bad = pack_aaframe_hdr_v4(
                        AA_OP_ORIGIN_LINEAGE, 9, 0, AA_FLAG_LOCAL_HA_REPL,
                        hlc_pack(int(time.time() * 1000) + 60, 1),
                        shard_id=p_sid, failover_epoch=0, origin_offset=0, origin_replid=p_replid,
                    )
                    try:
                        conn.sendall(encode_resp("AAFRAME", hdr_bad, "LINEAGE", "0", f"{u_d2}@2={r_d2}:1:512:512"))
                    except OSError:
                        return
                time.sleep(0.5)
                return

    with WirePeerServer(fake_ha_primary) as fp, ValkeyNode(deployment_id=1) as rep:
        with rep.client() as cr:
            assert cr.cmd("REPLICAOF", "127.0.0.1", str(fp.port)) == "OK"
            assert sent_bookmark.wait(timeout=5.0)
            wait_until(
                lambda: parse_v_repl2(cr.aa_info().get("v_repl2", "")).get(u_d2) == (2, r_d2, 1, 256, 128),
                timeout=5.0,
                desc="standalone HA replica accepted 0x07 bookmark",
            )
            assert "master_link_status:up" in cr.cmd_str("INFO", "replication")
            send_mismatch.set()
            wait_until(
                lambda: "Dropping local HA AA_OP_ORIGIN_LINEAGE identity mismatch" in rep.read_log(),
                timeout=5.0,
                desc="standalone HA replica dropped mismatched 0x07 bookmark without crashing",
            )
            assert rep.proc.poll() is None, "standalone HA replica crashed on mismatched 0x07 bookmark"
            assert cr.cmd_str("PING") == "PONG"


def test_slot_filter_aof_always_coalesced_and_lineage_restart() -> None:
    """appendfsync always + coalesced 0x07 drains holds with ~1x AOF, and restart handles ep=0 & epoch-jump replid."""
    for integrity in ("yes", "no"):
        aof_args = [
            "--appendonly", "yes",
            "--appendfsync", "always",
            "--aof-use-rdb-preamble", "yes",
            "--aof-integrity-check", integrity,
            "--cluster-require-full-coverage", "no",
        ]
        with tempfile.TemporaryDirectory(prefix=f"valkey_aa_sf_aof_{integrity}_") as td:
            d2_dir = Path(td) / "s2a"
            with (
                ValkeyNode(data_dir=Path(td) / "d1", deployment_id=1) as d1,
                ValkeyNode(data_dir=Path(td) / "d3", deployment_id=3) as d3,
            ):
                s2a = ValkeyNode(data_dir=d2_dir, deployment_id=2, cluster_enabled=True, extra_args=aof_args)
                s2a.start()
                try:
                    u1, u2a, u3 = d1.fetch_shard_id(), s2a.fetch_shard_id(), d3.fetch_shard_id()
                    with d1.client() as c1, s2a.client() as ca, d3.client() as c3:
                        ca.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
                        wait_cluster_ok(ca)
                        assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", s2a.port, u2a) == "OK"
                        assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, u1) == "OK"
                        assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, u3) == "OK"
                        assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", s2a.port, u2a) == "OK"
                        wait_until(
                            lambda: sum(1 for s in ca.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == 2
                            and any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")),
                            timeout=8.0,
                            desc=f"integrity={integrity} relay mesh ONLINE",
                        )

                        # Send 50 x 4 KiB (~200 KiB raw) unowned slot-9000 frames from D1 -> s2a -> D3.
                        payload = "x" * 4096
                        for i in range(50):
                            assert c1.cmd("SET", make_key_for_slot(f"big:{i}", 9000), payload) == "OK"
                        d1_off = parse_v_repl2(c1.aa_info()["v_repl2"])[u1][3]
                        last_k = make_key_for_slot("big:49", 9000)
                        wait_until(
                            lambda: c3.cmd_str("GET", last_k) == payload
                            and int(ca.aa_info()["outbound_hold_bytes"]) == 0
                            and parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[3] == d1_off
                            and parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u1, (0, "", 0, 0, 0))[4] == d1_off,
                            timeout=10.0,
                            desc=f"integrity={integrity} unowned-only hold drained and durable_offset == {d1_off}",
                        )
                        assert ca.cmd("DBSIZE") == 0
                        incr_files = list((d2_dir / "appendonlydir").glob("*.incr.aof"))
                        total_aof = sum(f.stat().st_size for f in incr_files)
                        assert total_aof < 40000, (
                            f"integrity={integrity} unowned AOF bloated to {total_aof} bytes (expected coalesced 0x07)"
                        )
                    s2a.stop(cleanup_dir=False)

                    # Restart s2a and verify exact offset == durable_offset recovery from coalesced 0x07.
                    s2a = ValkeyNode(data_dir=d2_dir, deployment_id=2, cluster_enabled=True, extra_args=aof_args)
                    s2a.start()
                    with s2a.client() as ca:
                        vr = parse_v_repl2(ca.aa_info()["v_repl2"])
                        assert u1 in vr and vr[u1][3] == d1_off and vr[u1][4] == d1_off, (
                            f"integrity={integrity} restart lost v_repl2[u1]={d1_off}: {vr}"
                        )
                finally:
                    s2a.stop(cleanup_dir=False)

    # Lineage header transition across restart: ep=0 initial replid copy and ep=1 -> ep=2 replid change with lower offset.
    aof_int = ["--appendonly", "yes", "--appendfsync", "always", "--aof-use-rdb-preamble", "yes", "--aof-integrity-check", "yes", "--cluster-require-full-coverage", "no"]
    with tempfile.TemporaryDirectory(prefix="valkey_aa_lineage_restart_") as td:
        d_dir = Path(td) / "node"
        u_p = make_test_uuid(210)
        r0 = "a" * AA_REPLID_SIZE
        r1 = "b" * AA_REPLID_SIZE
        r2 = "c" * AA_REPLID_SIZE
        n = ValkeyNode(data_dir=d_dir, deployment_id=2, cluster_enabled=True, extra_args=aof_int)
        n.start()
        try:
            with n.client() as c:
                c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
                wait_cluster_ok(c)
            with MockAAPeerServer(u_p, peer_deployment_id=1, peer_replid=r0, epoch=0) as p:
                p.attach(n)
                base_hlc = hlc_pack(int(time.time() * 1000) + 100, 1)
                _, f0, off0 = _build_canon_lww_frame(1, 0, base_hlc, u_p, r0, 0, 0, "SET", make_key_for_slot("lin:0", 9000), "v0")
                p.send_raw(f0)
                with n.client() as c:
                    wait_until(
                        lambda: parse_v_repl2(c.aa_info().get("v_repl2", "")).get(u_p) == (1, r0, 0, off0, off0),
                        timeout=5.0,
                        desc="ep=0 unowned frame durable",
                    )
            n.stop(cleanup_dir=False)

            n = ValkeyNode(data_dir=d_dir, deployment_id=2, cluster_enabled=True, extra_args=aof_int)
            n.start()
            with n.client() as c:
                vr0 = parse_v_repl2(c.aa_info()["v_repl2"])
                assert vr0.get(u_p) == (1, r0, 0, off0, off0), f"ep=0 restart mismatch: {vr0}"

            # Verify ep=1 -> ep=2 replid rotation with lower offset across a real AOF integrity-checked restart.
            with n.client() as c:
                n_sid = n.fetch_shard_id()
                n_rid = c.aa_info()["aa_origin_replid"]
            n.stop(cleanup_dir=False)
            incr_path = sorted((d_dir / "appendonlydir").glob("*.incr.aof"))[-1]
            raw_incr = incr_path.read_bytes()
            running_cksum = 0
            for ln in raw_incr.splitlines():
                if ln.startswith(b"#HDR:v1;") and b";checksum:" in ln:
                    ck_str = ln.split(b";checksum:", 1)[1].rstrip(b";")
                    running_cksum = int(ck_str)
            base_hlc = hlc_pack(int(time.time() * 1000) + 200, 1)
            for ep, rid, off in ((1, r1, 4096), (2, r2, 180)):
                lhdr = pack_aaframe_hdr_v4(
                    AA_OP_ORIGIN_LINEAGE, 2, 0, 0, base_hlc + ep,
                    shard_id=n_sid, failover_epoch=0, origin_offset=0, origin_replid=n_rid,
                )
                lframe = encode_resp("AAFRAME", lhdr, "LINEAGE", "0", f"{u_p}@1={rid}:{ep}:{off}:{off}")
                hdr_prefix = f"#HDR:v1;len:{len(lframe)};checksum:".encode("ascii")
                ck = crc64_valkey(hdr_prefix, running_cksum)
                ck = crc64_valkey(b";\r\n", ck)
                ck = crc64_valkey(lframe, ck)
                running_cksum = ck
                raw_incr += hdr_prefix + f"{ck};\r\n".encode("ascii") + lframe
            incr_path.write_bytes(raw_incr)

            n = ValkeyNode(data_dir=d_dir, deployment_id=2, cluster_enabled=True, extra_args=aof_int)
            n.start()
            with n.client() as c:
                vr2 = parse_v_repl2(c.aa_info()["v_repl2"])
                assert vr2.get(u_p) == (1, r2, 2, 180, 180), f"ep=2 restart mismatch: {vr2}"
        finally:
            n.stop(cleanup_dir=False)


def test_slot_filter_migrateslots_wtarget_and_abort_cleanup() -> None:
    """ASM W_target barrier covers Race 1, Race 2, cross-replid/divergence/timeout aborts, and primary+replica cleanup."""
    # Subtests (a)-(d): Race 1, Race 2, cross-replid orphan, replid divergence, and catch-up timeout.
    with (
        ValkeyNode(deployment_id=2, cluster_enabled=True, extra_args=["--cluster-manual-failover-timeout", "500"]) as sa,
        ValkeyNode(deployment_id=2, cluster_enabled=True, extra_args=["--cluster-manual-failover-timeout", "500"]) as sb,
    ):
        sa_id, sb_id = _setup_two_shard_cluster(sa, sb)
        u_d1 = make_test_uuid(150)
        r1 = "1" * AA_REPLID_SIZE
        r_alt = "9" * AA_REPLID_SIZE
        with (
            MockAAPeerServer(u_d1, peer_deployment_id=1, peer_replid=r1, epoch=1) as p_a,
            MockAAPeerServer(u_d1, peer_deployment_id=1, peer_replid=r1, epoch=1) as p_b,
        ):
            p_a.attach(sa)
            p_b.attach(sb)
            with sa.client() as ca, sb.client() as cb:
                base_hlc = hlc_pack(int(time.time() * 1000) + 100, 1)
                # (a) Race 1: B ahead of A on D1 (slot 500).
                k1 = make_key_for_slot("r1:k1", 500)
                k2 = make_key_for_slot("r1:k2", 500)
                _, f1, off1 = _build_canon_lww_frame(1, 0, base_hlc, u_d1, r1, 1, 0, "SET", k1, "v1")
                _, f2, off2 = _build_canon_lww_frame(1, 0, base_hlc + 1, u_d1, r1, 1, off1, "SET", k2, "v2")
                p_a.send_raw(f1)
                p_b.send_raw(f1)
                p_b.send_raw(f2)
                wait_until(
                    lambda: parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u_d1, (0, "", 0, 0, 0))[3] == off1
                    and parse_v_repl2(cb.aa_info().get("v_repl2", "")).get(u_d1, (0, "", 0, 0, 0))[3] == off2,
                    timeout=5.0,
                    desc="Race 1 setup: A at off1, B at off2",
                )
                assert ca.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", "500", "500", "NODE", sb_id) == "OK"
                time.sleep(0.3)
                # A must still be waiting pre-pause (not completed, not paused for writes).
                migs_wait = str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS"))
                assert "waiting-to-pause" in migs_wait.lower(), migs_wait
                assert ca.cmd("SET", make_key_for_slot("r1:live", 500), "ok_unpaused") == "OK"
                # Deliver f2 to A -> W_target satisfied -> migration finishes cleanly with zero lost writes.
                p_a.send_raw(f2)
                wait_until(
                    lambda: "success" in str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])[0:400].lower(),
                    timeout=8.0,
                    desc="Race 1 migration completed after A caught up",
                )
                assert cb.cmd_str("GET", k1) == "v1"
                assert cb.cmd_str("GET", k2) == "v2"
                assert cb.cmd_str("GET", make_key_for_slot("r1:live", 500)) == "ok_unpaused"

                # (b) Race 2: out-of-order frame in B's dedup ring (slot 501).
                k3_2 = make_key_for_slot("r2:k2", 501)
                k3_3 = make_key_for_slot("r2:k3", 501)
                _, f3, off3 = _build_canon_lww_frame(1, 0, base_hlc + 2, u_d1, r1, 1, off2, "SET", k3_2, "v3")
                _, f4, off4 = _build_canon_lww_frame(1, 0, base_hlc + 3, u_d1, r1, 1, off3, "SET", k3_3, "v4")
                p_b.send_raw(f4)  # gap: off4 enters B's dedup ring while B's contig stays at off2.
                wait_until(
                    lambda: int(cb.aa_info()["frames_recv_total"]) >= 3,
                    timeout=5.0,
                    desc="Race 2 out-of-order frame buffered in B's dedup ring",
                )
                assert parse_v_repl2(cb.aa_info()["v_repl2"])[u_d1][3] == off2
                assert ca.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", "501", "501", "NODE", sb_id) == "OK"
                time.sleep(0.3)
                assert "waiting-to-pause" in str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS")).lower()
                p_a.send_raw(f3)
                p_a.send_raw(f4)
                p_b.send_raw(f3)
                wait_until(
                    lambda: any(
                        "501" in str(m) and "success" in str(m).lower()
                        for m in (ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])
                    )
                    and parse_v_repl2(cb.aa_info()["v_repl2"])[u_d1][3] == off3,
                    timeout=8.0,
                    desc="Race 2 migration completed once A reached dedup offset off4",
                )
                assert cb.cmd_str("GET", k3_2) == "v3"
                assert cb.cmd_str("GET", k3_3) == "v4"

                # (e-timeout) W_target catch-up timeout aborts cleanly without cutover (slot 502).
                # f5 enters B's dedup ring at off5 (past off4 in ring) so W_target[u_d1] = off5 > A's off4.
                filt_before_f5 = int(cb.aa_info()["aa_slot_filtered_total"])
                _, f5, off5 = _build_canon_lww_frame(1, 0, base_hlc + 4, u_d1, r1, 1, off4, "SET", make_key_for_slot("to:k", 502), "v5")
                p_b.send_raw(f5)
                wait_until(
                    lambda: int(cb.aa_info()["aa_slot_filtered_total"]) == filt_before_f5 + 1,
                    timeout=5.0,
                    desc="timeout setup: B received f5 at off5 into dedup ring",
                )
                assert ca.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", "502", "502", "NODE", sb_id) == "OK"
                wait_until(
                    lambda: any(
                        "502" in str(m) and "failed" in str(m).lower()
                        for m in (ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])
                    ),
                    timeout=6.0,
                    desc="W_target catch-up timed out cleanly",
                )
                assert "timed out waiting for aa w_target" in str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS")).lower()
                assert "502" not in next(ln for ln in cb.cmd_str("CLUSTER", "NODES").splitlines() if "myself" in ln)

                # (c) Cross-replid orphan in B's dedup ring fails ESTABLISH closed (slot 503).
                _, f_orp, _ = _build_canon_lww_frame(1, 0, base_hlc + 5, u_d1, r_alt, 1, off5 + 500, "SET", make_key_for_slot("xo:k", 503), "vx")
                p_b.send_raw(f_orp)
                wait_until(lambda: int(cb.aa_info()["fork_detected_total"]) >= 1, timeout=5.0, desc="foreign-replid orphan inserted")
                assert ca.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", "503", "503", "NODE", sb_id) == "OK"
                wait_until(
                    lambda: any(
                        "503" in str(m) and "failed" in str(m).lower()
                        for m in (ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])
                    ),
                    timeout=6.0,
                    desc="ESTABLISH failed closed on foreign-replid dedup entry",
                )
                assert "foreign-replid orphan" in str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS")).lower()
                # Verify B did not leave slot 503 importing after rejected ESTABLISH.
                assert "importing" not in str(cb.cmd_str("CLUSTER", "GETSLOTMIGRATIONS")).lower()
                myself_ln = next(
                    ln for ln in cb.cmd_str("CLUSTER", "NODES").splitlines() if "myself" in ln
                )
                assert "503" not in myself_ln.split()[8:], myself_ln

    # (d) Fail-closed replid mismatch (non-resurrection: transitions immediately to failed, not waiting_to_pause).
    with (
        ValkeyNode(deployment_id=2, cluster_enabled=True) as sa,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as sb,
    ):
        _, sb_id = _setup_two_shard_cluster(sa, sb)
        u_d1 = make_test_uuid(151)
        r_a = "a" * AA_REPLID_SIZE
        r_b = "b" * AA_REPLID_SIZE
        with (
            MockAAPeerServer(u_d1, peer_deployment_id=1, peer_replid=r_a, epoch=1) as p_a,
            MockAAPeerServer(u_d1, peer_deployment_id=1, peer_replid=r_b, epoch=1) as p_b,
        ):
            p_a.attach(sa)
            p_b.attach(sb)
            with sa.client() as ca, sb.client() as cb:
                base_hlc = hlc_pack(int(time.time() * 1000) + 100, 1)
                _, fa, offa = _build_canon_lww_frame(1, 0, base_hlc, u_d1, r_a, 1, 0, "SET", make_key_for_slot("div:a", 500), "va")
                _, fb, offb = _build_canon_lww_frame(1, 0, base_hlc, u_d1, r_b, 1, 0, "SET", make_key_for_slot("div:b", 500), "vb")
                p_a.send_raw(fa)
                p_b.send_raw(fb)
                wait_until(
                    lambda: parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u_d1, (0, "", 0, 0, 0))[3] == offa
                    and parse_v_repl2(cb.aa_info().get("v_repl2", "")).get(u_d1, (0, "", 0, 0, 0))[3] == offb,
                    timeout=5.0,
                    desc="divergent replids established",
                )
                assert ca.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", "500", "500", "NODE", sb_id) == "OK"
                wait_until(
                    lambda: any("failed" in str(m).lower() for m in (ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS") or [])),
                    timeout=6.0,
                    desc="replid mismatch failed closed immediately",
                )
                migs = str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS")).lower()
                assert "origin_replid mismatch" in migs, migs
                assert "waiting-to-pause" not in migs, migs

    # (f) Aborted-import metadata cleanup on BOTH primary B AND HA replica R_B.
    with (
        ValkeyNode(deployment_id=2, cluster_enabled=True) as sa,
        ValkeyNode(deployment_id=2, cluster_enabled=True, extra_args=["--repl-diskless-sync-delay", "0"]) as sb,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as rb,
    ):
        with sa.client() as ca, sb.client() as cb, rb.client() as cr:
            ca.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            cb.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            ca.cmd("CLUSTER", "MEET", "127.0.0.1", str(sb.port), str(sb.bus_port))
            ca.cmd("CLUSTER", "MEET", "127.0.0.1", str(rb.port), str(rb.bus_port))
            wait_cluster_nodes(ca, 3)
            wait_cluster_nodes(cb, 3)
            wait_cluster_nodes(cr, 3)
            wait_cluster_ok(ca)
            sb_id = cb.cmd_str("CLUSTER", "MYID")
            assert cr.cmd("CLUSTER", "REPLICATE", sb_id) == "OK"
            wait_until(
                lambda: "master_link_status:up" in cr.cmd_str("INFO", "replication"),
                timeout=8.0,
                desc="rb linked to sb",
            )
            base_b_mem = int(cb.aa_info()["tombstone_mem_bytes"])
            base_r_mem = int(cr.aa_info()["tombstone_mem_bytes"])
            assert ca.cmd("DEBUG", "SLOTMIGRATION", "prevent-pause", "1") == "OK"
            assert ca.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", "600", "600", "NODE", sb_id) == "OK"
            wait_until(
                lambda: "waiting-to-pause" in str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS")).lower(),
                timeout=6.0,
                desc="import active and paused pre-cutover",
            )

        u_d1 = make_test_uuid(152)
        r1 = "d" * AA_REPLID_SIZE
        with MockAAPeerServer(u_d1, peer_deployment_id=1, peer_replid=r1, epoch=1) as p_b:
            p_b.attach(sb)
            with sa.client() as ca, sb.client() as cb, rb.client() as cr:
                k_ttl = make_key_for_slot("ab:ttl", 600)
                k_del = make_key_for_slot("ab:del", 600)
                now_ms = int(time.time() * 1000)
                base_hlc = hlc_pack(now_ms + 100, 1)
                _, ft1, off = _build_canon_aaframe(AA_OP_LWW_BLIND, 1, 0, 0, base_hlc, u_d1, r1, 1, 0, "SET", k_ttl, "v")
                _, ft2, off = _build_canon_aaframe(AA_OP_TTL_ONLY, 1, 0, 0, base_hlc + 1, u_d1, r1, 1, off, "PEXPIREAT", k_ttl, str(now_ms + 600000))
                _, fd1, off = _build_canon_aaframe(AA_OP_LWW_BLIND, 1, 0, 0, base_hlc + 2, u_d1, r1, 1, off, "SET", k_del, "v")
                _, fd2, off = _build_canon_aaframe(AA_OP_TOMBSTONE, 1, 0, 0, base_hlc + 3, u_d1, r1, 1, off, "DEL", k_del)
                p_b.send_raw(ft1 + ft2 + fd1 + fd2)
                wait_until(
                    lambda: int(cb.aa_info()["tombstone_count"]) == 1
                    and int(cb.aa_info()["ttl_meta_count"]) == 1
                    and int(cr.aa_info()["tombstone_count"]) == 1
                    and int(cr.aa_info()["ttl_meta_count"]) == 1,
                    timeout=6.0,
                    desc="importing slot tombstone + ttl_meta replicated to both B and R_B",
                )
                assert int(cb.aa_info()["tombstone_mem_bytes"]) > base_b_mem
                assert int(cr.aa_info()["tombstone_mem_bytes"]) > base_r_mem

                assert ca.cmd("CLUSTER", "CANCELSLOTMIGRATIONS") == "OK"
                wait_until(
                    lambda: "cancelled" in str(ca.cmd_str("CLUSTER", "GETSLOTMIGRATIONS")).lower(),
                    timeout=6.0,
                    desc="migration cancelled",
                )
                wait_until(
                    lambda: cb.cmd("DBSIZE") == 0
                    and cr.cmd("DBSIZE") == 0
                    and int(cb.aa_info()["tombstone_count"]) == 0
                    and int(cb.aa_info()["ttl_meta_count"]) == 0
                    and int(cr.aa_info()["tombstone_count"]) == 0
                    and int(cr.aa_info()["ttl_meta_count"]) == 0
                    and int(cb.aa_info()["tombstone_mem_bytes"]) == base_b_mem
                    and int(cr.aa_info()["tombstone_mem_bytes"]) == base_r_mem,
                    timeout=6.0,
                    desc="aborted import cleared keys, tombstones, ttl_meta, and tombstone_mem_bytes on BOTH B and R_B",
                )


def test_slot_filter_edge_cases_and_fullsync() -> None:
    """Edge cases: CRDT delta pre-filter validation, LWW_BLIND guard, orphan suppression, FLUSHSLOT, and FULLSYNC trailing replay."""
    aof_args = ["--appendonly", "yes", "--appendfsync", "always", "--repl-diskless-sync-delay", "0", "--cluster-require-full-coverage", "no"]
    with tempfile.TemporaryDirectory(prefix="valkey_aa_edges_") as td:
        sa_dir = Path(td) / "sa"
        sa = ValkeyNode(data_dir=sa_dir, deployment_id=2, cluster_enabled=True, load_crdt=True, extra_args=aof_args)
        sa.start()
        try:
            with (
                ValkeyNode(deployment_id=2, cluster_enabled=True, load_crdt=True, extra_args=["--cluster-require-full-coverage", "no"]) as ra,
                ValkeyNode(deployment_id=3, load_crdt=True) as d3,
            ):
                u_sa, u_d3 = sa.fetch_shard_id(), d3.fetch_shard_id()
                with sa.client() as ca, ra.client() as cr, d3.client() as c3:
                    ca.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
                    ca.cmd("CLUSTER", "MEET", "127.0.0.1", str(ra.port), str(ra.bus_port))
                    wait_cluster_nodes(ca, 2)
                    wait_cluster_nodes(cr, 2)
                    wait_cluster_ok(ca)
                    assert cr.cmd("CLUSTER", "REPLICATE", ca.cmd_str("CLUSTER", "MYID")) == "OK"
                    wait_until(
                        lambda: "master_link_status:up" in cr.cmd_str("INFO", "replication"),
                        timeout=8.0,
                        desc="ra linked to sa",
                    )
                    assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, u_d3) == "OK"
                    assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", sa.port, u_sa) == "OK"
                    wait_until(
                        lambda: any("state=9 " in s for s in ca.cmd_str("AA", "PEER", "LIST"))
                        and any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")),
                        timeout=8.0,
                        desc="sa <-> d3 ONLINE",
                    )

                    now_ms = int(time.time() * 1000)
                    u_p = make_test_uuid(160)
                    r_p = "4" * AA_REPLID_SIZE
                    r_orp = "5" * AA_REPLID_SIZE
                    k_un_arch = make_key_for_slot("uarch:pn", 9000)
                    assert c3.cmd("INCRBY", k_un_arch, "10") == 10
                    wait_until(
                        lambda: int(ca.aa_info()["aa_slot_filtered_total"]) >= 1,
                        timeout=5.0,
                        desc="d3 initial INCRBY filtered on sa",
                    )
                    assert ca.cmd("DBSIZE") == 0

                    # 1) Malformed and unknown CRDT delta on unowned slot 9000 still fails closed before filtering.
                    vr_before = parse_v_repl2(ca.aa_info()["v_repl2"])
                    filt_before = int(ca.aa_info()["aa_slot_filtered_total"])
                    for cid, bad_payload in ((1, b"\x07garbage"), (255, b"opaque")):
                        h_bad = pack_aaframe_hdr_v4(
                            AA_OP_CRDT_DELTA, 1, 0, cid << AA_FLAG_CRDT_TYPE_SHIFT,
                            hlc_pack(now_ms + 50, 1), shard_id=u_p, failover_epoch=1,
                            origin_offset=1, origin_replid=r_p,
                        )
                        with MockAAPeerServer(make_test_uuid(274), peer_deployment_id=274) as bad_inj:
                            bad_inj.attach(sa)
                            bad_inj.send_frame("AAFRAME", h_bad, k_un_arch, bad_payload)
                            bad_inj.wait_closed(timeout=3.0)
                            assert ca.cmd("AA", "PEER", "DEL", "127.0.0.1", bad_inj.port) == "OK"
                    vr_after = parse_v_repl2(ca.aa_info()["v_repl2"])
                    assert vr_after.get(u_p, (1, "0" * 40, 0, 0, 0)) == (1, "0" * 40, 0, 0, 0), (
                        f"rejected delta advanced v_repl2[{u_p}]: {vr_after}"
                    )
                    assert vr_after.get(u_d3, (0, "", 0, 0, 0))[3] == vr_before.get(u_d3, (0, "", 0, 0, 0))[3], (vr_before, vr_after)
                    assert int(ca.aa_info()["aa_slot_filtered_total"]) == filt_before

                    # Valid 78 B OP_ARCHIVE on unowned slot 9000 skips local apply, advances v_repl2, and relays to D3.
                    arch = _pack_pn_archive_78(0, 0, 1, 1, 0x1111, 7, 0, hlc_pack(now_ms + 10, 1), hlc_pack(now_ms + 20, 1), 0)
                    with MockAAPeerServer(u_p, peer_deployment_id=1, peer_replid=r_p, epoch=1) as p_crdt:
                        p_crdt.attach(sa)
                        _, f_arch, off_arch = _build_canon_aaframe(
                            AA_OP_CRDT_DELTA, 1, 0, 1 << AA_FLAG_CRDT_TYPE_SHIFT,
                            hlc_pack(now_ms + 60, 1), u_p, r_p, 1, 0, k_un_arch, arch,
                        )
                        p_crdt.send_raw(f_arch)
                        wait_until(
                            lambda: c3.cmd_str("GET", k_un_arch) == "17"
                            and parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u_p, (0, "", 0, 0, 0))[3] == off_arch,
                            timeout=6.0,
                            desc="valid unowned OP_ARCHIVE relayed to D3 and advanced v_repl2",
                        )
                        assert ca.cmd("DBSIZE") == 0
                        assert int(ca.aa_info()["aa_slot_filtered_total"]) >= filt_before + 1

                        # 2) AA_OP_LWW_BLIND unknown subcommand and malformed RESTORE preserve tombstone & ttl_meta.
                        k_own_tomb = make_key_for_slot("lww:tomb", 100)
                        k_own_ttl = make_key_for_slot("lww:ttl", 100)
                        assert ca.cmd("SET", k_own_tomb, "v") == "OK"
                        assert ca.cmd("DEL", k_own_tomb) == 1
                        assert ca.cmd("SET", k_own_ttl, "v") == "OK"
                        assert ca.cmd("PEXPIRE", k_own_ttl, "600000") == 1
                        lost_before = int(ca.aa_info()["lww_remote_lost_total"])
                        _, f_bog, off_bog = _build_canon_aaframe(
                            AA_OP_LWW_BLIND, 1, 0, 0, hlc_pack(now_ms + 200, 1),
                            u_p, r_p, 1, off_arch, "BOGUS", k_own_tomb, "val",
                        )
                        p_crdt.send_raw(f_bog)
                        wait_until(
                            lambda: parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u_p, (0, "", 0, 0, 0))[3] == off_bog,
                            timeout=5.0,
                            desc="unknown LWW_BLIND subcmd advanced cursor as lost_frame",
                        )
                        assert int(ca.aa_info()["lww_remote_lost_total"]) == lost_before + 1
                        assert int(ca.aa_info()["tombstone_count"]) == 1
                        h_bad_res = pack_aaframe_hdr_v4(
                            AA_OP_LWW_BLIND, 1, 0, 0, hlc_pack(now_ms + 210, 1),
                            shard_id=u_p, failover_epoch=1, origin_offset=0, origin_replid=r_p,
                        )
                        fr_r = int(ca.aa_info()["frames_recv_total"])
                        p_crdt.send_frame("AAFRAME", h_bad_res, "RESTORE", k_own_tomb, "0", b"corrupt-dump")
                        p_crdt.send_frame("AAFRAME", h_bad_res, "RESTORE", k_own_ttl, "0", b"corrupt-dump")
                        wait_until(lambda: int(ca.aa_info()["frames_recv_total"]) >= fr_r + 2, timeout=5.0, desc="corrupt RESTORE frames processed")
                        assert int(ca.aa_info()["tombstone_count"]) == 1
                        assert int(ca.aa_info()["ttl_meta_count"]) == 1
                        assert ca.cmd("PTTL", k_own_ttl) > 0

                        # 3) Orphan suppression on unowned slot 9000 emits zero phantom frames and skips fork_sibling_merged_total.
                        cap_sid = make_test_uuid(309)
                        cap_sock = sa.client(timeout=3.0)
                        try:
                            sa_info_cap = ca.aa_info()
                            sa_vr_cap = parse_v_repl2(sa_info_cap.get("v_repl2", ""))
                            cap_self_off = sa_vr_cap[u_sa][3] if u_sa in sa_vr_cap else 0
                            replconf_aa_handshake(cap_sock, cap_sid, 4)
                            cap_sock.send_raw(encode_resp(
                                "PSYNC_AA", cap_sid, "9" * 40, "0", "1",
                                f"{u_sa}:{sa_info_cap['aa_origin_replid']}:{sa_info_cap['aa_failover_epoch']}:{cap_self_off}",
                            ))
                            assert cap_sock.read_line().startswith(b"+CONTINUE_AA ")
                            fsm_before = int(ca.aa_info()["fork_sibling_merged_total"])
                            k_orp = make_key_for_slot("orp:unowned", 9000)
                            # Self orphan on unowned slot.
                            h_so = pack_aaframe_hdr_v4(
                                AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 300, 1),
                                shard_id=u_sa, failover_epoch=int(ca.aa_info()["aa_failover_epoch"]),
                                origin_offset=9999, origin_replid=r_orp,
                            )
                            # Foreign orphan on unowned slot.
                            h_fo = pack_aaframe_hdr_v4(
                                AA_OP_LWW_BLIND, 1, 0, 0, hlc_pack(now_ms + 301, 1),
                                shard_id=u_p, failover_epoch=1, origin_offset=9999, origin_replid=r_orp,
                            )
                            fr_o = int(ca.aa_info()["frames_recv_total"])
                            p_crdt.send_frame("AAFRAME", h_so, "SET", k_orp, "s")
                            p_crdt.send_frame("AAFRAME", h_fo, "SET", k_orp, "f")
                            wait_until(lambda: int(ca.aa_info()["frames_recv_total"]) >= fr_o + 2, timeout=5.0, desc="unowned orphan frames processed")
                            assert int(ca.aa_info()["fork_sibling_merged_total"]) == fsm_before
                            # Slot 9000 is unserved on sa; only k_own_ttl remains in db0.
                            assert ca.cmd("DBSIZE") == 1
                            # Emit a post-orphan sentinel on owned slot 100 and drain cap_sock
                            # through it so any phantom orphan re-emission would be observed.
                            k_sent = make_key_for_slot("orp:sentinel", 100)
                            assert ca.cmd("SET", k_sent, "ok") == "OK"
                            cap_sock.sock.settimeout(2.0)
                            saw_sentinel = False
                            while True:
                                try:
                                    msg = cap_sock.read_reply()
                                except (socket.timeout, TimeoutError):
                                    break
                                if isinstance(msg, list) and len(msg) >= 3 and msg[0].upper() == b"AAFRAME":
                                    mh = unpack_aaframe_hdr_v4(msg[1])
                                    assert (mh["flags"] & AA_FLAG_SPLIT_RECONCILED) == 0, f"unexpected SPLIT_RECONCILED frame: {msg!r}"
                                    assert k_orp.encode() not in msg[2:], f"unexpected phantom frame for unowned orphan: {msg!r}"
                                    if k_sent.encode() in msg[2:]:
                                        saw_sentinel = True
                                        break
                            assert saw_sentinel, "capture peer did not receive post-orphan sentinel"
                        finally:
                            cap_sock.close()

                        # 4) FLUSHSLOT on unowned slot 9000 retains aa_slot_flush_meta across restart and HA replica.
                        won_before = int(ca.aa_info()["lww_remote_won_total"])
                        filt_fs = int(ca.aa_info()["aa_slot_filtered_total"])
                        lost_fs = int(ca.aa_info()["lww_remote_lost_total"])
                        t_hi = hlc_pack(now_ms + 500, 1)
                        t_lo = hlc_pack(now_ms + 400, 1)
                        _, f_fs_hi, off_fs = _build_canon_aaframe(
                            AA_OP_DB_EPOCH, 1, 0, 0, t_hi, u_p, r_p, 1, off_bog, "FLUSHSLOT", "9000",
                        )
                        _, f_fs_lo, off_fs2 = _build_canon_aaframe(
                            AA_OP_DB_EPOCH, 1, 0, 0, t_lo, u_p, r_p, 1, off_fs, "FLUSHSLOT", "9000",
                        )
                        p_crdt.send_raw(f_fs_hi)
                        wait_until(
                            lambda: parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u_p, (0, "", 0, 0, 0))[3] == off_fs
                            and parse_v_repl2(cr.aa_info().get("v_repl2", "")).get(u_p, (0, "", 0, 0, 0))[3] == off_fs,
                            timeout=5.0,
                            desc="unowned FLUSHSLOT fence replicated to HA replica",
                        )
                        assert int(ca.aa_info()["lww_remote_won_total"]) == won_before
                        assert int(ca.aa_info()["aa_slot_filtered_total"]) == filt_fs + 1
                        p_crdt.send_raw(f_fs_lo)
                        wait_until(
                            lambda: parse_v_repl2(ca.aa_info().get("v_repl2", "")).get(u_p, (0, "", 0, 0, 0))[3] == off_fs2,
                            timeout=5.0,
                            desc="losing FLUSHSLOT recorded as lost_frame",
                        )
                        assert int(ca.aa_info()["lww_remote_lost_total"]) == lost_fs + 1

                    # Stop sa while it is still primary so its nodes.conf stays primary on restart,
                    # then promote replica ra and confirm its retained flushslot fence rejects t_lo.
                    sa.stop(cleanup_dir=False)
                    assert cr.cmd("CLUSTER", "FAILOVER", "TAKEOVER") == "OK"
                    wait_until(lambda: "role:master" in cr.cmd_str("INFO", "replication"), timeout=8.0, desc="ra promoted")
                    r_lost_before = int(cr.aa_info()["lww_remote_lost_total"])
                    h_lo = pack_aaframe_hdr_v4(
                        AA_OP_DB_EPOCH, 1, 0, 0, t_lo, shard_id=u_p, failover_epoch=1,
                        origin_offset=0, origin_replid=r_p,
                    )
                    with MockAAPeerServer(make_test_uuid(275), peer_deployment_id=275) as inj_r:
                        inj_r.attach(ra)
                        inj_r.send_frame("AAFRAME", h_lo, "FLUSHSLOT", "9000")
                        wait_until(
                            lambda: int(cr.aa_info()["lww_remote_lost_total"]) == r_lost_before + 1,
                            timeout=5.0,
                            desc="promoted ra rejected t_lo FLUSHSLOT",
                        )

            # Restart sa and confirm unowned FLUSHSLOT fence survived AOF replay.
            sa = ValkeyNode(data_dir=sa_dir, deployment_id=2, cluster_enabled=True, load_crdt=True, extra_args=aof_args)
            sa.start()
            with sa.client() as ca:
                sa_lost_before = int(ca.aa_info()["lww_remote_lost_total"])
                h_lo = pack_aaframe_hdr_v4(
                    AA_OP_DB_EPOCH, 1, 0, 0, t_lo,
                    shard_id=make_test_uuid(160), failover_epoch=1, origin_offset=0, origin_replid="4" * AA_REPLID_SIZE,
                )
                with MockAAPeerServer(make_test_uuid(276), peer_deployment_id=276) as inj_sa:
                    inj_sa.attach(sa)
                    inj_sa.send_frame("AAFRAME", h_lo, "FLUSHSLOT", "9000")
                    wait_until(
                        lambda: int(ca.aa_info()["lww_remote_lost_total"]) == sa_lost_before + 1,
                        timeout=5.0,
                        desc="restarted sa rejected t_lo FLUSHSLOT",
                    )
        finally:
            sa.stop(cleanup_dir=False)

    # 5) FULLSYNC_AA post-EOF trailing replay filters unowned slots on receiver.
    with ValkeyNode(deployment_id=1) as seed_fs:
        with seed_fs.client() as cs:
            cs.cmd("SAVE")
            fs_sid = seed_fs.fetch_shard_id()
            fs_rid = cs.aa_info()["aa_origin_replid"]
            fs_rdb = (seed_fs.data_dir / "dump.rdb").read_bytes()

    def fake_fullsync_sender(conn: socket.socket, _idx: int) -> None:
        buf = bytearray()
        conn.settimeout(5.0)
        while True:
            try:
                argv = read_resp_command_from_sock(conn, buf)
            except (OSError, EOFError, ValueError):
                return
            if not argv:
                return
            op = argv[0].upper()
            if op == b"PING":
                conn.sendall(b"+PONG\r\n")
            elif op == b"REPLCONF":
                if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                    conn.sendall(b"+OK 3\r\n")
                else:
                    conn.sendall(b"+OK\r\n")
            elif op in (b"PSYNC_AA", b"FULLSYNC_AA"):
                conn.sendall(f"+FULLRESYNC_AA {fs_sid} {fs_rid} 0 1 {fs_sid}:{fs_rid}:0:0\r\n${len(fs_rdb)}\r\n".encode() + fs_rdb)
                base_hlc = hlc_pack(int(time.time() * 1000) + 100, 1)
                _, f_own, off = _build_canon_lww_frame(1, 0, base_hlc, fs_sid, fs_rid, 0, 0, "SET", make_key_for_slot("fs:own", 100), "keep")
                _, f_un, _ = _build_canon_lww_frame(1, 0, base_hlc + 1, fs_sid, fs_rid, 0, off, "SET", make_key_for_slot("fs:un", 9000), "drop")
                conn.sendall(f_own + f_un)
                time.sleep(1.5)
                return

    with WirePeerServer(fake_fullsync_sender) as fs_srv, ValkeyNode(deployment_id=2, cluster_enabled=True, extra_args=["--cluster-require-full-coverage", "no"]) as recv:
        with recv.client() as cr:
            cr.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            wait_cluster_ok(cr)
            assert cr.cmd("AA", "PEER", "ADD", "127.0.0.1", fs_srv.port, fs_sid) == "OK"
            wait_until(
                lambda: cr.cmd_str("GET", make_key_for_slot("fs:own", 100)) == "keep"
                and int(cr.aa_info()["aa_slot_filtered_total"]) >= 1,
                timeout=8.0,
                desc="FULLSYNC_AA trailing replay applied owned slot 100 and filtered unowned slot 9000",
            )
            assert cr.cmd("DBSIZE") == 1


def _can_ping(port: int) -> bool:
    try:
        with RespClient("127.0.0.1", port, timeout=0.5) as c:
            return c.cmd_str("PING") == "PONG"
    except Exception:
        return False


TESTS: List[Tuple[str, Callable[[], None]]] = [
    ("mesh-hop-v1", test_mesh_v2_hop_overflow_and_v1_gate),
    ("force-fullsync", test_persisted_force_fullsync_across_restart),
    ("fence-reject", test_fenced_primary_rejects_writes_scripts_and_exec),
    ("tombstone-gc", test_paced_emergency_tombstone_gc),
    ("rejoin-quorum", test_rejoin_quarantine_dump_and_self_fence_quorum_loss),
    ("hlc-borrow-dedup", test_hlc_borrow_exhaustion_and_dedup_key),
    ("hlc-skew", test_skew_rejection_emits_aa_skew_and_preserves_cursor),
    ("durable-hold", test_durable_hold_bounds_and_fsync_progress),
    ("peer-auth", test_per_peer_isolated_auth_and_metrics),
    ("rdb-missing-meta", test_rdb_merge_rejects_missing_keymeta),
    ("slot-fullsync", test_slot_filtered_fullsync_preserves_known_peers),
    ("primary-exec", test_primary_non_suppression_and_atomic_exec),
    ("aof-preamble", test_aof_preamble_enforcement_and_bgrewrite_tombstones),
    ("aof-crc-rdb-chk", test_corrupt_aof_hdr_crc_and_valkey_check_rdb_235_236),
    ("durable-merge", test_rdb_merge_preserves_local_durable_offset),
    ("lineage-conf", test_lineage_conf_fail_closed_and_cluster_reset_epoch),
    ("flushslot-hlc", test_cluster_flushslot_scoped_and_equal_hlc_tiebreak),
    ("fullsync-fault-recovery", test_fullsync_fault_recovery_and_cleanup),
    ("vector-gc-3deployment", test_vector_gc_3deployment_anti_resurrection),
    ("vector-gc-split-socket", test_vector_gc_split_socket_anti_resurrection),
    ("vector-gc-idle-origin-3node", test_vector_gc_3node_idle_origin_liveness),
    ("aof-always-sigkill", test_aof_fsync_always_sigkill_recovery),
    ("migrateslots-tail-fence", test_cluster_migrateslots_tail_fence_drain),
    ("rdb81-default-off", test_rdb_version_81_default_off_parity),
    ("vanilla-ha-rdb81", test_vanilla_ha_replica_gets_rdb81_and_capa_aa_gets_rdb82),
    ("filtered-slot-nonwipe", test_filtered_slot_fullsync_non_wipe),
    ("tls-replconf-security", test_tls_required_and_replconf_pr5447_security),
    ("t4-ring-orphan-split", test_t4_ring_orphan_and_split_reconciled),
    ("fullsync-caps-dos", test_fullsync_concurrency_cap_and_rlen_dos_cap),
    ("pipelined-fullsync-and-replconf-backoff", test_pipelined_fullsync_dup_guard_and_wait_replconf_backoff),
    ("uuid-lifecycle", test_uuid_lifecycle_and_v1_lineage_refusal),
    ("ha-uuid-inheritance-failover", test_ha_uuid_inheritance_and_failover),
    ("multi-shard-same-deployment", test_multi_shard_same_deployment_scale_out),
    ("stream-retire-gc", test_stream_retire_and_gc_no_resurrection),
    ("migrateslots-hlc-bump", test_migrateslots_tail_fence_hlc_bump),
    ("inline-ttl-del-convergence", test_inline_ttl_del_convergence),
    ("fenced-admin-block", test_fenced_node_blocks_admin_mutating_cmds),
    ("cme-native-shard-id-epoch", test_cme_native_shard_id_and_epoch_reuse),
    ("cme-failover-force-takeover", test_cme_failover_force_and_takeover_epoch_history),
    ("cme-cluster-reset-fenced", test_cme_cluster_reset_fenced_blocked_and_unfenced_new_shard),
    ("cross-deployment-dup-shard-id", test_cross_deployment_duplicate_shard_id_no_zombie_fence),
    ("intra-deployment-multi-primary", test_intra_deployment_multi_primary_shard_id_refusal),
    ("non-empty-boot-mismatch", test_non_empty_boot_mismatch_deployment_shard_id_and_epoch_mode),
    ("deployment-mask-overflow-65plus", test_deployment_mask_1_64_and_overflow_65_plus_offset_invariance),
    ("aacrdt-replay-acl", test_aacrdt_replay_non_admin_rejected),
    ("pncounter-128", test_pncounter_128bit_and_overflow_e2e),
    ("sticky-zombie-crdt-borrow", test_sticky_zombie_fence_and_crdt_borrow_gate),
    ("orset-del-deployment", test_orset_concurrent_srem_vs_del_and_del_deployment),
    ("hash-tiebreak", test_hash_equal_hlc_reset_tiebreak_and_hsetex),
    ("hincrbyfloat-nan-rollback", test_hincrbyfloat_nan_rollback),
    ("hash-pn-base-and-archive", test_hash_pn_base_and_archive),
    ("crdt-aof-rewrite-dbs", test_crdt_common_aof_rewrite_db1_15_and_meta),
    ("immutable-dup", test_immutable_aa_enabled_and_obj_module_dup_safety),
    ("crdt-ttl-pxat", test_crdt_ttl_pxat_without_hlc_remint),
    ("crdt-archived-base-live", test_crdt_archived_base_live_compaction),
    ("same-deployment-tiebreak-3deployment", test_same_deployment_tiebreak_3deployment_convergence),
    ("mixed-type-set-crdt-convergence", test_mixed_type_set_crdt_convergence),
    ("crdt-maint-vs-stale-bad", test_retired_writer_maintenance_vs_stale_and_bad_e2e),
    ("sync-gen-unfence", test_premature_unfence_blocked_and_merge_post_gc_rejected),
    ("fetch-missing-orphan-pn", test_fetch_missing_orphan_pn_and_fullsync_crdt),
    ("split-reconciled-pn-no-double-count", test_split_reconciled_pn_no_double_count),
    ("post-promo-orphan-crdt", test_post_promotion_pre_closure_orphan_crdt_delta_reemitted),
    ("zero-freeze-fullsync", test_zero_freeze_fullsync_latency_and_convergence),
    ("cme-non-failover-bump-case1", test_cme_non_failover_epoch_bump_case1_psync),
    ("cme-boot-empty-epoch-zero", test_cme_boot_empty_configepoch_zero),
    ("cross-mode-cme-standalone", test_cross_mode_cme_and_standalone_peering),
    ("v3-contract-edge-regressions", test_v3_contract_edge_regressions),
    ("deployment-id-compat-conflicts", test_deployment_id_compat_and_conflicts),
    ("bug1-relayed-hub-diamond-fsync", test_bug1_relayed_hub_and_spoke_diamond_and_fsync_chain),
    ("bug2-dedup-fifo-resize", test_bug2_sustained_dedup_fifo_and_config_resize),
    ("slot-filter-asym-relay-gc", test_slot_filter_asymmetric_relay_and_gc),
    ("slot-filter-cme-ha-gossip-lag", test_slot_filter_cme_ha_replica_gossip_lag_and_bookmark),
    ("slot-filter-aof-always-lineage", test_slot_filter_aof_always_coalesced_and_lineage_restart),
    ("slot-filter-migrateslots-wtarget", test_slot_filter_migrateslots_wtarget_and_abort_cleanup),
    ("slot-filter-edges-and-fullsync", test_slot_filter_edge_cases_and_fullsync),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Valkey Active-Active regression tests")
    parser.add_argument("--filter", default="", help="Only run tests whose ID or name contains this substring")
    args = parser.parse_args()

    verify_binaries_exist()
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

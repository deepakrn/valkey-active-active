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
    """Real RDB with opcodes 236 and 235 passes valkey-check-rdb; corrupt AOF #HDR CRC fails closed."""
    with ValkeyNode(deployment_id=1) as n1:
        with n1.client() as c:
            c.cmd("SET", "ck:k", "v")
            c.cmd("FLUSHDB")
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
    """Non-CRDT slice: preamble enforcement, BGREWRITEAOF 0x07 tail, and lineage restore across restart."""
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
        n1 = ValkeyNode(data_dir=good_dir, deployment_id=1, extra_args=aof_args)
        try:
            n1.start()
            with n1.client() as c:
                c.cmd("SET", "aof:live", "alive")
                c.cmd("SET", "aof:tomb", "gone")
                c.cmd("DEL", "aof:tomb")
                assert "tombstone" in c.cmd_str("AA", "META", "aof:tomb")
                c.cmd("SAVE")
                c.cmd("DEBUG", "RELOAD")
                epoch_bumped = int(c.aa_info()["aa_failover_epoch"])
                assert epoch_bumped > 0, f"expected epoch > 0 after DEBUG RELOAD, got {epoch_bumped}"
                meta_live = c.cmd_str("AA", "META", "aof:live")
                replid1 = c.aa_info()["aa_origin_replid"]
                c.cmd("BGREWRITEAOF")
                wait_until(
                    lambda: "aof_rewrite_in_progress:0" in c.cmd_str("INFO", "persistence"),
                    timeout=8.0,
                    desc="BGREWRITEAOF completion",
                )
            aof_dir = good_dir / "appendonlydir"
            incr_files = sorted(aof_dir.glob("*.incr.aof"))
            assert incr_files, "missing .incr.aof after BGREWRITEAOF"
            tail_bytes = b"".join(p.read_bytes() for p in incr_files)
            hdr_matches = list(re.finditer(rb"#HDR:v1;[^\r\n]*;checksum:(\d+);\r\n", tail_bytes))
            assert hdr_matches, (
                f"missing full #HDR:v1;...;checksum:<digits>;\\r\\n header in .incr.aof: {tail_bytes!r}"
            )
            with n1.client() as ci:
                info1_pre = ci.aa_info()
                c1_uuid = info1_pre["aa_shard_id"]
            parsed_frames = parse_aof_aaframe_v4(tail_bytes)
            lin_frames = [(h, sub) for (h, sub) in parsed_frames if h["op_type"] == AA_OP_ORIGIN_LINEAGE]
            assert lin_frames, f"structurally parsed AA_OP_ORIGIN_LINEAGE (0x07) frame missing: {parsed_frames!r}"
            lin_hdr, lin_sub = lin_frames[-1]
            assert lin_hdr["ver"] == 4 and lin_sub[0] == b"LINEAGE", f"unexpected 0x07 frame: {lin_hdr} {lin_sub}"
            assert int(lin_sub[1]) == epoch_bumped, f"0x07 epoch mismatch: {lin_sub!r} != {epoch_bumped}"
            # Local write emission into v_repl2 is wired later; verify empty marker '-' here.
            assert lin_sub[2] == b"-", (
                f"unexpected 0x07 v_repl2 payload before write emission is wired: {lin_sub[2]!r}"
            )

            probe_epoch = epoch_bumped + 7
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
                hlc=lin_hdr["hlc"],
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

            manifest = next(aof_dir.glob("*.manifest"))
            chk = subprocess.run([str(VALKEY_CHECK_AOF), str(manifest)], capture_output=True, text=True, check=False)
            assert chk.returncode == 0, f"valkey-check-aof failed ({chk.returncode}): {chk.stdout} {chk.stderr}"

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

        n1 = ValkeyNode(data_dir=good_dir, deployment_id=1, extra_args=aof_args)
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
                assert probe_v2.rsplit(":", 1)[0] + ":" in info_after.get("v_repl2", ""), (
                    f"0x07 did not restore {probe_v2!r} (epoch/replid/offset) into v_repl2: {info_after.get('v_repl2')!r}"
                )
        finally:
            n1.stop(cleanup_dir=False)


def test_aof_fsync_always_sigkill_recovery() -> None:
    """Non-CRDT slice: AOF_FSYNC_ALWAYS + SIGKILL crash recovery (no graceful SIGTERM)."""
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        aof_args = [
            "--appendonly", "yes",
            "--appendfsync", "always",
            "--aof-use-rdb-preamble", "yes",
            "--aof-integrity-check", "yes",
        ]
        n1 = ValkeyNode(data_dir=d, deployment_id=1, extra_args=aof_args)
        n1.start()
        try:
            with n1.client() as c:
                for i in range(200):
                    assert c.cmd("SET", f"sk:live:{i}", f"v{i}") == "OK"
                for i in range(20):
                    assert c.cmd("SET", f"sk:tomb:{i}", "gone") == "OK"
                    assert c.cmd("DEL", f"sk:tomb:{i}") == 1
            assert n1.proc is not None
            os.kill(n1.proc.pid, signal.SIGKILL)
            rc = n1.proc.wait(timeout=5.0)
            assert rc == -signal.SIGKILL, f"expected SIGKILL death, got rc={rc}"
        finally:
            n1.stop(cleanup_dir=False)

        manifest = next((d / "appendonlydir").glob("*.manifest"))
        chk = subprocess.run([str(VALKEY_CHECK_AOF), str(manifest)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"valkey-check-aof failed post-SIGKILL: {chk.stdout} {chk.stderr}"

        n1 = ValkeyNode(data_dir=d, deployment_id=1, extra_args=aof_args)
        try:
            n1.start()
            with n1.client() as c:
                for i in range(200):
                    assert c.cmd_str("GET", f"sk:live:{i}") == f"v{i}", f"lost sk:live:{i} after SIGKILL"
                for i in range(20):
                    assert c.cmd("GET", f"sk:tomb:{i}") is None
        finally:
            n1.stop(cleanup_dir=False)


TESTS: List[Tuple[str, Callable[[], None]]] = [
    ("vanilla-ha-rdb81", test_vanilla_ha_replica_gets_rdb81_and_capa_aa_gets_rdb82),
    ("inline-ttl-del-convergence", test_inline_ttl_del_convergence),
    ("rdb81-parity", test_rdb_version_81_default_off_parity),
    ("aof-hdr-crc-and-check-rdb", test_corrupt_aof_hdr_crc_and_valkey_check_rdb_235_236),
    ("aof-preamble-bgrewrite", test_aof_preamble_enforcement_and_bgrewrite_tombstones),
    ("aof-always-sigkill", test_aof_fsync_always_sigkill_recovery),
]




def main() -> int:
    parser = argparse.ArgumentParser(description="Run Valkey Active-Active regression tests")
    parser.add_argument("--filter", default="", help="Only run tests whose ID or name contains this substring")
    args = parser.parse_args()

    verify_binaries_exist(require_check_rdb=True, require_check_aof=True, require_crdt_module=False)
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

#!/usr/bin/env python3
"""Automated regression and fault-injection suite for Valkey Active-Active.

Exercises real `valkey-server`, `valkey-check-rdb`, and `valkey_aa_crdt.so`
processes over loopback TCP inside isolated temporary directories.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from typing import Callable, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aa_testlib import (  # noqa: E402
    AA_FLAG_HAS_HOP_TRAIL,
    AA_FLAG_SPLIT_RECONCILED,
    AA_HOP_SLOT_OVERFLOW,
    AA_OP_CRDT_DELTA,
    AA_OP_DB_EPOCH,
    AA_OP_LWW_BLIND,
    AA_OP_ORIGIN_LINEAGE,
    AA_OP_TOMBSTONE,
    AA_REPLID_SIZE,
    CRDT_UNIT_TEST,
    RDB_OPCODE_AA_DB_EPOCH_V2,
    RDB_OPCODE_AA_ORIGIN_LINEAGE,
    VALKEY_CHECK_RDB,
    RespClient,
    RespError,
    ValkeyNode,
    WirePeerServer,
    connect_mesh,
    encode_resp,
    hlc_pack,
    make_key_for_slot,
    pack_aaframe_hdr_v1,
    pack_aaframe_hdr_v2,
    rdb_find_opcode_after_preamble,
    read_resp_command_from_sock,
    run_server_expect_exit,
    verify_binaries_exist,
    wait_cluster_ok,
    wait_until,
)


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


def test_mesh_v2_hop_overflow_and_v1_gate() -> None:
    # 3-node mesh where node 3 uses hop-slot 255 (overflow relay).
    with (
        ValkeyNode(origin_id=1, hop_slot=0) as n1,
        ValkeyNode(origin_id=2, hop_slot=1) as n2,
        ValkeyNode(origin_id=3, hop_slot=AA_HOP_SLOT_OVERFLOW) as n3,
    ):
        connect_mesh([n1, n2, n3])
        with n1.client() as c1, n2.client() as c2, n3.client() as c3:
            # Verify hop-slot validation rejects 64..254 and accepts 255 (on a dedicated peer socket).
            with n1.client() as cr_chk:
                expect_resp_error(
                    lambda: cr_chk.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "9", "hop-slot", "64"),
                    "invalid hop-slot",
                    "hop-slot=64",
                )
                assert cr_chk.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "9", "hop-slot", "255") == "OK"

            # Full 3-node convergence across hop-slot 0, 1, 255.
            c1.cmd("SET", "mesh:k1", "v1")
            c3.cmd("SET", "mesh:k3", "v3")
            wait_until(lambda: c2.cmd_str("GET", "mesh:k1") == "v1", desc="n1->n2 mesh:k1")
            wait_until(lambda: c3.cmd_str("GET", "mesh:k1") == "v1", desc="n1->n3 mesh:k1")
            wait_until(lambda: c1.cmd_str("GET", "mesh:k3") == "v3", desc="n3->n1 mesh:k3")
            wait_until(lambda: c2.cmd_str("GET", "mesh:k3") == "v3", desc="n3->n2 mesh:k3")

            # Verify +CONTINUE_AA incremental resume matches exact origin lineage tuple.
            info1 = c1.aa_info()
            replid1 = info1["aa_origin_replid"]
            epoch1 = info1["aa_failover_epoch"]
            self_off = 0
            for entry in info1.get("v_repl2", "").split(","):
                if entry.startswith("1="):
                    parts = entry[2:].split(":")
                    self_off = int(parts[2])
            with n1.client() as cr:
                assert cr.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "42", "hop-slot", "2") == "OK"
                cr.send_raw(
                    encode_resp(
                        "PSYNC_AA", "42", replid1, epoch1, "1", f"1:{replid1}:{epoch1}:{self_off}"
                    )
                )
                reply = cr.read_line().decode("utf-8")
                assert reply.startswith(f"+CONTINUE_AA 1 {replid1} {epoch1} 1 "), f"unexpected reply: {reply}"

            # Inject AAFRAME v2 with hop_trail containing self origin_id=1 -> must be dropped.
            now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
            trail_hdr = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND,
                origin_id=55,
                dbid=0,
                flags=AA_FLAG_HAS_HOP_TRAIL,
                hlc=now_hlc,
                origin_replid="a" * AA_REPLID_SIZE,
                origin_offset=100,
            )
            trail_bytes = struct.pack("<HH", 55, 1)
            assert c1.cmd("AAFRAME", trail_hdr, trail_bytes, "SET", "loop:drop", "bad") == "OK"
            assert c1.cmd("GET", "loop:drop") is None

            # Odd-length hop_trail must close connection.
            bad_trail_hdr = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND,
                origin_id=56,
                dbid=0,
                flags=AA_FLAG_HAS_HOP_TRAIL,
                hlc=now_hlc + 1,
                origin_replid="b" * AA_REPLID_SIZE,
                origin_offset=101,
            )
            with n1.client() as cb:
                cb.send_raw(encode_resp("AAFRAME", bad_trail_hdr, b"\x01\x02\x03", "SET", "x", "y"))
                try:
                    cb.read_reply()
                    raise AssertionError("Expected link close on odd-length hop_trail")
                except (ConnectionError, OSError):
                    pass

            # AAFRAME v1 rejected by default, accepted when aa-allow-v1-compat is enabled.
            v1_hdr = pack_aaframe_hdr_v1(AA_OP_LWW_BLIND, origin_id=60, dbid=0, flags=0, hlc=now_hlc + 2)
            expect_resp_error(
                lambda: c1.cmd("AAFRAME", v1_hdr, "SET", "v1:k", "val"),
                "aa-allow-v1-compat",
                "v1 frame rejected",
            )
            c1.cmd("CONFIG", "SET", "aa-allow-v1-compat", "yes")
            assert c1.cmd("AAFRAME", v1_hdr, "SET", "v1:k", "val") == "OK"
            assert c1.cmd_str("GET", "v1:k") == "val"
            assert int(c1.aa_info()["aa_v1_downgrade_frames_total"]) >= 1


def test_persisted_force_fullsync_across_restart() -> None:
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d2 = Path(td) / "n2"
        with ValkeyNode(origin_id=1, hop_slot=0) as n1:
            n2 = ValkeyNode(data_dir=d2, origin_id=2, hop_slot=1)
            try:
                n2.start()
                with n1.client() as c1, n2.client() as c2:
                    c1.cmd("SET", "boot:k", "hello")
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, 1) == "OK"
                    wait_until(lambda: c2.cmd_str("GET", "boot:k") == "hello", desc="initial sync")
                    assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, 2) == "OK"
                    wait_until(lambda: c1.cmd("AA", "EJECT", "2") == "OK", desc="eject peer 2")
                    assert "2" in parse_lineage_conf(n1.lineage_path()).get("fenced_peers", "").split(",")

                # Restart n2 and force a reconnect against fenced peer 1 so n2 hits -AAFENCED.
                n2.stop(cleanup_dir=False)
                n2 = ValkeyNode(data_dir=d2, origin_id=2, hop_slot=1)
                n2.start()
                # Trigger -AAFENCED directly on a live peer link by checking raw PSYNC_AA -> -AAFENCED.
                with n1.client() as cr, n2.client() as c2_info:
                    r2 = c2_info.aa_info()["aa_origin_replid"]
                    assert cr.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
                    cr.send_raw(encode_resp("PSYNC_AA", "2", r2, "0", "0"))
                    err = cr.read_line().decode("utf-8")
                    assert err.startswith("-AAFENCED"), f"expected -AAFENCED, got {err!r}"

                # Now simulate n2 receiving -AAFENCED after having synced once by using
                # a WirePeerServer that returns -AAFENCED on incremental PSYNC_AA, then verify
                # force_fullsync_peers persists in n2's aa-lineage.conf across restart.
                seen_cmds: list[list[bytes]] = []

                def fenced_handler(conn, idx: int) -> None:
                    buf = bytearray()
                    while True:
                        argv = read_resp_command_from_sock(conn, buf)
                        cmd = argv[0].decode("ascii", errors="replace").upper()
                        seen_cmds.append(argv)
                        if cmd == "PING":
                            conn.sendall(b"+PONG\r\n")
                        elif cmd == "REPLCONF":
                            conn.sendall(b"+OK\r\n")
                        elif cmd == "PSYNC_AA":
                            # On first connect serve valid empty RDB so n2 marks has_synced_once=1;
                            # on second connect return -AAFENCED to trigger persisted force_fullsync.
                            if idx == 1:
                                with n1.client() as c1r:
                                    c1r.send_raw(encode_resp("FULLSYNC_AA", "2", "a" * 40, "0"))
                                    hdr, rdb = c1r.read_raw_bulk_no_crlf()
                                conn.sendall(f"{hdr}\r\n${len(rdb)}\r\n".encode("ascii") + rdb)
                                # Drop immediately to force reconnect.
                                return
                            else:
                                conn.sendall(b"-AAFENCED FULLSYNC_AA required\r\n")
                                return
                        else:
                            conn.sendall(b"+OK\r\n")

                with WirePeerServer(fenced_handler) as wp:
                    with n2.client() as c2:
                        # Server's +FULLRESYNC_AA advertises origin_id=1, so peer_origin_id updates to 1.
                        assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, 1) == "OK"
                        wait_until(
                            lambda: n2.lineage_path().exists()
                            and "1"
                            in parse_lineage_conf(n2.lineage_path()).get("force_fullsync_peers", "").split(","),
                            timeout=6.0,
                            desc="force_fullsync_peers persisted in aa-lineage.conf",
                        )
                n2.stop(cleanup_dir=False)
                seen_cmds.clear()
                with WirePeerServer(fenced_handler) as wp_after:
                    n2 = ValkeyNode(data_dir=d2, origin_id=2, hop_slot=1)
                    n2.start()
                    conf = parse_lineage_conf(n2.lineage_path())
                    assert "1" in conf.get("force_fullsync_peers", "").split(","), f"lost after restart: {conf}"
                    # Verify persisted force_fullsync_peers causes reconnect to send full sync (?).
                    with n2.client() as c2:
                        assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp_after.port, 1) == "OK"
                        wait_until(
                            lambda: any(
                                argv[0].upper() == b"PSYNC_AA" and b"?" in argv
                                for argv in seen_cmds
                            ),
                            timeout=5.0,
                            desc="persisted force_fullsync triggered PSYNC_AA ? after restart",
                        )
            finally:
                n2.stop(cleanup_dir=False)


def test_fenced_primary_rejects_writes_scripts_and_exec() -> None:
    with ValkeyNode(origin_id=1, hop_slot=0) as n1:
        with n1.client() as c:
            c.cmd("CONFIG", "SET", "aa-sim-fenced", "yes")
            # Writes and scripts must be rejected specifically by the AA fence.
            expect_resp_error(lambda: c.cmd("SET", "f:1", "v"), "AAFENCED_ZOMBIE", "fenced SET")
            expect_resp_error(lambda: c.cmd("EVAL", "return 1", "0"), "AAFENCED_ZOMBIE", "fenced EVAL")
            expect_resp_error(lambda: c.cmd("EVALSHA", "0" * 40, "0"), "AAFENCED_ZOMBIE", "fenced EVALSHA")
            expect_resp_error(lambda: c.cmd("FCALL", "nofunc", "0"), "AAFENCED_ZOMBIE", "fenced FCALL")
            # Queue MULTI+SET while unfenced, then fence on a second connection and verify EXEC aborts.
            with n1.client() as c_admin:
                c_admin.cmd("CONFIG", "SET", "aa-sim-fenced", "no")
                assert c.cmd("MULTI") == "OK"
                assert c.cmd("SET", "f:exec", "bad") == "QUEUED"
                c_admin.cmd("CONFIG", "SET", "aa-sim-fenced", "yes")
                expect_resp_error(lambda: c.cmd("EXEC"), "AAFENCED_ZOMBIE", "fenced EXEC")
                assert c.cmd("GET", "f:exec") is None
                # Also verify SET queued inside MULTI while already fenced is rejected immediately.
                assert c.cmd("MULTI") == "OK"
                expect_resp_error(lambda: c.cmd("SET", "f:exec2", "bad"), "AAFENCED_ZOMBIE", "fenced SET inside MULTI")
                c.cmd("DISCARD")
            # Verify MULTI was discarded (next command executes immediately, not QUEUED).
            assert c.cmd("PING") == "PONG"
            # Read-only and admin inspection commands still succeed.
            assert "aa_sim_fenced:1" in c.cmd_str("AA", "INFO")
            assert c.cmd_str("CONFIG", "GET", "aa-sim-fenced") == ["aa-sim-fenced", "yes"]
            assert "server" in c.cmd_str("INFO", "server").lower()
            # READONLY must not be blocked by the AA fence (standalone returns cluster-disabled).
            try:
                assert c.cmd("READONLY") == "OK"
            except RespError as exc:
                assert "cluster support disabled" in str(exc).lower(), f"unexpected READONLY error: {exc}"
            # Unfencing restores writes.
            c.cmd("CONFIG", "SET", "aa-sim-fenced", "no")
            assert c.cmd("SET", "f:ok", "1") == "OK"


def test_paced_emergency_tombstone_gc() -> None:
    with (
        ValkeyNode(
            origin_id=1,
            hop_slot=0,
            extra_args=[
                "--aa-max-tombstone-bytes", "1",
                "--aa-eject-cooldown-ms", "8000",
                "--aa-emergency-eject-min-silence-ms", "1500",
                "--aa-peer-eject-timeout-ms", "600000",
            ],
        ) as n1,
    ):
        # Register peers 2 and 3 as active_in_quorum via live REPLCONF + aa-ack, then stay silent.
        now_hlc = hlc_pack(int(time.time() * 1000), 1)
        with n1.client() as c1, n1.client() as p2, n1.client() as p3:
            assert p2.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
            assert p2.cmd("REPLCONF", "aa-ack", "2", "1", str(now_hlc), "none") == "OK"
            assert p3.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "3", "hop-slot", "2") == "OK"
            assert p3.cmd("REPLCONF", "aa-ack", "3", "2", str(now_hlc + 1), "none") == "OK"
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


def test_premature_unfence_blocked_and_merge_post_gc_rejected() -> None:
    # Part A: startup refuses merge-post-gc when PN-Counter CRDT module is loaded.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        rc, log = run_server_expect_exit(
            Path(td),
            origin_id=1,
            load_crdt=True,
            extra_args=["--aa-fenced-rejoin-policy", "merge-post-gc"],
        )
        assert rc != 0, f"expected non-zero exit with merge-post-gc + CRDT, got rc={rc}"
        assert "merge-post-gc" in log.lower() or "pn-counter" in log.lower()

    # Part B: runtime CONFIG SET rejected + all premature unfence paths blocked until sync-gen matches.
    with ValkeyNode(origin_id=1, hop_slot=0, load_crdt=True) as n1:
        with n1.client() as c1, n1.client() as p2:
            expect_resp_error(
                lambda: c1.cmd("CONFIG", "SET", "aa-fenced-rejoin-policy", "merge-post-gc"),
                "pn-counter",
                "merge-post-gc runtime reject",
            )
            r2 = "b" * AA_REPLID_SIZE
            now_hlc = hlc_pack(int(time.time() * 1000), 1)
            assert p2.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
            assert p2.cmd("REPLCONF", "aa-ack", "2", "1", str(now_hlc), "none") == "OK"
            assert c1.cmd("AA", "EJECT", "2") == "OK"

            # 1) Incremental PSYNC_AA must fail with -AAFENCED.
            with n1.client() as cp:
                assert cp.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
                cp.send_raw(encode_resp("PSYNC_AA", "2", r2, "0", "0"))
                assert cp.read_line().decode("utf-8").startswith("-AAFENCED")

            # 2) PSYNC_AA ? sends RDB but must NOT unfence yet (pending_sync_gen becomes 1).
            with n1.client() as cp:
                assert cp.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
                cp.send_raw(encode_resp("PSYNC_AA", "2", r2, "0", "?"))
                hdr, _ = cp.read_raw_bulk_no_crlf()
                assert hdr.startswith("+FULLRESYNC_AA")
            with n1.client() as cp:
                assert cp.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
                cp.send_raw(encode_resp("PSYNC_AA", "2", r2, "0", "0"))
                assert cp.read_line().decode("utf-8").startswith("-AAFENCED"), "premature unfence after PSYNC_AA ?"

            # 3) FULLSYNC_AA sends RDB but must NOT unfence yet (pending_sync_gen becomes 2).
            with n1.client() as cp:
                assert cp.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
                cp.send_raw(encode_resp("FULLSYNC_AA", "2", r2, "0"))
                hdr, _ = cp.read_raw_bulk_no_crlf()
                assert hdr.startswith("+FULLRESYNC_AA")
            # Wrong sync-gen (1 instead of 2) must keep peer fenced.
            assert p2.cmd("REPLCONF", "aa-ack", "2", "1", str(now_hlc + 1), "none", "sync-gen", "1") == "OK"
            with n1.client() as cp:
                assert cp.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
                cp.send_raw(encode_resp("PSYNC_AA", "2", r2, "0", "0"))
                assert cp.read_line().decode("utf-8").startswith("-AAFENCED"), "premature unfence on stale sync-gen"

            # 4) Matching sync-gen (2) unfences peer 2 cleanly.
            assert p2.cmd("REPLCONF", "aa-ack", "2", "1", str(now_hlc + 2), "none", "sync-gen", "2") == "OK"
            assert "2" not in parse_lineage_conf(n1.lineage_path()).get("fenced_peers", "").split(",")
            info1 = c1.aa_info()
            r1 = info1["aa_origin_replid"]
            e1 = info1["aa_failover_epoch"]
            with n1.client() as cp:
                assert cp.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
                cp.send_raw(encode_resp("PSYNC_AA", "2", r2, "0", "1", f"1:{r1}:{e1}:0"))
                assert cp.read_line().decode("utf-8").startswith("+CONTINUE_AA")


def test_rejoin_quarantine_dump_and_self_fence_quorum_loss() -> None:
    # Part A: self-fence on quorum loss after silence > tau_eject / 2.
    with ValkeyNode(
        origin_id=1,
        hop_slot=0,
        extra_args=[
            "--aa-self-fence-on-quorum-loss", "yes",
            "--aa-peer-eject-timeout-ms", "1000",
        ],
    ) as n1:
        with n1.client() as c1, n1.client() as p2:
            now_hlc = hlc_pack(int(time.time() * 1000), 1)
            assert p2.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
            assert p2.cmd("REPLCONF", "aa-ack", "2", "1", str(now_hlc), "none") == "OK"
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

    # Part B: pre-wipe quarantine dump created during forced destructive rejoin.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        dump_path = Path(td) / "quarantine.rdb"
        with ValkeyNode(origin_id=1, hop_slot=0) as n1:
            with n1.client() as c1:
                c1.cmd("SET", "src:k", "from_src")
                c1.send_raw(encode_resp("FULLSYNC_AA", "2", "c" * 40, "0"))
                hdr, rdb_bytes = c1.read_raw_bulk_no_crlf()
                assert hdr.startswith("+FULLRESYNC_AA")

            def rejoin_handler(conn, idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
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
                    origin_id=2,
                    hop_slot=1,
                    extra_args=[
                        "--aa-fenced-rejoin-policy", "destructive",
                        "--aa-fenced-rejoin-dump-path", str(dump_path),
                    ],
                ) as n2,
            ):
                with n2.client() as c2:
                    c2.cmd("SET", "local:quarantined", "keep_in_dump")
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, 1) == "OK"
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
                # Verify quarantined local key actually exists inside quarantine.rdb.
                q_dir = Path(td) / "verify_q"
                q_dir.mkdir()
                (q_dir / "dump.rdb").write_bytes(dump_path.read_bytes())
                with ValkeyNode(data_dir=q_dir, aa_enabled=False) as q_node:
                    with q_node.client() as cq:
                        assert cq.cmd_str("GET", "local:quarantined") == "keep_in_dump"

    # Part C: unwritable quarantine dump path fails closed without wiping local data.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        bad_dump = Path(td) / "nonexistent_dir" / "quarantine.rdb"
        with ValkeyNode(origin_id=1, hop_slot=0) as n1, ValkeyNode(origin_id=1, hop_slot=0) as n_empty:
            with n_empty.client() as ce:
                ce.send_raw(encode_resp("FULLSYNC_AA", "2", "c" * 40, "0"))
                hdr_empty, rdb_empty = ce.read_raw_bulk_no_crlf()
            with n1.client() as c1:
                c1.cmd("SET", "src:k", "from_src")
                c1.send_raw(encode_resp("FULLSYNC_AA", "2", "c" * 40, "0"))
                hdr_c, rdb_c = c1.read_raw_bulk_no_crlf()

            def rejoin_handler_c(conn, idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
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
                    origin_id=2,
                    hop_slot=1,
                    extra_args=[
                        "--aa-fenced-rejoin-policy", "destructive",
                        "--aa-fenced-rejoin-dump-path", str(bad_dump),
                    ],
                ) as n2,
            ):
                with n2.client() as c2:
                    c2.cmd("SET", "local:keep", "must_survive")
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, 1) == "OK"
                    wait_until(
                        lambda: any("rejoin-dump-failed" in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                        timeout=6.0,
                        desc="unwritable quarantine dump reported rejoin-dump-failed",
                    )
                    assert c2.cmd_str("GET", "local:keep") == "must_survive"
                    assert c2.cmd("GET", "src:k") is None


def test_hlc_borrow_exhaustion_and_dedup_key() -> None:
    with ValkeyNode(
        origin_id=1,
        hop_slot=0,
        extra_args=[
            "--aa-max-hlc-borrow-ms", "0",
            "--aa-max-clock-skew-ms", "5000",
        ],
    ) as n1:
        with n1.client() as c:
            ahead_hlc = hlc_pack(int(time.time() * 1000) + 2500, 65534)
            hdr = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND,
                origin_id=2,
                dbid=0,
                flags=0,
                hlc=ahead_hlc,
                origin_replid="d" * AA_REPLID_SIZE,
                origin_offset=500,
            )
            assert c.cmd("AAFRAME", hdr, "SET", "hlc:future", "1") == "OK"
            err = expect_resp_error(lambda: c.cmd("SET", "hlc:local", "1"), "borrow budget", "borrow exhaustion")
            assert err.startswith("TRYAGAIN"), f"expected TRYAGAIN, got {err!r}"
            assert c.cmd("GET", "hlc:local") is None, "borrow-exhausted SET mutated DB"
            assert int(c.aa_info()["borrow_stalls_total"]) >= 1

            # Verify dedup keys on (origin_id, origin_replid, origin_offset, is_split_reconciled).
            # Same (origin_id=2, replid, offset=500, is_split=0) must be dropped.
            assert c.cmd("AAFRAME", hdr, "SET", "hlc:dup_drop", "bad") == "OK"
            assert c.cmd("GET", "hlc:dup_drop") is None
            # Same HLC/origin/offset but is_split_reconciled=1 must NOT be erroneously deduped.
            hdr_split = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND,
                origin_id=2,
                dbid=0,
                flags=AA_FLAG_SPLIT_RECONCILED,
                hlc=ahead_hlc,
                origin_replid="d" * AA_REPLID_SIZE,
                origin_offset=500,
            )
            assert c.cmd("AAFRAME", hdr_split, "SET", "hlc:split_ok", "good") == "OK"
            assert c.cmd_str("GET", "hlc:split_ok") == "good"
            # Same HLC/origin but different origin_offset must NOT be dropped.
            hdr_off2 = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND,
                origin_id=2,
                dbid=0,
                flags=0,
                hlc=ahead_hlc,
                origin_replid="d" * AA_REPLID_SIZE,
                origin_offset=501,
            )
            assert c.cmd("AAFRAME", hdr_off2, "SET", "hlc:off2_ok", "good") == "OK"
            assert c.cmd_str("GET", "hlc:off2_ok") == "good"


def test_skew_rejection_emits_aa_skew_and_preserves_cursor() -> None:
    with ValkeyNode(
        origin_id=1,
        hop_slot=0,
        extra_args=["--aa-max-clock-skew-ms", "2000"],
    ) as n1:
        with n1.client() as obs, n1.client() as peer:
            assert peer.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "2", "hop-slot", "1") == "OK"
            before_info = obs.aa_info()
            before_skew = int(before_info["skew_rejections_total"])
            before_vrepl = before_info.get("v_repl", "")

            far_hlc = hlc_pack(int(time.time() * 1000) + 60000, 0)
            hdr = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND,
                origin_id=2,
                dbid=0,
                flags=0,
                hlc=far_hlc,
                origin_replid="e" * AA_REPLID_SIZE,
                origin_offset=999,
            )
            peer.send_raw(encode_resp("AAFRAME", hdr, "SET", "skew:bad", "1"))
            skew_cmd = peer.read_reply()
            assert isinstance(skew_cmd, list) and len(skew_cmd) == 4, f"expected aa-skew cmd, got {skew_cmd!r}"
            assert skew_cmd[0].upper() == b"REPLCONF"
            assert skew_cmd[1].lower() == b"aa-skew"
            assert int(skew_cmd[2]) == 1
            assert int(skew_cmd[3]) == far_hlc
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
            origin_id=1,
            hop_slot=0,
            extra_args=[
                "--aa-sim-fsync-hold", "yes",
                "--aa-max-outbound-hold-bytes", "1024",
            ],
        ) as n1,
        ValkeyNode(origin_id=2, hop_slot=1) as n2,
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
                origin_id=1,
                hop_slot=0,
                extra_args=["--appendonly", "yes", "--appendfsync", mode, "--aof-use-rdb-preamble", "yes"],
            ) as n1,
            ValkeyNode(origin_id=2, hop_slot=1) as n2,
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


def test_per_peer_isolated_auth_and_metrics() -> None:
    with (
        ValkeyNode(origin_id=1, hop_slot=0, extra_args=["--primaryauth", "unrelated_primary_pw"]) as n1,
        ValkeyNode(
            origin_id=2,
            hop_slot=1,
            auth_user="peeruser",
            auth_pass="peerpass",
            extra_args=["--requirepass", "peerpass", "--user", "peeruser", "on", ">peerpass", "+@all", "~*"],
        ) as n2,
    ):
        with n1.client() as c1, n2.client() as c2:
            # Wrong password increments auth failure counter and sets last_error.
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, 2, "AUTH", "peeruser", "wrongpw") == "OK"
            wait_until(
                lambda: int(c1.aa_info()["aa_peer_auth_failures_total"]) >= 1
                and any("last_error=auth-failed" in s for s in c1.cmd_str("AA", "PEER", "LIST")),
                timeout=6.0,
                desc="auth failure metric + last_error",
            )
            assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", n2.port) == "OK"

            # Correct per-peer AUTH connects cleanly despite unrelated primaryauth.
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, 2, "AUTH", "peeruser", "peerpass") == "OK"
            c2.cmd("AUTH", "peeruser", "peerpass")
            c2.cmd("SET", "auth:ok", "yes")
            wait_until(lambda: c1.cmd_str("GET", "auth:ok") == "yes", timeout=6.0, desc="authenticated sync")


def test_primary_non_suppression_and_atomic_exec() -> None:
    # Atomic EXEC abort when outbound hold cap is hit or fenced.
    with ValkeyNode(
        origin_id=1,
        hop_slot=0,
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
                    c_fill.cmd("SET", f"fill:{i}", "y" * 100)
                except RespError:
                    break
            expect_resp_error(lambda: c_tx.cmd("EXEC"), "hold cap", "EXEC at hold cap")
            assert c_fill.cmd("GET", "exec:atomic") is None
            # Also verify a write queued after cap is hit fails immediately inside MULTI.
            assert c_tx.cmd("MULTI") == "OK"
            expect_resp_error(lambda: c_tx.cmd("SET", "exec:atomic2", "no"), "hold cap", "SET in MULTI at cap")
            c_tx.cmd("DISCARD")

    # Local primary -> replica replication keeps exact AA metadata (no HLC re-minting).
    with (
        ValkeyNode(origin_id=1, hop_slot=0, extra_args=["--repl-diskless-sync-delay", "0"]) as primary,
        ValkeyNode(origin_id=1, hop_slot=0) as replica,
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


# ============================================================================
# Persistence, Metadata & CME Migration Tests
# ============================================================================


def test_rdb_merge_rejects_missing_keymeta() -> None:
    # Generate a real Valkey RDB with a plain string key and NO AA keymeta (no opcode 241).
    with ValkeyNode(aa_enabled=False) as plain:
        with plain.client() as cp:
            cp.cmd("SET", "nometa:k", "badval")
            cp.cmd("SAVE")
        plain_rdb = (plain.data_dir / "dump.rdb").read_bytes()
    assert not rdb_find_opcode_after_preamble(plain_rdb, 241)

    def serve_plain_rdb(conn, _idx: int) -> None:
        buf = bytearray()
        while True:
            argv = read_resp_command_from_sock(conn, buf)
            cmd = argv[0].decode("ascii", errors="replace").upper()
            if cmd == "PING":
                conn.sendall(b"+PONG\r\n")
            elif cmd == "REPLCONF":
                conn.sendall(b"+OK\r\n")
            elif cmd == "PSYNC_AA":
                hdr = f"+FULLRESYNC_AA 1 {'a' * 40} 0 0 SYNC 1 1:{'a' * 40}:0:0\r\n${len(plain_rdb)}\r\n"
                conn.sendall(hdr.encode("ascii") + plain_rdb)
                return
            else:
                conn.sendall(b"+OK\r\n")

    with WirePeerServer(serve_plain_rdb) as wp, ValkeyNode(origin_id=2, hop_slot=1) as n2:
        with n2.client() as c2:
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, 1) == "OK"
            wait_until(
                lambda: "missing valid aakeymeta" in n2.read_log().lower(),
                timeout=5.0,
                desc="RDB merge failure logged for !has_meta",
            )
            assert c2.cmd("GET", "nometa:k") is None
            assert c2.cmd("PING") == "PONG"


def test_slot_filtered_fullsync_preserves_known_peers() -> None:
    s1, s2 = 100, 9000
    k1 = make_key_for_slot("slotA", s1)
    k2 = make_key_for_slot("slotB", s2)
    with (
        ValkeyNode(origin_id=1, hop_slot=0, cluster_enabled=True) as n1,
        ValkeyNode(origin_id=2, hop_slot=1, cluster_enabled=True) as n2,
    ):
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1)
            wait_cluster_ok(c2)
            c1.cmd("SET", k1, "in_100")
            c1.cmd("SET", k2, "in_9000")

            # Invalid RLE bitmap must fail closed.
            expect_resp_error(
                lambda: c1.cmd("FULLSYNC_AA", "2", "a" * 40, "0", "SLOTS", "100-50,bad"),
                "invalid slots",
                "bad SLOTS RLE",
            )

            # Seed peer 99 in n2's known_peers (fenced) before importing slot-filtered RDB.
            now_hlc = hlc_pack(int(time.time() * 1000), 1)
            with n2.client() as p99:
                assert p99.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "99", "hop-slot", "5") == "OK"
                assert p99.cmd("REPLCONF", "aa-ack", "99", "5", str(now_hlc), "none") == "OK"
            assert c2.cmd("AA", "EJECT", "99") == "OK"
            assert "99" in parse_lineage_conf(n2.lineage_path()).get("fenced_peers", "").split(",")

            # Fetch real slot-100 filtered RDB from n1.
            info1 = c1.aa_info()
            with n1.client() as fs:
                fs.send_raw(encode_resp("FULLSYNC_AA", "2", info1["aa_origin_replid"], info1["aa_failover_epoch"], "SLOTS", str(s1)))
                hdr, rdb_bytes = fs.read_raw_bulk_no_crlf()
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
                        conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        conn.sendall(f"{hdr}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with WirePeerServer(serve_filtered) as wp:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, 1) == "OK"
                wait_until(lambda: c2.cmd_str("GET", k1) == "in_100", timeout=6.0, desc="slot 100 imported")
                assert c2.cmd("GET", k2) is None, "unrequested slot 9000 leaked into FULLSYNC_AA SLOTS"
                fenced = parse_lineage_conf(n2.lineage_path()).get("fenced_peers", "").split(",")
                assert "99" in fenced, f"slot-filtered FULLSYNC_AA overwrote aa_known_peers: {fenced}"


def test_aof_preamble_enforcement_and_bgrewrite_tombstones() -> None:
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        rc, log = run_server_expect_exit(
            d / "bad",
            origin_id=1,
            extra_args=["--appendonly", "yes", "--aof-use-rdb-preamble", "no"],
        )
        assert rc != 0, "expected startup abort when aof-use-rdb-preamble is no"
        assert "aof-use-rdb-preamble" in log.lower()

        good_dir = d / "good"
        n1 = ValkeyNode(
            data_dir=good_dir,
            origin_id=1,
            hop_slot=0,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--aof-use-rdb-preamble", "yes"],
        )
        try:
            n1.start()
            with n1.client() as c:
                c.cmd("SET", "aof:live", "alive")
                c.cmd("SET", "aof:tomb", "gone")
                c.cmd("DEL", "aof:tomb")
                assert "tombstone" in c.cmd_str("AA", "META", "aof:tomb")
                c.cmd("BGREWRITEAOF")
                wait_until(
                    lambda: "aof_rewrite_in_progress:0" in c.cmd_str("INFO", "persistence"),
                    timeout=6.0,
                    desc="BGREWRITEAOF completion",
                )
            # Confirm AA_OP_ORIGIN_LINEAGE frame written to .incr.aof tail.
            aof_dir = good_dir / "appendonlydir"
            incr_files = sorted(aof_dir.glob("*.incr.aof"))
            assert incr_files, "missing .incr.aof after BGREWRITEAOF"
            tail_bytes = b"".join(p.read_bytes() for p in incr_files)
            assert b"LINEAGE" in tail_bytes and bytes([AA_FRAME_HDR_V2_CHECK := 2, AA_OP_ORIGIN_LINEAGE]) in tail_bytes, (
                "AA_OP_ORIGIN_LINEAGE tail frame missing after BGREWRITEAOF"
            )
            assert AA_FRAME_HDR_V2_CHECK == 2
        finally:
            n1.stop(cleanup_dir=False)

        # Restart and confirm tombstone survived BGREWRITEAOF + replay.
        n1 = ValkeyNode(
            data_dir=good_dir,
            origin_id=1,
            hop_slot=0,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--aof-use-rdb-preamble", "yes"],
        )
        try:
            n1.start()
            with n1.client() as c:
                assert c.cmd_str("GET", "aof:live") == "alive"
                assert c.cmd("GET", "aof:tomb") is None
                assert "tombstone" in c.cmd_str("AA", "META", "aof:tomb")
        finally:
            n1.stop(cleanup_dir=False)


def test_corrupt_aof_hdr_crc_and_valkey_check_rdb_235_236() -> None:
    # Part A: real RDB with opcodes 236 and 235 passes valkey-check-rdb.
    with ValkeyNode(origin_id=1, hop_slot=0, cluster_enabled=True) as n1:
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

    # Part B: corrupt CRC64 on AOF #HDR containing ;vrepl2:9=...:99:999:999 must NOT poison v_repl2.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        n1 = ValkeyNode(
            data_dir=d,
            origin_id=1,
            hop_slot=0,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--aof-use-rdb-preamble", "yes"],
        )
        try:
            n1.start()
            with n1.client() as c:
                c.cmd("SET", "hdr:k", "1")
        finally:
            n1.stop(cleanup_dir=False)

        incr = sorted((d / "appendonlydir").glob("*.incr.aof"))[-1]
        poison_hdr = (
            f"#HDR:v1;len:0;vrepl2:9={'f' * 40}:99:999:999;checksum:0000000000000000\r\n"
        ).encode("ascii")
        incr.write_bytes(incr.read_bytes() + poison_hdr)

        n1 = ValkeyNode(
            data_dir=d,
            origin_id=1,
            hop_slot=0,
            extra_args=["--appendonly", "yes", "--appendfsync", "always", "--aof-use-rdb-preamble", "yes"],
        )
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
            if exited_rc is not None:
                # Server must exit cleanly (not crash via signal) if it refuses the corrupt tail.
                assert exited_rc > 0, f"server crashed on corrupt AOF #HDR (rc={exited_rc}): {n1.read_log_tail()}"
            else:
                assert ready, f"server hung loading corrupt AOF #HDR: {n1.read_log_tail()}"
                with n1.client() as c:
                    vr2 = c.aa_info().get("v_repl2", "")
                    assert "9=" not in vr2 and ":999" not in vr2, f"corrupt AOF header poisoned v_repl2: {vr2}"
        finally:
            n1.stop(cleanup_dir=False)


def test_rdb_merge_preserves_local_durable_offset() -> None:
    with ValkeyNode(origin_id=1, hop_slot=0) as n1, ValkeyNode(origin_id=2, hop_slot=1) as n2:
        with n1.client() as c1, n2.client() as c2:
            for i in range(5):
                c1.cmd("SET", f"loc:{i}", "val")
            before_info = c1.aa_info()
            before_vr2 = before_info.get("v_repl2", "")
            before_dur = 0
            for item in before_vr2.split(","):
                if item.startswith("1="):
                    before_dur = int(item[2:].split(":")[3])
            assert before_dur > 0, f"expected local durable_offset > 0, got {before_vr2}"

            # Build real RDB from n2 (which has origin 1 offset = 0 or absent) and merge into n1.
            c2.cmd("SET", "rem:k", "from_n2")
            with n2.client() as fs:
                fs.send_raw(encode_resp("FULLSYNC_AA", "1", before_info["aa_origin_replid"], before_info["aa_failover_epoch"]))
                hdr, rdb_bytes = fs.read_raw_bulk_no_crlf()

            def serve_n2(conn, _idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        conn.sendall(f"{hdr}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with WirePeerServer(serve_n2) as wp:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, 2) == "OK"
                wait_until(lambda: c1.cmd_str("GET", "rem:k") == "from_n2", timeout=6.0, desc="merge from n2")
            after_vr2 = c1.aa_info().get("v_repl2", "")
            after_dur = 0
            for item in after_vr2.split(","):
                if item.startswith("1="):
                    after_dur = int(item[2:].split(":")[3])
            assert after_dur >= before_dur, f"local durable_offset overwritten: {before_dur} -> {after_dur}"


def test_lineage_conf_fail_closed_and_cluster_reset_epoch() -> None:
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        n1 = ValkeyNode(data_dir=d, origin_id=1, hop_slot=0, cluster_enabled=True)
        try:
            n1.start()
            lin_path = n1.lineage_path()
            assert lin_path.exists(), "aa-lineage.conf not created on startup"
            raw_lin = lin_path.read_text(encoding="utf-8")
            assert raw_lin.startswith("# AA-LINEAGE-V1\n") and "checksum " in raw_lin
            with n1.client() as c:
                c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c)
                c.cmd("SET", make_key_for_slot("lin", 1), "v")
                c.cmd("SAVE")
                # Bump epoch via CLUSTER BUMPEPOCH or flush to ensure non-zero epoch survives RESET HARD.
                c.cmd("CLUSTER", "BUMPEPOCH")
                epoch_before = int(c.aa_info()["aa_failover_epoch"])
                # Even if epoch is bumped through failover_epoch persistence, verify RESET HARD never zeroes it.
                c.cmd("CLUSTER", "FLUSHSLOT", "1")
                c.cmd("CLUSTER", "RESET", "HARD")
                epoch_after = int(c.aa_info()["aa_failover_epoch"])
                assert epoch_after >= epoch_before, f"CLUSTER RESET HARD lowered epoch: {epoch_before} -> {epoch_after}"
                c.cmd("SAVE")
            saved_lin = lin_path.read_bytes()
        finally:
            n1.stop(cleanup_dir=False)

        # 1) Missing aa-lineage.conf on non-empty data dir must refuse boot.
        lin_path.unlink()
        rc_miss, _ = run_server_expect_exit(d, origin_id=1, hop_slot=0)
        assert rc_miss != 0, "server booted with missing aa-lineage.conf on non-empty data dir"

        # 2) Corrupt aa-lineage.conf (bad checksum/field) must refuse boot.
        corrupt = saved_lin.replace(b"failover_epoch ", b"failover_epoch 9")
        lin_path.write_bytes(corrupt)
        rc_bad, _ = run_server_expect_exit(d, origin_id=1, hop_slot=0)
        assert rc_bad != 0, "server booted with corrupt aa-lineage.conf"

        # 3) Non-merge RDB 236 reload with valid aa-lineage.conf must NOT self-eject origin 1.
        lin_path.write_bytes(saved_lin)
        n1_reload = ValkeyNode(data_dir=d, origin_id=1, hop_slot=0, cluster_enabled=True)
        try:
            n1_reload.start()
            with n1_reload.client() as c:
                fenced = parse_lineage_conf(n1_reload.lineage_path()).get("fenced_peers", "").split(",")
                assert "1" not in fenced, f"non-merge RDB 236 self-ejected origin 1: {fenced}"
                c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c)
                assert c.cmd("SET", make_key_for_slot("ok", 1), "alive") == "OK"
        finally:
            n1_reload.stop(cleanup_dir=False)


def test_immutable_aa_enabled_and_obj_module_dup_safety() -> None:
    with ValkeyNode(aa_enabled=False) as plain:
        with plain.client() as c:
            expect_resp_error(lambda: c.cmd("CONFIG", "SET", "aa-enabled", "yes"), desc="immutable aa-enabled")

    # In AA mode, COPY is rejected as non-convergent.
    with ValkeyNode(origin_id=1, hop_slot=0, load_crdt=True) as n1:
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


def test_cluster_flushslot_scoped_and_equal_hlc_tiebreak() -> None:
    s1, s2 = 123, 4567
    k1 = make_key_for_slot("fsA", s1)
    k2 = make_key_for_slot("fsB", s2)
    with (
        ValkeyNode(origin_id=1, hop_slot=0, cluster_enabled=True) as n1,
        ValkeyNode(origin_id=2, hop_slot=1, cluster_enabled=True) as n2,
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

            # Equal-HLC aaHlcCompare tie-breaking: origin 10 < 15 < 20 wins deterministically.
            tie_hlc = hlc_pack(int(time.time() * 1000) + 50, 7)
            k_tie = make_key_for_slot("tie", s1)
            hdr_low = pack_aaframe_hdr_v2(
                AA_OP_DB_EPOCH, origin_id=10, dbid=0, flags=0, hlc=tie_hlc, origin_replid="1" * 40, origin_offset=1
            )
            hdr_key_mid = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND, origin_id=15, dbid=0, flags=0, hlc=tie_hlc, origin_replid="3" * 40, origin_offset=2
            )
            hdr_high = pack_aaframe_hdr_v2(
                AA_OP_DB_EPOCH, origin_id=20, dbid=0, flags=0, hlc=tie_hlc, origin_replid="2" * 40, origin_offset=1
            )
            c1.cmd("AAFRAME", hdr_low, "flushslot", str(s1))
            c1.cmd("AAFRAME", hdr_key_mid, "SET", k_tie, "mid")
            assert c1.cmd_str("GET", k_tie) == "mid"
            c1.cmd("AAFRAME", hdr_high, "flushslot", str(s1))
            assert c1.cmd("GET", k_tie) is None, "equal-HLC higher origin flushslot did not win"


def test_crdt_ttl_pxat_without_hlc_remint() -> None:
    with (
        ValkeyNode(origin_id=1, hop_slot=0, load_crdt=True) as n1,
        ValkeyNode(origin_id=2, hop_slot=1, load_crdt=True) as n2,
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


# ============================================================================
# CRDT Module Tests (ASan/UBSan unit binary + live 2-node E2E)
# ============================================================================


def test_pncounter_128bit_and_overflow_e2e() -> None:
    # Run ASan + UBSan C unit test suite covering 128-bit codecs, overflow, OR-Set, and Hash.
    res = subprocess.run([str(CRDT_UNIT_TEST)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"crdt_unit_test failed ({res.returncode}):\n{res.stdout}\n{res.stderr}"

    # Live 2-node E2E exceeding UINT64_MAX via concurrent INT64_MAX increments before connecting.
    with (
        ValkeyNode(origin_id=1, hop_slot=0, load_crdt=True) as n1,
        ValkeyNode(origin_id=2, hop_slot=1, load_crdt=True) as n2,
    ):
        with n1.client() as c1, n2.client() as c2:
            i64_max = 9223372036854775807
            c1.cmd("INCRBY", "pn:big", str(i64_max))
            c2.cmd("INCRBY", "pn:big", str(i64_max))
        connect_mesh([n1, n2])
        with n1.client() as c1, n2.client() as c2:
            wait_until(
                lambda: c1.cmd_str("GET", "pn:big") == str(2 * i64_max)
                and c2.cmd_str("GET", "pn:big") == str(2 * i64_max),
                timeout=6.0,
                desc="2*INT64_MAX convergence",
            )
            # Local INCRBY replies are bounded to signed 64-bit integer range (INT64_MAX),
            # while the underlying 128-bit CRDT accumulates 2*INT64_MAX without overflow.
            expect_resp_error(lambda: c1.cmd("INCRBY", "pn:big", "100"), "overflow", "INT64 reply cap")
            expected = str(2 * i64_max)
            assert c1.cmd_str("GET", "pn:big") == expected
            assert c2.cmd_str("GET", "pn:big") == expected
            # Inject an overflowing v2 PN delta (INT128_MAX) -> server must fail closed cleanly.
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
            hdr = pack_aaframe_hdr_v2(
                AA_OP_CRDT_DELTA,
                origin_id=9,
                dbid=0,
                flags=1 << 8,  # crdt_type_id = 1 (PN-Counter)
                hlc=hlc_pack(int(time.time() * 1000) + 10, 1),
                origin_replid="9" * 40,
                origin_offset=1,
            )
            c1.cmd("AAFRAME", hdr, "pn:big", delta)
            assert c1.cmd_str("GET", "pn:big") == expected, "overflow wrapped or corrupted PN-Counter"


def test_orset_concurrent_srem_vs_del_and_del_origin() -> None:
    with (
        ValkeyNode(origin_id=1, hop_slot=0, load_crdt=True) as n1,
        ValkeyNode(origin_id=2, hop_slot=1, load_crdt=True) as n2,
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
            # Equal-HLC tombstone reset (from remote origin 3) vs concurrent SADD convergence.
            tie_hlc = hlc_pack(int(time.time() * 1000) + 20, 5)
            tomb_hdr = pack_aaframe_hdr_v2(
                AA_OP_TOMBSTONE, origin_id=3, dbid=0, flags=0, hlc=tie_hlc, origin_replid="3" * 40, origin_offset=10
            )
            c1.cmd("AAFRAME", tomb_hdr, "DEL", "os:k")
            c2.cmd("AAFRAME", tomb_hdr, "DEL", "os:k")
            assert c1.cmd("SMEMBERS", "os:k") == []
            assert c2.cmd("SMEMBERS", "os:k") == []
            # Re-add after reset and verify clean convergence.
            c1.cmd("SADD", "os:k", "reborn")
            wait_until(lambda: c2.cmd_str("SMEMBERS", "os:k") == ["reborn"], timeout=6.0, desc="post-DEL re-add")

            # Out-of-order ORSET_DELTA_REM_V2 (opcode 4) arriving before matching ADD_V2 (opcode 3)
            # must preserve (dot_hlc, dot_origin, dot_epoch, dot_replid_tag) and prevent resurrection.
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
            rem_hdr = pack_aaframe_hdr_v2(
                AA_OP_CRDT_DELTA,
                origin_id=dot_orig,
                dbid=0,
                flags=2 << 8,  # CRDT_TYPE_ORSET
                hlc=dot_hlc + 1,
                failover_epoch=dot_epoch,
                origin_offset=100,
                origin_replid=dot_replid,
            )
            add_hdr = pack_aaframe_hdr_v2(
                AA_OP_CRDT_DELTA,
                origin_id=dot_orig,
                dbid=0,
                flags=2 << 8,  # CRDT_TYPE_ORSET
                hlc=dot_hlc,
                failover_epoch=dot_epoch,
                origin_offset=99,
                origin_replid=dot_replid,
            )
            assert c1.cmd("AAFRAME", rem_hdr, "os:ooo", rem_delta) == "OK"
            assert c1.cmd("AAFRAME", add_hdr, "os:ooo", add_delta) == "OK"
            assert "late_m" not in c1.cmd_str("SMEMBERS", "os:ooo"), "out-of-order REM_V2 resurrected member"


def test_hash_equal_hlc_reset_tiebreak_and_hsetex() -> None:
    with (
        ValkeyNode(origin_id=1, hop_slot=0, load_crdt=True) as n1,
        ValkeyNode(origin_id=2, hop_slot=1, load_crdt=True) as n2,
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

            # Equal-HLC reset tie-break across remote origins 3 < 4 regardless of arrival order.
            tie_hlc = hlc_pack(int(time.time() * 1000) + 50, 3)
            tomb_o3 = pack_aaframe_hdr_v2(
                AA_OP_TOMBSTONE, origin_id=3, dbid=0, flags=0, hlc=tie_hlc, origin_replid="3" * 40, origin_offset=20
            )
            tomb_o4 = pack_aaframe_hdr_v2(
                AA_OP_TOMBSTONE, origin_id=4, dbid=0, flags=0, hlc=tie_hlc, origin_replid="4" * 40, origin_offset=20
            )
            assert c1.cmd("AAFRAME", tomb_o4, "DEL", "hs:k") == "OK"
            assert c1.cmd("AAFRAME", tomb_o3, "DEL", "hs:k") == "OK"
            assert c2.cmd("AAFRAME", tomb_o3, "DEL", "hs:k") == "OK"
            assert c2.cmd("AAFRAME", tomb_o4, "DEL", "hs:k") == "OK"
            assert c1.cmd("HGETALL", "hs:k") == []
            assert c2.cmd("HGETALL", "hs:k") == []
            m1 = c1.cmd_str("AA", "META", "hs:k")
            m2 = c2.cmd_str("AA", "META", "hs:k")
            assert (m1.startswith("live ") or m1.startswith("tombstone ")) and "origin=4" in m1, (
                f"expected winning origin=4 on n1, got {m1!r}"
            )
            assert (m2.startswith("live ") or m2.startswith("tombstone ")) and "origin=4" in m2, (
                f"expected winning origin=4 on n2, got {m2!r}"
            )


def test_sticky_zombie_fence_and_crdt_borrow_gate() -> None:
    # Part A: PSYNC_AA with higher self-origin epoch emits raw -AAFENCED_ZOMBIE, sets sticky
    # zombie_fenced persisted across restart, blocks CONFIG SET aa-sim-fenced no, and clears
    # only via AA RESET-LINEAGE FORCE.
    with tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td:
        d = Path(td)
        n1 = ValkeyNode(data_dir=d, origin_id=1, hop_slot=0)
        try:
            n1.start()
            with n1.client() as c, n1.client() as peer:
                r1 = c.aa_info()["aa_origin_replid"]
                assert peer.cmd("REPLCONF", "aa-proto", "2", "aa-peer", "1", "hop-slot", "0") == "OK"
                peer.send_raw(encode_resp("PSYNC_AA", "1", r1, "5", "0"))
                raw_reply = peer.read_line().decode("utf-8")
                assert raw_reply.startswith("-AAFENCED_ZOMBIE "), f"expected raw -AAFENCED_ZOMBIE, got {raw_reply!r}"
                assert not raw_reply.startswith("-ERR "), f"double error prefix: {raw_reply!r}"
                # Cannot clear zombie fence via runtime CONFIG SET aa-sim-fenced no.
                expect_resp_error(
                    lambda: c.cmd("CONFIG", "SET", "aa-sim-fenced", "no"),
                    "zombie-fenced",
                    "clear zombie fence via CONFIG SET",
                )
                expect_resp_error(lambda: c.cmd("SET", "zf:k", "bad"), "AAFENCED_ZOMBIE", "zombie-fenced SET")
                assert parse_lineage_conf(n1.lineage_path()).get("zombie_fenced") == "1"
        finally:
            n1.stop(cleanup_dir=False)

        # Restart must keep sticky zombie fence intact.
        n1 = ValkeyNode(data_dir=d, origin_id=1, hop_slot=0)
        try:
            n1.start()
            with n1.client() as c:
                expect_resp_error(
                    lambda: c.cmd("CONFIG", "SET", "aa-sim-fenced", "no"),
                    "zombie-fenced",
                    "post-restart clear zombie fence",
                )
                expect_resp_error(lambda: c.cmd("SET", "zf:k2", "bad"), "AAFENCED_ZOMBIE", "post-restart SET")
                assert c.cmd("AA", "RESET-LINEAGE", "FORCE") == "OK"
                assert c.cmd("SET", "zf:ok", "1") == "OK"
                assert parse_lineage_conf(n1.lineage_path()).get("zombie_fenced") == "0"
        finally:
            n1.stop(cleanup_dir=False)

    # Part B: RDB 236 merge with same origin and higher failover_epoch sets sticky zombie_fenced.
    with (
        tempfile.TemporaryDirectory(prefix="valkey_aa_case_") as td_e,
        ValkeyNode(origin_id=1, hop_slot=0) as lo_node,
    ):
        de = Path(td_e)
        n_e = ValkeyNode(data_dir=de, origin_id=1, hop_slot=0, cluster_enabled=True)
        try:
            n_e.start()
            with n_e.client() as ce:
                ce.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(ce)
                ce.cmd("CLUSTER", "BUMPEPOCH")
                ce.cmd("CLUSTER", "SAVECONFIG")
                ce.cmd("SAVE")
        finally:
            n_e.stop(cleanup_dir=False)
        n_e = ValkeyNode(data_dir=de, origin_id=1, hop_slot=0, cluster_enabled=True)
        try:
            n_e.start()
            with n_e.client() as ce:
                hi_epoch = int(ce.aa_info()["aa_failover_epoch"])
                hi_replid = ce.aa_info()["aa_origin_replid"]
                ce.send_raw(encode_resp("FULLSYNC_AA", "2", "a" * 40, "0"))
                hdr_hi, rdb_hi = ce.read_raw_bulk_no_crlf()
        finally:
            n_e.stop(cleanup_dir=False)
        assert hi_epoch > 0, "failed to produce RDB 236 with failover_epoch > 0"

        def serve_hi_rdb(conn, _idx: int) -> None:
            buf = bytearray()
            while True:
                argv = read_resp_command_from_sock(conn, buf)
                cmd = argv[0].decode("ascii", errors="replace").upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "REPLCONF":
                    conn.sendall(b"+OK\r\n")
                elif cmd == "PSYNC_AA":
                    conn.sendall(f"{hdr_hi}\r\n${len(rdb_hi)}\r\n".encode("ascii") + rdb_hi)
                    return
                else:
                    conn.sendall(b"+OK\r\n")

        with WirePeerServer(serve_hi_rdb) as wp, lo_node.client() as cl:
            assert cl.cmd("AA", "PEER", "ADD", "127.0.0.1", wp.port, 9) == "OK"
            wait_until(
                lambda: parse_lineage_conf(lo_node.lineage_path()).get("zombie_fenced") == "1",
                timeout=6.0,
                desc=f"RDB 236 merge zombie fence (epoch={hi_epoch}, replid={hi_replid})",
            )
            expect_resp_error(
                lambda: cl.cmd("CONFIG", "SET", "aa-sim-fenced", "no"),
                "zombie-fenced",
                "RDB 236 zombie fence blocks CONFIG SET",
            )

    # Part C: CRDT commands also enforce pre-mutation HLC borrow gate cleanly.
    with ValkeyNode(
        origin_id=1,
        hop_slot=0,
        load_crdt=True,
        extra_args=["--aa-max-hlc-borrow-ms", "0", "--aa-max-clock-skew-ms", "5000"],
    ) as n1:
        with n1.client() as c:
            assert c.cmd("INCRBY", "bc", "1") == 1
            ahead = hlc_pack(int(time.time() * 1000) + 2500, 65534)
            hdr = pack_aaframe_hdr_v2(
                AA_OP_LWW_BLIND, origin_id=2, dbid=0, flags=0, hlc=ahead, origin_replid="d" * 40, origin_offset=1
            )
            assert c.cmd("AAFRAME", hdr, "SET", "bc:fut", "1") == "OK"
            expect_resp_error(lambda: c.cmd("INCRBY", "bc", "5"), "borrow budget", "CRDT INCRBY borrow gate")
            expect_resp_error(lambda: c.cmd("SADD", "bs", "x"), "borrow budget", "CRDT SADD borrow gate")
            expect_resp_error(lambda: c.cmd("HSET", "bh", "f", "v"), "borrow budget", "CRDT HSET borrow gate")
            assert c.cmd_str("GET", "bc") == "1"
            assert c.cmd("SMEMBERS", "bs") == []
            assert c.cmd("HGETALL", "bh") == []


TESTS: List[Tuple[str, Callable[[], None]]] = [
    ("mesh-hop-v1", test_mesh_v2_hop_overflow_and_v1_gate),
    ("force-fullsync", test_persisted_force_fullsync_across_restart),
    ("fence-reject", test_fenced_primary_rejects_writes_scripts_and_exec),
    ("tombstone-gc", test_paced_emergency_tombstone_gc),
    ("sync-gen-unfence", test_premature_unfence_blocked_and_merge_post_gc_rejected),
    ("rejoin-quorum", test_rejoin_quarantine_dump_and_self_fence_quorum_loss),
    ("hlc-borrow-dedup", test_hlc_borrow_exhaustion_and_dedup_key),
    ("hlc-skew", test_skew_rejection_emits_aa_skew_and_preserves_cursor),
    ("durable-hold", test_durable_hold_bounds_and_fsync_progress),
    ("peer-auth", test_per_peer_isolated_auth_and_metrics),
    ("rdb-missing-meta", test_rdb_merge_rejects_missing_keymeta),
    ("pncounter-128", test_pncounter_128bit_and_overflow_e2e),
    ("orset-del-origin", test_orset_concurrent_srem_vs_del_and_del_origin),
    ("hash-tiebreak", test_hash_equal_hlc_reset_tiebreak_and_hsetex),
    ("slot-fullsync", test_slot_filtered_fullsync_preserves_known_peers),
    ("primary-exec", test_primary_non_suppression_and_atomic_exec),
    ("aof-preamble", test_aof_preamble_enforcement_and_bgrewrite_tombstones),
    ("aof-crc-rdb-chk", test_corrupt_aof_hdr_crc_and_valkey_check_rdb_235_236),
    ("durable-merge", test_rdb_merge_preserves_local_durable_offset),
    ("lineage-conf", test_lineage_conf_fail_closed_and_cluster_reset_epoch),
    ("immutable-dup", test_immutable_aa_enabled_and_obj_module_dup_safety),
    ("flushslot-hlc", test_cluster_flushslot_scoped_and_equal_hlc_tiebreak),
    ("crdt-ttl-pxat", test_crdt_ttl_pxat_without_hlc_remint),
    ("sticky-zombie-crdt-borrow", test_sticky_zombie_fence_and_crdt_borrow_gate),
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

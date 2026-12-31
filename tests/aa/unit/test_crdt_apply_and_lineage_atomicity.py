#!/usr/bin/env python3
"""Live-server tests for PN-Counter 4097+ slots, icr_peer apply failure handling, and lineage atomicity."""

from __future__ import annotations

import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_AA.parents[1]
CRDT_SO = REPO_ROOT / "modules" / "valkey_aa_crdt" / "valkey_aa_crdt.so"
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_FLAG_CRDT_TYPE_SHIFT,
    AA_OP_CRDT_DELTA,
    AA_OP_LWW_BLIND,
    AA_REPLID_SIZE,
    MockAAPeerServer,
    RespError,
    ValkeyNode,
    WirePeerServer,
    crc64_valkey,
    encode_aa_ack_v2,
    encode_resp,
    fmt_ack_v2_entry,
    hlc_pack,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    parse_lineage_conf_v3,
    parse_v_repl2,
    read_resp_command_from_sock,
    wait_until,
)

CRDT_TYPE_PNCOUNTER = 1
PN_DELTA_OP_P_INT128 = 5
PN_DELTA_OP_ARCHIVE = 7


def encode_pn_p_int128(val: int, reset_hlc: int = 0, reset_dep: int = 0,
                       writer_epoch: int = 1, replid_tag: int = 1) -> bytes:
    lo = val & ((1 << 64) - 1)
    hi = (val >> 64) & ((1 << 64) - 1)
    return struct.pack("<BBQQQHQ Q".replace(" ", ""),
                       PN_DELTA_OP_P_INT128, 0, lo, hi, reset_hlc, reset_dep,
                       writer_epoch, replid_tag)


def encode_pn_archive(writer_dep: int, writer_epoch: int, replid_tag: int,
                      p_val: int, n_val: int, max_writer_hlc: int, fold_hlc: int,
                      reset_hlc: int = 0, reset_dep: int = 0, is_float: int = 0) -> bytes:
    return struct.pack(
        "<B Q H H Q Q Q Q Q Q Q Q B".replace(" ", ""),
        PN_DELTA_OP_ARCHIVE, reset_hlc, reset_dep, writer_dep, writer_epoch, replid_tag,
        p_val & ((1 << 64) - 1), (p_val >> 64) & ((1 << 64) - 1),
        n_val & ((1 << 64) - 1), (n_val >> 64) & ((1 << 64) - 1),
        max_writer_hlc, fold_hlc, is_float,
    )


def case_pncounter_4097_slots_and_reload() -> None:
    node = ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--loadmodule", str(CRDT_SO),
            "--appendonly", "yes",
            "--appendfsync", "everysec",
        ],
    )
    try:
        node.start()
        with MockAAPeerServer(make_test_uuid(201), peer_deployment_id=2, peer_replid="1" * 40) as mock:
            mock.attach(node)
            with node.client(timeout=20.0) as c:
                base_hlc = hlc_pack(int(time.time() * 1000), 1)
                flags = CRDT_TYPE_PNCOUNTER << AA_FLAG_CRDT_TYPE_SHIFT
                batch = bytearray()
                for i in range(1, 4098):
                    sid = make_test_uuid(200 + (i % 60))
                    dep = ((i - 1) % 65000) + 1
                    delta = encode_pn_p_int128(1, writer_epoch=1, replid_tag=i)
                    hdr = pack_aaframe_hdr_v4(
                        AA_OP_CRDT_DELTA,
                        deployment_id=dep,
                        dbid=0,
                        flags=flags,
                        hlc=base_hlc + i,
                        shard_id=sid,
                        origin_offset=0,
                        origin_replid=f"{i:040x}",
                    )
                    batch.extend(encode_resp("AAFRAME", hdr, "pn:wide", delta))
                    if len(batch) >= 256 * 1024:
                        mock.send_raw(bytes(batch))
                        batch.clear()
                if batch:
                    mock.send_raw(bytes(batch))
                wait_until(lambda: c.cmd_str("GET", "pn:wide") == "4097", timeout=15.0, desc="pn:wide=4097")
                assert c.cmd("SAVE") == "OK"
                assert "4096" in node.read_log()
        node.stop(cleanup_dir=False)

        # Restart and confirm RDB/AOF reload succeeds with GET == 4097.
        node.start()
        with node.client(timeout=15.0) as c:
            assert c.cmd_str("GET", "pn:wide") == "4097"
        print("  PASS pncounter_4097_slots_and_reload")
    finally:
        node.stop()


def case_icr_peer_apply_fail_and_no_pipeline_leak() -> None:
    sender_sid = make_test_uuid(2)
    sender_replid = "e" * 40
    send_gate = threading.Event()
    conns = 0
    conns_lock = threading.Lock()

    def peer_handler(conn: socket.socket, _idx: int) -> None:
        nonlocal conns
        buf = bytearray()
        conn.settimeout(5.0)
        try:
            while True:
                argv = read_resp_command_from_sock(conn, buf)
                if not argv:
                    return
                op = argv[0].decode(errors="replace").upper()
                if op == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif op == "REPLCONF":
                    if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                        conn.sendall(b"+OK 3\r\n")
                    else:
                        conn.sendall(b"+OK\r\n")
                elif op in ("PSYNC_AA", "FULLSYNC_AA"):
                    with conns_lock:
                        conns += 1
                    conn.sendall(
                        f"+CONTINUE_AA {sender_sid} {sender_replid} 1 1 "
                        f"{sender_sid}:{sender_replid}:1:0\r\n".encode()
                    )
                    if send_gate.wait(timeout=5.0):
                        now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
                        # Frame 1: valid LWW set
                        f1 = encode_resp(
                            "AAFRAME",
                            pack_aaframe_hdr_v4(
                                AA_OP_LWW_BLIND, 2, 0, 0, now_hlc, sender_sid,
                                origin_offset=1, origin_replid=sender_replid,
                            ),
                            "SET", "applyfail:frame1", "ok",
                        )
                        # Frame 2: invalid forward-reset OP_ARCHIVE on PN-Counter (triggers on_remote_apply error)
                        bad_arch = encode_pn_archive(2, 1, 0x11, 1, 0, now_hlc, now_hlc + 1,
                                                     reset_hlc=now_hlc + 100, reset_dep=2)
                        f2 = encode_resp(
                            "AAFRAME",
                            pack_aaframe_hdr_v4(
                                AA_OP_CRDT_DELTA, 2, 0, CRDT_TYPE_PNCOUNTER << AA_FLAG_CRDT_TYPE_SHIFT,
                                now_hlc + 1, sender_sid,
                                origin_offset=2, origin_replid=sender_replid,
                            ),
                            "applyfail:pn", bad_arch,
                        )
                        # Frames 3..6: pipelined writes that MUST NOT apply after Frame 2 fails.
                        tail = bytearray()
                        for i in range(3, 7):
                            tail.extend(encode_resp(
                                "AAFRAME",
                                pack_aaframe_hdr_v4(
                                    AA_OP_LWW_BLIND, 2, 0, 0, now_hlc + i, sender_sid,
                                    origin_offset=i, origin_replid=sender_replid,
                                ),
                                "SET", f"applyfail:leak:{i}", "bad",
                            ))
                        conn.sendall(f1 + f2 + bytes(tail))
                    time.sleep(1.5)
                    return
                else:
                    conn.sendall(b"+OK\r\n")
        except OSError:
            return

    node = ValkeyNode(deployment_id=1, extra_args=["--loadmodule", str(CRDT_SO)])
    with WirePeerServer(peer_handler) as srv:
        try:
            node.start()
            with node.client() as c:
                # Seed PN-Counter key so OP_ARCHIVE enters pnMergeArchiveDelta.
                assert c.cmd("INCRBY", "applyfail:pn", "1") == 1
                assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(srv.port), sender_sid) == "OK"
                wait_until(
                    lambda: "state=9 " in "\n".join(c.cmd_str("AA", "PEER", "LIST")),
                    timeout=5.0,
                    desc="peer ONLINE",
                )
                send_gate.set()
                wait_until(
                    lambda: int(c.aa_info()["aa_crdt_apply_fail_total"]) >= 1,
                    timeout=5.0,
                    desc="icr_peer apply failure counted",
                )
                assert c.cmd_str("GET", "applyfail:frame1") == "ok"
                for i in range(3, 7):
                    assert c.cmd("GET", f"applyfail:leak:{i}") is None, f"pipelined frame {i} leaked"
                assert "Closing icr_peer on CRDT apply failure" in node.read_log()
            print("  PASS icr_peer_apply_fail_and_no_pipeline_leak")
        finally:
            node.stop()


def case_retired_writer_and_stream_gc_atomicity() -> None:
    node = ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--loadmodule", str(CRDT_SO),
            "--aa-max-tombstone-bytes", "0",
            "--hz", "50",
        ],
    )
    p2 = None
    try:
        node.start()
        u2 = make_test_uuid(2)
        u3 = make_test_uuid(3)
        r2 = "2" * 40
        r3 = "3" * 40
        p2, _ = open_authenticated_aa_peer(node, u2, peer_deployment_id=2, replid=r2)
        p3, _ = open_authenticated_aa_peer(node, u3, peer_deployment_id=3, replid=r3)
        p3.close()
        with node.client() as c:
            base_hlc = hlc_pack(int(time.time() * 1000) + 50, 1)
            # Emit one frame from u3 so AA STREAM RETIRE creates a retired_writers entry.
            # Reuse u2 (already in known_peers via inbound p2) as MockAAPeerServer so we do not add a phantom peer.
            with MockAAPeerServer(u2, peer_deployment_id=2, peer_replid=r2) as mock_u3:
                mock_u3.attach(node)
                init_delta = encode_pn_p_int128(1, writer_epoch=1, replid_tag=0x33)
                init_hdr = pack_aaframe_hdr_v4(
                    AA_OP_CRDT_DELTA, 3, 0, CRDT_TYPE_PNCOUNTER << AA_FLAG_CRDT_TYPE_SHIFT,
                    base_hlc - 10, u3, origin_offset=0, origin_replid=r3,
                )
                mock_u3.send_frame("AAFRAME", init_hdr, "retireatom:seed", init_delta)
                wait_until(lambda: c.cmd("EXISTS", "retireatom:seed") == 1, timeout=4.0, desc="retireatom:seed")
                assert c.cmd("AA", "STREAM", "RETIRE", u3) == "OK"
                # Advance self_hlc strictly past u3.retired_hlc so global_floor > retired_hlc triggers stream GC.
                assert c.cmd("SET", "retireatom:bump", "1") == "OK"
                conf_before = parse_lineage_conf_v3(node.lineage_path())
                rs_items = [] if conf_before["retired_streams"] == "-" else conf_before["retired_streams"].split(",")
                rw_items = [] if conf_before["retired_writers"] == "-" else conf_before["retired_writers"].split(",")
                assert len(rs_items) == 1, rs_items
                assert len(rw_items) >= 1, rw_items

                # Make data dir read-only so aaLineageConfSaveAtomic fails cleanly.
                os.chmod(node.data_dir, 0o555)
                try:
                    rw = rw_items[0]
                    parts = rw.split("@")
                    w_dep, w_ep, w_tag_hex, w_rhlc = int(parts[0]), int(parts[1]), parts[2], int(parts[3])
                    w_tag = int(w_tag_hex, 16)
                    delta = encode_pn_p_int128(5, writer_epoch=w_ep, replid_tag=w_tag)
                    hdr = pack_aaframe_hdr_v4(
                        AA_OP_CRDT_DELTA, w_dep, 0, CRDT_TYPE_PNCOUNTER << AA_FLAG_CRDT_TYPE_SHIFT,
                        w_rhlc + 500, u2, failover_epoch=w_ep, origin_offset=0, origin_replid=r3,
                    )
                    mock_u3.send_frame("AAFRAME", hdr, "retireatom:pn", delta)
                    mock_u3.wait_closed(timeout=3.0)
                    wait_until(lambda: "retired_hlc" in node.read_log(), timeout=3.0, desc="retired_hlc save-first failure logged")
                    assert c.cmd("EXISTS", "retireatom:pn") == 0
                    assert int(c.aa_info()["aa_crdt_apply_fail_total"]) == 0

                    # Advance global_floor > u3.retired_hlc; retired-stream GC must not drop u3 when save fails.
                    info = c.aa_info()
                    self_sid = info["aa_shard_id"]
                    self_replid = info["aa_origin_replid"]
                    self_epoch = int(info["aa_failover_epoch"])
                    self_off = parse_v_repl2(info["v_repl2"])[self_sid][3]
                    high_hlc = int(info["last_hlc"])
                    v_repl = ",".join([
                        fmt_ack_v2_entry(self_sid, self_epoch, self_replid, self_off, high_hlc),
                        fmt_ack_v2_entry(u2, 0, r2, 0, high_hlc),
                    ])
                    p2.send_raw(encode_aa_ack_v2(u2, high_hlc, v_repl, r2, 0))
                    wait_until(
                        lambda: "Failed to persist retired-stream GC removal" in node.read_log(),
                        timeout=3.0,
                        desc="retired-stream GC save-first attempted and rejected under chmod 0555",
                    )
                    assert int(c.aa_info()["streams_retired_gc_total"]) == 0
                    streams_txt = "\n".join(c.cmd_str("AA", "STREAM", "LIST"))
                    assert u3 in streams_txt
                finally:
                    os.chmod(node.data_dir, 0o755)

                # After restoring permissions, next GC cycle removes u3 and restart must not resurrect it.
                wait_until(
                    lambda: int(c.aa_info()["streams_retired_gc_total"]) >= 1,
                    timeout=4.0,
                    desc="retired stream GC commits after write perms restored",
                )
                assert u3 not in "\n".join(c.cmd_str("AA", "STREAM", "LIST"))
        node.stop(cleanup_dir=False)
        node.start()
        with node.client() as c:
            assert u3 not in "\n".join(c.cmd_str("AA", "STREAM", "LIST"))
        print("  PASS retired_writer_and_stream_gc_atomicity")
    finally:
        try:
            os.chmod(node.data_dir, 0o755)
        except OSError:
            pass
        if p2:
            p2.close()
        node.stop()


def case_preverify_crc_and_merge_rw_persist() -> None:
    src = ValkeyNode(deployment_id=1, extra_args=["--save", ""])
    dst = ValkeyNode(deployment_id=2, extra_args=["--save", ""])
    try:
        src.start()
        dst.start()
        u3 = make_test_uuid(3)
        with src.client() as cs:
            cs.cmd("SET", "pre:k1", "v1")
            p3, _ = open_authenticated_aa_peer(src, u3, peer_deployment_id=3, replid="3" * 40)
            p3.close()
            with MockAAPeerServer(make_test_uuid(4), peer_deployment_id=3, peer_replid="3" * 40) as mock_s:
                mock_s.attach(src)
                seed_hdr = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, 3, 0, 0, hlc_pack(int(time.time() * 1000), 1), u3,
                    origin_offset=0, origin_replid="3" * 40,
                )
                mock_s.send_frame("AAFRAME", seed_hdr, "SET", "u3:k", "1")
                wait_until(lambda: cs.cmd("EXISTS", "u3:k") == 1, timeout=4.0, desc="u3:k seeded")
            assert cs.cmd("AA", "STREAM", "RETIRE", u3) == "OK"
            src_info = cs.aa_info()
            src_sid = src_info["aa_shard_id"]
            assert int(src_info["retired_writers_count"]) >= 1

        # Verify is_merge persists self_owned==0 retired writers across restart on --save "".
        with dst.client() as cd:
            cd.cmd("SET", "dst:keep", "alive")
            assert cd.cmd("AA", "PEER", "ADD", "127.0.0.1", str(src.port), src_sid) == "OK"
            wait_until(
                lambda: "state=9 " in "\n".join(cd.cmd_str("AA", "PEER", "LIST")),
                timeout=10.0,
                desc="dst completes FULLSYNC_AA merge",
            )
            assert cd.cmd_str("GET", "pre:k1") == "v1"
            assert cd.cmd_str("GET", "dst:keep") == "alive"
            rw_before = int(cd.aa_info()["retired_writers_count"])
            assert rw_before >= 1
        dst.stop(cleanup_dir=False)
        dst.start()
        with dst.client() as cd:
            assert int(cd.aa_info()["retired_writers_count"]) == rw_before

        # Corrupt-CRC64 is_merge RDB must reject before streaming keys into server.db.
        with src.client() as cs:
            cs.cmd("SET", "post:corrupt", "should-not-appear")
            s = socket.create_connection(("127.0.0.1", src.port), timeout=5.0)
            try:
                uid = make_test_uuid(9)
                s.sendall(encode_resp("REPLCONF", "aa-proto", "4", "aa-peer", uid,
                                      "deployment-id", "9", "replid", "9" * 40, "epoch", "1"))
                assert s.recv(64).startswith(b"+OK")
                s.sendall(encode_resp("FULLSYNC_AA", uid, "9" * 40, "1"))
                buf = bytearray()
                while b"\r\n" not in buf:
                    buf.extend(s.recv(4096))
                _, rest = buf.split(b"\r\n", 1)
                buf = bytearray(rest)
                while b"\r\n" not in buf:
                    buf.extend(s.recv(4096))
                len_line, rest = buf.split(b"\r\n", 1)
                rdb_len = int(len_line[1:])
                rdb = bytearray(rest)
                while len(rdb) < rdb_len:
                    rdb.extend(s.recv(65536))
                rdb = bytearray(rdb[:rdb_len])
            finally:
                s.close()

        # Flip last byte of trailing CRC64.
        rdb[-1] ^= 0xFF
        fake_sid = make_test_uuid(88)
        corrupt_sent = threading.Event()

        def corrupt_handler(conn: socket.socket, _idx: int) -> None:
            buf = bytearray()
            conn.settimeout(5.0)
            try:
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    if not argv:
                        return
                    op = argv[0].decode(errors="replace").upper()
                    if op == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif op == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif op in ("PSYNC_AA", "FULLSYNC_AA"):
                        hdr = (
                            f"+FULLRESYNC_AA {fake_sid} {'8' * 40} 1 10 SYNC 1 "
                            f"{fake_sid}:{'8' * 40}:1:10 SYNCGEN 1\r\n${len(rdb)}\r\n"
                        ).encode()
                        conn.sendall(hdr + bytes(rdb))
                        corrupt_sent.set()
                        time.sleep(0.5)
                        return
            except OSError:
                return

        with WirePeerServer(corrupt_handler) as csrv:
            with dst.client() as cd:
                cd.cmd("AA", "PEER", "ADD", "127.0.0.1", str(csrv.port), fake_sid)
                assert corrupt_sent.wait(timeout=5.0)
                wait_until(
                    lambda: "pre-verify" in dst.read_log().lower() or "crc" in dst.read_log().lower(),
                    timeout=5.0,
                    desc="corrupt CRC64 rejected in pre-verify pass",
                )
                assert cd.cmd("GET", "post:corrupt") is None
                assert int(cd.aa_info()["aa_zombie_write_fenced"]) == 0
        print("  PASS preverify_crc_and_merge_rw_persist")
    finally:
        dst.stop()
        src.stop()


def main() -> int:
    case_pncounter_4097_slots_and_reload()
    case_icr_peer_apply_fail_and_no_pipeline_leak()
    case_retired_writer_and_stream_gc_atomicity()
    case_preverify_crc_and_merge_rw_persist()
    print("PASS test_crdt_apply_and_lineage_atomicity (4/4 cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Live-server tests for overflow bitmap trailers, fullsync stall reaping, and tail spooling."""

from __future__ import annotations

import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
    AA_MAX_DEPLOYMENT_OVERFLOW,
    AA_OP_LWW_BLIND,
    AA_REPLID_SIZE,
    MockAAPeerServer,
    ValkeyNode,
    WirePeerServer,
    encode_resp,
    hlc_pack,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    read_resp_command_from_sock,
    unpack_aaframe_hdr_v4,
    wait_until,
)


def case_overflow_bitmap_relay_and_validation() -> None:
    node = ValkeyNode(deployment_id=65, extra_args=["--appendonly", "yes", "--appendfsync", "everysec"])
    p2 = None
    p130 = None
    try:
        node.start()
        p2, _ = open_authenticated_aa_peer(node, make_test_uuid(2), peer_deployment_id=2)
        p130, _ = open_authenticated_aa_peer(node, make_test_uuid(130), peer_deployment_id=130)
        with MockAAPeerServer(make_test_uuid(66), peer_deployment_id=66, peer_replid="a" * AA_REPLID_SIZE) as mock:
            mock.attach(node)
            with node.client() as c:
                ov64 = struct.pack(f"<{AA_MAX_DEPLOYMENT_OVERFLOW}H", *range(66, 66 + AA_MAX_DEPLOYMENT_OVERFLOW))
                now_hlc = hlc_pack(int(time.time() * 1000) + 10, 1)
                hdr = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND,
                    deployment_id=66,
                    dbid=0,
                    flags=AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
                    hlc=now_hlc,
                    shard_id=make_test_uuid(66),
                    origin_offset=1,
                    origin_replid="a" * AA_REPLID_SIZE,
                )
                mock.send_frame("AAFRAME", hdr, ov64, "SET", "ov:k1", "v1")
                for peer_sock, label in ((p2, "dep=2"), (p130, "dep=130")):
                    peer_sock.sock.settimeout(2.0)
                    args = peer_sock.read_reply()
                    assert isinstance(args, list) and args[0] == b"AAFRAME", f"{label}: {args!r}"
                    rh = unpack_aaframe_hdr_v4(args[1])
                    assert (rh["flags"] & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0, label
                    bmp = args[2]
                    assert len(bmp) == 8192, f"{label}: len={len(bmp)}"
                    assert (bmp[65 >> 3] & (1 << (65 & 7))) != 0, f"{label}: missing bit 65"
                    assert (bmp[129 >> 3] & (1 << (129 & 7))) != 0, f"{label}: missing bit 129"
                info = c.aa_info()
                assert int(info["aa_overflow_drop_total"]) == 0
                assert info["force_fullsync_peers"] == "-"

                # Verify invalid bitmaps (bits 0, 64, 65535, popcount <= 64) and 130 B LE16 are rejected.
                valid_bmp = bytearray(8192)
                for dep in range(65, 130):
                    valid_bmp[dep >> 3] |= 1 << (dep & 7)
                bad_cases = [
                    bytes(130),
                    bytes(bytearray(valid_bmp[:0]) + bytes([valid_bmp[0] | 1]) + valid_bmp[1:]),
                    bytes(valid_bmp[:8] + bytes([valid_bmp[8] | 1]) + valid_bmp[9:]),
                    bytes(valid_bmp[:8191] + bytes([valid_bmp[8191] | 0x80])),
                    bytes(8192),
                ]
                for idx, bad in enumerate(bad_cases):
                    seq = mock.connections
                    bh = pack_aaframe_hdr_v4(
                        AA_OP_LWW_BLIND,
                        deployment_id=66,
                        dbid=0,
                        flags=AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
                        hlc=now_hlc + 10 + idx,
                        shard_id=make_test_uuid(66),
                        origin_offset=10 + idx,
                        origin_replid="a" * AA_REPLID_SIZE,
                    )
                    mock.send_frame("AAFRAME", bh, bad, "SET", f"ov:bad:{idx}", "x")
                    mock.wait_closed(timeout=3.0)
                    mock.wait_connected(min_conns=seq + 1, timeout=6.0)
                    assert c.cmd("GET", f"ov:bad:{idx}") is None

                # Verify AOF never stores the wire-only 8,192-byte bitmap trailer.
                c.cmd("SAVE")
                aof_files = list(node.data_dir.rglob("*.aof"))
                for af in aof_files:
                    raw = af.read_bytes()
                    assert b"$8192\r\n" not in raw, f"wire bitmap leaked into AOF {af}"
        print("  PASS overflow_bitmap_relay_and_validation")
    finally:
        if p2:
            p2.close()
        if p130:
            p130.close()
        node.stop()


def case_fullsync_stall_timeout() -> None:
    node = ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--aa-max-concurrent-fullsyncs", "2",
            "--aa-fullsync-stall-timeout-ms", "1500",
        ],
    )
    stalled: list[socket.socket] = []
    try:
        node.start()
        with node.client() as c:
            # Seed ~16 MiB incompressible values so RDB overflows small SO_RCVBUF.
            for i in range(16):
                c.cmd("SET", f"big:{i}", os.urandom(1024 * 1024))
            info = c.aa_info()
            self_sid = info["aa_shard_id"]

        for idx in (2, 3):
            s = socket.create_connection(("127.0.0.1", node.port), timeout=5.0)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            uid = make_test_uuid(idx)
            s.sendall(
                encode_resp(
                    "REPLCONF", "aa-proto", "4", "aa-peer", uid,
                    "deployment-id", str(idx), "replid", "b" * 40, "epoch", "1",
                )
            )
            assert s.recv(64).startswith(b"+OK")
            s.sendall(encode_resp("FULLSYNC_AA", uid, "b" * 40, "1"))
            stalled.append(s)

        with node.client() as c:
            wait_until(
                lambda: int(c.aa_info()["aa_fullsync_stalled_total"]) >= 2
                and int(c.aa_info()["aa_active_fullsyncs"]) == 0,
                timeout=12.0,
                desc="both stalled FULLSYNC_AA senders reaped",
            )
            # 3rd healthy peer trickles slowly past the 1.5s stall timeout and must still complete.
            p4 = socket.create_connection(("127.0.0.1", node.port), timeout=15.0)
            try:
                uid4 = make_test_uuid(4)
                p4.sendall(
                    encode_resp(
                        "REPLCONF", "aa-proto", "4", "aa-peer", uid4,
                        "deployment-id", "4", "replid", "c" * 40, "epoch", "1",
                    )
                )
                assert p4.recv(64).startswith(b"+OK")
                p4.sendall(encode_resp("FULLSYNC_AA", uid4, "c" * 40, "1"))
                buf = bytearray()
                while b"\r\n" not in buf:
                    buf.extend(p4.recv(4096))
                line, rest = buf.split(b"\r\n", 1)
                assert line.startswith(b"+FULLRESYNC_AA"), line
                buf = bytearray(rest)
                while b"\r\n" not in buf:
                    buf.extend(p4.recv(4096))
                hdr_len_line, rest = buf.split(b"\r\n", 1)
                assert hdr_len_line.startswith(b"$"), hdr_len_line
                expected = int(hdr_len_line[1:])
                got = len(rest)
                start_trickle = time.monotonic()
                chunk_since_pause = 0
                while got < expected:
                    chunk = p4.recv(65536)
                    if not chunk:
                        break
                    got += len(chunk)
                    chunk_since_pause += len(chunk)
                    if time.monotonic() - start_trickle < 2.2 and chunk_since_pause >= 2 * 1024 * 1024:
                        chunk_since_pause = 0
                        time.sleep(0.35)
                assert got >= expected, f"3rd trickling peer truncated: {got} < {expected}"
            finally:
                p4.close()
            assert self_sid
        print("  PASS fullsync_stall_timeout")
    finally:
        for s in stalled:
            s.close()
        node.stop()


def case_tail_spool_and_recv_rdb_eof_backoff() -> None:
    d1 = ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--appendonly", "yes",
            "--appendfsync", "always",
            "--aa-origin-backlog-size", "4096",
            "--aa-max-total-backlog-bytes", "8192",
        ],
    )
    d2 = ValkeyNode(
        deployment_id=2,
        extra_args=[
            "--appendonly", "yes",
            "--appendfsync", "everysec",
        ],
    )
    stop_writer = threading.Event()
    writer_err: list[Exception] = []
    writer_count = [0]

    def writer_loop(port: int) -> None:
        try:
            with d1.client(timeout=10.0) as wc:
                payload = "W" * 2048
                i = 0
                while not stop_writer.is_set():
                    wc.cmd("SET", f"stream:{i}", payload)
                    i += 1
                    writer_count[0] = i
                    time.sleep(0.001)
        except Exception as exc:  # pragma: no cover
            writer_err.append(exc)

    d1_cap = None
    d2_cap = None
    try:
        d1.start()
        d2.start()
        with d1.client(timeout=15.0) as c1:
            # Seed 40,000 x 1 KiB keys so FULLSYNC_AA overlaps concurrent 2 KiB writes over a 4 KiB backlog.
            val = "K" * 1024
            for base in range(0, 40000, 2000):
                c1.cmd_pipeline([("SET", f"seed:{base + j}", val) for j in range(2000)])
            d1_sid = c1.aa_info()["aa_shard_id"]

        wt = threading.Thread(target=writer_loop, args=(d1.port,), daemon=True)
        wt.start()
        time.sleep(0.05)
        with d2.client() as c2:
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", str(d1.port), d1_sid) == "OK"
            wait_until(
                lambda: "state=9 " in "\n".join(c2.cmd_str("AA", "PEER", "LIST")),
                timeout=30.0,
                desc="D2 converges to ONLINE under appendfsync always + 4 KiB backlog",
            )
        stop_writer.set()
        wt.join(timeout=5.0)
        assert not writer_err, writer_err
        assert writer_count[0] > 0
        last_stream_key = f"stream:{writer_count[0] - 1}"
        with d2.client() as c2:
            wait_until(
                lambda: c2.cmd("GET", last_stream_key) is not None,
                timeout=10.0,
                desc=f"D2 received post-fork key {last_stream_key}",
            )
        with d1.client() as c1:
            assert int(c1.aa_info()["aa_backlog_total_bytes"]) <= 8192

        # Verify spool-cap eviction increments aa_fullsync_backlog_evicted_total when tail exceeds cap.
        d1_cap = ValkeyNode(
            deployment_id=11,
            extra_args=[
                "--aa-origin-backlog-size", "4096",
                "--aa-max-total-backlog-bytes", "8192",
                "--aa-max-fullsync-rdb-bytes", "512",
            ],
        )
        d2_cap = ValkeyNode(deployment_id=12)
        d1_cap.start()
        d2_cap.start()
        stop_cap_writer = threading.Event()
        cap_writer_err: list[Exception] = []

        def cap_writer_loop() -> None:
            try:
                with d1_cap.client(timeout=10.0) as wc:
                    payload = "C" * 2048
                    i = 0
                    while not stop_cap_writer.is_set():
                        wc.cmd("SET", f"cap:{i}", payload)
                        i += 1
                        time.sleep(0.001)
            except Exception as exc:  # pragma: no cover
                cap_writer_err.append(exc)

        with d1_cap.client(timeout=15.0) as c1c:
            val = "Z" * 1024
            for base in range(0, 16000, 2000):
                c1c.cmd_pipeline([("SET", f"cseed:{base + j}", val) for j in range(2000)])
            d1c_sid = c1c.aa_info()["aa_shard_id"]
        cwt = threading.Thread(target=cap_writer_loop, daemon=True)
        cwt.start()
        try:
            with d2_cap.client() as c2c, d1_cap.client() as c1c:
                assert c2c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(d1_cap.port), d1c_sid) == "OK"
                wait_until(
                    lambda: int(c1c.aa_info()["aa_fullsync_backlog_evicted_total"]) >= 1,
                    timeout=15.0,
                    desc="spool-cap eviction increments aa_fullsync_backlog_evicted_total",
                )
        finally:
            stop_cap_writer.set()
            cwt.join(timeout=5.0)
        assert not cap_writer_err, cap_writer_err

        # Verify plain-TCP RECV_RDB early EOF backs off (> 500 ms) without incrementing TLS failures.
        eof_times: list[float] = []
        fake_sid = make_test_uuid(77)

        def early_eof_handler(conn: socket.socket, _idx: int) -> None:
            buf = bytearray()
            conn.settimeout(3.0)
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
                        eof_times.append(time.monotonic())
                        conn.sendall(
                            f"+FULLRESYNC_AA {fake_sid} {'d' * 40} 1 0 SYNC 1 "
                            f"{fake_sid}:{'d' * 40}:1:0 SYNCGEN 1\r\n$1000\r\nVALKEY082".encode()
                        )
                        time.sleep(0.02)
                        return
            except OSError:
                return

        with WirePeerServer(early_eof_handler) as eof_srv:
            with d2.client() as c2:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", str(eof_srv.port), fake_sid) == "OK"
                wait_until(lambda: len(eof_times) >= 3, timeout=15.0, desc="3 RECV_RDB early EOF retries")
                gap = eof_times[2] - eof_times[1]
                assert gap >= 0.7, f"expected backoff gap >= 0.7s, got {gap:.3f}s"
                assert int(c2.aa_info()["aa_peer_tls_failures_total"]) == 0
        print("  PASS tail_spool_and_recv_rdb_eof_backoff")
    finally:
        stop_writer.set()
        if d2_cap:
            d2_cap.stop()
        if d1_cap:
            d1_cap.stop()
        d2.stop()
        d1.stop()


def main() -> int:
    case_overflow_bitmap_relay_and_validation()
    case_fullsync_stall_timeout()
    case_tail_spool_and_recv_rdb_eof_backoff()
    print("PASS test_overflow_bitmap_and_stall (3/3 cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

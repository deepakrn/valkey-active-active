#!/usr/bin/env python3
"""E2E tests for FULLSYNC_AA RDB 236 v4 lineage fidelity, durability gating, and slot coverage."""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    ValkeyNode,
    parse_v_repl2,
    wait_cluster_ok,
    wait_until,
)


def _add_bidir(a: ValkeyNode, sa: str, b: ValkeyNode, sb: str) -> None:
    with a.client() as ca, b.client() as cb:
        assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", b.port, sb) == "OK"
        assert cb.cmd("AA", "PEER", "ADD", "127.0.0.1", a.port, sa) == "OK"


def test_fullsync_inherits_idle_foreign_origin_no_aof() -> None:
    """Fresh non-AOF node joining hub inherits idle foreign origin deployment_id and HLC."""
    with ValkeyNode(deployment_id=1) as d1, ValkeyNode(deployment_id=2) as d2:
        s1, s2 = d1.fetch_shard_id(), d2.fetch_shard_id()
        _add_bidir(d1, s1, d2, s2)
        with d1.client() as c1, d2.client() as c2:
            wait_until(
                lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="d1-d2 ONLINE",
            )
            for i in range(10):
                c1.cmd("SET", f"fs:k{i}", f"v{i}")
            wait_until(lambda: c2.cmd_str("GET", "fs:k9") == "v9", timeout=6.0, desc="d2 caught up")
            d1_off = parse_v_repl2(c2.aa_info()["v_repl2"])[s1][3]
            assert d1_off > 0
            c2.cmd("SET", "fs:tomb", "1")
            c2.cmd("DEL", "fs:tomb")

        with ValkeyNode(deployment_id=3) as d3:
            s3 = d3.fetch_shard_id()
            _add_bidir(d2, s2, d3, s3)
            with d3.client() as c3, d2.client() as c2:
                wait_until(
                    lambda: s1 in parse_v_repl2(c3.aa_info()["v_repl2"])
                    and parse_v_repl2(c3.aa_info()["v_repl2"])[s1][3] == d1_off,
                    timeout=8.0,
                    desc="d3 inherited u1 offset from RDB 236 v4",
                )
                assert parse_v_repl2(c3.aa_info()["v_repl2"])[s1][0] == 1
                wait_until(
                    lambda: int(c2.aa_info()["tombstone_count"]) == 0,
                    timeout=8.0,
                    desc="d2 tombstone GC unblocked with idle d1",
                )
    print("  PASS test_fullsync_inherits_idle_foreign_origin_no_aof")


def test_fullsync_fsync_always_promotes_after_rewrite() -> None:
    """Fresh appendfsync=always node promotes merged durability only after async AOF rewrite."""
    with tempfile.TemporaryDirectory(prefix="aa-fsync-merge-") as td:
        d3_dir = Path(td) / "d3"
        d3_dir.mkdir()
        with ValkeyNode(deployment_id=1) as d1, ValkeyNode(deployment_id=2) as d2:
            s1, s2 = d1.fetch_shard_id(), d2.fetch_shard_id()
            _add_bidir(d1, s1, d2, s2)
            with d1.client() as c1, d2.client() as c2:
                wait_until(
                    lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="d1-d2 ONLINE",
                )
                for i in range(10):
                    c1.cmd("SET", f"fsb:k{i}", f"v{i}")
                wait_until(lambda: c2.cmd_str("GET", "fsb:k9") == "v9", timeout=6.0, desc="d2 caught up")
                d1_off = parse_v_repl2(c2.aa_info()["v_repl2"])[s1][3]
                c2.cmd("SET", "fsb:tomb", "1")
                c2.cmd("DEL", "fsb:tomb")

            with ValkeyNode(
                data_dir=d3_dir,
                deployment_id=3,
                extra_args=["--appendonly", "yes", "--appendfsync", "always"],
            ) as d3:
                s3 = d3.fetch_shard_id()
                with d3.client() as c3:
                    assert c3.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "yes") == "OK"
                _add_bidir(d2, s2, d3, s3)
                with d3.client() as c3, d2.client() as c2:
                    wait_until(
                        lambda: s1 in parse_v_repl2(c3.aa_info()["v_repl2"])
                        and parse_v_repl2(c3.aa_info()["v_repl2"])[s1][3] == d1_off,
                        timeout=10.0,
                        desc="d3 merged u1 offset while fsync-held",
                    )
                    # While aa-sim-fsync-hold is active, durable_offset MUST stay 0 even post-rewrite.
                    time.sleep(0.5)
                    assert parse_v_repl2(c3.aa_info()["v_repl2"])[s1][4] == 0
                    assert c3.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "no") == "OK"
                    wait_until(
                        lambda: parse_v_repl2(c3.aa_info()["v_repl2"])[s1][4] == d1_off,
                        timeout=12.0,
                        desc="d3 promoted u1 durable_offset post-rewrite after hold clear",
                    )
                    wait_until(
                        lambda: int(c2.aa_info()["tombstone_count"]) == 0,
                        timeout=10.0,
                        desc="d2 tombstone GC unblocked by fsync-always d3",
                    )
    print("  PASS test_fullsync_fsync_always_promotes_after_rewrite")


def test_cluster_filtered_fullsync_slot_coverage() -> None:
    """Cluster FULLSYNC_AA SLOTS adopts foreign v_repl offsets only when bmp covers self slots."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2a,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2b,
    ):
        with s1.client() as c1, s2a.client() as c2a, s2b.client() as c2b:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            c2a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c2b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c2a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
            wait_cluster_ok(c1, timeout=10.0)
            wait_cluster_ok(c2a, timeout=10.0)
            wait_cluster_ok(c2b, timeout=10.0)

        id1, id2a = s1.fetch_shard_id(), s2a.fetch_shard_id()
        with s1.client() as c1, s2a.client() as c2a:
            c1.cmd("SET", "cov:a", "1")
            assert c2a.cmd("AA", "PEER", "ADD", "127.0.0.1", s1.port, id1) == "OK"
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", s2a.port, id2a) == "OK"
            wait_until(
                lambda: id1 in parse_v_repl2(c2a.aa_info()["v_repl2"])
                and parse_v_repl2(c2a.aa_info()["v_repl2"])[id1][3] > 0,
                timeout=10.0,
                desc="s2a adopted s1 offset from slot-filtered FULLSYNC_AA",
            )
    print("  PASS test_cluster_filtered_fullsync_slot_coverage")


def test_corrupt_crc64_fullsync_discards_vrepl() -> None:
    """Corrupt-CRC64 FULLSYNC_AA discards staged v_repl offsets and never promotes durable_offset."""
    import socket
    import threading
    from aa_testlib import alloc_free_port, encode_resp, make_test_uuid, read_resp_command_from_sock

    with ValkeyNode(deployment_id=1) as d1, ValkeyNode(deployment_id=2) as d2:
        s1, s2 = d1.fetch_shard_id(), d2.fetch_shard_id()
        _add_bidir(d1, s1, d2, s2)
        with d1.client() as c1, d2.client() as c2:
            wait_until(lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                       timeout=8.0, desc="d1-d2 ONLINE")
            for i in range(5):
                c1.cmd("SET", f"crc:k{i}", f"v{i}")
            wait_until(lambda: c2.cmd_str("GET", "crc:k4") == "v4", timeout=6.0, desc="d2 caught up")
            # Capture real RDB 236 v4 payload via FULLSYNC_AA from d2.
            u3 = make_test_uuid(3)
            with d2.client() as cap:
                assert cap.cmd("REPLCONF", "aa-proto", "4", "aa-peer", u3, "deployment-id", "3") == "OK"
                cap.send_raw(encode_resp("FULLSYNC_AA", u3, "3" * 40, "0"))
                hdr_line = cap.read_line().decode("utf-8")
                assert hdr_line.startswith("+FULLRESYNC_AA "), hdr_line
                len_line = cap.read_line().decode("utf-8")
                assert len_line.startswith("$"), len_line
                rdb_len = int(len_line[1:])
                buf = bytearray(cap._buf)
                cap._buf.clear()
                while len(buf) < rdb_len:
                    chunk = cap.sock.recv(65536)
                    assert chunk, "EOF capturing FULLSYNC_AA"
                    buf.extend(chunk)
                rdb_bytes = bytes(buf[:rdb_len])
            # Corrupt final CRC64 byte.
            bad_rdb = rdb_bytes[:-1] + bytes([rdb_bytes[-1] ^ 0xFF])
            hdr_parts = hdr_line.split()
            srv_replid, srv_ep, srv_off = hdr_parts[1], hdr_parts[2], hdr_parts[3]

            # Serve bad_rdb to fresh appendfsync=always d3.
            port = alloc_free_port()
            stop = threading.Event()
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", port))
            srv_sock.listen(4)
            srv_sock.settimeout(0.2)

            def serve() -> None:
                while not stop.is_set():
                    try:
                        conn, _ = srv_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        conn.settimeout(2.0)
                        rbuf = bytearray()
                        while not stop.is_set():
                            args = read_resp_command_from_sock(conn, rbuf)
                            if not args:
                                break
                            cmd = args[0].upper()
                            if cmd == b"PING":
                                conn.sendall(b"+PONG\r\n")
                            elif cmd == b"REPLCONF":
                                if len(args) >= 2 and args[1].lower() == b"aa-caps":
                                    conn.sendall(b"+OK 3\r\n")
                                else:
                                    conn.sendall(b"+OK\r\n")
                            elif cmd in (b"PSYNC_AA", b"FULLSYNC_AA"):
                                conn.sendall(f"+FULLRESYNC_AA {srv_replid} {srv_ep} {srv_off}\r\n".encode())
                                conn.sendall(f"${len(bad_rdb)}\r\n".encode() + bad_rdb)
                                time.sleep(0.5)
                                break
                    except OSError:
                        pass
                    finally:
                        conn.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                with tempfile.TemporaryDirectory(prefix="aa-bad-crc-") as td:
                    with ValkeyNode(
                        data_dir=Path(td),
                        deployment_id=3,
                        shard_uuid=u3,
                        extra_args=["--appendonly", "yes", "--appendfsync", "always"],
                    ) as d3:
                        with d3.client() as c3:
                            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", port, s2) == "OK"
                            wait_until(
                                lambda: any("rdb-load-failed" in s for s in c3.cmd_str("AA", "PEER", "LIST")),
                                timeout=8.0,
                                desc="d3 rejected corrupt-CRC64 FULLSYNC_AA",
                            )
                            time.sleep(0.4)
                            vr3 = parse_v_repl2(c3.aa_info()["v_repl2"])
                            assert s1 not in vr3, f"corrupt RDB leaked foreign v_repl: {vr3}"
                            assert s2 not in vr3, f"corrupt RDB leaked sender v_repl: {vr3}"
            finally:
                stop.set()
                srv_sock.close()
                th.join(timeout=2.0)
    print("  PASS test_corrupt_crc64_fullsync_discards_vrepl")


def main() -> int:
    test_fullsync_inherits_idle_foreign_origin_no_aof()
    test_fullsync_fsync_always_promotes_after_rewrite()
    test_cluster_filtered_fullsync_slot_coverage()
    test_corrupt_crc64_fullsync_discards_vrepl()
    print("PASS test_fullsync_lineage_fidelity (4/4)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

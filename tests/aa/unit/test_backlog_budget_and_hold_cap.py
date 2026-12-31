#!/usr/bin/env python3
"""Live-server tests for hard backlog budget enforcement and durable hold-cap gating."""

from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_OP_LWW_BLIND,
    MockAAPeerServer,
    RespError,
    ValkeyNode,
    WirePeerServer,
    encode_resp,
    hlc_pack,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    read_resp_command_from_sock,
    wait_until,
)


def case_backlog_hard_budget() -> None:
    node = ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--aa-origin-backlog-size", "1024",
            "--aa-max-total-backlog-bytes", "1024",
        ],
    )
    try:
        node.start()
        with MockAAPeerServer(make_test_uuid(2), peer_deployment_id=2, peer_replid="a" * 40) as mock:
            mock.attach(node)
            with node.client() as c:
                now_hlc = hlc_pack(int(time.time() * 1000), 1)
                batch = bytearray()
                for i in range(1, 65):
                    sid = make_test_uuid(100 + i)
                    hdr = pack_aaframe_hdr_v4(
                        AA_OP_LWW_BLIND,
                        deployment_id=2 if i == 1 else (i % 60) + 2,
                        dbid=0,
                        flags=0,
                        hlc=now_hlc + i,
                        shard_id=sid,
                        origin_offset=0,
                        origin_replid="a" * 40,
                    )
                    batch.extend(encode_resp("AAFRAME", hdr, "SET", f"bg:{i}", "v"))
                mock.send_raw(bytes(batch))
                wait_until(lambda: c.cmd_str("GET", "bg:64") == "v", timeout=5.0, desc="bg:64 applied")
                info = c.aa_info()
                total = int(info["aa_backlog_total_bytes"])
                exhausted = int(info["aa_backlog_budget_exhausted_total"])
                assert total <= 1024, f"expected total <= 1024, got {total}"
                assert exhausted > 0, f"expected exhaustion counter > 0, got {exhausted}"
        print("  PASS backlog_hard_budget")
    finally:
        node.stop()


def case_hold_cap_ttl_multi_and_icr_peer() -> None:
    sender_sid = make_test_uuid(2)
    sender_replid = "b" * 40
    send_gate = threading.Event()
    sent_done = threading.Event()

    connect_times: list[float] = []

    def peer_handler(conn: socket.socket, _idx: int) -> None:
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
                    connect_times.append(time.monotonic())
                    conn.sendall(
                        f"+CONTINUE_AA {sender_sid} {sender_replid} 1 1 "
                        f"{sender_sid}:{sender_replid}:1:0\r\n".encode()
                    )
                    if send_gate.wait(timeout=5.0):
                        now_hlc = hlc_pack(int(time.time() * 1000) + 50, 1)
                        val = b"X" * 10000
                        off = 0
                        batch = bytearray()
                        for i in range(1, 6):
                            hdr = pack_aaframe_hdr_v4(
                                AA_OP_LWW_BLIND,
                                deployment_id=2,
                                dbid=0,
                                flags=0,
                                hlc=now_hlc + i,
                                shard_id=sender_sid,
                                origin_offset=off + 1,
                                origin_replid=sender_replid,
                            )
                            batch.extend(encode_resp("AAFRAME", hdr, "SET", f"icr:big:{i}", val))
                            off += 1
                        conn.sendall(bytes(batch))
                        sent_done.set()
                    time.sleep(2.0)
                    return
                else:
                    conn.sendall(b"+OK\r\n")
        except OSError:
            return

    node = ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--appendonly", "yes",
            "--appendfsync", "everysec",
            "--aa-max-outbound-hold-bytes", "4096",
            "--aa-ttl-inline-value-bytes", "10240",
        ],
    )
    with WirePeerServer(peer_handler) as peer:
        try:
            node.start()
            with node.client() as c:
                # 1. Seed large key while fsync hold is off.
                big_val = "V" * 9500
                assert c.cmd("SET", "holdcap:big", big_val, "EX", "10") == "OK"
                assert c.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "yes") == "OK"

                # 2. Single TTL-extend EXPIRE must be rejected before mutation.
                try:
                    c.cmd("EXPIRE", "holdcap:big", "300")
                    raise AssertionError("Expected hold-cap error on TTL-extend EXPIRE")
                except RespError as exc:
                    assert "hold cap" in str(exc).lower(), str(exc)
                assert int(c.aa_info()["outbound_hold_bytes"]) <= 4096

                # 3. MULTI/EXEC pending-key TTL-extend must be rejected before mutation.
                multi_val = "M" * 2500
                assert c.cmd("MULTI") == "OK"
                assert c.cmd("SET", "holdcap:m", multi_val) == "QUEUED"
                assert c.cmd("EXPIRE", "holdcap:m", "10") == "QUEUED"
                assert c.cmd("EXPIRE", "holdcap:m", "300") == "QUEUED"
                try:
                    c.cmd("EXEC")
                    raise AssertionError("Expected hold-cap error on MULTI/EXEC TTL-extend")
                except RespError as exc:
                    assert "hold cap" in str(exc).lower(), str(exc)
                assert c.cmd("GET", "holdcap:m") is None
                assert int(c.aa_info()["outbound_hold_bytes"]) <= 4096

                # Oversized single SET inside MULTI is rejected immediately at queue time.
                assert c.cmd("MULTI") == "OK"
                try:
                    c.cmd("SET", "holdcap:huge", big_val)
                    raise AssertionError("Expected immediate hold-cap error on oversized SET in MULTI")
                except RespError as exc:
                    assert "hold cap" in str(exc).lower(), str(exc)
                assert c.cmd("DISCARD") == "OK"

                # 4. Pipelined oversized icr_peer AAFRAMEs must be rejected pre-mutation without force_fullsync.
                assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(peer.port), sender_sid) == "OK"
                wait_until(
                    lambda: "state=9 " in "\n".join(c.cmd_str("AA", "PEER", "LIST")),
                    timeout=5.0,
                    desc="peer ONLINE before oversized burst",
                )
                send_gate.set()
                assert sent_done.wait(timeout=5.0)
                wait_until(
                    lambda: len(connect_times) >= 3
                    and int(c.aa_info()["aa_hold_cap_reject_total"]) >= 3,
                    timeout=8.0,
                    desc="oversized icr_peer frames rejected with backoff",
                )
                gap = connect_times[2] - connect_times[1]
                assert gap >= 0.45, f"expected oversized-frame backoff >= 0.45s, got {gap:.3f}s"
                info = c.aa_info()
                assert int(info["outbound_hold_bytes"]) <= 4096, info["outbound_hold_bytes"]
                assert int(info["aa_hold_cap_overshoot_total"]) == 0, info["aa_hold_cap_overshoot_total"]
                assert c.cmd("GET", "icr:big:1") is None
                assert info["force_fullsync_peers"] == "-"

                # 5. Releasing hold drains cleanly and accepts new writes (no deadlock).
                assert c.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "no") == "OK"
                assert c.cmd("SET", "holdcap:small", "ok") == "OK"
                wait_until(
                    lambda: int(c.aa_info()["outbound_hold_bytes"]) == 0,
                    timeout=4.0,
                    desc="hold queue drained after releasing fsync hold",
                )
            print("  PASS hold_cap_ttl_multi_and_icr_peer")
        finally:
            node.stop()


def main() -> int:
    case_backlog_hard_budget()
    case_hold_cap_ttl_multi_and_icr_peer()
    print("PASS test_backlog_budget_and_hold_cap (2/2 cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

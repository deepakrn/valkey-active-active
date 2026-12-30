#!/usr/bin/env python3
"""Tests for same-deployment SPLIT_RECONCILED sibling delivery and un-prestamped triangle relay."""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    AA_OP_LWW_BLIND,
    ValkeyNode,
    alloc_free_port,
    encode_resp,
    hlc_pack,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    wait_until,
)


def _test_sibling_split_reconciled(dep: int) -> None:
    """S1a delivers self- & foreign-authored SPLIT_RECONCILED to S1b without bouncing via D2."""
    with ValkeyNode(deployment_id=dep) as s1a, ValkeyNode(deployment_id=dep) as s1b, ValkeyNode(deployment_id=2) as d2:
        id_a, id_b, id_2 = s1a.fetch_shard_id(), s1b.fetch_shard_id(), d2.fetch_shard_id()
        with s1a.client() as ca, s1b.client() as cb, d2.client() as c2:
            # S1b pulls from S1a and D2; D2 pulls from S1a (S1a-D2-S1b triangle).
            assert cb.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, id_a) == "OK"
            assert cb.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, id_2) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, id_a) == "OK"
            wait_until(lambda: any("state=9 " in s for s in cb.cmd_str("AA", "PEER", "LIST")),
                       timeout=8.0, desc=f"s1b online dep={dep}")
            wait_until(lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                       timeout=8.0, desc=f"d2 online dep={dep}")

        ra = s1a.client().aa_info()["aa_origin_replid"]
        d2_repl = d2.client().aa_info()["aa_origin_replid"]
        now_ms = int(time.time() * 1000)
        # Inject an orphan frame authored by S1a (unknown run) so S1a reconciles and emits SPLIT_RECONCILED.
        p, _ = open_authenticated_aa_peer(s1a, id_2, 2, replid=d2_repl, epoch=0)
        try:
            # First establish d2's known run in S1a's v_repl so a mismatched run triggers foreign orphan handling.
            k_seed = f"sr:seed_{dep}"
            hdr_seed = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms, 0),
                id_2, seen_mask=0, failover_epoch=0, origin_offset=1, origin_replid=d2_repl,
            )
            p.send_raw(encode_resp(b"AAFRAME", hdr_seed, b"SET", k_seed.encode(), b"seed"))
            wait_until(lambda: s1a.client().cmd_str("GET", k_seed) == "seed",
                       timeout=5.0, desc=f"s1a seeded d2 v_repl dep={dep}")

            k_self = f"sr:self_{dep}"
            hdr = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, dep, 0, 0, hlc_pack(now_ms, 1),
                id_a, seen_mask=0, failover_epoch=0, origin_offset=999, origin_replid="f" * 40,
            )
            p.send_raw(encode_resp(b"AAFRAME", hdr, b"SET", k_self.encode(), b"reconciled_self"))
            wait_until(lambda: s1b.client().cmd_str("GET", k_self) == "reconciled_self",
                       timeout=6.0, desc=f"s1b received self SPLIT_RECONCILED dep={dep}")

            # Also verify foreign-authored orphan (author=dep 2, shard_id=id_2, unknown replid)
            # triggers SPLIT_RECONCILED emission from S1a to S1b (preserving dep=2).
            k_for = f"sr:for_{dep}"
            hdr2 = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms, 2),
                id_2, seen_mask=0, failover_epoch=0, origin_offset=1000, origin_replid="e" * 40,
            )
            p.send_raw(encode_resp(b"AAFRAME", hdr2, b"SET", k_for.encode(), b"reconciled_foreign"))
            wait_until(lambda: s1b.client().cmd_str("GET", k_for) == "reconciled_foreign",
                       timeout=6.0, desc=f"s1b received foreign SPLIT_RECONCILED dep={dep}")
        finally:
            p.close()

        # Verify S1a, S1b, and D2 settle with zero bounce loop (frames_recv_total stops growing).
        time.sleep(0.2)
        recv_a0 = int(s1a.client().aa_info()["frames_recv_total"])
        recv_b0 = int(s1b.client().aa_info()["frames_recv_total"])
        recv_20 = int(d2.client().aa_info()["frames_recv_total"])
        time.sleep(0.4)
        assert int(s1a.client().aa_info()["frames_recv_total"]) == recv_a0, "unexpected bounce on S1a"
        assert int(s1b.client().aa_info()["frames_recv_total"]) == recv_b0, "unexpected bounce on S1b"
        assert int(d2.client().aa_info()["frames_recv_total"]) == recv_20, "unexpected bounce on D2"
        assert s1a.client().cmd_str("GET", k_self) == "reconciled_self"
        assert s1b.client().cmd_str("GET", k_self) == "reconciled_self"
        assert d2.client().cmd_str("GET", k_self) == "reconciled_self"
        assert int(s1a.client().aa_info()["aa_overflow_drop_total"]) == 0
        assert ra != ""


def test_sibling_split_reconciled() -> None:
    _test_sibling_split_reconciled(1)
    _test_sibling_split_reconciled(65)
    print("  PASS test_sibling_split_reconciled (dep=1 and dep=65)")


def test_triangle_relay_bypasses_stalled_direct_link() -> None:
    """First frame entering a silent half-open D1->D3 link delivers immediately via D2."""
    with ValkeyNode(deployment_id=1) as d1, ValkeyNode(deployment_id=2) as d2, ValkeyNode(deployment_id=3) as d3:
        s1, s2, s3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()

        # User-space TCP proxy for D3 pulling from D1 that can pause server->client traffic silently.
        proxy_port = alloc_free_port()
        pause_ev = threading.Event()
        stop_ev = threading.Event()
        paused_buf = bytearray()
        buf_lock = threading.Lock()
        ps = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ps.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ps.bind(("127.0.0.1", proxy_port))
        ps.listen(4)
        ps.settimeout(0.2)

        def proxy_loop() -> None:
            while not stop_ev.is_set():
                try:
                    cli, _ = ps.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    up = socket.create_connection(("127.0.0.1", d1.port), timeout=3.0)
                except OSError:
                    cli.close()
                    continue

                def c2u() -> None:
                    try:
                        while not stop_ev.is_set():
                            data = cli.recv(4096)
                            if not data:
                                break
                            up.sendall(data)
                    except OSError:
                        pass

                def u2c() -> None:
                    try:
                        while not stop_ev.is_set():
                            data = up.recv(4096)
                            if not data:
                                break
                            if pause_ev.is_set():
                                with buf_lock:
                                    paused_buf.extend(data)
                            else:
                                cli.sendall(data)
                    except OSError:
                        pass

                def flusher() -> None:
                    while not stop_ev.is_set():
                        if not pause_ev.is_set():
                            with buf_lock:
                                if paused_buf:
                                    chunk = bytes(paused_buf)
                                    paused_buf.clear()
                                else:
                                    chunk = b""
                            if chunk:
                                try:
                                    cli.sendall(chunk)
                                except OSError:
                                    break
                        time.sleep(0.05)

                t1 = threading.Thread(target=c2u, daemon=True)
                t2 = threading.Thread(target=u2c, daemon=True)
                t3 = threading.Thread(target=flusher, daemon=True)
                t1.start()
                t2.start()
                t3.start()
                while not stop_ev.is_set() and t1.is_alive() and t2.is_alive():
                    time.sleep(0.05)
                cli.close()
                up.close()

        th = threading.Thread(target=proxy_loop, daemon=True)
        th.start()
        try:
            with d1.client() as c1, d2.client() as c2, d3.client() as c3:
                # Full mesh: D2 pulls D1, D3 pulls D1 (via proxy) AND D2.
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, s1) == "OK"
                assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", proxy_port, s1) == "OK"
                assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, s2) == "OK"
                wait_until(
                    lambda: len(c3.cmd_str("AA", "PEER", "LIST")) == 2
                    and all("state=9 " in p for p in c3.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="d3 online to d1 and d2",
                )
                # Silently stall D1->D3 while link stays state=9.
                pause_ev.set()
                c1.cmd("SET", "relay:first", "via_d2")
                wait_until(lambda: c3.cmd_str("GET", "relay:first") == "via_d2",
                           timeout=5.0, desc="first stalled frame delivered via D2")
                # Unpause so the delayed duplicate arrives; D3 must stay healthy and drop it cleanly.
                pause_ev.clear()
                time.sleep(0.3)
                assert c3.cmd_str("GET", "relay:first") == "via_d2"
                peers = c3.cmd_str("AA", "PEER", "LIST")
                assert len(peers) == 2 and all("state=9 " in p for p in peers), peers
        finally:
            stop_ev.set()
            ps.close()
            th.join(timeout=2.0)
    print("  PASS test_triangle_relay_bypasses_stalled_direct_link")


def main() -> int:
    test_sibling_split_reconciled()
    test_triangle_relay_bypasses_stalled_direct_link()
    print("PASS test_sibling_split_reconciled_and_relay (2/2 suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

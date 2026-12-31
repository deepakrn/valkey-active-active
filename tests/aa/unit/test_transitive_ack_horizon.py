#!/usr/bin/env python3
"""E2E tests for transitive multi-hop aa-ack forwarding, idle ticks, rings, and overflow."""

from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    RespError,
    ValkeyNode,
    alloc_free_port,
    encode_aa_ack_v2,
    fmt_ack_v2_entry,
    make_test_uuid,
    open_authenticated_aa_peer,
    parse_v_repl2,
    wait_until,
)


class DroppingTcpProxy:
    """Bidirectional TCP proxy that can pause forwarding in one direction."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.listen_port = alloc_free_port()
        self.drop_server_to_client = False
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self.listen_port))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _pipe(self, src: socket.socket, dst: socket.socket, is_s2c: bool) -> None:
        held = bytearray()
        try:
            src.settimeout(0.1)
            while not self._stop.is_set():
                if is_s2c and not self.drop_server_to_client and held:
                    dst.sendall(held)
                    held.clear()
                try:
                    data = src.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                if is_s2c and self.drop_server_to_client:
                    held.extend(data)
                else:
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                src.close()
            except OSError:
                pass
            try:
                dst.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                cli, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                srv = socket.create_connection(("127.0.0.1", self.target_port), timeout=2.0)
            except OSError:
                cli.close()
                continue
            threading.Thread(target=self._pipe, args=(cli, srv, False), daemon=True).start()
            threading.Thread(target=self._pipe, args=(srv, cli, True), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def _add_bidir(a: ValkeyNode, sa: str, b: ValkeyNode, sb: str) -> None:
    with a.client() as ca, b.client() as cb:
        assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", b.port, sb) == "OK"
        assert cb.cmd("AA", "PEER", "ADD", "127.0.0.1", a.port, sa) == "OK"


def test_multihop_tombstone_hold_and_release() -> None:
    """3-node chain holds tombstones while downstream hop stalls, then purges once caught up."""
    with (
        ValkeyNode(deployment_id=1) as d1,
        ValkeyNode(deployment_id=2) as d2,
        ValkeyNode(deployment_id=3) as d3,
    ):
        s1, s2, s3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
        proxy = DroppingTcpProxy(d2.port)
        try:
            _add_bidir(d1, s1, d2, s2)
            with d2.client() as c2, d3.client() as c3:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, s3) == "OK"
                assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", proxy.listen_port, s2) == "OK"
                wait_until(
                    lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST"))
                    and any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="chain links ONLINE",
                )
            with d1.client() as c1, d3.client() as c3:
                c1.cmd("SET", "mh:k", "live_val")
                wait_until(lambda: c3.cmd_str("GET", "mh:k") == "live_val", timeout=6.0, desc="mh:k replicated")
                proxy.drop_server_to_client = True
                c1.cmd("DEL", "mh:k")
                c3.cmd("SET", "mh:d3_beat", "1")
                time.sleep(2.4)
                assert int(c1.aa_info()["tombstone_count"]) == 1
                assert c3.cmd_str("GET", "mh:k") == "live_val"

                proxy.drop_server_to_client = False
                wait_until(
                    lambda: c3.cmd("GET", "mh:k") is None and int(c1.aa_info()["tombstone_count"]) == 0,
                    timeout=10.0,
                    desc="tombstone delivered and purged",
                )
        finally:
            proxy.close()
    print("  PASS test_multihop_tombstone_hold_and_release")


def test_four_node_line_idle_origin() -> None:
    """4-node line propagates idle D4 ticks across two relay hops to unblock GC."""
    with (
        ValkeyNode(deployment_id=1) as d1,
        ValkeyNode(deployment_id=2) as d2,
        ValkeyNode(deployment_id=3) as d3,
        ValkeyNode(deployment_id=4) as d4,
    ):
        s1, s2, s3, s4 = (d.fetch_shard_id() for d in (d1, d2, d3, d4))
        _add_bidir(d1, s1, d2, s2)
        _add_bidir(d2, s2, d3, s3)
        _add_bidir(d3, s3, d4, s4)
        for node, expected in ((d1, 1), (d2, 2), (d3, 2), (d4, 1)):
            with node.client() as c:
                wait_until(
                    lambda c=c, expected=expected: sum(1 for s in c.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == expected,
                    timeout=8.0,
                    desc=f"line links ONLINE on dep {node.deployment_id}",
                )
        with d4.client() as c4, d1.client() as c1:
            c4.cmd("SET", "line:d4", "v")
            wait_until(lambda: c1.cmd_str("GET", "line:d4") == "v", timeout=8.0, desc="line:d4 reached d1")
            c1.cmd("SET", "line:t", "1")
            c1.cmd("DEL", "line:t")
        for node in (d1, d2, d3, d4):
            with node.client() as c:
                wait_until(
                    lambda c=c: int(c.aa_info()["stable_horizon_hlc"]) > 0
                    and int(c.aa_info()["tombstone_count"]) == 0,
                    timeout=12.0,
                    desc=f"floor advanced and tombstones purged on dep {node.deployment_id}",
                )
    print("  PASS test_four_node_line_idle_origin")


def test_unidirectional_ring_liveness_and_eject() -> None:
    """3-node unidirectional ring stays live via fwd, then ejects a killed node."""
    with (
        ValkeyNode(deployment_id=1, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d1,
        ValkeyNode(deployment_id=2, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d2,
        ValkeyNode(deployment_id=3, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d3,
    ):
        s1, s2, s3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
        with d1.client() as c1, d2.client() as c2, d3.client() as c3:
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, s1) == "OK"
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, s2) == "OK"
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, s3) == "OK"
            for cli in (c1, c2, c3):
                wait_until(
                    lambda cli=cli: any("state=9 " in s for s in cli.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="ring link ONLINE",
                )
            c1.cmd("SET", "ring:k", "1")
            c1.cmd("DEL", "ring:k")
            time.sleep(2.8)
            for cli in (c1, c2, c3):
                info = cli.aa_info()
                assert int(info["stable_horizon_hlc"]) > 0, f"ring floor stalled: {info}"
                assert int(info["tombstone_count"]) == 0, f"ring tombstone stuck: {info}"
        d3.stop()
        with d2.client() as c2, d1.client() as c1:
            wait_until(
                lambda: any(s3 in s and "fenced=1" in s for s in c2.cmd_str("AA", "STREAM", "LIST")),
                timeout=8.0,
                desc="d2 ejected dead d3",
            )
            wait_until(
                lambda: any(s3 in s and "fenced=1" in s for s in c1.cmd_str("AA", "STREAM", "LIST")),
                timeout=10.0,
                desc="d1 ejected dead d3 after d2 dropped fwd",
            )
    print("  PASS test_unidirectional_ring_liveness_and_eject")


def test_obs_deps_and_overflow_wire_validation() -> None:
    """Validate obs-deps syntax rules and source-attributed fwd overflow fail-closed behavior."""
    with ValkeyNode(deployment_id=1) as d1:
        with d1.client() as c1:
            c1.cmd("SET", "ov:k", "v")
            c1.cmd("DEL", "ov:k")
            info = c1.aa_info()
            s1 = info["aa_shard_id"]
            r1 = info["aa_origin_replid"]
            ep1 = int(info["aa_failover_epoch"])
            hlc1 = int(info["last_hlc"])
            off1 = parse_v_repl2(info["v_repl2"])[s1][3]
        s2, s3 = make_test_uuid(2), make_test_uuid(3)
        r2, r3 = "2" * 40, "3" * 40
        p2, _ = open_authenticated_aa_peer(d1, s2, peer_deployment_id=2, replid=r2)
        p3, _ = open_authenticated_aa_peer(d1, s3, peer_deployment_id=3, replid=r3)
        try:
            v_str = ",".join([
                fmt_ack_v2_entry(s1, ep1, r1, off1, hlc1 + 10000),
                fmt_ack_v2_entry(s2, 0, r2, 0, hlc1 + 10000),
                fmt_ack_v2_entry(s3, 0, r3, 0, hlc1 + 10000),
            ])
            p2.send_raw(encode_aa_ack_v2(s2, hlc1 + 10000, v_str, r2, 0, obs_deps=f"{s3}=3"))
            p3.send_raw(encode_aa_ack_v2(s3, hlc1 + 10000, v_str, r3, 0))
            with d1.client() as c1:
                wait_until(lambda: int(c1.aa_info()["stable_horizon_hlc"]) > 0, timeout=4.0, desc="horizon active")
                # Overflow from p2 fails closed even with prior higher acked entry.
                p2.send_raw(encode_aa_ack_v2(s2, hlc1 + 10000, v_str, r2, 0, fwd=f"overflow:{s2}|1"))
                wait_until(lambda: int(c1.aa_info()["stable_horizon_hlc"]) == 0, timeout=4.0, desc="overflow fail-closed")
                assert int(c1.aa_info()["tombstone_count"]) == 1
                # Recovery clears overflow and restores horizon.
                p2.send_raw(encode_aa_ack_v2(s2, hlc1 + 10000, v_str, r2, 0, fwd="none"))
                wait_until(lambda: int(c1.aa_info()["stable_horizon_hlc"]) > 0, timeout=4.0, desc="overflow cleared")
                # Received hops=16 (next hop 17 > cap) fails closed live; hops=15 recovers.
                s4, r4 = make_test_uuid(4), "4" * 40
                t4 = f"{int(r4[:16], 16):016x}"
                p2.send_raw(encode_aa_ack_v2(s2, hlc1 + 10000, v_str, r2, 0, fwd=f"{s4}|{s4}:0:{t4}=0@{hlc1 + 10000}|16"))
                wait_until(lambda: int(c1.aa_info()["stable_horizon_hlc"]) == 0, timeout=4.0, desc="hops=16 fail-closed")
                p2.send_raw(encode_aa_ack_v2(s2, hlc1 + 10000, v_str, r2, 0, fwd=f"{s4}|{s4}:0:{t4}=0@{hlc1 + 10000}|15"))
                wait_until(lambda: int(c1.aa_info()["stable_horizon_hlc"]) > 0, timeout=4.0, desc="hops=15 recovered")
                # Reject malformed/duplicate obs-deps without crashing or advancing horizon.
                p2.send_raw(encode_aa_ack_v2(s2, hlc1 + 20000, v_str, r2, 0, obs_deps=f"{s3}=0"))
                p2.send_raw(encode_aa_ack_v2(s2, hlc1 + 20000, v_str, r2, 0, obs_deps=f"{s3}=3,{s3}=3"))
                # Reject obs-deps without ack-ver 2 on a direct non-peer check (syntax error).
                try:
                    c1.cmd("REPLCONF", "aa-ack", s2, "1", "none", "obs-deps", f"{s3}=3")
                    raise AssertionError("expected error")
                except RespError:
                    pass
        finally:
            p2.close()
            p3.close()
    print("  PASS test_obs_deps_and_overflow_wire_validation")


def test_idle_origin_same_epoch_restart_no_conflict() -> None:
    """Idle origin restarting at epoch=0 with a new replid does not latch permanent conflict."""
    with (
        ValkeyNode(deployment_id=1) as d1,
        ValkeyNode(deployment_id=2) as d2,
        ValkeyNode(deployment_id=3) as d3,
        ValkeyNode(deployment_id=4) as d4,
    ):
        s1, s2, s3, s4 = (d.fetch_shard_id() for d in (d1, d2, d3, d4))
        _add_bidir(d1, s1, d2, s2)
        _add_bidir(d2, s2, d3, s3)
        _add_bidir(d3, s3, d4, s4)
        with d1.client() as c1, d4.client() as c4:
            r4_old = c4.aa_info()["aa_origin_replid"]
            wait_until(lambda: int(c1.aa_info()["stable_horizon_hlc"]) > 0, timeout=10.0, desc="initial floor > 0")
        d4.stop()
        with ValkeyNode(deployment_id=4, shard_uuid=s4) as d4_new:
            with d3.client() as c3, d4_new.client() as c4:
                assert c4.aa_info()["aa_origin_replid"] != r4_old
                c3.cmd("AA", "PEER", "DEL", "127.0.0.1", d4.port)
                c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d4_new.port, s4)
                c4.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, s3)
            time.sleep(2.2)
            for node in (d1, d2, d3, d4_new):
                with node.client() as c:
                    wait_until(
                        lambda c=c: int(c.aa_info()["stable_horizon_hlc"]) > 0,
                        timeout=12.0,
                        desc=f"post-restart floor > 0 on dep {node.deployment_id}",
                    )
    print("  PASS test_idle_origin_same_epoch_restart_no_conflict")


def test_triangle_hop_cap_recovery_no_livelock() -> None:
    """Triangle D1-D2-D3 with p4->D2 lowering hops 15->14 settles cleanly without overflow oscillation."""
    with (
        ValkeyNode(deployment_id=1) as d1,
        ValkeyNode(deployment_id=2) as d2,
        ValkeyNode(deployment_id=3) as d3,
    ):
        s1, s2, s3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
        _add_bidir(d1, s1, d2, s2)
        _add_bidir(d2, s2, d3, s3)
        _add_bidir(d1, s1, d3, s3)
        for node in (d1, d2, d3):
            with node.client() as c:
                wait_until(
                    lambda c=c: sum(1 for s in c.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == 2,
                    timeout=8.0,
                    desc=f"triangle ONLINE on dep {node.deployment_id}",
                )
        s4, r4 = make_test_uuid(4), "4" * 40
        s5, r5 = make_test_uuid(5), "5" * 40
        p4, _ = open_authenticated_aa_peer(d2, s4, peer_deployment_id=4, replid=r4)
        try:
            with d1.client() as c1, d2.client() as c2, d3.client() as c3:
                i1, i2, i3 = c1.aa_info(), c2.aa_info(), c3.aa_info()
                r1, ep1 = i1["aa_origin_replid"], int(i1["aa_failover_epoch"])
                r2, ep2 = i2["aa_origin_replid"], int(i2["aa_failover_epoch"])
                r3, ep3 = i3["aa_origin_replid"], int(i3["aa_failover_epoch"])
                hlc = max(int(i1["last_hlc"]), int(i2["last_hlc"]), int(i3["last_hlc"])) + 10000

            def send_p4(cur_hlc: int, hops: int) -> None:
                v_str = ",".join([
                    fmt_ack_v2_entry(s1, ep1, r1, 0, cur_hlc),
                    fmt_ack_v2_entry(s2, ep2, r2, 0, cur_hlc),
                    fmt_ack_v2_entry(s3, ep3, r3, 0, cur_hlc),
                    fmt_ack_v2_entry(s4, 0, r4, 0, cur_hlc),
                ])
                fwd = f"{s5}|{fmt_ack_v2_entry(s5, 0, r5, 0, cur_hlc)}|{hops}"
                p4.send_raw(encode_aa_ack_v2(s4, cur_hlc, v_str, r4, 0, fwd=fwd))

            def origin_map(cli) -> dict[str, int]:
                raw = cli.aa_info().get("origin_stable_horizon", "")
                res: dict[str, int] = {}
                for part in raw.split(","):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        res[k] = int(v)
                return res

            send_p4(hlc, 15)
            for node in (d1, d3):
                with node.client() as c:
                    wait_until(lambda c=c: int(c.aa_info()["stable_horizon_hlc"]) == 0,
                               timeout=8.0, desc=f"h15 overflows dep {node.deployment_id}")
            # Lowering p4 to hops=14 must break overflow on all three nodes with no oscillation.
            # On D2 check s1/s2/s3 origins directly (raw peer s4 has local_v==NULL).
            send_p4(hlc + 10, 14)
            for node in (d1, d3):
                with node.client() as c:
                    wait_until(lambda c=c: int(c.aa_info()["stable_horizon_hlc"]) > 0,
                               timeout=10.0, desc=f"h14 settled dep {node.deployment_id}")
            with d2.client() as c2:
                wait_until(lambda: all(origin_map(c2).get(s, 0) > 0 for s in (s1, s2, s3)),
                           timeout=10.0, desc="h14 settled s1/s2/s3 on dep 2")
            deadline = time.monotonic() + 4.5
            step = 11
            while time.monotonic() < deadline:
                send_p4(hlc + step, 14)
                step += 1
                for node in (d1, d3):
                    with node.client() as c:
                        assert int(c.aa_info()["stable_horizon_hlc"]) > 0, f"dep {node.deployment_id} oscillated to 0"
                with d2.client() as c2:
                    om = origin_map(c2)
                    assert all(om.get(s, 0) > 0 for s in (s1, s2, s3)), f"dep 2 oscillated: {om}"
                time.sleep(0.3)
        finally:
            p4.close()
    print("  PASS test_triangle_hop_cap_recovery_no_livelock")


def main() -> int:
    test_multihop_tombstone_hold_and_release()
    test_four_node_line_idle_origin()
    test_idle_origin_same_epoch_restart_no_conflict()
    test_unidirectional_ring_liveness_and_eject()
    test_obs_deps_and_overflow_wire_validation()
    test_triangle_hop_cap_recovery_no_livelock()
    print("PASS test_transitive_ack_horizon (6/6)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

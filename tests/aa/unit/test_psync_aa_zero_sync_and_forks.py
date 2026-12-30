#!/usr/bin/env python3
"""Tests for initial PSYNC_AA resume, all-zero replid handling, and forked sibling orphan replay."""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
    AA_OP_LWW_BLIND,
    MockAAPeerServer,
    ValkeyNode,
    alloc_free_port,
    deployment_mask_bit,
    encode_resp,
    hlc_pack,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    parse_v_repl2,
    read_resp_command_from_sock,
    unpack_aaframe_hdr_v4,
    wait_until,
)


def _send_lww_frame(
    sock_client,
    *,
    dep: int,
    sid: str,
    replid: str,
    epoch: int,
    offset: int,
    hlc: int,
    key: str,
    val: str,
    seen_mask: int = 0,
    extra_overflow: bytes | None = None,
) -> int:
    """Send one AAFRAME v4 SET frame and return its canonical end offset."""
    flags = AA_FLAG_HAS_DEPLOYMENT_OVERFLOW if extra_overflow is not None else 0
    hdr = pack_aaframe_hdr_v4(
        AA_OP_LWW_BLIND,
        dep,
        0,
        flags,
        hlc,
        sid,
        seen_mask=seen_mask,
        failover_epoch=epoch,
        origin_offset=offset,
        origin_replid=replid,
    )
    args = [b"AAFRAME", hdr]
    if extra_overflow is not None:
        args.append(extra_overflow)
    args += [b"SET", key.encode(), val.encode()]
    wire = encode_resp(*args)
    sock_client.send_raw(wire)
    return len(wire)


def _read_resp_frames(sock: socket.socket, initial: bytearray, timeout: float = 1.5) -> list[list[bytes]]:
    sock.settimeout(timeout)
    buf = bytearray(initial)
    frames: list[list[bytes]] = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            rem = max(0.05, deadline - time.time())
            sock.settimeout(rem)
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
        except socket.timeout:
            break
    # Parse complete RESP arrays in buf.
    pos = 0
    while pos < len(buf):
        if buf[pos:pos + 1] != b"*":
            break
        nl = buf.find(b"\r\n", pos)
        if nl == -1:
            break
        argc = int(buf[pos + 1:nl])
        cur = nl + 2
        items: list[bytes] = []
        ok = True
        for _ in range(argc):
            bnl = buf.find(b"\r\n", cur)
            if bnl == -1 or buf[cur:cur + 1] != b"$":
                ok = False
                break
            blen = int(buf[cur + 1:bnl])
            cur = bnl + 2
            if cur + blen + 2 > len(buf):
                ok = False
                break
            items.append(bytes(buf[cur:cur + blen]))
            cur += blen + 2
        if not ok:
            break
        frames.append(items)
        pos = cur
    return frames


def test_initial_psync_aa_resume_and_cold_question() -> None:
    """Fresh AA PEER ADD after hub sync resumes with +CONTINUE_AA (no extra FULLSYNC_AA)."""
    with ValkeyNode(deployment_id=1) as d1, ValkeyNode(deployment_id=2) as d2, ValkeyNode(deployment_id=3) as d3:
        s1, s2, s3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
        with d1.client() as c1, d2.client() as c2, d3.client() as c3:
            c1.cmd("SET", "bs0:init", "v1")
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, s1) == "OK"
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, s2) == "OK"
            wait_until(lambda: c2.cmd_str("GET", "bs0:init") == "v1", timeout=8.0, desc="d2 synced from d1")
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, s2) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, s3) == "OK"
            wait_until(lambda: c3.cmd_str("GET", "bs0:init") == "v1", timeout=8.0, desc="d3 synced via d2")

            # Add direct link d3 -> d1 for the first time while d3 already has valid v_repl[s1].
            d1_info = c1.aa_info()
            vr3 = parse_v_repl2(c3.aa_info()["v_repl2"])
            assert s1 in vr3 and vr3[s1][3] > 0, vr3
            # Observe raw PSYNC_AA request and +CONTINUE_AA reply on a recording proxy.
            proxy_port = alloc_free_port()
            seen_psync: list[list[bytes]] = []
            seen_replies: list[bytes] = []
            stop = threading.Event()
            ps = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ps.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ps.bind(("127.0.0.1", proxy_port))
            ps.listen(4)
            ps.settimeout(0.2)

            def proxy_fn() -> None:
                while not stop.is_set():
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
                        rbuf = bytearray()
                        try:
                            while not stop.is_set():
                                data = cli.recv(4096)
                                if not data:
                                    break
                                if b"PSYNC_AA" in data:
                                    seen_psync.append(data.split(b"\r\n"))
                                up.sendall(data)
                        except OSError:
                            pass
                    def u2c() -> None:
                        try:
                            while not stop.is_set():
                                data = up.recv(4096)
                                if not data:
                                    break
                                if b"+CONTINUE_AA" in data or b"+FULLRESYNC_AA" in data:
                                    seen_replies.append(data)
                                cli.sendall(data)
                        except OSError:
                            pass
                    t1 = threading.Thread(target=c2u, daemon=True)
                    t2 = threading.Thread(target=u2c, daemon=True)
                    t1.start()
                    t2.start()
                    while not stop.is_set() and t1.is_alive() and t2.is_alive():
                        time.sleep(0.05)
                    cli.close()
                    up.close()

            th = threading.Thread(target=proxy_fn, daemon=True)
            th.start()
            try:
                assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", proxy_port, s1) == "OK"
                wait_until(lambda: len(seen_psync) >= 1 and len(seen_replies) >= 1,
                           timeout=6.0, desc="d3 sent PSYNC_AA and received reply from d1")
                assert b"?" not in seen_psync[0], f"expected vector resume, got {seen_psync[0]!r}"
                assert b"+CONTINUE_AA " in seen_replies[0], f"expected +CONTINUE_AA, got {seen_replies[0]!r}"
                assert b"+FULLRESYNC_AA " not in seen_replies[0], f"unexpected fullsync: {seen_replies[0]!r}"
                wait_until(
                    lambda: any(s1 in p and "state=9 " in p for p in c3.cmd_str("AA", "PEER", "LIST")),
                    timeout=6.0,
                    desc="d3 ONLINE to d1 via proxy",
                )
                c1.cmd("SET", "bs0:post", "ok")
                wait_until(lambda: c3.cmd_str("GET", "bs0:post") == "ok", timeout=6.0, desc="d3 live frame")
                assert d1_info["aa_shard_id"] == s1
            finally:
                stop.set()
                ps.close()
                th.join(timeout=2.0)

    # Cold boot sends '?' when no valid non-zero v_repl entry exists.
    with ValkeyNode(deployment_id=1) as d1:
        s1 = d1.fetch_shard_id()
        seen_cold: list[bytes] = []
        port = alloc_free_port()
        stop = threading.Event()
        ss = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ss.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ss.bind(("127.0.0.1", port))
        ss.listen(4)
        ss.settimeout(0.2)

        def cold_srv() -> None:
            while not stop.is_set():
                try:
                    conn, _ = ss.accept()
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
                        op = args[0].upper()
                        if op == b"PING":
                            conn.sendall(b"+PONG\r\n")
                        elif op == b"REPLCONF":
                            if len(args) >= 2 and args[1].lower() == b"aa-caps":
                                conn.sendall(b"+OK 3\r\n")
                            else:
                                conn.sendall(b"+OK\r\n")
                        elif op == b"PSYNC_AA":
                            seen_cold.append(args[4])
                            break
                except (OSError, ConnectionError):
                    pass
                finally:
                    conn.close()

        th = threading.Thread(target=cold_srv, daemon=True)
        th.start()
        try:
            with d1.client() as c1:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", port, make_test_uuid(99)) == "OK"
                wait_until(lambda: len(seen_cold) >= 1, timeout=6.0, desc="cold PSYNC_AA ?")
                assert seen_cold[0] == b"?", seen_cold
        finally:
            stop.set()
            ss.close()
            th.join(timeout=2.0)
    print("  PASS test_initial_psync_aa_resume_and_cold_question")


def test_all_zero_replid_and_self_b_null() -> None:
    """All-zero replid with offset=0 stays +CONTINUE_AA (no FORK); offset>0 fails closed to SYNC."""
    with ValkeyNode(deployment_id=1) as d1:
        s1 = d1.fetch_shard_id()
        info = d1.client().aa_info()
        r1 = info["aa_origin_replid"]
        ep1 = info["aa_failover_epoch"]
        p2 = make_test_uuid(2)

        # Case 1: ob == NULL and self_b == NULL with D1:000...0:0:0 -> +CONTINUE_AA, 0 forks.
        with d1.client() as c:
            assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", p2, "deployment-id", "2") == "OK"
            c.send_raw(encode_resp("PSYNC_AA", p2, "b" * 40, "0", "1", f"{s1}:{'0' * 40}:{ep1}:0"))
            line = c.read_line().decode()
            assert line.startswith("+CONTINUE_AA "), line
        assert d1.client().aa_info()["fork_detected_total"] == "0"

        # Case 2: Populate self_b and remote ob, then send zero replid with off=0 (CONTINUE) vs off>0 (SYNC, 0 FORK).
        with d1.client() as c:
            c.cmd("SET", "z:a", "1")
        with MockAAPeerServer(p2, peer_deployment_id=2, peer_replid="b" * 40, epoch=0) as mock:
            mock.attach(d1)
            _send_lww_frame(mock, dep=2, sid=p2, replid="b" * 40, epoch=0, offset=1, hlc=hlc_pack(int(time.time() * 1000)), key="z:b", val="2")
            wait_until(lambda: d1.client().cmd_str("GET", "z:b") == "2", timeout=5.0, desc="p2 frame applied")

        # Self omitted while v_repl[self].offset > 0 must fail closed to SYNC (not CONTINUE).
        with d1.client() as c:
            assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", p2, "deployment-id", "2") == "OK"
            c.send_raw(encode_resp("PSYNC_AA", p2, "b" * 40, "0", "0"))
            line = c.read_line().decode()
            assert line.startswith("+FULLRESYNC_AA ") and " SYNC " in line, line

        # All-zero replid with off=0 on non-NULL ob stays +CONTINUE_AA (0 FORK).
        self_off = parse_v_repl2(d1.client().aa_info()["v_repl2"])[s1][3]
        with d1.client() as c:
            assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", p2, "deployment-id", "2") == "OK"
            c.send_raw(
                encode_resp(
                    "PSYNC_AA", p2, "b" * 40, "0", "2",
                    f"{s1}:{r1}:{ep1}:{self_off}",
                    f"{p2}:{'0' * 40}:0:0",
                )
            )
            line = c.read_line().decode()
            assert line.startswith("+CONTINUE_AA "), line
        assert d1.client().aa_info()["fork_detected_total"] == "0"

        # All-zero replid with off=0 on non-NULL self_b stays +CONTINUE_AA (0 FORK) when self_b start_offset == 0.
        with d1.client() as c:
            assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", p2, "deployment-id", "2") == "OK"
            c.send_raw(encode_resp("PSYNC_AA", p2, "b" * 40, "0", "1", f"{s1}:{'0' * 40}:{ep1}:0"))
            line = c.read_line().decode()
            assert line.startswith("+CONTINUE_AA "), line
        assert d1.client().aa_info()["fork_detected_total"] == "0"

        # All-zero replid with off > 0 fails closed to SYNC (never FORK).
        with d1.client() as c:
            assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", p2, "deployment-id", "2") == "OK"
            c.send_raw(encode_resp("PSYNC_AA", p2, "b" * 40, "0", "1", f"{s1}:{'0' * 40}:{ep1}:{self_off}"))
            line = c.read_line().decode()
            assert line.startswith("+FULLRESYNC_AA ") and " SYNC " in line, line
        assert d1.client().aa_info()["fork_detected_total"] == "0"
    print("  PASS test_all_zero_replid_and_self_b_null")


def _run_forked_sibling_case(peer_dep: int, wrap_ring: bool, hub_dep: int = 2) -> None:
    """Verify same-deployment forked run A orphans replay on wire and apply on peer (run B)."""
    backlog_args = ["--aa-origin-backlog-size", "1024"] if wrap_ring else []
    with ValkeyNode(deployment_id=hub_dep, extra_args=backlog_args) as hub, ValkeyNode(deployment_id=peer_dep) as peer:
        hub_sid = hub.fetch_shard_id()
        hub_info = hub.client().aa_info()
        hub_repl = hub_info["aa_origin_replid"]
        hub_ep = hub_info["aa_failover_epoch"]
        peer_sid = peer.fetch_shard_id()
        run_a = "a" * 40
        run_b = peer.client().aa_info()["aa_origin_replid"]
        assert run_a != run_b

        # Inject run A frames from peer_sid into hub (enough to wrap 1024 B ring when wrap_ring=True).
        with MockAAPeerServer(peer_sid, peer_deployment_id=peer_dep, peer_replid=run_a, epoch=0) as mock_a:
            mock_a.attach(hub)
            now_ms = int(time.time() * 1000)
            off = 0
            count = 12 if wrap_ring else 2
            last_key = f"orph:tail_{peer_dep}_{1 if wrap_ring else 0}"
            last_val = "v_surviving"
            for i in range(count):
                k = last_key if i == count - 1 else f"orph:pad_{i}"
                v = last_val if i == count - 1 else ("x" * 90 if wrap_ring else f"v{i}")
                hdr = pack_aaframe_hdr_v4(
                    AA_OP_LWW_BLIND, peer_dep, 0, 0, hlc_pack(now_ms, i + 1),
                    peer_sid, seen_mask=0, failover_epoch=0, origin_offset=0, origin_replid=run_a,
                )
                canon_len = len(encode_resp(b"AAFRAME", hdr, b"SET", k.encode(), v.encode()))
                off += canon_len
                _send_lww_frame(
                    mock_a, dep=peer_dep, sid=peer_sid, replid=run_a, epoch=0,
                    offset=off, hlc=hlc_pack(now_ms, i + 1), key=k, val=v,
                )
            wait_until(lambda: hub.client().cmd_str("GET", last_key) == last_val, timeout=6.0, desc="hub applied run A tail")

        before = hub.client().aa_info()
        ev_before = int(before["fork_orphan_ring_evicted_total"])
        mg_before = int(before["fork_sibling_merged_total"])

        # Reconnect as peer_sid on run B (omitting old run A offset so hub treats hub's run A backlog as forked sibling).
        sc = hub.client(timeout=5.0)
        try:
            assert sc.cmd("REPLCONF", "aa-proto", "4", "aa-peer", peer_sid, "deployment-id", str(peer_dep)) == "OK"
            sc.send_raw(encode_resp("PSYNC_AA", peer_sid, run_b, "0", "1", f"{hub_sid}:{hub_repl}:{hub_ep}:0"))
            line = sc.read_line().decode()
            assert line.startswith("+CONTINUE_AA "), line
            replayed = _read_resp_frames(sc.sock, sc._buf, timeout=1.2)
        finally:
            sc.close()

        after = hub.client().aa_info()
        assert int(after["fork_sibling_merged_total"]) == mg_before + 1, (before, after)
        if wrap_ring:
            assert int(after["fork_orphan_ring_evicted_total"]) == ev_before + 1, (before, after)
        else:
            assert int(after["fork_orphan_ring_evicted_total"]) == ev_before, (before, after)

        # Confirm surviving tail frame arrived AND has peer_dep stripped from seen_mask / overflow!
        tail_frames = [f for f in replayed if len(f) >= 5 and f[0] == b"AAFRAME" and f[-2] == last_key.encode()]
        assert len(tail_frames) == 1, f"expected surviving tail frame {last_key}, got {len(tail_frames)} of {len(replayed)}"
        tf = tail_frames[0]
        hdr = unpack_aaframe_hdr_v4(tf[1])
        if peer_dep <= 64:
            assert (hdr["seen_mask"] & deployment_mask_bit(peer_dep)) == 0, hdr
        else:
            if hdr["flags"] & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW:
                ov = tf[2]
                deps = [int.from_bytes(ov[i:i + 2], "little") for i in range(0, len(ov), 2)]
                assert peer_dep not in deps, deps
                if hub_dep > 64:
                    assert hub_dep in deps, deps
            elif hub_dep > 64:
                raise AssertionError(f"expected hub_dep={hub_dep} preserved in overflow trailer")

        # Apply the exact wire frame on the live peer (run B) and verify it applies cleanly!
        with MockAAPeerServer(hub_sid, peer_deployment_id=hub_dep, peer_replid=hub_repl, epoch=int(hub_ep)) as mock_p:
            mock_p.attach(peer)
            mock_p.send_frame(*tf)
            wait_until(lambda: peer.client().cmd_str("GET", last_key) == last_val, timeout=5.0, desc=f"peer dep={peer_dep} applied run A tail")


def test_forked_sibling_replay() -> None:
    _run_forked_sibling_case(peer_dep=1, wrap_ring=True)
    _run_forked_sibling_case(peer_dep=65, wrap_ring=True)
    _run_forked_sibling_case(peer_dep=65, wrap_ring=True, hub_dep=66)
    _run_forked_sibling_case(peer_dep=1, wrap_ring=False)
    print("  PASS test_forked_sibling_replay (dep=1 wrapped, dep=65 wrapped, dep=65/hub=66 overflow keep, dep=1 unwrapped)")


def main() -> int:
    test_initial_psync_aa_resume_and_cold_question()
    test_all_zero_replid_and_self_b_null()
    test_forked_sibling_replay()
    print("PASS test_psync_aa_zero_sync_and_forks (3/3 suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

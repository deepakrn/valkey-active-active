#!/usr/bin/env python3
"""Cluster FULLSYNC_AA SLOTS filtering tests (symmetric, asymmetric, disjoint, 0-slot, standalone)."""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    ValkeyNode,
    alloc_free_port,
    crc64_valkey,
    encode_resp,
    make_key_for_slot,
    make_test_uuid,
    parse_rdb_opcode_236_v3,
    parse_v_repl2,
    read_resp_command_from_sock,
    wait_cluster_ok,
    wait_until,
)


def _fetch_fullsync_rdb(node: ValkeyNode, peer_id: str, peer_dep: int, slots_rle: str | None = None) -> bytes:
    with node.client(timeout=5.0) as c:
        assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", peer_id, "deployment-id", str(peer_dep)) == "OK"
        if slots_rle is not None:
            c.send_raw(encode_resp("FULLSYNC_AA", peer_id, "b" * 40, "0", "SLOTS", slots_rle))
        else:
            c.send_raw(encode_resp("FULLSYNC_AA", peer_id, "b" * 40, "0"))
        hdr = c.read_line().decode()
        assert hdr.startswith("+FULLRESYNC_AA "), hdr
        ln = c.read_line().decode()
        assert ln.startswith("$"), ln
        n = int(ln[1:])
        buf = bytearray(c._buf)
        c._buf.clear()
        while len(buf) < n:
            chunk = c.sock.recv(65536)
            assert chunk, "truncated FULLSYNC_AA RDB"
            buf.extend(chunk)
        return bytes(buf[:n])


def test_asymmetric_and_symmetric_cme_slot_filtering() -> None:
    """Asymmetric S2a(0..10000) <-> S1a(0..8191) never wipes 8192..10000 and keeps sync_covers_self=0."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1a,
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1b,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2a,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2b,
    ):
        with s1a.client() as c1a, s1b.client() as c1b, s2a.client() as c2a, s2b.client() as c2b:
            c1a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c1b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c1a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s1b.port), str(s1b.bus_port))
            c2a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "10000")
            c2b.cmd("CLUSTER", "ADDSLOTSRANGE", "10001", "16383")
            c2a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
            wait_cluster_ok(c1a, timeout=10.0)
            wait_cluster_ok(c1b, timeout=10.0)
            wait_cluster_ok(c2a, timeout=10.0)
            wait_cluster_ok(c2b, timeout=10.0)

        id1a = s1a.fetch_shard_id()
        id2a = s2a.fetch_shard_id()
        k_in = make_key_for_slot("in", 100)
        k_keep = make_key_for_slot("keep", 9000)

        with s1a.client() as c1a, s2a.client() as c2a:
            c1a.cmd("SET", k_in, "from_s1a")
            c2a.cmd("SET", k_keep, "must_survive")

            # Verify sender intersects requested 0-10000 with sender's owned 0-8191.
            rdb = _fetch_fullsync_rdb(s1a, id2a, 2, slots_rle="0-10000")
            p236 = parse_rdb_opcode_236_v3(rdb)
            assert p236["has_slot_filter"] == 1, p236
            bmp_off = p236["has_slot_filter_off"] + 1
            bmp = rdb[bmp_off : bmp_off + 2048]
            assert (bmp[100 >> 3] >> (100 & 7)) & 1 == 1
            assert (bmp[9000 >> 3] >> (9000 & 7)) & 1 == 0

            # Live asymmetric FULLSYNC_AA (non-destructive) keeps k_keep and does NOT advance s1a offset.
            assert c2a.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, id1a) == "OK"
            assert c1a.cmd("AA", "PEER", "ADD", "127.0.0.1", s2a.port, id2a) == "OK"
            wait_until(lambda: c2a.cmd_str("GET", k_in) == "from_s1a", timeout=10.0, desc="s2a got slot 100")
            assert c2a.cmd_str("GET", k_keep) == "must_survive"
            vr2 = parse_v_repl2(c2a.aa_info()["v_repl2"])
            assert id1a not in vr2 or vr2[id1a][3] == 0, vr2
            # Confirm no hot-loop reconnects (link reaches ONLINE state=9).
            wait_until(
                lambda: any("state=9 " in p for p in c2a.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="asymmetric link stays ONLINE",
            )
    # Symmetric 0..8191 FULLSYNC_AA adopts foreign v_repl offset.
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1a,
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1b,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2a,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2b,
    ):
        with s1a.client() as c1a, s1b.client() as c1b, s2a.client() as c2a, s2b.client() as c2b:
            c1a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c1b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c1a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s1b.port), str(s1b.bus_port))
            c2a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c2b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c2a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
            wait_cluster_ok(c1a, timeout=10.0)
            wait_cluster_ok(c2a, timeout=10.0)
        id1a = s1a.fetch_shard_id()
        k_sym = make_key_for_slot("sym", 42)
        with s1a.client() as c1a, s2a.client() as c2a:
            c1a.cmd("SET", k_sym, "sym_val")
            assert c2a.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, id1a) == "OK"
            wait_until(
                lambda: c2a.cmd_str("GET", k_sym) == "sym_val"
                and id1a in parse_v_repl2(c2a.aa_info()["v_repl2"])
                and parse_v_repl2(c2a.aa_info()["v_repl2"])[id1a][3] > 0,
                timeout=10.0,
                desc="symmetric 0..8191 adopts s1a offset",
            )
    print("  PASS symmetric_and_asymmetric_cme_slot_filtering")

    # Destructive asymmetric: force_fullsync_peers=s1a triggers destructive clear ONLY on intersection 0..8191.
    import tempfile
    with tempfile.TemporaryDirectory(prefix="aa-destr-asym-") as td:
        d2a = Path(td)
        with (
            ValkeyNode(deployment_id=1, cluster_enabled=True) as s1a,
            ValkeyNode(deployment_id=1, cluster_enabled=True) as s1b,
            ValkeyNode(data_dir=d2a, deployment_id=2, cluster_enabled=True) as s2a,
            ValkeyNode(deployment_id=2, cluster_enabled=True) as s2b,
        ):
            with s1a.client() as c1a, s1b.client() as c1b, s2a.client() as c2a, s2b.client() as c2b:
                c1a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
                c1b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
                c1a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s1b.port), str(s1b.bus_port))
                c2a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "10000")
                c2b.cmd("CLUSTER", "ADDSLOTSRANGE", "10001", "16383")
                c2a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
                wait_cluster_ok(c1a, timeout=10.0)
                wait_cluster_ok(c2a, timeout=10.0)
            id1a = s1a.fetch_shard_id()
            id2a = s2a.fetch_shard_id()
            k_in = make_key_for_slot("din", 100)
            k_stale = make_key_for_slot("dstale", 100)
            k_out = make_key_for_slot("dout", 9000)
            with s1a.client() as c1a, s2a.client() as c2a:
                c1a.cmd("SET", k_in, "fresh_s1a")
                c2a.cmd("SET", k_in, "stale_s2a")
                c2a.cmd("SET", k_stale, "must_be_cleared")
                c2a.cmd("SET", k_out, "survive_destr")
                c2a.cmd("BGSAVE")
                wait_until(lambda: (d2a / "dump.rdb").exists(), timeout=5.0, desc="s2a dump saved")
            s2a.stop()
            # Rewrite aa-lineage.conf with force_fullsync_peers=id1a (triggers destructive clear on reconnect).
            lin_path = d2a / "aa-lineage.conf"
            raw_lines = [ln for ln in lin_path.read_text().splitlines() if not ln.startswith("checksum ")]
            updated = [
                f"force_fullsync_peers {id1a}" if ln.startswith("force_fullsync_peers ") else ln
                for ln in raw_lines
            ]
            body = "\n".join(updated) + "\n"
            lin_path.write_text(body + f"checksum {crc64_valkey(body.encode(), 0):016x}\n")
            s2a.start()
            with s2a.client() as c2a:
                wait_cluster_ok(c2a, timeout=10.0)
                assert c2a.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, id1a) == "OK"
                wait_until(lambda: c2a.cmd_str("GET", k_in) == "fresh_s1a", timeout=10.0, desc="destr asym loaded k_in")
                assert c2a.cmd("GET", k_stale) is None, "destructive clear must drop stale slot-100 key!"
                assert c2a.cmd_str("GET", k_out) == "survive_destr", "slot 9000 must not be wiped!"
                vr2 = parse_v_repl2(c2a.aa_info()["v_repl2"])
                assert id1a not in vr2 or vr2[id1a][3] == 0, vr2
            _ = id2a
    print("  PASS destructive_asymmetric_cme_slot_filtering")


def test_filtered_reconnect_uses_psync_aa() -> None:
    """Already-synced filtered CME link reconnects with PSYNC_AA (+CONTINUE_AA), not FULLSYNC_AA."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1a,
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1b,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2a,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2b,
    ):
        with s1a.client() as c1a, s1b.client() as c1b, s2a.client() as c2a, s2b.client() as c2b:
            c1a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c1b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c1a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s1b.port), str(s1b.bus_port))
            c2a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c2b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c2a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
            wait_cluster_ok(c1a, timeout=10.0)
            wait_cluster_ok(c2a, timeout=10.0)
        id1a = s1a.fetch_shard_id()
        proxy_port = alloc_free_port()
        stop = threading.Event()
        conns: list[socket.socket] = []
        conns_lock = threading.Lock()
        seen_cmds: list[tuple[int, bytes]] = []
        seen_replies: list[tuple[int, bytes]] = []
        conn_seq = [0]
        ps = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ps.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ps.bind(("127.0.0.1", proxy_port))
        ps.listen(4)
        ps.settimeout(0.2)

        def proxy() -> None:
            while not stop.is_set():
                try:
                    cli, _ = ps.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                conn_seq[0] += 1
                cid = conn_seq[0]
                try:
                    up = socket.create_connection(("127.0.0.1", s1a.port), timeout=3.0)
                except OSError:
                    cli.close()
                    continue
                with conns_lock:
                    conns.extend([cli, up])

                def c2u(c_id: int = cid, src: socket.socket = cli, dst: socket.socket = up) -> None:
                    try:
                        while not stop.is_set():
                            d = src.recv(4096)
                            if not d:
                                break
                            if b"PSYNC_AA" in d or b"FULLSYNC_AA" in d:
                                seen_cmds.append((c_id, d))
                            dst.sendall(d)
                    except OSError:
                        pass

                def u2c(c_id: int = cid, src: socket.socket = up, dst: socket.socket = cli) -> None:
                    try:
                        while not stop.is_set():
                            d = src.recv(4096)
                            if not d:
                                break
                            if b"+CONTINUE_AA" in d or b"+FULLRESYNC_AA" in d:
                                seen_replies.append((c_id, d))
                            dst.sendall(d)
                    except OSError:
                        pass

                t1 = threading.Thread(target=c2u, daemon=True)
                t2 = threading.Thread(target=u2c, daemon=True)
                t1.start()
                t2.start()

        th = threading.Thread(target=proxy, daemon=True)
        th.start()
        try:
            with s1a.client() as c1a, s2a.client() as c2a:
                k = make_key_for_slot("rcn", 123)
                c1a.cmd("SET", k, "v1")
                assert c2a.cmd("AA", "PEER", "ADD", "127.0.0.1", proxy_port, id1a) == "OK"
                wait_until(lambda: c2a.cmd_str("GET", k) == "v1", timeout=10.0, desc="initial filtered sync")
                assert any(cid == 1 and b"FULLSYNC_AA" in d for cid, d in seen_cmds), seen_cmds
                # Drop active TCP socket to force reconnect; must resume with PSYNC_AA / +CONTINUE_AA.
                with conns_lock:
                    for sk in list(conns):
                        try:
                            sk.close()
                        except OSError:
                            pass
                    conns.clear()
                wait_until(
                    lambda: any(cid >= 2 for cid, _ in seen_replies),
                    timeout=10.0,
                    desc="filtered reconnect reply",
                )
                reconn_cmds = [d for cid, d in seen_cmds if cid >= 2]
                reconn_reps = [d for cid, d in seen_replies if cid >= 2]
                assert any(b"PSYNC_AA" in d for d in reconn_cmds), reconn_cmds
                assert not any(b"FULLSYNC_AA" in d for d in reconn_cmds), reconn_cmds
                assert any(b"+CONTINUE_AA " in d for d in reconn_reps), reconn_reps
        finally:
            stop.set()
            ps.close()
            with conns_lock:
                for sk in list(conns):
                    try:
                        sk.close()
                    except OSError:
                        pass
            th.join(timeout=2.0)
    print("  PASS filtered_reconnect_uses_psync_aa")


def test_migrateslots_exporting_and_importing_included() -> None:
    """Slot marked EXPORTING/IMPORTING stays included in FULLSYNC_AA SLOTS bitmap."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1a,
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1b,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2a,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2b,
    ):
        with s1a.client() as c1a, s1b.client() as c1b, s2a.client() as c2a, s2b.client() as c2b:
            c1a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c1b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c1a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s1b.port), str(s1b.bus_port))
            c2a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c2b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c2a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
            wait_cluster_ok(c1a, timeout=10.0)
            wait_cluster_ok(c2a, timeout=10.0)
            id1a = c1a.cmd_str("CLUSTER", "MYID")
            id1b = c1b.cmd_str("CLUSTER", "MYID")
            # Put slot 50 into MIGRATING on s1a and IMPORTING on s1b; slot 50 must remain in s1a's and s1b's bitmaps.
            c1a.cmd("CLUSTER", "SETSLOT", "50", "MIGRATING", id1b)
            c1b.cmd("CLUSTER", "SETSLOT", "50", "IMPORTING", id1a)
            p_sid = s2a.fetch_shard_id()
            rdb_src = _fetch_fullsync_rdb(s1a, p_sid, 2, slots_rle="0-16383")
            p_src = parse_rdb_opcode_236_v3(rdb_src)
            b_src = rdb_src[p_src["has_slot_filter_off"] + 1 : p_src["has_slot_filter_off"] + 1 + 2048]
            assert (b_src[50 >> 3] >> (50 & 7)) & 1 == 1, "MIGRATING slot missing from sender bitmap"
            rdb_dst = _fetch_fullsync_rdb(s1b, p_sid, 2, slots_rle="0-16383")
            p_dst = parse_rdb_opcode_236_v3(rdb_dst)
            b_dst = rdb_dst[p_dst["has_slot_filter_off"] + 1 : p_dst["has_slot_filter_off"] + 1 + 2048]
            assert (b_dst[50 >> 3] >> (50 & 7)) & 1 == 1, "IMPORTING slot missing from target bitmap"
    print("  PASS migrateslots_exporting_and_importing_included")


def test_disjoint_intersection_and_zero_slot_omitted() -> None:
    """Disjoint cluster FULLSYNC_AA wipes nothing; repeated REPLCONF omitting aa-slots resets peer_has_slots."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1a,
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1b,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2a,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2b,
    ):
        with s1a.client() as c1a, s1b.client() as c1b, s2a.client() as c2a, s2b.client() as c2b:
            c1a.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c1b.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c1a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s1b.port), str(s1b.bus_port))
            c2a.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
            c2b.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
            c2a.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2b.port), str(s2b.bus_port))
            wait_cluster_ok(c1a, timeout=10.0)
            wait_cluster_ok(c2a, timeout=10.0)

        id1a = s1a.fetch_shard_id()
        k_s2 = make_key_for_slot("disjoint", 9500)
        with s2a.client() as c2a:
            c2a.cmd("SET", k_s2, "keep_me")
            assert c2a.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, id1a) == "OK"
            wait_until(
                lambda: "intersection is empty" in s2a.read_log()
                and any("state=9 " in p for p in c2a.cmd_str("AA", "PEER", "LIST")),
                timeout=10.0,
                desc="disjoint non-fenced settles cleanly",
            )
            assert c2a.cmd_str("GET", k_s2) == "keep_me"

        # Fenced disjoint peer keeps reintegration_fenced=1 and backs off with slot-intersection-empty.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="aa-fenced-disj-") as td:
            d2f = Path(td)
            with (
                ValkeyNode(data_dir=d2f, deployment_id=2, cluster_enabled=True) as s2f,
                ValkeyNode(deployment_id=2, cluster_enabled=True) as s2fb,
            ):
                with s2f.client() as c2f, s2fb.client() as c2fb:
                    c2f.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
                    c2fb.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
                    c2f.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2fb.port), str(s2fb.bus_port))
                    wait_cluster_ok(c2f, timeout=8.0)
                    c2f.cmd("SET", k_s2, "keep_fenced")
                    c2f.cmd("BGSAVE")
                    wait_until(lambda: (d2f / "dump.rdb").exists(), timeout=5.0, desc="s2f dump")
                s2f.stop()
                lp = d2f / "aa-lineage.conf"
                raw_lines = [ln for ln in lp.read_text().splitlines() if not ln.startswith("checksum ")]
                updated = [
                    f"fenced_peers {id1a}" if ln.startswith("fenced_peers ") else ln
                    for ln in raw_lines
                ]
                body = "\n".join(updated) + "\n"
                lp.write_text(body + f"checksum {crc64_valkey(body.encode(), 0):016x}\n")
                s2f.start()
                with s2f.client() as c2f:
                    wait_cluster_ok(c2f, timeout=8.0)
                    assert c2f.cmd("AA", "PEER", "ADD", "127.0.0.1", s1a.port, id1a) == "OK"
                    wait_until(
                        lambda: any("last_error=slot-intersection-empty" in p for p in c2f.cmd_str("AA", "PEER", "LIST")),
                        timeout=10.0,
                        desc="fenced disjoint backs off with slot-intersection-empty",
                    )
                    assert c2f.cmd_str("GET", k_s2) == "keep_fenced"
                    assert any("fenced=1" in p for p in c2f.cmd_str("AA", "STREAM", "LIST"))

    # Repeated REPLCONF aa-peer omitting aa-slots resets peer_has_slots (0-slot -> full-range).
    with ValkeyNode(deployment_id=1, cluster_enabled=True) as n:
        with n.client() as c:
            c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c, timeout=8.0)
            p2 = make_test_uuid(2)
            assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", p2, "deployment-id", "2", "aa-slots", "-") == "OK"
            assert c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", p2, "deployment-id", "2") == "OK"
            c.send_raw(encode_resp("FULLSYNC_AA", p2, "b" * 40, "0"))
            hdr = c.read_line().decode()
            assert hdr.startswith("+FULLRESYNC_AA "), hdr
            ln = c.read_line().decode()
            sz = int(ln[1:])
            buf = bytearray(c._buf)
            c._buf.clear()
            while len(buf) < sz:
                buf.extend(c.sock.recv(65536))
            p236 = parse_rdb_opcode_236_v3(bytes(buf[:sz]))
            assert p236["has_slot_filter"] == 0, p236
    print("  PASS disjoint_intersection_and_zero_slot_omitted")


def test_zero_slot_to_full_range_expansion() -> None:
    """A 0-slot cluster node expanding to 0..16383 triggers full sync without stale SLOTS."""
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as s1,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as s2,
    ):
        with s1.client() as c1:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1, timeout=8.0)
            c1.cmd("SET", "exp:k", "full_val")
        id1 = s1.fetch_shard_id()

        proxy_port = alloc_free_port()
        stop = threading.Event()
        conns: list[socket.socket] = []
        conns_lock = threading.Lock()
        seen_cmds: list[tuple[int, bytes]] = []
        conn_seq = [0]
        ps = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ps.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ps.bind(("127.0.0.1", proxy_port))
        ps.listen(4)
        ps.settimeout(0.2)

        def proxy() -> None:
            while not stop.is_set():
                try:
                    cli, _ = ps.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                conn_seq[0] += 1
                cid = conn_seq[0]
                try:
                    up = socket.create_connection(("127.0.0.1", s1.port), timeout=3.0)
                except OSError:
                    cli.close()
                    continue
                with conns_lock:
                    conns.extend([cli, up])

                def pipe(src: socket.socket = cli, dst: socket.socket = up, rec: bool = True, c_id: int = cid) -> None:
                    try:
                        while not stop.is_set():
                            d = src.recv(4096)
                            if not d:
                                break
                            if rec and (b"REPLCONF" in d or b"PSYNC_AA" in d or b"FULLSYNC_AA" in d):
                                seen_cmds.append((c_id, d))
                            dst.sendall(d)
                    except OSError:
                        pass

                threading.Thread(target=pipe, args=(cli, up, True, cid), daemon=True).start()
                threading.Thread(target=pipe, args=(up, cli, False, cid), daemon=True).start()

        th = threading.Thread(target=proxy, daemon=True)
        th.start()
        try:
            with s2.client() as c2:
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", proxy_port, id1) == "OK"
                wait_until(
                    lambda: any("state=9 " in p for p in c2.cmd_str("AA", "PEER", "LIST")),
                    timeout=10.0,
                    desc="0-slot node initial disjoint sync settles",
                )
                assert c2.cmd("DBSIZE") == 0
                # Expand from 0 slots to 0..16383 and drop active link so reconnect runs.
                c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c2, timeout=8.0)
                with conns_lock:
                    for sk in list(conns):
                        try:
                            sk.close()
                        except OSError:
                            pass
                    conns.clear()
                wait_until(lambda: c2.cmd_str("GET", "exp:k") == "full_val", timeout=10.0, desc="expanded node received exp:k")
                reconn = [d for cid, d in seen_cmds if cid >= 2]
                assert reconn and not any(b"aa-slots" in d or b"SLOTS" in d for d in reconn), reconn
        finally:
            stop.set()
            ps.close()
            with conns_lock:
                for sk in list(conns):
                    try:
                        sk.close()
                    except OSError:
                        pass
            th.join(timeout=2.0)
    print("  PASS zero_slot_to_full_range_expansion")


def test_standalone_never_sends_slots() -> None:
    """Standalone nodes never send SLOTS on FULLSYNC_AA."""
    seen_cmds: list[list[bytes]] = []
    port = alloc_free_port()
    stop = threading.Event()
    ss = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ss.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ss.bind(("127.0.0.1", port))
    ss.listen(4)
    ss.settimeout(0.2)

    def srv() -> None:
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
                    seen_cmds.append(args)
                    op = args[0].upper()
                    if op == b"PING":
                        conn.sendall(b"+PONG\r\n")
                    elif op == b"REPLCONF":
                        if len(args) >= 2 and args[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif op in (b"PSYNC_AA", b"FULLSYNC_AA"):
                        break
            except (OSError, ConnectionError):
                pass
            finally:
                conn.close()

    th = threading.Thread(target=srv, daemon=True)
    th.start()
    try:
        with ValkeyNode(deployment_id=1) as d1:
            with d1.client() as c1:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", port, make_test_uuid(77)) == "OK"
                wait_until(lambda: any(a[0].upper() == b"PSYNC_AA" for a in seen_cmds),
                           timeout=6.0, desc="standalone sent PSYNC_AA")
                for a in seen_cmds:
                    assert b"aa-slots" not in a and b"SLOTS" not in a, a
    finally:
        stop.set()
        ss.close()
        th.join(timeout=2.0)
    print("  PASS standalone_never_sends_slots")


def main() -> int:
    test_asymmetric_and_symmetric_cme_slot_filtering()
    test_filtered_reconnect_uses_psync_aa()
    test_migrateslots_exporting_and_importing_included()
    test_disjoint_intersection_and_zero_slot_omitted()
    test_zero_slot_to_full_range_expansion()
    test_standalone_never_sends_slots()
    print("PASS test_cluster_slot_filtered_fullsync (6/6 suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

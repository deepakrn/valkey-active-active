#!/usr/bin/env python3
"""Live E2E tests covering Wave 4 Active-Active features (NEW-S12, NEW-S13, NEW-S14)."""

from __future__ import annotations

import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    MockAAPeerServer,
    RespError,
    ValkeyNode,
    alloc_free_port,
    connect_mesh,
    encode_resp,
    generate_test_tls_certs,
    hlc_pack,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    read_resp_command_from_sock,
    wait_until,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CHECK_RDB_BIN = REPO_ROOT / "src" / "valkey-check-rdb"
CRDT_SO = REPO_ROOT / "modules" / "valkey_aa_crdt" / "valkey_aa_crdt.so"


def _parse_kv(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in raw.splitlines():
        if ":" in ln and not ln.startswith("#"):
            k, v = ln.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _info_aa(node: ValkeyNode) -> dict[str, str]:
    with node.client() as c:
        return _parse_kv(c.cmd_str("AA", "INFO"))


def _status_aa(node: ValkeyNode) -> dict[str, str]:
    with node.client() as c:
        return _parse_kv(c.cmd_str("AA", "STATUS"))


def _peer_lines(node: ValkeyNode) -> list[str]:
    with node.client() as c:
        res = c.cmd_str("AA", "PEER", "LIST")
        return res if isinstance(res, list) else str(res).splitlines()


def _parse_peer_kv(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _meta_hlc(node: ValkeyNode, key: str) -> int:
    with node.client() as c:
        raw = c.cmd_str("AA", "META", key)
        if isinstance(raw, list):
            for item in raw:
                s = str(item)
                if s.startswith("hlc="):
                    return int(s.split("=", 1)[1])
            txt = " ".join(str(x) for x in raw)
        else:
            txt = str(raw)
        m = re.search(r"hlc[=:](\d+)", txt)
        assert m, f"No hlc in AA META {key}: {raw!r}"
        return int(m.group(1))


def _wait_key(node: ValkeyNode, key: str, expected: str | None, timeout: float = 10.0) -> None:
    def ok() -> bool:
        try:
            with node.client() as c:
                val = c.cmd("GET", key)
                if expected is None:
                    return val is None
                return val.decode("utf-8", errors="replace") == expected if val is not None else False
        except Exception:
            return False

    wait_until(ok, timeout=timeout, desc=f"{key}={expected!r}")


def _wait_all_caps_online(nodes: list[ValkeyNode], timeout: float = 12.0) -> None:
    want = len(nodes) - 1

    def ok() -> bool:
        for n in nodes:
            lines = _peer_lines(n)
            if len(lines) < want:
                return False
            for ln in lines:
                kv = _parse_peer_kv(ln)
                if kv.get("state") != "9" or kv.get("negotiated_caps") != "0x3":
                    return False
        return True

    wait_until(ok, timeout=timeout, desc="all peers state=9 negotiated_caps=0x3")


def test_new_s12_atomic_multi_single_hlc_and_coalescing(tmp: Path) -> None:
    u1, u2 = make_test_uuid(1), make_test_uuid(2)
    with ValkeyNode(data_dir=tmp / "a", deployment_id=1, shard_uuid=u1, extra_args=["--appendonly", "yes"]) as a, \
         ValkeyNode(data_dir=tmp / "b", deployment_id=2, shard_uuid=u2, extra_args=["--appendonly", "yes"]) as b:
        connect_mesh([a, b])
        _wait_all_caps_online([a, b])

        b_before = int(_info_aa(b)["frames_recv_total"])
        with a.client() as c:
            c.cmd("MULTI")
            for i in range(200):
                c.cmd("SET", f"tx:{i}", f"v{i}")
            res = c.cmd("EXEC")
            assert len(res) == 200

        _wait_key(b, "tx:199", "v199")
        b_after = int(_info_aa(b)["frames_recv_total"])
        assert b_after - b_before == 1, f"expected 1 AA_OP_MULTI frame, got {b_after - b_before}"

        hlcs_a = {_meta_hlc(a, f"tx:{i}") for i in range(200)}
        hlcs_b = {_meta_hlc(b, f"tx:{i}") for i in range(200)}
        assert len(hlcs_a) == 1 and hlcs_a == hlcs_b, f"HLC mismatch a={hlcs_a} b={hlcs_b}"

        # Same-key coalescing matrix
        with a.client() as c:
            c.cmd("MULTI")
            c.cmd("SET", "ck_ow", "2")
            c.cmd("SET", "ck_ow", "1")
            c.cmd("SET", "ck_ttl", "v1")
            c.cmd("PEXPIRE", "ck_ttl", "60000")
            c.cmd("SET", "ck_per", "v1")
            c.cmd("PEXPIRE", "ck_per", "60000")
            c.cmd("PERSIST", "ck_per")
            c.cmd("PEXPIRE", "ck_pttl", "60000")
            c.cmd("SET", "ck_pttl", "v2")
            c.cmd("SET", "ck_sd", "v1")
            c.cmd("DEL", "ck_sd")
            c.cmd("DEL", "ck_ds")
            c.cmd("SET", "ck_ds", "v2")
            c.cmd("EXEC")

        _wait_key(b, "ck_ds", "v2")
        _wait_key(b, "ck_ow", "1")
        _wait_key(b, "ck_ttl", "v1")
        _wait_key(b, "ck_per", "v1")
        _wait_key(b, "ck_pttl", "v2")
        _wait_key(b, "ck_sd", None)
        with b.client() as cb:
            assert cb.cmd("PTTL", "ck_ttl") > 0
            assert cb.cmd("PTTL", "ck_per") == -1
            assert cb.cmd("PTTL", "ck_pttl") == -1

        # Queued SELECT & RESTORE+PEXPIRE fall back cleanly to per-key frames
        b_pre = int(_info_aa(b)["frames_recv_total"])
        with a.client() as c:
            c.cmd("SET", "rsrc", "hello")
            dump = c.cmd("DUMP", "rsrc")
        _wait_key(b, "rsrc", "hello")
        b_pre = int(_info_aa(b)["frames_recv_total"])
        with a.client() as c:
            c.cmd("MULTI")
            c.cmd("SET", "sel:1", "x")
            c.cmd("SELECT", "1")
            c.cmd("SET", "sel:2", "y")
            c.cmd("EXEC")
        _wait_key(b, "sel:1", "x")
        b_post = int(_info_aa(b)["frames_recv_total"])
        assert b_post - b_pre >= 2, f"expected SELECT fallback per-key frames, got {b_post - b_pre}"

        b_pre = int(_info_aa(b)["frames_recv_total"])
        with a.client() as c:
            c.cmd("MULTI")
            c.cmd("RESTORE", "rdst", "0", dump, "REPLACE")
            c.cmd("PEXPIRE", "rdst", "60000")
            c.cmd("EXEC")
        _wait_key(b, "rdst", "hello")
        b_post = int(_info_aa(b)["frames_recv_total"])
        assert b_post - b_pre >= 2, f"expected RESTORE+PEXPIRE fallback, got {b_post - b_pre}"

    print("PASS test_new_s12_atomic_multi_single_hlc_and_coalescing")


def test_new_s12_mixed_multi_crdt_and_keyspace(tmp: Path) -> None:
    u1, u2 = make_test_uuid(11), make_test_uuid(12)
    extra = [
        "--appendonly", "yes",
        "--aa-lww-fallback-on-collections", "yes",
    ]
    with ValkeyNode(data_dir=tmp / "a", deployment_id=1, shard_uuid=u1, load_crdt=True, extra_args=extra) as a, \
         ValkeyNode(data_dir=tmp / "b", deployment_id=2, shard_uuid=u2, load_crdt=True, extra_args=extra) as b:
        connect_mesh([a, b])
        _wait_all_caps_online([a, b])
        with b.client() as cb:
            cb.cmd("CONFIG", "SET", "notify-keyspace-events", "Kg$shxe")

        # Subscribe to keyspace events on B
        events: list[str] = []
        stop = threading.Event()
        sub_ready = threading.Event()

        def sub_loop() -> None:
            s = socket.create_connection(("127.0.0.1", b.port), timeout=2.0)
            try:
                s.sendall(encode_resp("PSUBSCRIBE", "__keyspace@0__:mx:*"))
                s.settimeout(0.2)
                buf = b""
                while not stop.is_set():
                    try:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                        txt = buf.decode("utf-8", errors="replace")
                        if "psubscribe" in txt:
                            sub_ready.set()
                        for m in re.findall(r"__keyspace@0__:(mx:\w+)", txt):
                            events.append(m)
                        buf = b""
                    except socket.timeout:
                        pass
            finally:
                s.close()

        t = threading.Thread(target=sub_loop, daemon=True)
        t.start()
        assert sub_ready.wait(3.0)

        b_before = int(_info_aa(b)["frames_recv_total"])
        with a.client() as c:
            c.cmd("MULTI")
            c.cmd("SET", "mx:s", "v")
            c.cmd("INCR", "mx:cnt")
            c.cmd("HSET", "mx:h", "f", "1")
            c.cmd("MSET", "mx:m1", "a", "mx:m2", "b")
            c.cmd("INCRBY", "mx:pn", "5")
            c.cmd("EXEC")

        _wait_key(b, "mx:m2", "b")
        b_after = int(_info_aa(b)["frames_recv_total"])
        assert b_after - b_before == 1, f"expected 1 AA_OP_MULTI frame for mixed+CRDT tx, got {b_after - b_before}"
        wait_until(lambda: "mx:s" in events and "mx:m2" in events, timeout=5.0, desc="keyspace events on B")
        stop.set()
        t.join(timeout=2.0)

        with b.client() as cb:
            assert int(cb.cmd("GET", "mx:pn")) == 5

        # OR-Set registers classify_delta == NULL -> strict has_explicit_classify() falls back cleanly
        b_pre = int(_info_aa(b)["frames_recv_total"])
        with a.client() as c:
            c.cmd("MULTI")
            c.cmd("SET", "mx:ors1", "v")
            c.cmd("SADD", "mx:set", "m1")
            c.cmd("EXEC")
        _wait_key(b, "mx:ors1", "v")
        b_post = int(_info_aa(b)["frames_recv_total"])
        assert b_post - b_pre >= 2, f"expected OR-Set classify_delta==NULL fallback, got {b_post - b_pre}"

        # Same-key CRDT + SET falls back cleanly
        b_pre = int(_info_aa(b)["frames_recv_total"])
        with a.client() as c:
            c.cmd("MULTI")
            c.cmd("INCRBY", "mx:clash", "3")
            c.cmd("SET", "mx:clash", "override")
            c.cmd("EXEC")
        _wait_key(b, "mx:clash", "override")
        b_post = int(_info_aa(b)["frames_recv_total"])
        assert b_post - b_pre >= 2, f"expected CRDT+SET fallback, got {b_post - b_pre}"

    print("PASS test_new_s12_mixed_multi_crdt_and_keyspace")


def test_new_s12_and_s13_caps_matrix_and_legacy_fullsync(tmp: Path) -> None:
    u1 = make_test_uuid(21)
    u_leg = make_test_uuid(22)
    u_fut = make_test_uuid(23)
    u_bad = make_test_uuid(24)

    def start_custom_mock(reply_fn) -> tuple[int, threading.Event, list[str]]:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        stop = threading.Event()
        seen: list[str] = []

        def loop() -> None:
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle, args=(conn,), daemon=True).start()
            srv.close()

        def handle(conn: socket.socket) -> None:
            conn.settimeout(1.0)
            buf = bytearray()
            try:
                while not stop.is_set():
                    try:
                        argv = read_resp_command_from_sock(conn, buf)
                    except (socket.timeout, TimeoutError):
                        continue
                    if not argv:
                        break
                    cmd = argv[0].decode("utf-8", errors="replace").upper()
                    seen.append(cmd + (":" + argv[1].decode("utf-8", errors="replace").lower() if len(argv) > 1 else ""))
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF" and len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                        resp = reply_fn(argv)
                        if resp is None:
                            time.sleep(1.5)
                            return
                        conn.sendall(resp)
                    elif cmd == "REPLCONF":
                        conn.sendall(b"+OK\r\n")
                    elif cmd in ("PSYNC_AA", "FULLSYNC_AA"):
                        resp = reply_fn(argv)
                        if resp is not None:
                            conn.sendall(resp)
                            time.sleep(0.5)
                        else:
                            return
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        threading.Thread(target=loop, daemon=True).start()
        return port, stop, seen

    p_leg, s_leg, _ = start_custom_mock(
        lambda argv: b"-ERR Unrecognized REPLCONF option: aa-caps\r\n"
        if argv[0].upper() == b"REPLCONF"
        else f"+CONTINUE_AA {u_leg} {'2'*40} 1 1 {u_leg}:{'2'*40}:1:0\r\n".encode()
    )
    p_fut, s_fut, _ = start_custom_mock(
        lambda argv: b"+OK 1003\r\n"
        if argv[0].upper() == b"REPLCONF"
        else f"+CONTINUE_AA {u_fut} {'3'*40} 1 1 {u_fut}:{'3'*40}:1:0\r\n".encode()
    )
    p_bad, s_bad, _ = start_custom_mock(
        lambda argv: b"+OK 2\r\n" if argv[0].upper() == b"REPLCONF" else b""
    )
    p_capreq, s_capreq, _ = start_custom_mock(
        lambda argv: b"+OK 3\r\n"
        if argv[0].upper() == b"REPLCONF"
        else b"-AA_CAP_REQUIRED AA_CAP_MULTI\r\n"
    )

    try:
        with ValkeyNode(data_dir=tmp / "a", deployment_id=1, shard_uuid=u1) as a:
            with a.client() as c:
                # Future bits preserved in remote_caps, masked in negotiated_caps
                c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(p_fut), u_fut)
                wait_until(
                    lambda: any(
                        "remote_caps=0x1003" in ln and "negotiated_caps=0x3" in ln and "state=9" in ln
                        for ln in _peer_lines(a)
                    ),
                    timeout=8.0,
                    desc="future caps 0x1003 -> 0x3",
                )
                # Downgrade missing AA_CAP_BASE rejected
                c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(p_bad), u_bad)
                wait_until(
                    lambda: any("last_error=caps-mismatch" in ln for ln in _peer_lines(a)),
                    timeout=8.0,
                    desc="caps-mismatch reject",
                )
                # Legacy peer without aa-caps connects cleanly with 0x0/0x0
                c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(p_leg), u_leg)
                wait_until(
                    lambda: any(
                        "remote_caps=0x0" in ln and "negotiated_caps=0x0" in ln and "state=9" in ln
                        for ln in _peer_lines(a)
                    ),
                    timeout=8.0,
                    desc="legacy fallback 0x0/0x0",
                )
                # -AA_CAP_REQUIRED in WAIT_PSYNC
                u_cr = make_test_uuid(25)
                c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(p_capreq), u_cr)
                wait_until(
                    lambda: any("last_error=cap-required" in ln for ln in _peer_lines(a)),
                    timeout=8.0,
                    desc="cap-required backoff",
                )
                # Post-handshake REPLCONF aa-caps rejected on authenticated icr_peer
                pc_post, _ = open_authenticated_aa_peer(a, make_test_uuid(26), peer_deployment_id=6)
                try:
                    pc_post.cmd("REPLCONF", "aa-caps", "3")
                    raise AssertionError("expected post-handshake aa-caps reject")
                except (RespError, OSError, TimeoutError):
                    pass
                finally:
                    pc_post.close()

        # Unauthenticated REPLCONF aa-caps rejected on password-protected node
        with ValkeyNode(
            data_dir=tmp / "auth_a", deployment_id=1, shard_uuid=u1,
            auth_pass="secret", extra_args=["--requirepass", "secret"],
        ) as auth_a:
            raw_c = socket.create_connection(("127.0.0.1", auth_a.port), timeout=2.0)
            try:
                raw_c.sendall(encode_resp("REPLCONF", "aa-caps", "3"))
                resp = raw_c.recv(4096)
                assert b"NOAUTH" in resp or b"ERR" in resp, resp
            finally:
                raw_c.close()

        # 3-hop legacy FULLSYNC_AA recovery: A emits AA_OP_MULTI into backlog (no peers),
        # then legacy peer C connects via PSYNC_AA without aa-caps -> +FULLRESYNC_AA!
        with ValkeyNode(data_dir=tmp / "hub", deployment_id=1, shard_uuid=u1) as hub:
            with hub.client() as c:
                c.cmd("MULTI")
                c.cmd("SET", "fs:1", "one")
                c.cmd("SET", "fs:2", "two")
                c.cmd("EXEC")
            # Connect legacy peer WITHOUT sending REPLCONF aa-caps
            with hub.client(timeout=5.0) as leg_c:
                assert leg_c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", u_leg, "deployment-id", "2") == "OK"
                with hub.client() as ic:
                    info = _parse_kv(ic.cmd_str("AA", "INFO"))
                hub_sid = info["aa_shard_id"]
                hub_rep = info["aa_origin_replid"]
                hub_ep = info["aa_failover_epoch"]
                leg_c.send_raw(
                    encode_resp(
                        "PSYNC_AA", u_leg, "2" * 40, "1", "1",
                        f"{hub_sid}:{hub_rep}:{hub_ep}:0",
                    )
                )
                hdr_line = leg_c.read_line().decode("utf-8", errors="replace")
                assert hdr_line.startswith("+FULLRESYNC_AA "), f"expected FULLSYNC_AA fallback, got {hdr_line!r}"
    finally:
        s_leg.set()
        s_fut.set()
        s_bad.set()
        s_capreq.set()

    print("PASS test_new_s12_and_s13_caps_matrix_and_legacy_fullsync")


def test_new_s12_hlc_borrow_1_tick_and_legacy_fallback(tmp: Path) -> None:
    u1, u2, u_rem = make_test_uuid(31), make_test_uuid(32), make_test_uuid(33)
    with ValkeyNode(
        data_dir=tmp / "a",
        deployment_id=1,
        shard_uuid=u1,
        extra_args=["--aa-max-hlc-borrow-ms", "0"],
    ) as a:
        # Leave 1 logical tick remaining in current ms via MockAAPeerServer (replies +OK 3 to aa-caps)
        with MockAAPeerServer(u_rem, peer_deployment_id=3, peer_replid="3" * 40) as inj:
            inj.attach(a)
            now_ms = int(time.time() * 1000)
            hdr = pack_aaframe_hdr_v4(
                op_type=1, deployment_id=3, dbid=0, flags=0,
                hlc=hlc_pack(now_ms + 1500, 65533), seen_mask=0,
                shard_id=u_rem, origin_replid="3" * 40, failover_epoch=1, origin_offset=100,
            )
            inj.send_frame("AAFRAME", hdr, "SET", "seed", "1")
            _wait_key(a, "seed", "1")

            # Connected peer negotiated AA_CAP_MULTI (0x3) -> AA_OP_MULTI reserves only 1 tick and succeeds!
            with a.client() as c:
                c.cmd("MULTI")
                c.cmd("SET", "b1", "x")
                c.cmd("SET", "b2", "y")
                res = c.cmd("EXEC")
                assert res == ["OK", "OK"], res

            # FM-W4-2 / FM-W4C-1: first mutating sub-command is multi-key MSET with 1 tick left.
            now_ms = int(time.time() * 1000)
            hdr_m = pack_aaframe_hdr_v4(
                op_type=1, deployment_id=3, dbid=0, flags=0,
                hlc=hlc_pack(now_ms + 2200, 65533), seen_mask=0,
                shard_id=u_rem, origin_replid="3" * 40, failover_epoch=1, origin_offset=101,
            )
            inj.send_frame("AAFRAME", hdr_m, "SET", "seedm", "1")
            _wait_key(a, "seedm", "1")
            with a.client() as c:
                c.cmd("MULTI")
                c.cmd("MSET", "m1", "x", "m2", "y")
                c.cmd("SET", "m3", "z")
                res = c.cmd("EXEC")
                assert res == ["OK", "OK"], res
                hlcs = set()
                for mk in ("m1", "m2", "m3"):
                    meta = c.cmd_str("AA", "META", mk)
                    for tok in meta.split():
                        if tok.startswith("hlc="):
                            hlcs.add(tok)
                assert len(hlcs) == 1, f"expected 1 shared HLC for MSET+SET MULTI, got {hlcs}"
                assert c.cmd_str("GET", "m1") == "x" and c.cmd_str("GET", "m2") == "y" and c.cmd_str("GET", "m3") == "z"

            # Add unconnected peer lacking AA_CAP_MULTI -> falls back to N-tick reservation
            # and returns -TRYAGAIN when only 1 tick remains.
            with a.client() as c:
                c.cmd("AA", "PEER", "ADD", "127.0.0.1", "1", u2)
            u_rem2 = make_test_uuid(34)
            with MockAAPeerServer(u_rem2, peer_deployment_id=4, peer_replid="4" * 40) as inj2:
                inj2.attach(a)
                now_ms = int(time.time() * 1000)
                hdr2 = pack_aaframe_hdr_v4(
                    op_type=1, deployment_id=4, dbid=0, flags=0,
                    hlc=hlc_pack(now_ms + 3000, 65533), seen_mask=0,
                    shard_id=u_rem2, origin_replid="4" * 40, failover_epoch=1, origin_offset=1,
                )
                inj2.send_frame("AAFRAME", hdr2, "SET", "seed2", "1")
                _wait_key(a, "seed2", "1")
            with a.client() as c:
                c.cmd("MULTI")
                c.cmd("SET", "b3", "x")
                c.cmd("SET", "b4", "y")
                try:
                    c.cmd("EXEC")
                    raise AssertionError("expected -TRYAGAIN on 2-tick legacy fallback with 1 tick remaining")
                except RespError as e:
                    assert "TRYAGAIN" in str(e), str(e)

    print("PASS test_new_s12_hlc_borrow_1_tick_and_legacy_fallback")


def test_new_s13_rdb236_diag(tmp: Path) -> None:
    # Build minimal RDB v82 file containing RDB_OPCODE_AA_ORIGIN_LINEAGE (236) ver=5
    def _crc64(data: bytes) -> int:
        poly = 0xAD93D23594C935A9
        mask = 0xFFFFFFFFFFFFFFFF
        crc = 0
        for b in data:
            i = 1
            while i & 0xFF:
                bit = bool(crc & 0x8000000000000000)
                if b & i:
                    bit = not bit
                crc = (crc << 1) & mask
                if bit:
                    crc ^= poly
                i <<= 1
        return crc

    buf = bytearray()
    buf += b"VALKEY082"
    buf += bytes([236, 5])  # opcode 236, unsupported version 5
    buf += bytes([255])
    buf += struct.pack("<Q", _crc64(bytes(buf)))
    rdb_path = tmp / "bad236.rdb"
    rdb_path.write_bytes(bytes(buf))
    res = subprocess.run([str(CHECK_RDB_BIN), str(rdb_path)], text=True, capture_output=True)
    combined = res.stdout + res.stderr
    assert res.returncode != 0
    assert "supported: v3 read-only, v4 read/write; upgrade node before loading" in combined, combined
    print("PASS test_new_s13_rdb236_diag")


def test_new_s13_wait_caps_timeout_and_online_cap_required(tmp: Path) -> None:
    def start_scripted_mock(handler):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.2)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def accept_loop() -> None:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                t = threading.Thread(target=handler, args=(conn, stop), daemon=True)
                t.start()

        threading.Thread(target=accept_loop, daemon=True).start()
        return port, stop, srv

    # (a) Non-fenced WAIT_CAPS handshake timeout (AA_PEER_HANDSHAKE_TIMEOUT_MS == 10000ms)
    def stall_caps_handler(conn: socket.socket, stop: threading.Event) -> None:
        buf = bytearray()
        conn.settimeout(2.0)
        try:
            while not stop.is_set():
                try:
                    argv = read_resp_command_from_sock(conn, buf)
                except socket.timeout:
                    continue
                except (OSError, EOFError, ValueError):
                    break
                if not argv:
                    break
                cmd = argv[0].decode("ascii", errors="replace").upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "REPLCONF" and len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                    # Intentionally stall without replying to trigger WAIT_CAPS timeout.
                    stop.wait(timeout=15.0)
                    break
                elif cmd == "REPLCONF":
                    conn.sendall(b"+OK\r\n")
                else:
                    break
        except OSError:
            pass
        finally:
            conn.close()

    # (b) -AA_CAP_REQUIRED received while ONLINE resets link with last_error=cap-required
    u_to, u_on = make_test_uuid(51), make_test_uuid(52)
    on_replid = "5" * 40
    sent_cap_req = threading.Event()

    def online_cap_req_handler(conn: socket.socket, stop: threading.Event) -> None:
        buf = bytearray()
        conn.settimeout(2.0)
        try:
            while not stop.is_set():
                try:
                    argv = read_resp_command_from_sock(conn, buf)
                except socket.timeout:
                    continue
                except (OSError, EOFError, ValueError):
                    break
                if not argv:
                    break
                cmd = argv[0].decode("ascii", errors="replace").upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "REPLCONF" and len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                    conn.sendall(b"+OK 3\r\n")
                elif cmd == "REPLCONF":
                    conn.sendall(b"+OK\r\n")
                elif cmd == "PSYNC_AA":
                    conn.sendall(f"+CONTINUE_AA {u_on} {on_replid} 1 1 {u_on}:{on_replid}:1:0\r\n".encode("ascii"))
                    if not sent_cap_req.is_set():
                        time.sleep(0.3)
                        conn.sendall(b"-AA_CAP_REQUIRED AA_CAP_MULTI\r\n")
                        sent_cap_req.set()
                        time.sleep(0.3)
                    return
                else:
                    break
        except OSError:
            pass
        finally:
            conn.close()

    p_to, s_to, srv_to = start_scripted_mock(stall_caps_handler)
    p_on, s_on, srv_on = start_scripted_mock(online_cap_req_handler)
    try:
        with ValkeyNode(data_dir=tmp / "a", deployment_id=1, shard_uuid=make_test_uuid(50)) as a:
            with a.client() as c:
                c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(p_on), u_on)
                wait_until(
                    lambda: any("last_error=cap-required" in ln for ln in _peer_lines(a)),
                    timeout=8.0,
                    desc="ONLINE -AA_CAP_REQUIRED recorded last_error=cap-required",
                )
                c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(p_to), u_to)
                wait_until(
                    lambda: any("last_error=handshake-timeout" in ln for ln in _peer_lines(a)),
                    timeout=14.0,
                    desc="WAIT_CAPS stalled handshake timed out with last_error=handshake-timeout",
                )
    finally:
        s_to.set()
        s_on.set()
        srv_to.close()
        srv_on.close()

    print("PASS test_new_s13_wait_caps_timeout_and_online_cap_required")


def test_new_s14_observability_checklist_and_tls_expiry(tmp: Path) -> None:
    u1, u2 = make_test_uuid(41), make_test_uuid(42)
    b_port = alloc_free_port()
    with ValkeyNode(data_dir=tmp / "a", deployment_id=1, shard_uuid=u1) as a, \
         ValkeyNode(data_dir=tmp / "b", port=b_port, deployment_id=2, shard_uuid=u2) as b:
        with a.client() as c:
            c.cmd("CONFIG", "SET", "latency-monitor-threshold", "1")
            c.cmd("CONFIG", "SET", "commandlog-execution-slower-than", "0")
        with b.client() as cb:
            cb.cmd("CONFIG", "SET", "latency-monitor-threshold", "1")
        connect_mesh([a, b])
        _wait_all_caps_online([a, b])

        with a.client() as c:
            for i in range(100):
                c.cmd("SET", f"obs:{i}", "x" * 64)
            # Trigger a large AA_OP_MULTI batch so aa_multi_apply / aa_lineage_fsync exceeds 1 ms.
            c.cmd("MULTI")
            for i in range(2500):
                c.cmd("SET", f"lat:{i}", "v" * 256)
            c.cmd("EXEC")
        _wait_key(b, "obs:99", "x" * 64)
        _wait_key(b, "lat:2499", "v" * 256)

        # Verify at least one aa_* latency event recorded with realistic ms magnitude (< 1000 ms).
        aa_lat: dict[str, int] = {}
        for node in (a, b):
            with node.client() as nc:
                rows = nc.cmd("LATENCY", "LATEST")
                for row in rows or []:
                    ev = row[0].decode("utf-8", errors="replace") if isinstance(row[0], bytes) else str(row[0])
                    if ev.startswith("aa_"):
                        aa_lat[ev] = int(row[2])
        assert aa_lat, "expected at least one aa_* event in LATENCY LATEST"
        for ev, ms in aa_lat.items():
            assert 1 <= ms < 1000, f"unrealistic latency magnitude for {ev}: {ms}ms (expected microsecond scaling)"

        st = _status_aa(a)
        assert st["status"] == "ok", st
        for k in (
            "aa_enabled", "aa_deployment_id", "aa_shard_id", "role",
            "aa_fenced", "peers_total", "peers_online", "max_bytes_behind",
            "max_hlc_lag_ms", "max_last_ack_age_ms", "aa_metadata_mem_total_bytes",
            "aa_partial_mset_del_stall_total", "aa_paused_icr_peer_count",
            "aa_spoofed_admin_aaframe_total", "aa_dropped_bad_dbid_total",
            "aa_tls_cert_expiry_seconds",
        ):
            assert k in st, f"missing {k} in AA STATUS: {st}"

        info_aa = _info_aa(a)
        with a.client() as c:
            info_rep = _parse_kv(c.cmd_str("INFO", "replication_aa"))
        for k in (
            "aa_spoofed_admin_aaframe_total", "aa_dropped_bad_dbid_total",
            "aa_partial_mset_del_stall_total", "aa_paused_icr_peer_count",
            "aa_tls_cert_expiry_seconds",
        ):
            assert k in info_aa, f"missing {k} in AA INFO"
            assert k in info_rep, f"missing {k} in INFO replication_aa"
        assert info_aa["aa_tls_cert_expiry_seconds"] == "-1"
        assert info_rep["aa_tls_cert_expiry_seconds"] == "-1"

        lines = _peer_lines(a)
        assert len(lines) == 1
        kv = _parse_peer_kv(lines[0])
        for k in (
            "bytes_behind", "hlc_lag_ms", "last_ack_age_ms", "last_frame_recv_age_ms",
            "ctrl_bytes_sent_total", "frame_bytes_sent_total", "bytes_sent_total",
            "bytes_recv_total", "reconnect_count", "next_connect_in_ms",
            "remote_caps", "negotiated_caps",
        ):
            assert k in kv, f"missing {k} in AA PEER LIST: {lines[0]}"
        assert int(kv["frame_bytes_sent_total"]) > 0, kv
        assert int(kv["bytes_sent_total"]) >= int(kv["frame_bytes_sent_total"]), kv
        assert int(kv["bytes_sent_total"]) == int(kv["ctrl_bytes_sent_total"]) + int(kv["frame_bytes_sent_total"]), kv

        # Verify COMMANDLOG works cleanly
        with a.client() as c:
            cl = c.cmd("COMMANDLOG", "GET", "10", "SLOW")
            assert isinstance(cl, list) and len(cl) > 0

        # Stop b -> status becomes degraded; restart b -> reconnect_count >= 1
        b.stop(cleanup_dir=False)
        wait_until(lambda: _status_aa(a)["status"] == "degraded", timeout=8.0, desc="AA STATUS degraded")
        with ValkeyNode(data_dir=tmp / "b", port=b_port, deployment_id=2, shard_uuid=u2) as b2:
            with b2.client() as cb2:
                cb2.cmd("AA", "PEER", "ADD", "127.0.0.1", str(a.port), u1)
            wait_until(
                lambda: len(_peer_lines(a)) == 1
                and _parse_peer_kv(_peer_lines(a)[0]).get("state") == "9"
                and int(_parse_peer_kv(_peer_lines(a)[0]).get("reconnect_count", "0")) >= 1,
                timeout=10.0,
                desc="reconnect_count >= 1 after peer restart",
            )

    # Verify aa_tls_cert_expiry_seconds > 0 under valid TLS
    ca_crt, srv_crt, srv_key, ssl_ctx = generate_test_tls_certs(tmp / "certs")
    tls_port = alloc_free_port()
    tls_args = [
        "--tls-replication", "yes",
        "--tls-cert-file", str(srv_crt),
        "--tls-key-file", str(srv_key),
        "--tls-ca-cert-file", str(ca_crt),
        "--tls-auth-clients", "yes",
    ]
    with ValkeyNode(
        data_dir=tmp / "tlsnode",
        deployment_id=1,
        shard_uuid=u1,
        allow_insecure_plaintext=False,
        tls_port=tls_port,
        tls_ssl_ctx=ssl_ctx,
        extra_args=tls_args,
    ) as tn:
        exp = int(_info_aa(tn)["aa_tls_cert_expiry_seconds"])
        assert exp > 0, f"expected positive TLS cert expiry, got {exp}"

    print("PASS test_new_s14_observability_checklist_and_tls_expiry")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="valkey_w4_e2e_") as td:
        tmp = Path(td)
        tests = [
            test_new_s12_atomic_multi_single_hlc_and_coalescing,
            test_new_s12_mixed_multi_crdt_and_keyspace,
            test_new_s12_and_s13_caps_matrix_and_legacy_fullsync,
            test_new_s12_hlc_borrow_1_tick_and_legacy_fallback,
            test_new_s13_rdb236_diag,
            test_new_s13_wait_caps_timeout_and_online_cap_required,
            test_new_s14_observability_checklist_and_tls_expiry,
        ]
        for idx, fn in enumerate(tests):
            sub = tmp / f"t{idx}"
            sub.mkdir(parents=True, exist_ok=True)
            fn(sub)
    print(f"ALL WAVE 4 E2E TESTS PASSED ({len(tests)}/{len(tests)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

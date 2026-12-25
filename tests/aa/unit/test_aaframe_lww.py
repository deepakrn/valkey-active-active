#!/usr/bin/env python3
"""Live valkey-server test for AAFRAME v4 validation and AA_OP_LWW_BLIND apply.

Run from repository root:
  python3 tests/aa/unit/test_aaframe_lww.py src/valkey-server
"""
import socket
import struct
import subprocess
import sys
import tempfile
import time

AA_OP_LWW_BLIND = 0x01
AA_SHARD_ID_UUID4 = 1
AA_FLAG_HAS_VAL_HLC = 1 << 4
UUID_R2 = bytes.fromhex("22222222222242228222222222222222") + b"\x00\x00\x00\x00"
UUID_R3 = bytes.fromhex("33333333333343338333333333333333") + b"\x00\x00\x00\x00"
REPLID_R2 = b"2" * 40
REPLID_R3 = b"3" * 40


def pack_hlc(ms, logical=0):
    return (ms << 16) | (logical & 0xFFFF)


def pack_hdr_v4(op_type, deployment_id, dbid, flags, hlc, seen_mask=0, epoch=1, offset=0,
                kind=AA_SHARD_ID_UUID4, raw=UUID_R2, replid=REPLID_R2, reserved=b"\x00\x00\x00"):
    return struct.pack(
        "<BBHHHQQQQB3s20s40s",
        4, op_type, deployment_id, dbid, flags, hlc, seen_mask, epoch, offset,
        kind, reserved, raw, replid,
    )


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def resp_cmd(sock, *args):
    buf = f"*{len(args)}\r\n".encode()
    for a in args:
        b = a if isinstance(a, bytes) else str(a).encode()
        buf += f"${len(b)}\r\n".encode() + b + b"\r\n"
    sock.sendall(buf)
    f = sock.makefile("rb")
    line = f.readline()
    prefix, body = line[:1], line[1:].rstrip(b"\r\n")
    if prefix == b"+":
        return ("+", body.decode())
    if prefix == b"-":
        return ("-", body.decode())
    if prefix == b":":
        return (":", int(body))
    if prefix == b"$":
        n = int(body)
        if n < 0:
            return ("$", None)
        data = f.read(n)
        f.read(2)
        return ("$", data)
    if prefix == b"*":
        count = int(body)
        if count < 0:
            return ("*", None)
        items = []
        for _ in range(count):
            hdr = f.readline()
            hp, hb = hdr[:1], hdr[1:].rstrip(b"\r\n")
            if hp == b"$":
                n = int(hb)
                if n < 0:
                    items.append(None)
                else:
                    items.append(f.read(n))
                    f.read(2)
            elif hp in (b"+", b"-"):
                items.append(hb.decode())
            elif hp == b":":
                items.append(int(hb))
            else:
                raise RuntimeError(f"Unexpected array element RESP: {hdr!r}")
        return ("*", items)
    raise RuntimeError(f"Unexpected RESP: {line!r}")


def wait_ping(port, proc, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
                if resp_cmd(s, "PING") == ("+", "PONG"):
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("timed out waiting for server")


def with_server(server_bin, tmpdir, extra_args, fn):
    port = free_port()
    proc = subprocess.Popen(
        [server_bin, "--port", str(port), "--dir", tmpdir,
         "--save", "", "--appendonly", "no", "--unixsocket", ""] + extra_args,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        wait_ping(port, proc)
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            fn(s)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def main():
    server_bin = sys.argv[1]
    now_ms = int(time.time() * 1000)
    with tempfile.TemporaryDirectory(prefix="aa_lww_") as tmpdir:
        # 1. Disabled mode rejects AAFRAME.
        def check_disabled(s):
            t, msg = resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms)), "SET", "k", "v")
            assert t == "-" and "not enabled" in msg, (t, msg)
            print("  PASS disabled_rejects_aaframe")

        with_server(server_bin, tmpdir, ["--aa-enabled", "no"], check_disabled)

        # 2. Enabled default requires TLS (fail-closed plaintext rejection).
        def check_tls_required(s):
            t, msg = resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms)), "SET", "k", "v")
            assert t == "-" and "TLS required" in msg, (t, msg)
            print("  PASS tls_required_by_default")

        with_server(server_bin, tmpdir, ["--aa-enabled", "yes", "--aa-deployment-id", "1"], check_tls_required)

        # 3. Core validation & AA_OP_LWW_BLIND semantics on loopback plaintext opt-in.
        def check_lww(s):
            # Reject legacy v1 (24 B), v2 (80 B), v3 (96 B) headers.
            for legacy_len in (24, 80, 96):
                t, msg = resp_cmd(s, "AAFRAME", b"\x01" * legacy_len, "SET", "k", "v")
                assert t == "-" and "rejected under proto v4" in msg, (legacy_len, t, msg)
            # Reject non-zero reserved bytes and invalid deployment_id/shard_id.
            t, msg = resp_cmd(
                s, "AAFRAME",
                pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms), reserved=b"\x01\x00\x00"),
                "SET", "k", "v",
            )
            assert t == "-" and "reserved" in msg, (t, msg)
            t, msg = resp_cmd(
                s, "AAFRAME",
                pack_hdr_v4(AA_OP_LWW_BLIND, 0, 0, 0, pack_hlc(now_ms)),
                "SET", "k", "v",
            )
            assert t == "-" and "invalid AAFRAME deployment_id" in msg, (t, msg)

            # Newer write wins; older write ignored; exact replay idempotent.
            h_new = pack_hlc(now_ms + 200, 1)
            h_old = pack_hlc(now_ms + 100, 1)
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_new), "SET", "k", "winner") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", b"winner")
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 3, 0, 0, h_old, raw=UUID_R3, replid=REPLID_R3), "SET", "k", "stale") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", b"winner")
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_new), "SET", "k", "winner") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", b"winner")

            # Equal (hlc, deployment_id) payload tie-break picks deterministically ("zzz" > "aaa").
            h_tie = pack_hlc(now_ms + 300, 5)
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_tie), "SET", "tie", "zzz") == ("+", "OK")
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_tie), "SET", "tie", "aaa") == ("+", "OK")
            assert resp_cmd(s, "GET", "tie") == ("$", b"zzz")

            # Self-region seen_mask bit loop guard ignores frame cleanly.
            h_loop = pack_hlc(now_ms + 400, 1)
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_loop, seen_mask=1), "SET", "k", "looped") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", b"winner")

            # Local DEL tombstone blocks stale write and yields to newer write.
            assert resp_cmd(s, "DEL", "k") == (":", 1)
            assert resp_cmd(s, "GET", "k") == ("$", None)
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 150)), "SET", "k", "zombie") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", None)
            assert resp_cmd(s, "AAFRAME", pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 1000)), "SET", "k", "reborn") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", b"reborn")

            # Inline-TTL HAS_VAL_HLC uses val_hlc against tombstone (never resurrects newer DEL).
            assert resp_cmd(s, "DEL", "k") == (":", 1)
            val_hlc_le = struct.pack("<Q", pack_hlc(now_ms + 50))
            assert resp_cmd(
                s, "AAFRAME",
                pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, AA_FLAG_HAS_VAL_HLC, pack_hlc(now_ms + 1500)),
                val_hlc_le, "SET", "k", "stale-val-fresh-ttl",
            ) == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", None)

            # PXAT applies deterministic absolute expiration.
            exp_ms = now_ms + 30000
            assert resp_cmd(
                s, "AAFRAME",
                pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 1600)),
                "SET", "tk", "tv", "PXAT", str(exp_ms),
            ) == ("+", "OK")
            t, pttl = resp_cmd(s, "PTTL", "tk")
            assert t == ":" and 1000 < pttl <= 30000, (t, pttl)

            # RESTORE with ABSTTL works (exercises aaRdbTypeToObjType).
            assert resp_cmd(s, "SET", "rsrc", "hello-restore") == ("+", "OK")
            t, dump = resp_cmd(s, "DUMP", "rsrc")
            assert t == "$" and dump is not None
            assert resp_cmd(
                s, "AAFRAME",
                pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 1700)),
                "RESTORE", "rdst", "0", dump, "REPLACE", "ABSTTL",
            ) == ("+", "OK")
            assert resp_cmd(s, "GET", "rdst") == ("$", b"hello-restore")
            # Excessive skew emits REPLCONF aa-skew and closes without applying.
            t, vals = resp_cmd(
                s, "AAFRAME",
                pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 600000)),
                "SET", "skewk", "bad",
            )
            assert t == "*" and vals and len(vals) == 4 and vals[0] == b"REPLCONF" and vals[1] == b"aa-skew", (t, vals)
            with socket.create_connection(s.getpeername(), timeout=2.0) as s2:
                assert resp_cmd(s2, "GET", "skewk") == ("$", None)
            print("  PASS aaframe_v4_lww_and_anti_resurrection")

        with_server(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-allow-insecure-plaintext", "yes"],
            check_lww,
        )

    print("PASS test_aaframe_lww (3/3 live server cases)")


if __name__ == "__main__":
    main()

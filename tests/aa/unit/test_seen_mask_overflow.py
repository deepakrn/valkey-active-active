#!/usr/bin/env python3
"""Live-server test for seen_mask (regions 1-64) and overflow trailer (65+).

Run (from repository root):
  python3 tests/aa/unit/test_seen_mask_overflow.py src/valkey-server
"""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

AA_OP_LWW_BLIND = 1
AA_FLAG_HAS_VAL_HLC = 1 << 4
AA_FLAG_HAS_DEPLOYMENT_OVERFLOW = 1 << 5
AA_SHARD_ID_UUID4 = 1


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def encode_cmd(*args) -> bytes:
    out = [f"*{len(args)}\r\n".encode()]
    for a in args:
        b = a if isinstance(a, (bytes, bytearray)) else str(a).encode()
        out.append(f"${len(b)}\r\n".encode() + b + b"\r\n")
    return b"".join(out)


def read_line(sock: socket.socket) -> bytes:
    buf = bytearray()
    while not buf.endswith(b"\r\n"):
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF")
        buf.extend(ch)
    return bytes(buf[:-2])


def read_resp(sock: socket.socket):
    line = read_line(sock)
    t, body = line[:1], line[1:]
    if t in (b"+", b"-"):
        return t.decode(), body.decode(errors="replace")
    if t == b":":
        return ":", int(body)
    if t == b"$":
        n = int(body)
        if n < 0:
            return "$", None
        data = bytearray()
        while len(data) < n + 2:
            chunk = sock.recv(n + 2 - len(data))
            if not chunk:
                raise ConnectionError("EOF")
            data.extend(chunk)
        return "$", bytes(data[:n])
    raise AssertionError(f"unexpected RESP type: {line!r}")


def pack_hdr_v4(op, deployment_id, flags, hlc, seen_mask, offset, sid=None, replid=None) -> bytes:
    sid = sid or (b"\x01" + b"\x00" * 14 + b"\x02")
    replid = replid or (b"a" * 40)
    hdr = struct.pack(
        "<BBHHHQQQQB3s20s40s",
        4,
        op,
        deployment_id,
        0,
        flags,
        hlc,
        seen_mask,
        1,
        offset,
        AA_SHARD_ID_UUID4,
        b"\x00\x00\x00",
        sid + b"\x00\x00\x00\x00",
        replid,
    )
    assert len(hdr) == 104
    return hdr


def hlc_now() -> int:
    return (int(time.time() * 1000) << 16) + 1


def start_server(bin_path: str, tmpdir: str, deployment_id: int):
    port = free_port()
    proc = subprocess.Popen(
        [
            bin_path,
            "--port", str(port),
            "--bind", "127.0.0.1",
            "--dir", tmpdir,
            "--save", "",
            "--appendonly", "no",
            "--aa-enabled", "yes",
            "--aa-deployment-id", str(deployment_id),
            "--aa-allow-insecure-plaintext", "yes",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
            s.sendall(encode_cmd("PING"))
            assert read_resp(s) == ("+", "PONG")
            return proc, port, s
        except OSError:
            time.sleep(0.05)
    proc.terminate()
    raise RuntimeError(f"server failed to start: {proc.stderr.read().decode(errors='replace')}")


def cmd(sock: socket.socket, *args):
    sock.sendall(encode_cmd(*args))
    return read_resp(sock)


def expect_closed_on_frame(port: int, *args):
    s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    try:
        s.sendall(encode_cmd(*args))
        try:
            resp = read_resp(s)
            raise AssertionError(f"expected connection close, got {resp!r}")
        except ConnectionError:
            return
    finally:
        s.close()


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <valkey-server>", file=sys.stderr)
        sys.exit(2)
    bin_path = sys.argv[1]

    with tempfile.TemporaryDirectory() as td:
        # Case 1: region 64 loop guard via seen_mask bit 63.
        td64 = os.path.join(td, "r64"); os.makedirs(td64)
        p1, port1, s1 = start_server(bin_path, td64, 64)
        try:
            base = hlc_now()
            hdr_drop = pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, base, 1 << 63, 1)
            assert cmd(s1, "AAFRAME", hdr_drop, "SET", "m64", "dropped") == ("+", "OK")
            assert cmd(s1, "GET", "m64") == ("$", None)

            hdr_apply = pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, base + 1, 1 << 62, 2)
            assert cmd(s1, "AAFRAME", hdr_apply, "SET", "m64", "applied") == ("+", "OK")
            assert cmd(s1, "GET", "m64") == ("$", b"applied")
            print("  PASS seen_mask_deployment_64")
        finally:
            s1.close()
            p1.terminate()
            p1.wait(timeout=5)

        # Case 2: region 65 loop guard and validation via wire-only overflow trailer.
        td65 = os.path.join(td, "r65"); os.makedirs(td65)
        p2, port2, s2 = start_server(bin_path, td65, 65)
        try:
            base = hlc_now()
            ov_self = struct.pack("<H", 65)
            hdr_self = pack_hdr_v4(AA_OP_LWW_BLIND, 2, AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base, 0, 1)
            assert cmd(s2, "AAFRAME", hdr_self, ov_self, "SET", "m65", "dropped") == ("+", "OK")
            assert cmd(s2, "GET", "m65") == ("$", None)

            ov_other = struct.pack("<H", 66)
            val_hlc = struct.pack("<Q", base + 1)
            hdr_other = pack_hdr_v4(
                AA_OP_LWW_BLIND, 2, AA_FLAG_HAS_VAL_HLC | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base + 1, 0, 2
            )
            assert cmd(s2, "AAFRAME", hdr_other, val_hlc, ov_other, "SET", "m65", "applied") == ("+", "OK")
            assert cmd(s2, "GET", "m65") == ("$", b"applied")
            print("  PASS overflow_deployment_65_loop_and_apply")

            # Missing overflow bulk string returns error without applying.
            hdr_ov = pack_hdr_v4(
                AA_OP_LWW_BLIND, 2, AA_FLAG_HAS_VAL_HLC | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base + 2, 0, 3
            )
            t, msg = cmd(s2, "AAFRAME", hdr_ov, struct.pack("<Q", base + 2))
            assert t == "-" and "deployment_overflow" in msg, (t, msg)
            assert cmd(s2, "GET", "bad") == ("$", None)

            # Odd length, region <= 64, 65535, duplicate, and >64 entries close link fail-closed.
            bad_overflows = [
                b"\x41",
                struct.pack("<H", 64),
                struct.pack("<H", 65535),
                struct.pack("<HH", 70, 70),
                struct.pack("<" + "H" * 65, *range(65, 130)),
            ]
            for i, bad in enumerate(bad_overflows):
                h = pack_hdr_v4(AA_OP_LWW_BLIND, 2, AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base + 10 + i, 0, 10 + i)
                expect_closed_on_frame(port2, "AAFRAME", h, bad, "SET", f"bad{i}", "v")
            assert cmd(s2, "GET", "bad0") == ("$", None)
            print("  PASS overflow_malformed_fail_closed")
        finally:
            s2.close()
            p2.terminate()
            p2.wait(timeout=5)

    print("PASS test_seen_mask_overflow (3/3 live server cases)")


if __name__ == "__main__":
    main()

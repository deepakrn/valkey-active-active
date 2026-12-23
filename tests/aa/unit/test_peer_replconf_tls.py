#!/usr/bin/env python3
"""Live-server test for REPLCONF aa-*, TLS enforcement, v1-compat rejection, and aa-peer obuf limits.

Run (from repository root):
  python3 tests/aa/unit/test_peer_replconf_tls.py src/valkey-server
"""

import socket
import subprocess
import sys
import tempfile
import time

SELF_UUID = "11111111-1111-4111-8111-111111111111"
PEER_UUID = "22222222-2222-4222-8222-222222222222"
REPLID = "a" * 40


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
    if t == b"*":
        n = int(body)
        return "*", [read_resp(sock) for _ in range(n)]
    raise AssertionError(f"unexpected RESP type: {line!r}")


def cmd(sock: socket.socket, *args):
    sock.sendall(encode_cmd(*args))
    return read_resp(sock)


def with_server(bin_path: str, tmpdir: str, extra_args, fn):
    port = free_port()
    proc = subprocess.Popen(
        [bin_path, "--port", str(port), "--bind", "127.0.0.1", "--dir", tmpdir,
         "--save", "", "--appendonly", "no"] + list(extra_args),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.time() + 10.0
    sock = None
    try:
        while time.time() < deadline:
            try:
                sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                assert cmd(sock, "PING") == ("+", "PONG")
                break
            except OSError:
                if sock:
                    sock.close()
                    sock = None
                time.sleep(0.05)
        if sock is None:
            raise RuntimeError(f"server failed: {proc.stderr.read().decode(errors='replace')}")
        fn(sock, port)
    finally:
        if sock:
            sock.close()
        proc.terminate()
        proc.wait(timeout=5)


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <valkey-server>", file=sys.stderr)
        sys.exit(2)
    bin_path = sys.argv[1]

    with tempfile.TemporaryDirectory() as td:
        # 1. Disabled mode rejects REPLCONF aa-* and exposes aa-peer obuf class.
        def check_disabled(s, _port):
            t, msg = cmd(s, "REPLCONF", "aa-proto", "4")
            assert t == "-" and "not enabled" in msg, (t, msg)
            t, vals = cmd(s, "CONFIG", "GET", "client-output-buffer-limit")
            assert t == "*" and vals[1][0] == "$", (t, vals)
            obuf = vals[1][1].decode()
            assert "aa-peer 536870912 134217728 60" in obuf, obuf
            assert cmd(s, "CONFIG", "SET", "client-output-buffer-limit",
                       "aa-peer 67108864 16777216 30") == ("+", "OK")
            t, vals = cmd(s, "CONFIG", "GET", "client-output-buffer-limit")
            assert "aa-peer 67108864 16777216 30" in vals[1][1].decode()
            print("  PASS disabled_and_aa_peer_obuf")

        with_server(bin_path, td, ["--aa-enabled", "no"], check_disabled)

        # 2. Enabled default requires TLS for REPLCONF aa-*.
        def check_tls_default(s, _port):
            for args in (
                ("REPLCONF", "aa-proto", "4"),
                ("REPLCONF", "aa-peer", PEER_UUID),
                ("REPLCONF", "region-id", "2"),
                ("REPLCONF", "replid", REPLID),
                ("REPLCONF", "epoch", "1"),
                ("REPLCONF", "aa-slots", "0-100"),
                ("REPLCONF", "aa-skew", PEER_UUID, "100"),
                ("REPLCONF", "aa-moved", "0", "127.0.0.1", "6379", "1"),
            ):
                t, msg = cmd(s, *args)
                assert t == "-" and "TLS required" in msg, (args, t, msg)
            t, msg = cmd(s, "CONFIG", "SET", "aa-allow-v1-compat", "yes")
            assert t == "-" and "aa-allow-v1-compat" in msg, (t, msg)
            print("  PASS tls_required_and_v1_compat_rejected")

        with_server(
            bin_path, td,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", SELF_UUID],
            check_tls_default,
        )

        # 3. Handshake validation & duplicate self shard_id collision under loopback plaintext opt-in.
        def check_handshake(s, port):
            assert cmd(s, "REPLCONF", "aa-proto", "4", "aa-peer", PEER_UUID,
                       "region-id", "2", "replid", REPLID, "epoch", "3",
                       "aa-slots", "0-100,200") == ("+", "OK")
            # Invalid values fail closed.
            for args in (
                ("REPLCONF", "aa-proto", "3"),
                ("REPLCONF", "aa-peer", "not-a-uuid"),
                ("REPLCONF", "region-id", "0"),
                ("REPLCONF", "region-id", "65535"),
                ("REPLCONF", "replid", "BAD"),
                ("REPLCONF", "epoch", "-1"),
                ("REPLCONF", "aa-slots", "0,1"),
                ("REPLCONF", "aa-skew", PEER_UUID, "123"),
                ("REPLCONF", "aa-moved", "0", "127.0.0.1", "6379", "1"),
            ):
                t, _ = cmd(s, *args)
                assert t == "-", (args, t)

            # Cross-region collision with self shard_id returns -DUPLICATE_SHARD_ID.
            s2 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                t, msg = cmd(s2, "REPLCONF", "aa-peer", SELF_UUID, "region-id", "9")
                assert t == "-" and "DUPLICATE_SHARD_ID" in msg, (t, msg)
            finally:
                s2.close()
            print("  PASS replconf_handshake_and_duplicate_reject")

        with_server(
            bin_path, td,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", SELF_UUID,
             "--aa-allow-insecure-plaintext", "yes"],
            check_handshake,
        )

    print("PASS test_peer_replconf_tls (3/3 live server cases)")


if __name__ == "__main__":
    main()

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
        # 1. Disabled mode rejects REPLCONF aa-* (including deployment-id/region-id) and exposes aa-peer obuf class.
        def check_disabled(s, _port):
            t, msg = cmd(s, "REPLCONF", "aa-proto", "4")
            assert t == "-" and "not enabled" in msg, (t, msg)
            for opt in ("deployment-id", "region-id"):
                t, msg = cmd(s, "REPLCONF", opt, "2")
                assert t == "-" and "not enabled" in msg, (opt, t, msg)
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
                ("REPLCONF", "deployment-id", "2"),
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

        # 3. Handshake validation, dual-spelling conflicts, framing, and duplicate shard_id collision.
        def check_handshake(s, port):
            assert cmd(s, "REPLCONF", "aa-proto", "4", "aa-peer", PEER_UUID,
                       "deployment-id", "2", "region-id", "2", "replid", REPLID, "epoch", "3",
                       "aa-slots", "0-100,200") == ("+", "OK")
            # Invalid values fail closed.
            for args in (
                ("REPLCONF", "aa-proto", "3"),
                ("REPLCONF", "aa-peer", "not-a-uuid"),
                ("REPLCONF", "deployment-id", "0"),
                ("REPLCONF", "deployment-id", "65535"),
                ("REPLCONF", "deployment-id", "-1"),
                ("REPLCONF", "deployment-id", ""),
                ("REPLCONF", "deployment-id", "abc"),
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

            # Same-command and split-command conflicts (cross-alias & repeated identical option).
            for seq in (
                [("REPLCONF", "deployment-id", "2", "region-id", "3")],
                [("REPLCONF", "region-id", "3", "deployment-id", "2")],
                [("REPLCONF", "deployment-id", "2", "deployment-id", "3")],
                [("REPLCONF", "region-id", "2", "region-id", "3")],
                [("REPLCONF", "deployment-id", "2"), ("REPLCONF", "region-id", "3")],
                [("REPLCONF", "region-id", "2"), ("REPLCONF", "deployment-id", "3")],
                [("REPLCONF", "deployment-id", "2"), ("REPLCONF", "deployment-id", "3")],
                [("REPLCONF", "region-id", "2"), ("REPLCONF", "region-id", "3")],
            ):
                sc = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    if len(seq) == 2:
                        assert cmd(sc, *seq[0]) == ("+", "OK"), seq
                    t, msg = cmd(sc, *seq[-1])
                    assert t == "-" and "conflicting" in msg.lower(), (seq, t, msg)
                finally:
                    sc.close()

            # Bad length framing ($9 for "deployment-id") must fail closed.
            sf = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                sf.sendall(b"*3\r\n$8\r\nREPLCONF\r\n$9\r\ndeployment-id\r\n$1\r\n2\r\n")
                t, _ = read_resp(sf)
                assert t == "-", f"expected error on bad length framing, got {t}"
            finally:
                sf.close()

            # Cross-deployment collision with self shard_id returns -DUPLICATE_SHARD_ID in both option orders.
            for args in (
                ("REPLCONF", "aa-peer", SELF_UUID, "deployment-id", "9"),
                ("REPLCONF", "deployment-id", "9", "aa-peer", SELF_UUID),
                ("REPLCONF", "aa-peer", SELF_UUID, "region-id", "9"),
                ("REPLCONF", "region-id", "9", "aa-peer", SELF_UUID),
            ):
                s2 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    t, msg = cmd(s2, *args)
                    assert t == "-" and "DUPLICATE_SHARD_ID" in msg, (args, t, msg)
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

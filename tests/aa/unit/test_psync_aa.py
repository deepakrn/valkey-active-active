#!/usr/bin/env python3
"""Live-server test for PSYNC_AA partial sync negotiation and fail-closed guards.

Run (from repository root):
  python3 tests/aa/unit/test_psync_aa.py src/valkey-server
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
        # 1. Disabled mode rejects PSYNC_AA.
        def check_disabled(s, _port):
            t, msg = cmd(s, "PSYNC_AA", PEER_UUID, "0")
            assert t == "-" and "not enabled" in msg, (t, msg)
            print("  PASS disabled_rejects_psync_aa")

        with_server(bin_path, td, ["--aa-enabled", "no"], check_disabled)

        # 2. Enabled default requires TLS.
        def check_tls(s, _port):
            t, msg = cmd(s, "PSYNC_AA", PEER_UUID, "0")
            assert t == "-" and "TLS required" in msg, (t, msg)
            print("  PASS tls_required_for_psync_aa")

        with_server(
            bin_path, td,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", SELF_UUID],
            check_tls,
        )

        # 3. Handshake gating, self-collision, fullsync fallback, and +CONTINUE_AA partial sync.
        def check_negotiation(s, port):
            # Missing prior REPLCONF fails closed.
            t, msg = cmd(s, "PSYNC_AA", PEER_UUID, "0")
            assert t == "-" and "REPLCONF" in msg, (t, msg)

            assert cmd(s, "REPLCONF", "aa-proto", "4", "aa-peer", PEER_UUID,
                       "region-id", "2", "replid", REPLID, "epoch", "1") == ("+", "OK")
            # Mismatched shard_id rejected.
            t, msg = cmd(s, "PSYNC_AA", "33333333-3333-4333-8333-333333333333", "0")
            assert t == "-" and "mismatch" in msg, (t, msg)

            # '?' , unknown self offset, and malformed triple now trigger +FULLRESYNC_AA.
            for fs_args in (
                ("PSYNC_AA", PEER_UUID, "?"),
                ("PSYNC_AA", PEER_UUID, "1", f"{SELF_UUID}:{REPLID}:0:99"),
                ("PSYNC_AA", PEER_UUID, "1", "bad-triple"),
            ):
                s_fs = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    assert cmd(s_fs, "REPLCONF", "aa-proto", "4", "aa-peer", PEER_UUID,
                               "region-id", "2", "replid", REPLID, "epoch", "1") == ("+", "OK")
                    t, msg = cmd(s_fs, *fs_args)
                    assert t == "+" and msg.startswith(f"FULLRESYNC_AA {SELF_UUID} ") and "SYNCGEN 0" in msg, (fs_args, t, msg)
                finally:
                    s_fs.close()

            # Valid partial sync returns +CONTINUE_AA with self stream tuple.
            t, msg = cmd(s, "PSYNC_AA", PEER_UUID, REPLID, "1", "0")
            assert t == "+" and msg.startswith(f"CONTINUE_AA {SELF_UUID} "), (t, msg)

            # Self shard_id with same region rejected.
            s2 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                assert cmd(s2, "REPLCONF", "aa-proto", "4", "aa-peer", SELF_UUID, "region-id", "1") == ("+", "OK")
                t, msg = cmd(s2, "PSYNC_AA", SELF_UUID, "0")
                assert t == "-" and "self shard_id" in msg, (t, msg)
            finally:
                s2.close()
            print("  PASS psync_aa_negotiation_and_continue")

        with_server(
            bin_path, td,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", SELF_UUID,
             "--aa-allow-insecure-plaintext", "yes"],
            check_negotiation,
        )

    print("PASS test_psync_aa (3/3 live server cases)")


if __name__ == "__main__":
    main()

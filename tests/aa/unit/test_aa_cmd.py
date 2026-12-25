#!/usr/bin/env python3
"""Live-server test for AA INFO, AA META, and AA PEER ADD/LIST/DEL commands.

Run (from repository root):
  python3 tests/aa/unit/test_aa_cmd.py src/valkey-server
"""

import socket
import subprocess
import sys
import tempfile
import time

SELF_UUID = "11111111-1111-4111-8111-111111111111"
PEER_UUID = "22222222-2222-4222-8222-222222222222"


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


def parse_kv(raw: bytes) -> dict:
    out = {}
    for line in raw.decode().splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k] = v
    return out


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
        fn(sock)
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
        def check_disabled(s):
            t, body = cmd(s, "AA", "INFO")
            assert t == "$"
            kv = parse_kv(body)
            assert kv["aa_enabled"] == "0"
            t, msg = cmd(s, "AA", "UNKNOWN")
            assert t == "-" and "syntax error" in msg
            print("  PASS disabled_aa_info")

        with_server(bin_path, td, ["--aa-enabled", "no"], check_disabled)

        def check_enabled(s):
            t, body = cmd(s, "AA", "INFO")
            assert t == "$"
            kv = parse_kv(body)
            assert kv["aa_enabled"] == "1"
            assert kv["aa_proto_version"] == "4"
            assert kv["aa_deployment_id"] == "1"
            assert kv["aa_region_id"] == "1"
            assert kv["aa_shard_id"] == SELF_UUID
            assert kv["aa_shard_id_kind"] == "uuid4"
            assert kv["aa_epoch_source"] == "standalone_persisted"

            # AA META on missing, live, TTL, and tombstone keys.
            assert cmd(s, "AA", "META", "missing") == ("$", None)
            assert cmd(s, "SET", "k1", "v1") == ("+", "OK")
            t, m = cmd(s, "AA", "META", "k1")
            assert t == "$" and m.startswith(b"live hlc=") and b"deployment=1" in m, m
            assert cmd(s, "PEXPIRE", "k1", "60000") == (":", 1)
            t, m = cmd(s, "AA", "META", "k1")
            assert t == "$" and b"ttl_hlc=" in m and b"ttl_deployment=1" in m and b"persisted=0" in m, m
            assert cmd(s, "DEL", "k1") == (":", 1)
            t, m = cmd(s, "AA", "META", "k1")
            assert t == "$" and m.startswith(b"tombstone hlc="), m

            # AA PEER ADD validation, TLS-required refusal, LIST, and DEL.
            assert cmd(s, "AA", "PEER", "ADD", "127.0.0.1", "0")[0] == "-"
            assert cmd(s, "AA", "PEER", "ADD", "127.0.0.1", "6380", "bad-uuid")[0] == "-"
            assert cmd(s, "AA", "PEER", "ADD", "127.0.0.1", "6380", SELF_UUID)[0] == "-"
            assert cmd(s, "AA", "PEER", "ADD", "127.0.0.1", "6380", PEER_UUID, "AUTH", "u")[0] == "-"
            assert cmd(s, "AA", "PEER", "ADD", "127.0.0.1", "6380", PEER_UUID) == ("+", "OK")

            t, peers = cmd(s, "AA", "PEER", "LIST")
            assert t == "*" and len(peers) == 1
            entry = peers[0][1].decode()
            assert f"127.0.0.1:6380 shard_id={PEER_UUID}" in entry and "last_error=tls-required" in entry, entry

            t, body = cmd(s, "AA", "INFO")
            assert int(parse_kv(body)["aa_peer_tls_failures_total"]) >= 1

            assert cmd(s, "AA", "PEER", "DEL", "127.0.0.1", "6380") == ("+", "OK")
            assert cmd(s, "AA", "PEER", "DEL", "127.0.0.1", "6380") == (":", 0)
            assert cmd(s, "AA", "PEER", "LIST") == ("*", [])
            print("  PASS aa_info_meta_and_peer_crud")

        with_server(
            bin_path, td,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", SELF_UUID],
            check_enabled,
        )

    print("PASS test_aa_cmd (2/2 live server cases)")


if __name__ == "__main__":
    main()

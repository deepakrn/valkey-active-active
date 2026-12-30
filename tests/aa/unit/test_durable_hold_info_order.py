#!/usr/bin/env python3
"""Verify AA INFO places outbound_hold_bytes immediately after type_clash_total."""
import socket
import subprocess
import sys
import tempfile
import time


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def resp_cmd(sock: socket.socket, *args: str):
    buf = f"*{len(args)}\r\n".encode()
    for a in args:
        b = a.encode()
        buf += f"${len(b)}\r\n".encode() + b + b"\r\n"
    sock.sendall(buf)
    f = sock.makefile("rb")
    line = f.readline()
    prefix, body = line[:1], line[1:].rstrip(b"\r\n")
    assert prefix == b"$", f"expected bulk string, got {line!r}"
    n = int(body)
    data = f.read(n)
    f.read(2)
    return data.decode()


def main() -> int:
    server_bin = sys.argv[1] if len(sys.argv) > 1 else "src/valkey-server"
    port = free_port()
    with tempfile.TemporaryDirectory(prefix="valkey_aa_info_order_") as td:
        proc = subprocess.Popen(
            [
                server_bin,
                "--port", str(port),
                "--bind", "127.0.0.1",
                "--dir", td,
                "--save", "",
                "--appendonly", "no",
                "--aa-enabled", "yes",
                "--aa-deployment-id", "1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            sock = None
            for _ in range(50):
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                    break
                except OSError:
                    time.sleep(0.05)
            assert sock is not None, "server did not start"
            with sock:
                raw = resp_cmd(sock, "AA", "INFO")
                keys = [ln.split(":", 1)[0] for ln in raw.splitlines() if ":" in ln]
                assert "type_clash_total" in keys, keys
                assert "outbound_hold_bytes" in keys, keys
                assert "aa_backlog_total_bytes" in keys, keys
                tc = keys.index("type_clash_total")
                oh = keys.index("outbound_hold_bytes")
                bl = keys.index("aa_backlog_total_bytes")
                assert oh == tc + 1 and bl == oh + 1, (
                    f"AA INFO field order mismatch: type_clash_total={tc}, "
                    f"outbound_hold_bytes={oh}, aa_backlog_total_bytes={bl}; keys={keys}"
                )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    print("PASS test_durable_hold_info_order (1/1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

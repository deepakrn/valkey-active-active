#!/usr/bin/env python3
"""Focused AOF #HDR CRC64 corruption rejection test (valkey-check-aof + server).

Portable, stdlib-only check. Pass valkey-server and valkey-check-aof paths as
argv[1] and argv[2] (defaults to src/valkey-server and src/valkey-check-aof).
"""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def alloc_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def encode_resp(*args: str) -> bytes:
    parts = [f"*{len(args)}\r\n".encode()]
    for a in args:
        b = a.encode()
        parts.append(f"${len(b)}\r\n".encode() + b + b"\r\n")
    return b"".join(parts)


def wait_ping(port: int, proc: subprocess.Popen[bytes], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"server exited rc={proc.returncode}\n{out.decode()}\n{err.decode()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as s:
                s.settimeout(1.0)
                s.sendall(encode_resp("PING"))
                if s.recv(64) == b"+PONG\r\n":
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not respond to PING in time")


def main() -> int:
    server_bin = sys.argv[1] if len(sys.argv) > 1 else "src/valkey-server"
    check_aof_bin = sys.argv[2] if len(sys.argv) > 2 else "src/valkey-check-aof"

    with tempfile.TemporaryDirectory(prefix="aa-aof-hdr-") as td:
        d = Path(td)
        log_path = d / "server.log"
        base_args = [
            server_bin,
            "--bind", "127.0.0.1",
            "--dir", str(d),
            "--save", "",
            "--appendonly", "yes",
            "--appendfsync", "always",
            "--aof-use-rdb-preamble", "yes",
            "--aof-integrity-check", "yes",
            "--aa-enabled", "yes",
            "--aa-deployment-id", "1",
            "--logfile", str(log_path),
            "--loglevel", "notice",
        ]
        port = alloc_port()
        proc = subprocess.Popen(base_args + ["--port", str(port)])
        try:
            wait_ping(port, proc)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.sendall(encode_resp("SET", "hdr:k", "1"))
                assert s.recv(64) == b"+OK\r\n"
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)

        aof_dir = d / "appendonlydir"
        incr = sorted(aof_dir.glob("*.incr.aof"))[-1]
        poison_hdr = (
            f"#HDR:v1;len:0;vrepl2:9={'f' * 40}:99:999:999;checksum:0000000000000000;\r\n"
        ).encode("ascii")
        incr.write_bytes(incr.read_bytes() + poison_hdr)

        manifest = next(aof_dir.glob("*.manifest"))
        chk = subprocess.run([check_aof_bin, str(manifest)], capture_output=True, text=True, check=False)
        assert chk.returncode != 0, f"valkey-check-aof accepted corrupt #HDR CRC64: {chk.stdout} {chk.stderr}"
        print("  PASS valkey_check_aof_rejects_corrupt_hdr_crc")

        port2 = alloc_port()
        proc2 = subprocess.Popen(base_args + ["--port", str(port2)])
        try:
            rc = proc2.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc2.kill()
            proc2.wait(timeout=5)
            raise AssertionError("server stayed alive with corrupt AOF #HDR CRC64")
        assert rc == 1, f"expected clean rc=1, got {rc}"
        log_text = log_path.read_text(errors="replace").lower()
        assert "aof-integrity-check" in log_text or "checksum" in log_text, f"missing checksum error in log: {log_text[-500:]}"
        print("  PASS valkey_server_rejects_corrupt_hdr_crc")

    print("PASS test_aof_hdr_crc_validation (2/2)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

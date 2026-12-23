#!/usr/bin/env python3
"""Live valkey-server test for Active-Active fail-closed command gating.

Run from repository root:
  python3 tests/aa/unit/test_command_gate.py src/valkey-server
"""
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def resp_cmd(sock, *args):
    buf = f"*{len(args)}\r\n".encode()
    for a in args:
        b = str(a).encode()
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
        return ("$", data.decode())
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


def assert_non_convergent(sock, *cmd):
    t, msg = resp_cmd(sock, *cmd)
    assert t == "-" and "not convergent" in msg, f"expected fail-closed reject for {cmd}: {(t, msg)}"


def main():
    server_bin = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="aa_gate_") as tmpdir:
        def check_aa_strict(s):
            assert resp_cmd(s, "SET", "k", "v1") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", "v1")
            assert resp_cmd(s, "MSET", "a", "1", "b", "2") == ("+", "OK")
            assert resp_cmd(s, "EXPIRE", "k", "60") == (":", 1)
            assert resp_cmd(s, "PERSIST", "k") == (":", 1)
            assert resp_cmd(s, "DEL", "a") == (":", 1)

            for bad in [
                ("SET", "k", "v2", "NX"),
                ("SET", "k", "v2", "XX"),
                ("SET", "k", "v2", "GET"),
                ("SETNX", "nxk", "1"),
                ("MSETNX", "nxk", "1"),
                ("INCR", "cnt"),
                ("HSET", "h", "f", "v"),
                ("LPUSH", "l", "x"),
                ("RENAME", "k", "k2"),
                ("RENAMENX", "k", "k2"),
                ("COPY", "k", "k2"),
                ("MOVE", "k", "1"),
                ("SWAPDB", "0", "1"),
            ]:
                assert_non_convergent(s, *bad)

            # MULTI queue rejects non-convergent command immediately.
            assert resp_cmd(s, "MULTI") == ("+", "OK")
            assert_non_convergent(s, "SET", "k", "v2", "NX")
            resp_cmd(s, "DISCARD")
            # Existing value unchanged after rejected writes.
            assert resp_cmd(s, "GET", "k") == ("$", "v1")
            print("  PASS strict_aa_fail_closed_gate")

        with_server(server_bin, tmpdir, ["--aa-enabled", "yes", "--aa-deployment-id", "1"], check_aa_strict)

        def check_opt_in_nx(s):
            assert resp_cmd(s, "SET", "nx1", "v", "NX") == ("+", "OK")
            assert resp_cmd(s, "SET", "nx1", "v2", "XX") == ("+", "OK")
            assert_non_convergent(s, "SWAPDB", "0", "1")
            assert_non_convergent(s, "HSET", "h", "f", "v")
            print("  PASS opt_in_unsafe_nx")

        with_server(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-unsafe-nx-predicates", "yes"],
            check_opt_in_nx,
        )

        def check_opt_in_collections(s):
            assert resp_cmd(s, "HSET", "h", "f", "v") == (":", 1)
            assert_non_convergent(s, "SET", "k", "v", "NX")
            print("  PASS opt_in_lww_collections")

        with_server(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-lww-fallback-on-collections", "yes"],
            check_opt_in_collections,
        )

        def check_disabled(s):
            assert resp_cmd(s, "SET", "k", "v", "NX") == ("+", "OK")
            assert resp_cmd(s, "INCR", "cnt") == (":", 1)
            assert resp_cmd(s, "HSET", "h", "f", "v") == (":", 1)
            assert resp_cmd(s, "RENAME", "k", "k2") == ("+", "OK")
            print("  PASS disabled_path_unchanged")

        with_server(server_bin, tmpdir, ["--aa-enabled", "no"], check_disabled)

    print("PASS test_command_gate (4/4 live server cases)")


if __name__ == "__main__":
    main()

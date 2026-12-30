#!/usr/bin/env python3
"""Focused live valkey-server pre-cluster identity config validation test.

Run from repository root:
  python3 tests/aa/unit/test_cluster_identity_config.py src/valkey-server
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
    if prefix == b"*":
        n = int(body)
        items = []
        for _ in range(n):
            p = f.readline()
            ln = int(p[1:].rstrip(b"\r\n"))
            items.append(f.read(ln).decode())
            f.read(2)
        return ("*", items)
    raise RuntimeError(f"Unexpected RESP: {line!r}")


def wait_ping(port, proc, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
                if resp_cmd(s, "PING") == ("+", "PONG"):
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("timed out waiting for server")


def expect_boot_fail(server_bin, tmpdir, extra_args, substr):
    port = free_port()
    cport_args = ["--cluster-port", str(free_port())] if "--cluster-enabled" in extra_args else []
    with tempfile.TemporaryDirectory(dir=tmpdir) as boot_dir:
        cmd = [
            server_bin, "--port", str(port), "--dir", boot_dir,
            "--save", "", "--appendonly", "no", "--unixsocket", "",
        ] + cport_args + extra_args
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    assert res.returncode != 0, f"expected boot failure for {extra_args}"
    combined = res.stdout + res.stderr
    assert substr in combined, f"expected {substr!r} in:\n{combined}"
    print(f"  PASS boot_fail {extra_args}")


def start_and_check(server_bin, tmpdir, extra_args, checks):
    port = free_port()
    cport_args = ["--cluster-port", str(free_port())] if "--cluster-enabled" in extra_args else []
    with tempfile.TemporaryDirectory(dir=tmpdir) as boot_dir:
        cmd = [
            server_bin, "--port", str(port), "--dir", boot_dir,
            "--save", "", "--appendonly", "no", "--unixsocket", "",
        ] + cport_args + extra_args
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            wait_ping(port, proc)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                checks(s)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    server_bin = sys.argv[1]
    valid_uuid = "550e8400-e29b-41d4-a716-446655440000"
    with tempfile.TemporaryDirectory(prefix="aa_cid_") as tmpdir:
        expect_boot_fail(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1",
             "--cluster-enabled", "yes", "--cluster-config-file", f"{tmpdir}/n1.conf",
             "--aa-shard-uuid", valid_uuid],
            "aa-shard-uuid is forbidden when cluster-enabled yes",
        )
        expect_boot_fail(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", "NOT-A-UUID"],
            "Invalid aa-shard-uuid",
        )
        expect_boot_fail(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-proto-version", "3"],
            "aa-proto-version",
        )

        def check_standalone_uuid(s):
            assert resp_cmd(s, "CONFIG", "GET", "aa-shard-uuid") == ("*", ["aa-shard-uuid", valid_uuid])
            assert resp_cmd(s, "CONFIG", "GET", "aa-proto-version") == ("*", ["aa-proto-version", "4"])
            t, v = resp_cmd(s, "CONFIG", "SET", "aa-shard-uuid", "")
            assert t == "-" and "immutable" in v.lower()
            t, v = resp_cmd(s, "CONFIG", "SET", "aa-proto-version", "4")
            assert t == "-" and "immutable" in v.lower()
            print("  PASS standalone_valid_uuid_and_immutable_flags")

        start_and_check(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", valid_uuid],
            check_standalone_uuid,
        )

        def check_cluster_native(s):
            assert resp_cmd(s, "CONFIG", "GET", "aa-enabled") == ("*", ["aa-enabled", "yes"])
            assert resp_cmd(s, "CONFIG", "GET", "aa-shard-uuid") == ("*", ["aa-shard-uuid", ""])
            print("  PASS cluster_native_shard_id_boots")

        start_and_check(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1",
             "--cluster-enabled", "yes", "--cluster-config-file", f"{tmpdir}/n2.conf"],
            check_cluster_native,
        )

    print("PASS test_cluster_identity_config (5/5 live server cases)")


if __name__ == "__main__":
    main()

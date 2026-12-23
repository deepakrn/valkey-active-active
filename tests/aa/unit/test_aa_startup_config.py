#!/usr/bin/env python3
"""Live valkey-server Active-Active config and startup validation test.

Run from repository root after building src/valkey-server:
    python3 tests/aa/unit/test_aa_startup_config.py [path/to/valkey-server]
"""
import os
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
    if not line:
        raise RuntimeError("EOF from server")
    prefix, body = line[:1], line[1:].rstrip(b"\r\n")
    if prefix == b"+":
        return ("+", body.decode())
    if prefix == b"-":
        return ("-", body.decode())
    if prefix == b"$":
        n = int(body)
        if n < 0:
            return ("$", None)
        data = f.read(n)
        f.read(2)
        return ("$", data.decode())
    if prefix == b"*":
        n = int(body)
        items = []
        for _ in range(n):
            p = f.readline()
            assert p[:1] == b"$"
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
                t, v = resp_cmd(s, "PING")
                if t == "+" and v == "PONG":
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("timed out waiting for server")


def expect_boot_fail(server_bin, tmpdir, extra_args, substr):
    port = free_port()
    cmd = [server_bin, "--port", str(port), "--dir", tmpdir, "--save", "", "--appendonly", "no"] + extra_args
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    assert res.returncode != 0, f"expected boot failure for {extra_args}, got rc=0"
    combined = res.stdout + res.stderr
    assert substr in combined, f"expected {substr!r} in output for {extra_args}, got:\n{combined}"
    print(f"  PASS boot_fail {extra_args} ({substr})")


def start_and_check(server_bin, tmpdir, extra_args, checks):
    port = free_port()
    cmd = [server_bin, "--port", str(port), "--dir", tmpdir, "--save", "", "--appendonly", "no", "--unixsocket", ""] + extra_args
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
    server_bin = sys.argv[1] if len(sys.argv) > 1 else os.path.join("src", "valkey-server")
    with tempfile.TemporaryDirectory(prefix="aa_startup_config_") as tmpdir:
        # 1. Default-off (aa-enabled no): immutable configs reject mutation.
        def check_disabled(s):
            assert resp_cmd(s, "CONFIG", "GET", "aa-enabled") == ("*", ["aa-enabled", "no"])
            assert resp_cmd(s, "CONFIG", "GET", "aa-embed-threshold-bytes") == ("*", ["aa-embed-threshold-bytes", "128"])
            for flag, val in [
                ("aa-enabled", "yes"),
                ("aa-deployment-id", "1"),
                ("aa-embed-threshold-bytes", "140"),
            ]:
                t, v = resp_cmd(s, "CONFIG", "SET", flag, val)
                assert t == "-" and "immutable" in v.lower(), f"expected immutable error for {flag}: {(t, v)}"
            # Basic string set/get still works.
            assert resp_cmd(s, "SET", "k", "v") == ("+", "OK")
            assert resp_cmd(s, "GET", "k") == ("$", "v")
            print("  PASS disabled_defaults_and_immutability")

        start_and_check(server_bin, tmpdir, ["--aa-enabled", "no"], check_disabled)

        # 2. Invalid startup configs abort cleanly.
        expect_boot_fail(server_bin, tmpdir, ["--aa-enabled", "yes"], "Invalid aa-deployment-id=0")
        expect_boot_fail(server_bin, tmpdir,
                         ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-deployment-id", "2"],
                         "Conflicting aa-deployment-id")

        # 3. Valid enabled startup with aa-deployment-id=1 & embed threshold=144.
        def check_enabled(s):
            assert resp_cmd(s, "CONFIG", "GET", "aa-enabled") == ("*", ["aa-enabled", "yes"])
            assert resp_cmd(s, "CONFIG", "GET", "aa-deployment-id") == ("*", ["aa-deployment-id", "1"])
            assert resp_cmd(s, "CONFIG", "GET", "aa-embed-threshold-bytes") == ("*", ["aa-embed-threshold-bytes", "144"])
            t, v = resp_cmd(s, "CONFIG", "SET", "aa-enabled", "no")
            assert t == "-" and "immutable" in v.lower(), f"expected immutable error: {(t, v)}"
            assert resp_cmd(s, "SET", "k1", "val1") == ("+", "OK")
            assert resp_cmd(s, "SET", "k1", "val2") == ("+", "OK")
            assert resp_cmd(s, "GET", "k1") == ("$", "val2")
            print("  PASS enabled_deployment_id_and_embed_threshold")

        start_and_check(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-embed-threshold-bytes", "144"],
            check_enabled,
        )

        # 4. Only the deployment ID is a registered configuration option.
        for name in ("aa-region-id", "aa-origin-id"):
            expect_boot_fail(server_bin, tmpdir, ["--aa-enabled", "yes", "--" + name, "5"], "Bad directive")

        # 5. Repeated identical deployment IDs are accepted.
        def check_matching(s):
            assert resp_cmd(s, "CONFIG", "GET", "aa-deployment-id") == ("*", ["aa-deployment-id", "9"])
            print("  PASS matching_deployment_ids")

        start_and_check(
            server_bin, tmpdir,
            ["--aa-enabled", "yes", "--aa-deployment-id", "9", "--aa-deployment-id", "9"],
            check_matching,
        )

        # 6. Empty aa-lineage-filename stays "" (ALLOW_EMPTY_STRING), remains immutable,
        # and is preserved (not silently omitted) by CONFIG REWRITE.
        def check_empty_lineage_filename(s):
            assert resp_cmd(s, "CONFIG", "GET", "aa-lineage-filename") == ("*", ["aa-lineage-filename", ""]), (
                f"expected empty string '', got {resp_cmd(s, 'CONFIG', 'GET', 'aa-lineage-filename')}"
            )
            t, v = resp_cmd(s, "CONFIG", "SET", "aa-lineage-filename", "other.conf")
            assert t == "-" and "immutable" in v.lower(), f"expected immutable error: {(t, v)}"
            assert resp_cmd(s, "CONFIG", "REWRITE") == ("+", "OK")
            print("  PASS empty_aa_lineage_filename_allow_empty_string_and_rewrite")

        lin_dir = os.path.join(tmpdir, "empty_lineage_dir")
        os.makedirs(lin_dir, exist_ok=True)
        conf_path = os.path.join(lin_dir, "valkey.conf")
        port = free_port()
        with open(conf_path, "w", encoding="utf-8") as cf:
            cf.write(f"port {port}\n")
            cf.write(f"dir {lin_dir}\n")
            cf.write('save ""\n')
            cf.write("appendonly no\n")
            cf.write('unixsocket ""\n')
            cf.write("aa-enabled yes\n")
            cf.write("aa-deployment-id 1\n")
            cf.write('aa-lineage-filename ""\n')
        proc = subprocess.Popen([server_bin, conf_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            wait_ping(port, proc)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                check_empty_lineage_filename(s)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        with open(conf_path, encoding="utf-8") as cf:
            rewritten = cf.read()
        assert 'aa-lineage-filename ""' in rewritten, (
            f"CONFIG REWRITE omitted empty aa-lineage-filename:\n{rewritten}"
        )

    print("PASS test_aa_startup_config (6/6 live server cases)")


if __name__ == "__main__":
    main()

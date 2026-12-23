#!/usr/bin/env python3
"""Live single-node cluster test for SET-CONFIG-EPOCH, BUMPEPOCH, and RESET.

Run from repository root:
  python3 tests/aa/unit/test_cluster_epoch_reset.py src/valkey-server
"""
import re
import socket
import subprocess
import sys
import tempfile
import time


def free_port_pair():
    s1 = socket.socket()
    s1.bind(("127.0.0.1", 0))
    port = s1.getsockname()[1]
    s1.close()
    # Reserve port below 55535 so cluster bus port (port + 10000) stays valid.
    if port > 50000:
        return free_port_pair()
    return port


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


def my_epoch(sock):
    t, info = resp_cmd(sock, "CLUSTER", "INFO")
    assert t in ("$", "+"), (t, info)
    m = re.search(r"cluster_current_epoch:(\d+)", info)
    assert m, info
    return int(m.group(1))


def main():
    server_bin = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="aa_cepoch_") as tmpdir:
        port = free_port_pair()
        conf = f"{tmpdir}/nodes.conf"
        proc = subprocess.Popen(
            [server_bin, "--port", str(port), "--dir", tmpdir,
             "--save", "", "--appendonly", "no", "--unixsocket", "",
             "--cluster-enabled", "yes", "--cluster-config-file", conf,
             "--aa-enabled", "yes", "--aa-deployment-id", "1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            wait_ping(port, proc)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                assert my_epoch(s) == 0
                assert resp_cmd(s, "CLUSTER", "SET-CONFIG-EPOCH", "5") == ("+", "OK")
                assert my_epoch(s) == 5
                # Non-zero epoch rejects repeat SET-CONFIG-EPOCH.
                t, v = resp_cmd(s, "CLUSTER", "SET-CONFIG-EPOCH", "9")
                assert t == "-" and "already non-zero" in v
                # On a single-node cluster with no peer at >=5, BUMPEPOCH reports STILL 5.
                t, v = resp_cmd(s, "CLUSTER", "BUMPEPOCH")
                assert t == "+" and v == "STILL 5", (t, v)
                assert my_epoch(s) == 5
                # Read shard id before/after SOFT and HARD reset.
                t1, sid_before = resp_cmd(s, "CLUSTER", "MYSHARDID")
                assert t1 == "$" and len(sid_before) == 40
                assert resp_cmd(s, "CLUSTER", "RESET", "SOFT") == ("+", "OK")
                assert my_epoch(s) == 5
                assert resp_cmd(s, "CLUSTER", "RESET", "HARD") == ("+", "OK")
                assert my_epoch(s) == 0
                t2, sid_after = resp_cmd(s, "CLUSTER", "MYSHARDID")
                assert t2 == "$" and len(sid_after) == 40 and sid_after != sid_before
                print("  PASS set_config_epoch_bump_and_reset_live")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    print("PASS test_cluster_epoch_reset (1/1 live cluster flow)")


if __name__ == "__main__":
    main()

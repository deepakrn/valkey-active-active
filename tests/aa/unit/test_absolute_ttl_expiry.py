#!/usr/bin/env python3
"""Live valkey-server test for AA_OP_TOMBSTONE, AA_OP_TTL_ONLY, and local expiry tombstones.

Run from repository root:
  python3 tests/aa/unit/test_absolute_ttl_expiry.py src/valkey-server
"""
import socket
import struct
import subprocess
import sys
import tempfile
import time

AA_OP_LWW_BLIND = 0x01
AA_OP_TTL_ONLY = 0x02
AA_OP_TOMBSTONE = 0x03
AA_SHARD_ID_UUID4 = 1
UUID_R2 = bytes.fromhex("22222222222242228222222222222222") + b"\x00\x00\x00\x00"
REPLID_R2 = b"2" * 40


def pack_hlc(ms, logical=0):
    return (ms << 16) | (logical & 0xFFFF)


def pack_hdr_v4(op_type, deployment_id, dbid, flags, hlc, seen_mask=0, epoch=1, offset=0):
    return struct.pack(
        "<BBHHHQQQQB3s20s40s",
        4, op_type, deployment_id, dbid, flags, hlc, seen_mask, epoch, offset,
        AA_SHARD_ID_UUID4, b"\x00\x00\x00", UUID_R2, REPLID_R2,
    )


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def resp_cmd(sock, *args):
    buf = f"*{len(args)}\r\n".encode()
    for a in args:
        b = a if isinstance(a, bytes) else str(a).encode()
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
        return ("$", data)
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


def main():
    server_bin = sys.argv[1]
    now_ms = int(time.time() * 1000)
    with tempfile.TemporaryDirectory(prefix="aa_ttl_") as tmpdir:
        port = free_port()
        proc = subprocess.Popen(
            [server_bin, "--port", str(port), "--dir", tmpdir,
             "--save", "", "--appendonly", "no", "--unixsocket", "",
             "--aa-enabled", "yes", "--aa-deployment-id", "1",
             "--aa-allow-insecure-plaintext", "yes"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            wait_ping(port, proc)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                # 1. Local expiry records tombstone so stale LWW write cannot resurrect it.
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 100)),
                    "SET", "expk", "alive", "PXAT", str(now_ms + 250),
                ) == ("+", "OK")
                time.sleep(0.4)
                assert resp_cmd(s, "GET", "expk") == ("$", None)
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 50)),
                    "SET", "expk", "resurrected",
                ) == ("+", "OK")
                assert resp_cmd(s, "GET", "expk") == ("$", None)
                print("  PASS local_expiry_records_tombstone")

                # 2. AA_OP_TOMBSTONE deletes live key, loses to newer key, wins equal tie.
                t_hlc = pack_hlc(now_ms + 500, 1)
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, t_hlc),
                    "SET", "dk", "val",
                ) == ("+", "OK")
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_TOMBSTONE, 2, 0, 0, pack_hlc(now_ms + 400, 1)),
                    "DEL", "dk",
                ) == ("+", "OK")
                assert resp_cmd(s, "GET", "dk") == ("$", b"val")
                # Equal (hlc, deployment_id): TOMBSTONE (rank 3) beats LIVE_STR (rank 1).
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_TOMBSTONE, 2, 0, 0, t_hlc),
                    "DEL", "dk",
                ) == ("+", "OK")
                assert resp_cmd(s, "GET", "dk") == ("$", None)
                print("  PASS tombstone_ordering_and_tiebreak")

                # 3. AA_OP_TTL_ONLY applies PEXPIREAT/PERSIST and never resurrects tombstoned key.
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_TTL_ONLY, 2, 0, 0, pack_hlc(now_ms + 200)),
                    "PEXPIREAT", "dk", str(now_ms + 60000),
                ) == ("+", "OK")
                assert resp_cmd(s, "GET", "dk") == ("$", None)

                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, pack_hlc(now_ms + 600)),
                    "SET", "tk", "tv",
                ) == ("+", "OK")
                exp1 = now_ms + 40000
                exp2 = now_ms + 80000
                # Older TTL ignored.
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_TTL_ONLY, 2, 0, 0, pack_hlc(now_ms + 550)),
                    "PEXPIREAT", "tk", str(exp1),
                ) == ("+", "OK")
                assert resp_cmd(s, "PTTL", "tk") == (":", -1)
                # Newer TTL applied; equal-HLC tie prefers later expiration.
                ttl_tie = pack_hlc(now_ms + 700)
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_TTL_ONLY, 2, 0, 0, ttl_tie),
                    "PEXPIREAT", "tk", str(exp1),
                ) == ("+", "OK")
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_TTL_ONLY, 2, 0, 0, ttl_tie),
                    "PEXPIREAT", "tk", str(exp2),
                ) == ("+", "OK")
                t, pttl = resp_cmd(s, "PTTL", "tk")
                assert t == ":" and pttl > 50000, (t, pttl)
                # Newer PERSIST removes expire.
                assert resp_cmd(
                    s, "AAFRAME",
                    pack_hdr_v4(AA_OP_TTL_ONLY, 2, 0, 0, pack_hlc(now_ms + 800)),
                    "PERSIST", "tk",
                ) == ("+", "OK")
                assert resp_cmd(s, "PTTL", "tk") == (":", -1)
                print("  PASS ttl_only_ordering_and_persist")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    print("PASS test_absolute_ttl_expiry (3/3 live server cases)")


if __name__ == "__main__":
    main()

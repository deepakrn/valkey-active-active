#!/usr/bin/env python3
"""Live-server test for INFO replication_aa parity with AA INFO and live counters.

Run (from repository root):
  python3 tests/aa/unit/test_info_replication_aa.py src/valkey-server
"""

import socket
import subprocess
import sys
import tempfile
import time

SELF_UUID = "11111111-1111-4111-8111-111111111111"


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
            t, body = cmd(s, "INFO", "replication_aa")
            assert t == "$" and body.startswith(b"# Replication_AA\r\n"), body
            kv = parse_kv(body)
            assert kv["aa_enabled"] == "0"
            t, all_info = cmd(s, "INFO", "all")
            assert t == "$" and b"# Replication_AA\r\n" in all_info
            print("  PASS info_replication_aa_disabled")

        with_server(bin_path, td, ["--aa-enabled", "no"], check_disabled)

        def check_enabled(s):
            assert cmd(s, "SET", "k", "v") == ("+", "OK")
            assert cmd(s, "PEXPIRE", "k", "60000") == (":", 1)
            t, info_raw = cmd(s, "INFO", "replication_aa")
            assert t == "$" and info_raw.startswith(b"# Replication_AA\r\n")
            info_kv = parse_kv(info_raw)
            assert info_kv["ttl_meta_count"] == "1"
            assert info_kv["tombstone_count"] == "0"

            assert cmd(s, "DEL", "k") == (":", 1)
            info_kv = parse_kv(cmd(s, "INFO", "replication_aa")[1])
            aa_kv = parse_kv(cmd(s, "AA", "INFO")[1])
            assert info_kv["tombstone_count"] == "1"
            assert info_kv["ttl_meta_count"] == "0"
            for field in (
                "aa_enabled",
                "aa_proto_version",
                "aa_deployment_id",
                "aa_region_id",
                "aa_shard_id",
                "aa_shard_id_kind",
                "aa_epoch_source",
                "tombstone_count",
                "ttl_meta_count",
                "same_deployment_tie_total",
                "same_region_tie_total",
                "deployment_stable_horizon",
                "region_stable_horizon",
                "aa_backlog_total_bytes",
                "aa_peer_tls_failures_total",
                "aa_dedup_evictions_total",
                "aa_backlog_budget_exhausted_total",
                "aa_hold_cap_reject_total",
                "aa_hold_cap_overshoot_total",
                "aa_fullsync_stalled_total",
                "aa_crdt_apply_fail_total",
                "aa_fullsync_backlog_evicted_total",
                "aa_known_peers_cap_reject_total",
                "aa_acked_origins_cap_reject_total",
                "frames_recv_total",
                "aa_slot_filtered_total",
            ):
                assert info_kv[field] == aa_kv[field], (field, info_kv[field], aa_kv[field])
            # Verify strict adjacency after aa_dedup_evictions_total in both formatters.
            for raw_text in (info_raw.decode(), cmd(s, "AA", "INFO")[1].decode()):
                keys = [line.split(":", 1)[0] for line in raw_text.splitlines() if ":" in line]
                idx = keys.index("aa_dedup_evictions_total")
                assert keys[idx + 1 : idx + 9] == [
                    "aa_backlog_budget_exhausted_total",
                    "aa_hold_cap_reject_total",
                    "aa_hold_cap_overshoot_total",
                    "aa_fullsync_stalled_total",
                    "aa_crdt_apply_fail_total",
                    "aa_fullsync_backlog_evicted_total",
                    "aa_known_peers_cap_reject_total",
                    "aa_acked_origins_cap_reject_total",
                ], keys[idx : idx + 10]
                oh_idx = keys.index("outbound_hold_bytes")
                assert keys[oh_idx : oh_idx + 3] == [
                    "outbound_hold_bytes",
                    "aa_backlog_total_bytes",
                    "aa_active_fullsyncs",
                ], keys[oh_idx : oh_idx + 3]
            assert info_kv["aa_deployment_id"] == info_kv["aa_region_id"] == "1"
            assert info_kv["same_deployment_tie_total"] == info_kv["same_region_tie_total"]
            assert info_kv["deployment_stable_horizon"] == info_kv["region_stable_horizon"]
            print("  PASS info_replication_aa_enabled_parity")

        with_server(
            bin_path, td,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--aa-shard-uuid", SELF_UUID],
            check_enabled,
        )

    print("PASS test_info_replication_aa (2/2 live server cases)")


if __name__ == "__main__":
    main()

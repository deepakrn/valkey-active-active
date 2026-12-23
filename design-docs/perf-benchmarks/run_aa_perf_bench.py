#!/usr/bin/env python3
"""Reproducible cross-region WAN benchmark harness for Valkey Active-Active.

Uses Linux unprivileged user+network namespaces (`unshare -r -n`) and real
kernel `tc prio` + `u32` + `netem` traffic shaping on `lo` (MTU 1500, optional
offload disabling) so local client traffic on `127.0.0.1` stays sub-millisecond
while cross-region peer traffic on `127.0.0.{2,3,4}` traverses symmetric WAN
delay, jitter, and packet loss.

No third-party Python dependencies are required (stdlib only).

Note on the accompanying recorded `results.json`: the archived run included
targeted patch overrides that differ from current script defaults:
  - Suite 3c `FULLSYNC_AA` ran with `dataset_target_MB=3` (incompressible
    random payload; script default is `3` in `--quick` mode, `5` otherwise)
    and `raw_tcp_P4_0_5pct.duration_s=24.742` (script default `20.0`).
  - Suite 4a waited `wait_end=t_start + 25.0` s total (this script now uses
    `35.0` s so post-cap observation clears the 10 s silence gate).
  - The archived JSON also retains `backlog_warmed`, `patch_run_utc`,
    `fullsync_compressed_note`, `log_aa_tail`, `final_tombstone_count`,
    `reconnect_methodology_note`, and `suite2_crdt_and_wire_raw_unwarmed`.
"""

from __future__ import annotations

import argparse
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Optional, Sequence

# ---------------------------------------------------------------------------
# Regional WAN Profiles (RTT = 2 * one-way delay)
# ---------------------------------------------------------------------------

PROFILES: dict[str, dict[str, Any]] = {
    "P1": {
        "name": "Metro / Intra-Continent Close",
        "rtt_ms": 10.0,
        "one_way_delay_ms": 5.0,
        "one_way_jitter_ms": 0.5,
        "one_way_loss_pct": 0.0,
    },
    "P2": {
        "name": "Transcontinental",
        "rtt_ms": 70.0,
        "one_way_delay_ms": 35.0,
        "one_way_jitter_ms": 1.5,
        "one_way_loss_pct": 0.0,
    },
    "P3": {
        "name": "Intercontinental",
        "rtt_ms": 160.0,
        "one_way_delay_ms": 80.0,
        "one_way_jitter_ms": 4.0,
        "one_way_loss_pct": 0.0,
    },
    "P4": {
        "name": "Global Extreme / Degraded WAN",
        "rtt_ms": 280.0,
        "one_way_delay_ms": 140.0,
        "one_way_jitter_ms": 12.5,
        "one_way_loss_pct": 0.5,
    },
}

CLIENT_IP = "127.0.0.1"
PEER_IPS = {1: "127.0.0.2", 2: "127.0.0.3", 3: "127.0.0.4"}

# Track every live ValkeyNode for emergency teardown.
_ACTIVE_NODES: list["ValkeyNode"] = []
_ACTIVE_TMPDIRS: list[Path] = []
_ACTIVE_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------


def percentile(vals: Sequence[float], pct: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = (len(s) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def latency_stats(vals: Sequence[float]) -> dict[str, float | int]:
    if not vals:
        return {"n": 0, "min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    return {
        "n": len(vals),
        "min_ms": round(min(vals), 4),
        "p50_ms": round(percentile(vals, 50), 4),
        "p95_ms": round(percentile(vals, 95), 4),
        "p99_ms": round(percentile(vals, 99), 4),
        "max_ms": round(max(vals), 4),
        "mean_ms": round(sum(vals) / len(vals), 4),
    }


def mathis_reno_bps(mss_bytes: int, rtt_ms: float, loss_frac: float, c_factor: float) -> float:
    if loss_frac <= 0.0 or rtt_ms <= 0.0:
        return float("inf")
    return (mss_bytes / (rtt_ms / 1000.0)) * (c_factor / math.sqrt(loss_frac))


def run_cmd(args: Sequence[str], *, check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(args, text=True, capture_output=True, check=False, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed (rc={res.returncode}): {' '.join(args)}\nstderr: {res.stderr.strip()}")
    return res


def alloc_free_port(bind_ip: str = CLIENT_IP) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind_ip, 0))
        return int(s.getsockname()[1])


def read_proc_cpu_ticks(pid: int) -> int:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        rp = stat.rfind(")")
        if rp == -1:
            return 0
        fields = stat[rp + 2 :].split()
        # utime = index 11, stime = index 12 after state
        return int(fields[11]) + int(fields[12])
    except OSError:
        return 0


def read_rss_bytes(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def read_tcp_info(sock: socket.socket) -> dict[str, int]:
    """Read basic Linux struct tcp_info fields via getsockopt(TCP_INFO)."""
    tcp_info_opt = getattr(socket, "TCP_INFO", 11)
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, tcp_info_opt, 104)
    except OSError:
        return {}
    if len(raw) < 92:
        return {}
    # Verified Linux x86_64 struct tcp_info offsets (<linux/tcp.h>):
    # 8x u8 (8B), then u32: rto@8, ato@12, snd_mss@16, rcv_mss@20,
    # pmtu@60, rtt@68, rttvar@72, snd_ssthresh@76, snd_cwnd@80, advmss@84, total_retrans@100.
    out: dict[str, int] = {
        "rto_us": struct.unpack_from("<I", raw, 8)[0],
        "snd_mss": struct.unpack_from("<I", raw, 16)[0],
        "pmtu": struct.unpack_from("<I", raw, 60)[0],
        "rtt_us": struct.unpack_from("<I", raw, 68)[0],
        "rttvar_us": struct.unpack_from("<I", raw, 72)[0],
        "snd_cwnd": struct.unpack_from("<I", raw, 80)[0],
        "advmss": struct.unpack_from("<I", raw, 84)[0],
    }
    if len(raw) >= 104:
        out["total_retrans"] = struct.unpack_from("<I", raw, 100)[0]
    return out


# ---------------------------------------------------------------------------
# Minimal RESP2 Client
# ---------------------------------------------------------------------------


def encode_resp(*args: Any) -> bytes:
    parts = [f"*{len(args)}\r\n".encode("ascii")]
    for a in args:
        if isinstance(a, bytes):
            b = a
        elif isinstance(a, str):
            b = a.encode("utf-8")
        else:
            b = str(a).encode("utf-8")
        parts.append(f"${len(b)}\r\n".encode("ascii"))
        parts.append(b)
        parts.append(b"\r\n")
    return b"".join(parts)


class RespError(RuntimeError):
    pass


class RespClient:
    def __init__(self, host: str, port: int, timeout: float = 10.0, ssl_ctx: Optional[ssl.SSLContext] = None):
        self.host = host
        self.port = port
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.settimeout(timeout)
        if ssl_ctx is not None:
            self.sock: socket.socket = ssl_ctx.wrap_socket(raw, server_hostname=host)
            self.sock.settimeout(timeout)
        else:
            self.sock = raw
        self._buf = bytearray()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "RespClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("EOF from server")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_line(self) -> bytes:
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self._buf[:idx])
                del self._buf[: idx + 2]
                return line
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("EOF from server")
            self._buf.extend(chunk)

    def read_reply(self) -> Any:
        line = self.read_line()
        if not line:
            raise ConnectionError("Empty RESP line")
        p = line[:1]
        body = line[1:]
        if p == b"+":
            return body.decode("utf-8", errors="replace")
        if p == b"-":
            raise RespError(body.decode("utf-8", errors="replace"))
        if p == b":":
            return int(body)
        if p == b"$":
            ln = int(body)
            if ln == -1:
                return None
            data = self._read_exact(ln)
            crlf = self._read_exact(2)
            if crlf != b"\r\n":
                raise RuntimeError("Missing CRLF in bulk string")
            return data
        if p == b"*":
            cnt = int(body)
            if cnt == -1:
                return None
            return [self.read_reply() for _ in range(cnt)]
        return line.decode("utf-8", errors="replace")

    def cmd(self, *args: Any) -> Any:
        self.sock.sendall(encode_resp(*args))
        return self.read_reply()

    def cmd_str(self, *args: Any) -> Any:
        val = self.cmd(*args)
        return _decode(val)

    def send_raw(self, data: bytes) -> None:
        self.sock.sendall(data)

    def cmd_pipeline(self, cmds: Sequence[Sequence[Any]]) -> list[Any]:
        if not cmds:
            return []
        self.sock.sendall(b"".join(encode_resp(*c) for c in cmds))
        return [self.read_reply() for _ in cmds]

    def cmd_pipeline_bytes(self, payload: bytes, count: int) -> list[Any]:
        self.sock.sendall(payload)
        return [self.read_reply() for _ in range(count)]

    def aa_info(self) -> dict[str, str]:
        raw = self.cmd_str("AA", "INFO")
        out: dict[str, str] = {}
        for ln in raw.splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                out[k] = v
        return out

    def info_section(self, section: str) -> dict[str, str]:
        raw = self.cmd_str("INFO", section)
        out: dict[str, str] = {}
        for ln in raw.splitlines():
            if ln.startswith("#") or ":" not in ln:
                continue
            k, v = ln.split(":", 1)
            out[k] = v
        return out


def _opt_int(val: Any, label: str) -> Optional[int]:
    if val is None:
        print(f"[WARN] {label} returned None (expected int)", file=sys.stderr, flush=True)
        return None
    return int(val)


def _int_ge(val: Any, target: int) -> bool:
    return val is not None and int(val) >= target


def _int_eq(val: Any, target: int) -> bool:
    return val is not None and int(val) == target


def _decode(val: Any) -> Any:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    if isinstance(val, list):
        return [_decode(x) for x in val]
    return val


def wait_until(pred: Callable[[], Any], timeout: float = 15.0, interval: float = 0.05, desc: str = "condition") -> Any:
    deadline = time.monotonic() + timeout
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        try:
            res = pred()
            if res:
                return res
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(interval)
    if last_err is not None:
        raise TimeoutError(f"Timed out waiting for {desc} after {timeout:.1f}s (last error: {last_err})")
    raise TimeoutError(f"Timed out waiting for {desc} after {timeout:.1f}s")


# ---------------------------------------------------------------------------
# Network Shaping (unshare -r -n + tc prio + u32 + netem on lo)
# ---------------------------------------------------------------------------


class NetemController:
    """Shapes only peer loopback aliases (127.0.0.2-4), leaving 127.0.0.1 untouched."""

    def __init__(self, in_netns: bool):
        self.in_netns = in_netns
        self.lo_mtu = 65536
        self.offload_disabled = False
        self.mode = "none"
        self.current_profile: Optional[str] = None

    def setup_base(self) -> None:
        if not self.in_netns:
            raise RuntimeError("NetemController requires isolated network namespace")
        run_cmd(["ip", "link", "set", "lo", "mtu", "1500", "up"])
        self.lo_mtu = 1500
        ethtool = shutil.which("ethtool")
        if ethtool:
            res = run_cmd([ethtool, "-K", "lo", "tso", "off", "gso", "off", "gro", "off"], check=False)
            self.offload_disabled = res.returncode == 0
        for ip_addr in PEER_IPS.values():
            res = run_cmd(["ip", "addr", "add", f"{ip_addr}/8", "dev", "lo"], check=False)
            if res.returncode != 0 and "File exists" not in res.stderr:
                raise RuntimeError(f"Failed adding {ip_addr} to lo: {res.stderr}")
        run_cmd(["tc", "qdisc", "replace", "dev", "lo", "root", "handle", "1:", "prio", "bands", "4",
                 "priomap", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"])
        run_cmd(["tc", "qdisc", "add", "dev", "lo", "parent", "1:1", "handle", "10:", "pfifo", "limit", "10000"])
        run_cmd(["tc", "qdisc", "add", "dev", "lo", "parent", "1:2", "handle", "20:", "netem", "limit", "100000", "delay", "0ms"])
        run_cmd(["tc", "qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "limit", "1000", "loss", "100%"])
        # Match any peer alias IP as dst or src into band 1:2 (prio 1).
        for ip_addr in PEER_IPS.values():
            run_cmd(["tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:0", "prio", "1",
                     "u32", "match", "ip", "dst", f"{ip_addr}/32", "flowid", "1:2"])
            run_cmd(["tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:0", "prio", "1",
                     "u32", "match", "ip", "src", f"{ip_addr}/32", "flowid", "1:2"])
        self.mode = "unshare-r-n+tc-prio-u32-netem"

    def set_profile(self, profile_key: str) -> None:
        prof = PROFILES[profile_key]
        cmd = [
            "tc", "qdisc", "change", "dev", "lo", "parent", "1:2", "handle", "20:",
            "netem", "limit", "100000",
            "delay", f"{prof['one_way_delay_ms']:g}ms", f"{prof['one_way_jitter_ms']:g}ms",
            "distribution", "normal",
            "loss", "random", f"{prof['one_way_loss_pct']:g}%",
        ]
        run_cmd(cmd)
        self.current_profile = profile_key

    def set_loss_override(self, one_way_delay_ms: float, one_way_jitter_ms: float, one_way_loss_pct: float) -> None:
        cmd = [
            "tc", "qdisc", "change", "dev", "lo", "parent", "1:2", "handle", "20:",
            "netem", "limit", "100000",
            "delay", f"{one_way_delay_ms:g}ms", f"{one_way_jitter_ms:g}ms",
            "distribution", "normal",
            "loss", "random", f"{one_way_loss_pct:g}%",
        ]
        run_cmd(cmd)

    def clear_delay(self) -> None:
        run_cmd(["tc", "qdisc", "change", "dev", "lo", "parent", "1:2", "handle", "20:", "netem", "limit", "100000", "delay", "0ms", "loss", "random", "0%"])
        self.current_profile = None

    def partition_ip(self, peer_ip: str, *extra_ips: str) -> None:
        self.heal_partitions()
        for ip in (peer_ip, *extra_ips):
            run_cmd(["tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:0", "prio", "0",
                     "u32", "match", "ip", "dst", f"{ip}/32", "flowid", "1:3"])
            run_cmd(["tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:0", "prio", "0",
                     "u32", "match", "ip", "src", f"{ip}/32", "flowid", "1:3"])

    def heal_partitions(self) -> None:
        run_cmd(["tc", "filter", "del", "dev", "lo", "protocol", "ip", "parent", "1:0", "prio", "0"], check=False)

    def peer_band_counters(self) -> dict[str, int]:
        res = run_cmd(["tc", "-s", "qdisc", "show", "dev", "lo"])
        txt = res.stdout
        # Parse bytes/packets for band 1:2 (handle 20:).
        m = re.search(r"qdisc\s+\S+\s+20:\s+parent\s+1:2[^\n]*\n\s+Sent\s+(\d+)\s+bytes\s+(\d+)\s+pkt\s+\(dropped\s+(\d+)", txt)
        if not m:
            return {"bytes": 0, "packets": 0, "dropped": 0}
        return {"bytes": int(m.group(1)), "packets": int(m.group(2)), "dropped": int(m.group(3))}

    def ping_stats(self, dst: str, count: int = 20, interval: float = 0.05, source: Optional[str] = None) -> dict[str, Any]:
        cmd = ["ping", "-c", str(count), "-i", str(interval), "-W", "2"]
        if source:
            cmd += ["-I", source]
        cmd.append(dst)
        res = run_cmd(cmd, check=False, timeout=max(15.0, count * max(interval, 0.05) + 10.0))
        out = res.stdout + "\n" + res.stderr
        loss_m = re.search(r"([0-9.]+)%\s+packet loss", out)
        rtt_m = re.search(r"rtt min/avg/max/mdev = ([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms", out)
        if not rtt_m:
            return {"dst": dst, "source": source, "count": count, "ok": False, "raw": out.strip()[-300:]}
        return {
            "dst": dst,
            "source": source,
            "count": count,
            "ok": True,
            "loss_pct": float(loss_m.group(1)) if loss_m else 0.0,
            "min_ms": float(rtt_m.group(1)),
            "avg_ms": float(rtt_m.group(2)),
            "max_ms": float(rtt_m.group(3)),
            "mdev_ms": float(rtt_m.group(4)),
        }


# ---------------------------------------------------------------------------
# TLS Certs & ValkeyNode Management
# ---------------------------------------------------------------------------


def generate_tls_certs(out_dir: Path) -> tuple[Path, Path, Path, ssl.SSLContext, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    ca_key = out_dir / "ca.key"
    ca_crt = out_dir / "ca.crt"
    srv_key = out_dir / "server.key"
    srv_csr = out_dir / "server.csr"
    srv_crt = out_dir / "server.crt"
    ext_cfg = out_dir / "ext.cnf"
    ext_cfg.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        "subjectAltName=IP:127.0.0.1,IP:127.0.0.2,IP:127.0.0.3,IP:127.0.0.4,DNS:localhost\n",
        encoding="utf-8",
    )
    ca_ext = out_dir / "ca_ext.cnf"
    ca_ext.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "[dn]\n"
        "[ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n",
        encoding="utf-8",
    )
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(ca_key), "-out", str(ca_crt),
        "-days", "1", "-subj", "/CN=ValkeyAA-BenchCA",
        "-config", str(ca_ext), "-extensions", "ca",
    ])
    run_cmd([
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(srv_key), "-out", str(srv_csr),
        "-subj", "/CN=127.0.0.1",
    ])
    run_cmd([
        "openssl", "x509", "-req",
        "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(srv_crt), "-days", "1",
        "-extfile", str(ext_cfg),
    ])
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
    ctx.check_hostname = False
    cipher_name = "unknown"
    return ca_crt, srv_crt, srv_key, ctx, cipher_name


class ValkeyNode:
    def __init__(
        self,
        valkey_bin: Path,
        crdt_module: Optional[Path] = None,
        *,
        deployment_id: int = 1,
        aa_enabled: bool = True,
        load_crdt: bool = False,
        peer_ip: Optional[str] = None,
        tls_certs: Optional[tuple[Path, Path, Path, ssl.SSLContext]] = None,
        allow_insecure_plaintext: bool = True,
        appendonly: bool = True,
        appendfsync: str = "everysec",
        io_threads: int = 1,
        extra_args: Optional[Sequence[str]] = None,
    ):
        self.valkey_bin = valkey_bin
        self.crdt_module = crdt_module
        self.deployment_id = deployment_id
        self.aa_enabled = aa_enabled
        self.load_crdt = load_crdt
        self.peer_ip = peer_ip
        self.tls_certs = tls_certs
        self.allow_insecure_plaintext = allow_insecure_plaintext
        self.appendonly = appendonly
        self.appendfsync = appendfsync
        self.io_threads = io_threads
        self.extra_args = list(extra_args or [])
        self.data_dir = Path(tempfile.mkdtemp(prefix="aa_perf_bench_"))
        with _ACTIVE_LOCK:
            _ACTIVE_TMPDIRS.append(self.data_dir)
        self.port = alloc_free_port(CLIENT_IP)
        self.tls_port = alloc_free_port(CLIENT_IP) if tls_certs is not None else None
        self.log_path = self.data_dir / "valkey.log"
        self.stderr_path = self.data_dir / "valkey.stderr"
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self._stderr_fh: Any = None
        self.shard_id: Optional[str] = None

    def build_cmd(self) -> list[str]:
        bind_ips = [CLIENT_IP]
        if self.peer_ip and self.peer_ip != CLIENT_IP:
            bind_ips.append(self.peer_ip)
        cmd = [
            str(self.valkey_bin),
            "--bind", *bind_ips,
            "--port", str(self.port),
            "--dir", str(self.data_dir),
            "--dbfilename", "dump.rdb",
            "--logfile", str(self.log_path),
            "--save", "",
            "--daemonize", "no",
            "--protected-mode", "no",
            "--loglevel", "notice",
            "--maxmemory-policy", "noeviction",
        ]
        if self.io_threads > 1:
            cmd += ["--io-threads", str(self.io_threads)]
        if self.appendonly:
            cmd += [
                "--appendonly", "yes",
                "--appendfsync", self.appendfsync,
                "--aof-use-rdb-preamble", "yes",
                "--auto-aof-rewrite-percentage", "0",
            ]
        else:
            cmd += ["--appendonly", "no"]
        if self.aa_enabled:
            cmd += ["--aa-enabled", "yes", "--aa-deployment-id", str(self.deployment_id)]
            if self.allow_insecure_plaintext and self.tls_certs is None:
                cmd += ["--aa-allow-insecure-plaintext", "yes"]
            else:
                cmd += ["--aa-allow-insecure-plaintext", "no"]
        else:
            cmd += ["--aa-enabled", "no"]
        if self.tls_certs is not None:
            ca_crt, srv_crt, srv_key, _ = self.tls_certs
            assert self.tls_port is not None
            cmd += [
                "--tls-port", str(self.tls_port),
                "--tls-replication", "yes",
                "--tls-ca-cert-file", str(ca_crt),
                "--tls-cert-file", str(srv_crt),
                "--tls-key-file", str(srv_key),
                "--tls-auth-clients", "yes",
            ]
        if self.load_crdt:
            if self.crdt_module is None or not self.crdt_module.exists():
                raise FileNotFoundError(f"CRDT module missing: {self.crdt_module}")
            cmd += ["--loadmodule", str(self.crdt_module)]
        cmd += self.extra_args
        return cmd

    def start(self, timeout: float = 15.0) -> "ValkeyNode":
        self._stderr_fh = open(self.stderr_path, "wb")
        self.proc = subprocess.Popen(self.build_cmd(), stdout=subprocess.DEVNULL, stderr=self._stderr_fh)
        with _ACTIVE_LOCK:
            _ACTIVE_NODES.append(self)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"valkey-server exited early (rc={self.proc.returncode}): {self.read_log_tail()}")
            try:
                with self.client(timeout=1.0) as c:
                    if c.cmd("PING") == "PONG":
                        if self.aa_enabled:
                            self.shard_id = c.aa_info()["aa_shard_id"]
                        return self
            except (OSError, RespError):
                time.sleep(0.05)
        self.stop()
        raise RuntimeError(f"valkey-server failed to start on {self.port}: {self.read_log_tail()}")

    def client(self, timeout: float = 10.0, use_tls: bool = False) -> RespClient:
        if use_tls:
            assert self.tls_port is not None and self.tls_certs is not None
            return RespClient(CLIENT_IP, self.tls_port, timeout=timeout, ssl_ctx=self.tls_certs[3])
        return RespClient(CLIENT_IP, self.port, timeout=timeout)

    def peer_addr(self) -> tuple[str, int]:
        ip = self.peer_ip or CLIENT_IP
        port = self.tls_port if self.tls_port is not None else self.port
        return ip, port

    def read_log(self) -> str:
        parts = []
        if self.log_path.exists():
            parts.append(self.log_path.read_text(encoding="utf-8", errors="replace"))
        if self.stderr_path.exists():
            txt = self.stderr_path.read_text(encoding="utf-8", errors="replace")
            if txt:
                parts.append(txt)
        return "\n".join(parts)

    def read_log_tail(self, n: int = 1200) -> str:
        txt = self.read_log()
        return txt[-n:] if len(txt) > n else txt

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.send_signal(signal.SIGTERM)
                self.proc.wait(timeout=5.0)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=3.0)
                except (ProcessLookupError, OSError):
                    pass
        if self._stderr_fh is not None:
            try:
                self._stderr_fh.close()
            except OSError:
                pass
            self._stderr_fh = None
        self.proc = None
        with _ACTIVE_LOCK:
            if self in _ACTIVE_NODES:
                _ACTIVE_NODES.remove(self)
        shutil.rmtree(self.data_dir, ignore_errors=True)
        with _ACTIVE_LOCK:
            if self.data_dir in _ACTIVE_TMPDIRS:
                _ACTIVE_TMPDIRS.remove(self.data_dir)

    def __enter__(self) -> "ValkeyNode":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()


def emergency_cleanup() -> None:
    with _ACTIVE_LOCK:
        nodes = list(_ACTIVE_NODES)
        tmpdirs = list(_ACTIVE_TMPDIRS)
    for n in nodes:
        try:
            n.stop()
        except Exception:  # noqa: BLE001
            pass
    for d in tmpdirs:
        shutil.rmtree(d, ignore_errors=True)


def connect_peers(edges: Sequence[tuple[ValkeyNode, ValkeyNode]], timeout: float = 20.0) -> None:
    """Connect directed edges (a connects to b) and wait until ONLINE (state=9)."""
    for a, b in edges:
        ip, port = b.peer_addr()
        assert b.shard_id is not None
        with a.client(timeout=timeout) as ca:
            res = ca.cmd("AA", "PEER", "ADD", ip, port, b.shard_id)
            assert res == "OK", f"AA PEER ADD failed: {res}"
    expected: dict[ValkeyNode, int] = {}
    for a, _b in edges:
        expected[a] = expected.get(a, 0) + 1
    for a, cnt in expected.items():
        with a.client(timeout=timeout) as ca:
            wait_until(
                lambda ca=ca, cnt=cnt: sum(1 for s in ca.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) >= cnt,
                timeout=timeout,
                interval=0.05,
                desc=f"deployment {a.deployment_id} reaching {cnt} ONLINE peer(s)",
            )


def connect_mesh(nodes: Sequence[ValkeyNode], timeout: float = 20.0) -> None:
    edges = [(a, b) for a in nodes for b in nodes if a is not b]
    connect_peers(edges, timeout=timeout)


def connect_hub(hub: ValkeyNode, spokes: Sequence[ValkeyNode], timeout: float = 20.0) -> None:
    edges: list[tuple[ValkeyNode, ValkeyNode]] = []
    for s in spokes:
        edges.append((hub, s))
        edges.append((s, hub))
    connect_peers(edges, timeout=timeout)


def aof_incr_bytes(node: ValkeyNode) -> int:
    total = 0
    aof_dir = node.data_dir / "appendonlydir"
    if aof_dir.exists():
        for p in aof_dir.glob("*.incr.aof"):
            total += p.stat().st_size
    return total


# ---------------------------------------------------------------------------
# Load Generator Helpers
# ---------------------------------------------------------------------------


def run_pipelined_bench(
    node: ValkeyNode,
    op_builder: Callable[[int], Sequence[Any]],
    total_ops: int,
    *,
    num_clients: int = 16,
    pipeline: int = 16,
    timeout: float = 60.0,
) -> dict[str, Any]:
    assert node.proc is not None
    per_client = max(1, total_ops // num_clients)
    actual_ops = per_client * num_clients
    clk_tck = os.sysconf("SC_CLK_TCK")
    cpu_before = read_proc_cpu_ticks(node.proc.pid)
    t0 = time.perf_counter()

    def worker(wid: int) -> None:
        base = wid * per_client
        with node.client(timeout=timeout) as c:
            idx = 0
            while idx < per_client:
                batch_n = min(pipeline, per_client - idx)
                payload = b"".join(encode_resp(*op_builder(base + idx + j)) for j in range(batch_n))
                c.cmd_pipeline_bytes(payload, batch_n)
                idx += batch_n

    with ThreadPoolExecutor(max_workers=num_clients) as ex:
        futs = [ex.submit(worker, w) for w in range(num_clients)]
        done, not_done = wait(futs, timeout=timeout, return_when=FIRST_EXCEPTION)
        if not_done:
            for f in not_done:
                f.cancel()
            for f in done:
                f.result()
            raise TimeoutError(f"Pipelined bench timed out after {timeout}s")
        for f in done:
            f.result()

    elapsed = time.perf_counter() - t0
    cpu_after = read_proc_cpu_ticks(node.proc.pid)
    cpu_sec = (cpu_after - cpu_before) / clk_tck
    return {
        "ops": actual_ops,
        "elapsed_s": round(elapsed, 4),
        "ops_per_s": round(actual_ops / elapsed, 1) if elapsed > 0 else 0.0,
        "cpu_pct_single_core": round((cpu_sec / elapsed) * 100.0, 1) if elapsed > 0 else 0.0,
        "num_clients": num_clients,
        "pipeline": pipeline,
    }


def run_sequential_latency(
    node: ValkeyNode,
    op_builder: Callable[[int], Sequence[Any]],
    n_ops: int,
    *,
    warmup: int = 100,
) -> dict[str, Any]:
    with node.client(timeout=15.0) as c:
        for i in range(warmup):
            c.cmd(*op_builder(i))
        lats_ms: list[float] = []
        t_all = time.perf_counter()
        for i in range(n_ops):
            t0 = time.perf_counter()
            c.cmd(*op_builder(i + warmup))
            lats_ms.append((time.perf_counter() - t0) * 1000.0)
        elapsed = time.perf_counter() - t_all
    res = latency_stats(lats_ms)
    res["seq_ops_per_s"] = round(n_ops / elapsed, 1) if elapsed > 0 else 0.0
    return res


def probe_tls_cipher(node: ValkeyNode) -> str:
    if node.tls_certs is None or node.tls_port is None:
        return "none"
    with node.client(timeout=5.0, use_tls=True) as c:
        if isinstance(c.sock, ssl.SSLSocket):
            ci = c.sock.cipher()
            return f"{ci[0]} ({ci[1]}, {ci[2]}-bit)" if ci else "unknown"
    return "unknown"


# ---------------------------------------------------------------------------
# RTT Isolation & Raw TCP Baseline Verification
# ---------------------------------------------------------------------------


def verify_rtt_isolation(netem: NetemController, profiles: Sequence[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for pk in profiles:
        netem.set_profile(pk)
        prof = PROFILES[pk]
        lo_ping = netem.ping_stats(CLIENT_IP, count=20, interval=0.01)
        peer_count = 200 if prof["one_way_loss_pct"] > 0 else 20
        peer_interval = 0.02 if prof["one_way_loss_pct"] > 0 else 0.05
        if pk == "P4":
            peer_count = 250
            peer_interval = 0.02
        peer_ping = netem.ping_stats(PEER_IPS[2], count=peer_count, interval=peer_interval, source=PEER_IPS[1])
        mss = _probe_tcp_mss(PEER_IPS[1], PEER_IPS[2])
        out[pk] = {
            "target_rtt_ms": prof["rtt_ms"],
            "target_jitter_ms": prof["one_way_jitter_ms"] * 2.0,
            "target_one_way_loss_pct": prof["one_way_loss_pct"],
            "client_lo_ping": lo_ping,
            "peer_netem_ping": peer_ping,
            "tcp_snd_mss_bytes": mss,
            "isolated_ok": bool(lo_ping.get("ok") and lo_ping.get("max_ms", 99.0) < 0.5 and peer_ping.get("ok")),
        }
    netem.clear_delay()
    return out


def _probe_tcp_mss(src_ip: str, dst_ip: str) -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((dst_ip, 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    srv.settimeout(5.0)
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.settimeout(5.0)
    cli.bind((src_ip, 0))
    try:
        t = threading.Thread(target=lambda: _accept_and_read(srv, 4096), daemon=True)
        t.start()
        cli.connect((dst_ip, port))
        cli.sendall(b"x" * 4096)
        t.join(timeout=5.0)
        ti = read_tcp_info(cli)
        return int(ti.get("snd_mss", 0))
    except OSError:
        return 0
    finally:
        cli.close()
        srv.close()


def _accept_and_read(srv: socket.socket, nbytes: int) -> None:
    try:
        conn, _ = srv.accept()
        conn.settimeout(5.0)
        got = 0
        while got < nbytes:
            chunk = conn.recv(65536)
            if not chunk:
                break
            got += len(chunk)
        conn.close()
    except OSError:
        pass


def measure_raw_tcp_single_flow(
    netem: NetemController,
    profile_key: str,
    *,
    duration_s: float = 15.0,
    loss_override_pct: Optional[float] = None,
) -> dict[str, Any]:
    prof = PROFILES[profile_key]
    loss = prof["one_way_loss_pct"] if loss_override_pct is None else loss_override_pct
    netem.set_loss_override(prof["one_way_delay_ms"], prof["one_way_jitter_ms"], loss)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((PEER_IPS[2], 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    srv.settimeout(10.0)
    received = {"bytes": 0}
    stop_evt = threading.Event()

    def sink() -> None:
        try:
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            while True:
                try:
                    data = conn.recv(131072)
                    if not data:
                        break
                    received["bytes"] += len(data)
                except socket.timeout:
                    if stop_evt.is_set():
                        break
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=sink, daemon=True)
    t.start()
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.settimeout(10.0)
    cli.bind((PEER_IPS[1], 0))
    buf = b"A" * 65536
    sent = 0
    ti_end: dict[str, int] = {}
    t0 = time.perf_counter()
    try:
        cli.connect((PEER_IPS[2], port))
        deadline = t0 + duration_s
        while time.perf_counter() < deadline:
            try:
                n = cli.send(buf)
                sent += n
            except socket.timeout:
                continue
        ti_end = read_tcp_info(cli)
    finally:
        stop_evt.set()
        try:
            cli.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        cli.close()
        t.join(timeout=5.0)
        srv.close()
    elapsed = time.perf_counter() - t0
    goodput_bps = received["bytes"] / elapsed if elapsed > 0 else 0.0
    mss_raw = ti_end.get("snd_mss")
    mss: Optional[int] = int(mss_raw) if mss_raw else None
    if mss is None:
        print(f"[WARN] TCP_INFO snd_mss unavailable for {profile_key} (loss={loss}%)", file=sys.stderr, flush=True)
    # Note: symmetric one-way loss p => round-trip loss ~ 1 - (1 - p)^2 for data+ack?
    # TCP data flows mostly one-way, so data packet loss ~ one-way loss_pct.
    p_data = loss / 100.0
    return {
        "profile": profile_key,
        "one_way_loss_pct": loss,
        "duration_s": round(elapsed, 3),
        "bytes_received": received["bytes"],
        "bytes_sent": sent,
        "goodput_KB_s": round(goodput_bps / 1000.0, 2),
        "goodput_Mbps": round((goodput_bps * 8.0) / 1e6, 4),
        "tcp_info": ti_end,
        "mathis_reno_KB_s_mss1460": round(mathis_reno_bps(1460, prof["rtt_ms"], p_data, math.sqrt(1.5)) / 1000.0, 2) if p_data > 0 else None,
        "mathis_reno_KB_s_actual_mss": round(mathis_reno_bps(mss, prof["rtt_ms"], p_data, math.sqrt(1.5)) / 1000.0, 2) if (p_data > 0 and mss is not None) else None,
    }


# ---------------------------------------------------------------------------
# Suite 1: Baseline Vanilla vs AA & io-threads Scaling
# ---------------------------------------------------------------------------


def run_suite1(valkey_bin: Path, crdt_module: Path, quick: bool) -> dict[str, Any]:
    print("[Suite 1] Baseline Vanilla vs AA & io-threads scaling...", flush=True)
    threads_list = [1, 4] if quick else [1, 2, 4, 8]
    ops_total = 40000 if quick else 120000
    lat_ops = 1000 if quick else 2000
    mem_keys = 20000 if quick else 50000
    val_sizes = [8, 16, 24, 32, 44, 64, 256]

    scaling: list[dict[str, Any]] = []
    for mode in ("vanilla", "aa_solo", "aa_peered"):
        for t in threads_list:
            # Peer node only used in aa_peered mode (loopback 0ms).
            peer_node: Optional[ValkeyNode] = None
            try:
                if mode == "aa_peered":
                    peer_node = ValkeyNode(valkey_bin, crdt_module, deployment_id=2, aa_enabled=True,
                                           load_crdt=False, appendonly=False, io_threads=1).start()
                with ValkeyNode(
                    valkey_bin, crdt_module, deployment_id=1,
                    aa_enabled=(mode != "vanilla"),
                    load_crdt=False,
                    appendonly=False,
                    io_threads=t,
                ) as node:
                    if peer_node is not None:
                        connect_mesh([node, peer_node])
                    val32 = "v" * 32
                    # Seed keys for GET.
                    run_pipelined_bench(node, lambda i: ("SET", f"key:{i:012d}", val32),
                                        min(ops_total, 20000), num_clients=8, pipeline=32)
                    set_res = run_pipelined_bench(
                        node, lambda i: ("SET", f"key:{i % 20000:012d}", val32),
                        ops_total, num_clients=16, pipeline=16,
                    )
                    get_res = run_pipelined_bench(
                        node, lambda i: ("GET", f"key:{i % 20000:012d}"),
                        ops_total, num_clients=16, pipeline=16,
                    )
                    mix_res = run_pipelined_bench(
                        node,
                        lambda i: ("SET", f"key:{i % 20000:012d}", val32) if (i & 1) == 0 else ("GET", f"key:{i % 20000:012d}"),
                        ops_total, num_clients=16, pipeline=16,
                    )
                    set_lat = run_sequential_latency(node, lambda i: ("SET", f"lat:{i % 5000:011d}", val32), lat_ops)
                    get_lat = run_sequential_latency(node, lambda i: ("GET", f"key:{i % 5000:012d}"), lat_ops)
                    scaling.append({
                        "mode": mode,
                        "io_threads": t,
                        "set_throughput": set_res,
                        "get_throughput": get_res,
                        "mixed_throughput": mix_res,
                        "set_latency": set_lat,
                        "get_latency": get_lat,
                    })
            finally:
                if peer_node is not None:
                    peer_node.stop()

    # Memory / RSS per key across value sizes (vanilla vs AA) to measure 12B + allocator bin jump.
    mem_sweep: list[dict[str, Any]] = []
    for vs in val_sizes:
        val = "x" * vs
        row: dict[str, Any] = {"value_bytes": vs, "key_bytes": 16, "num_keys": mem_keys}
        for mode in ("vanilla", "aa"):
            with ValkeyNode(valkey_bin, crdt_module, deployment_id=1, aa_enabled=(mode == "aa"),
                            load_crdt=False, appendonly=False, io_threads=1) as node:
                with node.client(timeout=30.0) as c:
                    # Warm up once so one-time AA origin backlog allocation (16 MiB default)
                    # is excluded from marginal per-key memory measurements.
                    c.cmd("SET", "__aa_warmup__", "1")
                    c.cmd("DEL", "__aa_warmup__")
                    m0 = c.info_section("memory")
                    used0 = int(m0["used_memory"])
                    rss0 = int(m0["used_memory_rss"])
                    batch = 200
                    for start in range(0, mem_keys, batch):
                        end = min(start + batch, mem_keys)
                        cmds = [("SET", f"k:{i:014d}", val) for i in range(start, end)]
                        c.cmd_pipeline(cmds)
                    m1 = c.info_section("memory")
                    used1 = int(m1["used_memory"])
                    rss1 = int(m1["used_memory_rss"])
                    row[mode] = {
                        "used_memory_delta_bytes": used1 - used0,
                        "rss_delta_bytes": rss1 - rss0,
                        "used_bytes_per_key": round((used1 - used0) / mem_keys, 2),
                        "rss_bytes_per_key": round((rss1 - rss0) / mem_keys, 2),
                        "allocator_frag_ratio": float(m1.get("mem_fragmentation_ratio", 0.0)),
                    }
        row["aa_minus_vanilla_used_bytes_per_key"] = round(
            row["aa"]["used_bytes_per_key"] - row["vanilla"]["used_bytes_per_key"], 2
        )
        row["aa_minus_vanilla_rss_bytes_per_key"] = round(
            row["aa"]["rss_bytes_per_key"] - row["vanilla"]["rss_bytes_per_key"], 2
        )
        mem_sweep.append(row)

    return {
        "ops_total": ops_total,
        "lat_ops": lat_ops,
        "mem_keys": mem_keys,
        "scaling": scaling,
        "memory_bin_sweep": mem_sweep,
    }


# ---------------------------------------------------------------------------
# Suite 2: CRDT Microbenchmarks & Wire Efficiency
# ---------------------------------------------------------------------------


def run_suite2(valkey_bin: Path, crdt_module: Path, netem: NetemController, quick: bool) -> dict[str, Any]:
    print("[Suite 2] CRDT microbenchmarks & wire efficiency (P1 10ms)...", flush=True)
    netem.set_profile("P1")
    n_keys = 5000 if quick else 20000
    n_ops = 5000 if quick else 20000
    lat_ops = 1000

    # Baseline memory on fresh R1 for subtracting fixed overhead.
    results: dict[str, Any] = {"profile": "P1", "n_keys": n_keys, "n_ops": n_ops}

    def measure_type(name: str, setup_fn: Callable[[ValkeyNode, ValkeyNode, ValkeyNode], dict[str, Any]]) -> dict[str, Any]:
        with (
            ValkeyNode(valkey_bin, crdt_module, deployment_id=1, load_crdt=True, peer_ip=PEER_IPS[1], appendonly=True) as r1,
            ValkeyNode(valkey_bin, crdt_module, deployment_id=2, load_crdt=True, peer_ip=PEER_IPS[2], appendonly=False) as r2,
            ValkeyNode(valkey_bin, crdt_module, deployment_id=3, load_crdt=True, peer_ip=PEER_IPS[3], appendonly=False) as r3,
        ):
            connect_mesh([r1, r2, r3])
            out = setup_fn(r1, r2, r3)
            return out

    # (a) LWW String
    def bench_string(r1: ValkeyNode, r2: ValkeyNode, r3: ValkeyNode) -> dict[str, Any]:
        val32 = "s" * 32
        with r1.client(timeout=30.0) as c1, r2.client(timeout=30.0) as c2:
            c1.cmd("SET", "__aa_warmup__", "1")
            c1.cmd("DEL", "__aa_warmup__")
            m0 = c1.info_section("memory")
            aof0 = aof_incr_bytes(r1)
            tc0 = netem.peer_band_counters()
            tp = run_pipelined_bench(r1, lambda i: ("SET", f"str:{i:012d}", val32), n_keys, num_clients=8, pipeline=16)
            m1 = c1.info_section("memory")
            aof1 = aof_incr_bytes(r1)
            wait_until(lambda: int(c2.cmd("DBSIZE")) >= n_keys, timeout=20.0, desc="string repl R2")
            time.sleep(0.1)
            tc1 = netem.peer_band_counters()
            lat = run_sequential_latency(r1, lambda i: ("SET", f"str:l:{i:010d}", val32), lat_ops)
        return {
            "throughput": tp,
            "latency": lat,
            "used_bytes_per_key": round((int(m1["used_memory"]) - int(m0["used_memory"])) / n_keys, 2),
            "rss_bytes_per_key": round((int(m1["used_memory_rss"]) - int(m0["used_memory_rss"])) / n_keys, 2),
            "aof_aaframe_bytes_per_op": round((aof1 - aof0) / n_keys, 2),
            "tc_wire_bytes_per_op_all_peers": round((tc1["bytes"] - tc0["bytes"]) / n_keys, 2),
            "tc_wire_bytes_per_op_per_peer": round((tc1["bytes"] - tc0["bytes"]) / (2.0 * n_keys), 2),
        }

    # (b) PN-Counter with R=3 writers (each region increments every key once)
    def bench_pncounter(r1: ValkeyNode, r2: ValkeyNode, r3: ValkeyNode) -> dict[str, Any]:
        with r1.client(timeout=30.0) as c1, r2.client(timeout=30.0) as c2, r3.client(timeout=30.0) as c3:
            c1.cmd("SET", "__aa_warmup__", "1")
            c1.cmd("DEL", "__aa_warmup__")
            m0 = c1.info_section("memory")
            aof0 = aof_incr_bytes(r1)
            tp = run_pipelined_bench(r1, lambda i: ("INCRBY", f"pnc:{i:012d}", "1"), n_keys, num_clients=8, pipeline=16)
            aof1 = aof_incr_bytes(r1)
            # Have R2 and R3 also write every key so all 3 writer slots exist on R1!
            for c_rem in (c2, c3):
                for s in range(0, n_keys, 200):
                    e = min(s + 200, n_keys)
                    c_rem.cmd_pipeline([("INCRBY", f"pnc:{i:012d}", "1") for i in range(s, e)])
            wait_until(lambda: _int_eq(c1.cmd("GET", f"pnc:{n_keys - 1:012d}"), 3), timeout=30.0, desc="PN-Counter R=3 converge")
            time.sleep(0.3)
            m1 = c1.info_section("memory")
            lat = run_sequential_latency(r1, lambda i: ("INCRBY", f"pnc:l:{i:010d}", "1"), lat_ops)
            # Measure steady-state R1 INCRBY delta wire bytes cleanly.
            aof_d0 = aof_incr_bytes(r1)
            tc0 = netem.peer_band_counters()
            for i in range(1000):
                c1.cmd("INCRBY", f"pnc:{i:012d}", "5")
            aof_d1 = aof_incr_bytes(r1)
            wait_until(lambda: _int_ge(c2.cmd("GET", f"pnc:{999:012d}"), 8), timeout=15.0, desc="PN-Counter delta sync")
            tc1 = netem.peer_band_counters()
            mem_usage_sample = _opt_int(c1.cmd("MEMORY", "USAGE", f"pnc:{0:012d}"), "MEMORY USAGE pnc:0")
        return {
            "throughput_r1_create": tp,
            "latency": lat,
            "r3_used_bytes_per_key": round((int(m1["used_memory"]) - int(m0["used_memory"])) / n_keys, 2),
            "r3_rss_bytes_per_key": round((int(m1["used_memory_rss"]) - int(m0["used_memory_rss"])) / n_keys, 2),
            "memory_usage_sample_bytes": mem_usage_sample,
            "aof_aaframe_bytes_per_create_op": round((aof1 - aof0) / n_keys, 2),
            "aof_aaframe_bytes_per_delta_op": round((aof_d1 - aof_d0) / 1000.0, 2),
            "tc_wire_bytes_per_delta_per_peer": round((tc1["bytes"] - tc0["bytes"]) / (2.0 * 1000.0), 2),
        }

    # (c) Add-Wins OR-Set (10 elems/key, 10% SREM churn)
    def bench_orset(r1: ValkeyNode, r2: ValkeyNode, r3: ValkeyNode) -> dict[str, Any]:
        os_keys = min(n_keys, 2000 if quick else 5000)
        with r1.client(timeout=30.0) as c1, r2.client(timeout=30.0) as c2:
            c1.cmd("SET", "__aa_warmup__", "1")
            c1.cmd("DEL", "__aa_warmup__")
            m0 = c1.info_section("memory")
            aof0 = aof_incr_bytes(r1)
            elems = [f"el{j:08d}" for j in range(10)]
            for s in range(0, os_keys, 50):
                e = min(s + 50, os_keys)
                c1.cmd_pipeline([("SADD", f"ors:{i:012d}", *elems) for i in range(s, e)])
            aof1 = aof_incr_bytes(r1)
            # 10% churn (1 SREM + 1 SADD per key)
            for s in range(0, os_keys, 50):
                e = min(s + 50, os_keys)
                cmds = []
                for i in range(s, e):
                    cmds.append(("SREM", f"ors:{i:012d}", "el00000000"))
                    cmds.append(("SADD", f"ors:{i:012d}", "el00000010"))
                c1.cmd_pipeline(cmds)
            wait_until(lambda: int(c2.cmd("SCARD", f"ors:{os_keys - 1:012d}")) == 10, timeout=30.0, desc="OR-Set converge")
            time.sleep(0.2)
            m1 = c1.info_section("memory")
            mem_usage_sample = _opt_int(c1.cmd("MEMORY", "USAGE", f"ors:{0:012d}"), "MEMORY USAGE ors:0")
            tp = run_pipelined_bench(r1, lambda i: ("SADD", f"ors:{i % os_keys:012d}", f"e{i:09d}"), min(n_ops, 5000), num_clients=8, pipeline=16)
            lat = run_sequential_latency(r1, lambda i: ("SADD", f"ors:l:{i % 200:010d}", f"m{i:08d}"), lat_ops)
            # Single-elem SADD wire byte delta.
            aof_d0 = aof_incr_bytes(r1)
            tc0 = netem.peer_band_counters()
            for i in range(500):
                c1.cmd("SADD", f"ors:{i % os_keys:012d}", f"u{i:09d}")
            aof_d1 = aof_incr_bytes(r1)
            wait_until(lambda: bool(c2.cmd("SISMEMBER", f"ors:{499 % os_keys:012d}", f"u{499:09d}")), timeout=15.0, desc="OR-Set delta")
            tc1 = netem.peer_band_counters()
        return {
            "num_keys": os_keys,
            "throughput_sadd": tp,
            "latency_sadd": lat,
            "used_bytes_per_key_10elem_10pct_churn": round((int(m1["used_memory"]) - int(m0["used_memory"])) / os_keys, 2),
            "rss_bytes_per_key_10elem_10pct_churn": round((int(m1["used_memory_rss"]) - int(m0["used_memory_rss"])) / os_keys, 2),
            "memory_usage_sample_bytes": mem_usage_sample,
            "aof_aaframe_bytes_per_10elem_sadd": round((aof1 - aof0) / os_keys, 2),
            "aof_aaframe_bytes_per_1elem_sadd": round((aof_d1 - aof_d0) / 500.0, 2),
            "tc_wire_bytes_per_1elem_sadd_per_peer": round((tc1["bytes"] - tc0["bytes"]) / (2.0 * 500.0), 2),
        }

    # (d) Field-LWW Hash: 100-field, 1,000-field, 10,000-field (~1 MiB) + HINCRBY promoted counter
    def bench_hash(r1: ValkeyNode, r2: ValkeyNode, r3: ValkeyNode) -> dict[str, Any]:
        out: dict[str, Any] = {}
        val100 = "h" * 100
        sizes = [100, 1000] if quick else [100, 1000, 10000]
        with r1.client(timeout=60.0) as c1, r2.client(timeout=60.0) as c2:
            c1.cmd("SET", "__aa_warmup__", "1")
            c1.cmd("DEL", "__aa_warmup__")
            for nf in sizes:
                key = f"hash:{nf}"
                m0 = c1.info_section("memory")
                # Populate in chunks of 200 fields.
                for s in range(0, nf, 200):
                    e = min(s + 200, nf)
                    args: list[str] = ["HSET", key]
                    for j in range(s, e):
                        args += [f"f{j:05d}", val100]
                    c1.cmd(*args)
                wait_until(lambda key=key, nf=nf: int(c2.cmd("HLEN", key)) == nf, timeout=30.0, desc=f"hash {nf} sync")
                time.sleep(0.1)
                m1 = c1.info_section("memory")
                whole_key_payload_bytes = nf * (6 + 100)
                # Single 100 B field HSET delta wire bytes.
                aof0 = aof_incr_bytes(r1)
                tc0 = netem.peer_band_counters()
                n_upd = 200
                last_val = ""
                for i in range(n_upd):
                    last_val = f"{i:0100d}"
                    c1.cmd("HSET", key, f"f{i % nf:05d}", last_val)
                aof1 = aof_incr_bytes(r1)
                last_field = f"f{(n_upd - 1) % nf:05d}"
                wait_until(lambda last_field=last_field, last_val=last_val: c2.cmd_str("HGET", key, last_field) == last_val,
                           timeout=15.0, desc=f"hash {nf} delta sync")
                time.sleep(0.05)
                tc1 = netem.peer_band_counters()
                # Promoted HINCRBY delta wire bytes.
                aof_h0 = aof_incr_bytes(r1)
                for i in range(n_upd):
                    c1.cmd("HINCRBY", key, "hcnt", "1")
                aof_h1 = aof_incr_bytes(r1)
                wait_until(lambda: _int_ge(c2.cmd("HGET", key, "hcnt"), n_upd), timeout=15.0, desc=f"hash {nf} hincrby sync")
                lat_hset = run_sequential_latency(r1, lambda i: ("HSET", key, f"f{i % nf:05d}", val100), min(lat_ops, 500))
                lat_hincr = run_sequential_latency(r1, lambda i: ("HINCRBY", key, "hcnt", "1"), min(lat_ops, 500))
                delta_bytes = (aof1 - aof0) / n_upd
                out[f"hash_{nf}_fields"] = {
                    "num_fields": nf,
                    "approx_logical_hash_bytes": whole_key_payload_bytes,
                    "used_bytes_total": int(m1["used_memory"]) - int(m0["used_memory"]),
                    "used_bytes_per_field": round((int(m1["used_memory"]) - int(m0["used_memory"])) / nf, 2),
                    "memory_usage_bytes": _opt_int(c1.cmd("MEMORY", "USAGE", key), f"MEMORY USAGE {key}"),
                    "aof_aaframe_bytes_per_100B_hset": round(delta_bytes, 2),
                    "tc_wire_bytes_per_100B_hset_per_peer": round((tc1["bytes"] - tc0["bytes"]) / (2.0 * n_upd), 2),
                    "wire_reduction_vs_whole_hash_x": round(whole_key_payload_bytes / delta_bytes, 1) if delta_bytes > 0 else 0.0,
                    "aof_aaframe_bytes_per_hincrby": round((aof_h1 - aof_h0) / n_upd, 2),
                    "hset_latency": lat_hset,
                    "hincrby_latency": lat_hincr,
                }
        return out

    results["lww_string"] = measure_type("string", bench_string)
    results["pn_counter_r3"] = measure_type("pncounter", bench_pncounter)
    results["or_set"] = measure_type("orset", bench_orset)
    results["field_lww_hash"] = measure_type("hash", bench_hash)
    return results


# ---------------------------------------------------------------------------
# Suite 3: Cross-Region RTT Sweep (P1-P4, Mutual TLS Enabled)
# ---------------------------------------------------------------------------


def _measure_convergence_run(
    sender: ValkeyNode,
    receiver: ValkeyNode,
    n_probes: int,
    pace_s: float,
    timeout_s: float,
) -> dict[str, Any]:
    """Send timestamped nonce keys from sender and record arrival time on receiver."""
    sent_ts: dict[str, float] = {}
    lats_ms: list[float] = []
    lock = threading.Lock()
    done_evt = threading.Event()
    prefix = f"conv:{random.randint(100000, 999999)}:"
    use_psub = False

    # Probe whether receiver supports keyspace notifications on remote AAFRAME apply.
    with receiver.client(timeout=5.0) as cr:
        cr.cmd("CONFIG", "SET", "notify-keyspace-events", "Kg")
        try:
            with receiver.client(timeout=2.0) as ps:
                ps.cmd("PSUBSCRIBE", f"__keyspace@0__:{prefix}*")
                with sender.client(timeout=5.0) as cs:
                    cs.cmd("SET", f"{prefix}probe", "1")
                t_end = time.monotonic() + 2.0
                while time.monotonic() < t_end:
                    ps.sock.settimeout(0.5)
                    try:
                        msg = ps.read_reply()
                        if isinstance(msg, list) and len(msg) >= 4 and b"probe" in msg[2]:
                            use_psub = True
                            break
                    except socket.timeout:
                        break
        except Exception as exc:  # noqa: BLE001
            print(f"[WARN] keyspace PSUBSCRIBE probe failed ({exc!r}); falling back to poll_get", file=sys.stderr, flush=True)
            use_psub = False

    if use_psub:
        ready_evt = threading.Event()
        errors: list[str] = []

        def subscriber() -> None:
            try:
                with receiver.client(timeout=timeout_s) as ps:
                    ps.cmd("PSUBSCRIBE", f"__keyspace@0__:{prefix}item:*")
                    ready_evt.set()
                    ps.sock.settimeout(1.0)
                    deadline = time.monotonic() + timeout_s
                    while len(lats_ms) < n_probes and time.monotonic() < deadline:
                        try:
                            msg = ps.read_reply()
                        except socket.timeout:
                            if done_evt.is_set() and len(lats_ms) >= n_probes:
                                break
                            continue
                        if isinstance(msg, list) and len(msg) >= 4:
                            chan = msg[2].decode("utf-8", errors="replace")
                            key = chan.split(":", 1)[1] if ":" in chan else ""
                            t_recv = time.perf_counter()
                            with lock:
                                t_send = sent_ts.pop(key, None)
                            if t_send is not None:
                                lats_ms.append((t_recv - t_send) * 1000.0)
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))

        th = threading.Thread(target=subscriber, daemon=True)
        th.start()
        ready_evt.wait(timeout=5.0)
        with sender.client(timeout=timeout_s) as cs:
            for i in range(n_probes):
                k = f"{prefix}item:{i}"
                with lock:
                    sent_ts[k] = time.perf_counter()
                cs.cmd("SET", k, str(i))
                if pace_s > 0:
                    time.sleep(pace_s)
        done_evt.set()
        th.join(timeout=timeout_s)
        return {"mode": "psubscribe", "stats": latency_stats(lats_ms), "errors": errors, "received": len(lats_ms), "sent": n_probes}

    # Fallback: tight polling of GET in small pipelined batches of in-flight keys.
    pending: dict[str, float] = {}
    poll_stop = threading.Event()

    def poller() -> None:
        with receiver.client(timeout=timeout_s) as cr:
            while not poll_stop.is_set():
                with lock:
                    keys = list(pending.keys())
                if not keys:
                    time.sleep(0.0005)
                    continue
                vals = cr.cmd_pipeline([("GET", k) for k in keys])
                now = time.perf_counter()
                with lock:
                    for k, v in zip(keys, vals):
                        if v is not None:
                            t0 = pending.pop(k, None)
                            if t0 is not None:
                                lats_ms.append((now - t0) * 1000.0)
                if len(lats_ms) >= n_probes:
                    break
                time.sleep(0.0005)

    th = threading.Thread(target=poller, daemon=True)
    th.start()
    with sender.client(timeout=timeout_s) as cs:
        for i in range(n_probes):
            k = f"{prefix}item:{i}"
            with lock:
                pending[k] = time.perf_counter()
            cs.cmd("SET", k, str(i))
            if pace_s > 0:
                time.sleep(pace_s)
    wait_until(lambda: len(lats_ms) >= n_probes, timeout=timeout_s, interval=0.02, desc="convergence poll")
    poll_stop.set()
    th.join(timeout=3.0)
    return {"mode": "poll_get", "stats": latency_stats(lats_ms), "received": len(lats_ms), "sent": n_probes}


def _run_hotkey_conflict(
    r1: ValkeyNode,
    r2: ValkeyNode,
    total_rate_wps: int,
    duration_s: float,
    key: str,
) -> dict[str, Any]:
    """Both regions write `key` concurrently at total_rate_wps/2 each; measure exact LWW loss."""
    with r1.client() as c1, r2.client() as c2:
        i1_0 = c1.aa_info()
        i2_0 = c2.aa_info()
        lost0 = int(i1_0["lww_remote_lost_total"]) + int(i2_0["lww_remote_lost_total"])
        won0 = int(i1_0["lww_remote_won_total"]) + int(i2_0["lww_remote_won_total"])
        tie0 = int(i1_0["same_deployment_tie_total"]) + int(i2_0["same_deployment_tie_total"])
        sent0 = int(i1_0["frames_sent_total"]) + int(i2_0["frames_sent_total"])

    per_deployment_rate = total_rate_wps / 2.0
    interval = 1.0 / per_deployment_rate
    counts = {1: 0, 2: 0}
    start_barrier = threading.Barrier(2)

    def writer(node: ValkeyNode, reg: int) -> None:
        rng = random.Random(1000 + reg + total_rate_wps)
        with node.client(timeout=20.0) as c:
            start_barrier.wait(timeout=5.0)
            t0 = time.perf_counter()
            deadline = t0 + duration_s
            seq = 0
            next_t = t0
            while time.perf_counter() < deadline:
                # Poisson inter-arrival around mean interval.
                dt = rng.expovariate(per_deployment_rate) if total_rate_wps <= 1000 else interval
                next_t += dt
                sleep_s = next_t - time.perf_counter()
                if sleep_s > 0.0002:
                    time.sleep(sleep_s)
                if time.perf_counter() >= deadline:
                    break
                seq += 1
                c.cmd("SET", key, f"r{reg}:{seq}")
            counts[reg] = seq

    t1 = threading.Thread(target=writer, args=(r1, 1), daemon=True)
    t2 = threading.Thread(target=writer, args=(r2, 2), daemon=True)
    t1.start()
    t2.start()
    t1.join(timeout=duration_s + 15.0)
    t2.join(timeout=duration_s + 15.0)

    # Wait for all in-flight frames to arrive and converge.
    total_writes = counts[1] + counts[2]
    time.sleep(1.5)
    with r1.client(timeout=15.0) as c1, r2.client(timeout=15.0) as c2:
        wait_until(
            lambda: c1.cmd("GET", key) == c2.cmd("GET", key),
            timeout=15.0,
            interval=0.05,
            desc="hot-key LWW convergence",
        )
        i1_1 = c1.aa_info()
        i2_1 = c2.aa_info()
        lost1 = int(i1_1["lww_remote_lost_total"]) + int(i2_1["lww_remote_lost_total"])
        won1 = int(i1_1["lww_remote_won_total"]) + int(i2_1["lww_remote_won_total"])
        tie1 = int(i1_1["same_deployment_tie_total"]) + int(i2_1["same_deployment_tie_total"])
        sent1 = int(i1_1["frames_sent_total"]) + int(i2_1["frames_sent_total"])
    lost_delta = lost1 - lost0
    won_delta = won1 - won0
    return {
        "target_total_wps": total_rate_wps,
        "duration_s": duration_s,
        "actual_writes_r1": counts[1],
        "actual_writes_r2": counts[2],
        "total_writes": total_writes,
        "actual_total_wps": round(total_writes / duration_s, 1),
        "lww_remote_lost_delta": lost_delta,
        "lww_remote_won_delta": won_delta,
        "same_deployment_tie_delta": tie1 - tie0,
        "frames_sent_delta": sent1 - sent0,
        "lost_fraction_of_writes": round(lost_delta / total_writes, 4) if total_writes > 0 else 0.0,
        "lost_fraction_of_remote_frames": round(lost_delta / (lost_delta + won_delta), 4) if (lost_delta + won_delta) > 0 else 0.0,
    }


def _run_crdt_concurrent_convergence(r1: ValkeyNode, r2: ValkeyNode, ops_each: int) -> dict[str, Any]:
    pn_key = f"crdt:pn:{random.randint(1000, 99999)}"
    os_key = f"crdt:os:{random.randint(1000, 99999)}"
    barrier = threading.Barrier(2)

    def worker(node: ValkeyNode, reg: int) -> None:
        with node.client(timeout=30.0) as c:
            barrier.wait(timeout=5.0)
            for i in range(ops_each):
                c.cmd("INCRBY", pn_key, "1")
                c.cmd("SADD", os_key, f"r{reg}:{i}")

    t1 = threading.Thread(target=worker, args=(r1, 1), daemon=True)
    t2 = threading.Thread(target=worker, args=(r2, 2), daemon=True)
    t1.start()
    t2.start()
    t1.join(timeout=60.0)
    t2.join(timeout=60.0)
    expected = ops_each * 2
    with r1.client(timeout=30.0) as c1, r2.client(timeout=30.0) as c2:
        wait_until(
            lambda: _int_eq(c1.cmd("GET", pn_key), expected)
            and _int_eq(c2.cmd("GET", pn_key), expected)
            and _int_eq(c1.cmd("SCARD", os_key), expected)
            and _int_eq(c2.cmd("SCARD", os_key), expected),
            timeout=30.0,
            interval=0.1,
            desc="CRDT concurrent convergence",
        )
        return {
            "ops_per_deployment": ops_each,
            "expected_total": expected,
            "pn_counter_r1": int(c1.cmd("GET", pn_key)),
            "pn_counter_r2": int(c2.cmd("GET", pn_key)),
            "or_set_scard_r1": int(c1.cmd("SCARD", os_key)),
            "or_set_scard_r2": int(c2.cmd("SCARD", os_key)),
            "lost_updates": 0,
        }


def _measure_fullsync_goodput(
    valkey_bin: Path,
    crdt_module: Path,
    netem: NetemController,
    tls_certs: tuple[Path, Path, Path, ssl.SSLContext],
    profile_key: str,
    *,
    dataset_mb: int = 5,
    loss_override_pct: Optional[float] = None,
    timeout_s: float = 120.0,
) -> dict[str, Any]:
    prof = PROFILES[profile_key]
    loss = prof["one_way_loss_pct"] if loss_override_pct is None else loss_override_pct
    netem.set_loss_override(prof["one_way_delay_ms"], prof["one_way_jitter_ms"], loss)
    val_sz = 10240
    n_keys = (dataset_mb * 1000 * 1000) // val_sz
    rng = random.Random(42)
    with (
        ValkeyNode(valkey_bin, crdt_module, deployment_id=1, load_crdt=False, peer_ip=PEER_IPS[1],
                   tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r1,
        ValkeyNode(valkey_bin, crdt_module, deployment_id=2, load_crdt=False, peer_ip=PEER_IPS[2],
                   tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r2,
    ):
        # Use incompressible random payloads so RDB LZF compression does not shrink transfer size.
        with r1.client(timeout=30.0) as c1:
            for s in range(0, n_keys, 50):
                e = min(s + 50, n_keys)
                c1.cmd_pipeline([("SET", f"fs:{i:06d}", rng.randbytes(val_sz)) for i in range(s, e)])
            c1.cmd("SAVE")
        rdb_path = r1.data_dir / "dump.rdb"
        rdb_bytes = rdb_path.stat().st_size if rdb_path.exists() else dataset_mb * 1000 * 1000
        tc0 = netem.peer_band_counters()
        t0 = time.perf_counter()
        completed = False
        timeout_err: Optional[str] = None
        try:
            with r2.client(timeout=10.0) as c2:
                ip, port = r1.peer_addr()
                assert r1.shard_id is not None
                c2.cmd("AA", "PEER", "ADD", ip, port, r1.shard_id)
                wait_until(
                    lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                    timeout=timeout_s,
                    interval=0.1,
                    desc=f"FULLSYNC_AA {profile_key} loss={loss}%",
                )
            completed = True
        except TimeoutError as exc:
            completed = False
            timeout_err = str(exc)
            print(f"[WARN] FULLSYNC_AA {profile_key} loss={loss}% timed out: {exc}", file=sys.stderr, flush=True)
        elapsed = time.perf_counter() - t0
        tc1 = netem.peer_band_counters()
        # Use tc wire bytes if timed out, rdb_bytes if completed (plus record both).
        wire_bytes = tc1["bytes"] - tc0["bytes"]
        goodput_rdb_KB_s = (rdb_bytes / elapsed) / 1000.0 if (completed and elapsed > 0) else None
        goodput_wire_KB_s = (wire_bytes / elapsed) / 1000.0 if elapsed > 0 else 0.0
        with r2.client(timeout=5.0) as c2:
            r2_info = c2.aa_info()
        return {
            "profile": profile_key,
            "one_way_loss_pct": loss,
            "completed": completed,
            "timeout_error": timeout_err,
            "dataset_target_MB": dataset_mb,
            "rdb_bytes": rdb_bytes,
            "wire_bytes_tc": wire_bytes,
            "elapsed_s": round(elapsed, 3),
            "rdb_goodput_KB_s": round(goodput_rdb_KB_s, 2) if goodput_rdb_KB_s is not None else None,
            "wire_goodput_KB_s": round(goodput_wire_KB_s, 2),
            "projected_100MiB_min": round((100 * 1024 * 1024 / ((goodput_rdb_KB_s or goodput_wire_KB_s) * 1000.0)) / 60.0, 2)
            if (goodput_rdb_KB_s or goodput_wire_KB_s) > 0 else None,
            "projected_1GiB_hr": round((1024 * 1024 * 1024 / ((goodput_rdb_KB_s or goodput_wire_KB_s) * 1000.0)) / 3600.0, 2)
            if (goodput_rdb_KB_s or goodput_wire_KB_s) > 0 else None,
            "tls_failures": int(r2_info.get("aa_peer_tls_failures_total", 0)),
        }


def run_suite3(
    valkey_bin: Path,
    crdt_module: Path,
    netem: NetemController,
    tls_certs: tuple[Path, Path, Path, ssl.SSLContext],
    profiles: Sequence[str],
    quick: bool,
) -> dict[str, Any]:
    print("[Suite 3] Cross-region RTT sweep P1-P4 with mutual TLS...", flush=True)
    reps = 1 if quick else 3
    n_conv = 100 if quick else 350
    rates = [10, 100, 1000] if quick else [10, 100, 1000, 5000]
    rate_durations = {10: 5.0 if quick else 10.0, 100: 3.0 if quick else 5.0, 1000: 2.0, 5000: 1.5}

    by_profile: dict[str, Any] = {}
    tls_cipher = "unknown"

    for pk in profiles:
        print(f"  [Suite 3] Profile {pk} ({PROFILES[pk]['rtt_ms']} ms, {PROFILES[pk]['one_way_loss_pct']}% loss)...", flush=True)
        netem.set_profile(pk)
        mesh_runs: list[dict[str, Any]] = []
        hub_runs: list[dict[str, Any]] = []
        pace_s = 0.005 if pk in ("P1", "P2") else 0.01

        for rep in range(reps):
            # 1-hop Mesh (R1 <-> R2 <-> R3 <-> R1)
            with (
                ValkeyNode(valkey_bin, crdt_module, deployment_id=1, load_crdt=True, peer_ip=PEER_IPS[1],
                           tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r1,
                ValkeyNode(valkey_bin, crdt_module, deployment_id=2, load_crdt=True, peer_ip=PEER_IPS[2],
                           tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r2,
                ValkeyNode(valkey_bin, crdt_module, deployment_id=3, load_crdt=True, peer_ip=PEER_IPS[3],
                           tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r3,
            ):
                if tls_cipher == "unknown":
                    tls_cipher = probe_tls_cipher(r1)
                connect_mesh([r1, r2, r3], timeout=30.0)
                c_res = _measure_convergence_run(r1, r3, n_conv, pace_s, timeout_s=45.0)
                with r1.client() as cr1, r3.client() as cr3:
                    c_res["tls_failures"] = int(cr1.aa_info()["aa_peer_tls_failures_total"]) + int(cr3.aa_info()["aa_peer_tls_failures_total"])
                mesh_runs.append(c_res)
                if rep == 0:
                    # Run hot-key LWW conflict & CRDT exact convergence on this live TLS mesh!
                    hotkey_res = []
                    for rate in rates:
                        hotkey_res.append(_run_hotkey_conflict(r1, r2, rate, rate_durations[rate], f"hot:{pk}:{rate}"))
                    crdt_conv = _run_crdt_concurrent_convergence(r1, r2, 100 if quick else 300)

            # 2-hop Hub/Line (R1 <-> R2 <-> R3, no direct R1-R3 link)
            with (
                ValkeyNode(valkey_bin, crdt_module, deployment_id=1, load_crdt=False, peer_ip=PEER_IPS[1],
                           tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r1,
                ValkeyNode(valkey_bin, crdt_module, deployment_id=2, load_crdt=False, peer_ip=PEER_IPS[2],
                           tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r2,
                ValkeyNode(valkey_bin, crdt_module, deployment_id=3, load_crdt=False, peer_ip=PEER_IPS[3],
                           tls_certs=tls_certs, allow_insecure_plaintext=False, appendonly=False) as r3,
            ):
                connect_hub(r2, [r1, r3], timeout=30.0)
                h_res = _measure_convergence_run(r1, r3, n_conv, pace_s, timeout_s=60.0)
                hub_runs.append(h_res)

        mesh_p50s = [r["stats"]["p50_ms"] for r in mesh_runs]
        mesh_p99s = [r["stats"]["p99_ms"] for r in mesh_runs]
        hub_p50s = [r["stats"]["p50_ms"] for r in hub_runs]
        hub_p99s = [r["stats"]["p99_ms"] for r in hub_runs]
        by_profile[pk] = {
            "profile": PROFILES[pk],
            "slo_p99_ms": 3.0 * PROFILES[pk]["rtt_ms"] + 250.0,
            "mesh_1hop_runs": mesh_runs,
            "mesh_1hop_summary": {
                "median_p50_ms": round(percentile(mesh_p50s, 50), 3),
                "min_p50_ms": round(min(mesh_p50s), 3),
                "max_p50_ms": round(max(mesh_p50s), 3),
                "median_p99_ms": round(percentile(mesh_p99s, 50), 3),
                "min_p99_ms": round(min(mesh_p99s), 3),
                "max_p99_ms": round(max(mesh_p99s), 3),
            },
            "hub_2hop_runs": hub_runs,
            "hub_2hop_summary": {
                "median_p50_ms": round(percentile(hub_p50s, 50), 3),
                "min_p50_ms": round(min(hub_p50s), 3),
                "max_p50_ms": round(max(hub_p50s), 3),
                "median_p99_ms": round(percentile(hub_p99s, 50), 3),
                "min_p99_ms": round(min(hub_p99s), 3),
                "max_p99_ms": round(max(hub_p99s), 3),
            },
            "hotkey_lww_conflict": hotkey_res,
            "crdt_concurrent_exact": crdt_conv,
        }

    # (c) Single-flow sustained replication throughput collapse: P3 0%, P4 0%, P4 0.5%
    print("  [Suite 3c] Single-flow FULLSYNC_AA + raw TCP goodput collapse (P3 vs P4 0% vs P4 0.5%)...", flush=True)
    # Default non-quick target is 5 MB; archived results.json used a 3 MB incompressible patch run.
    fs_size_mb = 3 if quick else 5
    raw_dur = 10.0 if quick else 20.0
    goodput_cmp = {
        "fullsync_P3_0pct": _measure_fullsync_goodput(valkey_bin, crdt_module, netem, tls_certs, "P3", dataset_mb=fs_size_mb, loss_override_pct=0.0, timeout_s=60.0),
        "fullsync_P4_0pct": _measure_fullsync_goodput(valkey_bin, crdt_module, netem, tls_certs, "P4", dataset_mb=fs_size_mb, loss_override_pct=0.0, timeout_s=60.0),
        "fullsync_P4_0_5pct": _measure_fullsync_goodput(valkey_bin, crdt_module, netem, tls_certs, "P4", dataset_mb=fs_size_mb, loss_override_pct=0.5, timeout_s=120.0),
        "raw_tcp_P3_0pct": measure_raw_tcp_single_flow(netem, "P3", duration_s=raw_dur, loss_override_pct=0.0),
        "raw_tcp_P4_0pct": measure_raw_tcp_single_flow(netem, "P4", duration_s=raw_dur, loss_override_pct=0.0),
        "raw_tcp_P4_0_5pct": measure_raw_tcp_single_flow(netem, "P4", duration_s=raw_dur, loss_override_pct=0.5),
    }
    netem.clear_delay()
    return {"tls_cipher": tls_cipher, "reps": reps, "profiles": by_profile, "single_flow_throughput": goodput_cmp}


# ---------------------------------------------------------------------------
# Suite 4: Breaking-Point Stress Probes (4a - 4e)
# ---------------------------------------------------------------------------


def run_suite4(valkey_bin: Path, crdt_module: Path, netem: NetemController, quick: bool) -> dict[str, Any]:
    print("[Suite 4] Breaking-point stress probes (4a-4e)...", flush=True)
    out: dict[str, Any] = {}

    # 4a: Delete-burst tombstone RAM ramp under partition
    print("  [Suite 4a] Delete-burst tombstone RAM ramp...", flush=True)
    netem.set_profile("P1")
    tomb_cap = 8 * 1024 * 1024  # Scaled cap (8 MiB vs 256 MiB default) to observe real emergency ejection live.
    seed_keys = 175000 if quick else 220000
    key_len = 32
    with (
        ValkeyNode(valkey_bin, crdt_module, deployment_id=1, peer_ip=PEER_IPS[1], appendonly=False, extra_args=[
            "--aa-max-tombstone-bytes", str(tomb_cap),
            "--aa-peer-eject-timeout-ms", "3600000",
            "--aa-emergency-eject-min-silence-ms", "10000",
            "--aa-eject-cooldown-ms", "5000",
            "--aa-origin-backlog-size", str(64 * 1024 * 1024),
        ]) as r1,
        ValkeyNode(valkey_bin, crdt_module, deployment_id=2, peer_ip=PEER_IPS[2], appendonly=False, extra_args=[
            "--aa-origin-backlog-size", str(64 * 1024 * 1024),
        ]) as r2,
    ):
        # Seed R1 before peering so R2 gets a clean FULLSYNC_AA without mid-seed backlog overflow.
        with r1.client(timeout=60.0) as c1:
            for s in range(0, seed_keys, 500):
                e = min(s + 500, seed_keys)
                c1.cmd_pipeline([("SET", f"tomb:{i:027d}", "v") for i in range(s, e)])
        connect_mesh([r1, r2], timeout=60.0)
        with r2.client(timeout=60.0) as c2:
            wait_until(lambda: int(c2.cmd("DBSIZE")) >= seed_keys, timeout=60.0, desc="4a seed sync")
        with r1.client() as c1:
            m_before = c1.info_section("memory")
            i_before = c1.aa_info()
        netem.partition_ip(PEER_IPS[1], PEER_IPS[2])
        t_start = time.monotonic()
        ejected_at_s: Optional[float] = None
        samples_4a: list[dict[str, Any]] = []
        deleted = 0
        ejected_info: dict[str, Any] = {}
        try:
            with r1.client(timeout=60.0) as c1:
                batch = 200
                target_del_s = 12000.0
                batch_interval = batch / target_del_s
                for s in range(0, seed_keys, batch):
                    bt0 = time.monotonic()
                    e = min(s + batch, seed_keys)
                    try:
                        c1.cmd_pipeline([("DEL", f"tomb:{i:027d}") for i in range(s, e)])
                        deleted += e - s
                    except RespError as exc:
                        samples_4a.append({"t_s": round(time.monotonic() - t_start, 2), "error": str(exc)})
                        break
                    if (s // batch) % 50 == 0 or e == seed_keys:
                        ai = c1.aa_info()
                        mi = c1.info_section("memory")
                        el = time.monotonic() - t_start
                        tcnt = int(ai["tombstone_count"])
                        tmem = int(ai["tombstone_mem_bytes"])
                        ffp = ai.get("force_fullsync_peers", "-")
                        samples_4a.append({
                            "t_s": round(el, 2),
                            "deleted": deleted,
                            "tombstone_count": tcnt,
                            "tombstone_mem_bytes": tmem,
                            "used_memory": int(mi["used_memory"]),
                            "rss_bytes": int(mi["used_memory_rss"]),
                            "force_fullsync_peers": ffp,
                        })
                        if ffp != "-" and ejected_at_s is None:
                            ejected_at_s = round(el, 2)
                            ejected_info = {"tombstone_count": tcnt, "tombstone_mem_bytes": tmem, "force_fullsync_peers": ffp}
                            break
                    rem = batch_interval - (time.monotonic() - bt0)
                    if rem > 0:
                        time.sleep(rem)
                # Wait past the 10s silence gate (35s total; archived results.json ran 25.0s total)
                # and detect real emergency ejection via log or peer state.
                if ejected_at_s is None:
                    wait_end = t_start + 35.0
                    while time.monotonic() < wait_end:
                        c1.cmd("PING")
                        ai = c1.aa_info()
                        log_txt = r1.read_log()
                        if "Emergency tombstone cap hit" in log_txt or ai.get("force_fullsync_peers", "-") != "-":
                            ejected_at_s = round(time.monotonic() - t_start, 2)
                            ejected_info = {
                                "tombstone_count": int(ai["tombstone_count"]),
                                "tombstone_mem_bytes": int(ai["tombstone_mem_bytes"]),
                                "force_fullsync_peers": ai.get("force_fullsync_peers", "-"),
                                "log_match": [ln for ln in log_txt.splitlines() if "Emergency tombstone" in ln or "Ejected peer" in ln][-3:],
                            }
                            break
                        time.sleep(0.25)
                final_ai = c1.aa_info()
                final_mi = c1.info_section("memory")
        finally:
            netem.heal_partitions()
        tcnt_f = max(1, int(final_ai["tombstone_count"]))
        tmem_f = int(final_ai["tombstone_mem_bytes"])
        best_sample = max(samples_4a, key=lambda x: x.get("tombstone_count", 0), default={})
        b_cnt = max(1, best_sample.get("tombstone_count", tcnt_f))
        b_mem = best_sample.get("tombstone_mem_bytes", tmem_f)
        b_rss = best_sample.get("rss_bytes", int(final_mi["used_memory_rss"]))
        rss_del_delta = max(0, b_rss - int(m_before["used_memory_rss"]))
        bytes_per_tomb = b_mem / b_cnt
        rss_per_tomb_del = rss_del_delta / b_cnt
        proj_256m_time_min = (268435456.0 / (bytes_per_tomb * 10000.0)) / 60.0 if bytes_per_tomb > 0 else 0.0
        out["probe_4a_delete_tombstones"] = {
            "key_bytes": key_len,
            "scaled_cap_bytes": tomb_cap,
            "seed_keys": seed_keys,
            "deleted_ops": deleted,
            "peak_tombstone_count": b_cnt,
            "peak_tombstone_mem_bytes": b_mem,
            "bytes_per_tombstone_tracked": round(bytes_per_tomb, 2),
            "rss_delta_during_deletes_bytes": rss_del_delta,
            "rss_bytes_per_tombstone_del_phase": round(rss_per_tomb_del, 2),
            "used_memory_before": int(m_before["used_memory"]),
            "rss_before": int(m_before["used_memory_rss"]),
            "rss_at_peak": b_rss,
            "rss_after": int(final_mi["used_memory_rss"]),
            "ejected_at_s": ejected_at_s,
            "ejected_info": ejected_info,
            "final_force_fullsync_peers": final_ai.get("force_fullsync_peers", "-"),
            "projected_256MiB_time_at_10k_del_s_min": round(proj_256m_time_min, 2),
            "projected_1h_safe_max_del_s": round((268435456.0 / (bytes_per_tomb * 3600.0)), 1) if bytes_per_tomb > 0 else 0.0,
            "samples": samples_4a,
            "initial_tombstones": int(i_before["tombstone_count"]),
        }

    # 4b: High-churn OR-Set dot accumulation under partition (single writer R1)
    print("  [Suite 4b] High-churn OR-Set dot accumulation under partition...", flush=True)
    dur_4b = 20.0 if quick else 45.0
    with (
        ValkeyNode(valkey_bin, crdt_module, deployment_id=1, load_crdt=True, peer_ip=PEER_IPS[1], appendonly=False) as r1,
        ValkeyNode(valkey_bin, crdt_module, deployment_id=2, load_crdt=True, peer_ip=PEER_IPS[2], appendonly=False) as r2,
    ):
        connect_mesh([r1, r2])
        netem.partition_ip(PEER_IPS[1], PEER_IPS[2])
        samples_4b: list[dict[str, Any]] = []
        pairs_done = 0
        try:
            with r1.client(timeout=60.0) as c1:
                m0 = c1.info_section("memory")
                used0 = int(m0["used_memory"])
                rss0 = int(m0["used_memory_rss"])
                t0 = time.monotonic()
                next_sample = t0 + 2.0
                seq = 0
                batch = 50
                while time.monotonic() - t0 < dur_4b:
                    cmds = []
                    for _ in range(batch):
                        seq += 1
                        elem = f"e{seq:031d}"  # 32 B element
                        cmds.append(("SADD", "churn:orset", elem))
                        cmds.append(("SREM", "churn:orset", elem))
                    c1.cmd_pipeline(cmds)
                    pairs_done += batch
                    now = time.monotonic()
                    if now >= next_sample:
                        mi = c1.info_section("memory")
                        samples_4b.append({
                            "t_s": round(now - t0, 2),
                            "pairs_done": pairs_done,
                            "used_delta_MiB": round((int(mi["used_memory"]) - used0) / 1048576.0, 3),
                            "rss_delta_MiB": round((int(mi["used_memory_rss"]) - rss0) / 1048576.0, 3),
                        })
                        next_sample = now + 2.0
                elapsed_4b = time.monotonic() - t0
                m1 = c1.info_section("memory")
                mu = _opt_int(c1.cmd("MEMORY", "USAGE", "churn:orset"), "MEMORY USAGE churn:orset")
                scard = _opt_int(c1.cmd("SCARD", "churn:orset"), "SCARD churn:orset")
        finally:
            netem.heal_partitions()
        used_delta = int(m1["used_memory"]) - used0
        rss_delta = int(m1["used_memory_rss"]) - rss0
        rate_pairs_s = pairs_done / elapsed_4b if elapsed_4b > 0 else 0.0
        bytes_per_removed_dot_used = used_delta / pairs_done if pairs_done > 0 else 0.0
        bytes_per_removed_dot_rss = rss_delta / pairs_done if pairs_done > 0 else 0.0
        out["probe_4b_orset_churn"] = {
            "duration_s": round(elapsed_4b, 2),
            "elem_bytes": 32,
            "pairs_done": pairs_done,
            "scard_after_churn": scard,
            "achieved_pairs_per_s": round(rate_pairs_s, 1),
            "used_memory_delta_MiB": round(used_delta / 1048576.0, 3),
            "rss_delta_MiB": round(rss_delta / 1048576.0, 3),
            "key_memory_usage_bytes": mu,
            "used_bytes_per_removed_dot": round(bytes_per_removed_dot_used, 2),
            "rss_bytes_per_removed_dot": round(bytes_per_removed_dot_rss, 2),
            "actual_used_MiB_per_s": round((used_delta / elapsed_4b) / 1048576.0, 4),
            "normalized_10k_rem_s_used_MiB_per_s": round((bytes_per_removed_dot_used * 10000.0) / 1048576.0, 3),
            "normalized_10k_rem_s_rss_MiB_per_s": round((bytes_per_removed_dot_rss * 10000.0) / 1048576.0, 3),
            "samples": samples_4b,
        }

    # 4c: Cooperative FULLSYNC_AA merge-load client p99 (small keys vs big keys)
    print("  [Suite 4c] Cooperative FULLSYNC_AA merge-load client p99...", flush=True)
    netem.set_profile("P1")

    def run_4c_case(label: str, seed_fn: Callable[[RespClient], None]) -> dict[str, Any]:
        with (
            ValkeyNode(valkey_bin, crdt_module, deployment_id=1, load_crdt=True, peer_ip=PEER_IPS[1], appendonly=False) as sender,
            ValkeyNode(valkey_bin, crdt_module, deployment_id=2, load_crdt=True, peer_ip=PEER_IPS[2], appendonly=False, extra_args=[
                "--aa-fullsync-load-budget-us", "2000",
                "--aa-fullsync-load-max-keys", "256",
            ]) as receiver,
        ):
            with sender.client(timeout=60.0) as cs:
                seed_fn(cs)
            lats_ms: list[float] = []
            stop_evt = threading.Event()
            errors: list[str] = []

            def prober() -> None:
                try:
                    with receiver.client(timeout=30.0) as pr:
                        idx = 0
                        while not stop_evt.is_set():
                            t0 = time.perf_counter()
                            pr.cmd("SET", f"probe:{idx % 500}", "ok")
                            lats_ms.append((time.perf_counter() - t0) * 1000.0)
                            idx += 1
                            time.sleep(0.002)
                except Exception as exc:  # noqa: BLE001
                    print(f"[WARN] Suite 4c {label} prober error: {exc!r}", file=sys.stderr, flush=True)
                    errors.append(str(exc))

            th = threading.Thread(target=prober, daemon=True)
            th.start()
            time.sleep(0.05)
            t_sync = time.perf_counter()
            with receiver.client(timeout=60.0) as cr:
                ip, port = sender.peer_addr()
                assert sender.shard_id is not None
                cr.cmd("AA", "PEER", "ADD", ip, port, sender.shard_id)
                wait_until(
                    lambda: any("state=9 " in s for s in cr.cmd_str("AA", "PEER", "LIST")),
                    timeout=60.0,
                    interval=0.01,
                    desc=f"4c {label} ONLINE",
                )
            sync_s = time.perf_counter() - t_sync
            stop_evt.set()
            th.join(timeout=5.0)
            if errors:
                print(f"[WARN] Suite 4c {label} finished with {len(errors)} probe error(s): {errors}", file=sys.stderr, flush=True)
            with receiver.client() as cr:
                ai = cr.aa_info()
            return {
                "case": label,
                "sync_elapsed_s": round(sync_s, 3),
                "receiver_client_latency": latency_stats(lats_ms),
                "probe_errors": errors,
                "probe_failed": bool(errors),
                "fullsync_load_slices": int(ai.get("fullsync_load_slices", 0)),
                "fullsync_load_keys": int(ai.get("fullsync_load_keys", 0)),
                "fullsync_load_max_slice_us": int(ai.get("fullsync_load_max_slice_us", 0)),
            }

    small_n = 25000 if quick else 50000
    def seed_small(cs: RespClient) -> None:
        val = "v" * 64
        for s in range(0, small_n, 500):
            e = min(s + 500, small_n)
            cs.cmd_pipeline([("SET", f"sm:{i:08d}", val) for i in range(s, e)])

    def seed_4m(cs: RespClient) -> None:
        big4 = b"B" * (4 * 1024 * 1024)
        cs.cmd("SET", "big:4m", big4)
        for s in range(0, 2000, 200):
            cs.cmd_pipeline([("SET", f"pad:{i}", "x" * 64) for i in range(s, s + 200)])

    def seed_10m_hash50k(cs: RespClient) -> None:
        big10 = b"C" * (10 * 1024 * 1024)
        cs.cmd("SET", "big:10m", big10)
        for s in range(0, 50000, 500):
            args: list[str] = ["HSET", "big:hash50k"]
            for j in range(s, s + 500):
                args += [f"f{j:05d}", "v" * 32]
            cs.cmd(*args)
        for s in range(0, 2000, 200):
            cs.cmd_pipeline([("SET", f"pad:{i}", "x" * 64) for i in range(s, s + 200)])

    out["probe_4c_merge_load"] = {
        "small_keys": run_4c_case(f"{small_n}_small_keys", seed_small),
        "big_4MiB_string": run_4c_case("4MiB_string", seed_4m),
        "big_10MiB_and_50k_hash": run_4c_case("10MiB_string_plus_50k_crdt_hash", seed_10m_hash50k),
    }

    # 4d: appendfsync always vs everysec + simulated hold-queue stall cliff
    print("  [Suite 4d] appendfsync always vs everysec & hold-queue stall [SIMULATED-FSYNC-HOLD]...", flush=True)
    fsync_cmp: dict[str, Any] = {}
    fsync_ops = 500 if quick else 2000
    for mode in ("everysec", "always"):
        with ValkeyNode(valkey_bin, crdt_module, deployment_id=1, appendonly=True, appendfsync=mode) as r1:
            lat = run_sequential_latency(r1, lambda i: ("SET", f"fs:{i}", "x" * 128), fsync_ops, warmup=50)
            fsync_cmp[mode] = lat

    hold_cap = 64 * 1024 * 1024
    with (
        ValkeyNode(valkey_bin, crdt_module, deployment_id=1, peer_ip=PEER_IPS[1], appendonly=True, appendfsync="always", extra_args=[
            "--aa-max-outbound-hold-bytes", str(hold_cap),
            "--aa-sim-fsync-hold", "yes",
        ]) as r1,
        ValkeyNode(valkey_bin, crdt_module, deployment_id=2, peer_ip=PEER_IPS[2], appendonly=True, appendfsync="everysec") as r2,
    ):
        connect_mesh([r1, r2])
        payload_16k = "H" * 16384
        hit_cap = False
        err_msg = ""
        writes_before_cap = 0
        t0 = time.monotonic()
        with r1.client(timeout=60.0) as c1, r2.client(timeout=30.0) as c2:
            # Fill 64 MiB hold queue quickly using 16 KiB values (~4096 ops).
            max_ops = 6000
            for i in range(max_ops):
                try:
                    c1.cmd("SET", f"h:{i}", payload_16k)
                    writes_before_cap += 1
                except RespError as exc:
                    hit_cap = True
                    err_msg = str(exc)
                    break
            fill_s = time.monotonic() - t0
            ai_held = c1.aa_info()
            held_bytes = int(ai_held["outbound_hold_bytes"])
            # Wait >10s (11.5s) to verify Conn 2 control/acks stay alive (zero false 10s teardown!).
            time.sleep(11.5)
            peer_lines_during_hold = c1.cmd_str("AA", "PEER", "LIST")
            peer_online_during_hold = any("state=9 " in s for s in peer_lines_during_hold)
            c2_saw_h0_while_held = c2.cmd("GET", "h:0") is not None
            # Release hold and verify drain.
            t_rel = time.monotonic()
            c1.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "no")
            wait_until(lambda: int(c1.aa_info()["outbound_hold_bytes"]) == 0, timeout=30.0, desc="hold drain")
            wait_until(lambda: c2.cmd("GET", "h:0") is not None, timeout=30.0, desc="h:0 replicated after release")
            drain_s = time.monotonic() - t_rel
    out["probe_4d_fsync_hold"] = {
        "mode_label": "SIMULATED-FSYNC-HOLD (--aa-sim-fsync-hold; dm-delay requires root)",
        "appendfsync_comparison": fsync_cmp,
        "hold_cap_bytes": hold_cap,
        "writes_before_cap": writes_before_cap,
        "hit_cap": hit_cap,
        "cap_error": err_msg,
        "fill_elapsed_s": round(fill_s, 3),
        "effective_fill_rate_MB_s": round((held_bytes / fill_s) / 1e6, 2) if fill_s > 0 else 0.0,
        "outbound_hold_bytes_at_cap": held_bytes,
        "peer_online_after_11_5s_hold": peer_online_during_hold,
        "c2_received_held_key_before_release": c2_saw_h0_while_held,
        "drain_elapsed_s": round(drain_s, 3),
    }

    # 4e: Rolling-backlog overflow & FULLSYNC_AA fallback (i) P4 0% loss vs (ii) P4 0.5% loss
    print("  [Suite 4e] Rolling-backlog overflow (P4 0% loss vs P4 0.5% loss)...", flush=True)
    backlog_cap = 1342177  # 1.28 MiB (simulating R=3, N=100 scattered)

    def run_4e_sub(label: str, loss_pct: float, rates_MB_s: Sequence[float], dur_s: float) -> list[dict[str, Any]]:
        sub_results: list[dict[str, Any]] = []
        netem.set_loss_override(140.0, 12.5, loss_pct)
        for rate in rates_MB_s:
            val_sz = 1024
            # Target approximate frame size ~1150 B -> adjust ops/s so payload+header matches rate.
            ops_per_s = max(10, int((rate * 1e6) / 1150.0))
            with (
                ValkeyNode(valkey_bin, crdt_module, deployment_id=1, peer_ip=PEER_IPS[1], appendonly=False, extra_args=[
                    "--aa-origin-backlog-size", str(backlog_cap),
                ]) as r1,
                ValkeyNode(valkey_bin, crdt_module, deployment_id=2, peer_ip=PEER_IPS[2], appendonly=False, extra_args=[
                    "--aa-origin-backlog-size", str(backlog_cap),
                ]) as r2,
            ):
                connect_mesh([r1, r2], timeout=30.0)
                with r1.client() as c1, r2.client() as c2:
                    i1_0 = c1.aa_info()
                    i2_0 = c2.aa_info()
                    fs0 = int(i2_0["fullsync_load_keys"])
                    ov0 = int(i1_0["aa_overflow_drop_total"]) + int(i2_0["aa_overflow_drop_total"])
                    rst0 = int(i1_0["aa_backlog_oversize_reset_total"])
                val = "X" * val_sz
                sent_ops = 0
                batch = max(1, min(50, ops_per_s // 20))
                batch_interval = batch / ops_per_s
                t0 = time.perf_counter()
                deadline = t0 + dur_s
                with r1.client(timeout=30.0) as c1:
                    while time.perf_counter() < deadline:
                        bt0 = time.perf_counter()
                        cmds = [("SET", f"bl:{sent_ops + j:08d}", val) for j in range(batch)]
                        c1.cmd_pipeline(cmds)
                        sent_ops += batch
                        rem = batch_interval - (time.perf_counter() - bt0)
                        if rem > 0:
                            time.sleep(rem)
                elapsed = time.perf_counter() - t0
                # Record lag right at end of burst and check if peer fell out of ONLINE or triggered FULLSYNC_AA.
                with r1.client() as c1, r2.client() as c2:
                    r2_dbsize_end = int(c2.cmd("DBSIZE"))
                    peer_list_end = c2.cmd_str("AA", "PEER", "LIST")
                    i1_end = c1.aa_info()
                    i2_end = c2.aa_info()
                # Phase 2: simulate a short 0.5s reconnect blip while writing at `rate`
                # to test whether the 1.28 MiB rolling backlog recovers via PSYNC_AA or falls back to FULLSYNC_AA.
                blip_s = 0.5
                ip1, p1 = r1.peer_addr()
                with r2.client(timeout=10.0) as c2:
                    c2.cmd("AA", "PEER", "DEL", ip1, p1, r1.shard_id)
                blip_ops = 0
                bt_start = time.perf_counter()
                with r1.client(timeout=30.0) as c1:
                    while time.perf_counter() - bt_start < blip_s:
                        lt0 = time.perf_counter()
                        cmds = [("SET", f"blb:{blip_ops + j:08d}", val) for j in range(batch)]
                        c1.cmd_pipeline(cmds)
                        blip_ops += batch
                        rem = batch_interval - (time.perf_counter() - lt0)
                        if rem > 0:
                            time.sleep(rem)
                with r2.client(timeout=15.0) as c2:
                    c2.cmd("AA", "PEER", "ADD", ip1, p1, r1.shard_id)
                    wait_until(lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                               timeout=30.0, interval=0.05, desc="4e reconnect ONLINE")
                time.sleep(2.0)
                with r1.client() as c1, r2.client() as c2:
                    i1_1 = c1.aa_info()
                    i2_1 = c2.aa_info()
                    r2_dbsize_post = int(c2.cmd("DBSIZE"))
                    peer_list_post = c2.cmd_str("AA", "PEER", "LIST")
                log_r1 = r1.read_log()
                log_r2 = r2.read_log()
                fullsync_triggered = (
                    int(i2_1["fullsync_load_keys"]) > fs0
                    or "FULLSYNC_AA" in log_r1
                    or "FULLSYNC_AA" in log_r2
                    or "evicted" in log_r1.lower()
                )
                delivered_MB_s = (r2_dbsize_end * val_sz) / elapsed / 1e6 if elapsed > 0 else 0.0
                sub_results.append({
                    "subprobe": label,
                    "loss_pct": loss_pct,
                    "target_rate_MB_s": rate,
                    "achieved_payload_MB_s": round((sent_ops * val_sz) / elapsed / 1e6, 3),
                    "delivered_payload_MB_s_live": round(delivered_MB_s, 3),
                    "sent_ops": sent_ops,
                    "lag_ops_at_burst_end": sent_ops - r2_dbsize_end,
                    "blip_ops_during_0_5s": blip_ops,
                    "r2_dbsize_at_burst_end": r2_dbsize_end,
                    "r2_dbsize_after_reconnect": r2_dbsize_post,
                    "backlog_bytes_r1_end": int(i1_end["aa_backlog_total_bytes"]),
                    "fullsync_load_keys_delta": int(i2_1["fullsync_load_keys"]) - fs0,
                    "overflow_drop_delta": (int(i1_1["aa_overflow_drop_total"]) + int(i2_1["aa_overflow_drop_total"])) - ov0,
                    "backlog_reset_delta": int(i1_1["aa_backlog_oversize_reset_total"]) - rst0,
                    "fullsync_triggered_on_reconnect": fullsync_triggered,
                    "peer_list_end": peer_list_end,
                    "peer_list_post": peer_list_post,
                })
        return sub_results

    dur_4e = 4.0 if quick else 6.0
    out["probe_4e_backlog_overflow"] = {
        "origin_backlog_bytes": backlog_cap,
        "p4_bdp_break_even_MB_s": round((backlog_cap / 0.28) / 1e6, 2),
        "sub_i_p4_0pct_loss": run_4e_sub("P4_0pct_loss", 0.0, [2.0, 5.5] if quick else [2.0, 4.5, 6.0, 8.0], dur_4e),
        "sub_ii_p4_0_5pct_loss": run_4e_sub("P4_0_5pct_loss", 0.5, [0.25, 1.0] if quick else [0.1, 0.25, 0.5, 1.0, 2.0], dur_4e),
    }
    netem.clear_delay()
    return out


# ---------------------------------------------------------------------------
# Metadata & Entrypoint
# ---------------------------------------------------------------------------


def collect_metadata(valkey_bin: Path, netem: NetemController) -> dict[str, Any]:
    cpu_model = "unknown"
    try:
        for ln in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("model name"):
                cpu_model = ln.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem_gb = 0.0
    try:
        for ln in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("MemTotal:"):
                mem_gb = round(int(ln.split()[1]) / (1024 * 1024), 2)
                break
    except OSError:
        pass
    valkey_ver = run_cmd([str(valkey_bin), "--version"], check=False).stdout.strip()
    openssl_ver = run_cmd(["openssl", "version"], check=False).stdout.strip()
    tc_ver = run_cmd(["tc", "-V"], check=False).stdout.strip()
    cc = run_cmd(["sysctl", "-n", "net.ipv4.tcp_congestion_control"], check=False).stdout.strip()
    raw_kernel = platform.release()
    m_kern = re.match(r"^(\d+\.\d+(?:\.\d+)?)", raw_kernel)
    kernel_label = f"{m_kern.group(1)} ({platform.machine()})" if m_kern else f"{raw_kernel.split('-', 1)[0]} ({platform.machine()})"
    return {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cpu_model": cpu_model,
        "cpu_count": os.cpu_count(),
        "mem_gb": mem_gb,
        "kernel": kernel_label,
        "arch": platform.machine(),
        "python_version": platform.python_version(),
        "valkey_version": valkey_ver,
        "openssl_version": openssl_ver,
        "tc_version": tc_ver,
        "tcp_congestion_control": cc,
        "lo_mtu": netem.lo_mtu,
        "ethtool_offload_disabled": netem.offload_disabled,
        "netem_mode": netem.mode,
        "tls_enabled": True,
    }


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Valkey Active-Active cross-region tc netem benchmark harness")
    p.add_argument("--valkey-bin", type=Path, required=True, help="Path to built valkey-server binary")
    p.add_argument("--crdt-module", type=Path, required=True, help="Path to built valkey_aa_crdt.so module")
    p.add_argument("--out-dir", type=Path, default=Path("./perf_results"), help="Directory for results.json")
    p.add_argument("--suites", type=str, default="1,2,3,4", help="Comma-separated suites to run (1,2,3,4)")
    p.add_argument("--profiles", type=str, default="P1,P2,P3,P4", help="Comma-separated WAN profiles")
    p.add_argument("--quick", action="store_true", help="Shorter smoke-test counts across all suites/profiles")
    p.add_argument("--in-netns", action="store_true", help=argparse.SUPPRESS)
    return p.parse_args()


def main() -> int:
    args = parse_args()
    valkey_bin = args.valkey_bin.resolve()
    crdt_module = args.crdt_module.resolve()
    out_dir = args.out_dir.resolve()
    if not valkey_bin.exists():
        print(f"ERROR: valkey-server not found: {valkey_bin}", file=sys.stderr)
        return 1
    if not crdt_module.exists():
        print(f"ERROR: CRDT module not found: {crdt_module}", file=sys.stderr)
        return 1

    # Re-exec inside unprivileged user+net namespace so tc netem is completely isolated.
    if not args.in_netns:
        unshare_bin = shutil.which("unshare")
        if not unshare_bin:
            print("ERROR: `unshare` not found; required for isolated tc netem namespace", file=sys.stderr)
            return 1
        reexec_cmd = [unshare_bin, "-r", "-n", sys.executable, str(Path(__file__).resolve()), "--in-netns"] + sys.argv[1:]
        os.execvp(unshare_bin, reexec_cmd)

    suites = {s.strip() for s in args.suites.split(",") if s.strip()}
    profiles = [p.strip().upper() for p in args.profiles.split(",") if p.strip()]
    for pk in profiles:
        if pk not in PROFILES:
            print(f"ERROR: Unknown profile {pk}", file=sys.stderr)
            return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    cert_dir = Path(tempfile.mkdtemp(prefix="aa_perf_bench_certs_"))
    with _ACTIVE_LOCK:
        _ACTIVE_TMPDIRS.append(cert_dir)

    netem = NetemController(in_netns=True)
    results: dict[str, Any] = {"quick_mode": args.quick}
    try:
        netem.setup_base()
        results["metadata"] = collect_metadata(valkey_bin, netem)
        print("[Init] Verifying RTT isolation across profiles...", flush=True)
        rtt_ver = verify_rtt_isolation(netem, profiles)
        results["metadata"]["client_vs_peer_rtt_verification"] = rtt_ver

        ca_crt, srv_crt, srv_key, ssl_ctx, _ = generate_tls_certs(cert_dir)
        tls_certs = (ca_crt, srv_crt, srv_key, ssl_ctx)

        out_path = out_dir / "results.json"
        if "1" in suites:
            results["suite1_baseline_and_iothreads"] = run_suite1(valkey_bin, crdt_module, args.quick)
            out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        if "2" in suites:
            results["suite2_crdt_and_wire"] = run_suite2(valkey_bin, crdt_module, netem, args.quick)
            out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        if "3" in suites:
            results["suite3_rtt_sweep_tls"] = run_suite3(valkey_bin, crdt_module, netem, tls_certs, profiles, args.quick)
            out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        if "4" in suites:
            results["suite4_stress_probes"] = run_suite4(valkey_bin, crdt_module, netem, args.quick)
            out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

        out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"[Done] Wrote {out_path}", flush=True)
        return 0
    finally:
        try:
            netem.heal_partitions()
            netem.clear_delay()
        except Exception:  # noqa: BLE001
            pass
        emergency_cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

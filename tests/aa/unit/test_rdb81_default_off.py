#!/usr/bin/env python3
"""Focused RDB 81 default-off and HA replica capability negotiation test.

Portable, stdlib-only check that does not require valkey-check-rdb or the CRDT
module. Pass the path to valkey-server as argv[1] (defaults to src/valkey-server).
"""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Sequence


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


class MiniClient:
    def __init__(self, port: int, timeout: float = 10.0) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = bytearray()

    def close(self) -> None:
        self.sock.close()

    def read_line(self) -> bytes:
        while True:
            idx = self.buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self.buf[:idx])
                del self.buf[: idx + 2]
                return line
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("unexpected EOF")
            self.buf.extend(chunk)

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("unexpected EOF")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def cmd(self, *args: str) -> bytes:
        self.sock.sendall(encode_resp(*args))
        line = self.read_line()
        if line.startswith((b"+", b"-", b":")):
            return line
        if line.startswith(b"$"):
            ln = int(line[1:])
            if ln == -1:
                return b""
            data = self.read_exact(ln)
            assert self.read_exact(2) == b"\r\n"
            return data
        raise AssertionError(f"unexpected RESP reply: {line!r}")


def _skip_len(buf: bytes, pos: int) -> tuple[int, int | None, bool]:
    b = buf[pos]
    t = (b & 0xC0) >> 6
    if t == 0:
        return pos + 1, b & 0x3F, False
    if t == 1:
        return pos + 2, ((b & 0x3F) << 8) | buf[pos + 1], False
    if t == 3:
        return pos + 1, b & 0x3F, True
    if b == 0x80:
        return pos + 5, int.from_bytes(buf[pos + 1 : pos + 5], "big"), False
    if b == 0x81:
        return pos + 9, int.from_bytes(buf[pos + 1 : pos + 9], "big"), False
    raise AssertionError(f"unsupported RDB length encoding 0x{b:02x} at {pos}")


def _skip_str(buf: bytes, pos: int) -> int:
    pos, ln, is_enc = _skip_len(buf, pos)
    assert ln is not None
    if not is_enc:
        return pos + ln
    if ln == 0:
        return pos + 1
    if ln == 1:
        return pos + 2
    if ln == 2:
        return pos + 4
    if ln == 3:
        pos, clen, _ = _skip_len(buf, pos)
        pos, _ulen, _ = _skip_len(buf, pos)
        return pos + clen
    raise AssertionError(f"unsupported encoded string type {ln}")


def start_server(binary: str, data_dir: Path, extra_args: Sequence[str]) -> tuple[subprocess.Popen[bytes], int]:
    port = alloc_port()
    args = [
        binary,
        "--port",
        str(port),
        "--bind",
        "127.0.0.1",
        "--dir",
        str(data_dir),
        "--save",
        "",
        "--appendonly",
        "no",
        "--loglevel",
        "warning",
        *extra_args,
    ]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"server exited early rc={proc.returncode}\n{out.decode()}\n{err.decode()}")
        try:
            c = MiniClient(port, timeout=1.0)
            if c.cmd("PING") == b"+PONG":
                c.close()
                return proc, port
            c.close()
        except OSError:
            time.sleep(0.05)
    proc.terminate()
    raise RuntimeError("server failed to start in time")


def stop_server(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def check_v81_no_aa_opcodes(rdb_bytes: bytes) -> None:
    assert rdb_bytes[:9] == b"VALKEY081", f"expected VALKEY081, got {rdb_bytes[:9]!r}"
    aa_ops = {235, 236, 237, 238, 239, 240, 241}
    pos = 9
    while pos < len(rdb_bytes):
        op = rdb_bytes[pos]
        pos += 1
        assert op not in aa_ops, f"unexpected AA opcode {op} in VALKEY081"
        if op == 255:
            return
        if op == 250:  # AUX
            pos = _skip_str(rdb_bytes, pos)
            pos = _skip_str(rdb_bytes, pos)
        elif op == 254:  # SELECTDB
            pos, _, _ = _skip_len(rdb_bytes, pos)
        elif op == 251:  # RESIZEDB
            pos, _, _ = _skip_len(rdb_bytes, pos)
            pos, _, _ = _skip_len(rdb_bytes, pos)
        elif op == 252:  # EXPIRETIME_MS
            pos += 8
        elif op == 253:  # EXPIRETIME
            pos += 4
        elif op in (0, 1, 2, 3, 4, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22):
            pos = _skip_str(rdb_bytes, pos)
            if op == 0:
                pos = _skip_str(rdb_bytes, pos)
            elif op in (2, 14, 18):
                pos, cnt, _ = _skip_len(rdb_bytes, pos)
                assert cnt is not None
                for _ in range(cnt):
                    pos = _skip_str(rdb_bytes, pos)
            elif op == 4:
                pos, cnt, _ = _skip_len(rdb_bytes, pos)
                assert cnt is not None
                for _ in range(cnt * 2):
                    pos = _skip_str(rdb_bytes, pos)
            elif op in (16, 17):
                pos = _skip_str(rdb_bytes, pos)
            else:
                return
        else:
            raise AssertionError(f"unexpected opcode {op} at {pos - 1}")
    raise AssertionError("RDB missing EOF opcode")


def main() -> int:
    binary = sys.argv[1] if len(sys.argv) > 1 else "src/valkey-server"
    with tempfile.TemporaryDirectory(prefix="aa-rdb81-") as tmp:
        d_off = Path(tmp) / "off"
        d_on = Path(tmp) / "on"
        d_off.mkdir()
        d_on.mkdir()

        p_off, port_off = start_server(binary, d_off, ["--aa-enabled", "no"])
        try:
            c = MiniClient(port_off)
            assert c.cmd("SET", "p:s", "hello") == b"+OK"
            assert c.cmd("SET", "p:ttl", "expiring", "PX", "60000") == b"+OK"
            assert c.cmd("SET", "p:del", "gone") == b"+OK"
            assert c.cmd("DEL", "p:del") == b":1"
            assert c.cmd("HSET", "p:h", "f1", "v1") == b":1"
            assert c.cmd("SADD", "p:set", "m1", "m2") == b":2"
            assert c.cmd("SAVE") == b"+OK"
            c.close()
            check_v81_no_aa_opcodes((d_off / "dump.rdb").read_bytes())
            print("  PASS default_off_emits_valkey081_no_aa_opcodes")
        finally:
            stop_server(p_off)

        p_on, port_on = start_server(
            binary,
            d_on,
            ["--aa-enabled", "yes", "--aa-deployment-id", "1", "--repl-diskless-sync-delay", "0"],
        )
        try:
            c = MiniClient(port_on)
            assert c.cmd("SET", "ha:v", "1") == b"+OK"
            assert c.cmd("SAVE") == b"+OK"
            c.close()
            assert (d_on / "dump.rdb").read_bytes()[:9] == b"VALKEY082"
            print("  PASS aa_enabled_save_emits_valkey082")

            def fetch_magic(extra_capa: Sequence[str]) -> bytes:
                rc = MiniClient(port_on)
                try:
                    assert rc.cmd("REPLCONF", "capa", "eof", "capa", "psync2", *extra_capa) == b"+OK"
                    assert rc.cmd("REPLCONF", "version", "9.2.0") == b"+OK"
                    rc.sock.sendall(encode_resp("PSYNC", "?", "-1"))
                    full = rc.read_line()
                    assert full.startswith(b"+FULLRESYNC "), f"got {full!r}"
                    bulk = rc.read_line()
                    assert bulk.startswith(b"$"), f"got {bulk!r}"
                    return rc.read_exact(9)
                finally:
                    rc.close()

            assert fetch_magic([]) == b"VALKEY081"
            assert fetch_magic(["capa", "aa"]) == b"VALKEY082"
            print("  PASS vanilla_ha_gets_081_capa_aa_gets_082")
        finally:
            stop_server(p_on)

    print("PASS test_rdb81_default_off (3/3)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

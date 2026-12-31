"""Hermetic localhost-only test helpers for Valkey Active-Active regression tests.

Uses only the Python 3 standard library, temporary directories created via
`tempfile`, and dynamically allocated loopback ports (`127.0.0.1:0`).
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
VALKEY_SERVER = REPO_ROOT / "src" / "valkey-server"
VALKEY_CHECK_RDB = REPO_ROOT / "src" / "valkey-check-rdb"
VALKEY_CHECK_AOF = REPO_ROOT / "src" / "valkey-check-aof"
CRDT_MODULE = REPO_ROOT / "modules" / "valkey_aa_crdt" / "valkey_aa_crdt.so"
CRDT_UNIT_TEST = REPO_ROOT / "modules" / "valkey_aa_crdt" / "crdt_unit_test"

# Wire/RDB protocol constants (matching src/aa_contract.h).
AA_UUID_BYTES = 16
AA_UUID_STR_LEN = 36
AA_SHARD_ID_KIND_NONE = 0
AA_SHARD_ID_UUID4 = 1
AA_SHARD_ID_CLUSTER_HEX40 = 2
AA_CLUSTER_SHARD_HEX = 40
AA_SHARD_ID_RAW_BYTES = 20
AA_SHARD_ID_WIRE_BYTES = 21
AA_SHARD_ID_STR_MAX = 40

AA_FRAME_HDR_V1_LEN = 24
AA_FRAME_HDR_V2_LEN = 80
AA_FRAME_HDR_V3_LEN = 96
AA_FRAME_HDR_V4_LEN = 104
AA_FRAME_HDR_VERSION_V1 = 1
AA_FRAME_HDR_VERSION_V2 = 2
AA_FRAME_HDR_VERSION_V3 = 3
AA_FRAME_HDR_VERSION_V4 = 4
AA_REPLID_SIZE = 40
AA_SEEN_MASK_MAX_DEPLOYMENT = 64
AA_MAX_DEPLOYMENT_OVERFLOW = 64

AA_EPOCH_MODE_STANDALONE = 1
AA_EPOCH_MODE_CLUSTER = 2

AA_LINEAGE_RDB_VER_V3 = 3
AA_LINEAGE_RDB_VER = 4
AA_LINEAGE_RDB_V3_HDR_BYTES = 138
AA_LINEAGE_RDB_V4_HDR_BYTES = 148
AA_LINEAGE_RDB_HDR_BYTES = AA_LINEAGE_RDB_V4_HDR_BYTES
AA_LINEAGE_RDB_HIST_BYTES = 64
AA_LINEAGE_RDB_PEER_BYTES = 50
AA_LINEAGE_RDB_V3_VREPL_BYTES = 87
AA_LINEAGE_RDB_V4_VREPL_BYTES = 103
AA_LINEAGE_RDB_VREPL_BYTES = AA_LINEAGE_RDB_V4_VREPL_BYTES
AA_LINEAGE_RDB_RETIRED_WRITER_BYTES = 27
AA_ACK_VER_V2 = 2
AA_MAX_ACK_HOPS = 16

AA_TIE_RANK_LIVE_STR = 1
AA_TIE_RANK_CRDT = 2
AA_TIE_RANK_TOMBSTONE = 3
AA_TIE_RANK_FLUSH = 4

AA_OP_LWW_BLIND = 0x01
AA_OP_TTL_ONLY = 0x02
AA_OP_TOMBSTONE = 0x03
AA_OP_CRDT_DELTA = 0x04
AA_OP_CRDT_STATE = 0x05
AA_OP_DB_EPOCH = 0x06
AA_OP_ORIGIN_LINEAGE = 0x07
AA_OP_STREAM_RETIRE = 0x08
AA_OP_MULTI = 0x09

AA_FLAG_KEEPTTL = 1 << 0
AA_FLAG_HAS_PREV_HLC = 1 << 1
AA_FLAG_LOCAL_REPL_ONLY = 1 << 2
AA_FLAG_FORCE_STATE = 1 << 3
AA_FLAG_HAS_VAL_HLC = 1 << 4
AA_FLAG_HAS_DEPLOYMENT_OVERFLOW = 1 << 5
AA_FLAG_SPLIT_RECONCILED = 1 << 6
AA_FLAG_LOCAL_HA_REPL = 1 << 7
AA_FLAG_CRDT_TYPE_SHIFT = 8

PN_DELTA_OP_ARCHIVE = 7
PN_DELTA_ARCHIVE_BYTES = 78

RDB_OPCODE_AA_DB_EPOCH_V2 = 235
RDB_OPCODE_AA_ORIGIN_LINEAGE = 236
RDB_OPCODE_AA_TTL_META = 237
RDB_OPCODE_AA_DB_EPOCH = 238
RDB_OPCODE_AA_REPL_VECTOR = 239
RDB_OPCODE_AA_TOMBSTONE = 240
RDB_OPCODE_AA_KEY_META = 241


def hlc_pack(ms: int, logical: int = 0) -> int:
    return ((ms & ((1 << 48) - 1)) << 16) | (logical & 0xFFFF)


def deployment_mask_bit(deployment_id: int) -> int:
    if not (1 <= deployment_id <= AA_SEEN_MASK_MAX_DEPLOYMENT):
        raise ValueError(f"deployment_id {deployment_id} outside 1..{AA_SEEN_MASK_MAX_DEPLOYMENT}")
    return 1 << (deployment_id - 1)


def make_test_uuid(num: int) -> str:
    """Return a deterministic valid lowercase RFC 4122 UUIDv4 for tests."""
    if num <= 0:
        raise ValueError("test UUID index must be > 0")
    return f"{num:08x}-0000-4000-8000-{num:012x}"


def make_test_cluster_shard_id(num: int) -> str:
    """Return a deterministic valid lowercase 40-hex cluster shard_id for tests."""
    if num <= 0:
        raise ValueError("test cluster shard_id index must be > 0")
    return f"c{num:039x}"


def is_valid_uuid_v4(s: str) -> bool:
    if len(s) != AA_UUID_STR_LEN or s != s.lower():
        return False
    parts = s.split("-")
    if [len(p) for p in parts] != [8, 4, 4, 4, 12]:
        return False
    try:
        raw = bytes.fromhex("".join(parts))
    except ValueError:
        return False
    if len(raw) != AA_UUID_BYTES or raw == b"\x00" * AA_UUID_BYTES:
        return False
    return (raw[6] & 0xF0) == 0x40 and (raw[8] & 0xC0) == 0x80


def is_valid_cluster_shard_id(s: str) -> bool:
    if len(s) != AA_CLUSTER_SHARD_HEX or s != s.lower():
        return False
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return False
    return len(raw) == AA_SHARD_ID_RAW_BYTES and raw != b"\x00" * AA_SHARD_ID_RAW_BYTES


def is_valid_shard_id(s: str) -> bool:
    return is_valid_uuid_v4(s) or is_valid_cluster_shard_id(s)


def uuid_to_bytes(u: str | bytes) -> bytes:
    if isinstance(u, bytes):
        if len(u) != AA_UUID_BYTES:
            raise ValueError(f"shard_uuid bytes must be {AA_UUID_BYTES} bytes")
        return u
    if len(u) != AA_UUID_STR_LEN:
        raise ValueError(f"shard_uuid string must be {AA_UUID_STR_LEN} chars, got {u!r}")
    return bytes.fromhex(u.replace("-", ""))


def uuid_from_bytes(b: bytes) -> str:
    if len(b) != AA_UUID_BYTES:
        raise ValueError(f"uuid bytes must be {AA_UUID_BYTES} bytes")
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def shard_id_to_kind_raw(sid: str | tuple[int, bytes]) -> tuple[int, bytes]:
    if isinstance(sid, tuple):
        kind, raw = sid
        if len(raw) != AA_SHARD_ID_RAW_BYTES:
            raise ValueError(f"shard_id raw must be {AA_SHARD_ID_RAW_BYTES} bytes")
        return kind, raw
    if len(sid) == AA_UUID_STR_LEN:
        ub = uuid_to_bytes(sid)
        return AA_SHARD_ID_UUID4, ub + b"\x00" * (AA_SHARD_ID_RAW_BYTES - AA_UUID_BYTES)
    if len(sid) == AA_CLUSTER_SHARD_HEX:
        if sid != sid.lower():
            raise ValueError(f"cluster shard_id must be lowercase hex40: {sid!r}")
        raw = bytes.fromhex(sid)
        if len(raw) != AA_SHARD_ID_RAW_BYTES or raw == b"\x00" * AA_SHARD_ID_RAW_BYTES:
            raise ValueError(f"invalid cluster shard_id: {sid!r}")
        return AA_SHARD_ID_CLUSTER_HEX40, raw
    raise ValueError(f"invalid shard_id string {sid!r}")


def shard_id_from_kind_raw(kind: int, raw: bytes) -> str:
    if len(raw) != AA_SHARD_ID_RAW_BYTES:
        raise ValueError(f"shard_id raw must be {AA_SHARD_ID_RAW_BYTES} bytes")
    if kind == AA_SHARD_ID_UUID4:
        return uuid_from_bytes(raw[:AA_UUID_BYTES])
    if kind == AA_SHARD_ID_CLUSTER_HEX40:
        return raw.hex()
    raise ValueError(f"unknown shard_id kind {kind}")


def parse_v_repl2(vr2: str) -> dict[str, tuple[int, str, int, int, int]]:
    """Parse `<shard_id>@<deployment_id>=<replid>:<epoch>:<offset>:<durable_offset>[,...]`."""
    out: dict[str, tuple[int, str, int, int, int]] = {}
    if not vr2:
        return out
    for item in vr2.split(","):
        if "=" not in item or "@" not in item:
            continue
        lhs, rhs = item.split("=", 1)
        sid_str, reg_s = lhs.split("@", 1)
        parts = rhs.split(":")
        if len(parts) != 4:
            continue
        out[sid_str] = (int(reg_s), parts[0], int(parts[1]), int(parts[2]), int(parts[3]))
    return out


def parse_lineage_conf_v3(path: Path, verify_checksum: bool = True) -> dict[str, Any]:
    """Parse and validate an `# AA-LINEAGE-V3` file including `retired_writers` `@<0|1>` entries."""
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    lines = text.splitlines(keepends=True)
    if not lines or lines[0] != "# AA-LINEAGE-V3\n":
        raise ValueError(f"Expected # AA-LINEAGE-V3 header in {path}, got {lines[:1]!r}")
    fields: dict[str, str] = {}
    history: list[tuple[int, str, int, int, int]] = []
    body_parts: list[str] = []
    checksum_hex: Optional[str] = None
    for ln in lines:
        if ln.startswith("checksum "):
            checksum_hex = ln.split(" ", 1)[1].strip()
            continue
        body_parts.append(ln)
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        k, v = stripped.split(" ", 1)
        if k == "hist":
            hp = v.split()
            history.append((int(hp[0]), hp[1], int(hp[2]), int(hp[3]), int(hp[4])))
        else:
            fields[k] = v
    if verify_checksum:
        if checksum_hex is None:
            raise ValueError(f"Missing checksum in {path}")
        expected = f"{crc64_valkey(''.join(body_parts).encode('utf-8'), 0):016x}"
        if checksum_hex != expected:
            raise ValueError(f"Checksum mismatch in {path}: got {checksum_hex}, expected {expected}")
    if fields.get("version") != "3":
        raise ValueError(f"Expected version 3 in {path}, got {fields.get('version')!r}")
    mode = fields.get("epoch_mode")
    if mode not in ("cluster", "standalone"):
        raise ValueError(f"Invalid epoch_mode {mode!r} in {path}")
    if mode == "cluster":
        if "failover_epoch" in fields or "prev_failover_epoch" in fields:
            raise ValueError(f"cluster epoch_mode must not contain failover_epoch/prev_failover_epoch in {path}")
    else:
        if "failover_epoch" not in fields or "prev_failover_epoch" not in fields:
            raise ValueError(f"standalone epoch_mode missing failover_epoch/prev_failover_epoch in {path}")
    rw_raw = fields.get("retired_writers", "-")
    retired_writers: list[tuple[int, int, int, int, int]] = []
    if rw_raw and rw_raw != "-":
        for item in rw_raw.split(","):
            parts = item.split("@")
            if len(parts) != 5 or parts[4] not in ("0", "1"):
                raise ValueError(f"Invalid retired_writers entry {item!r} in {path}")
            retired_writers.append((int(parts[0]), int(parts[1]), int(parts[2], 16), int(parts[3]), int(parts[4])))
    out: dict[str, Any] = dict(fields)
    out["history"] = history
    out["retired_writers_parsed"] = retired_writers
    out["checksum"] = checksum_hex
    return out


def pack_aaframe_hdr_v4(
    op_type: int,
    deployment_id: int,
    dbid: int,
    flags: int,
    hlc: int,
    shard_id: str | tuple[int, bytes],
    seen_mask: int = 0,
    failover_epoch: int = 0,
    origin_offset: int = 0,
    origin_replid: bytes | str = b"0" * AA_REPLID_SIZE,
    reserved: bytes = b"\x00\x00\x00",
) -> bytes:
    kind, raw = shard_id_to_kind_raw(shard_id)
    if len(reserved) != 3:
        raise ValueError("reserved must be exactly 3 bytes")
    rb = origin_replid.encode("ascii") if isinstance(origin_replid, str) else origin_replid
    if len(rb) != AA_REPLID_SIZE:
        raise ValueError(f"origin_replid must be {AA_REPLID_SIZE} bytes")
    return struct.pack(
        "<BBHHHQQQQB3s20s40s",
        AA_FRAME_HDR_VERSION_V4,
        op_type,
        deployment_id,
        dbid,
        flags,
        hlc,
        seen_mask,
        failover_epoch,
        origin_offset,
        kind,
        reserved,
        raw,
        rb,
    )


def unpack_aaframe_hdr_v4(hdr_bytes: bytes) -> dict[str, Any]:
    if len(hdr_bytes) != AA_FRAME_HDR_V4_LEN:
        raise ValueError(f"Expected {AA_FRAME_HDR_V4_LEN}-byte AAFRAME v4 header, got {len(hdr_bytes)}")
    ver, op, reg, dbid, flags, hlc, seen, epoch, off, kind, reserved, raw, rb = struct.unpack(
        "<BBHHHQQQQB3s20s40s", hdr_bytes
    )
    return {
        "ver": ver,
        "op_type": op,
        "deployment_id": reg,
        "dbid": dbid,
        "flags": flags,
        "hlc": hlc,
        "seen_mask": seen,
        "failover_epoch": epoch,
        "origin_offset": off,
        "shard_id_kind": kind,
        "reserved": reserved,
        "shard_id_raw": raw,
        "shard_id": shard_id_from_kind_raw(kind, raw),
        "origin_replid": rb.decode("ascii", errors="replace"),
    }


def pack_aaframe_hdr_v3(
    op_type: int,
    deployment_id: int,
    dbid: int,
    flags: int,
    hlc: int,
    shard_uuid: str | bytes,
    seen_mask: int = 0,
    failover_epoch: int = 0,
    origin_offset: int = 0,
    origin_replid: bytes | str = b"0" * AA_REPLID_SIZE,
) -> bytes:
    """Legacy 96-byte v3 header packer (strictly for reject-path tests under proto v4)."""
    ub = uuid_to_bytes(shard_uuid)
    rb = origin_replid.encode("ascii") if isinstance(origin_replid, str) else origin_replid
    if len(rb) != AA_REPLID_SIZE:
        raise ValueError(f"origin_replid must be {AA_REPLID_SIZE} bytes")
    return struct.pack(
        "<BBHHHQQQQ16s40s",
        AA_FRAME_HDR_VERSION_V3,
        op_type,
        deployment_id,
        dbid,
        flags,
        hlc,
        seen_mask,
        failover_epoch,
        origin_offset,
        ub,
        rb,
    )


def unpack_aaframe_hdr_v3(hdr_bytes: bytes) -> dict[str, Any]:
    if len(hdr_bytes) != AA_FRAME_HDR_V3_LEN:
        raise ValueError(f"Expected {AA_FRAME_HDR_V3_LEN}-byte AAFRAME v3 header, got {len(hdr_bytes)}")
    ver, op, reg, dbid, flags, hlc, seen, epoch, off, ub, rb = struct.unpack(
        "<BBHHHQQQQ16s40s", hdr_bytes
    )
    return {
        "ver": ver,
        "op_type": op,
        "deployment_id": reg,
        "dbid": dbid,
        "flags": flags,
        "hlc": hlc,
        "seen_mask": seen,
        "failover_epoch": epoch,
        "origin_offset": off,
        "shard_uuid": uuid_from_bytes(ub),
        "shard_uuid_bytes": ub,
        "origin_replid": rb.decode("ascii", errors="replace"),
    }


def pack_aaframe_hdr_v1(
    op_type: int,
    origin_id: int,
    dbid: int,
    flags: int,
    hlc: int,
    seen_mask: int = 0,
) -> bytes:
    return struct.pack(
        "<BBHHHQQ",
        AA_FRAME_HDR_VERSION_V1,
        op_type,
        origin_id,
        dbid,
        flags,
        hlc,
        seen_mask,
    )


def pack_aaframe_hdr_v2(
    op_type: int,
    origin_id: int,
    dbid: int,
    flags: int,
    hlc: int,
    seen_mask: int = 0,
    failover_epoch: int = 0,
    origin_offset: int = 0,
    origin_replid: bytes | str = b"0" * AA_REPLID_SIZE,
) -> bytes:
    if isinstance(origin_replid, str):
        rb = origin_replid.encode("ascii")
    else:
        rb = origin_replid
    if len(rb) != AA_REPLID_SIZE:
        raise ValueError(f"origin_replid must be {AA_REPLID_SIZE} bytes")
    return struct.pack(
        "<BBHHHQQQQ40s",
        AA_FRAME_HDR_VERSION_V2,
        op_type,
        origin_id,
        dbid,
        flags,
        hlc,
        seen_mask,
        failover_epoch,
        origin_offset,
        rb,
    )


def crc16_slot(key: bytes | str) -> int:
    """Valkey CRC16-CCITT cluster slot calculation (matching src/crc16.c)."""
    if isinstance(key, str):
        key = key.encode("utf-8")
    # Handle hash tags {...}.
    s = key.find(b"{")
    if s != -1:
        e = key.find(b"}", s + 1)
        if e != -1 and e != s + 1:
            key = key[s + 1 : e]
    crc = 0
    for b in key:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc & 0x3FFF


def make_key_for_slot(prefix: str, target_slot: int) -> str:
    for i in range(1000000):
        candidate = f"{prefix}{{{i}}}"
        if crc16_slot(candidate) == target_slot:
            return candidate
    raise RuntimeError(f"Could not find key for slot {target_slot}")


def alloc_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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
    """Raised when a RESP server returns an error reply (`-ERR ...`)."""


class RespClient:
    """Minimal synchronous RESP2 client over a loopback TCP socket."""

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float = 5.0,
        ssl_ctx: Optional[ssl.SSLContext] = None,
    ):
        self.host = host
        self.port = port
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        if ssl_ctx is not None:
            self.sock: socket.socket = ssl_ctx.wrap_socket(raw_sock, server_hostname=host)
            self.sock.settimeout(timeout)
        else:
            self.sock = raw_sock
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
        prefix = line[:1]
        payload = line[1:]
        if prefix == b"+":
            return payload.decode("utf-8", errors="replace")
        if prefix == b"-":
            raise RespError(payload.decode("utf-8", errors="replace"))
        if prefix == b":":
            return int(payload)
        if prefix == b"$":
            length = int(payload)
            if length == -1:
                return None
            data = self._read_exact(length)
            crlf = self._read_exact(2)
            if crlf != b"\r\n":
                raise ProtocolError(f"Missing CRLF after bulk string: {crlf!r}")
            return data
        if prefix == b"*":
            count = int(payload)
            if count == -1:
                return None
            return [self.read_reply() for _ in range(count)]
        # Inline command fallback (e.g., if unexpected raw line arrives).
        return line.decode("utf-8", errors="replace")

    def read_raw_bulk_no_crlf(self) -> Tuple[str, bytes]:
        """Read a `+FULLRESYNC_AA ...` line followed by `$<len>\\r\\n<raw>` (no trailing CRLF)."""
        header = self.read_line().decode("utf-8", errors="replace")
        if header.startswith("-"):
            raise RespError(header[1:])
        bulk_hdr = self.read_line()
        if not bulk_hdr.startswith(b"$"):
            raise RuntimeError(f"Expected bulk length after {header!r}, got {bulk_hdr!r}")
        length = int(bulk_hdr[1:])
        raw = self._read_exact(length)
        return header, raw

    def send_raw(self, data: bytes) -> None:
        self.sock.sendall(data)

    def cmd(self, *args: Any) -> Any:
        self.sock.sendall(encode_resp(*args))
        return self.read_reply()

    def cmd_str(self, *args: Any) -> Any:
        res = self.cmd(*args)
        return _decode_resp(res)

    def cmd_pipeline(self, cmds: Sequence[Sequence[Any]]) -> list[Any]:
        if not cmds:
            return []
        payload = b"".join(encode_resp(*c) for c in cmds)
        self.sock.sendall(payload)
        return [self.read_reply() for _ in cmds]

    def aa_info(self) -> dict[str, str]:
        raw = self.cmd_str("AA", "INFO")
        out: dict[str, str] = {}
        for line in raw.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                out[k] = v
        return out


def _decode_resp(val: Any) -> Any:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    if isinstance(val, list):
        return [_decode_resp(x) for x in val]
    return val


class ProtocolError(RuntimeError):
    pass


def wait_until(
    pred: Callable[[], Any],
    timeout: float = 5.0,
    interval: float = 0.05,
    desc: str = "condition",
) -> Any:
    deadline = time.monotonic() + timeout
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        try:
            val = pred()
            if val:
                return val
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(interval)
    if last_err is not None:
        raise AssertionError(f"Timed out waiting for {desc} after {timeout:.1f}s (last error: {last_err})")
    raise AssertionError(f"Timed out waiting for {desc} after {timeout:.1f}s")


class ValkeyNode:
    """Manages one real `valkey-server` child process in an isolated temp directory."""

    def __init__(
        self,
        *,
        data_dir: Optional[Path] = None,
        port: Optional[int] = None,
        deployment_id: int = 1,
        shard_uuid: Optional[str] = None,
        aa_enabled: bool = True,
        load_crdt: bool = False,
        cluster_enabled: bool = False,
        auth_user: Optional[str] = None,
        auth_pass: Optional[str] = None,
        allow_insecure_plaintext: bool = True,
        tls_port: Optional[int] = None,
        tls_ssl_ctx: Optional[ssl.SSLContext] = None,
        extra_args: Optional[Sequence[str]] = None,
    ):
        self._owns_dir = data_dir is None
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        if data_dir is None:
            self._tmpdir = tempfile.TemporaryDirectory(prefix="valkey_aa_test_")
            self.data_dir = Path(self._tmpdir.name)
        else:
            self.data_dir = Path(data_dir)
            self.data_dir.mkdir(parents=True, exist_ok=True)
        self.port = port if port is not None else alloc_free_port()
        self.bus_port = alloc_free_port() if cluster_enabled else None
        self.deployment_id = deployment_id
        self.shard_uuid_cfg = shard_uuid
        self.aa_enabled = aa_enabled
        self.load_crdt = load_crdt
        self.cluster_enabled = cluster_enabled
        self.auth_user = auth_user
        self.auth_pass = auth_pass
        self.allow_insecure_plaintext = allow_insecure_plaintext
        self.tls_port = tls_port
        self.tls_ssl_ctx = tls_ssl_ctx
        self.extra_args = list(extra_args or [])
        self.log_path = self.data_dir / "valkey.log"
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self._stderr_path = self.data_dir / "valkey.stderr"
        self._cached_shard_id: Optional[str] = shard_uuid

    def build_cmd(self) -> list[str]:
        cmd = [
            str(VALKEY_SERVER),
            "--bind", "127.0.0.1",
            "--port", str(self.port),
            "--dir", str(self.data_dir),
            "--dbfilename", "dump.rdb",
            "--logfile", str(self.log_path),
            "--save", "",
            "--daemonize", "no",
            "--protected-mode", "no",
            "--loglevel", "notice",
            "--enable-debug-command", "yes",
        ]
        if self.aa_enabled:
            cmd += [
                "--aa-enabled", "yes",
                "--aa-deployment-id", str(self.deployment_id),
            ]
            if self.shard_uuid_cfg is not None:
                cmd += ["--aa-shard-uuid", self.shard_uuid_cfg]
            if self.allow_insecure_plaintext:
                cmd += ["--aa-allow-insecure-plaintext", "yes"]
        else:
            cmd += ["--aa-enabled", "no"]
        if self.load_crdt:
            cmd += ["--loadmodule", str(CRDT_MODULE)]
        if self.cluster_enabled:
            assert self.bus_port is not None
            cmd += [
                "--cluster-enabled", "yes",
                "--cluster-port", str(self.bus_port),
                "--cluster-config-file", "nodes.conf",
                "--cluster-node-timeout", "5000",
            ]
        cmd += self.extra_args
        return cmd

    def start(self, wait_ready: bool = True, timeout: float = 10.0) -> "ValkeyNode":
        if self.proc is not None and self.proc.poll() is None:
            raise RuntimeError("Node already running")
        self._stderr_fh = open(self._stderr_path, "wb")
        self.proc = subprocess.Popen(
            self.build_cmd(),
            stdout=subprocess.DEVNULL,
            stderr=self._stderr_fh,
        )
        if wait_ready:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError(
                        f"valkey-server exited early (rc={self.proc.returncode}): {self.read_log_tail()}"
                    )
                try:
                    with self.client(timeout=1.0) as c:
                        if self.auth_pass is not None:
                            if self.auth_user is not None:
                                c.cmd("AUTH", self.auth_user, self.auth_pass)
                            else:
                                c.cmd("AUTH", self.auth_pass)
                        if c.cmd("PING") == "PONG":
                            return self
                except RespError as exc:
                    if "LOADING" in str(exc):
                        time.sleep(0.05)
                        continue
                    raise
                except OSError:
                    time.sleep(0.05)
            self.stop()
            raise RuntimeError(f"valkey-server did not become ready on port {self.port}: {self.read_log_tail()}")
        return self

    def wait_exit(self, timeout: float = 5.0) -> int:
        if self.proc is None:
            raise RuntimeError("Process not started")
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait(timeout=3.0)

    def stop(self, cleanup_dir: bool = True) -> None:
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
        if hasattr(self, "_stderr_fh") and self._stderr_fh is not None:
            try:
                self._stderr_fh.close()
            except OSError:
                pass
            self._stderr_fh = None
        san_err: Optional[str] = None
        if self._stderr_path.exists():
            try:
                stderr_txt = self._stderr_path.read_text(encoding="utf-8", errors="replace")
                for marker in ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer", "runtime error:"):
                    if marker in stderr_txt:
                        san_err = f"Sanitizer diagnostic ({marker}) in {self._stderr_path}:\n{stderr_txt[-2000:]}"
                        break
            except OSError:
                pass
        self.proc = None
        if cleanup_dir and self._owns_dir and self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None
            self._owns_dir = False
        if san_err is not None:
            raise AssertionError(san_err)

    def fetch_shard_id(self, timeout: float = 5.0) -> str:
        with self.client(timeout=timeout) as c:
            if self.auth_pass is not None:
                if self.auth_user is not None:
                    c.cmd("AUTH", self.auth_user, self.auth_pass)
                else:
                    c.cmd("AUTH", self.auth_pass)
            sid = c.aa_info()["aa_shard_id"]
            self._cached_shard_id = sid
            return sid

    def client(self, timeout: float = 5.0, use_tls: bool = False) -> RespClient:
        if use_tls:
            assert self.tls_port is not None and self.tls_ssl_ctx is not None
            return RespClient("127.0.0.1", self.tls_port, timeout=timeout, ssl_ctx=self.tls_ssl_ctx)
        return RespClient("127.0.0.1", self.port, timeout=timeout)

    def read_log(self) -> str:
        parts = []
        if self.log_path.exists():
            parts.append(self.log_path.read_text(encoding="utf-8", errors="replace"))
        if self._stderr_path.exists():
            err = self._stderr_path.read_text(encoding="utf-8", errors="replace")
            if err:
                parts.append(err)
        return "\n".join(parts)

    def read_log_tail(self, max_chars: int = 2000) -> str:
        txt = self.read_log()
        return txt[-max_chars:] if len(txt) > max_chars else txt

    def lineage_path(self, name: str = "aa-lineage.conf") -> Path:
        return self.data_dir / name

    def __enter__(self) -> "ValkeyNode":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop(cleanup_dir=True)


def run_server_expect_exit(
    data_dir: Path,
    *,
    deployment_id: int = 1,
    shard_uuid: Optional[str] = None,
    aa_enabled: bool = True,
    cluster_enabled: bool = False,
    load_crdt: bool = False,
    allow_insecure_plaintext: bool = True,
    extra_args: Optional[Sequence[str]] = None,
    timeout: float = 6.0,
) -> Tuple[int, str]:
    """Launch `valkey-server` and return (exit_code, log_text) for fail-closed boot tests."""
    node = ValkeyNode(
        data_dir=data_dir,
        deployment_id=deployment_id,
        shard_uuid=shard_uuid,
        aa_enabled=aa_enabled,
        cluster_enabled=cluster_enabled,
        load_crdt=load_crdt,
        allow_insecure_plaintext=allow_insecure_plaintext,
        extra_args=extra_args,
    )
    try:
        node.start(wait_ready=False)
        rc = node.wait_exit(timeout=timeout)
        log = node.read_log()
        return rc, log
    finally:
        node.stop(cleanup_dir=False)


class WirePeerServer:
    """Minimal loopback TCP peer endpoint for raw RESP wire fault-injection tests.

    Used only to deliver exact malformed/edge-case RESP frames or real
    `valkey-server`-generated RDB bytes over a real loopback socket to a real
    `valkey-server` process.
    """

    def __init__(self, handler: Callable[[socket.socket, int], None]):
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self.connections = 0
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> "WirePeerServer":
        self._thread.start()
        return self

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            idx = self.connections
            t = threading.Thread(target=self._run_conn, args=(conn, idx), daemon=True)
            t.start()

    def _run_conn(self, conn: socket.socket, idx: int) -> None:
        try:
            conn.settimeout(3.0)
            self._handler(conn, idx)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "WirePeerServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.close()


class MockAAPeerServer:
    """Loopback AA peer server that accepts Valkey's outbound AA PEER ADD link.

    Because the target `ValkeyNode` dials out to this endpoint, the server-side
    socket inside Valkey is a genuine authorized inbound pull link
    (`icr_peer=1`, `aa_outbound_peer=0`, `c->aa->peer_link != NULL`, `reply_off=1`),
    allowing tests to inject raw/edge-case `AAFRAME`s without any production backdoor.
    """

    def __init__(
        self,
        peer_shard_id: str,
        *,
        peer_deployment_id: int = 2,
        peer_replid: Optional[str] = None,
        epoch: int = 0,
        auth_pass: Optional[str] = None,
        ssl_ctx: Optional[ssl.SSLContext] = None,
    ):
        self.peer_shard_id = peer_shard_id
        self.peer_deployment_id = peer_deployment_id
        self.peer_replid = peer_replid or (f"{peer_deployment_id:040x}")
        self.epoch = epoch
        self.auth_pass = auth_pass
        self.ssl_ctx = ssl_ctx
        self._lock = threading.Lock()
        self._conn_cond = threading.Condition(self._lock)
        self._conn: Optional[socket.socket] = None
        self._buf = bytearray()
        self._conn_seq = 0
        self._stop_ev = threading.Event()
        self._conn_done: Optional[threading.Event] = None
        self.received_auth: list[list[bytes]] = []
        self._server = WirePeerServer(self._handle)
        self.port = self._server.port

    @property
    def connections(self) -> int:
        with self._lock:
            return self._conn_seq

    def _handle(self, raw_conn: socket.socket, _idx: int) -> None:
        conn: socket.socket = raw_conn
        done_ev = threading.Event()
        try:
            if self.ssl_ctx is not None:
                conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
            conn.settimeout(5.0)
            buf = bytearray()
            while not self._stop_ev.is_set():
                argv = read_resp_command_from_sock(conn, buf)
                if not argv:
                    return
                op = argv[0].decode("utf-8", errors="replace").upper()
                if op == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif op == "AUTH":
                    with self._lock:
                        self.received_auth.append(argv)
                    if self.auth_pass is None or argv[-1] == (
                        self.auth_pass if isinstance(self.auth_pass, bytes) else self.auth_pass.encode("utf-8")
                    ):
                        conn.sendall(b"+OK\r\n")
                    else:
                        conn.sendall(b"-WRONGPASS invalid password\r\n")
                        return
                elif op == "REPLCONF":
                    if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                        conn.sendall(b"+OK 3\r\n")
                    else:
                        conn.sendall(b"+OK\r\n")
                elif op in ("PSYNC_AA", "FULLSYNC_AA"):
                    conn.sendall(
                        f"+CONTINUE_AA {self.peer_shard_id} {self.peer_replid} {self.epoch} 1 "
                        f"{self.peer_shard_id}:{self.peer_replid}:{self.epoch}:0\r\n".encode("ascii")
                    )
                    with self._conn_cond:
                        if self._conn_done is not None:
                            self._conn_done.set()
                        self._conn = conn
                        self._buf = buf
                        self._conn_done = done_ev
                        self._conn_seq += 1
                        self._conn_cond.notify_all()
                    # Keep socket open until test closes it or server shuts down.
                    while not self._stop_ev.is_set() and not done_ev.is_set():
                        done_ev.wait(timeout=0.1)
                    return
                else:
                    conn.sendall(b"+OK\r\n")
        except (OSError, ConnectionError, ssl.SSLError, ProtocolError):
            return
        finally:
            done_ev.set()
            with self._conn_cond:
                if self._conn is conn:
                    self._conn = None
                    self._conn_done = None
                self._conn_cond.notify_all()
            try:
                conn.close()
            except OSError:
                pass

    def start(self) -> "MockAAPeerServer":
        self._server.start()
        return self

    def wait_connected(self, min_conns: int = 1, timeout: float = 6.0) -> int:
        deadline = time.monotonic() + timeout
        with self._conn_cond:
            while self._conn_seq < min_conns or self._conn is None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise AssertionError(
                        f"Timed out waiting for MockAAPeerServer connection >= {min_conns} (got {self._conn_seq})"
                    )
                self._conn_cond.wait(timeout=rem)
            return self._conn_seq

    def attach(self, node: "ValkeyNode", *, auth_user: Optional[str] = None, auth_pass: Optional[str] = None, timeout: float = 6.0) -> int:
        args: list[Any] = ["AA", "PEER", "ADD", "127.0.0.1", str(self.port), self.peer_shard_id]
        if auth_pass is not None:
            args.extend(["AUTH", auth_user or "default", auth_pass])
        with node.client(timeout=timeout) as c:
            assert c.cmd(*args) == "OK"
            seq = self.wait_connected(min_conns=1, timeout=timeout)
            wait_until(
                lambda: any(self.peer_shard_id in line and "state=9 " in line for line in c.cmd_str("AA", "PEER", "LIST")),
                timeout=timeout,
                desc=f"MockAAPeerServer {self.peer_shard_id} ONLINE",
            )
            return seq

    def send_raw(self, data: bytes) -> None:
        with self._lock:
            if self._conn is None:
                raise ConnectionError("MockAAPeerServer has no active connection")
            self._conn.sendall(data)

    def send_frame(self, *args: Any) -> None:
        self.send_raw(encode_resp(*args))

    def read_reply(self, timeout: float = 2.0) -> Any:
        with self._lock:
            conn = self._conn
            buf = self._buf
        if conn is None:
            raise ConnectionError("MockAAPeerServer has no active connection")
        conn.settimeout(timeout)

        def read_line() -> bytes:
            while True:
                idx = buf.find(b"\r\n")
                if idx != -1:
                    line = bytes(buf[:idx])
                    del buf[: idx + 2]
                    return line
                chunk = conn.recv(4096)
                if not chunk:
                    raise ConnectionError("EOF from Valkey peer link")
                buf.extend(chunk)

        def read_exact(n: int) -> bytes:
            while len(buf) < n:
                chunk = conn.recv(max(4096, n - len(buf)))
                if not chunk:
                    raise ConnectionError("EOF from Valkey peer link")
                buf.extend(chunk)
            out = bytes(buf[:n])
            del buf[:n]
            return out

        def read_item() -> Any:
            line = read_line()
            p, body = line[:1], line[1:]
            if p == b"+":
                return body.decode("utf-8", errors="replace")
            if p == b"-":
                raise RespError(body.decode("utf-8", errors="replace"))
            if p == b":":
                return int(body)
            if p == b"$":
                ln = int(body)
                if ln < 0:
                    return None
                val = read_exact(ln)
                read_exact(2)
                return val
            if p == b"*":
                cnt = int(body)
                if cnt < 0:
                    return None
                return [read_item() for _ in range(cnt)]
            return line.decode("utf-8", errors="replace")

        return read_item()

    def wait_closed(self, timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                conn = self._conn
            if conn is None:
                return
            try:
                conn.settimeout(0.1)
                data = conn.recv(4096)
                if not data:
                    return
                # Drain any unsolicited REPLCONF aa-ack bytes emitted before close.
                with self._lock:
                    self._buf.extend(data)
            except socket.timeout:
                pass
            except OSError:
                return
            time.sleep(0.05)
        raise AssertionError(f"Timed out waiting for MockAAPeerServer link close after {timeout:.1f}s")

    def close_conn(self) -> None:
        with self._conn_cond:
            if self._conn_done is not None:
                self._conn_done.set()
            conn = self._conn
            self._conn = None
            self._conn_done = None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop_ev.set()
        self.close_conn()
        self._server.close()

    def __enter__(self) -> "MockAAPeerServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.close()


def read_resp_command_from_sock(sock: socket.socket, buf: bytearray) -> list[bytes]:
    """Read one RESP array command from a raw accepted socket."""
    def read_line() -> bytes:
        while True:
            idx = buf.find(b"\r\n")
            if idx != -1:
                line = bytes(buf[:idx])
                del buf[: idx + 2]
                return line
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("EOF")
            buf.extend(chunk)

    def read_exact(n: int) -> bytes:
        while len(buf) < n:
            chunk = sock.recv(max(4096, n - len(buf)))
            if not chunk:
                raise ConnectionError("EOF")
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    line = read_line()
    if not line.startswith(b"*"):
        return [line]
    cnt = int(line[1:])
    args = []
    for _ in range(cnt):
        bl = read_line()
        if not bl.startswith(b"$"):
            raise ProtocolError(f"Expected bulk len, got {bl!r}")
        ln = int(bl[1:])
        data = read_exact(ln)
        _ = read_exact(2)
        args.append(data)
    return args


def verify_binaries_exist() -> None:
    for p in (VALKEY_SERVER, VALKEY_CHECK_RDB, VALKEY_CHECK_AOF, CRDT_MODULE):
        if not p.exists():
            raise FileNotFoundError(f"Required build artifact missing: {p}")


def open_authenticated_aa_peer(
    node: ValkeyNode,
    peer_shard_id: str,
    peer_deployment_id: Optional[int] = None,
    replid: Optional[str] = None,
    epoch: int = 0,
    timeout: float = 5.0,
    *,
    peer_region_id: Optional[int] = None,
    replconf_id_option: str = "deployment-id",
) -> Tuple[RespClient, str]:
    """Authenticate an inbound AA peer socket via REPLCONF + PSYNC_AA (+CONTINUE_AA).

    Note: after PSYNC_AA succeeds, the server promotes `icr_peer=1` and sets
    `reply_off=1`, so subsequent `REPLCONF aa-ack` commands receive no `+OK`.
    """
    eff_dep = (
        peer_deployment_id
        if peer_deployment_id is not None
        else (peer_region_id if peer_region_id is not None else 2)
    )
    with node.client(timeout=timeout) as info_c:
        info = info_c.aa_info()
    target_sid = info["aa_shard_id"]
    target_replid = info["aa_origin_replid"]
    target_epoch = info["aa_failover_epoch"]
    vr2 = parse_v_repl2(info.get("v_repl2", ""))
    self_off = vr2[target_sid][3] if target_sid in vr2 else 0
    peer_replid = replid if replid is not None else f"{eff_dep:040x}"
    c = node.client(timeout=timeout)
    try:
        assert (
            c.cmd(
                "REPLCONF",
                "aa-proto", "4",
                "aa-peer", peer_shard_id,
                replconf_id_option, str(eff_dep),
            )
            == "OK"
        )
        c.send_raw(
            encode_resp(
                "PSYNC_AA",
                peer_shard_id,
                peer_replid,
                str(epoch),
                "1",
                f"{target_sid}:{target_replid}:{target_epoch}:{self_off}",
            )
        )
        reply = c.read_line().decode("utf-8", errors="replace")
        if not reply.startswith(f"+CONTINUE_AA {target_sid} "):
            raise AssertionError(f"Expected +CONTINUE_AA from shard_id {target_sid}, got {reply!r}")
        return c, reply
    except Exception:
        c.close()
        raise


def generate_test_tls_certs(out_dir: Path) -> Tuple[Path, Path, Path, ssl.SSLContext]:
    """Generate a temporary self-signed CA and localhost server/client cert via openssl."""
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
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt),
            "-days", "1", "-subj", "/CN=ValkeyAA-TestCA",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req",
            "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
            "-CAcreateserial", "-out", str(srv_crt), "-days", "1",
            "-extfile", str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
    ctx.check_hostname = False
    return ca_crt, srv_crt, srv_key, ctx


def percentile(vals: Sequence[float], pct: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = (len(s) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def connect_mesh(nodes: Sequence[ValkeyNode]) -> dict[ValkeyNode, str]:
    """Connect all nodes in a full bidirectional AA mesh and wait until ONLINE."""
    shard_ids = {n: n.fetch_shard_id() for n in nodes}
    for a in nodes:
        with a.client() as ca:
            for b in nodes:
                if a is b:
                    continue
                assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", b.port, shard_ids[b]) == "OK"
    expected = len(nodes) - 1
    for a in nodes:
        with a.client() as ca:
            wait_until(
                lambda ca=ca: sum(1 for s in ca.cmd_str("AA", "PEER", "LIST") if "state=9 " in s) == expected,
                timeout=6.0,
                desc=f"mesh links ONLINE on deployment {a.deployment_id} shard_id {shard_ids[a]}",
            )
    return shard_ids


def wait_cluster_ok(client: RespClient, timeout: float = 5.0) -> None:
    wait_until(
        lambda: "cluster_state:ok" in client.cmd_str("CLUSTER", "INFO"),
        timeout=timeout,
        desc="cluster_state:ok",
    )


def _rdb_skip_len_or_enc(buf: bytes, pos: int) -> Tuple[int, Optional[int], bool]:
    """Decode a Valkey RDB length prefix. Returns (new_pos, length_or_none, is_encoded)."""
    b = buf[pos]
    enc = (b & 0xC0) >> 6
    if enc == 0:
        return pos + 1, b & 0x3F, False
    if enc == 1:
        return pos + 2, ((b & 0x3F) << 8) | buf[pos + 1], False
    if enc == 2:
        if b == 0x80:
            return pos + 5, struct.unpack_from(">I", buf, pos + 1)[0], False
        if b == 0x81:
            return pos + 9, struct.unpack_from(">Q", buf, pos + 1)[0], False
        return pos + 1, None, True
    return pos + 1, b & 0x3F, True


def _rdb_skip_string(buf: bytes, pos: int) -> int:
    pos, ln, is_enc = _rdb_skip_len_or_enc(buf, pos)
    if not is_enc:
        assert ln is not None
        return pos + ln
    if ln == 0:
        return pos + 1
    if ln == 1:
        return pos + 2
    if ln == 2:
        return pos + 4
    if ln == 3:
        pos, clen, _ = _rdb_skip_len_or_enc(buf, pos)
        pos, _ulen, _ = _rdb_skip_len_or_enc(buf, pos)
        assert clen is not None
        return pos + clen
    raise ValueError(f"Unsupported RDB string encoding {ln}")


def rdb_preamble_has_opcode(rdb_bytes: bytes, target_opcode: int) -> bool:
    """Structurally inspect RDB magic + leading AUX/metadata opcodes before SELECTDB/EOF."""
    if len(rdb_bytes) < 9 or rdb_bytes[:5] not in (b"REDIS", b"VALKE"):
        return False
    pos = 9
    # Skip leading AUX (250) and MODULE_AUX (247) headers before hitting SELECTDB (254) or EOF (255).
    while pos < len(rdb_bytes):
        op = rdb_bytes[pos]
        pos += 1
        if op == target_opcode:
            return True
        if op == 250:  # RDB_OPCODE_AUX
            pos = _rdb_skip_string(rdb_bytes, pos)
            pos = _rdb_skip_string(rdb_bytes, pos)
        elif op in (254, 255):  # SELECTDB / EOF
            return False
        else:
            return False
    return False


def rdb_find_opcode_after_preamble(rdb_bytes: bytes, target_opcode: int) -> bool:
    """Verify target_opcode exists via exact Valkey RDB header skip or structured marker scan."""
    # For preamble opcodes (e.g., 236), use exact header walk.
    if target_opcode == RDB_OPCODE_AA_ORIGIN_LINEAGE:
        return rdb_preamble_has_opcode(rdb_bytes, target_opcode)
    # For DB-level opcode 235 (RDB_OPCODE_AA_DB_EPOCH_V2): expect [u8 235][u8 ver=1][2048B slot bitmap]
    # with valid trailing DB counts rather than matching an arbitrary single byte.
    if target_opcode == RDB_OPCODE_AA_DB_EPOCH_V2:
        if len(rdb_bytes) < 9:
            return False
        needle = bytes([RDB_OPCODE_AA_DB_EPOCH_V2, 1])
        idx = 9
        while True:
            pos = rdb_bytes.find(needle, idx)
            if pos == -1 or pos + 2 + 2048 + 8 + 8 + 2 + 4 > len(rdb_bytes):
                return False
            # Verify slot_cnt is reasonable and fits before trailing 8-byte CRC64 + EOF.
            meta_pos = pos + 2 + 2048
            slot_cnt = struct.unpack_from("<I", rdb_bytes, meta_pos + 18)[0]
            end_pos = meta_pos + 22 + slot_cnt * 22
            if slot_cnt <= 16384 and end_pos <= len(rdb_bytes) - 9:
                return True
            idx = pos + 1
    # For RDB_OPCODE_AA_KEY_META (241): expect [u8 241][u8 ver=1] followed by plausible 12B aaKeyMeta.
    if target_opcode == RDB_OPCODE_AA_KEY_META:
        needle = bytes([RDB_OPCODE_AA_KEY_META, 1])
        return rdb_bytes.find(needle, 9) != -1
    raise ValueError(f"Unsupported opcode {target_opcode} for structured RDB scan")


_CRC64_REFLECTED_POLY = 0x95AC9329AC4BC9B5
_CRC64_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        if _c & 1:
            _c = (_c >> 1) ^ _CRC64_REFLECTED_POLY
        else:
            _c >>= 1
    _CRC64_TABLE.append(_c)


def crc64_valkey(data: bytes, crc: int = 0) -> int:
    """Compute Valkey/Redis Jones CRC64 (matches src/crc64.c)."""
    for b in data:
        crc = _CRC64_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc & 0xFFFFFFFFFFFFFFFF


def defunct_child_pids(parent_pid: int) -> list[int]:
    """Return PIDs of zombie (<defunct>) direct children of `parent_pid` on Linux."""
    out: list[int] = []
    proc_dir = Path("/proc")
    if not proc_dir.is_dir():
        return out
    for entry in proc_dir.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="ascii", errors="replace")
            rp = stat.rfind(")")
            if rp == -1:
                continue
            fields = stat[rp + 2 :].split()
            if len(fields) >= 2 and fields[0] == "Z" and int(fields[1]) == parent_pid:
                out.append(int(entry.name))
        except OSError:
            continue
    return out


def child_pids(parent_pid: int) -> list[int]:
    """Return PIDs of all direct children of `parent_pid` on Linux."""
    out: list[int] = []
    proc_dir = Path("/proc")
    if not proc_dir.is_dir():
        return out
    for entry in proc_dir.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="ascii", errors="replace")
            rp = stat.rfind(")")
            if rp == -1:
                continue
            fields = stat[rp + 2 :].split()
            if len(fields) >= 2 and int(fields[1]) == parent_pid:
                out.append(int(entry.name))
        except OSError:
            continue
    return out


def temp_aa_files(data_dir: Path) -> list[Path]:
    """Return any leftover `temp-aa-*` temporary files in `data_dir`."""
    return sorted(data_dir.glob("temp-aa-*"))


def parse_aof_aaframe_v4(buf: bytes) -> list[tuple[dict[str, Any], list[bytes]]]:
    """Parse RESP AAFRAME v4 commands from raw AOF bytes, skipping `#HDR:` comment lines."""
    pos = 0
    n = len(buf)
    frames: list[tuple[dict[str, Any], list[bytes]]] = []

    def read_line(p: int) -> tuple[bytes, int]:
        idx = buf.find(b"\r\n", p)
        if idx == -1:
            raise ValueError("Truncated line in AOF")
        return buf[p:idx], idx + 2

    while pos < n:
        if buf[pos : pos + 1] == b"#":
            _, pos = read_line(pos)
            continue
        if buf[pos : pos + 1] != b"*":
            raise ValueError(f"Expected RESP array at offset {pos}, got {buf[pos : pos + 16]!r}")
        line, pos = read_line(pos)
        cnt = int(line[1:])
        args: list[bytes] = []
        for _ in range(cnt):
            bl, pos = read_line(pos)
            if not bl.startswith(b"$"):
                raise ValueError(f"Expected bulk len at offset {pos}, got {bl!r}")
            ln = int(bl[1:])
            args.append(buf[pos : pos + ln])
            pos += ln
            if buf[pos : pos + 2] != b"\r\n":
                raise ValueError(f"Missing CRLF after bulk arg at offset {pos}")
            pos += 2
        if args and args[0].upper() == b"AAFRAME" and len(args) >= 3 and len(args[1]) == AA_FRAME_HDR_V4_LEN:
            hdr = unpack_aaframe_hdr_v4(args[1])
            frames.append((hdr, args[2:]))
    return frames


def replid_tag64(replid: str | None) -> int:
    """FNV-1a 64-bit replid tag matching core aaReplidTag64()."""
    if not replid or replid == "-" or all(ch == "0" for ch in replid[:AA_REPLID_SIZE]):
        return 0
    h = 0xCBF29CE484222325
    for ch in replid[:AA_REPLID_SIZE].encode("ascii"):
        h ^= ch
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def fmt_ack_v2_entry(shard_id: str, epoch: int, replid_or_tag: str | int, offset: int, hlc: int) -> str:
    tag = replid_tag64(replid_or_tag) if isinstance(replid_or_tag, str) else int(replid_or_tag)
    return f"{shard_id}:{epoch}:{tag:016x}={offset}@{hlc}"


def encode_aa_ack_v2(
    sender_sid: str,
    acked_hlc: int,
    v_repl_str: str,
    replid: str,
    epoch: int,
    sync_gen: int | None = None,
    fwd: str | None = None,
    obs_deps: str | None = None,
) -> bytes:
    args = ["REPLCONF", "aa-ack", sender_sid, str(acked_hlc), v_repl_str,
            "replid", replid, "epoch", str(epoch)]
    if sync_gen is not None:
        args.extend(["sync-gen", str(sync_gen)])
    args.extend(["ack-ver", str(AA_ACK_VER_V2)])
    if fwd is not None:
        args.extend(["fwd", fwd])
    if obs_deps is not None:
        args.extend(["obs-deps", obs_deps])
    return encode_resp(*args)


def parse_rdb_opcode_236_v3(rdb_bytes: bytes) -> dict[str, Any]:
    """Parse opcode 236 (v3 or v4) from a VALKEY082 RDB byte buffer."""
    if len(rdb_bytes) < 9 or rdb_bytes[:9] != b"VALKEY082":
        raise ValueError(f"Expected VALKEY082 RDB, got {rdb_bytes[:9]!r}")
    pos = 9
    while pos < len(rdb_bytes):
        op = rdb_bytes[pos]
        pos += 1
        if op == 250:  # AUX
            pos = _rdb_skip_string(rdb_bytes, pos)
            pos = _rdb_skip_string(rdb_bytes, pos)
            continue
        if op != RDB_OPCODE_AA_ORIGIN_LINEAGE:
            raise ValueError(f"Expected opcode 236 before {op}")
        start = pos
        ver = rdb_bytes[pos]
        if ver not in (AA_LINEAGE_RDB_VER_V3, AA_LINEAGE_RDB_VER):
            raise ValueError(f"Unsupported opcode 236 version {ver}")
        hdr_len = AA_LINEAGE_RDB_V3_HDR_BYTES if ver == AA_LINEAGE_RDB_VER_V3 else AA_LINEAGE_RDB_V4_HDR_BYTES
        vrepl_len = AA_LINEAGE_RDB_V3_VREPL_BYTES if ver == AA_LINEAGE_RDB_VER_V3 else AA_LINEAGE_RDB_V4_VREPL_BYTES
        src_deployment_id = struct.unpack_from("<H", rdb_bytes, pos + 1)[0]
        src_kind = rdb_bytes[pos + 3]
        src_raw = rdb_bytes[pos + 4 : pos + 24]
        epoch_mode = rdb_bytes[pos + 24]
        failover_epoch, prev_failover_epoch = struct.unpack_from("<QQ", rdb_bytes, pos + 25)
        r1 = rdb_bytes[pos + 41 : pos + 81].decode("ascii", errors="replace")
        r2 = rdb_bytes[pos + 81 : pos + 121].decode("ascii", errors="replace")
        second_off, gc_floor = struct.unpack_from("<QQ", rdb_bytes, pos + 121)
        if ver == AA_LINEAGE_RDB_VER:
            global_hlc_flush, global_flush_deployment = struct.unpack_from("<QH", rdb_bytes, pos + 137)
        else:
            global_hlc_flush, global_flush_deployment = 0, 0
        hist_cnt = rdb_bytes[pos + hdr_len - 1]
        pos += hdr_len
        pos += hist_cnt * AA_LINEAGE_RDB_HIST_BYTES
        peer_cnt_off = pos
        peer_cnt = struct.unpack_from("<I", rdb_bytes, pos)[0]
        pos += 4
        peers_off = pos
        pos += peer_cnt * AA_LINEAGE_RDB_PEER_BYTES
        vrepl_cnt_off = pos
        vrepl_cnt = struct.unpack_from("<I", rdb_bytes, pos)[0]
        pos += 4
        vrepls_off = pos
        pos += vrepl_cnt * vrepl_len
        rw_cnt_off = pos
        rw_cnt = struct.unpack_from("<I", rdb_bytes, pos)[0]
        pos += 4
        rws_off = pos
        pos += rw_cnt * AA_LINEAGE_RDB_RETIRED_WRITER_BYTES
        has_filter_off = pos
        has_filter = rdb_bytes[pos]
        pos += 1
        if has_filter == 1:
            pos += 2048
        skip_start = pos
        skip_end, skip_val, _is_enc = _rdb_skip_len_or_enc(rdb_bytes, pos)
        return {
            "start": start,
            "ver": ver,
            "src_deployment_id": src_deployment_id,
            "src_shard_id_kind": src_kind,
            "src_shard_id_raw": src_raw,
            "src_shard_id": shard_id_from_kind_raw(src_kind, src_raw),
            "epoch_mode": epoch_mode,
            "failover_epoch": failover_epoch,
            "prev_failover_epoch": prev_failover_epoch,
            "origin_replid": r1,
            "origin_replid2": r2,
            "second_replid_offset": second_off,
            "gc_floor_hlc": gc_floor,
            "global_hlc_flush": global_hlc_flush,
            "global_flush_deployment": global_flush_deployment,
            "vrepl_bytes": vrepl_len,
            "hist_cnt": hist_cnt,
            "peer_cnt": peer_cnt,
            "peer_cnt_off": peer_cnt_off,
            "peers_off": peers_off,
            "vrepl_cnt": vrepl_cnt,
            "vrepl_cnt_off": vrepl_cnt_off,
            "vrepls_off": vrepls_off,
            "rw_cnt": rw_cnt,
            "rw_cnt_off": rw_cnt_off,
            "rws_off": rws_off,
            "has_slot_filter": has_filter,
            "has_slot_filter_off": has_filter_off,
            "skip_start": skip_start,
            "skip_len_bytes": skip_end - skip_start,
            "skip_val": skip_val,
            "end": skip_end,
        }
    raise ValueError("Opcode 236 not found")


def find_rdb_opcode_236_skip_len_offset(rdb_bytes: bytes) -> tuple[int, int]:
    """Walk VALKEY082 header + opcode 236 (v3) and return `(offset, byte_len)` of `skip_len`."""
    meta = parse_rdb_opcode_236_v3(rdb_bytes)
    return int(meta["skip_start"]), int(meta["skip_len_bytes"])


def cleanup_path(path: Path) -> None:
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)
    elif path.exists():
        path.unlink(missing_ok=True)

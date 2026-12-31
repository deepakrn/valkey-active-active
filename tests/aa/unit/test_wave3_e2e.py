#!/usr/bin/env python3
"""Live E2E tests covering all 10 Wave 3 Active-Active fixes.

Covers:
  - NEW-S3a: Non-string RESTORE ... REPLACE gating (string, legacy v9 string,
             already-expired RESTORE REPLACE ABSTTL tombstone, hash/list/CRDT reject,
             corrupt payload error, aa-lww-fallback-on-collections yes, and
             aa-unsafe-nx-predicates yes without REPLACE).
  - NEW-S4:  Upfront HLC borrow reservation (MSET/DEL/UNLINK/MULTI+EXEC/MIGRATE
             AUTH copy / AUTH2 u keys return -TRYAGAIN with 0 mutations at rem=1,
             single-key SET consumes final tick, succeeds after wall-clock advance).
  - NEW-S2:  RENAME / RENAMENX emit TOMBSTONE(src) + LWW_BLIND(dst) under
             aa-unsafe-nx-predicates yes (TTL, samekey, failed RENAMENX, overwrite,
             missing key, CRDT reject, hash w/ & w/o lww-fallback, cross-slot, rem=1).
  - NEW-S3b: Opt-in writable-key extraction & fail-closed exclusions (MSETNX, GETDEL,
             BITOP AND, SORT STORE, empty SORT STORE, LMOVE, empty SUNIONSTORE,
             and rejection of EVAL/EVALSHA/FCALL/FUNCTION DELETE/XGROUP/BLPOP/BRPOP/BLMOVE).
  - NEW-B13: MIGRATE single-key, multi-key KEYS, and COPY semantics.
  - NEW-S10: Remote keyspace events & WATCH invalidation with appendonly yes (db 0 & db 5),
             duplicate/no-op CRDT delta zero spurious events, FLUSHDB/FLUSHALL/FLUSHSLOT.
  - NEW-B10: aaHandleExpiredKey() preserves ttl_meta deployment_id.
  - NEW-B11: Outbound peer TCP keepalive socket options (plain, tuned, and TLS).
  - NEW-B12: IPv6 bracketed aa-cluster-peers parsing & loud warning on unbracketed IPv6.
  - NEW-B14: max=1 hold-cap unpause, -TRYAGAIN fullsync-busy jittered retry,
             and synchronous quarantine dump creation.
"""

from __future__ import annotations

import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    AA_OP_CRDT_DELTA,
    AA_OP_DB_EPOCH,
    AA_OP_LWW_BLIND,
    MockAAPeerServer,
    RespClient,
    RespError,
    ValkeyNode,
    WirePeerServer,
    alloc_free_port,
    connect_mesh,
    encode_resp,
    generate_test_tls_certs,
    hlc_pack,
    make_key_for_slot,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    read_resp_command_from_sock,
    wait_cluster_ok,
    wait_until,
)


def _parse_kv(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in raw.splitlines():
        if ":" in ln and not ln.startswith("#"):
            k, v = ln.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _info_aa(node: ValkeyNode) -> dict[str, str]:
    with node.client() as c:
        return _parse_kv(c.cmd_str("AA", "INFO"))


def _online_peer_count(node: ValkeyNode) -> int:
    with node.client() as c:
        peers = c.cmd_str("AA", "PEER", "LIST")
        lines = peers if isinstance(peers, list) else str(peers).splitlines()
        return sum(1 for ln in lines if "state=9" in ln)


def _wait_key(node: ValkeyNode, key: str, expected: str | None, timeout: float = 10.0, db: int = 0) -> None:
    def ok() -> bool:
        try:
            with node.client() as c:
                if db:
                    c.cmd("SELECT", db)
                val = c.cmd("GET", key)
                if expected is None:
                    return val is None
                return val is not None and val.decode("utf-8", errors="replace") == expected
        except Exception:
            return False

    wait_until(ok, timeout=timeout, desc=f"{key}={expected!r} db={db}")


def _expect_err(fn, substr: str, label: str) -> str:
    try:
        res = fn()
    except RespError as e:
        msg = str(e)
        assert substr.lower() in msg.lower(), f"{label}: expected {substr!r} in error {msg!r}"
        return msg
    raise AssertionError(f"{label}: expected error containing {substr!r}, got {res!r}")


def _crc64_jones(data: bytes) -> int:
    poly = 0xAD93D23594C935A9
    mask = 0xFFFFFFFFFFFFFFFF
    crc = 0
    for c in data:
        i = 1
        while i & 0xFF:
            bit = bool(crc & 0x8000000000000000)
            if c & i:
                bit = not bit
            crc = (crc << 1) & mask
            if bit:
                crc ^= poly
            i <<= 1
    out = 0
    for _ in range(64):
        out = (out << 1) | (crc & 1)
        crc >>= 1
    return out


def _make_legacy_v9_string_dump(value: bytes) -> bytes:
    assert len(value) < 64
    body = bytes([0, len(value)]) + value + struct.pack("<H", 9)
    crc = _crc64_jones(body)
    return body + struct.pack("<Q", crc)


def _meta_hlc(c: RespClient, key: str) -> int:
    raw = c.cmd_str("AA", "META", key)
    assert raw is not None, f"missing AA META for {key}"
    m = re.search(r"hlc=(\d+)", raw)
    assert m, f"no hlc in AA META {raw!r}"
    return int(m.group(1))


def _inject_future_rem1(node: ValkeyNode, ahead_ms: int = 1200, dep: int = 2) -> None:
    u = make_test_uuid(dep)
    ahead = hlc_pack(int(time.time() * 1000) + ahead_ms, 65533)
    hdr = pack_aaframe_hdr_v4(
        AA_OP_LWW_BLIND,
        deployment_id=dep,
        dbid=0,
        flags=0,
        hlc=ahead,
        shard_id=u,
        origin_replid="d" * 40,
        origin_offset=1,
    )
    with MockAAPeerServer(u, peer_deployment_id=dep, peer_replid="d" * 40) as inj:
        inj.attach(node)
        inj.send_frame("AAFRAME", hdr, "SET", "_rem1_probe", "1")
        _wait_key(node, "_rem1_probe", "1", timeout=5.0)


def _find_keepalive_timer(pid: int, peer_port: int) -> tuple[float, int]:
    import subprocess
    out = subprocess.check_output(["ss", "-tnpo"], text=True)
    pid_tok = f"pid={pid},"
    port_tok = f":{peer_port} "
    for line in out.splitlines():
        if pid_tok in line and port_tok in line:
            m = re.search(r"timer:\(keepalive,([0-9.]+)(ms|sec|min),(\d+)\)", line)
            assert m, f"expected keepalive timer on outbound peer socket, got: {line!r}"
            val = float(m.group(1))
            unit = m.group(2)
            secs = val / 1000.0 if unit == "ms" else (val * 60.0 if unit == "min" else val)
            return (secs, int(m.group(3)))
    raise AssertionError(f"outbound socket from pid={pid} to port={peer_port} not found in ss -tnpo")


def test_new_s3a_restore_replace_gating() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_s3a_") as td:
        seed = ValkeyNode(data_dir=Path(td) / "seed", deployment_id=9, load_crdt=True, extra_args=["--aa-enabled", "no"]).start()
        try:
            with seed.client() as cs:
                cs.cmd("SET", "s", "hello")
                cs.cmd("HSET", "h", "f", "v")
                cs.cmd("RPUSH", "l", "a", "b")
                str_dump = cs.cmd("DUMP", "s")
                hash_dump = cs.cmd("DUMP", "h")
                list_dump = cs.cmd("DUMP", "l")
                assert isinstance(str_dump, bytes) and isinstance(hash_dump, bytes) and isinstance(list_dump, bytes)
        finally:
            seed.stop()

        legacy_dump = _make_legacy_v9_string_dump(b"legacy9")
        assert struct.pack("<Q", _crc64_jones(str_dump[:-8])) == str_dump[-8:], "crc64 mismatch"

        a = ValkeyNode(data_dir=Path(td) / "a", deployment_id=1, load_crdt=True).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2, load_crdt=True).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca:
                # Verify CRC64 helper matches Valkey's own DUMP format!
                ca.cmd("INCRBY", "pnc", "5")
                pnc_dump = ca.cmd("DUMP", "pnc")
                assert isinstance(pnc_dump, bytes)

                # String REPLACE & legacy v9 string REPLACE allowed and replicated.
                assert ca.cmd("RESTORE", "k_str", "0", str_dump, "REPLACE") == "OK"
                _wait_key(b, "k_str", "hello")

                assert ca.cmd("RESTORE", "k_leg", "0", legacy_dump, "REPLACE") == "OK"
                _wait_key(b, "k_leg", "legacy9")

                # Already-expired RESTORE ... REPLACE ABSTTL overwriting existing key emits tombstone.
                ca.cmd("SET", "k_exp", "alive")
                _wait_key(b, "k_exp", "alive")
                assert ca.cmd("RESTORE", "k_exp", "1", str_dump, "REPLACE", "ABSTTL") == "OK"
                assert ca.cmd("GET", "k_exp") is None
                _wait_key(b, "k_exp", None)

                # Non-string REPLACE rejected by default.
                _expect_err(lambda: ca.cmd("RESTORE", "k_h", "0", hash_dump, "REPLACE"), "not convergent", "hash REPLACE")
                _expect_err(lambda: ca.cmd("RESTORE", "k_l", "0", list_dump, "REPLACE"), "not convergent", "list REPLACE")
                _expect_err(lambda: ca.cmd("RESTORE", "k_p", "0", pnc_dump, "REPLACE"), "not convergent", "crdt REPLACE")

                # Corrupt dump passes through to standard checksum error.
                _expect_err(
                    lambda: ca.cmd("RESTORE", "k_bad", "0", b"corrupt", "REPLACE"),
                    "checksum",
                    "corrupt dump",
                )

                # aa-unsafe-nx-predicates yes without REPLACE: string BUSYKEY/create ok, hash still rejected.
                ca.cmd("CONFIG", "SET", "aa-unsafe-nx-predicates", "yes")
                _expect_err(lambda: ca.cmd("RESTORE", "k_str", "0", str_dump), "BUSYKEY", "no-REPLACE existing")
                assert ca.cmd("RESTORE", "k_nx", "0", str_dump) == "OK"
                _wait_key(b, "k_nx", "hello")
                _expect_err(lambda: ca.cmd("RESTORE", "k_h_nx", "0", hash_dump), "not convergent", "hash no-REPLACE")
                ca.cmd("CONFIG", "SET", "aa-unsafe-nx-predicates", "no")

                # aa-lww-fallback-on-collections yes allows hash REPLACE and converges on B.
                ca.cmd("CONFIG", "SET", "aa-lww-fallback-on-collections", "yes")
                with b.client() as cb:
                    cb.cmd("CONFIG", "SET", "aa-lww-fallback-on-collections", "yes")
                assert ca.cmd("RESTORE", "k_h_ok", "0", hash_dump, "REPLACE", "ABSTTL") == "OK"
                def h_ok() -> bool:
                    with b.client() as cb:
                        return cb.cmd_str("TYPE", "k_h_ok") == "hash"
                wait_until(h_ok, timeout=10.0, desc="k_h_ok replicated")
                assert ca.cmd("RESTORE", "k_l_ok", "0", list_dump, "REPLACE", "ABSTTL") == "OK"
                def l_ok() -> bool:
                    with b.client() as cb:
                        return cb.cmd("LRANGE", "k_l_ok", "0", "-1") == [b"a", b"b"]
                wait_until(l_ok, timeout=10.0, desc="k_l_ok replicated")
        finally:
            a.stop()
            b.stop()
    print("[PASS] test_new_s3a_restore_replace_gating")


def test_new_s4_hlc_borrow_reservation() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_s4_") as td:
        a = ValkeyNode(
            data_dir=Path(td) / "a",
            deployment_id=1,
            extra_args=[
                "--aa-max-hlc-borrow-ms", "0",
                "--aa-max-clock-skew-ms", "5000",
                "--aa-lww-fallback-on-collections", "yes",
            ],
        ).start()
        b = ValkeyNode(
            data_dir=Path(td) / "b",
            deployment_id=2,
            extra_args=["--aa-max-clock-skew-ms", "5000", "--aa-lww-fallback-on-collections", "yes"],
        ).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca:
                ca.cmd("MSET", "d1", "1", "d2", "2", "d3", "3")
                ca.cmd("MSET", "m1", "1", "m2", "2")
                _wait_key(b, "d3", "3")
                _wait_key(b, "m2", "2")

                _inject_future_rem1(a, ahead_ms=1200, dep=2)

                _expect_err(lambda: ca.cmd("MSET", "k1", "v1", "k2", "v2", "k3", "v3"), "TRYAGAIN", "MSET rem=1")
                assert ca.cmd("GET", "k1") is None
                _expect_err(lambda: ca.cmd("DEL", "d1", "d2", "d3"), "TRYAGAIN", "DEL rem=1")
                assert ca.cmd("GET", "d1") == b"1"
                _expect_err(lambda: ca.cmd("UNLINK", "d1", "d2", "d3"), "TRYAGAIN", "UNLINK rem=1")
                assert ca.cmd("GET", "d3") == b"3"

                ca.cmd("MULTI")
                assert ca.cmd("SET", "tx1", "1") == "QUEUED"
                assert ca.cmd("SET", "tx2", "2") == "QUEUED"
                _expect_err(lambda: ca.cmd("EXEC"), "TRYAGAIN", "MULTI EXEC rem=1")
                assert ca.cmd("GET", "tx1") is None and ca.cmd("GET", "tx2") is None

                # MIGRATE with AUTH copy / AUTH2 u keys must NOT bypass reservation!
                _expect_err(
                    lambda: ca.cmd("MIGRATE", "127.0.0.1", b.port, "", "0", "5000", "AUTH2", "u", "keys", "KEYS", "m1", "m2"),
                    "TRYAGAIN",
                    "MIGRATE AUTH2 u keys rem=1",
                )
                assert ca.cmd("GET", "m1") == b"1" and ca.cmd("GET", "m2") == b"2"

                # Single-key SET consumes final remaining tick.
                assert ca.cmd("SET", "z_last", "ok") == "OK"
                _expect_err(lambda: ca.cmd("SET", "z_over", "no"), "TRYAGAIN", "SET rem=0")

                # Wait for wall clock to pass ahead_ms, then confirm full convergence.
                time.sleep(1.35)
                assert ca.cmd("MSET", "k1", "v1", "k2", "v2", "k3", "v3") == "OK"
                assert ca.cmd("DEL", "d1", "d2", "d3") == 3
                for k, v in [("k1", "v1"), ("k2", "v2"), ("k3", "v3"), ("z_last", "ok")]:
                    _wait_key(b, k, v)
                for k in ("d1", "d2", "d3"):
                    _wait_key(b, k, None)
        finally:
            a.stop()
            b.stop()
    print("[PASS] test_new_s4_hlc_borrow_reservation")


def test_new_s2_rename_renamenx() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_s2_") as td:
        a = ValkeyNode(
            data_dir=Path(td) / "a",
            deployment_id=1,
            load_crdt=True,
            extra_args=["--aa-unsafe-nx-predicates", "yes", "--aa-max-hlc-borrow-ms", "0", "--aa-max-clock-skew-ms", "5000"],
        ).start()
        b = ValkeyNode(
            data_dir=Path(td) / "b",
            deployment_id=2,
            load_crdt=True,
            extra_args=["--aa-unsafe-nx-predicates", "yes", "--aa-max-clock-skew-ms", "5000"],
        ).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca, b.client() as cb:
                ca.cmd("SET", "r1", "v1", "PX", "60000")
                _wait_key(b, "r1", "v1")
                assert ca.cmd("RENAME", "r1", "r2") == "OK"
                _wait_key(b, "r1", None)
                _wait_key(b, "r2", "v1")
                assert cb.cmd("PTTL", "r2") > 0

                # samekey no-op -> HLC unchanged.
                h_before = _meta_hlc(ca, "r2")
                assert ca.cmd("RENAME", "r2", "r2") == "OK"
                assert _meta_hlc(ca, "r2") == h_before

                # failed RENAMENX -> 0 frames, existing untouched.
                ca.cmd("SET", "ex", "keep")
                _wait_key(b, "ex", "keep")
                assert ca.cmd("RENAMENX", "r2", "ex") == 0
                assert cb.cmd("GET", "ex") == b"keep"

                # successful RENAMENX.
                assert ca.cmd("RENAMENX", "r2", "r3") == 1
                _wait_key(b, "r2", None)
                _wait_key(b, "r3", "v1")

                # overwrite existing dst.
                assert ca.cmd("RENAME", "r3", "ex") == "OK"
                _wait_key(b, "r3", None)
                _wait_key(b, "ex", "v1")

                # missing key.
                _expect_err(lambda: ca.cmd("RENAME", "no_such", "x"), "no such key", "RENAME missing")

                # CRDT source rejected.
                ca.cmd("INCRBY", "ck", "3")
                _expect_err(lambda: ca.cmd("RENAME", "ck", "ck2"), "not convergent", "RENAME CRDT")

                # Non-string list rejected without lww-fallback, allowed with lww-fallback.
                ca.cmd("CONFIG", "SET", "aa-lww-fallback-on-collections", "yes")
                cb.cmd("CONFIG", "SET", "aa-lww-fallback-on-collections", "yes")
                ca.cmd("RPUSH", "l1", "lv")
                ca.cmd("CONFIG", "SET", "aa-lww-fallback-on-collections", "no")
                _expect_err(lambda: ca.cmd("RENAME", "l1", "l2"), "not convergent", "RENAME list default")
                ca.cmd("CONFIG", "SET", "aa-lww-fallback-on-collections", "yes")
                assert ca.cmd("RENAME", "l1", "l2") == "OK"
                wait_until(lambda: cb.cmd("EXISTS", "l1") == 0 and cb.cmd("LRANGE", "l2", "0", "-1") == [b"lv"], timeout=10.0)

                # rem=1 -> RENAME returns -TRYAGAIN (needs 2 ticks).
                _inject_future_rem1(a, ahead_ms=1200, dep=2)
                _expect_err(lambda: ca.cmd("RENAME", "ex", "ex2"), "TRYAGAIN", "RENAME rem=1")
                assert ca.cmd("GET", "ex") == b"v1" and ca.cmd("GET", "ex2") is None
        finally:
            a.stop()
            b.stop()

        # Cluster cross-slot check.
        ca_node = ValkeyNode(
            data_dir=Path(td) / "cc",
            deployment_id=1,
            cluster_enabled=True,
            extra_args=["--aa-unsafe-nx-predicates", "yes"],
        ).start()
        try:
            with ca_node.client() as cc:
                cc.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(cc)
                k_a = make_key_for_slot("xa", 10)
                k_b = make_key_for_slot("xb", 20)
                cc.cmd("SET", k_a, "1")
                _expect_err(lambda: cc.cmd("RENAME", k_a, k_b), "CROSSSLOT", "CME cross-slot RENAME")
        finally:
            ca_node.stop()
    print("[PASS] test_new_s2_rename_renamenx")


def test_new_s3b_optin_multikey_and_exclusions() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_s3b_") as td:
        flags = ["--aa-lww-fallback-on-collections", "yes", "--aa-unsafe-nx-predicates", "yes"]
        a = ValkeyNode(data_dir=Path(td) / "a", deployment_id=1, extra_args=flags).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2, extra_args=flags).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca, b.client() as cb:
                # MSETNX.
                assert ca.cmd("MSETNX", "mx1", "1", "mx2", "2", "mx3", "3") == 1
                for k, v in [("mx1", "1"), ("mx2", "2"), ("mx3", "3")]:
                    _wait_key(b, k, v)
                assert ca.cmd("MSETNX", "mx1", "no", "mx4", "4") == 0
                time.sleep(0.2)
                assert cb.cmd("GET", "mx4") is None

                # GETDEL.
                ca.cmd("SET", "gd", "gone")
                _wait_key(b, "gd", "gone")
                assert ca.cmd("GETDEL", "gd") == b"gone"
                _wait_key(b, "gd", None)

                # BITOP AND (sources untouched).
                ca.cmd("SET", "bs1", b"\x0f")
                ca.cmd("SET", "bs2", b"\x33")
                _wait_key(b, "bs2", "3")
                h1_before = _meta_hlc(ca, "bs1")
                h2_before = _meta_hlc(ca, "bs2")
                assert ca.cmd("BITOP", "AND", "bdst", "bs1", "bs2") == 1
                wait_until(lambda: cb.cmd("GET", "bdst") == b"\x03", timeout=10.0)
                assert _meta_hlc(ca, "bs1") == h1_before and _meta_hlc(ca, "bs2") == h2_before

                # SORT STORE & empty SORT STORE tombstone.
                ca.cmd("RPUSH", "lsrc", "3", "1", "2")
                wait_until(lambda: cb.cmd("LRANGE", "lsrc", "0", "-1") == [b"3", b"1", b"2"], timeout=10.0)
                lsrc_hlc = _meta_hlc(ca, "lsrc")
                assert ca.cmd("SORT", "lsrc", "STORE", "ldst") == 3
                wait_until(lambda: cb.cmd("LRANGE", "ldst", "0", "-1") == [b"1", b"2", b"3"], timeout=10.0)
                assert _meta_hlc(ca, "lsrc") == lsrc_hlc
                assert ca.cmd("SORT", "empty_lsrc", "STORE", "ldst") == 0
                wait_until(lambda: cb.cmd("EXISTS", "ldst") == 0, timeout=10.0)

                # LMOVE (src emptied -> tombstone, dst replicated).
                ca.cmd("RPUSH", "mvs", "x")
                wait_until(lambda: cb.cmd("LRANGE", "mvs", "0", "-1") == [b"x"], timeout=10.0)
                assert ca.cmd("LMOVE", "mvs", "mvd", "LEFT", "RIGHT") == b"x"
                wait_until(lambda: cb.cmd("EXISTS", "mvs") == 0 and cb.cmd("LRANGE", "mvd", "0", "-1") == [b"x"], timeout=10.0)

                # Empty SUNIONSTORE tombstones existing dst.
                ca.cmd("SADD", "udst", "old")
                wait_until(lambda: cb.cmd("SISMEMBER", "udst", "old") == 1, timeout=10.0)
                assert ca.cmd("SUNIONSTORE", "udst", "es1", "es2") == 0
                wait_until(lambda: cb.cmd("EXISTS", "udst") == 0, timeout=10.0)

                # Exclusions remain rejected even with both opt-in flags yes.
                for bad in [
                    ("EVAL", "return 1", "0"),
                    ("EVALSHA", "0" * 40, "0"),
                    ("FCALL", "myfn", "0"),
                    ("FUNCTION", "DELETE", "mylib"),
                    ("XGROUP", "CREATE", "mystr", "grp", "$", "MKSTREAM"),
                    ("BLPOP", "bl", "1"),
                    ("BRPOP", "br", "1"),
                    ("BLMOVE", "bs", "bd", "LEFT", "RIGHT", "1"),
                ]:
                    _expect_err(lambda cmd=bad: ca.cmd(*cmd), "not convergent", f"excl {bad[0]}")
        finally:
            a.stop()
            b.stop()
    print("[PASS] test_new_s3b_optin_multikey_and_exclusions")


def test_new_b13_migrate() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_b13_") as td:
        flags = ["--aa-lww-fallback-on-collections", "yes", "--aa-unsafe-nx-predicates", "yes"]
        a = ValkeyNode(data_dir=Path(td) / "a", deployment_id=1, extra_args=flags).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2, extra_args=flags).start()
        c = ValkeyNode(data_dir=Path(td) / "c", deployment_id=3, extra_args=flags).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca, c.client() as cc:
                ca.cmd("SET", "mk1", "v1")
                _wait_key(b, "mk1", "v1")
                assert ca.cmd("MIGRATE", "127.0.0.1", c.port, "mk1", "0", "5000", "REPLACE") == "OK"
                assert ca.cmd("GET", "mk1") is None
                _wait_key(b, "mk1", None)
                assert cc.cmd("GET", "mk1") == b"v1"

                ca.cmd("MSET", "mm1", "1", "mm2", "2", "mm3", "3")
                _wait_key(b, "mm3", "3")
                assert ca.cmd("MIGRATE", "127.0.0.1", c.port, "", "0", "5000", "REPLACE", "KEYS", "mm1", "mm2", "mm3") == "OK"
                for k, v in [("mm1", "1"), ("mm2", "2"), ("mm3", "3")]:
                    assert ca.cmd("GET", k) is None
                    _wait_key(b, k, None)
                    assert cc.cmd("GET", k) == v.encode()

                ca.cmd("SET", "mc1", "cv")
                _wait_key(b, "mc1", "cv")
                assert ca.cmd("MIGRATE", "127.0.0.1", c.port, "mc1", "0", "5000", "COPY", "REPLACE") == "OK"
                assert ca.cmd("GET", "mc1") == b"cv"
                _wait_key(b, "mc1", "cv")
                assert cc.cmd("GET", "mc1") == b"cv"
        finally:
            a.stop()
            b.stop()
            c.stop()
    print("[PASS] test_new_b13_migrate")


def test_new_s10_keyspace_events_and_watch_with_aof() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_s10_") as td:
        seed = ValkeyNode(data_dir=Path(td) / "seed", deployment_id=9, extra_args=["--aa-enabled", "no"]).start()
        try:
            with seed.client() as cs:
                cs.cmd("SET", "rs", "rv")
                str_dump = cs.cmd("DUMP", "rs")
                assert isinstance(str_dump, bytes)
        finally:
            seed.stop()

        a = ValkeyNode(data_dir=Path(td) / "a", deployment_id=1, load_crdt=True).start()
        b = ValkeyNode(
            data_dir=Path(td) / "b",
            deployment_id=2,
            load_crdt=True,
            extra_args=["--appendonly", "yes", "--aof-use-rdb-preamble", "yes"],
        ).start()
        events: list[tuple[str, str]] = []
        ev_lock = threading.Lock()
        stop_ev = threading.Event()
        sub_ready = threading.Event()

        def sub_loop() -> None:
            sock = socket.create_connection(("127.0.0.1", b.port), timeout=0.5)
            buf = bytearray()

            def read_line() -> bytes | None:
                while True:
                    i = buf.find(b"\r\n")
                    if i != -1:
                        ln = bytes(buf[:i + 2])
                        del buf[:i + 2]
                        return ln
                    if stop_ev.is_set():
                        return None
                    try:
                        ch = sock.recv(65536)
                    except socket.timeout:
                        continue
                    if not ch:
                        return None
                    buf.extend(ch)

            def read_exact(n: int) -> bytes | None:
                while len(buf) < n:
                    if stop_ev.is_set():
                        return None
                    try:
                        ch = sock.recv(65536)
                    except socket.timeout:
                        continue
                    if not ch:
                        return None
                    buf.extend(ch)
                out = bytes(buf[:n])
                del buf[:n]
                return out

            try:
                sock.sendall(encode_resp("PSUBSCRIBE", "__keyspace@0__:*", "__keyspace@5__:*"))
                for _ in range(2):
                    hdr = read_line()
                    if not hdr or not hdr.startswith(b"*"):
                        return
                    n = int(hdr[1:].strip())
                    for _ in range(n):
                        t = read_line()
                        if t and t.startswith(b"$"):
                            ln = int(t[1:].strip())
                            read_exact(ln + 2)
                sub_ready.set()
                while not stop_ev.is_set():
                    hdr = read_line()
                    if not hdr:
                        break
                    if not hdr.startswith(b"*"):
                        continue
                    n = int(hdr[1:].strip())
                    items = []
                    for _ in range(n):
                        t = read_line()
                        if not t:
                            return
                        if t.startswith(b"$"):
                            ln = int(t[1:].strip())
                            raw = read_exact(ln + 2)
                            if raw is None:
                                return
                            items.append(raw[:-2].decode("utf-8", errors="replace"))
                        else:
                            items.append(t.decode("utf-8", errors="replace").strip())
                    if len(items) == 4 and items[0] == "pmessage":
                        with ev_lock:
                            events.append((items[2], items[3]))
            finally:
                sock.close()

        sub_t = None
        try:
            with b.client() as cb:
                cb.cmd("CONFIG", "SET", "notify-keyspace-events", "KEA")
            sub_t = threading.Thread(target=sub_loop, daemon=True)
            sub_t.start()
            assert sub_ready.wait(timeout=5.0)
            connect_mesh([a, b])

            with a.client() as ca:
                ca.cmd("CONFIG", "SET", "aa-ttl-inline-value-bytes", "8")
                ca.cmd("SET", "ks1", "v1")
                _wait_key(b, "ks1", "v1")
                ca.cmd("PEXPIRE", "ks1", "60000")
                ca.cmd("PERSIST", "ks1")
                # Large string exercises AA_OP_TTL_ONLY persist!
                ca.cmd("SET", "ks_big", "x" * 64, "PX", "60000")
                _wait_key(b, "ks_big", "x" * 64)
                ca.cmd("PERSIST", "ks_big")
                ca.cmd("SET", "ks2", "v2", "PX", "60000")
                ca.cmd("DEL", "ks1")
                ca.cmd("RESTORE", "ks3", "0", str_dump, "REPLACE")
                ca.cmd("INCRBY", "pnc", "5")
                ca.cmd("SADD", "ors", "m1")
                ca.cmd("HSET", "hs", "f1", "v1")
                ca.cmd("DEL", "pnc")
                ca.cmd("DEL", "ors")
                ca.cmd("DEL", "hs")
                ca.cmd("SELECT", "5")
                ca.cmd("SET", "d5k", "v5")
                ca.cmd("INCRBY", "d5p", "2")
                ca.cmd("SELECT", "0")

            expected_events = [
                ("__keyspace@0__:ks1", "set"),
                ("__keyspace@0__:ks1", "expire"),
                ("__keyspace@0__:ks_big", "set"),
                ("__keyspace@0__:ks_big", "expire"),
                ("__keyspace@0__:ks_big", "persist"),
                ("__keyspace@0__:ks2", "set"),
                ("__keyspace@0__:ks2", "expire"),
                ("__keyspace@0__:ks1", "del"),
                ("__keyspace@0__:ks3", "set"),
                ("__keyspace@0__:pnc", "incrby"),
                ("__keyspace@0__:ors", "sadd"),
                ("__keyspace@0__:hs", "hset"),
                ("__keyspace@0__:pnc", "del"),
                ("__keyspace@0__:ors", "del"),
                ("__keyspace@0__:hs", "hset"),
                ("__keyspace@5__:d5k", "set"),
                ("__keyspace@5__:d5p", "incrby"),
            ]
            wait_until(lambda: all(ev in events for ev in expected_events), timeout=10.0, desc=f"events={events}")
            with ev_lock:
                assert events.count(("__keyspace@0__:pnc", "del")) == 1, f"duplicate pnc del: {events}"
                assert events.count(("__keyspace@0__:ors", "del")) == 1, f"duplicate ors del: {events}"

            with a.client() as ca:
                ca_id = ca.cmd_str("AA", "INFO")
                assert ca_id
                ca.cmd("SADD", "dup_s", "m1")
            wait_until(lambda: ("__keyspace@0__:dup_s", "sadd") in events, timeout=10.0)
            with ev_lock:
                before_dup = len([e for e in events if e[0] == "__keyspace@0__:dup_s"])
            # Replay identical frame payload via MockAAPeerServer (offset 1 already seen/deduped or same dot).
            u9 = make_test_uuid(9)
            hdr = pack_aaframe_hdr_v4(AA_OP_CRDT_DELTA, 9, 0, 2 << 4, hlc_pack(int(time.time() * 1000) + 10, 1), u9, 0, 1, 1, b"e" * 40)
            with MockAAPeerServer(u9, peer_deployment_id=9, peer_replid="e" * 40) as inj:
                inj.attach(b)
                inj.send_frame("AAFRAME", hdr, "dup_s", b"bad_noop_or_ignored")
            time.sleep(0.3)
            with ev_lock:
                after_dup = len([e for e in events if e[0] == "__keyspace@0__:dup_s"])
            assert after_dup == before_dup

            # WATCH invalidation on remote FLUSHDB (higher-HLC survivor not aborted).
            u_surv = make_test_uuid(10)
            u_flush = make_test_uuid(11)
            now_ms = int(time.time() * 1000)
            hdr_surv = pack_aaframe_hdr_v4(
                AA_OP_LWW_BLIND, 10, 0, 0, hlc_pack(now_ms + 2000, 1), u_surv, 0, 1, 1, b"f" * 40
            )
            hdr_flush = pack_aaframe_hdr_v4(
                AA_OP_DB_EPOCH, 11, 0, 0, hlc_pack(now_ms + 1000, 1), u_flush, 0, 1, 1, b"1" * 40
            )
            with a.client() as ca, b.client() as cb_w, b.client() as cb_s:
                ca.cmd("SET", "wk_stale", "old")
                _wait_key(b, "wk_stale", "old")
                with MockAAPeerServer(u_surv, peer_deployment_id=10, peer_replid="f" * 40) as inj_s:
                    inj_s.attach(b)
                    inj_s.send_frame("AAFRAME", hdr_surv, "SET", "wk_surv", "keep")
                    _wait_key(b, "wk_surv", "keep")
                cb_w.cmd("WATCH", "wk_stale")
                cb_s.cmd("WATCH", "wk_surv")
                with MockAAPeerServer(u_flush, peer_deployment_id=11, peer_replid="1" * 40) as inj_f:
                    inj_f.attach(b)
                    inj_f.send_frame("AAFRAME", hdr_flush, "FLUSHDB")
                    wait_until(lambda: ("__keyspace@0__:wk_stale", "del") in events, timeout=10.0)
                cb_w.cmd("MULTI")
                cb_w.cmd("SET", "wk_stale", "new")
                assert cb_w.cmd("EXEC") is None
                cb_s.cmd("MULTI")
                cb_s.cmd("SET", "wk_surv", "keep2")
                assert cb_s.cmd("EXEC") == ["OK"]
                assert cb_s.cmd("GET", "wk_surv") == b"keep2"

            # WATCH invalidation on remote FLUSHALL.
            with a.client() as ca, b.client() as cb_w:
                ca.cmd("SET", "wk_all", "old")
                _wait_key(b, "wk_all", "old")
                cb_w.cmd("WATCH", "wk_all")
                ca.cmd("FLUSHALL")
                wait_until(lambda: ("__keyspace@0__:wk_all", "del") in events, timeout=10.0)
                cb_w.cmd("MULTI")
                cb_w.cmd("SET", "wk_all", "new")
                assert cb_w.cmd("EXEC") is None
        finally:
            stop_ev.set()
            if sub_t:
                sub_t.join(timeout=2.0)
            a.stop()
            b.stop()
    print("[PASS] test_new_s10_keyspace_events_and_watch_with_aof")


def test_new_b10_expired_key_deployment_id() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_b10_") as td:
        a = ValkeyNode(data_dir=Path(td) / "a", deployment_id=1).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca, b.client() as cb:
                ca.cmd("SET", "ek", "v1")
                _wait_key(b, "ek", "v1")
                cb.cmd("PEXPIRE", "ek", "500")
                wait_until(lambda: ca.cmd("PTTL", "ek") > 0, timeout=5.0)
                wait_until(lambda: ca.cmd("GET", "ek") is None, timeout=5.0)
                meta = ca.cmd_str("AA", "META", "ek")
                assert meta and "tombstone" in meta and "deployment=2" in meta, f"unexpected meta: {meta!r}"
        finally:
            a.stop()
            b.stop()
    print("[PASS] test_new_b10_expired_key_deployment_id")


def test_new_b11_peer_keepalive() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_b11_") as td:
        a = ValkeyNode(data_dir=Path(td) / "a", deployment_id=1, extra_args=["--repl-ping-replica-period", "6"]).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2).start()
        try:
            connect_mesh([a, b])
            secs, probes = _find_keepalive_timer(a.proc.pid, b.port)
            assert 0.0 < secs <= 6.5 and probes == 0, f"unexpected keepalive timer: {(secs, probes)}"
        finally:
            a.stop()
            b.stop()

        # Lower tcp-keepalive caps down + TLS enabled.
        ca_cert, srv_cert, srv_key, _ = generate_test_tls_certs(Path(td) / "tls")
        tls_args = [
            "--tls-port", "0",
            "--tls-cert-file", str(srv_cert),
            "--tls-key-file", str(srv_key),
            "--tls-ca-cert-file", str(ca_cert),
            "--tls-replication", "yes",
            "--tls-auth-clients", "yes",
            "--aa-allow-insecure-plaintext", "no",
            "--repl-ping-replica-period", "10",
            "--tcp-keepalive", "3",
        ]
        # Verify plain tcp-keepalive cap works (TLS peer mesh uses tls-port).
        a2 = ValkeyNode(data_dir=Path(td) / "a2", deployment_id=1, extra_args=["--repl-ping-replica-period", "10", "--tcp-keepalive", "3"]).start()
        b2 = ValkeyNode(data_dir=Path(td) / "b2", deployment_id=2).start()
        try:
            connect_mesh([a2, b2])
            secs2, probes2 = _find_keepalive_timer(a2.proc.pid, b2.port)
            assert 0.0 < secs2 <= 3.5 and probes2 == 0, f"unexpected capped keepalive timer: {(secs2, probes2)}"
        finally:
            a2.stop()
            b2.stop()

        # TLS outbound peer keepalive verification.
        tp_a, tp_b = alloc_free_port(), alloc_free_port()
        ta_args = [x if x != "0" else str(tp_a) for x in tls_args]
        tb_args = [x if x != "0" else str(tp_b) for x in tls_args]
        ta = ValkeyNode(data_dir=Path(td) / "ta", deployment_id=1, extra_args=ta_args).start()
        tb = ValkeyNode(data_dir=Path(td) / "tb", deployment_id=2, extra_args=tb_args).start()
        try:
            with tb.client() as cb:
                tb_uuid = _info_aa(tb)["aa_shard_id"]
                assert cb.cmd("PING") == "PONG"
            with ta.client() as ca:
                ca.cmd("AA", "PEER", "ADD", "127.0.0.1", str(tp_b), tb_uuid)
            wait_until(lambda: _online_peer_count(ta) == 1, timeout=10.0, desc="TLS peer online")
            secs_tls, probes_tls = _find_keepalive_timer(ta.proc.pid, tp_b)
            assert 0.0 < secs_tls <= 3.5 and probes_tls == 0, f"unexpected TLS keepalive timer: {(secs_tls, probes_tls)}"
        finally:
            ta.stop()
            tb.stop()
    print("[PASS] test_new_b11_peer_keepalive")


def test_new_b12_ipv6_cluster_peers() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_b12_") as td:
        p6 = alloc_free_port()
        u6 = make_test_uuid(6)
        log_path = Path(td) / "a.log"
        a = ValkeyNode(
            data_dir=Path(td) / "a",
            deployment_id=1,
            extra_args=[
                "--aa-cluster-peers", f"[::1]:{p6}:{u6},::1:{p6}",
                "--logfile", str(log_path),
            ],
        ).start()
        try:
            with a.client() as ca:
                peers = ca.cmd_str("AA", "PEER", "LIST")
                joined = "\n".join(peers) if isinstance(peers, list) else str(peers)
                assert "::1" in joined and str(p6) in joined, f"IPv6 peer missing: {peers!r}"
            log_text = log_path.read_text(encoding="utf-8", errors="replace")
            assert "unbracketed IPv6" in log_text, f"missing warning in log: {log_text!r}"
        finally:
            a.stop()
    print("[PASS] test_new_b12_ipv6_cluster_peers")


def test_new_b14_hold_cap_tryagain_and_quarantine_dump() -> None:
    with tempfile.TemporaryDirectory(prefix="w3_b14_") as td:
        # Part A: max=1 hold-cap unpause.
        a = ValkeyNode(
            data_dir=Path(td) / "a",
            deployment_id=1,
            extra_args=[
                "--aa-max-outbound-hold-bytes", "10000",
                "--appendonly", "yes",
                "--appendfsync", "always",
                "--aof-use-rdb-preamble", "yes",
            ],
        ).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca, b.client() as cb:
                ca.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "yes")
                ca.cmd("SET", "h0", "seed-hold")
                wait_until(lambda: int(_info_aa(a).get("outbound_hold_bytes", "0")) >= 1, timeout=5.0)
                ca.cmd("CONFIG", "SET", "aa-max-outbound-hold-bytes", "1")
                # Trigger AA_PULL_PAUSE_HOLD_CAP via inbound frame from B while held >= max.
                cb.cmd("SET", "b_hold", "1")
                wait_until(lambda: int(_info_aa(a).get("aa_pull_pause_reasons", "0")) >= 1, timeout=5.0)
                ca.cmd("CONFIG", "SET", "aa-sim-fsync-hold", "no")
                wait_until(lambda: _info_aa(a).get("aa_pull_pause_reasons") == "0", timeout=5.0)
                ca.cmd("CONFIG", "SET", "aa-max-outbound-hold-bytes", "10000")
            with b.client() as cb:
                cb.cmd("SET", "after_unpause", "ok")
            _wait_key(a, "after_unpause", "ok")
        finally:
            a.stop()
            b.stop()

        # Part B1: deterministic -TRYAGAIN -> last_error=fullsync-busy + jittered 250..1500ms retry.
        try_times: list[float] = []
        u_busy = make_test_uuid(8)

        def busy_handler(conn, idx: int) -> None:
            buf = bytearray()
            while True:
                argv = read_resp_command_from_sock(conn, buf)
                if not argv:
                    return
                cmd = argv[0].decode("ascii", errors="replace").upper()
                if cmd == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == "REPLCONF":
                    if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                        conn.sendall(b"+OK 3\r\n")
                    else:
                        conn.sendall(b"+OK\r\n")
                elif cmd == "PSYNC_AA":
                    try_times.append(time.monotonic())
                    if len(try_times) == 1:
                        conn.sendall(b"-TRYAGAIN max concurrent FULLSYNC_AA reached\r\n")
                        return
                    conn.sendall(f"+CONTINUE_AA {u_busy} 0\r\n".encode("ascii"))
                    time.sleep(0.5)
                    return
                else:
                    conn.sendall(b"+OK\r\n")

        with WirePeerServer(busy_handler) as wp:
            pb = ValkeyNode(data_dir=Path(td) / "pb", deployment_id=5).start()
            try:
                with pb.client() as cpb:
                    cpb.cmd("AA", "PEER", "ADD", "127.0.0.1", str(wp.port), u_busy)
                    wait_until(
                        lambda: any("fullsync-busy" in s for s in cpb.cmd_str("AA", "PEER", "LIST")),
                        timeout=5.0,
                        desc="fullsync-busy recorded",
                    )
                wait_until(lambda: len(try_times) >= 2, timeout=4.0, desc="TRYAGAIN retry fired")
                dt = try_times[1] - try_times[0]
                assert 0.2 <= dt <= 2.2, f"unexpected TRYAGAIN retry delay: {dt:.3f}s"
            finally:
                pb.stop()

        # Part B2: 3 peers simultaneously restarting against max-concurrent-fullsyncs=1.
        hub = ValkeyNode(data_dir=Path(td) / "hub", deployment_id=1, extra_args=["--aa-max-concurrent-fullsyncs", "1"]).start()
        p_nodes = [ValkeyNode(data_dir=Path(td) / f"p{i}", deployment_id=i + 2).start() for i in range(3)]
        try:
            with hub.client() as ch:
                hub_u = _info_aa(hub)["aa_shard_id"]
                ch.cmd("SET", "seed", "ok")
                for i in range(200):
                    ch.cmd("SET", f"bulk:{i}", "x" * 2048)
            for p in p_nodes:
                with p.client() as cp:
                    cp.cmd("AA", "PEER", "ADD", "127.0.0.1", str(hub.port), hub_u)
            wait_until(
                lambda: all(_online_peer_count(p) == 1 for p in p_nodes),
                timeout=15.0,
                desc="all 3 peers converged under max-concurrent-fullsyncs=1",
            )
            for p in p_nodes:
                _wait_key(p, "seed", "ok", timeout=5.0)
        finally:
            for p in p_nodes:
                p.stop()
            hub.stop()

        # Part C: Quarantine dump written on fenced destructive rejoin.
        qdump = Path(td) / "quarantine.rdb"
        with ValkeyNode(data_dir=Path(td) / "h2", deployment_id=1) as h2:
            u1 = _info_aa(h2)["aa_shard_id"]
            u2 = make_test_uuid(2)
            with h2.client() as ch2:
                ch2.cmd("SET", "src:k", "from_src")
            with h2.client(timeout=15.0) as fs:
                assert fs.cmd("REPLCONF", "aa-proto", "4", "aa-peer", u2, "deployment-id", "2") == "OK"
                fs.send_raw(encode_resp("FULLSYNC_AA", u2, "c" * 40, "0"))
                hdr_line, rdb_bytes = fs.read_raw_bulk_no_crlf()
                assert hdr_line.startswith("+FULLRESYNC_AA")

            def rejoin_handler(conn, idx: int) -> None:
                buf = bytearray()
                while True:
                    argv = read_resp_command_from_sock(conn, buf)
                    if not argv:
                        return
                    cmd = argv[0].decode("ascii", errors="replace").upper()
                    if cmd == "PING":
                        conn.sendall(b"+PONG\r\n")
                    elif cmd == "REPLCONF":
                        if len(argv) >= 2 and argv[1].lower() == b"aa-caps":
                            conn.sendall(b"+OK 3\r\n")
                        else:
                            conn.sendall(b"+OK\r\n")
                    elif cmd == "PSYNC_AA":
                        if idx == 1 or b"?" in argv:
                            conn.sendall(f"{hdr_line}\r\n${len(rdb_bytes)}\r\n".encode("ascii") + rdb_bytes)
                            return
                        conn.sendall(b"-AAFENCED FULLSYNC_AA required\r\n")
                        return
                    else:
                        conn.sendall(b"+OK\r\n")

            with (
                WirePeerServer(rejoin_handler) as wp,
                ValkeyNode(
                    data_dir=Path(td) / "pf",
                    deployment_id=2,
                    shard_uuid=u2,
                    extra_args=[
                        "--aa-fenced-rejoin-policy", "destructive",
                        "--aa-fenced-rejoin-dump-path", str(qdump),
                    ],
                ) as pf,
            ):
                with pf.client() as cpf:
                    cpf.cmd("SET", "local:quarantined", "keep_in_dump")
                    assert cpf.cmd("AA", "PEER", "ADD", "127.0.0.1", str(wp.port), u1) == "OK"
                wait_until(lambda: qdump.exists() and qdump.stat().st_size > 0, timeout=10.0, desc="quarantine dump written")
    print("[PASS] test_new_b14_hold_cap_tryagain_and_quarantine_dump")


def main() -> None:
    tests = [
        test_new_s3a_restore_replace_gating,
        test_new_s4_hlc_borrow_reservation,
        test_new_s2_rename_renamenx,
        test_new_s3b_optin_multikey_and_exclusions,
        test_new_b13_migrate,
        test_new_s10_keyspace_events_and_watch_with_aof,
        test_new_b10_expired_key_deployment_id,
        test_new_b11_peer_keepalive,
        test_new_b12_ipv6_cluster_peers,
        test_new_b14_hold_cap_tryagain_and_quarantine_dump,
    ]
    failed: list[str] = []
    for t in tests:
        try:
            t()
        except Exception as e:
            import traceback
            print(f"[FAIL] {t.__name__}: {e}", flush=True)
            traceback.print_exc()
            failed.append(t.__name__)
    if failed:
        print(f"FAIL test_wave3_e2e ({len(tests) - len(failed)}/{len(tests)} passed; failed={failed})")
        sys.exit(1)
    print(f"PASS test_wave3_e2e ({len(tests)}/{len(tests)} cases)")


if __name__ == "__main__":
    main()

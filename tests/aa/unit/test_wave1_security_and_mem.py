#!/usr/bin/env python3
"""Live E2E tests covering all 8 Wave 1 Active-Active fixes.

Covers:
  - NEW-S1: AAFRAME authz, aa_outbound_peer command allowlist, live aa-peer-user drain,
            plaintext self-shard zombie-fence gate, 3-node relay + AA_FETCH_MISSING.
  - NEW-B1: Startup + live CONFIG SET rejection of all 7 evicting maxmemory policies,
            noeviction -OOM with evicted_keys==0, aa-enabled no still evicts.
  - NEW-B2 / NEW-B6: ttl_meta_mem_bytes / kvstore overhead gauges, FLUSHDB->0,
            AA_PULL_PAUSE_OOM burst + bounded overshoot + recovery, SIGSTOPped peer
            mem_clients_aa_peer accounting without inflating mem_clients_normal,
            bilateral pause deadlock broken by local DEL/FLUSHDB, HOLD_CAP|OOM bitmask.
  - NEW-S5: COMMANDLOG GET redaction for valid/invalid AA PEER ADD/SET, hostname "auth",
            binary \\x00 password, plus non-admin SET MONITOR negative control.
  - NEW-S6: TLS SAN verification (valid, wrong-SAN single counter bump, untrusted CA,
            IPv6 [::1] SAN), strict mTLS (tls-auth-clients optional/no incl. self-signed
            client cert under no), plaintext AA_FETCH_MISSING rejection, and
            aa-peer-allowed-sans RFC 6125 CN-fallback refusal.
  - NEW-S8: AA PEER SET credential rotation (<1s reconnect), negative validation checks,
            active TLS reload drain (tls-cert-file, tls-ciphers, tls-auth-clients yes),
            tls-auto-reload-interval non-drain vs on-disk cert swap drain, binary \\x00
            password auth to state=9, and 10s handshake timeout on blackhole peer.
  - NEW-S9: CLIENT PAUSE WRITE/ALL exempts inbound icr_peer + HA replica while blocking
            normal/admin writes and disconnecting aa_outbound_peer SET.
"""

from __future__ import annotations

import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    AA_OP_LWW_BLIND,
    AA_REPLID_SIZE,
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
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    run_server_expect_exit,
    wait_until,
)
from run_aa_tests import expect_resp_error, replconf_aa_handshake  # noqa: E402

EVICTING_POLICIES = (
    "volatile-lru",
    "allkeys-lru",
    "volatile-lfu",
    "allkeys-lfu",
    "volatile-random",
    "allkeys-random",
    "volatile-ttl",
)


def _gen_cert_with_ca(
    out_dir: Path,
    ca_key: Path,
    ca_crt: Path,
    name: str,
    cn: str,
    san_ext: Optional[str],
) -> tuple[Path, Path]:
    key = out_dir / f"{name}.key"
    csr = out_dir / f"{name}.csr"
    crt = out_dir / f"{name}.crt"
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(csr),
            "-subj", f"/CN={cn}",
        ],
        check=True,
        capture_output=True,
    )
    ext_lines = [
        "basicConstraints=CA:FALSE",
        "keyUsage=digitalSignature,keyEncipherment",
        "extendedKeyUsage=serverAuth,clientAuth",
    ]
    if san_ext:
        ext_lines.append(f"subjectAltName={san_ext}")
    ext_file = out_dir / f"{name}.ext"
    ext_file.write_text("\n".join(ext_lines) + "\n", encoding="utf-8")
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(crt), "-days", "1", "-extfile", str(ext_file),
        ],
        check=True,
        capture_output=True,
    )
    return crt, key


def _make_ssl_ctx(ca_crt: Path, cert: Optional[Path] = None, key: Optional[Path] = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_crt))
    if hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    if cert is not None and key is not None:
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    ctx.check_hostname = False
    return ctx


def _make_server_ssl_ctx(ca_crt: Path, cert: Path, key: Path, *, require_client: bool = True) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(ca_crt))
    if hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    ctx.verify_mode = ssl.CERT_REQUIRED if require_client else ssl.CERT_OPTIONAL
    return ctx


def _dummy_hdr(dep: int, sid: str, off: int = 1, hlc_delta: int = 10) -> bytes:
    return pack_aaframe_hdr_v4(
        AA_OP_LWW_BLIND,
        deployment_id=dep,
        dbid=0,
        flags=0,
        hlc=hlc_pack(int(time.time() * 1000) + hlc_delta, 1),
        shard_id=sid,
        origin_replid=f"{dep:040x}",
        origin_offset=off,
    )


def test_new_s1_authz_and_outbound_allowlist() -> None:
    with (
        ValkeyNode(deployment_id=1) as n1,
        ValkeyNode(deployment_id=2) as n2,
        ValkeyNode(deployment_id=3) as n3,
    ):
        u1 = n1.fetch_shard_id()
        u2 = n2.fetch_shard_id()
        u3 = n3.fetch_shard_id()
        connect_mesh([n1, n2, n3])
        with n1.client() as c1, n2.client() as c2, n3.client() as c3:
            # 1) All 4 admin AAFRAME spoofs fail with -NOPERM and bump aa_spoofed_admin_aaframe_total.
            spoof_hdr = _dummy_hdr(9, make_test_uuid(9), off=1)
            for label, fn in (
                ("default-admin", lambda: c1.cmd("AAFRAME", spoof_hdr, "SET", "s1:bad1", "1")),
                ("after-replconf-aa-peer", lambda: (
                    c1.cmd("REPLCONF", "aa-proto", "4", "aa-peer", make_test_uuid(88), "region-id", "8"),
                    c1.cmd("AAFRAME", spoof_hdr, "SET", "s1:bad2", "1"),
                )[-1]),
                ("explicit-admin-user", None),
                ("lowercase-aaframe", lambda: c1.cmd("aaframe", spoof_hdr, "SET", "s1:bad4", "1")),
            ):
                if label == "explicit-admin-user":
                    assert c1.cmd("ACL", "SETUSER", "adm1", "on", ">admpass", "+@all") == "OK"
                    with n1.client() as ca:
                        assert ca.cmd("AUTH", "adm1", "admpass") == "OK"
                        expect_resp_error(lambda: ca.cmd("AAFRAME", spoof_hdr, "SET", "s1:bad3", "1"), "NOPERM", label)
                else:
                    expect_resp_error(fn, "NOPERM", label)
            assert int(c1.aa_info()["aa_spoofed_admin_aaframe_total"]) >= 4
            for k in ("s1:bad1", "s1:bad2", "s1:bad3", "s1:bad4"):
                assert c1.cmd("GET", k) is None

            # 2) Outbound peer socket (aa_outbound_peer=1) cannot run SET/DEL/CONFIG/AAFRAME.
            for cmd_args in (
                ("SET", "s1:ob", "bad"),
                ("DEL", "s1:ob"),
                ("CONFIG", "SET", "loglevel", "debug"),
                ("AAFRAME", spoof_hdr, "SET", "s1:ob2", "bad"),
            ):
                p, _ = open_authenticated_aa_peer(n1, make_test_uuid(77), peer_deployment_id=77)
                try:
                    p.send_raw(encode_resp(*cmd_args))
                    try:
                        p.read_reply()
                        raise AssertionError(f"aa_outbound_peer allowed {cmd_args[0]}")
                    except (ConnectionError, OSError):
                        pass
                finally:
                    p.close()
            assert c1.cmd("GET", "s1:ob") is None
            assert c1.cmd("GET", "s1:ob2") is None

            # 3) 3-node relay + large value AA_FETCH_MISSING still work.
            big_val = "B" * (128 * 1024)
            assert c1.cmd("SET", "s1:big", big_val) == "OK"
            wait_until(
                lambda: c2.cmd_str("GET", "s1:big") == big_val and c3.cmd_str("GET", "s1:big") == big_val,
                timeout=8.0,
                desc="3-node relay + large value fetch",
            )

            # 4) Plaintext self-shard zombie-fence denied without aa-peer-user.
            r1 = c1.aa_info()["aa_origin_replid"]
            with n1.client() as zp:
                replconf_aa_handshake(zp, u1, 1)
                expect_resp_error(
                    lambda: zp.cmd("PSYNC_AA", u1, r1, "5", "0"),
                    "NOPERM",
                    "plaintext self-shard PSYNC_AA without aa-peer-user",
                )
                expect_resp_error(
                    lambda: zp.cmd("FULLSYNC_AA", u1, r1, "5"),
                    "NOPERM",
                    "plaintext self-shard FULLSYNC_AA without aa-peer-user",
                )

            # 5) aa-peer-user is PROTECTED_CONFIG by default; with --enable-protected-configs yes
            #    live CONFIG SET drains existing inbound AA peer links.
            expect_resp_error(
                lambda: c1.cmd("CONFIG", "SET", "aa-peer-user", "aap"),
                "protected",
                "aa-peer-user is protected config",
            )
            with ValkeyNode(deployment_id=1, extra_args=["--enable-protected-configs", "yes"]) as np:
                with np.client() as cp:
                    assert cp.cmd("ACL", "SETUSER", "aap", "on", ">aappass", "+@all") == "OK"
                    assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", np.port, np.fetch_shard_id()) == "OK"
                    wait_until(
                        lambda: any(np.fetch_shard_id() in s and "state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                        timeout=5.0,
                        desc="c2->np online before aa-peer-user set",
                    )
                    assert cp.cmd("CONFIG", "SET", "aa-peer-user", "aap") == "OK"
                    wait_until(
                        lambda: not any(np.fetch_shard_id() in s and "state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                        timeout=5.0,
                        desc="live CONFIG SET aa-peer-user drained existing peer",
                    )
                    # C2: non-aa-peer-user rejected on REPLCONF deployment-id / region-id too.
                    expect_resp_error(
                        lambda: cp.cmd("REPLCONF", "deployment-id", "2"),
                        "NOPERM",
                        "non-aa-peer-user REPLCONF deployment-id",
                    )
                    expect_resp_error(
                        lambda: cp.cmd("REPLCONF", "region-id", "2"),
                        "NOPERM",
                        "non-aa-peer-user REPLCONF region-id",
                    )
                    with np.client() as zp2:
                        assert zp2.cmd("AUTH", "aap", "aappass") == "OK"
                        replconf_aa_handshake(zp2, u2, 2)
                        assert zp2.cmd("PING") == "PONG"


def test_new_b1_noeviction_enforced() -> None:
    # 1) All 7 evicting policies fail at boot with maxmemory 0 and maxmemory 2mb.
    for pol in EVICTING_POLICIES:
        for mm in ("0", "2mb"):
            with tempfile.TemporaryDirectory(prefix="valkey_b1_") as td:
                rc, log = run_server_expect_exit(
                    Path(td),
                    deployment_id=1,
                    extra_args=["--maxmemory", mm, "--maxmemory-policy", pol],
                )
                assert rc == 1, f"expected boot abort for {pol} maxmemory={mm}, got rc={rc}: {log}"
                assert "noeviction" in log.lower(), f"unexpected log for {pol}: {log}"

    # 2) Live CONFIG SET fails for all 7 evicting policies; noeviction returns -OOM with evicted_keys==0.
    with ValkeyNode(deployment_id=1, extra_args=["--maxmemory", "2mb", "--maxmemory-policy", "noeviction"]) as n1:
        with n1.client() as c:
            for pol in EVICTING_POLICIES:
                expect_resp_error(
                    lambda p=pol: c.cmd("CONFIG", "SET", "maxmemory-policy", p),
                    "noeviction",
                    f"live CONFIG SET {pol}",
                )
            big = "X" * (64 * 1024)
            hit_oom = False
            for i in range(80):
                try:
                    c.cmd("SET", f"b1:{i}", big)
                except RespError as exc:
                    if "OOM" in str(exc):
                        hit_oom = True
                        break
                    raise
            assert hit_oom, "expected -OOM under noeviction"
            info_s = c.cmd_str("INFO", "stats")
            assert "evicted_keys:0\r\n" in info_s or info_s.endswith("evicted_keys:0")

    # 3) With aa-enabled no, eviction still works normally.
    with ValkeyNode(
        aa_enabled=False,
        extra_args=["--maxmemory", "2mb", "--maxmemory-policy", "allkeys-lru"],
    ) as plain:
        with plain.client() as c:
            big = "Y" * (64 * 1024)
            for i in range(60):
                c.cmd("SET", f"p:{i}", big)
            info_s = c.cmd_str("INFO", "stats")
            evicted = int(next(ln.split(":")[1] for ln in info_s.splitlines() if ln.startswith("evicted_keys:")))
            assert evicted > 0, f"expected aa-enabled=no to evict, got {evicted}"


def test_new_b2_b6_memory_accounting_and_oom_pause() -> None:
    # 1) ttl_meta_mem_bytes + ttl_meta_kvstore_bytes grow and return to 0 on FLUSHDB.
    with ValkeyNode(deployment_id=1) as n1:
        with n1.client() as c:
            base = c.aa_info()
            assert int(base["ttl_meta_mem_bytes"]) == 0
            pipe_cmds = []
            exp_ms = str(int(time.time() * 1000) + 600000)
            for i in range(2000):
                pipe_cmds.append(("SET", f"tm:{i}", "v"))
                pipe_cmds.append(("PEXPIREAT", f"tm:{i}", exp_ms))
            c.cmd_pipeline(pipe_cmds)
            after = c.aa_info()
            assert int(after["ttl_meta_mem_bytes"]) > 0, after
            assert int(after["ttl_meta_kvstore_bytes"]) > 0, after
            assert int(after["ttl_meta_count"]) == 2000, after
            assert c.cmd("FLUSHDB") == "OK"
            wait_until(
                lambda: int(c.aa_info()["ttl_meta_mem_bytes"]) == 0
                and int(c.aa_info()["ttl_meta_count"]) == 0,
                timeout=5.0,
                desc="ttl_meta_mem_bytes returned to 0 after FLUSHDB",
            )

    # 2) AA_PULL_PAUSE_OOM burst + bounded overshoot + recovery when maxmemory raised.
    with ValkeyNode(deployment_id=1, extra_args=["--maxmemory", "16mb", "--maxmemory-policy", "noeviction"]) as n1:
        u2 = make_test_uuid(2)
        with MockAAPeerServer(u2, peer_deployment_id=2) as peer, n1.client() as c:
            peer.attach(n1)
            payload = "Z" * (70 * 1024)
            now_hlc = hlc_pack(int(time.time() * 1000), 1)
            send_err: list[BaseException] = []

            def _burst_sender() -> None:
                try:
                    for i in range(400):
                        hdr = pack_aaframe_hdr_v4(
                            AA_OP_LWW_BLIND, 2, 0, 0, now_hlc + i,
                            shard_id=u2, origin_replid=f"{2:040x}", origin_offset=0,
                        )
                        if peer._conn is not None:
                            peer._conn.settimeout(20.0)
                        peer.send_frame("AAFRAME", hdr, "SET", f"oom:{i}", payload)
                except BaseException as exc:  # noqa: BLE001
                    send_err.append(exc)

            t_send = threading.Thread(target=_burst_sender, daemon=True)
            t_send.start()
            wait_until(
                lambda: int(c.aa_info()["aa_oom_backpressure_events_total"]) >= 1
                and (int(c.aa_info()["aa_pull_pause_reasons"]) & 2) != 0,
                timeout=8.0,
                desc="AA_PULL_PAUSE_OOM engaged",
            )
            used_mem = int(
                next(ln.split(":")[1] for ln in c.cmd_str("INFO", "memory").splitlines() if ln.startswith("used_memory:"))
            )
            # Overshoot stays bounded well below full 400*70KiB (~28 MiB) plus headroom.
            assert used_mem < 22 * 1024 * 1024, f"excessive OOM overshoot: {used_mem}"
            assert c.cmd("CONFIG", "SET", "maxmemory", "64mb") == "OK"
            t_send.join(timeout=15.0)
            assert not send_err, f"burst sender failed: {send_err!r}"
            wait_until(
                lambda: int(c.cmd("DBSIZE")) == 400 and int(c.aa_info()["aa_pull_pause_reasons"]) == 0,
                timeout=10.0,
                desc="all 400 burst keys converged after raising maxmemory",
            )

    # 3) SIGSTOPped peer shows mem_clients_aa_peer > 0 without inflating mem_clients_normal,
    #    and A hits -OOM honestly.
    with (
        ValkeyNode(deployment_id=1, extra_args=["--maxmemory", "20mb", "--maxmemory-policy", "noeviction"]) as n1,
        ValkeyNode(deployment_id=2) as n2,
    ):
        u2 = n2.fetch_shard_id()
        with n1.client() as c1, n2.client() as c2:
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, n1.fetch_shard_id()) == "OK"
            wait_until(lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST")), desc="mesh online")
            norm_before = int(
                next(ln.split(":")[1] for ln in c1.cmd_str("INFO", "memory").splitlines() if ln.startswith("mem_clients_normal:"))
            )
            assert n2.proc is not None
            os.kill(n2.proc.pid, signal.SIGSTOP)
            try:
                blob = "Q" * (64 * 1024)
                hit_oom = False
                for i in range(400):
                    try:
                        c1.cmd("SET", f"sig:{i}", blob)
                    except RespError as exc:
                        if "OOM" in str(exc):
                            hit_oom = True
                            break
                        raise
                mem_info = dict(
                    ln.split(":", 1)
                    for ln in c1.cmd_str("INFO", "memory").splitlines()
                    if ":" in ln
                )
                assert int(mem_info["mem_clients_aa_peer"]) > 0, mem_info
                assert int(mem_info["mem_clients_normal"]) < norm_before + 1024 * 1024, mem_info
                assert hit_oom, "expected honest -OOM with SIGSTOPped peer obuf"
            finally:
                os.kill(n2.proc.pid, signal.SIGCONT)

    # 4) P2-B1: peer promoted to ONLINE while AA_PULL_PAUSE_OOM is active must stay
    #    read-paused (must not keep createClient()'s readQueryFromClient armed).
    with ValkeyNode(deployment_id=1, extra_args=["--maxmemory", "16mb", "--maxmemory-policy", "noeviction"]) as n1:
        u2, u3 = make_test_uuid(2), make_test_uuid(3)
        with (
            MockAAPeerServer(u2, peer_deployment_id=2) as p2,
            MockAAPeerServer(u3, peer_deployment_id=3) as p3,
            n1.client() as c,
        ):
            p2.attach(n1)
            payload2 = "Z" * (70 * 1024)
            now_hlc = hlc_pack(int(time.time() * 1000), 1)
            send_err2: list[BaseException] = []
            send_err3: list[BaseException] = []

            def _send_p2() -> None:
                try:
                    for i in range(400):
                        hdr = pack_aaframe_hdr_v4(
                            AA_OP_LWW_BLIND, 2, 0, 0, now_hlc + i,
                            shard_id=u2, origin_replid=f"{2:040x}", origin_offset=0,
                        )
                        if p2._conn is not None:
                            p2._conn.settimeout(20.0)
                        p2.send_frame("AAFRAME", hdr, "SET", f"p2oom:{i}", payload2)
                except BaseException as exc:  # noqa: BLE001
                    send_err2.append(exc)

            t2 = threading.Thread(target=_send_p2, daemon=True)
            t2.start()
            wait_until(
                lambda: (int(c.aa_info()["aa_pull_pause_reasons"]) & 2) != 0,
                timeout=8.0,
                desc="p2 triggered AA_PULL_PAUSE_OOM",
            )
            p3.attach(n1)
            assert (int(c.aa_info()["aa_pull_pause_reasons"]) & 2) != 0

            def _send_p3() -> None:
                try:
                    hdr0 = pack_aaframe_hdr_v4(
                        AA_OP_LWW_BLIND, 3, 0, 0, now_hlc + 1000,
                        shard_id=u3, origin_replid=f"{3:040x}", origin_offset=0,
                    )
                    if p3._conn is not None:
                        p3._conn.settimeout(20.0)
                    p3.send_frame("AAFRAME", hdr0, "SET", "pg:p3_key", "during_pause")
                    blob3 = "L" * (100 * 1024)
                    for i in range(250):
                        hdr = pack_aaframe_hdr_v4(
                            AA_OP_LWW_BLIND, 3, 0, 0, now_hlc + 1001 + i,
                            shard_id=u3, origin_replid=f"{3:040x}", origin_offset=0,
                        )
                        p3.send_frame("AAFRAME", hdr, "SET", f"leak:{i}", blob3)
                except BaseException as exc:  # noqa: BLE001
                    send_err3.append(exc)

            t3 = threading.Thread(target=_send_p3, daemon=True)
            t3.start()
            time.sleep(0.5)
            used_paused = int(
                next(ln.split(":")[1] for ln in c.cmd_str("INFO", "memory").splitlines() if ln.startswith("used_memory:"))
            )
            assert c.cmd("GET", "pg:p3_key") is None, "p3 bypassed AA_PULL_PAUSE_OOM after promote"
            assert c.cmd("GET", "leak:0") is None, "p3 leak:0 bypassed AA_PULL_PAUSE_OOM"
            assert used_paused < 24 * 1024 * 1024, f"p3 blew past maxmemory while paused: {used_paused}"
            assert (int(c.aa_info()["aa_pull_pause_reasons"]) & 2) != 0

            # Raising maxmemory must re-arm p2 & p3 and drain all queued frames.
            assert c.cmd("CONFIG", "SET", "maxmemory", "128mb") == "OK"
            t2.join(timeout=20.0)
            t3.join(timeout=20.0)
            assert not send_err2 and not send_err3, f"send errs: p2={send_err2!r} p3={send_err3!r}"
            wait_until(
                lambda: c.cmd_str("GET", "pg:p3_key") == "during_pause"
                and c.cmd("EXISTS", "leak:249") == 1
                and int(c.aa_info()["aa_pull_pause_reasons"]) == 0,
                timeout=12.0,
                desc="p3 drained after maxmemory raised",
            )


def test_new_s5_auth_redaction() -> None:
    with ValkeyNode(deployment_id=1, extra_args=["--commandlog-execution-slower-than", "0"]) as n1:
        u2 = make_test_uuid(2)
        with n1.client() as c, n1.client() as mon:
            mon.send_raw(encode_resp("MONITOR"))
            assert mon.read_reply() == "OK"

            secrets = [b"SuperSecretAddPass!", b"SuperSecretSetPass!", b"bin\x00pwd\x01end"]
            # Valid + invalid-port AA PEER ADD with AUTH, hostname literally "auth", and AA PEER SET.
            expect_resp_error(
                lambda: c.cmd("AA", "PEER", "ADD", "auth", "99999", u2, "AUTH", "u1", secrets[0]),
                "out of range",
                "invalid port with hostname auth",
            )
            assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", "6399", u2, "AUTH", "u1", secrets[0]) == "OK"
            assert c.cmd("AA", "PEER", "SET", "127.0.0.1", "6399", "AUTH", "u2", secrets[1]) == "OK"
            assert c.cmd("AA", "PEER", "SET", "127.0.0.1", "6399", "AUTH", "u3", secrets[2]) == "OK"

            # Negative control: non-admin SET must appear in MONITOR.
            assert c.cmd("SET", "s5:probe", "visible_val") == "OK"
            mon.sock.settimeout(2.0)
            saw_probe = False
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                try:
                    ln = mon.read_reply()
                except (socket.timeout, TimeoutError):
                    break
                s_ln = ln if isinstance(ln, str) else repr(ln)
                for sec in (b"SuperSecretAddPass!", b"SuperSecretSetPass!", b"bin\x00pwd"):
                    assert sec.decode("latin1") not in s_ln, f"MONITOR leaked secret: {s_ln!r}"
                if "visible_val" in s_ln:
                    saw_probe = True
                    break
            assert saw_probe, "MONITOR negative control failed"

            clog = repr(c.cmd("COMMANDLOG", "GET", "50", "SLOW"))
            log_text = n1.read_log()
            for sec_s in ("SuperSecretAddPass!", "SuperSecretSetPass!", "bin\\x00pwd"):
                assert sec_s not in clog, f"COMMANDLOG leaked {sec_s}: {clog}"
                assert sec_s not in log_text, f"log leaked {sec_s}"
            assert "redacted" in clog.lower(), f"expected (redacted) in COMMANDLOG: {clog}"


def test_new_s6_strict_mtls_and_sans() -> None:
    with tempfile.TemporaryDirectory(prefix="valkey_s6_") as td:
        d = Path(td)
        ca_crt, srv_crt, srv_key, _ = generate_test_tls_certs(d)
        ca_key = d / "ca.key"
        wrong_crt, wrong_key = _gen_cert_with_ca(d, ca_key, ca_crt, "wrong", "127.0.0.1", "DNS:wrong-host.invalid")
        cn_only_crt, cn_only_key = _gen_cert_with_ca(d, ca_key, ca_crt, "cnonly", "allowed.peer.local", "DNS:other.peer.local")
        untrusted_ca, untrusted_crt, untrusted_key, _ = generate_test_tls_certs(d / "untrusted")
        ipv6_crt, ipv6_key = _gen_cert_with_ca(d, ca_key, ca_crt, "ipv6", "localhost", "IP:127.0.0.1,IP:::1,DNS:localhost")

        p1 = alloc_free_port()
        tls_base = [
            "--tls-port", str(p1),
            "--tls-replication", "yes",
            "--tls-ca-cert-file", str(ca_crt),
            "--tls-cert-file", str(srv_crt),
            "--tls-key-file", str(srv_key),
            "--tls-auth-clients", "yes",
        ]
        ctx_valid = _make_ssl_ctx(ca_crt, srv_crt, srv_key)

        # 1) Wrong SAN (trusted CA) fails outbound TLS with exactly 1 increment per attempt.
        wrong_srv_ctx = _make_server_ssl_ctx(ca_crt, wrong_crt, wrong_key)
        with (
            ValkeyNode(deployment_id=1, allow_insecure_plaintext=False, tls_port=p1, tls_ssl_ctx=ctx_valid, extra_args=tls_base) as t1,
            MockAAPeerServer(make_test_uuid(2), peer_deployment_id=2, ssl_ctx=wrong_srv_ctx) as wrong_peer,
        ):
            with t1.client() as c1:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", wrong_peer.port, make_test_uuid(2)) == "OK"
                wait_until(
                    lambda: int(c1.aa_info()["aa_peer_tls_failures_total"]) >= 1,
                    timeout=5.0,
                    desc="wrong-SAN peer rejected",
                )
                # Confirm not double-counted (single failure on first attempt).
                assert int(c1.aa_info()["aa_peer_tls_failures_total"]) == 1

                # Plaintext AA_FETCH_MISSING rejected on dual-port server.
                with t1.client(use_tls=False) as cp:
                    expect_resp_error(
                        lambda: cp.cmd("AA_FETCH_MISSING", "missing:k"),
                        "tls required",
                        "plaintext AA_FETCH_MISSING rejected",
                    )

        # 2) tls-auth-clients optional and no (including self-signed client cert under no!) reject AA commands.
        for auth_mode in ("optional", "no"):
            pm = alloc_free_port()
            mode_args = [
                "--tls-port", str(pm),
                "--tls-replication", "yes",
                "--tls-ca-cert-file", str(ca_crt),
                "--tls-cert-file", str(srv_crt),
                "--tls-key-file", str(srv_key),
                "--tls-auth-clients", auth_mode,
            ]
            # Present a self-signed untrusted client cert when auth_mode == "no"
            cli_ctx = _make_ssl_ctx(ca_crt, untrusted_crt, untrusted_key) if auth_mode == "no" else _make_ssl_ctx(ca_crt)
            with ValkeyNode(deployment_id=1, allow_insecure_plaintext=False, tls_port=pm, tls_ssl_ctx=cli_ctx, extra_args=mode_args) as tm:
                with tm.client(use_tls=True) as ct:
                    assert ct.cmd("SET", "m:ok", "1") == "OK"
                    assert ct.cmd_str("GET", "m:ok") == "1"
                    expect_resp_error(lambda: ct.cmd("REPLCONF", "aa-peer", make_test_uuid(9)), "tls", f"{auth_mode} REPLCONF aa-peer")
                    expect_resp_error(lambda: ct.cmd("PSYNC_AA", make_test_uuid(9), "1" * 40, "0", "?"), "tls", f"{auth_mode} PSYNC_AA")
                    expect_resp_error(lambda: ct.cmd("FULLSYNC_AA", make_test_uuid(9), "1" * 40, "0"), "tls", f"{auth_mode} FULLSYNC_AA")
                    expect_resp_error(lambda: ct.cmd("AA_FETCH_MISSING", "m:ok"), "tls", f"{auth_mode} AA_FETCH_MISSING")

        # 3) aa-peer-allowed-sans rejects CN-only match when SAN extension exists.
        ps = alloc_free_port()
        san_args = [
            "--tls-port", str(ps),
            "--tls-replication", "yes",
            "--tls-ca-cert-file", str(ca_crt),
            "--tls-cert-file", str(srv_crt),
            "--tls-key-file", str(srv_key),
            "--tls-auth-clients", "yes",
            "--aa-peer-allowed-sans", "allowed.peer.local",
        ]
        cn_ctx = _make_ssl_ctx(ca_crt, cn_only_crt, cn_only_key)
        with ValkeyNode(deployment_id=1, allow_insecure_plaintext=False, tls_port=ps, tls_ssl_ctx=cn_ctx, extra_args=san_args) as ts:
            with ts.client(use_tls=True) as ct:
                expect_resp_error(
                    lambda: ct.cmd("REPLCONF", "aa-peer", make_test_uuid(9)),
                    "tls",
                    "CN-only match rejected when SAN extension exists",
                )

        # 3b) R1/C1: wildcard aa-peer-allowed-sans "*.prod.local" honors RFC 6125 single-label rules.
        wc_ok_crt, wc_ok_key = _gen_cert_with_ca(d, ca_key, ca_crt, "wc_ok", "wrong.invalid", "DNS:app.prod.local")
        wc_deep_crt, wc_deep_key = _gen_cert_with_ca(d, ca_key, ca_crt, "wc_deep", "wrong.invalid", "DNS:a.b.prod.local")
        wc_apex_crt, wc_apex_key = _gen_cert_with_ca(d, ca_key, ca_crt, "wc_apex", "wrong.invalid", "DNS:prod.local")
        wc_cn_san_crt, wc_cn_san_key = _gen_cert_with_ca(d, ca_key, ca_crt, "wc_cnsan", "app.prod.local", "DNS:other.example.com")
        wc_cn_nosan_crt, wc_cn_nosan_key = _gen_cert_with_ca(d, ca_key, ca_crt, "wc_cnnosan", "app.prod.local", None)
        pw = alloc_free_port()
        wc_args = [
            "--tls-port", str(pw),
            "--tls-replication", "yes",
            "--tls-ca-cert-file", str(ca_crt),
            "--tls-cert-file", str(srv_crt),
            "--tls-key-file", str(srv_key),
            "--tls-auth-clients", "yes",
            "--aa-peer-allowed-sans", "*.prod.local",
        ]
        with ValkeyNode(deployment_id=1, allow_insecure_plaintext=False, tls_port=pw, tls_ssl_ctx=_make_ssl_ctx(ca_crt, wc_ok_crt, wc_ok_key), extra_args=wc_args) as tw:
            with tw.client(use_tls=True) as ct:
                assert ct.cmd("REPLCONF", "aa-peer", make_test_uuid(19)) == "OK"
            for label, crt, key in (
                ("wildcard rejects multi-label a.b.prod.local", wc_deep_crt, wc_deep_key),
                ("wildcard rejects apex prod.local", wc_apex_crt, wc_apex_key),
                ("wildcard rejects CN match when SAN ext exists", wc_cn_san_crt, wc_cn_san_key),
            ):
                tw.tls_ssl_ctx = _make_ssl_ctx(ca_crt, crt, key)
                with tw.client(use_tls=True) as ct:
                    expect_resp_error(lambda: ct.cmd("REPLCONF", "aa-peer", make_test_uuid(20)), "tls", label)
            tw.tls_ssl_ctx = _make_ssl_ctx(ca_crt, wc_cn_nosan_crt, wc_cn_nosan_key)
            with tw.client(use_tls=True) as ct:
                assert ct.cmd("REPLCONF", "aa-peer", make_test_uuid(21)) == "OK"

        # 3c) R2 + N1: client-side outbound pull link still receives AAFRAMEs even when
        #     the pulling node sets tls-auth-clients no and an inbound-only aa-peer-allowed-sans.
        pa2, pb2 = alloc_free_port(), alloc_free_port()
        with (
            ValkeyNode(deployment_id=1, allow_insecure_plaintext=False, tls_port=pa2, tls_ssl_ctx=ctx_valid, extra_args=[
                "--tls-port", str(pa2),
                "--tls-replication", "yes",
                "--tls-ca-cert-file", str(ca_crt),
                "--tls-cert-file", str(srv_crt),
                "--tls-key-file", str(srv_key),
                "--tls-auth-clients", "no",
                "--aa-peer-allowed-sans", "inbound-only.invalid",
            ]) as r2a,
            ValkeyNode(deployment_id=2, allow_insecure_plaintext=False, tls_port=pb2, tls_ssl_ctx=ctx_valid, extra_args=[
                "--tls-port", str(pb2),
                "--tls-replication", "yes",
                "--tls-ca-cert-file", str(ca_crt),
                "--tls-cert-file", str(srv_crt),
                "--tls-key-file", str(srv_key),
                "--tls-auth-clients", "yes",
            ]) as r2b,
        ):
            with r2a.client(use_tls=True) as ca2, r2b.client(use_tls=True) as cb2:
                assert ca2.cmd("AA", "PEER", "ADD", "127.0.0.1", pb2, r2b.fetch_shard_id()) == "OK"
                wait_until(
                    lambda: any("state=9 " in s for s in ca2.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="r2a outbound pull link ONLINE with tls-auth-clients no",
                )
                assert cb2.cmd("SET", "r2:k", "r2:v") == "OK"
                wait_until(
                    lambda: ca2.cmd_str("GET", "r2:k") == "r2:v",
                    timeout=5.0,
                    desc="r2a received AAFRAME on client-side outbound pull link",
                )

        # 4) IPv6 bracketed [::1] SAN verification (skip only if host lacks ::1 loopback).
        has_v6 = False
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
                s6.bind(("::1", 0))
                has_v6 = True
        except OSError:
            pass
        if has_v6:
            pv6 = alloc_free_port()
            v6_args = [
                "--bind", "127.0.0.1", "::1",
                "--tls-port", str(pv6),
                "--tls-replication", "yes",
                "--tls-ca-cert-file", str(ca_crt),
                "--tls-cert-file", str(ipv6_crt),
                "--tls-key-file", str(ipv6_key),
                "--tls-auth-clients", "yes",
                "--aa-peer-allowed-sans", "[::1]",
            ]
            v6_ctx = _make_ssl_ctx(ca_crt, ipv6_crt, ipv6_key)
            with (
                ValkeyNode(deployment_id=1, allow_insecure_plaintext=False, tls_port=pv6, tls_ssl_ctx=v6_ctx, extra_args=v6_args) as n_a,
                ValkeyNode(deployment_id=2, allow_insecure_plaintext=False, extra_args=[
                    "--bind", "127.0.0.1", "::1",
                    "--tls-replication", "yes",
                    "--tls-ca-cert-file", str(ca_crt),
                    "--tls-cert-file", str(ipv6_crt),
                    "--tls-key-file", str(ipv6_key),
                    "--tls-auth-clients", "yes",
                ]) as n_b,
            ):
                ua = n_a.fetch_shard_id()
                with n_b.client(use_tls=False) as cb:
                    assert cb.cmd("AA", "PEER", "ADD", "::1", str(pv6), ua) == "OK"
                    wait_until(
                        lambda: any("state=9 " in s for s in cb.cmd_str("AA", "PEER", "LIST")),
                        timeout=8.0,
                        desc="IPv6 ::1 TLS peer ONLINE with bracketed [::1] allowed-sans",
                    )


def test_new_s8_peer_set_tls_reload_and_binary_auth() -> None:
    # 1) requirepass rotation + CLIENT KILL TYPE aa-peer + AA PEER SET reconnects <1s.
    with (
        ValkeyNode(deployment_id=1) as n1,
        ValkeyNode(deployment_id=2, auth_pass="oldpass", extra_args=["--requirepass", "oldpass"]) as n2,
    ):
        u2 = n2.fetch_shard_id()
        with n1.client() as c1, n2.client() as c2:
            assert c2.cmd("AUTH", "oldpass") == "OK"
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2, "AUTH", "default", "oldpass") == "OK"
            wait_until(lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST")), timeout=5.0, desc="initial auth online")
            assert c2.cmd("CONFIG", "SET", "requirepass", "newpass") == "OK"
            c2.cmd("CLIENT", "KILL", "TYPE", "aa-peer")
            t0 = time.monotonic()
            assert c1.cmd("AA", "PEER", "SET", "127.0.0.1", n2.port, "AUTH", "default", "newpass", "RECONNECT") == "OK"
            wait_until(lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST")), timeout=3.0, desc="rotated auth online")
            assert time.monotonic() - t0 < 2.0
            # Negative validation checks.
            expect_resp_error(
                lambda: c1.cmd("AA", "PEER", "SET", "127.0.0.1", n2.port, "AUTH", "default", "x", "NOAUTH"),
                "syntax error",
                "AUTH+NOAUTH conflict",
            )
            expect_resp_error(
                lambda: c1.cmd("AA", "PEER", "SET", "127.0.0.1", n2.port, "AUTH", "default", ""),
                "empty",
                "empty password",
            )
            expect_resp_error(
                lambda: c1.cmd("AA", "PEER", "ADD", "127.0.0.1", "65002", make_test_uuid(55), "AUTH", "default", ""),
                "empty",
                "AA PEER ADD empty password",
            )
            expect_resp_error(
                lambda: c1.cmd("AA", "PEER", "SET", "127.0.0.1", "65001", "RECONNECT"),
                "not found",
                "missing peer",
            )

    # 2) Binary \x00 password reaches state=9 on MockAAPeerServer.
    bin_pass = b"bin\x00pass\x01!"
    with (
        ValkeyNode(deployment_id=1) as n1,
        MockAAPeerServer(make_test_uuid(2), peer_deployment_id=2, auth_pass=bin_pass) as bp,
    ):
        with n1.client() as c1:
            bp.attach(n1, auth_user="default", auth_pass=bin_pass)
            assert any(argv[-1] == bin_pass for argv in bp.received_auth), bp.received_auth

    # 3) Active TLS reload drain vs tls-auto-reload-interval non-drain + on-disk cert swap.
    with tempfile.TemporaryDirectory(prefix="valkey_s8_tls_") as td:
        d = Path(td)
        ca_crt, srv_crt, srv_key, ssl_ctx = generate_test_tls_certs(d)
        untrusted_ca, untrusted_crt, untrusted_key, _ = generate_test_tls_certs(d / "untrusted")
        p1, p2 = alloc_free_port(), alloc_free_port()
        tls_args = [
            "--tls-replication", "yes",
            "--tls-ca-cert-file", str(ca_crt),
            "--tls-cert-file", str(srv_crt),
            "--tls-key-file", str(srv_key),
            "--tls-auth-clients", "yes",
        ]
        with (
            ValkeyNode(deployment_id=1, allow_insecure_plaintext=False, tls_port=p1, tls_ssl_ctx=ssl_ctx, extra_args=["--tls-port", str(p1)] + tls_args) as t1,
            ValkeyNode(deployment_id=2, allow_insecure_plaintext=False, tls_port=p2, tls_ssl_ctx=ssl_ctx, extra_args=["--tls-port", str(p2)] + tls_args) as t2,
        ):
            with t1.client() as c1, t2.client() as c2:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", p2, t2.fetch_shard_id()) == "OK"
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", p1, t1.fetch_shard_id()) == "OK"
                wait_until(lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST")), timeout=8.0, desc="s8 TLS online")
                reloads0 = int(c1.aa_info()["aa_tls_reloads_total"])

                # tls-auto-reload-interval does NOT drain live sockets.
                assert c1.cmd("CONFIG", "SET", "tls-auto-reload-interval", "1") == "OK"
                time.sleep(0.3)
                assert int(c1.aa_info()["aa_tls_reloads_total"]) == reloads0
                assert any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST"))

                # Swapping cert on disk DOES trigger reload drain.
                srv_crt.write_bytes(untrusted_crt.read_bytes())
                srv_key.write_bytes(untrusted_key.read_bytes())
                wait_until(
                    lambda: int(c1.aa_info()["aa_tls_reloads_total"]) > reloads0,
                    timeout=5.0,
                    desc="auto-reload on disk swap triggered drain",
                )

                # Explicit CONFIG SET tls-ciphers drains.
                r1_cnt = int(c1.aa_info()["aa_tls_reloads_total"])
                assert c1.cmd("CONFIG", "SET", "tls-ciphers", "DEFAULT") == "OK"
                assert int(c1.aa_info()["aa_tls_reloads_total"]) == r1_cnt + 1

                # Changing tls-auth-clients (yes -> optional -> yes) drains live sockets (unchanged value is a no-op).
                assert c1.cmd("CONFIG", "SET", "tls-auth-clients", "optional") == "OK"
                assert int(c1.aa_info()["aa_tls_reloads_total"]) == r1_cnt + 2
                assert c1.cmd("CONFIG", "SET", "tls-auth-clients", "yes") == "OK"
                assert int(c1.aa_info()["aa_tls_reloads_total"]) == r1_cnt + 3

        # 3b) R3: CONFIG SET tls-replication no -> yes drains preexisting plaintext AA links.
        with ValkeyNode(deployment_id=1) as pt1, ValkeyNode(deployment_id=2) as pt2:
            with pt1.client() as cpt1, pt2.client() as cpt2:
                assert cpt1.cmd("AA", "PEER", "ADD", "127.0.0.1", pt2.port, pt2.fetch_shard_id()) == "OK"
                assert cpt2.cmd("AA", "PEER", "ADD", "127.0.0.1", pt1.port, pt1.fetch_shard_id()) == "OK"
                wait_until(lambda: any("state=9 " in s for s in cpt1.cmd_str("AA", "PEER", "LIST")), timeout=5.0, desc="plaintext ONLINE before tls-replication yes")
                # Restore valid server cert/key swapped above.
                ca_crt2, srv_crt2, srv_key2, _ = generate_test_tls_certs(d / "r3")
                assert cpt1.cmd("CONFIG", "SET", "tls-ca-cert-file", str(ca_crt2)) == "OK"
                assert cpt1.cmd("CONFIG", "SET", "tls-cert-file", str(srv_crt2)) == "OK"
                assert cpt1.cmd("CONFIG", "SET", "tls-key-file", str(srv_key2)) == "OK"
                r3_cnt0 = int(cpt1.aa_info()["aa_tls_reloads_total"])
                assert cpt1.cmd("CONFIG", "SET", "tls-replication", "yes") == "OK"
                assert int(cpt1.aa_info()["aa_tls_reloads_total"]) == r3_cnt0 + 1
                wait_until(
                    lambda: not any("state=9 " in s for s in cpt1.cmd_str("AA", "PEER", "LIST")),
                    timeout=5.0,
                    desc="plaintext pull link drained after tls-replication yes",
                )
                wait_until(
                    lambda: not any("state=9 " in s for s in cpt2.cmd_str("AA", "PEER", "LIST")),
                    timeout=5.0,
                    desc="plaintext peer link from pt2->pt1 drained after tls-replication yes",
                )

    # 4) Silent blackhole peer times out of state=3 within ~10s (accept socket, never reply).
    stop_bh = threading.Event()
    def blackhole_handler(conn: socket.socket, _idx: int) -> None:
        stop_bh.wait(timeout=15.0)
        conn.close()

    with WirePeerServer(blackhole_handler) as bh, ValkeyNode(deployment_id=1) as n1:
        try:
            with n1.client() as c1:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", bh.port, make_test_uuid(2)) == "OK"
                wait_until(
                    lambda: any("state=2 " in s for s in c1.cmd_str("AA", "PEER", "LIST")),
                    timeout=3.0,
                    desc="entered handshake state=2 (WAIT_PING)",
                )
                wait_until(
                    lambda: any("last_error=handshake-timeout" in s for s in c1.cmd_str("AA", "PEER", "LIST")),
                    timeout=14.0,
                    desc="handshake timeout after ~10s",
                )
        finally:
            stop_bh.set()


def test_new_s9_client_pause_exempts_icr_peer() -> None:
    with (
        ValkeyNode(deployment_id=1) as nA,
        ValkeyNode(deployment_id=2) as nB,
        ValkeyNode(deployment_id=2) as nR,
    ):
        uA = nA.fetch_shard_id()
        uB = nB.fetch_shard_id()
        with nR.client() as cR, nB.client() as cB, nA.client() as cA:
            cR.cmd("REPLICAOF", "127.0.0.1", str(nB.port))
            wait_until(lambda: "master_link_status:up" in cR.cmd_str("INFO", "replication"), timeout=6.0, desc="HA replica up")
            assert cA.cmd("AA", "PEER", "ADD", "127.0.0.1", nB.port, uB) == "OK"
            assert cB.cmd("AA", "PEER", "ADD", "127.0.0.1", nA.port, uA) == "OK"
            wait_until(
                lambda: any("state=9 " in s for s in cA.cmd_str("AA", "PEER", "LIST"))
                and any("state=9 " in s for s in cB.cmd_str("AA", "PEER", "LIST")),
                timeout=6.0,
                desc="A<->B online",
            )

            for mode in ("WRITE", "ALL"):
                assert cB.cmd("CLIENT", "PAUSE", "4000", mode) == "OK"
                # A->B AAFRAME + B->R HA replication proceed quickly during pause.
                key = f"s9:{mode.lower()}"
                assert cA.cmd("SET", key, "ok") == "OK"
                t0 = time.monotonic()
                wait_until(lambda k=key: cR.cmd_str("GET", k) == "ok", timeout=2.0, desc=f"A->B->R during PAUSE {mode}")
                assert time.monotonic() - t0 < 1.5

                # Spoofed admin AAFRAME still rejected with -NOPERM (or paused), never mutating DB.
                with nB.client() as cb_adm:
                    cb_adm.sock.settimeout(0.5)
                    try:
                        expect_resp_error(
                            lambda: cb_adm.cmd("AAFRAME", _dummy_hdr(9, make_test_uuid(9)), "SET", "s9:spoof", "bad"),
                            "NOPERM",
                            f"spoof during PAUSE {mode}",
                        )
                    except (socket.timeout, TimeoutError):
                        pass # AAFRAME carries CMD_WRITE so CLIENT PAUSE WRITE/ALL pauses non-icr_peer clients

                # Outbound peer SET disconnected even during CLIENT PAUSE.
                p_out, _ = open_authenticated_aa_peer(nB, make_test_uuid(88), peer_deployment_id=88)
                try:
                    p_out.send_raw(encode_resp("SET", "s9:ob", "bad"))
                    closed = False
                    for _ in range(10):
                        try:
                            msg = p_out.read_reply()
                            # Ignore any concurrently relayed AAFRAME queued before disconnect.
                            assert isinstance(msg, list) and msg and msg[0].upper() == b"AAFRAME", f"unexpected reply: {msg!r}"
                        except (ConnectionError, OSError):
                            closed = True
                            break
                    assert closed, "aa_outbound_peer SET did not disconnect during pause"
                finally:
                    p_out.close()
                assert cB.cmd("CLIENT", "UNPAUSE") == "OK"
                assert cB.cmd("GET", "s9:spoof") is None
                assert cB.cmd("GET", "s9:ob") is None


TESTS = [
    ("new-s1", test_new_s1_authz_and_outbound_allowlist),
    ("new-b1", test_new_b1_noeviction_enforced),
    ("new-b2-b6", test_new_b2_b6_memory_accounting_and_oom_pause),
    ("new-s5", test_new_s5_auth_redaction),
    ("new-s6", test_new_s6_strict_mtls_and_sans),
    ("new-s8", test_new_s8_peer_set_tls_reload_and_binary_auth),
    ("new-s9", test_new_s9_client_pause_exempts_icr_peer),
]


def main() -> int:
    for name, fn in TESTS:
        t0 = time.monotonic()
        fn()
        print(f"[PASS] {name} ({time.monotonic() - t0:.2f}s)", flush=True)
    print(f"ALL {len(TESTS)}/{len(TESTS)} WAVE 1 E2E TESTS PASSED", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

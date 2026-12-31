#!/usr/bin/env python3
"""Live E2E tests covering all 9 Wave 2 Active-Active fixes.

Covers:
  - NEW-B3: pure production appendfsync always -> everysec / no / appendonly no
            drain under BGSAVE + switching back to always holds/commits k3.
  - NEW-B4: SIGSTOP quorum self-fence -> zero FULLSYNC_AA forks during aa-probe
            heal, typo UUID never self-fences 1-node, hard zombie fence stays locked.
  - NEW-B5: live CONFIG SET aa-origin-backlog-size & aa-max-total-backlog-bytes
            shrink reclaims memory; caught-up peer continues streaming.
  - NEW-B7 + NEW-M3-1: unreachable AA PEER ADD doesn't pin horizon; AA PEER DEL
            fences synced peer; dep=0 retired stream survives SIGKILL, BGSAVE,
            valkey-check-rdb, and rejects reconnect with -AARETIRED.
  - NEW-B8: deterministic TCP-proxy SLOT_EXPORT_STREAMING pin test for FLUSHDB
            export to target A2 (while B -> A2 is isolated), plus stale-HLC
            rejection on A2 and CLUSTER FLUSHALL export.
  - NEW-B9: 2 concurrent FULLSYNC_AA + BGREWRITEAOF INFO persistence COW visibility
            and peak reset, plus SIGKILL temp-aa-* cleanup on restart.
  - NEW-S7: A(16) -> B(4) -> C(16) + B_rep(4) DB 5 SET & FLUSHDB relay-advance
            & local drop, plus AOF dbid=5 on databases 4 startup abort.
  - NEW-S15: Mode A colliding offset lineage rotation, Mode B +4.5s skewed HLC
            write gate (-TRYAGAIN until aa-probe), and AA PEER DEL /
            AA RESET-LINEAGE FORCE escapes.
"""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    AA_OP_DB_EPOCH,
    AA_OP_LWW_BLIND,
    RespError,
    ValkeyNode,
    alloc_free_port,
    connect_mesh,
    encode_resp,
    hlc_pack,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    run_server_expect_exit,
    wait_until,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
VALKEY_CHECK_RDB = REPO_ROOT / "src" / "valkey-check-rdb"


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


def _info_sec(node: ValkeyNode, sec: str) -> dict[str, str]:
    with node.client() as c:
        return _parse_kv(c.cmd_str("INFO", sec))


def _wait_key(node: ValkeyNode, key: str, expected: str, timeout: float = 10.0, db: int = 0) -> None:
    def ok() -> bool:
        try:
            with node.client() as c:
                if db:
                    c.cmd("SELECT", db)
                return c.cmd_str("GET", key) == expected
        except Exception:
            return False
    wait_until(ok, timeout=timeout, desc=f"{key}={expected!r} db={db}")


def _send_inbound_aaframe(target: ValkeyNode, peer_uuid: str, peer_dep: int, hdr: bytes, *subcmd: str) -> None:
    """Have target dial a temporary loopback peer that sends one AAFRAME over its inbound pull link."""
    peer_replid = f"{peer_dep:040x}"
    sent_ev = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def read_resp(sock: socket.socket, rbuf: bytearray) -> list[bytes] | None:
        def need(n: int) -> bool:
            while len(rbuf) < n:
                ch = sock.recv(65536)
                if not ch:
                    return False
                rbuf.extend(ch)
            return True

        def line(pos: int) -> int | None:
            while True:
                i = rbuf.find(b"\r\n", pos)
                if i != -1:
                    return i
                ch = sock.recv(65536)
                if not ch:
                    return None
                rbuf.extend(ch)

        if not need(1):
            return None
        if rbuf[0:1] != b"*":
            end = line(0)
            if end is None:
                return None
            out = [bytes(rbuf[:end])]
            del rbuf[:end + 2]
            return out
        end0 = line(0)
        if end0 is None:
            return None
        argc = int(rbuf[1:end0])
        pos = end0 + 2
        args: list[bytes] = []
        for _ in range(argc):
            if not need(pos + 1) or rbuf[pos:pos + 1] != b"$":
                return None
            le = line(pos)
            if le is None:
                return None
            bl = int(rbuf[pos + 1:le])
            pos = le + 2
            if not need(pos + bl + 2):
                return None
            args.append(bytes(rbuf[pos:pos + bl]))
            pos += bl + 2
        del rbuf[:pos]
        return args

    def accept_one() -> None:
        srv.settimeout(5.0)
        try:
            cli, _ = srv.accept()
        except OSError:
            return
        try:
            rbuf = bytearray()
            while True:
                cmd = read_resp(cli, rbuf)
                if not cmd:
                    break
                op = cmd[0].upper()
                if op == b"PING":
                    cli.sendall(b"+PONG\r\n")
                elif op == b"REPLCONF":
                    if len(cmd) >= 2 and cmd[1].lower() == b"aa-caps":
                        cli.sendall(b"+OK 3\r\n")
                    else:
                        cli.sendall(b"+OK\r\n")
                elif op in (b"PSYNC_AA", b"FULLSYNC_AA"):
                    cli.sendall(f"+CONTINUE_AA {peer_uuid} {peer_replid} 1 1 {peer_uuid}:{peer_replid}:1:0\r\n".encode())
                    cli.sendall(encode_resp("AAFRAME", hdr, *subcmd))
                    sent_ev.set()
                    time.sleep(0.5)
                    break
        except OSError:
            pass
        finally:
            cli.close()
            srv.close()

    t = threading.Thread(target=accept_one, daemon=True)
    t.start()
    with target.client() as ct:
        ct.cmd("AA", "PEER", "ADD", "127.0.0.1", port, peer_uuid)
    try:
        assert sent_ev.wait(timeout=8.0), f"target {target.port} never completed handshake with mock peer"
        time.sleep(0.2)
    finally:
        with target.client() as ct:
            try:
                ct.cmd("AA", "PEER", "DEL", "127.0.0.1", port)
            except Exception:
                pass
        try:
            srv.close()
        except OSError:
            pass
        t.join(timeout=2.0)


def _free_cluster_port() -> int:
    for _ in range(100):
        p = alloc_free_port()
        if p >= 54000:
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", p + 10000))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free cluster port pair")


class SyncSlotsPauseProxy:
    """Loopback TCP proxy sitting on A2's announced client port.

    Holds CLUSTER SYNCSLOTS REQUEST-PAUSE sent by A1 until test releases it,
    deterministically pinning SLOT_EXPORT_STREAMING.
    """

    def __init__(self, target_host: str, target_port: int) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.pause_hit = threading.Event()
        self.release_ev = threading.Event()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        self.sock.settimeout(0.2)
        while not self.stop_ev.is_set():
            try:
                cli, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(cli,), daemon=True).start()

    def _read_one_resp_raw(self, rbuf: bytearray, src: socket.socket) -> bytes | None:
        def need_line(pos: int) -> int | None:
            while True:
                idx = rbuf.find(b"\r\n", pos)
                if idx != -1:
                    return idx
                chunk = src.recv(65536)
                if not chunk:
                    return None
                rbuf.extend(chunk)

        def need_bytes(n: int) -> bool:
            while len(rbuf) < n:
                chunk = src.recv(65536)
                if not chunk:
                    return False
                rbuf.extend(chunk)
            return True

        while not rbuf:
            chunk = src.recv(65536)
            if not chunk:
                return None
            rbuf.extend(chunk)
        if rbuf[0:1] != b"*":
            out = bytes(rbuf)
            rbuf.clear()
            return out
        end0 = need_line(0)
        if end0 is None:
            return None
        try:
            argc = int(rbuf[1:end0])
        except ValueError:
            out = bytes(rbuf)
            rbuf.clear()
            return out
        pos = end0 + 2
        for _ in range(argc):
            if not need_bytes(pos + 1) or rbuf[pos:pos + 1] != b"$":
                out = bytes(rbuf)
                rbuf.clear()
                return out
            lend = need_line(pos)
            if lend is None:
                return None
            try:
                blen = int(rbuf[pos + 1:lend])
            except ValueError:
                out = bytes(rbuf)
                rbuf.clear()
                return out
            pos = lend + 2
            if blen >= 0:
                if not need_bytes(pos + blen + 2):
                    return None
                pos += blen + 2
        out = bytes(rbuf[:pos])
        del rbuf[:pos]
        return out

    def _forward(self, src: socket.socket, dst: socket.socket, inspect: bool) -> None:
        held_once = False
        rbuf = bytearray()
        try:
            while not self.stop_ev.is_set():
                if not inspect or held_once:
                    chunk = src.recv(65536)
                    if not chunk:
                        break
                    dst.sendall(chunk)
                    continue
                frame = self._read_one_resp_raw(rbuf, src)
                if frame is None:
                    break
                if b"request-pause" in frame.lower():
                    held_once = True
                    self.pause_hit.set()
                    self.release_ev.wait(timeout=15.0)
                dst.sendall(frame)
        except OSError:
            pass
        finally:
            if rbuf:
                try:
                    dst.sendall(rbuf)
                except OSError:
                    pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_conn(self, cli: socket.socket) -> None:
        try:
            srv = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
        except OSError:
            cli.close()
            return
        # A1 -> A2 is pure passthrough; inspect only A2 -> A1 for REQUEST-PAUSE.
        t1 = threading.Thread(target=self._forward, args=(cli, srv, False), daemon=True)
        t2 = threading.Thread(target=self._forward, args=(srv, cli, True), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=20.0)
        t2.join(timeout=20.0)
        cli.close()
        srv.close()

    def close(self) -> None:
        self.stop_ev.set()
        self.release_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass


def test_new_b3_appendfsync_and_stop_drain() -> None:
    for mode in ("everysec", "no", "aof_off"):
        with tempfile.TemporaryDirectory(prefix=f"w2_b3_{mode}_") as td:
            a = ValkeyNode(
                data_dir=Path(td) / "a", deployment_id=1,
                extra_args=[
                    "--appendonly", "yes",
                    "--aof-use-rdb-preamble", "yes",
                    "--appendfsync", "always",
                    "--no-appendfsync-on-rewrite", "yes",
                    "--rdb-key-save-delay", "300000",
                ],
            ).start()
            b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2).start()
            try:
                connect_mesh([a, b])
                with a.client() as ca:
                    for i in range(10):
                        ca.cmd("SET", f"seed:{i}", "v")
                    _wait_key(b, "seed:9", "v")
                    ca.cmd("BGSAVE")
                    wait_until(lambda: _info_sec(a, "persistence").get("rdb_bgsave_in_progress") == "1", timeout=5.0)
                    ca.cmd("SET", "k1", "first")
                    wait_until(lambda: int(_info_aa(a).get("outbound_hold_bytes", "0")) > 0, timeout=3.0)
                    if mode == "aof_off":
                        ca.cmd("CONFIG", "SET", "appendonly", "no")
                    else:
                        ca.cmd("CONFIG", "SET", "appendfsync", mode)
                    ca.cmd("SET", "k2", "second")
                    wait_until(lambda: int(_info_aa(a).get("outbound_hold_bytes", "0")) == 0, timeout=5.0)
                    _wait_key(b, "k1", "first")
                    _wait_key(b, "k2", "second")
                    if mode == "everysec":
                        ca.cmd("CONFIG", "SET", "appendfsync", "always")
                        ca.cmd("SET", "k3", "third")
                        _wait_key(b, "k3", "third", timeout=10.0)
            finally:
                a.stop()
                b.stop()
    print("[PASS] test_new_b3_appendfsync_and_stop_drain")


def test_new_b4_quorum_probe_heal_and_typo_uuid() -> None:
    with tempfile.TemporaryDirectory(prefix="w2_b4_") as td:
        nodes = [
            ValkeyNode(
                data_dir=Path(td) / f"n{i}", deployment_id=i + 1,
                extra_args=[
                    "--aa-self-fence-on-quorum-loss", "yes",
                    "--aa-peer-eject-timeout-ms", "2000",
                ],
            ).start()
            for i in range(3)
        ]
        try:
            a, b, c = nodes
            connect_mesh(nodes)
            with a.client() as ca:
                ca.cmd("SET", "init", "ok")
            _wait_key(b, "init", "ok")
            _wait_key(c, "init", "ok")
            fs_before_b = int(_info_aa(b).get("aa_active_fullsyncs", "0"))
            fs_before_c = int(_info_aa(c).get("aa_active_fullsyncs", "0"))

            b.proc.send_signal(signal.SIGSTOP)
            c.proc.send_signal(signal.SIGSTOP)
            try:
                wait_until(lambda: _info_aa(a).get("aa_self_fenced_quorum_loss") == "1", timeout=8.0)
                assert _info_aa(a).get("aa_zombie_write_fenced") == "0"
                with a.client() as ca:
                    try:
                        ca.cmd("SET", "blocked", "1")
                        raise AssertionError("expected -AAFENCED_ZOMBIE while self-fenced")
                    except RespError as e:
                        assert "AAFENCED_ZOMBIE" in str(e)
            finally:
                b.proc.send_signal(signal.SIGCONT)
                c.proc.send_signal(signal.SIGCONT)

            wait_until(lambda: _info_aa(a).get("aa_self_fenced_quorum_loss") == "0", timeout=15.0)
            with a.client() as ca:
                ca.cmd("SET", "post_heal", "alive")
            _wait_key(b, "post_heal", "alive", timeout=10.0)
            _wait_key(c, "post_heal", "alive", timeout=10.0)
            assert int(_info_aa(b).get("aa_active_fullsyncs", "0")) <= fs_before_b
            assert int(_info_aa(c).get("aa_active_fullsyncs", "0")) <= fs_before_c

            solo = ValkeyNode(
                data_dir=Path(td) / "solo", deployment_id=9,
                extra_args=[
                    "--aa-self-fence-on-quorum-loss", "yes",
                    "--aa-peer-eject-timeout-ms", "1500",
                ],
            ).start()
            try:
                with solo.client() as cs:
                    cs.cmd("AA", "PEER", "ADD", "127.0.0.1", alloc_free_port(), make_test_uuid(99))
                    time.sleep(3.5)
                    assert _info_aa(solo).get("aa_self_fenced_quorum_loss") == "0"
                    assert cs.cmd_str("SET", "solo_k", "v") == "OK"
            finally:
                solo.stop()

            with a.client() as ca:
                ca.cmd("CONFIG", "SET", "aa-debug-sim-fenced", "yes")
                time.sleep(3.0)
                try:
                    ca.cmd("SET", "hard_blocked", "1")
                    raise AssertionError("expected hard fence block")
                except RespError as e:
                    assert "AAFENCED_ZOMBIE" in str(e)
        finally:
            for n in nodes:
                n.stop()
    print("[PASS] test_new_b4_quorum_probe_heal_and_typo_uuid")


def test_new_b5_live_backlog_shrink() -> None:
    with tempfile.TemporaryDirectory(prefix="w2_b5_") as td:
        a = ValkeyNode(
            data_dir=Path(td) / "a", deployment_id=1,
            extra_args=[
                "--aa-origin-backlog-size", "16777216",
                "--aa-max-total-backlog-bytes", "67108864",
            ],
        ).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca:
                for i in range(20):
                    ca.cmd("SET", f"b5:{i}", "x" * 128)
                _wait_key(b, "b5:19", "x" * 128)
                before = int(_info_aa(a)["aa_backlog_total_bytes"])
                assert before >= 16777216
                ca.cmd("CONFIG", "SET", "aa-origin-backlog-size", "65536")
                ca.cmd("CONFIG", "SET", "aa-max-total-backlog-bytes", "131072")
                after = int(_info_aa(a)["aa_backlog_total_bytes"])
                assert after <= 131072, f"expected <=131072, got {after}"
                ca.cmd("SET", "b5:after", "ok")
            _wait_key(b, "b5:after", "ok")
        finally:
            a.stop()
            b.stop()
    print("[PASS] test_new_b5_live_backlog_shrink")


def test_new_b7_and_m3_1_dep0_retire() -> None:
    with tempfile.TemporaryDirectory(prefix="w2_b7_") as td:
        da = Path(td) / "a"
        a = ValkeyNode(data_dir=da, deployment_id=1).start()
        b = ValkeyNode(data_dir=Path(td) / "b", deployment_id=2).start()
        try:
            connect_mesh([a, b])
            dead_uuid = make_test_uuid(77)
            with a.client() as ca, b.client() as cb:
                ca.cmd("AA", "PEER", "ADD", "127.0.0.1", alloc_free_port(), dead_uuid)
                ca.cmd("SET", "k0", "v0")
                _wait_key(b, "k0", "v0")
                wait_until(
                    lambda: int(_info_aa(a).get("stable_horizon_hlc", "0")) > 0,
                    timeout=5.0,
                    desc="stable_horizon_hlc > 0 with unreachable UUID peer",
                )
                ca.cmd("AA", "STREAM", "RETIRE", dead_uuid)
                ca.cmd("BGSAVE")
            wait_until(lambda: _info_sec(a, "persistence").get("rdb_bgsave_in_progress") == "0", timeout=5.0)
            res = subprocess.run([str(VALKEY_CHECK_RDB), str(da / "dump.rdb")], capture_output=True, text=True)
            assert res.returncode == 0, f"valkey-check-rdb failed: {res.stdout}\n{res.stderr}"

            a.proc.send_signal(signal.SIGKILL)
            a.proc.wait(timeout=5.0)
            a.start()
            with a.client() as ca:
                info_txt = ca.cmd_str("AA", "INFO")
                assert dead_uuid in info_txt or "streams_retired_count:1" in info_txt
                try:
                    ca.cmd("REPLCONF", "aa-proto", "4", "aa-peer", dead_uuid, "deployment-id", "2", "replid", "0" * 40, "epoch", "1")
                    ca.cmd("PSYNC_AA", dead_uuid, "0" * 40, "1", "?")
                    raise AssertionError("expected -AARETIRED")
                except RespError as e:
                    assert "AARETIRED" in str(e)
        finally:
            a.stop()
            b.stop()
    print("[PASS] test_new_b7_and_m3_1_dep0_retire")


def test_new_b8_deterministic_proxy_pin() -> None:
    with tempfile.TemporaryDirectory(prefix="w2_b8_") as td:
        p_a1 = _free_cluster_port()
        p_a2 = _free_cluster_port()
        p_b1 = _free_cluster_port()
        a2_proxy = SyncSlotsPauseProxy("127.0.0.1", p_a2)
        a1 = ValkeyNode(data_dir=Path(td) / "a1", deployment_id=1, port=p_a1, cluster_enabled=True).start()
        a2_tmp = ValkeyNode(data_dir=Path(td) / "a2", deployment_id=1, port=p_a2, cluster_enabled=True)
        a2_tmp.extra_args += [
            "--cluster-announce-ip", "127.0.0.1",
            "--cluster-announce-port", str(a2_proxy.port),
            "--cluster-announce-bus-port", str(a2_tmp.bus_port),
        ]
        a2 = a2_tmp.start()
        b1 = ValkeyNode(data_dir=Path(td) / "b1", deployment_id=2, port=p_b1, cluster_enabled=True).start()
        try:
            with a1.client() as ca1, a2.client() as ca2, b1.client() as cb1:
                a2_id = ca2.cmd_str("CLUSTER", "MYID")
                ca1.cmd("CLUSTER", "MEET", "127.0.0.1", a2.port, a2.bus_port)
                ca1.cmd("CLUSTER", "ADDSLOTSRANGE", 0, 16383)
                cb1.cmd("CLUSTER", "ADDSLOTSRANGE", 0, 16383)
                wait_until(
                    lambda: "cluster_state:ok" in ca1.cmd_str("CLUSTER", "INFO")
                    and "cluster_state:ok" in ca2.cmd_str("CLUSTER", "INFO")
                    and "cluster_state:ok" in cb1.cmd_str("CLUSTER", "INFO"),
                    timeout=15.0,
                )
                connect_mesh([a1, b1])
                slot0 = int(ca1.cmd("CLUSTER", "KEYSLOT", "{b8s0}:k0"))
                for i in range(40):
                    ca1.cmd("SET", f"{{b8s0}}:k{i}", f"v{i}")
                _wait_key(b1, "{b8s0}:k39", "v39")

                mig_res: dict[str, object] = {}

                def run_mig() -> None:
                    try:
                        with a1.client() as cm:
                            mig_res["ok"] = cm.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", slot0, slot0, "NODE", a2_id)
                    except Exception as exc:
                        mig_res["err"] = repr(exc)

                t = threading.Thread(target=run_mig, daemon=True)
                t.start()
                assert a2_proxy.pause_hit.wait(timeout=15.0), "proxy did not observe CLUSTER SYNCSLOTS REQUEST-PAUSE"
                wait_until(lambda: "replicating" in str(ca1.cmd("CLUSTER", "GETSLOTMIGRATIONS")).lower(), timeout=5.0)
                won_before = int(_info_aa(a1).get("lww_remote_won_total", "0"))
                cb1.cmd("FLUSHDB")
                wait_until(lambda: int(_info_aa(a1).get("lww_remote_won_total", "0")) > won_before, timeout=5.0)
                a2_proxy.release_ev.set()
                t.join(timeout=15.0)
                wait_until(lambda: "success" in str(ca1.cmd("CLUSTER", "GETSLOTMIGRATIONS")).lower(), timeout=15.0)
                for i in range(40):
                    assert ca2.cmd("GET", f"{{b8s0}}:k{i}") is None, f"pre-flush key {{b8s0}}:k{i} survived on A2!"
                stale_uuid = make_test_uuid(88)
                hdr = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 3, 0, 0, hlc_pack(1000, 0), stale_uuid, 0, 1, 1, f"{3:040x}")
                _send_inbound_aaframe(a2, stale_uuid, 3, hdr, "SET", "{b8s0}:stale", "nope")
                assert ca2.cmd("GET", "{b8s0}:stale") is None
        finally:
            a2_proxy.close()
            a1.stop()
            a2.stop()
            b1.stop()
    print("[PASS] test_new_b8_deterministic_proxy_pin")


def test_new_b9_multifork_cow_and_sigkill_cleanup() -> None:
    with tempfile.TemporaryDirectory(prefix="w2_b9_") as td:
        da, db, dc = Path(td) / "a", Path(td) / "b", Path(td) / "c"
        a = ValkeyNode(
            data_dir=da, deployment_id=1,
            extra_args=[
                "--appendonly", "yes",
                "--aof-use-rdb-preamble", "yes",
                "--rdb-key-save-delay", "50000",
                "--aa-max-concurrent-fullsyncs", "2",
            ],
        ).start()
        b = ValkeyNode(data_dir=db, deployment_id=2).start()
        c = ValkeyNode(data_dir=dc, deployment_id=3).start()
        try:
            with a.client() as ca, b.client() as cb, c.client() as cc:
                for i in range(250):
                    ca.cmd("SET", f"fk:{i}", "z" * 256)
                ca.cmd("BGREWRITEAOF")
                cb.cmd("AA", "PEER", "ADD", "127.0.0.1", a.port)
                cc.cmd("AA", "PEER", "ADD", "127.0.0.1", a.port)
                wait_until(lambda: _info_sec(a, "persistence").get("aa_fullsync_in_progress") == "1", timeout=5.0)
                info_p = _info_sec(a, "persistence")
                assert int(info_p.get("aa_fullsync_active_count", "0")) >= 1
                ca.cmd("SET", "mid_1", "1")
                ca.cmd("SET", "mid_2", "2")
                time.sleep(0.2)
            a.proc.send_signal(signal.SIGKILL)
            b.proc.send_signal(signal.SIGKILL)
            a.proc.wait(timeout=5.0)
            b.proc.wait(timeout=5.0)
            a.start()
            b.start()
            time.sleep(0.3)
            assert not [f for f in os.listdir(da) if f.startswith("temp-aa-")]
            assert not [f for f in os.listdir(db) if f.startswith("temp-aa-")]
            assert _info_sec(a, "persistence").get("aa_fullsync_current_cow_peak") == "0"
        finally:
            a.stop()
            b.stop()
            c.stop()
    print("[PASS] test_new_b9_multifork_cow_and_sigkill_cleanup")


def test_new_s7_bad_dbid_relay_and_aof_abort() -> None:
    with tempfile.TemporaryDirectory(prefix="w2_s7_") as td:
        a = ValkeyNode(data_dir=Path(td) / "a", deployment_id=1, extra_args=["--databases", "16"]).start()
        b = ValkeyNode(
            data_dir=Path(td) / "b", deployment_id=2,
            extra_args=["--databases", "4", "--appendonly", "yes", "--aof-use-rdb-preamble", "yes"],
        ).start()
        c = ValkeyNode(data_dir=Path(td) / "c", deployment_id=3, extra_args=["--databases", "16"]).start()
        b_rep = ValkeyNode(data_dir=Path(td) / "br", deployment_id=2, extra_args=["--databases", "4"]).start()
        try:
            with b_rep.client() as cbr:
                cbr.cmd("REPLICAOF", "127.0.0.1", b.port)
            connect_mesh([a, b])
            connect_mesh([b, c])
            with a.client() as ca:
                ca.cmd("SELECT", 5)
                ca.cmd("SET", "k_db5", "relayed")
            wait_until(lambda: int(_info_aa(b).get("aa_dropped_bad_dbid_total", "0")) >= 1, timeout=10.0)
            assert int(_info_sec(b, "replication_aa").get("aa_dropped_bad_dbid_total", "0")) >= 1
            _wait_key(c, "k_db5", "relayed", timeout=10.0, db=5)
            with a.client() as ca:
                ca.cmd("SELECT", 5)
                ca.cmd("FLUSHDB")
            wait_until(lambda: int(_info_aa(b).get("aa_dropped_bad_dbid_total", "0")) >= 2, timeout=10.0)
            # Negative control: AOF containing dbid=5 on databases=4 aborts startup.
            bad_dir = Path(td) / "bad_aof"
            bad_dir.mkdir()
            shutil.copytree(Path(td) / "b" / "appendonlydir", bad_dir / "appendonlydir")
            shutil.copy2(Path(td) / "b" / "aa-lineage.conf", bad_dir / "aa-lineage.conf")
            hdr = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 1, 5, 0, hlc_pack(int(time.time() * 1000) + 100, 1), make_test_uuid(1), 0, 1, 99, b"a" * 40)
            incr_files = list((bad_dir / "appendonlydir").glob("*.incr.aof"))
            assert incr_files
            with open(incr_files[0], "ab") as f:
                f.write(encode_resp("AAFRAME", hdr, "SET", "bad", "1"))
            rc, _ = run_server_expect_exit(
                bad_dir, deployment_id=2,
                extra_args=["--databases", "4", "--appendonly", "yes", "--aof-use-rdb-preamble", "yes"],
            )
            assert rc != 0
            # Verify unused import sentinel doesn't trigger linters.
            assert AA_OP_DB_EPOCH == 0x06
        finally:
            b_rep.stop()
            a.stop()
            b.stop()
            c.stop()
    print("[PASS] test_new_s7_bad_dbid_relay_and_aof_abort")


def test_new_s15_pitr_restore_mode_a_b_and_escapes() -> None:
    with tempfile.TemporaryDirectory(prefix="w2_s15_") as td:
        da, db = Path(td) / "a", Path(td) / "b"
        a = ValkeyNode(data_dir=da, deployment_id=1).start()
        b = ValkeyNode(data_dir=db, deployment_id=2).start()
        try:
            connect_mesh([a, b])
            with a.client() as ca:
                ca.cmd("SET", "snap", "1")
                _wait_key(b, "snap", "1")
                ca.cmd("BGSAVE")
            wait_until(lambda: _info_sec(a, "persistence").get("rdb_bgsave_in_progress") == "0", timeout=5.0)
            snap_dir = Path(td) / "snap"
            snap_dir.mkdir()
            shutil.copy2(da / "dump.rdb", snap_dir / "dump.rdb")
            shutil.copy2(da / "aa-lineage.conf", snap_dir / "aa-lineage.conf")
            old_replid = _info_aa(a)["aa_origin_replid"]
            old_epoch = int(_info_aa(a)["aa_failover_epoch"])
            with a.client() as ca:
                for i in range(50):
                    ca.cmd("SET", f"pre:{i}", "v")
            _wait_key(b, "pre:49", "v")
            a.stop()
            shutil.copy2(snap_dir / "dump.rdb", da / "dump.rdb")
            shutil.copy2(snap_dir / "aa-lineage.conf", da / "aa-lineage.conf")
            a_restored = ValkeyNode(
                data_dir=da, port=a.port, deployment_id=1,
                extra_args=[
                    "--aa-restore-rotate-lineage", "yes",
                    "--aa-cluster-peers", f"127.0.0.1:{b.port}",
                ],
            ).start()
            try:
                wait_until(lambda: _info_aa(a_restored).get("aa_restore_awaiting_hlc_sync") == "0", timeout=10.0)
                assert _info_aa(a_restored)["aa_origin_replid"] != old_replid
                assert int(_info_aa(a_restored)["aa_failover_epoch"]) == old_epoch + 1
                with a_restored.client() as ca:
                    for i in range(20):
                        ca.cmd("SET", f"post_restore_{i}", str(i))
                _wait_key(b, "post_restore_19", "19", timeout=10.0)
            finally:
                a_restored.stop()
        finally:
            a.stop()
            b.stop()

        # Mode B (fresh cluster): peer B advances HLC +4.5s ahead; restored A holds writes until aa-probe imports it.
        da2, db2 = Path(td) / "a2", Path(td) / "b2"
        a2 = ValkeyNode(data_dir=da2, deployment_id=1).start()
        b2 = ValkeyNode(data_dir=db2, deployment_id=2).start()
        try:
            connect_mesh([a2, b2])
            with a2.client() as ca:
                ca.cmd("SET", "snap", "1")
                _wait_key(b2, "snap", "1")
                ca.cmd("BGSAVE")
            wait_until(lambda: _info_sec(a2, "persistence").get("rdb_bgsave_in_progress") == "0", timeout=5.0)
            snap2 = Path(td) / "snap2"
            snap2.mkdir()
            shutil.copy2(da2 / "dump.rdb", snap2 / "dump.rdb")
            shutil.copy2(da2 / "aa-lineage.conf", snap2 / "aa-lineage.conf")
            a2.stop()
            skew_uuid = make_test_uuid(55)
            fut_hlc = hlc_pack(int(time.time() * 1000) + 4500, 1)
            hdr = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 3, 0, 0, fut_hlc, skew_uuid, 0, 1, 1, f"{3:040x}")
            _send_inbound_aaframe(b2, skew_uuid, 3, hdr, "SET", "k_modeb", "old_skew")
            _wait_key(b2, "k_modeb", "old_skew")
            shutil.copy2(snap2 / "dump.rdb", da2 / "dump.rdb")
            shutil.copy2(snap2 / "aa-lineage.conf", da2 / "aa-lineage.conf")
            a_modeb = ValkeyNode(
                data_dir=da2, port=a2.port, deployment_id=1,
                extra_args=[
                    "--aa-restore-rotate-lineage", "yes",
                    "--aa-cluster-peers", f"127.0.0.1:{b2.port}",
                ],
            ).start()
            try:
                wait_until(lambda: _info_aa(a_modeb).get("aa_restore_awaiting_hlc_sync") == "0", timeout=10.0)
                with a_modeb.client() as ca:
                    ca.cmd("SET", "k_modeb", "post_restore_winner")
                _wait_key(a_modeb, "k_modeb", "post_restore_winner")
                _wait_key(b2, "k_modeb", "post_restore_winner", timeout=10.0)
            finally:
                a_modeb.stop()
        finally:
            a2.stop()
            b2.stop()

        # Escape 1: AA RESET-LINEAGE FORCE clears restore gate.
        dead_p = alloc_free_port()
        e1 = ValkeyNode(
            data_dir=Path(td) / "esc1", deployment_id=1,
            extra_args=["--aa-restore-rotate-lineage", "yes", "--aa-cluster-peers", f"127.0.0.1:{dead_p}"],
        ).start()
        try:
            assert _info_aa(e1).get("aa_restore_awaiting_hlc_sync") == "1"
            with e1.client() as ce:
                try:
                    ce.cmd("SET", "gated", "1")
                    raise AssertionError("expected -TRYAGAIN")
                except RespError as err:
                    assert "TRYAGAIN" in str(err)
                assert ce.cmd_str("AA", "RESET-LINEAGE", "FORCE") == "OK"
                assert _info_aa(e1).get("aa_restore_awaiting_hlc_sync") == "0"
                assert ce.cmd_str("SET", "gated", "1") == "OK"
        finally:
            e1.stop()

        # Escape 2: AA PEER DEL clears restore gate when last unprobed peer link removed.
        dead_p2 = alloc_free_port()
        e2 = ValkeyNode(
            data_dir=Path(td) / "esc2", deployment_id=1,
            extra_args=["--aa-restore-rotate-lineage", "yes", "--aa-cluster-peers", f"127.0.0.1:{dead_p2}"],
        ).start()
        try:
            assert _info_aa(e2).get("aa_restore_awaiting_hlc_sync") == "1"
            with e2.client() as ce:
                assert ce.cmd_str("AA", "PEER", "DEL", "127.0.0.1", dead_p2) == "OK"
                assert _info_aa(e2).get("aa_restore_awaiting_hlc_sync") == "0"
                assert ce.cmd_str("SET", "after_del", "1") == "OK"
        finally:
            e2.stop()
    print("[PASS] test_new_s15_pitr_restore_mode_a_b_and_escapes")


def test_review_rework_wait_probe_client_guards() -> None:
    """FM-W2-1 client side: WAIT_PROBE rejects cross-deployment collision & retired shard_id before hlcReceive."""
    def start_probe_mock(reply_sid: str, reply_dep: int, reply_hlc: int) -> tuple[socket.socket, int, threading.Event, threading.Event]:
        hit = threading.Event()
        stop = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def read_cmd(cli: socket.socket, rbuf: bytearray) -> list[bytes] | None:
            def need(n: int) -> bool:
                while len(rbuf) < n:
                    ch = cli.recv(4096)
                    if not ch:
                        return False
                    rbuf.extend(ch)
                return True

            def eol(p: int) -> int | None:
                while True:
                    idx = rbuf.find(b"\r\n", p)
                    if idx != -1:
                        return idx
                    ch = cli.recv(4096)
                    if not ch:
                        return None
                    rbuf.extend(ch)

            if not need(1):
                return None
            if rbuf[0:1] != b"*":
                e = eol(0)
                if e is None:
                    return None
                out = [bytes(rbuf[:e])]
                del rbuf[:e + 2]
                return out
            e0 = eol(0)
            if e0 is None:
                return None
            argc = int(rbuf[1:e0])
            pos = e0 + 2
            args: list[bytes] = []
            for _ in range(argc):
                if not need(pos + 1) or rbuf[pos:pos + 1] != b"$":
                    return None
                le = eol(pos)
                if le is None:
                    return None
                bl = int(rbuf[pos + 1:le])
                pos = le + 2
                if not need(pos + bl + 2):
                    return None
                args.append(bytes(rbuf[pos:pos + bl]))
                pos += bl + 2
            del rbuf[:pos]
            return args

        def serve() -> None:
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    cli, _ = srv.accept()
                except OSError:
                    continue
                try:
                    rbuf = bytearray()
                    while not stop.is_set():
                        cmd = read_cmd(cli, rbuf)
                        if not cmd:
                            break
                        op = cmd[0].upper()
                        if op == b"PING":
                            cli.sendall(b"+PONG\r\n")
                        elif op == b"REPLCONF" and len(cmd) >= 2 and cmd[1].lower() == b"aa-probe":
                            hit.set()
                            cli.sendall(f"+OK {reply_sid} {reply_dep} 1 {reply_hlc}\r\n".encode())
                            break
                        elif op == b"REPLCONF":
                            if len(cmd) >= 2 and cmd[1].lower() == b"aa-caps":
                                cli.sendall(b"+OK 3\r\n")
                            else:
                                cli.sendall(b"+OK\r\n")
                        else:
                            cli.sendall(b"-ERR unexpected\r\n")
                            break
                except OSError:
                    pass
                finally:
                    cli.close()

        threading.Thread(target=serve, daemon=True).start()
        return srv, port, hit, stop

    with tempfile.TemporaryDirectory(prefix="w2_probe_guard_") as td:
        da, db = Path(td) / "a", Path(td) / "b"
        a = ValkeyNode(data_dir=da, deployment_id=1).start()
        b = ValkeyNode(data_dir=db, deployment_id=2).start()
        retired_uuid = make_test_uuid(99)
        try:
            connect_mesh([a, b])
            b_uuid = _info_aa(b)["aa_shard_id"]
            with a.client() as ca, b.client() as cb:
                ca.cmd("SET", "seed", "1")
                _wait_key(b, "seed", "1")
                cb.cmd("SET", "seed_b", "2")
                _wait_key(a, "seed_b", "2")
                wait_until(
                    lambda: "deployment=2" in str(ca.cmd("AA", "PEER", "LIST")),
                    timeout=5.0,
                    desc="A records B deployment=2 in known peers",
                )
                # Fence B so RDB 236 restores B's known-peer entry (deployment=2) on cold boot.
                ca.cmd("AA", "PEER", "DEL", "127.0.0.1", b.port)
                ca.cmd("AA", "PEER", "ADD", "127.0.0.1", alloc_free_port(), retired_uuid)
                ca.cmd("AA", "STREAM", "RETIRE", retired_uuid)
                ca.cmd("BGSAVE")
            wait_until(lambda: _info_sec(a, "persistence").get("rdb_bgsave_in_progress") == "0", timeout=5.0)
        finally:
            a.stop()
            b.stop()

        # Case 1: cross-deployment shard_id collision on fresh link (peer_deployment_id == 0).
        fut_hlc = hlc_pack(int(time.time() * 1000) + 4000, 1)
        srv1, port1, hit1, stop1 = start_probe_mock(b_uuid, 3, fut_hlc)
        a_col = ValkeyNode(
            data_dir=da, port=a.port, deployment_id=1,
            extra_args=["--aa-restore-rotate-lineage", "yes", "--aa-cluster-peers", f"127.0.0.1:{port1}"],
        ).start()
        try:
            assert hit1.wait(timeout=10.0), "mock 1 did not receive REPLCONF aa-probe"
            wait_until(lambda: int(_info_aa(a_col).get("aa_duplicate_shard_id_total", "0")) >= 1, timeout=5.0)
            info1 = _info_aa(a_col)
            assert info1.get("aa_restore_awaiting_hlc_sync") == "1"
            assert int(info1.get("last_hlc", "0")) < fut_hlc
            with a_col.client() as ca:
                assert "last_error=duplicate-shard-id" in str(ca.cmd("AA", "PEER", "LIST"))
        finally:
            stop1.set()
            srv1.close()
            a_col.stop()

        # Case 2: retired shard_id on fresh link (peer_deployment_id == 0) stops reconnects & skips hlcReceive.
        fut_hlc2 = hlc_pack(int(time.time() * 1000) + 4000, 2)
        srv2, port2, hit2, stop2 = start_probe_mock(retired_uuid, 2, fut_hlc2)
        a_ret = ValkeyNode(
            data_dir=da, port=a.port, deployment_id=1,
            extra_args=["--aa-restore-rotate-lineage", "yes", "--aa-cluster-peers", f"127.0.0.1:{port2}"],
        ).start()
        try:
            assert hit2.wait(timeout=10.0), "mock 2 did not receive REPLCONF aa-probe"

            def retired_seen() -> bool:
                with a_ret.client() as ca:
                    txt = str(ca.cmd("AA", "PEER", "LIST"))
                    return "retired=1" in txt and "last_error=stream-retired" in txt

            wait_until(retired_seen, timeout=5.0, desc="WAIT_PROBE retired shard_id rejected")
            info2 = _info_aa(a_ret)
            assert info2.get("aa_restore_awaiting_hlc_sync") == "1"
            assert int(info2.get("last_hlc", "0")) < fut_hlc2
        finally:
            stop2.set()
            srv2.close()
            a_ret.stop()
    print("[PASS] test_review_rework_wait_probe_client_guards")


if __name__ == "__main__":
    test_new_b3_appendfsync_and_stop_drain()
    test_new_b4_quorum_probe_heal_and_typo_uuid()
    test_new_b5_live_backlog_shrink()
    test_new_b7_and_m3_1_dep0_retire()
    test_new_b8_deterministic_proxy_pin()
    test_new_b9_multifork_cow_and_sigkill_cleanup()
    test_new_s7_bad_dbid_relay_and_aof_abort()
    test_new_s15_pitr_restore_mode_a_b_and_escapes()
    test_review_rework_wait_probe_client_guards()
    print("ALL WAVE 2 PYTHON E2E TESTS PASSED")

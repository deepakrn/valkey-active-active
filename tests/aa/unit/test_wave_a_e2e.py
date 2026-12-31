#!/usr/bin/env python3
"""Live multi-node E2E regression tests for CRDT resets, PSYNC_AA, ack-ver 2, selective flush, and writer GC."""

from __future__ import annotations

import random
import struct
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    AA_FLAG_HAS_VAL_HLC,
    AA_OP_DB_EPOCH,
    AA_OP_LWW_BLIND,
    AA_OP_TOMBSTONE,
    AA_OP_TTL_ONLY,
    MockAAPeerServer,
    RespError,
    ValkeyNode,
    crc16_slot,
    crc64_valkey,
    deployment_mask_bit,
    encode_aa_ack_v2,
    encode_resp,
    fmt_ack_v2_entry,
    hlc_pack,
    make_key_for_slot,
    make_test_uuid,
    open_authenticated_aa_peer,
    pack_aaframe_hdr_v4,
    parse_lineage_conf_v3,
    parse_v_repl2,
    replid_tag64,
    wait_cluster_ok,
    wait_until,
)


def _replconf_aa_handshake(c, peer_sid: str, peer_dep: int, replid: str | None = None) -> None:
    del replid
    assert (
        c.cmd("REPLCONF", "aa-proto", "4", "aa-peer", peer_sid, "deployment-id", str(peer_dep))
        == "OK"
    )


def _cluster_meet_and_assign_slots(s1: ValkeyNode, s2: ValkeyNode) -> None:
    with s1.client() as c1, s2.client() as c2:
        c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "8191")
        c2.cmd("CLUSTER", "ADDSLOTSRANGE", "8192", "16383")
        c1.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2.port), str(s2.bus_port))
        wait_until(
            lambda: len(c1.cmd("CLUSTER", "SLOTS")) == 2 and len(c2.cmd("CLUSTER", "SLOTS")) == 2,
            timeout=10.0,
            desc="cluster nodes met",
        )
        wait_cluster_ok(c1, timeout=10.0)
        wait_cluster_ok(c2, timeout=10.0)


def _hdr(op_type: int, dep: int, dbid: int, flags: int, hlc: int, sid: str, replid: str, off: int) -> bytes:
    return pack_aaframe_hdr_v4(
        op_type=op_type,
        deployment_id=dep,
        dbid=dbid,
        flags=flags,
        hlc=hlc,
        shard_id=sid,
        seen_mask=deployment_mask_bit(dep),
        failover_epoch=0,
        origin_offset=off,
        origin_replid=replid,
    )


def _send_aa_ack_v2(sock, sender_sid, hlc, entries, replid, epoch, sync_gen=None, fwd=None):
    sock.send_raw(encode_aa_ack_v2(sender_sid, hlc, entries, replid, epoch, sync_gen=sync_gen, fwd=fwd))


def test_c10_hash_reset_and_type_clash_expiry() -> None:
    """C10: CRDT DEL+recreate vs older PEXPIRE & losing SET type-clash expiry cleanup."""
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1, ValkeyNode(deployment_id=2, load_crdt=True) as n2:
        with n1.client() as c1, n2.client() as c2:
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, n2.fetch_shard_id()) == "OK"
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, n1.fetch_shard_id()) == "OK"
            wait_until(
                lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST"))
                and any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="C10 peer links ONLINE",
            )
            now_ms = int(time.time() * 1000)
            u3 = make_test_uuid(3)
            r3 = "3" * 40
            off = 1
            with MockAAPeerServer(u3, peer_deployment_id=3, peer_replid=r3) as mock:
                mock.attach(n1)
                for i in range(40):
                    k = f"c10:h:{i}"
                    iter_ms = int(time.time() * 1000)
                    assert c1.cmd("HSET", k, "f", "v0") == 1
                    t0 = int(c1.aa_info()["last_hlc"])
                    h_ttl = _hdr(AA_OP_TTL_ONLY, 3, 0, 0, t0 + 1, u3, r3, off)
                    off += 1
                    mock.send_frame("AAFRAME", h_ttl, "PEXPIREAT", k, str(iter_ms + 120))
                    h_del = _hdr(AA_OP_TOMBSTONE, 3, 0, 0, t0 + 2, u3, r3, off)
                    off += 1
                    mock.send_frame("AAFRAME", h_del, "DEL", k)
                    wait_until(lambda k=k: c1.cmd("HLEN", k) == 0, timeout=4.0, interval=0.005, desc=f"{k} deleted")
                    assert c1.cmd("HSET", k, "f", "new") == 1
                time.sleep(0.35)
                for i in range(40):
                    k = f"c10:h:{i}"
                    wait_until(
                        lambda k=k: c1.cmd_str("HGET", k, "f") == "new" and c2.cmd_str("HGET", k, "f") == "new"
                        and c1.cmd("PTTL", k) == -1 and c2.cmd("PTTL", k) == -1,
                        timeout=4.0,
                        desc=f"{k} converged without stale TTL",
                    )

                k_tc = "c10:tc"
                assert c1.cmd("HSET", k_tc, "f", "v0") == 1
                t0 = int(c1.aa_info()["last_hlc"])
                h_old_ttl = _hdr(AA_OP_TTL_ONLY, 3, 0, 0, t0 + 1, u3, r3, off)
                off += 1
                mock.send_frame("AAFRAME", h_old_ttl, "PEXPIREAT", k_tc, str(now_ms + 60000))
                wait_until(lambda: int(c1.cmd("PTTL", k_tc)) > 0, timeout=4.0, desc="k_tc ttl set")
                time.sleep(0.015)
                c1.cmd("HSET", k_tc, "f", "keep")
                t_hset = int(c1.aa_info()["last_hlc"])
                assert t_hset > t0 + 100
                h_lose_set = _hdr(AA_OP_LWW_BLIND, 3, 0, AA_FLAG_HAS_VAL_HLC, t0 + 100, u3, r3, off)
                off += 1
                val_hlc_le = struct.pack("<Q", t0 + 100)
                mock.send_frame("AAFRAME", h_lose_set, val_hlc_le, "SET", k_tc, "oldstr")
                mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, t_hset + 10, u3, r3, off), "SET", "c10:bar", "1")
                wait_until(lambda: c1.cmd_str("GET", "c10:bar") == "1", timeout=4.0, desc="c10:bar")
                assert c1.cmd("PTTL", k_tc) == -1, f"type-clash left stale TTL: {c1.cmd('PTTL', k_tc)}"
                base = t_hset

            # 6-seed randomized 2-node Hash/OR-Set/PN-Counter convergence check.
            for seed in range(6):
                rng = random.Random(seed)
                hk = f"c10:fuzz:h:{seed}"
                sk = f"c10:fuzz:s:{seed}"
                pk = f"c10:fuzz:p:{seed}"
                for step in range(10):
                    cli = c1 if rng.randint(0, 1) == 0 else c2
                    op = rng.choice(["hset", "sadd", "incr", "del", "pexp"])
                    if op == "hset":
                        cli.cmd("HSET", hk, "f", f"v{step}")
                    elif op == "sadd":
                        cli.cmd("SADD", sk, f"m{step}")
                    elif op == "incr":
                        cli.cmd("INCRBY", pk, "1")
                    elif op == "del":
                        cli.cmd("DEL", rng.choice([hk, sk, pk]))
                    else:
                        cli.cmd("PEXPIRE", rng.choice([hk, sk, pk]), "200")
            time.sleep(0.45)
            for seed in range(6):
                for key_fn in (
                    lambda s=seed: (c1.cmd("HGETALL", f"c10:fuzz:h:{s}"), c2.cmd("HGETALL", f"c10:fuzz:h:{s}")),
                    lambda s=seed: (sorted(c1.cmd("SMEMBERS", f"c10:fuzz:s:{s}")), sorted(c2.cmd("SMEMBERS", f"c10:fuzz:s:{s}"))),
                    lambda s=seed: (c1.cmd("GET", f"c10:fuzz:p:{s}"), c2.cmd("GET", f"c10:fuzz:p:{s}")),
                ):
                    v1, v2 = key_fn()
                    assert v1 == v2, f"seed={seed} diverged: {v1!r} vs {v2!r}"
            assert base > 0
    print("  PASS T-C10-1/2/3")


def test_b7_hub_restart_psync_matrix() -> None:
    """B7: After hub restart (ob[origin]==NULL), PSYNC_AA consults v_repl and checks omitted origins."""
    with tempfile.TemporaryDirectory(prefix="aa-b7-") as td:
        d1 = Path(td) / "n1"
        d2 = Path(td) / "n2"
        d1.mkdir()
        d2.mkdir()
        u1, u2, u3 = make_test_uuid(1), make_test_uuid(2), make_test_uuid(3)
        with (
            ValkeyNode(data_dir=d1, deployment_id=1, shard_uuid=u1, extra_args=["--appendonly", "yes", "--appendfsync", "always"]) as n1,
            ValkeyNode(data_dir=d2, deployment_id=2, shard_uuid=u2, extra_args=["--appendonly", "yes", "--appendfsync", "always"]) as n2,
        ):
            with n1.client() as c1, n2.client() as c2:
                assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", n2.port, u2) == "OK"
                assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, u1) == "OK"
                wait_until(
                    lambda: any("state=9 " in s for s in c2.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="B7 n1-n2 ONLINE",
                )
                r1 = c1.aa_info()["aa_origin_replid"]
                for i in range(3):
                    c1.cmd("SET", f"b7:lost{i}", f"v{i}")
                wait_until(
                    lambda: c2.cmd_str("GET", "b7:lost2") == "v2"
                    and parse_v_repl2(c2.aa_info()["v_repl2"]).get(u1, (0, "", 0, 0, 0))[3] > 0,
                    timeout=5.0,
                    desc="B7 n2 replicated b7:lost0..2",
                )
                vr2 = parse_v_repl2(c2.aa_info()["v_repl2"])
                off_d1 = vr2[u1][3]
                assert off_d1 > 0
                c2.cmd("BGREWRITEAOF")
                wait_until(
                    lambda: "aof_rewrite_in_progress:0" in c2.cmd_str("INFO", "persistence"),
                    timeout=5.0,
                    desc="B7 n2 AOF rewrite done",
                )

        # Restart n2 so ob[u1] == NULL while v_repl[u1] persists from AOF.
        with ValkeyNode(data_dir=d2, deployment_id=2, shard_uuid=u2, extra_args=["--appendonly", "yes", "--appendfsync", "always"]) as n2:
            with n2.client() as ic:
                info2 = ic.aa_info()
                r2 = info2["aa_origin_replid"]
                e2 = info2["aa_failover_epoch"]
                vr2 = parse_v_repl2(info2["v_repl2"])
                assert vr2[u1][3] == off_d1, f"v_repl[u1] did not persist across restart: {vr2}"
                off_d2 = vr2[u2][3] if u2 in vr2 else 0

            def psync(pairs):
                with n2.client() as c:
                    _replconf_aa_handshake(c, u3, 3)
                    c.send_raw(encode_resp("PSYNC_AA", u3, "3" * 40, "0", str(len(pairs)), *pairs))
                    return c.read_line().decode("utf-8", errors="replace")

            # Stale D1 -> FULLRESYNC_AA
            assert psync([f"{u2}:{r2}:{e2}:{off_d2}", f"{u1}:{r1}:0:1"]).startswith("+FULLRESYNC_AA")
            # Caught-up D1 -> CONTINUE_AA
            assert psync([f"{u2}:{r2}:{e2}:{off_d2}", f"{u1}:{r1}:0:{off_d1}"]).startswith("+CONTINUE_AA")
            # Omitted D1 -> FULLRESYNC_AA
            assert psync([f"{u2}:{r2}:{e2}:{off_d2}"]).startswith("+FULLRESYNC_AA")
            # Unknown origin with off>0 -> FULLRESYNC_AA
            u_unk = make_test_uuid(9)
            assert psync([f"{u2}:{r2}:{e2}:{off_d2}", f"{u1}:{r1}:0:{off_d1}", f"{u_unk}:{'9'*40}:0:5"]).startswith("+FULLRESYNC_AA")
            # Unknown origin with off==0 -> CONTINUE_AA
            assert psync([f"{u2}:{r2}:{e2}:{off_d2}", f"{u1}:{r1}:0:{off_d1}", f"{u_unk}:{'9'*40}:0:0"]).startswith("+CONTINUE_AA")
            # Lineage mismatch -> FULLRESYNC_AA
            assert psync([f"{u2}:{r2}:{e2}:{off_d2}", f"{u1}:{'f'*40}:0:{off_d1}"]).startswith("+FULLRESYNC_AA")
    print("  PASS T-B7-1/2")


def test_b5_ack_ver_2_validation() -> None:
    """B5: ack-ver 2 grammar validation & equal-epoch non-self fork fail-closed."""
    with ValkeyNode(deployment_id=1) as n1:
        u1, u2, u3 = n1.fetch_shard_id(), make_test_uuid(2), make_test_uuid(3)
        r2, r3a, r3b = "2" * 40, "3" * 40, "c" * 40
        p2, _ = open_authenticated_aa_peer(n1, u2, peer_deployment_id=2, replid=r2)
        try:
            with n1.client() as c1:
                r1 = c1.aa_info()["aa_origin_replid"]
                e1 = int(c1.aa_info()["aa_failover_epoch"])
                now_hlc = hlc_pack(int(time.time() * 1000), 1)
                # Send bad ack-ver 2 commands over a separate authenticated peer socket that checks replies.
                with n1.client() as cp:
                    _replconf_aa_handshake(cp, u3, 3, replid=r3a)
                    good_v = fmt_ack_v2_entry(u1, e1, r1, 0, now_hlc)
                    bad_cmds = [
                        ("REPLCONF", "aa-ack", u3, str(now_hlc), good_v, "ack-ver", "2"),  # missing replid/epoch
                        ("REPLCONF", "aa-ack", u3, str(now_hlc), good_v, "replid", r3a, "epoch", "01", "ack-ver", "2"),  # lead zero
                        ("REPLCONF", "aa-ack", u3, str(now_hlc), good_v, "replid", r3a, "epoch", "0", "ack-ver", "2", "ack-ver", "2"),  # dup
                        ("REPLCONF", "aa-ack", u3, str(now_hlc), good_v, "replid", r3a, "epoch", "0", "fwd", "none"),  # fwd without ack-ver 2
                    ]
                    for args in bad_cmds:
                        try:
                            cp.cmd(*args)
                            raise AssertionError(f"expected error for {args}")
                        except RespError:
                            pass
                # Equal-epoch distinct tag on non-self u3 fails closed on p2.
                v_a = fmt_ack_v2_entry(u1, e1, r1, 0, now_hlc) + "," + fmt_ack_v2_entry(u3, 0, r3a, 10, now_hlc)
                v_b = fmt_ack_v2_entry(u1, e1, r1, 0, now_hlc) + "," + fmt_ack_v2_entry(u3, 0, r3b, 20, now_hlc + 100)
                _send_aa_ack_v2(p2, u2, now_hlc, v_a, r2, 0)
                # Malformed fwd values (trailing comma, empty, hops=0, hops=17, dup pair) must be ignored.
                t3a = f"{replid_tag64(r3a):016x}"
                bad_fwds = [
                    "",
                    f"{u2}|{u3}:0:{t3a}=10@{now_hlc}|1,",
                    f"{u2}|{u3}:0:{t3a}=10@{now_hlc}|0",
                    f"{u2}|{u3}:0:{t3a}=10@{now_hlc}|17",
                    f"{u2}|{u3}:0:{t3a}=10@{now_hlc}|1,{u2}|{u3}:0:{t3a}=10@{now_hlc}|2",
                ]
                for bf in bad_fwds:
                    _send_aa_ack_v2(p2, u2, now_hlc + 50, v_a.replace(f"@{now_hlc}", f"@{now_hlc + 50}"), r2, 0, fwd=bf)
                time.sleep(0.15)
                osh_pre = c1.aa_info().get("origin_stable_horizon", "")
                osh_pre_map = dict(kv.split("=", 1) for kv in osh_pre.split(",") if "=" in kv)
                assert int(osh_pre_map.get(u1, "0")) <= now_hlc and int(osh_pre_map.get(u1, "0")) > 0, (
                    f"malformed fwd moved horizon (now_hlc={now_hlc}): {osh_pre}"
                )
                assert int(osh_pre_map.get(u3, "0")) == 0, f"unexpected u3 horizon: {osh_pre}"
                _send_aa_ack_v2(p2, u2, now_hlc + 100, v_b, r2, 0, fwd=f"{u2}|{u3}:0:{t3a}=10@{now_hlc}|1")
                time.sleep(0.2)
                osh = c1.aa_info().get("origin_stable_horizon", "")
                osh_map = dict(kv.split("=", 1) for kv in osh.split(",") if "=" in kv)
                assert int(osh_map.get(u1, "0")) > 0, f"expected u1 horizon > 0: {osh}"
                assert int(osh_map.get(u3, "0")) == 0, f"equal-epoch fork conflict failed to stay 0: {osh}"
        finally:
            p2.close()
    print("  PASS T-B5-1/2")


def test_d1a_d1b_d4_standalone_flush() -> None:
    """Standalone selective FLUSHDB/FLUSHALL, DB 1 fence, HA replica safety, restart persistence, and ttl_meta cleanup."""
    with tempfile.TemporaryDirectory(prefix="aa-d1-") as td:
        d1 = Path(td) / "n1"
        d1_rep = Path(td) / "n1_rep"
        d1.mkdir()
        d1_rep.mkdir()
        u2 = make_test_uuid(2)
        r2 = "2" * 40
        with ValkeyNode(data_dir=d1, deployment_id=1, load_crdt=True) as n1:
            with ValkeyNode(
                data_dir=d1_rep,
                deployment_id=1,
                load_crdt=True,
                extra_args=["--replicaof", "127.0.0.1", str(n1.port)],
            ) as n1_rep:
                with n1.client() as c1, n1_rep.client() as cr:
                    wait_until(
                        lambda: "master_link_status:up" in cr.cmd_str("INFO", "replication"),
                        timeout=8.0,
                        desc="HA replica synced",
                    )
                    now_ms = int(time.time() * 1000)
                    h_newer = hlc_pack(now_ms + 5000, 1)
                    h_flush = hlc_pack(now_ms + 2000, 1)
                    h_old = hlc_pack(now_ms + 1000, 1)
                    with MockAAPeerServer(u2, peer_deployment_id=2, peer_replid=r2) as mock:
                        mock.attach(n1)
                        # Write newer string + TTL and older string + TTL in DB 0.
                        mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 0, 0, h_newer, u2, r2, 1), "SET", "fl:newer", "ok")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_TTL_ONLY, 2, 0, 0, h_newer + 1, u2, r2, 2), "PEXPIREAT", "fl:newer", str(now_ms + 60000))
                        mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 0, 0, h_old, u2, r2, 3), "SET", "fl:old", "gone")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_TTL_ONLY, 2, 0, 0, h_old + 1, u2, r2, 4), "PEXPIREAT", "fl:old", str(now_ms + 60000))
                        # Write newer + older keys in DB 1.
                        mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 1, 0, h_newer, u2, r2, 5), "SET", "db1:newer", "ok1")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 1, 0, h_old, u2, r2, 6), "SET", "db1:old", "gone1")
                        wait_until(lambda: int(c1.aa_info()["ttl_meta_count"]) == 2, timeout=4.0, desc="ttl_meta=2")

                        # Inject older remote FLUSHALL and verify selective purge on both primary and HA replica.
                        mock.send_frame("AAFRAME", _hdr(AA_OP_DB_EPOCH, 2, 0, 0, h_flush, u2, r2, 7), "FLUSHALL")
                        wait_until(lambda: c1.cmd("GET", "fl:old") is None, timeout=4.0, desc="fl:old purged")
                        assert c1.cmd_str("GET", "fl:newer") == "ok"
                        assert int(c1.aa_info()["ttl_meta_count"]) == 1

                        wait_until(lambda: cr.cmd("GET", "fl:old") is None, timeout=5.0, desc="HA replica purged fl:old")
                        assert cr.cmd_str("GET", "fl:newer") == "ok", "HA replica wiped newer key on FLUSHALL"
                        c1.cmd("SELECT", "1")
                        cr.cmd("SELECT", "1")
                        assert c1.cmd_str("GET", "db1:newer") == "ok1"
                        assert c1.cmd("GET", "db1:old") is None
                        assert cr.cmd_str("GET", "db1:newer") == "ok1", "HA replica wiped db1:newer on FLUSHALL"
                        assert cr.cmd("GET", "db1:old") is None

                        c1.cmd("SELECT", "0")
                        cr.cmd("SELECT", "0")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_DB_EPOCH, 2, 0, 0, h_flush + 100, u2, r2, 8), "FLUSHDB")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 0, 0, h_old, u2, r2, 9), "SET", "fl:old2", "no")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 1, 0, h_old, u2, r2, 10), "SET", "db1:stale", "no")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_DB_EPOCH, 2, 0, 0, h_newer + 1000, u2, r2, 11), "FLUSHDB")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_DB_EPOCH, 2, 0, 0, h_flush + 500, u2, r2, 12), "FLUSHALL")
                        mock.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 0, 0, h_newer + 1100, u2, r2, 13), "SET", "d1:bar", "1")
                        wait_until(lambda: c1.cmd_str("GET", "d1:bar") == "1", timeout=4.0, desc="d1:bar")
                        assert c1.cmd("GET", "fl:old2") is None
                        time.sleep(0.2)
                        assert cr.cmd("GET", "fl:newer") is None
                        c1.cmd("SELECT", "1")
                        assert c1.cmd("GET", "db1:stale") is None
                        c1.cmd("SELECT", "0")
                        c1.cmd("SAVE")
        with ValkeyNode(data_dir=d1, deployment_id=1, load_crdt=True) as n1r:
            with MockAAPeerServer(u2, peer_deployment_id=2, peer_replid=r2) as mock_r:
                mock_r.attach(n1r)
                with n1r.client() as c1:
                    mock_r.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 0, 0, h_newer, u2, r2, 13), "SET", "db0:stale", "no")
                    mock_r.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 1, 0, h_flush + 200, u2, r2, 14), "SET", "db1:stale2", "no")
                    mock_r.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 2, 0, 0, h_newer + 2000, u2, r2, 15), "SET", "d1r:bar", "1")
                    wait_until(lambda: c1.cmd_str("GET", "d1r:bar") == "1", timeout=4.0, desc="d1r:bar")
                    assert c1.cmd("GET", "db0:stale") is None
                    c1.cmd("SELECT", "1")
                    assert c1.cmd("GET", "db1:stale2") is None
    print("  PASS T-D1a/D1b/D4-1")


def test_d2_d3_d4_cluster_flushslot() -> None:
    """D2/D3/D4: MIGRATESLOTS preserves FLUSHSLOT fence (incl. empty slot, AOF restart, HA failover), D3 merge purge."""
    with tempfile.TemporaryDirectory(prefix="aa-d2-") as td:
        s1_dir = Path(td) / "s1"
        s2_dir = Path(td) / "s2"
        s2_rep_dir = Path(td) / "s2_rep"
        s1_dir.mkdir()
        s2_dir.mkdir()
        s2_rep_dir.mkdir()
        with (
            ValkeyNode(data_dir=s1_dir, deployment_id=1, cluster_enabled=True, extra_args=["--appendonly", "yes"]) as s1,
            ValkeyNode(data_dir=s2_dir, deployment_id=1, cluster_enabled=True, extra_args=["--appendonly", "yes"]) as s2,
            ValkeyNode(data_dir=s2_rep_dir, deployment_id=1, cluster_enabled=True, extra_args=["--appendonly", "yes"]) as s2_rep,
        ):
            _cluster_meet_and_assign_slots(s1, s2)
            with s1.client() as c1, s2.client() as c2, s2_rep.client() as cr:
                s2_id = c2.cmd_str("CLUSTER", "MYID")
                c2.cmd("CLUSTER", "MEET", "127.0.0.1", str(s2_rep.port), str(s2_rep.bus_port))
                wait_until(lambda: s2_id in cr.cmd_str("CLUSTER", "NODES"), timeout=10.0, desc="s2_rep sees s2")
                cr.cmd("CLUSTER", "REPLICATE", s2_id)
                wait_until(lambda: "master_link_status:up" in cr.cmd_str("INFO", "replication"), timeout=10.0, desc="s2_rep synced")

                k42 = make_key_for_slot("d2", 42)
                c1.cmd("CLUSTER", "BUMPEPOCH")
                c1.cmd("SET", k42, "v42")
                c1.cmd("PEXPIRE", k42, "60000")
                assert c1.cmd("CLUSTER", "FLUSHSLOT", "42") == "OK"
                assert c1.cmd("CLUSTER", "FLUSHSLOT", "43") == "OK"
                assert int(c1.aa_info()["ttl_meta_count"]) == 0
                assert c1.cmd("CLUSTER", "MIGRATESLOTS", "SLOTSRANGE", "42", "43", "NODE", s2_id) == "OK"
                wait_until(
                    lambda: any(r[0] <= 42 <= r[1] and r[2][1] == s2.port for r in c2.cmd("CLUSTER", "SLOTS")),
                    timeout=10.0,
                    desc="slots 42-43 migrated to s2",
                )
                # Pre-flush stale frame on migrated slots must be rejected on s2.
                stale_hlc = hlc_pack(int(time.time() * 1000) - 60000, 1)
                fresh_hlc = hlc_pack(int(time.time() * 1000) + 100, 1)
                u3 = make_test_uuid(3)
                k43 = make_key_for_slot("d2e", 43)
                with MockAAPeerServer(u3, peer_deployment_id=3, peer_replid="3" * 40) as m3:
                    m3.attach(s2)
                    m3.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, stale_hlc, u3, "3" * 40, 1), "SET", k42, "resurrect42")
                    m3.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, stale_hlc, u3, "3" * 40, 2), "SET", k43, "resurrect43")
                    kb = make_key_for_slot("d2b", 42)
                    m3.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, fresh_hlc, u3, "3" * 40, 3), "SET", kb, "1")
                    wait_until(lambda: c2.cmd_str("GET", kb) == "1", timeout=4.0, desc="s2 barrier")
                    assert c2.cmd("GET", k42) is None and c2.cmd("GET", k43) is None

                # Fail over s2 -> s2_rep and verify fence holds on promoted HA replica.
                time.sleep(0.3)
                assert cr.cmd("CLUSTER", "FAILOVER", "FORCE") == "OK"
                wait_until(
                    lambda: any(r[0] <= 42 <= r[1] and r[2][1] == s2_rep.port for r in cr.cmd("CLUSTER", "SLOTS")),
                    timeout=10.0,
                    desc="s2_rep promoted",
                )
                with MockAAPeerServer(u3, peer_deployment_id=3, peer_replid="3" * 40) as m3f:
                    m3f.attach(s2_rep)
                    m3f.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, stale_hlc, u3, "3" * 40, 4), "SET", k42, "resurrect_after_fo")
                    m3f.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, stale_hlc, u3, "3" * 40, 5), "SET", k43, "resurrect_after_fo43")
                    kb2 = make_key_for_slot("d2c", 42)
                    m3f.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, fresh_hlc + 10, u3, "3" * 40, 6), "SET", kb2, "1")
                    wait_until(lambda: cr.cmd_str("GET", kb2) == "1", timeout=4.0, desc="s2_rep barrier")
                    assert cr.cmd("GET", k42) is None and cr.cmd("GET", k43) is None
        # Restart promoted s2_rep from AOF and confirm fence still holds.
        with ValkeyNode(
            data_dir=s2_rep_dir,
            deployment_id=1,
            cluster_enabled=True,
            extra_args=["--appendonly", "yes", "--cluster-require-full-coverage", "no"],
        ) as s2r:
            with s2r.client() as c2:
                wait_cluster_ok(c2, timeout=5.0)
                k42 = make_key_for_slot("d2", 42)
                k43 = make_key_for_slot("d2e", 43)
                stale_hlc = hlc_pack(int(time.time() * 1000) - 60000, 1)
                fresh_hlc = hlc_pack(int(time.time() * 1000) + 200, 1)
                u3 = make_test_uuid(3)
                with MockAAPeerServer(u3, peer_deployment_id=3, peer_replid="3" * 40) as m3r:
                    m3r.attach(s2r)
                    m3r.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, stale_hlc, u3, "3" * 40, 7), "SET", k42, "resurrect_after_aof")
                    m3r.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, stale_hlc, u3, "3" * 40, 8), "SET", k43, "resurrect_after_aof43")
                    kb3 = make_key_for_slot("d2d", 42)
                    m3r.send_frame("AAFRAME", _hdr(AA_OP_LWW_BLIND, 3, 0, 0, fresh_hlc, u3, "3" * 40, 9), "SET", kb3, "1")
                    wait_until(lambda: c2.cmd_str("GET", kb3) == "1", timeout=4.0, desc="s2r barrier")
                    assert c2.cmd("GET", k42) is None and c2.cmd("GET", k43) is None
    print("  PASS T-D2/D4-1")


def test_a2a_a2b_a3_live_info_and_config() -> None:
    """A2a/A2b/A3: Fenced peer no longer blocks pruning, dynamic cap config + reload past 4096, INFO metrics."""
    with tempfile.TemporaryDirectory(prefix="aa-a2b-") as td:
        d1 = Path(td) / "n1"
        d1.mkdir()
        u2, u3, u5 = make_test_uuid(2), make_test_uuid(3), make_test_uuid(5)
        r2, r3, r5 = "2" * 40, "3" * 40, "5" * 40
        with ValkeyNode(data_dir=d1, deployment_id=1, load_crdt=True, extra_args=["--aa-max-retired-writers", "100"]) as n1:
            with n1.client() as c1:
                info = c1.aa_info()
                for field in (
                    "retired_writers_count",
                    "retired_writers_cap",
                    "retired_writers_hard_cap",
                    "retired_writers_utilization_pct",
                    "crdt_fold_incomplete_writers",
                    "crdt_fold_incomplete_keys",
                ):
                    assert field in info, f"missing AA INFO field {field}"
                assert info["retired_writers_cap"] == "100"
                assert info["retired_writers_hard_cap"] == "262144"
                c1.cmd("CONFIG", "SET", "aa-max-retired-writers", "0")
                assert c1.aa_info()["retired_writers_cap"] == "262144"
                try:
                    c1.cmd("CONFIG", "SET", "aa-max-retired-writers", "262145")
                    raise AssertionError("expected error > 262144")
                except RespError:
                    pass
                c1.cmd("CONFIG", "SET", "aa-max-retired-writers", "100")

                # A2a: fenced u3, retired u2, healthy u5 -> u2 prunes while u3 stays fenced.
                r1 = info["aa_origin_replid"]
                e1 = int(info["aa_failover_epoch"])
                now_hlc = hlc_pack(int(time.time() * 1000), 1)
                p2, _ = open_authenticated_aa_peer(n1, u2, peer_deployment_id=2, replid=r2)
                p3, _ = open_authenticated_aa_peer(n1, u3, peer_deployment_id=3, replid=r3)
                p5, _ = open_authenticated_aa_peer(n1, u5, peer_deployment_id=5, replid=r5)
                try:
                    _send_aa_ack_v2(p2, u2, now_hlc, fmt_ack_v2_entry(n1.fetch_shard_id(), e1, r1, 0, now_hlc), r2, 0)
                    _send_aa_ack_v2(p3, u3, now_hlc, fmt_ack_v2_entry(n1.fetch_shard_id(), e1, r1, 0, now_hlc), r3, 0)
                    _send_aa_ack_v2(p5, u5, now_hlc, fmt_ack_v2_entry(n1.fetch_shard_id(), e1, r1, 0, now_hlc), r5, 0)
                    wait_until(lambda: u5 in c1.aa_info().get("origin_stable_horizon", ""), timeout=3.0, desc="peers registered")
                    assert c1.cmd("AA", "EJECT", u3) == "OK"
                    p2.close()
                    wait_until(lambda: _try_retire(c1, u2), timeout=3.0, desc="retire u2")
                    time.sleep(0.01)
                    c1.cmd("SET", "a2a:tick", "1")
                    fut_hlc = hlc_pack(int(time.time() * 1000) + 60000, 1)
                    _send_aa_ack_v2(
                        p5, u5, fut_hlc,
                        ",".join([
                            fmt_ack_v2_entry(n1.fetch_shard_id(), e1, r1, 0, fut_hlc),
                            fmt_ack_v2_entry(u5, 0, r5, 0, fut_hlc),
                        ]),
                        r5, 0,
                    )
                    wait_until(
                        lambda: int(c1.aa_info()["retired_writers_count"]) == 0,
                        timeout=6.0,
                        desc="A2a pruned u2 despite fenced u3",
                    )
                    assert u3 in parse_lineage_conf_v3(n1.lineage_path()).get("fenced_peers", "").split(",")
                finally:
                    p3.close()
                    p5.close()

        # A2b: rewrite aa-lineage.conf with 4100 retired writers (> 4096 old cap, > soft cap 100) and confirm clean boot.
        lin_path = d1 / "aa-lineage.conf"
        raw = lin_path.read_text(encoding="utf-8")
        rw_csv = ",".join(f"2@1@{i:016x}@100@0" for i in range(1, 4101))
        lines = []
        for ln in raw.splitlines():
            if ln.startswith("checksum "):
                continue
            if ln.startswith("retired_writers "):
                lines.append(f"retired_writers {rw_csv}")
            else:
                lines.append(ln)
        body = "\n".join(lines) + "\n"
        ck = crc64_valkey(body.encode("ascii"))
        lin_path.write_text(f"{body}checksum {ck:016x}\n", encoding="utf-8")
        with ValkeyNode(data_dir=d1, deployment_id=1, load_crdt=True, extra_args=["--aa-max-retired-writers", "100"]) as n1r:
            with n1r.client() as c1:
                assert int(c1.aa_info()["retired_writers_count"]) == 4100
    print("  PASS T-A2a/A2b/A3-1")


def _try_retire(c, sid: str) -> bool:
    try:
        return c.cmd_str("AA", "STREAM", "RETIRE", sid) == "OK"
    except RespError:
        return False


def _pack_pn_v3_overflow_state(dep_ret: int, replid_ret: str, dep_live: int, replid_live: str, p_hlc: int) -> bytes:
    """Pack a valid PN_STATE_VERSION=3 state whose retired slot overflows archived_base on fold.

    Total value is INT128_MAX - 10 (archived_base + 20 - 20), which merges cleanly;
    folding only the retired +20 slot into archived_base overflows INT128_MAX.
    """
    ab = (1 << 127) - 11
    out = bytearray()
    out += struct.pack("<BBQH", 3, 0x08, 0, 0)
    out += struct.pack("<QQQHQ", ab & ((1 << 64) - 1), ab >> 64, 0, 0, 0)
    out += struct.pack("<H", 2)
    # Put live -20 slot first so pnEvalRawChecked stays <= INT128_MAX while merging;
    # folding the retired +20 slot alone into archived_base overflows INT128_MAX.
    out += struct.pack(
        "<HQQQQQQQQ",
        dep_live,
        0,
        replid_tag64(replid_live),
        0,
        p_hlc,
        0,
        0,
        20,
        0,
    )
    out += struct.pack(
        "<HQQQQQQQQ",
        dep_ret,
        0,
        replid_tag64(replid_ret),
        p_hlc,
        0,
        20,
        0,
        0,
        0,
    )
    return bytes(out)


def test_d3_live_cluster_fullsync_merge_purge() -> None:
    """Live cluster FULLSYNC_AA merge purges pre-flush keys in slot 77 while keeping newer keys."""
    assert crc16_slot("fsm{78296}") == 77
    assert crc16_slot("keep{78296}") == 77
    with (
        ValkeyNode(deployment_id=1, cluster_enabled=True) as n1,
        ValkeyNode(deployment_id=2, cluster_enabled=True) as n2,
    ):
        with n1.client() as c1, n2.client() as c2:
            c1.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            c2.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
            wait_cluster_ok(c1, timeout=10.0)
            wait_cluster_ok(c2, timeout=10.0)
            c2.cmd("SET", "fsm{78296}", "stale")
            time.sleep(0.02)
            assert c1.cmd("CLUSTER", "FLUSHSLOT", "77") == "OK"
            time.sleep(0.02)
            c2.cmd("SET", "keep{78296}", "fresh")
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", n1.port, n1.fetch_shard_id()) == "OK"
            wait_until(
                lambda: c2.cmd("GET", "fsm{78296}") is None,
                timeout=8.0,
                desc="FULLSYNC_AA merge purged stale slot 77 key",
            )
            assert c2.cmd_str("GET", "keep{78296}") == "fresh"
    print("  PASS T-D3-1 live_cluster_fullsync_merge_purge")


def test_a3_live_pc_bad_overflow() -> None:
    """Exercise ValkeyModuleAAGcHorizon v2 callback through the loaded CRDT module on overflow."""
    with ValkeyNode(deployment_id=1, load_crdt=True) as n1:
        u1 = n1.fetch_shard_id()
        u2, u3, u5 = make_test_uuid(2), make_test_uuid(3), make_test_uuid(5)
        r2, r3, r5 = "2" * 40, "3" * 40, "5" * 40
        with n1.client() as c1:
            info = c1.aa_info()
            r1 = info["aa_origin_replid"]
            e1 = int(info["aa_failover_epoch"])
            now_hlc = hlc_pack(int(time.time() * 1000), 1)
            p2, _ = open_authenticated_aa_peer(n1, u2, peer_deployment_id=2, replid=r2)
            p3, _ = open_authenticated_aa_peer(n1, u3, peer_deployment_id=3, replid=r3)
            p5, _ = open_authenticated_aa_peer(n1, u5, peer_deployment_id=5, replid=r5)
            try:
                _send_aa_ack_v2(p2, u2, now_hlc, fmt_ack_v2_entry(u1, e1, r1, 0, now_hlc), r2, 0)
                _send_aa_ack_v2(p3, u3, now_hlc, fmt_ack_v2_entry(u1, e1, r1, 0, now_hlc), r3, 0)
                _send_aa_ack_v2(p5, u5, now_hlc, fmt_ack_v2_entry(u1, e1, r1, 0, now_hlc), r5, 0)
                wait_until(lambda: u5 in c1.aa_info().get("origin_stable_horizon", ""), timeout=3.0, desc="peers ready")
                # Inject valid PN-Counter state whose retired u3 slot (+20) overflows archived_base (INT128_MAX - 10)
                # while live u5 (-20) keeps the total value in range.
                # Reuse u5 (already in known_peers via inbound p5) so we do not add a phantom peer.
                with MockAAPeerServer(u5, peer_deployment_id=5, peer_replid=r5) as m9:
                    m9.attach(n1)
                    st = _pack_pn_v3_overflow_state(3, r3, 5, r5, now_hlc)
                    h_st = _hdr(0x05, 3, 0, 1 << 8, now_hlc, u3, r3, 1)
                    m9.send_frame("AAFRAME", h_st, "pc:bad", st)
                    # Seed a healthy counter on u2 so u2 is registered independently in retired_writers.
                    h_ok = _hdr(0x05, 2, 0, 1 << 8, now_hlc, u2, r2, 1)
                    st_ok = struct.pack("<BBQH H HQQQQQQQQ", 3, 0, 0, 0, 1, 2, 0, replid_tag64(r2), now_hlc, 0, 1, 0, 0, 0)
                    m9.send_frame("AAFRAME", h_ok, "pc:ok", st_ok)
                    wait_until(lambda: c1.cmd("EXISTS", "pc:ok") == 1, timeout=4.0, desc="pc:ok applied")
                p2.close()
                p3.close()
                wait_until(lambda: _try_retire(c1, u2) and _try_retire(c1, u3), timeout=4.0, desc="retire u2 and u3")
                time.sleep(0.01)
                c1.cmd("SET", "a3:tick", "1")
                fut_hlc = hlc_pack(int(time.time() * 1000) + 60000, 1)
                _send_aa_ack_v2(
                    p5, u5, fut_hlc,
                    ",".join([
                        fmt_ack_v2_entry(u1, e1, r1, 0, fut_hlc),
                        fmt_ack_v2_entry(u5, 0, r5, 0, fut_hlc),
                    ]),
                    r5, 0,
                )
                wait_until(
                    lambda: int(c1.aa_info()["retired_writers_count"]) == 1,
                    timeout=6.0,
                    desc="unrelated retired u2 pruned",
                )
                time.sleep(1.0)
                ai = c1.aa_info()
                assert int(ai["retired_writers_count"]) == 1, f"overflowing u3 was not pinned: {ai}"
                assert int(ai["crdt_fold_incomplete_writers"]) >= 1, f"missing incomplete writer count: {ai}"
                assert int(ai["crdt_fold_incomplete_keys"]) == 1, f"expected 1 incomplete key: {ai}"
            finally:
                p5.close()
    print("  PASS T-A3-1 live_pc_bad_overflow")


def main() -> int:
    test_c10_hash_reset_and_type_clash_expiry()
    test_b7_hub_restart_psync_matrix()
    test_b5_ack_ver_2_validation()
    test_d1a_d1b_d4_standalone_flush()
    test_d2_d3_d4_cluster_flushslot()
    test_d3_live_cluster_fullsync_merge_purge()
    test_a2a_a2b_a3_live_info_and_config()
    test_a3_live_pc_bad_overflow()
    print("PASS test_wave_a_e2e (8/8)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

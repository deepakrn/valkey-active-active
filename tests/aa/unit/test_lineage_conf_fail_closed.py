#!/usr/bin/env python3
"""Focused fail-closed boot and reconciliation tests for aa-lineage.conf v3.

Uses tests/aa/aa_testlib.py directly (requires valkey-server only).
"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    ValkeyNode,
    crc64_valkey,
    is_valid_cluster_shard_id,
    make_key_for_slot,
    parse_lineage_conf_v3,
    run_server_expect_exit,
    wait_cluster_ok,
)


def resign_v3(raw: bytes) -> bytes:
    body = raw.rsplit(b"checksum ", 1)[0]
    ck = crc64_valkey(body)
    return body + f"checksum {ck:016x}\n".encode("ascii")


def main() -> int:
    # 1. CME mode creates # AA-LINEAGE-V3 (epoch_mode cluster, no failover_epoch),
    #    refuses missing file on non-empty dir, refuses forbidden failover_epoch.
    with tempfile.TemporaryDirectory(prefix="aa-lin-cme-") as td:
        d = Path(td)
        n1 = ValkeyNode(data_dir=d, deployment_id=1, cluster_enabled=True)
        try:
            n1.start()
            s1 = n1.fetch_shard_id()
            lin_path = n1.lineage_path()
            parsed = parse_lineage_conf_v3(lin_path)
            assert parsed["epoch_mode"] == "cluster"
            assert parsed["shard_id"] == s1 and is_valid_cluster_shard_id(s1)
            with n1.client() as c:
                assert c.cmd_str("CLUSTER", "MYSHARDID") == s1
                c.cmd("CLUSTER", "ADDSLOTSRANGE", "0", "16383")
                wait_cluster_ok(c)
                c.cmd("SET", make_key_for_slot("lin", 1), "v")
                c.cmd("SAVE")
            saved_lin = lin_path.read_bytes()
        finally:
            n1.stop(cleanup_dir=False)

        lin_path.unlink()
        rc_miss, log_miss = run_server_expect_exit(d, deployment_id=1, cluster_enabled=True)
        assert rc_miss == 1, f"expected rc=1 on missing lineage, got {rc_miss}: {log_miss}"
        assert "lineage" in log_miss.lower()

        bad_field = resign_v3(saved_lin.replace(b"epoch_mode cluster\n", b"epoch_mode cluster\nfailover_epoch 9\n"))
        lin_path.write_bytes(bad_field)
        rc_bad, _ = run_server_expect_exit(d, deployment_id=1, cluster_enabled=True)
        assert rc_bad == 1, f"expected rc=1 on failover_epoch in cluster mode, got {rc_bad}"

        lin_path.write_bytes(saved_lin.replace(b"region_id 1\n", b"region_id 2\n"))
        rc_ck, _ = run_server_expect_exit(d, deployment_id=1, cluster_enabled=True)
        assert rc_ck == 1, f"expected rc=1 on bad checksum, got {rc_ck}"

        lin_path.write_bytes(saved_lin)
        rc_reg, _ = run_server_expect_exit(d, deployment_id=2, cluster_enabled=True)
        assert rc_reg == 1, f"expected rc=1 on deployment_id mismatch, got {rc_reg}"

        # Unknown key `deployment_id 1` inside # AA-LINEAGE-V3 must fail closed even with valid CRC64.
        bad_key = resign_v3(saved_lin.replace(b"region_id 1\n", b"deployment_id 1\n"))
        lin_path.write_bytes(bad_key)
        rc_uk, _ = run_server_expect_exit(d, deployment_id=1, cluster_enabled=True)
        assert rc_uk == 1, f"expected rc=1 on unknown V3 key deployment_id, got {rc_uk}"
        print("  PASS cluster_lineage_v3_fail_closed")

    # 2. Standalone mode rejects V1/V2, accepts valid V3 restart, rejects tampered epoch.
    with tempfile.TemporaryDirectory(prefix="aa-lin-st-") as td:
        ds = Path(td)
        ns = ValkeyNode(data_dir=ds, deployment_id=1)
        try:
            ns.start()
            with ns.client() as cs:
                cs.cmd("SET", "st:k", "v")
                cs.cmd("SAVE")
            parsed_st = parse_lineage_conf_v3(ns.lineage_path())
            assert parsed_st["epoch_mode"] == "standalone"
            saved_st = ns.lineage_path().read_bytes()
        finally:
            ns.stop(cleanup_dir=False)

        for legacy in (b"# AA-LINEAGE-V1\n", b"# AA-LINEAGE-V2\n"):
            ns.lineage_path().write_bytes(legacy)
            rc_leg, _ = run_server_expect_exit(ds, deployment_id=1)
            assert rc_leg == 1, f"expected rc=1 on legacy {legacy!r}, got {rc_leg}"

        ns.lineage_path().write_bytes(saved_st.replace(b"failover_epoch 0\n", b"failover_epoch 9\n"))
        rc_tamper, _ = run_server_expect_exit(ds, deployment_id=1)
        assert rc_tamper == 1, f"expected rc=1 on tampered failover_epoch, got {rc_tamper}"

        ns.lineage_path().write_bytes(saved_st)
        ns2 = ValkeyNode(data_dir=ds, deployment_id=1)
        try:
            ns2.start()
            with ns2.client() as cs:
                assert cs.cmd_str("GET", "st:k") == "v"
        finally:
            ns2.stop(cleanup_dir=False)
        print("  PASS standalone_lineage_v3_legacy_reject_and_restart")

    print("PASS test_lineage_conf_fail_closed (2/2)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

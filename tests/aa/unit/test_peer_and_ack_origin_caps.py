#!/usr/bin/env python3
"""Live-server tests for aa-max-known-peers, aa-max-acked-origins, and AA PEER ADD dup-vs-cap order."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import RespError, ValkeyNode, make_test_uuid, run_server_expect_exit  # noqa: E402


def main() -> int:
    # 1. Config bounds (0..65536), soft cap, dup-before-cap precedence, UUID-less cap, and INFO counters.
    with tempfile.TemporaryDirectory(prefix="aa-caps-") as td:
        with ValkeyNode(
            data_dir=Path(td),
            deployment_id=1,
            extra_args=["--aa-max-known-peers", "2", "--aa-max-acked-origins", "4"],
        ) as n:
            with n.client() as c:
                info = c.aa_info()
                assert info["aa_known_peers_cap_reject_total"] == "0"
                assert info["aa_acked_origins_cap_reject_total"] == "0"

                u2, u3, u4 = make_test_uuid(2), make_test_uuid(3), make_test_uuid(4)
                assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", "21002", u2) == "OK"
                assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", "21003", u3) == "OK"

                # Duplicate check MUST fire before soft cap check.
                try:
                    c.cmd("AA", "PEER", "ADD", "127.0.0.1", "21002", u2)
                    raise AssertionError("expected duplicate error")
                except RespError as exc:
                    assert "duplicate" in str(exc).lower(), str(exc)
                assert c.aa_info()["aa_known_peers_cap_reject_total"] == "0"

                # Brand-new 3rd UUID peer hits soft cap and bumps counter.
                try:
                    c.cmd("AA", "PEER", "ADD", "127.0.0.1", "21004", u4)
                    raise AssertionError("expected cap error")
                except RespError as exc:
                    assert "cap" in str(exc).lower(), str(exc)
                assert int(c.aa_info()["aa_known_peers_cap_reject_total"]) == 1

                # UUID-less link also respects soft cap.
                try:
                    c.cmd("AA", "PEER", "ADD", "127.0.0.1", "21005")
                    raise AssertionError("expected UUID-less cap error")
                except RespError as exc:
                    assert "cap" in str(exc).lower(), str(exc)
                assert int(c.aa_info()["aa_known_peers_cap_reject_total"]) == 2

                # Out-of-range CONFIG SET rejected; 0 (= hard cap) allowed.
                try:
                    c.cmd("CONFIG", "SET", "aa-max-known-peers", "65537")
                    raise AssertionError("expected config range error")
                except RespError:
                    pass
                assert c.cmd("CONFIG", "SET", "aa-max-known-peers", "0") == "OK"
                assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", "21004", u4) == "OK"
                assert c.cmd("CONFIG", "SET", "aa-max-known-peers", "1") == "OK"
                assert len(c.cmd("AA", "PEER", "LIST")) == 3
    print("  PASS live_peer_caps_and_dup_precedence")

    # 2. aa-lineage.conf with > 65536 fenced_peers fails closed on boot.
    with tempfile.TemporaryDirectory(prefix="aa-cap-boot-") as td:
        d = Path(td)
        from aa_testlib import crc64_valkey
        # Build a valid V3 lineage file carrying 65,537 fenced_peers (exceeds AA_MAX_KNOWN_PEERS_HARD).
        sid = make_test_uuid(1)
        fenced = ",".join(make_test_uuid(i) for i in range(2, 65539))
        body = (
            "# AA-LINEAGE-V3\n"
            "version 3\n"
            "region_id 1\n"
            f"shard_id {sid}\n"
            "epoch_mode standalone\n"
            "failover_epoch 0\n"
            "prev_failover_epoch 0\n"
            f"origin_replid {'a' * 40}\n"
            f"origin_replid2 {'0' * 40}\n"
            "second_replid_offset 0\n"
            "gc_floor_hlc 0\n"
            "hist_count 0\n"
            "force_fullsync_peers -\n"
            f"fenced_peers {fenced}\n"
            "retired_streams -\n"
            "retired_writers -\n"
            "zombie_fenced 0\n"
            "zombie_write_fenced 0\n"
        )
        csum = crc64_valkey(body.encode("utf-8"), 0)
        (d / "aa-lineage.conf").write_text(body + f"checksum {csum:016x}\n", encoding="utf-8")
        rc, out = run_server_expect_exit(
            d,
            deployment_id=1,
            shard_uuid=sid,
            timeout=15.0,
        )
        assert rc != 0, f"expected boot failure on >65536 peers, got rc=0 ({out})"
    print("  PASS lineage_conf_over_hard_cap_fails_closed")

    print("PASS test_peer_and_ack_origin_caps (2/2 live server cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

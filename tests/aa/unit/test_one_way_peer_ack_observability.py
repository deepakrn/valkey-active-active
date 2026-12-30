#!/usr/bin/env python3
"""Tests for one-way peer ack observability (ack_state=ok|fwd|pending|missing)."""

from __future__ import annotations

from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import ValkeyNode, wait_until  # noqa: E402


def _peer_line(c, target_sid: str) -> str:
    for line in c.cmd_str("AA", "PEER", "LIST"):
        if f"shard_id={target_sid}" in line:
            return line
    return ""


def main() -> int:
    # 1. One-way D2 -> D1 reports peer-ack-missing / ack_state=missing; reciprocal ADD clears to none / ok.
    with (
        ValkeyNode(deployment_id=1, extra_args=["--aa-peer-eject-timeout-ms", "900"]) as d1,
        ValkeyNode(deployment_id=2, extra_args=["--aa-peer-eject-timeout-ms", "900"]) as d2,
    ):
        s1, s2 = d1.fetch_shard_id(), d2.fetch_shard_id()
        with d1.client() as c1, d2.client() as c2:
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, s1) == "OK"
            wait_until(lambda: "state=9 " in _peer_line(c2, s1), timeout=6.0, desc="d2->d1 ONLINE")
            wait_until(
                lambda: "last_error=peer-ack-missing" in _peer_line(c2, s1)
                and "ack_state=missing" in _peer_line(c2, s1),
                timeout=6.0,
                desc="d2->d1 detects missing reciprocal ack",
            )
            # Confirm INFO replication_aa peer0 carries ack_state=missing and ack_recv_ms=-1.
            info_txt = c2.cmd_str("INFO", "replication_aa")
            assert "ack_state=missing" in info_txt and "ack_recv_ms=-1" in info_txt, info_txt

            # Warning logged only once per ONLINE session.
            time.sleep(0.5)
            warn_cnt = d2.read_log().count("missing reciprocal aa-ack")
            assert warn_cnt == 1, f"expected 1 warning, got {warn_cnt}"

            # Adding reciprocal link clears to none / ok.
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, s2) == "OK"
            wait_until(
                lambda: "last_error=none" in _peer_line(c2, s1)
                and "ack_state=ok" in _peer_line(c2, s1),
                timeout=6.0,
                desc="reciprocal ack clears peer-ack-missing",
            )
            info_txt2 = c2.cmd_str("INFO", "replication_aa")
            assert "ack_state=ok" in info_txt2, info_txt2

            # 2. Bidir -> one-way transition with stale has_direct_ack==1 flips back to missing!
            assert c1.cmd("AA", "PEER", "DEL", "127.0.0.1", d2.port) == "OK"
            wait_until(
                lambda: "last_error=peer-ack-missing" in _peer_line(c2, s1)
                and "ack_state=missing" in _peer_line(c2, s1),
                timeout=6.0,
                desc="bidir->one-way flips stale direct ack to missing",
            )
    print("  PASS one_way_and_bidir_regression_observability")

    # 3. Unidirectional 3-node ring reports ack_state=fwd (no false peer-ack-missing) under tau_eject=900 ms.
    with (
        ValkeyNode(deployment_id=1, extra_args=["--aa-peer-eject-timeout-ms", "900"]) as d1,
        ValkeyNode(deployment_id=2, extra_args=["--aa-peer-eject-timeout-ms", "900"]) as d2,
        ValkeyNode(deployment_id=3, extra_args=["--aa-peer-eject-timeout-ms", "900"]) as d3,
    ):
        s1, s2, s3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
        with d1.client() as c1, d2.client() as c2, d3.client() as c3:
            # Ring: d2 pulls d1, d3 pulls d2, d1 pulls d3.
            assert c2.cmd("AA", "PEER", "ADD", "127.0.0.1", d1.port, s1) == "OK"
            assert c3.cmd("AA", "PEER", "ADD", "127.0.0.1", d2.port, s2) == "OK"
            assert c1.cmd("AA", "PEER", "ADD", "127.0.0.1", d3.port, s3) == "OK"
            wait_until(
                lambda: "ack_state=fwd" in _peer_line(c2, s1),
                timeout=8.0,
                desc="ring d2->d1 reaches ack_state=fwd",
            )
            assert "last_error=none" in _peer_line(c2, s1), _peer_line(c2, s1)
    print("  PASS unidirectional_ring_ack_state_fwd")

    print("PASS test_one_way_peer_ack_observability (2/2 suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

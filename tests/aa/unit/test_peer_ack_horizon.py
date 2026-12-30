#!/usr/bin/env python3
"""Verify per-stream durable acks and lagging-peer stability horizon clamping."""

from __future__ import annotations

import sys
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    RespError,
    ValkeyNode,
    encode_aa_ack_v2,
    encode_resp,
    fmt_ack_v2_entry,
    hlc_pack,
    make_test_uuid,
    open_authenticated_aa_peer,
    parse_v_repl2,
    wait_until,
)


def parse_kv_map(raw: str) -> dict[str, int]:
    if not raw or raw == "-":
        return {}
    out: dict[str, int] = {}
    for item in raw.split(","):
        k, v = item.split("=", 1)
        out[k] = int(v)
    return out


def main() -> int:
    node = ValkeyNode(deployment_id=1)
    peer_b_sock = None
    peer_c_sock = None
    try:
        node.start()
        with node.client() as c:
            bad_uuid = make_test_uuid(2)
            try:
                c.cmd("REPLCONF", "aa-ack", bad_uuid, str(hlc_pack(1000, 0)), "none")
                raise AssertionError("Expected error on unauthenticated REPLCONF aa-ack")
            except RespError:
                pass

            c.cmd("SET", "k:ack", "v1")
            info = c.aa_info()
            self_sid = info["aa_shard_id"]
            self_replid = info["aa_origin_replid"]
            self_epoch = int(info["aa_failover_epoch"])
            self_hlc = int(info["last_hlc"])
            vr2 = parse_v_repl2(info.get("v_repl2", ""))
            self_off = vr2[self_sid][3]
            assert self_hlc > 0 and self_off > 0

        uuid_b = make_test_uuid(2)
        uuid_c = make_test_uuid(3)
        replid_b = "b" * 40
        replid_c = "c" * 40
        peer_b_sock, _ = open_authenticated_aa_peer(node, uuid_b, peer_deployment_id=2, replid=replid_b)
        peer_c_sock, _ = open_authenticated_aa_peer(node, uuid_c, peer_deployment_id=3, replid=replid_c)

        low_hlc = max(1, self_hlc - 10000)
        mid_hlc = self_hlc - 2000
        high_hlc = self_hlc

        def send_ack(sock, peer_id: str, peer_replid: str, hlc: int) -> None:
            v_repl = ",".join([
                fmt_ack_v2_entry(self_sid, self_epoch, self_replid, self_off, hlc),
                fmt_ack_v2_entry(uuid_b, 0, replid_b, 0, hlc),
                fmt_ack_v2_entry(uuid_c, 0, replid_c, 0, hlc),
            ])
            sock.send_raw(encode_aa_ack_v2(peer_id, hlc, v_repl, peer_replid, 0))

        send_ack(peer_b_sock, uuid_b, replid_b, high_hlc)
        send_ack(peer_c_sock, uuid_c, replid_c, low_hlc)

        def check_pinned() -> bool:
            with node.client() as c:
                info = c.aa_info()
                osh = parse_kv_map(info.get("origin_stable_horizon", ""))
                rsh = parse_kv_map(info.get("region_stable_horizon", ""))
                return (
                    osh.get(self_sid) == low_hlc
                    and rsh.get("1") == low_hlc
                    and int(info.get("stable_horizon_hlc", "0")) == low_hlc
                )

        wait_until(check_pinned, timeout=3.0, desc="lagging peer C pins origin/region/global horizon")

        # Advance lagging peer C to mid_hlc; floor advances strictly to mid_hlc.
        send_ack(peer_c_sock, uuid_c, replid_c, mid_hlc)

        def check_advanced() -> bool:
            with node.client() as c:
                info = c.aa_info()
                osh = parse_kv_map(info.get("origin_stable_horizon", ""))
                rsh = parse_kv_map(info.get("region_stable_horizon", ""))
                return (
                    osh.get(self_sid) == mid_hlc
                    and rsh.get("1") == mid_hlc
                    and int(info.get("stable_horizon_hlc", "0")) == mid_hlc
                )

        wait_until(check_advanced, timeout=3.0, desc="horizon advances only when lagging peer C advances")

        # Mismatched shard_id on peer C's link must not advance the floor.
        send_ack(peer_c_sock, uuid_b, replid_b, high_hlc + 999999)
        time.sleep(0.15)
        with node.client() as c:
            info = c.aa_info()
            assert int(info.get("stable_horizon_hlc", "0")) == mid_hlc, f"spoofed ack moved horizon: {info}"

        print("PASS test_peer_ack_horizon (3/3 checks)")
        return 0
    finally:
        if peer_b_sock:
            peer_b_sock.close()
        if peer_c_sock:
            peer_c_sock.close()
        node.stop()


if __name__ == "__main__":
    raise SystemExit(main())

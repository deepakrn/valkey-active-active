#!/usr/bin/env python3
"""Live-server tests for emergency-eject forward-progress tracking vs heartbeat liveness."""

from __future__ import annotations

import sys
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    ValkeyNode,
    encode_aa_ack_v2,
    fmt_ack_v2_entry,
    make_test_uuid,
    open_authenticated_aa_peer,
    parse_v_repl2,
    wait_until,
)


def parse_peer_list(lines: list[str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for line in lines:
        fields: dict[str, str] = {}
        for part in line.split():
            if "=" in part:
                k, v = part.split("=", 1)
                fields[k] = v
        sid = fields.get("shard_id")
        if sid:
            out[sid] = fields
    return out


def main() -> int:
    node = ValkeyNode(
        deployment_id=1,
        extra_args=[
            "--aa-max-tombstone-bytes", "16384",
            "--aa-emergency-eject-min-silence-ms", "800",
            "--aa-eject-cooldown-ms", "400",
            "--hz", "50",
        ],
    )
    p2 = None
    p4 = None
    try:
        node.start()
        u2 = make_test_uuid(2)
        u4 = make_test_uuid(4)
        u_unk = make_test_uuid(99)
        r2 = "2" * 40
        r4 = "4" * 40
        p2, _ = open_authenticated_aa_peer(node, u2, peer_deployment_id=2, replid=r2)
        p4, _ = open_authenticated_aa_peer(node, u4, peer_deployment_id=4, replid=r4)

        with node.client() as c:
            for i in range(600):
                k = f"eject:k:{i:04d}"
                c.cmd("SET", k, "v")
                c.cmd("DEL", k)
            # Advance self_hlc strictly past the last tombstone so strict '< safe_h' drains all 600.
            c.cmd("SET", "eject:sentinel", "1")
            info = c.aa_info()
            self_sid = info["aa_shard_id"]
            self_replid = info["aa_origin_replid"]
            self_epoch = int(info["aa_failover_epoch"])
            self_hlc = int(info["last_hlc"])
            vr2 = parse_v_repl2(info["v_repl2"])
            self_off = vr2[self_sid][3]
            assert int(info["tombstone_mem_bytes"]) >= 16384

        # u2 spams frozen/spoofed acks (unknown UUID, 0@0 epoch bump, inflated global hlc).
        # u4 stays caught up on self_sid.
        deadline = time.time() + 3.2
        epoch2 = 1
        inflated = self_hlc + 1000
        while time.time() < deadline:
            inflated += 100
            epoch2 += 1
            v2_frozen = ",".join([
                fmt_ack_v2_entry(u2, epoch2, r2, 0, 0),
                fmt_ack_v2_entry(u_unk, 1, r2, 999, inflated),
            ])
            p2.send_raw(encode_aa_ack_v2(u2, inflated, v2_frozen, r2, epoch2))

            v4_caught_up = ",".join([
                fmt_ack_v2_entry(self_sid, self_epoch, self_replid, self_off, self_hlc),
                fmt_ack_v2_entry(u4, 0, r4, 0, self_hlc),
            ])
            p4.send_raw(encode_aa_ack_v2(u4, self_hlc, v4_caught_up, r4, 0))
            time.sleep(0.15)

        def check_ejected() -> bool:
            with node.client() as c:
                peers = parse_peer_list(c.cmd_str("AA", "STREAM", "LIST"))
                if u2 not in peers or u4 not in peers:
                    return False
                return peers[u2].get("active") == "0" and peers[u2].get("fenced") == "1"

        wait_until(check_ejected, timeout=4.0, desc="frozen/spoofed peer u2 ejected despite heartbeats")
        with node.client() as c:
            peers = parse_peer_list(c.cmd_str("AA", "STREAM", "LIST"))
            assert peers[u4].get("active") == "1" and peers[u4].get("fenced") == "0", peers[u4]
            # Tombstones should drain once the stalled peer is fenced.
            wait_until(
                lambda: int(c.aa_info()["tombstone_count"]) == 0,
                timeout=4.0,
                desc="tombstones drained after stalling peer ejection",
            )
            assert int(c.aa_info()["tombstone_mem_bytes"]) == 0

        print("PASS test_emergency_eject_progress (2/2 checks)")
        return 0
    finally:
        if p2:
            p2.close()
        if p4:
            p4.close()
        node.stop()


if __name__ == "__main__":
    raise SystemExit(main())

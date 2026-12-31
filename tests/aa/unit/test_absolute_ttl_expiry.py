#!/usr/bin/env python3
"""Live valkey-server test for AA_OP_TOMBSTONE, AA_OP_TTL_ONLY, and local expiry tombstones."""

from __future__ import annotations

import sys
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_OP_LWW_BLIND,
    AA_OP_TOMBSTONE,
    AA_OP_TTL_ONLY,
    MockAAPeerServer,
    ValkeyNode,
    hlc_pack,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    wait_until,
)

UUID_R2 = make_test_uuid(2)
REPLID_R2 = "2" * 40


def hdr(op_type: int, hlc: int) -> bytes:
    return pack_aaframe_hdr_v4(op_type, 2, 0, 0, hlc, UUID_R2, origin_replid=REPLID_R2)


def main() -> None:
    now_ms = int(time.time() * 1000)
    with ValkeyNode(deployment_id=1) as node:
        with MockAAPeerServer(UUID_R2, peer_deployment_id=2, peer_replid=REPLID_R2) as mock:
            mock.attach(node)
            with node.client() as c:
                # 1. Local expiry records tombstone so stale LWW write cannot resurrect it.
                mock.send_frame("AAFRAME", hdr(AA_OP_LWW_BLIND, hlc_pack(now_ms + 100)), "SET", "expk", "alive", "PXAT", str(now_ms + 250))
                wait_until(lambda: c.cmd("EXISTS", "expk") == 1, timeout=4.0, desc="expk created")
                time.sleep(0.45)
                assert c.cmd("GET", "expk") is None
                mock.send_frame("AAFRAME", hdr(AA_OP_LWW_BLIND, hlc_pack(now_ms + 50)), "SET", "expk", "resurrected")
                mock.send_frame("AAFRAME", hdr(AA_OP_LWW_BLIND, hlc_pack(now_ms + 500, 1)), "SET", "dk", "val")
                wait_until(lambda: c.cmd_str("GET", "dk") == "val", timeout=4.0, desc="dk created")
                assert c.cmd("GET", "expk") is None
                print("  PASS local_expiry_records_tombstone")

                # 2. AA_OP_TOMBSTONE deletes live key, loses to newer key, wins equal tie.
                t_hlc = hlc_pack(now_ms + 500, 1)
                mock.send_frame("AAFRAME", hdr(AA_OP_TOMBSTONE, hlc_pack(now_ms + 400, 1)), "DEL", "dk")
                mock.send_frame("AAFRAME", hdr(AA_OP_LWW_BLIND, hlc_pack(now_ms + 450, 1)), "SET", "bar1", "1")
                wait_until(lambda: c.cmd_str("GET", "bar1") == "1", timeout=4.0, desc="bar1")
                assert c.cmd_str("GET", "dk") == "val"
                # Equal (hlc, deployment_id): TOMBSTONE (rank 3) beats LIVE_STR (rank 1).
                mock.send_frame("AAFRAME", hdr(AA_OP_TOMBSTONE, t_hlc), "DEL", "dk")
                wait_until(lambda: c.cmd("GET", "dk") is None, timeout=4.0, desc="dk deleted")
                print("  PASS tombstone_ordering_and_tiebreak")

                # 3. AA_OP_TTL_ONLY applies PEXPIREAT/PERSIST and never resurrects tombstoned key.
                mock.send_frame("AAFRAME", hdr(AA_OP_TTL_ONLY, hlc_pack(now_ms + 200)), "PEXPIREAT", "dk", str(now_ms + 60000))
                mock.send_frame("AAFRAME", hdr(AA_OP_LWW_BLIND, hlc_pack(now_ms + 600)), "SET", "tk", "tv")
                wait_until(lambda: c.cmd_str("GET", "tk") == "tv", timeout=4.0, desc="tk created")
                assert c.cmd("GET", "dk") is None

                exp1 = now_ms + 40000
                exp2 = now_ms + 80000
                mock.send_frame("AAFRAME", hdr(AA_OP_TTL_ONLY, hlc_pack(now_ms + 550)), "PEXPIREAT", "tk", str(exp1))
                mock.send_frame("AAFRAME", hdr(AA_OP_LWW_BLIND, hlc_pack(now_ms + 610)), "SET", "bar2", "1")
                wait_until(lambda: c.cmd_str("GET", "bar2") == "1", timeout=4.0, desc="bar2")
                assert c.cmd("PTTL", "tk") == -1

                ttl_tie = hlc_pack(now_ms + 700)
                mock.send_frame("AAFRAME", hdr(AA_OP_TTL_ONLY, ttl_tie), "PEXPIREAT", "tk", str(exp1))
                mock.send_frame("AAFRAME", hdr(AA_OP_TTL_ONLY, ttl_tie), "PEXPIREAT", "tk", str(exp2))
                wait_until(lambda: int(c.cmd("PTTL", "tk")) > 50000, timeout=4.0, desc="tk later ttl wins")

                mock.send_frame("AAFRAME", hdr(AA_OP_TTL_ONLY, hlc_pack(now_ms + 800)), "PERSIST", "tk")
                wait_until(lambda: c.cmd("PTTL", "tk") == -1, timeout=4.0, desc="tk persisted")
                print("  PASS ttl_only_ordering_and_persist")

    print("PASS test_absolute_ttl_expiry (3/3 live server cases)")


if __name__ == "__main__":
    main()

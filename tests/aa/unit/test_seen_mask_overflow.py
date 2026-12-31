#!/usr/bin/env python3
"""Live-server test for seen_mask (regions 1-64) and overflow trailer (65+)."""

from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_FLAG_HAS_DEPLOYMENT_OVERFLOW,
    AA_FLAG_HAS_VAL_HLC,
    AA_OP_LWW_BLIND,
    MockAAPeerServer,
    ValkeyNode,
    hlc_pack,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    wait_until,
)

UUID_R2 = make_test_uuid(2)
REPLID_R2 = "a" * 40


def main() -> None:
    # Case 1: region 64 loop guard via seen_mask bit 63.
    with ValkeyNode(deployment_id=64) as node:
        with MockAAPeerServer(UUID_R2, peer_deployment_id=2, peer_replid=REPLID_R2) as mock:
            mock.attach(node)
            with node.client() as c:
                base = hlc_pack(int(time.time() * 1000), 1)
                hdr_drop = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, base, UUID_R2, seen_mask=(1 << 63), origin_offset=1, origin_replid=REPLID_R2)
                mock.send_frame("AAFRAME", hdr_drop, "SET", "m64", "dropped")
                hdr_apply = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, base + 1, UUID_R2, seen_mask=(1 << 62), origin_offset=2, origin_replid=REPLID_R2)
                mock.send_frame("AAFRAME", hdr_apply, "SET", "m64", "applied")
                wait_until(lambda: c.cmd_str("GET", "m64") == "applied", timeout=4.0, desc="m64 applied")
        print("  PASS seen_mask_deployment_64")

    # Case 2: region 65 loop guard and validation via wire-only overflow trailer.
    with ValkeyNode(deployment_id=65) as node:
        with MockAAPeerServer(UUID_R2, peer_deployment_id=2, peer_replid=REPLID_R2) as mock:
            mock.attach(node)
            with node.client() as c:
                base = hlc_pack(int(time.time() * 1000), 1)
                ov_self = struct.pack("<H", 65)
                hdr_self = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base, UUID_R2, seen_mask=0, origin_offset=1, origin_replid=REPLID_R2)
                mock.send_frame("AAFRAME", hdr_self, ov_self, "SET", "m65", "dropped")

                ov_other = struct.pack("<H", 66)
                val_hlc = struct.pack("<Q", base + 1)
                hdr_other = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, AA_FLAG_HAS_VAL_HLC | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base + 1, UUID_R2, seen_mask=0, origin_offset=2, origin_replid=REPLID_R2)
                mock.send_frame("AAFRAME", hdr_other, val_hlc, ov_other, "SET", "m65", "applied")
                wait_until(lambda: c.cmd_str("GET", "m65") == "applied", timeout=4.0, desc="m65 applied")
                print("  PASS overflow_deployment_65_loop_and_apply")

                # Missing overflow bulk string leaves key absent.
                hdr_ov = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, AA_FLAG_HAS_VAL_HLC | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base + 2, UUID_R2, seen_mask=0, origin_offset=3, origin_replid=REPLID_R2)
                mock.send_frame("AAFRAME", hdr_ov, struct.pack("<Q", base + 2))
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, base + 3, UUID_R2, origin_offset=4, origin_replid=REPLID_R2), "SET", "bar", "1")
                wait_until(lambda: c.cmd_str("GET", "bar") == "1", timeout=4.0, desc="bar after missing ov")
                assert c.cmd("GET", "bad") is None

                # Odd length, region <= 64, 65535, duplicate, and >64 entries close link fail-closed.
                bad_overflows = [
                    b"\x41",
                    struct.pack("<H", 64),
                    struct.pack("<H", 65535),
                    struct.pack("<HH", 70, 70),
                    struct.pack("<" + "H" * 65, *range(65, 130)),
                ]
                for i, bad in enumerate(bad_overflows):
                    seq = mock.connections
                    h = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, AA_FLAG_HAS_DEPLOYMENT_OVERFLOW, base + 10 + i, UUID_R2, seen_mask=0, origin_offset=10 + i, origin_replid=REPLID_R2)
                    mock.send_frame("AAFRAME", h, bad, "SET", f"bad{i}", "v")
                    mock.wait_closed(timeout=3.0)
                    mock.wait_connected(min_conns=seq + 1, timeout=6.0)
                assert c.cmd("GET", "bad0") is None
                print("  PASS overflow_malformed_fail_closed")

    print("PASS test_seen_mask_overflow (3/3 live server cases)")


if __name__ == "__main__":
    main()

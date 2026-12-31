#!/usr/bin/env python3
"""Live valkey-server test for AAFRAME v4 validation and AA_OP_LWW_BLIND apply."""

from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_FLAG_HAS_VAL_HLC,
    AA_OP_LWW_BLIND,
    MockAAPeerServer,
    RespError,
    ValkeyNode,
    hlc_pack,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    wait_until,
)

UUID_R2 = make_test_uuid(2)
UUID_R3 = make_test_uuid(3)
REPLID_R2 = "2" * 40
REPLID_R3 = "3" * 40


def main() -> None:
    now_ms = int(time.time() * 1000)

    # 1. Disabled mode rejects AAFRAME.
    with ValkeyNode(aa_enabled=False) as node:
        with node.client() as c:
            hdr = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms), UUID_R2, origin_replid=REPLID_R2)
            try:
                c.cmd("AAFRAME", hdr, "SET", "k", "v")
                raise AssertionError("expected disabled error")
            except RespError as exc:
                assert "not enabled" in str(exc), exc
        print("  PASS disabled_rejects_aaframe")

    # 2. Normal client AAFRAME rejected with -NOPERM; default-on TLS blocks plaintext peer dial.
    with ValkeyNode(deployment_id=1, allow_insecure_plaintext=False) as node:
        with node.client() as c:
            hdr = pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms), UUID_R2, origin_replid=REPLID_R2)
            try:
                c.cmd("AAFRAME", hdr, "SET", "k", "v")
                raise AssertionError("expected -NOPERM")
            except RespError as exc:
                assert "NOPERM" in str(exc), exc
            assert int(c.aa_info()["aa_spoofed_admin_aaframe_total"]) == 1
            with MockAAPeerServer(UUID_R2, peer_deployment_id=2, peer_replid=REPLID_R2) as mock:
                assert c.cmd("AA", "PEER", "ADD", "127.0.0.1", str(mock.port), UUID_R2) == "OK"
                wait_until(
                    lambda: int(c.aa_info()["aa_peer_tls_failures_total"]) >= 1,
                    timeout=5.0,
                    desc="plaintext peer dial refused when TLS required",
                )
        print("  PASS noperm_and_tls_required_by_default")

    # 3. Core validation & AA_OP_LWW_BLIND semantics via genuine outbound-dialed MockAAPeerServer.
    with ValkeyNode(deployment_id=1) as node:
        with MockAAPeerServer(UUID_R2, peer_deployment_id=2, peer_replid=REPLID_R2) as mock:
            mock.attach(node)
            with node.client() as c:
                # Reject legacy v1/v2/v3, non-zero reserved bytes, and invalid deployment_id without applying.
                for legacy_len in (24, 80, 96):
                    mock.send_frame("AAFRAME", b"\x01" * legacy_len, "SET", "bad_leg", "v")
                mock.send_frame(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms), UUID_R2, origin_replid=REPLID_R2, reserved=b"\x01\x00\x00"),
                    "SET", "bad_res", "v",
                )
                mock.send_frame(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 0, 0, 0, hlc_pack(now_ms), UUID_R2, origin_replid=REPLID_R2),
                    "SET", "bad_dep", "v",
                )

                # Newer write wins; older write ignored; exact replay idempotent.
                h_new = hlc_pack(now_ms + 200, 1)
                h_old = hlc_pack(now_ms + 100, 1)
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_new, UUID_R2, origin_replid=REPLID_R2), "SET", "k", "winner")
                wait_until(lambda: c.cmd_str("GET", "k") == "winner", timeout=4.0, desc="k=winner")
                assert c.cmd("GET", "bad_leg") is None
                assert c.cmd("GET", "bad_res") is None
                assert c.cmd("GET", "bad_dep") is None

                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 3, 0, 0, h_old, UUID_R3, origin_replid=REPLID_R3), "SET", "k", "stale")
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_new, UUID_R2, origin_replid=REPLID_R2), "SET", "k", "winner")

                # Equal (hlc, deployment_id) payload tie-break picks deterministically ("zzz" > "aaa").
                h_tie = hlc_pack(now_ms + 300, 5)
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_tie, UUID_R2, origin_replid=REPLID_R2), "SET", "tie", "zzz")
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_tie, UUID_R2, origin_replid=REPLID_R2), "SET", "tie", "aaa")

                # Self-region seen_mask bit loop guard ignores frame cleanly.
                h_loop = hlc_pack(now_ms + 400, 1)
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, h_loop, UUID_R2, seen_mask=1, origin_replid=REPLID_R2), "SET", "k", "looped")
                # Barrier to ensure prior frames processed.
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 450, 1), UUID_R2, origin_replid=REPLID_R2), "SET", "bar1", "1")
                wait_until(lambda: c.cmd_str("GET", "bar1") == "1", timeout=4.0, desc="bar1")
                assert c.cmd_str("GET", "k") == "winner"
                assert c.cmd_str("GET", "tie") == "zzz"

                # Local DEL tombstone blocks stale write and yields to newer write.
                assert c.cmd("DEL", "k") == 1
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 150), UUID_R2, origin_replid=REPLID_R2), "SET", "k", "zombie")
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 460), UUID_R2, origin_replid=REPLID_R2), "SET", "bar2", "1")
                wait_until(lambda: c.cmd_str("GET", "bar2") == "1", timeout=4.0, desc="bar2")
                assert c.cmd("GET", "k") is None
                mock.send_frame("AAFRAME", pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 1000), UUID_R2, origin_replid=REPLID_R2), "SET", "k", "reborn")
                wait_until(lambda: c.cmd_str("GET", "k") == "reborn", timeout=4.0, desc="k=reborn")

                # Inline-TTL HAS_VAL_HLC uses val_hlc against tombstone (never resurrects newer DEL).
                assert c.cmd("DEL", "k") == 1
                val_hlc_le = struct.pack("<Q", hlc_pack(now_ms + 50))
                mock.send_frame(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, AA_FLAG_HAS_VAL_HLC, hlc_pack(now_ms + 1500), UUID_R2, origin_replid=REPLID_R2),
                    val_hlc_le, "SET", "k", "stale-val-fresh-ttl",
                )

                # PXAT applies deterministic absolute expiration.
                exp_ms = now_ms + 30000
                mock.send_frame(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 1600), UUID_R2, origin_replid=REPLID_R2),
                    "SET", "tk", "tv", "PXAT", str(exp_ms),
                )

                # RESTORE with ABSTTL works (exercises aaRdbTypeToObjType).
                assert c.cmd("SET", "rsrc", "hello-restore") == "OK"
                dump = c.cmd("DUMP", "rsrc")
                assert dump is not None
                mock.send_frame(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 1700), UUID_R2, origin_replid=REPLID_R2),
                    "RESTORE", "rdst", "0", dump, "REPLACE", "ABSTTL",
                )
                wait_until(lambda: c.cmd_str("GET", "rdst") == "hello-restore", timeout=4.0, desc="rdst restored")
                assert c.cmd("GET", "k") is None
                pttl = int(c.cmd("PTTL", "tk"))
                assert 1000 < pttl <= 30000, pttl

                # Excessive skew emits REPLCONF aa-skew and closes without applying.
                mock.send_frame(
                    "AAFRAME",
                    pack_aaframe_hdr_v4(AA_OP_LWW_BLIND, 2, 0, 0, hlc_pack(now_ms + 600000), UUID_R2, origin_replid=REPLID_R2),
                    "SET", "skewk", "bad",
                )
                saw_skew = False
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    vals = mock.read_reply(timeout=2.0)
                    if isinstance(vals, list) and len(vals) == 4 and vals[0] == b"REPLCONF" and vals[1] == b"aa-skew":
                        saw_skew = True
                        break
                assert saw_skew, "expected REPLCONF aa-skew"
                assert c.cmd("GET", "skewk") is None
                print("  PASS aaframe_v4_lww_and_anti_resurrection")

    print("PASS test_aaframe_lww (3/3 live server cases)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Verify remote AA_OP_CRDT_DELTA, AA_OP_CRDT_STATE, and tombstone reset hooks."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_AA.parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    AA_OP_CRDT_DELTA,
    AA_OP_CRDT_STATE,
    AA_OP_TOMBSTONE,
    ValkeyNode,
    hlc_pack,
    make_test_uuid,
    pack_aaframe_hdr_v4,
    deployment_mask_bit,
)


def main() -> int:
    src_c = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="aa_merge_mod_") as td:
        so_path = Path(td) / "crdt_merge_probe.so"
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO_ROOT / 'src'}", str(src_c), "-o", str(so_path)],
            check=True,
        )
        node = ValkeyNode(aa_enabled=True, deployment_id=1, extra_args=["--loadmodule", str(so_path)])
        try:
            node.start()
            peer_sid = make_test_uuid(2)
            peer_replid = f"{2:040x}"
            with node.client() as c:
                h1 = pack_aaframe_hdr_v4(
                    op_type=AA_OP_CRDT_DELTA,
                    dbid=0,
                    flags=(2 << 8),
                    hlc=hlc_pack(2000, 1),
                    deployment_id=2,
                    shard_id=peer_sid,
                    seen_mask=deployment_mask_bit(2),
                    origin_offset=1,
                    origin_replid=peer_replid,
                )
                assert c.cmd_str("AAFRAME", h1, "mk", "delta1") == "OK"
                assert c.cmd_str("mergeprobe.stat", "mk") == ["delta1", 1, 0, 0]

                h2 = pack_aaframe_hdr_v4(
                    op_type=AA_OP_CRDT_STATE,
                    dbid=0,
                    flags=(2 << 8),
                    hlc=hlc_pack(2000, 2),
                    deployment_id=2,
                    shard_id=peer_sid,
                    seen_mask=deployment_mask_bit(2),
                    origin_offset=2,
                    origin_replid=peer_replid,
                )
                assert c.cmd_str("AAFRAME", h2, "mk", "state2") == "OK"
                assert c.cmd_str("mergeprobe.stat", "mk") == ["state2", 1, 1, 0]

                h3 = pack_aaframe_hdr_v4(
                    op_type=AA_OP_TOMBSTONE,
                    dbid=0,
                    flags=0,
                    hlc=hlc_pack(2000, 3),
                    deployment_id=2,
                    shard_id=peer_sid,
                    seen_mask=deployment_mask_bit(2),
                    origin_offset=3,
                    origin_replid=peer_replid,
                )
                assert c.cmd_str("AAFRAME", h3, "DEL", "mk") == "OK"
                assert c.cmd_str("mergeprobe.stat", "mk") == ["state2", 1, 1, 1]
            print("PASS test_crdt_remote_merge (3/3 checks)")
            return 0
        finally:
            node.stop()


if __name__ == "__main__":
    raise SystemExit(main())

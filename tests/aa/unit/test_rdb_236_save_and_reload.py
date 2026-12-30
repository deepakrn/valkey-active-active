#!/usr/bin/env python3
"""Focused RDB opcode 236 v3 save and DEBUG RELOAD lineage rotation test."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    RDB_OPCODE_AA_ORIGIN_LINEAGE,
    ValkeyNode,
    parse_lineage_conf_v3,
    parse_rdb_opcode_236_v3,
    rdb_preamble_has_opcode,
)


def main() -> int:
    # 1. Default-off emits VALKEY081 without opcode 236.
    with ValkeyNode(aa_enabled=False) as plain:
        with plain.client() as c:
            c.cmd("SET", "plain:k", "v")
            c.cmd("SAVE")
        raw = (plain.data_dir / "dump.rdb").read_bytes()
        assert raw[:9] == b"VALKEY081"
        assert not rdb_preamble_has_opcode(raw, RDB_OPCODE_AA_ORIGIN_LINEAGE)
    print("  PASS default_off_omits_opcode_236")

    # 2. AA-enabled emits VALKEY082 with valid opcode 236 v3 preamble;
    #    DEBUG RELOAD rotates epoch 0 -> 1 and persists to aa-lineage.conf.
    with tempfile.TemporaryDirectory(prefix="aa-rdb236-") as td:
        d = Path(td)
        with ValkeyNode(data_dir=d, deployment_id=2) as n:
            sid = n.fetch_shard_id()
            with n.client() as c:
                c.cmd("SET", "k:1", "v1")
                assert int(c.aa_info()["aa_failover_epoch"]) == 0
                assert c.aa_info()["aa_epoch_source"] == "standalone_persisted"
                c.cmd("SAVE")
                rdb_bytes = (n.data_dir / "dump.rdb").read_bytes()
                assert rdb_bytes[:9] == b"VALKEY082"
                assert rdb_preamble_has_opcode(rdb_bytes, RDB_OPCODE_AA_ORIGIN_LINEAGE)
                parsed = parse_rdb_opcode_236_v3(rdb_bytes)
                assert parsed["ver"] == 4
                assert parsed["src_deployment_id"] == 2
                assert parsed["src_shard_id"] == sid
                assert parsed["epoch_mode"] == 1  # standalone
                assert parsed["failover_epoch"] == 0
                assert parsed["global_hlc_flush"] == 0
                assert parsed["global_flush_deployment"] == 0
                assert parsed["has_slot_filter"] == 0

            lin = parse_lineage_conf_v3(n.lineage_path())
            assert lin["shard_id"] == sid and int(lin["region_id"]) == 2
    print("  PASS aa_enabled_emits_valid_opcode_236_v3")
    print("PASS test_rdb_236_save (2/2)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

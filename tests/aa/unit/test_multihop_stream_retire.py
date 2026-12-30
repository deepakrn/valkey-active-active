#!/usr/bin/env python3
"""E2E tests for multi-hop stream retirement, canonical PN-Counter folding, and pruning."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

TESTS_AA = Path(__file__).resolve().parents[1]
if str(TESTS_AA) not in sys.path:
    sys.path.insert(0, str(TESTS_AA))

from aa_testlib import (  # noqa: E402
    RespError,
    ValkeyNode,
    make_test_uuid,
    wait_until,
)


def _add_bidir(a: ValkeyNode, sa: str, b: ValkeyNode, sb: str) -> None:
    with a.client() as ca, b.client() as cb:
        assert ca.cmd("AA", "PEER", "ADD", "127.0.0.1", b.port, sb) == "OK"
        assert cb.cmd("AA", "PEER", "ADD", "127.0.0.1", a.port, sa) == "OK"


def test_hub_retire_propagates_folds_and_prunes() -> None:
    """Retiring D3 on hub D2 propagates to canonical D1, folds PN-Counter, and prunes both."""
    with tempfile.TemporaryDirectory(prefix="aa-retire-restart-") as td:
        d1_dir = Path(td) / "d1"
        d1_dir.mkdir()
        u1 = make_test_uuid(1)
        with (
            ValkeyNode(
                data_dir=d1_dir,
                deployment_id=1,
                shard_uuid=u1,
                load_crdt=True,
                extra_args=["--appendonly", "yes", "--appendfsync", "always"],
            ) as d1,
            ValkeyNode(deployment_id=2, load_crdt=True) as d2,
            ValkeyNode(deployment_id=3, load_crdt=True) as d3,
        ):
            s1, s2, s3 = d1.fetch_shard_id(), d2.fetch_shard_id(), d3.fetch_shard_id()
            _add_bidir(d1, s1, d2, s2)
            _add_bidir(d2, s2, d3, s3)
            with d1.client() as c1, d2.client() as c2, d3.client() as c3:
                wait_until(
                    lambda: any("state=9 " in s for s in c1.cmd_str("AA", "PEER", "LIST"))
                    and any("state=9 " in s for s in c3.cmd_str("AA", "PEER", "LIST")),
                    timeout=8.0,
                    desc="chain ONLINE",
                )
                c1.cmd("INCRBY", "ret:cnt", "5")
                c3.cmd("INCRBY", "ret:cnt", "6")
                wait_until(
                    lambda: c1.cmd_str("GET", "ret:cnt") == "11" and c2.cmd_str("GET", "ret:cnt") == "11",
                    timeout=8.0,
                    desc="counter converged to 11",
                )
            d3.stop()
            with d2.client() as c2, d1.client() as c1:
                assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", d3.port) == "OK"
                assert c2.cmd("AA", "STREAM", "RETIRE", s3) == "OK"
                # Drive HLC & full GC sweep cycles past retired_hlc.
                def kick_and_check() -> bool:
                    c1.cmd("SET", "ret:tick", str(time.time()))
                    c2.cmd("SET", "ret:tick2", str(time.time()))
                    i1, i2 = c1.aa_info(), c2.aa_info()
                    return (
                        int(i1.get("crdt_archived_slots_total", "0")) >= 1
                        and int(i1.get("streams_retired_count", "99")) == 0
                        and int(i2.get("streams_retired_count", "99")) == 0
                        and int(i1.get("retired_writers_count", "99")) == 0
                        and int(i2.get("retired_writers_count", "99")) == 0
                        and int(i1.get("stable_horizon_hlc", "0")) > 0
                    )

                wait_until(kick_and_check, timeout=15.0, desc="D1 folded D3 and both D1/D2 pruned")
                assert c1.cmd_str("GET", "ret:cnt") == "11"
                assert c2.cmd_str("GET", "ret:cnt") == "11"

        # Restart D1 before BGREWRITEAOF: AOF replay must not resurrect pruned stream/writer.
        with ValkeyNode(
            data_dir=d1_dir,
            deployment_id=1,
            shard_uuid=u1,
            load_crdt=True,
            extra_args=["--appendonly", "yes", "--appendfsync", "always"],
        ) as d1:
            with d1.client() as c1:
                info = c1.aa_info()
                assert int(info.get("streams_retired_count", "99")) == 0
                assert int(info.get("retired_writers_count", "99")) == 0
                assert c1.cmd_str("GET", "ret:cnt") == "11"
    print("  PASS test_hub_retire_propagates_folds_and_prunes")


def test_four_node_line_single_canonical_folder() -> None:
    """4-node line with idle lowest-deployment node avoids dual-canonicality via obs-deps."""
    with (
        ValkeyNode(deployment_id=1, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d1,
        ValkeyNode(deployment_id=10, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d10,
        ValkeyNode(deployment_id=2, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d2,
        ValkeyNode(deployment_id=20, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d20,
    ):
        s1, s10, s2, s20 = (d.fetch_shard_id() for d in (d1, d10, d2, d20))
        _add_bidir(d1, s1, d10, s10)
        _add_bidir(d10, s10, d2, s2)
        _add_bidir(d2, s2, d20, s20)
        with d1.client() as c1, d2.client() as c2, d20.client() as c20, d10.client() as c10:
            wait_until(
                lambda: any("state=9 " in s for s in c20.cmd_str("AA", "PEER", "LIST")),
                timeout=8.0,
                desc="line ONLINE",
            )
            c20.cmd("INCRBY", "canon:k", "7")
            wait_until(lambda: c10.cmd_str("GET", "canon:k") == "7", timeout=8.0, desc="canon:k synced")
            d20.stop()
            assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", d20.port) == "OK"
            assert c2.cmd("AA", "STREAM", "RETIRE", s20) == "OK"
            # Idle D1(dep=1) must be the sole canonical folder for canon:k; D2 and D10 stay at 0.
            wait_until(
                lambda: int(c1.aa_info().get("crdt_archived_slots_total", "0")) >= 1
                and int(c2.aa_info().get("streams_retired_count", "99")) == 0
                and int(c2.aa_info().get("retired_writers_count", "99")) == 0,
                timeout=12.0,
                desc="D1 folded canon:k and pruned D2",
            )
            assert int(c2.aa_info().get("crdt_archived_slots_total", "0")) == 0
            assert int(c10.aa_info().get("crdt_archived_slots_total", "0")) == 0
            # Killing idle D1 promotes D2 to sole canonical folder for subsequent retirements.
            d1.stop()
            wait_until(
                lambda: any(s1 in s and "fenced=1" in s for s in c10.cmd_str("AA", "STREAM", "LIST")),
                timeout=8.0,
                desc="D10 ejected dead D1",
            )
            # Retire ejected D1 on D10 so D2's inherited v_repl[D1] unblocks after D1's Phase-1 PRUNED frame.
            assert c10.cmd("AA", "STREAM", "RETIRE", s1) == "OK"
            with ValkeyNode(deployment_id=30, load_crdt=True, extra_args=["--aa-peer-eject-timeout-ms", "2000"]) as d30:
                s30 = d30.fetch_shard_id()
                _add_bidir(d2, s2, d30, s30)
                with d30.client() as c30:
                    wait_until(lambda: any("state=9 " in s for s in c30.cmd_str("AA", "PEER", "LIST")), timeout=8.0, desc="d30 ONLINE")
                    c30.cmd("INCRBY", "canon:k2", "5")
                    wait_until(lambda: c10.cmd_str("GET", "canon:k2") == "5", timeout=8.0, desc="canon:k2 synced")
                d30.stop()
                assert c2.cmd("AA", "PEER", "DEL", "127.0.0.1", d30.port) == "OK"
                assert c2.cmd("AA", "STREAM", "RETIRE", s30) == "OK"
                def check_d2_promoted() -> bool:
                    c2.cmd("SET", "canon:tick", str(time.time()))
                    return (
                        int(c2.aa_info().get("crdt_archived_slots_total", "0")) >= 1
                        and int(c2.aa_info().get("retired_writers_count", "99")) == 0
                    )
                wait_until(check_d2_promoted, timeout=15.0, desc="D2 folded canon:k2 after D1 died")
                assert int(c10.aa_info().get("crdt_archived_slots_total", "0")) == 0
                assert c2.cmd_str("GET", "canon:k2") == "5"
    print("  PASS test_four_node_line_single_canonical_folder")


def main() -> int:
    test_hub_retire_propagates_folds_and_prunes()
    test_four_node_line_single_canonical_folder()
    print("PASS test_multihop_stream_retire (2/2)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

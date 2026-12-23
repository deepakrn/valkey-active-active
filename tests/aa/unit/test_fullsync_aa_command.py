#!/usr/bin/env python3
"""Focused FULLSYNC_AA command and PSYNC_AA full-sync trigger test."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aa_testlib import (  # noqa: E402
    RDB_OPCODE_AA_KEY_META,
    RDB_OPCODE_AA_ORIGIN_LINEAGE,
    RespError,
    ValkeyNode,
    make_test_uuid,
    rdb_find_opcode_after_preamble,
    rdb_preamble_has_opcode,
)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aa-fullsync-cmd-") as td:
        with ValkeyNode(data_dir=Path(td), deployment_id=1) as n:
            sid = n.fetch_shard_id()
            peer_id = make_test_uuid(77)

            # 1. FULLSYNC_AA without REPLCONF handshake is rejected.
            with n.client() as c:
                c.cmd("SET", "fs:a", "hello")
                try:
                    c.cmd("FULLSYNC_AA", peer_id)
                except RespError as exc:
                    assert "REPLCONF" in str(exc), str(exc)
                else:
                    raise AssertionError("expected error without REPLCONF")
            print("  PASS requires_replconf_handshake")

            # 2. Same-region self shard_id rejected; cross-region duplicate triggers DUPLICATE_SHARD_ID.
            with n.client() as c:
                c.cmd("REPLCONF", "aa-peer", sid, "region-id", "1")
                try:
                    c.cmd("FULLSYNC_AA", sid)
                except RespError as exc:
                    assert "self shard_id" in str(exc), str(exc)
                else:
                    raise AssertionError("expected self shard_id error")
            with n.client() as c:
                try:
                    c.cmd("REPLCONF", "aa-peer", sid, "region-id", "2")
                    c.cmd("FULLSYNC_AA", sid)
                except RespError as exc:
                    assert "DUPLICATE_SHARD_ID" in str(exc), str(exc)
                else:
                    raise AssertionError("expected DUPLICATE_SHARD_ID error")
            print("  PASS rejects_self_and_cross_deployment_duplicate")

            # 3. Valid FULLSYNC_AA streams VALKEY082 with opcodes 236 and 241.
            import socket
            s = socket.create_connection(("127.0.0.1", n.port), timeout=5.0)
            try:
                def send_resp(*args: str) -> None:
                    parts = [f"*{len(args)}\r\n".encode()]
                    for a in args:
                        b = a.encode()
                        parts.append(f"${len(b)}\r\n".encode() + b + b"\r\n")
                    s.sendall(b"".join(parts))

                rf = s.makefile("rb")
                send_resp("REPLCONF", "aa-peer", peer_id, "region-id", "2")
                assert rf.readline() == b"+OK\r\n"
                send_resp("FULLSYNC_AA", peer_id)
                line = rf.readline()
                assert line.startswith(f"+FULLRESYNC_AA {sid} ".encode()), line
                bulk_hdr = rf.readline()
                assert bulk_hdr.startswith(b"$"), bulk_hdr
                nbytes = int(bulk_hdr[1:].strip())
                rdb = b""
                while len(rdb) < nbytes:
                    chunk = rf.read(nbytes - len(rdb))
                    assert chunk, "truncated RDB stream"
                    rdb += chunk
            finally:
                s.close()
            assert rdb[:9] == b"VALKEY082", rdb[:9]
            assert rdb_preamble_has_opcode(rdb, RDB_OPCODE_AA_ORIGIN_LINEAGE)
            assert rdb_find_opcode_after_preamble(rdb, RDB_OPCODE_AA_KEY_META)
            print("  PASS fullsync_aa_streams_valid_rdb82")

            # 4. PSYNC_AA <peer> ? triggers forked FULLSYNC_AA RDB82 stream as well.
            import socket
            s = socket.create_connection(("127.0.0.1", n.port), timeout=5.0)
            try:
                def send_resp2(*args: str) -> None:
                    parts = [f"*{len(args)}\r\n".encode()]
                    for a in args:
                        b = a.encode()
                        parts.append(f"${len(b)}\r\n".encode() + b + b"\r\n")
                    s.sendall(b"".join(parts))

                rf = s.makefile("rb")
                send_resp2("REPLCONF", "aa-peer", peer_id, "region-id", "2")
                assert rf.readline() == b"+OK\r\n"
                send_resp2("PSYNC_AA", peer_id, "?")
                line = rf.readline()
                assert line.startswith(f"+FULLRESYNC_AA {sid} ".encode()), line
                bulk_hdr = rf.readline()
                nbytes = int(bulk_hdr[1:].strip())
                rdb2 = rf.read(nbytes)
                assert len(rdb2) == nbytes and rdb2[:9] == b"VALKEY082"
            finally:
                s.close()
            print("  PASS psync_aa_question_triggers_fullsync")

    print("PASS test_fullsync_aa_command (4/4)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

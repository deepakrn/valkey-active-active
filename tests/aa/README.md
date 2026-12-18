# Valkey Active-Active Regression & Fault-Injection Tests

This directory contains a hermetic, localhost-only Python 3 standard-library test suite exercising real `valkey-server`, `valkey-check-rdb`, and `modules/valkey_aa_crdt/valkey_aa_crdt.so` processes inside isolated temporary directories with dynamically allocated loopback ports (`127.0.0.1:0`).

## Prerequisites

Build the server binaries, check tool, CRDT module, and CRDT unit test binary:

```sh
make -C src -j$(nproc) valkey-server valkey-cli valkey-check-rdb
make -C modules/valkey_aa_crdt all crdt_unit_test
```

## Running

```sh
python3 tests/aa/run_aa_tests.py
```

Filter to a subset of tests:

```sh
python3 tests/aa/run_aa_tests.py --filter unfence
```

## Coverage

- **Protocol, Lineage & Fencing:** multi-region 3-node mesh convergence, `AAFRAME` v2 wire format, `hop-slot 255` overflow relay and `hop_trail` loop rejection, `AAFRAME` v1 compatibility gating, persisted `force_fullsync_peers` across restart, fenced write/script/`EXEC` rejection, paced emergency tombstone GC (cooldown and minimum silence), `sync-gen` unfence gating, `merge-post-gc` rejection with PN-Counter loaded, pre-wipe quarantine dump and self-fence on quorum loss, HLC borrow exhaustion (`-TRYAGAIN`), skew rejection (`REPLCONF aa-skew`), durable AOF hold queue cap and fsync watermark progress, per-peer isolated `AUTH` with error metrics, and primary-to-replica metadata preservation.
- **Persistence, Metadata & Cluster Migration:** `RDBFLAGS_AA_MERGE` rejection of entries lacking key metadata, slot-filtered `FULLSYNC_AA ... SLOTS <rle>` preserving known peers, `aof-use-rdb-preamble` enforcement and `BGREWRITEAOF` tombstone + `AA_OP_ORIGIN_LINEAGE` tail preservation, corrupt AOF `#HDR` CRC64 safety and `valkey-check-rdb` validation of opcodes `235`/`236`, local `durable_offset` preservation on RDB merge, atomic `aa-lineage.conf` fail-closed boot checks and `CLUSTER RESET HARD` epoch preservation, immutable `aa-enabled`, `OBJ_MODULE` duplication safety, slot-scoped `CLUSTER FLUSHSLOT` with equal-HLC tie-breaking, and CRDT TTL replication folded as `PXAT`.
- **CRDT Module:** ASan/UBSan `crdt_unit_test` execution plus live 2-node tests for 128-bit PN-Counter values exceeding `UINT64_MAX` and overflow fail-closed handling, OR-Set add-wins convergence and equal-HLC reset tie-breaking, and Hash `HINCRBY`/`HSETEX` convergence and reset tie-breaking.

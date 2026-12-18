# Valkey Active-Active Regression & Fault-Injection Tests

This directory contains a hermetic, localhost-only Python 3 standard-library test suite exercising real `valkey-server`, `valkey-check-rdb`, `valkey-check-aof`, and `modules/valkey_aa_crdt/valkey_aa_crdt.so` processes inside isolated temporary directories with dynamically allocated loopback ports (`127.0.0.1:0`).

## Prerequisites

Build the server binaries (with TLS enabled), check tools, CRDT module, and CRDT unit test binary:

```sh
make -C src -j$(nproc) BUILD_TLS=yes valkey-server valkey-cli valkey-check-rdb valkey-check-aof
make -C modules/valkey_aa_crdt all crdt_unit_test
```

## Running

```sh
python3 tests/aa/run_aa_tests.py
```

Filter to a subset of tests:

```sh
python3 tests/aa/run_aa_tests.py --filter zero-freeze
```

## Coverage

- **Protocol, Lineage & Fencing:** multi-region 3-node mesh convergence, `AAFRAME` v2 wire format, `hop-slot 255` overflow relay and `hop_trail` loop rejection, `AAFRAME` v1 compatibility gating, persisted `force_fullsync_peers` across restart (verified after real `sync:marker` full sync load), fenced write/script/`EXEC` rejection (`aa-debug-sim-fenced` and sticky `aa_zombie_write_fenced:1`), paced emergency tombstone GC (cooldown and minimum silence), `sync-gen` unfence gating, `merge-post-gc` rejection with PN-Counter loaded, pre-wipe quarantine dump and self-fence on quorum loss, HLC borrow exhaustion (`-TRYAGAIN`), skew rejection (`REPLCONF aa-skew`), durable AOF hold queue cap and fsync watermark progress, per-peer isolated `AUTH` with error metrics, and primary-to-replica metadata preservation.
- **Zero-Freeze Sync, Vector GC & Orphan Isolation:** live `22,000`-key concurrent `FULLSYNC_AA` latency test (`p50/p95/p99/max ms` probes every `2 ms` on both sender and receiver, proving `< 50 ms` max latency and 100% convergence including mid-Phase-B writes), 3-region per-origin vector GC anti-resurrection (`<orig>=<off>@<hlc>`), multi-hop T4 orphan isolation with `AA_FLAG_SPLIT_RECONCILED` wire verification, and `aa-max-concurrent-fullsyncs=2` plus receiver `rlen` anti-DoS cap (`> cap`, `0`, `-1`).
- **Persistence, Metadata & Cluster Migration:** `RDB_VERSION 81` (`VALKEY081`) default-off parity vs `VALKEY082`, `RDBFLAGS_AA_MERGE` rejection of entries lacking key metadata, slot-filtered `FULLSYNC_AA ... SLOTS <rle>` non-wipe and `known_peers` preservation, `aof-use-rdb-preamble` and `aof-integrity-check yes` enforcement, `BGREWRITEAOF` tombstone + `AA_OP_ORIGIN_LINEAGE` tail + DB `1/7/15` CRDT rewrite + `valkey-check-aof` validation, real `appendfsync always` + `SIGKILL` crash recovery, corrupt AOF `#HDR` CRC64 rejection, `valkey-check-rdb` validation of opcodes `235`/`236`, local `durable_offset` preservation on RDB merge, atomic `aa-lineage.conf` fail-closed boot checks and non-zero `CLUSTER RESET HARD` epoch preservation, immutable `aa-enabled`, `OBJ_MODULE` duplication safety, slot-scoped `CLUSTER FLUSHSLOT` with equal-HLC tie-breaking, real `CLUSTER MIGRATESLOTS` concurrent write drain verifying in-band `SYNCSLOTS TAIL-FENCE`, and CRDT TTL replication folded as `PXAT`.
- **Security & ACLs:** default-on TLS enforcement (`tls-required`), real mutual TLS peer handshake and replication using temporary `openssl`-generated certs, `PR #5447` `REPLCONF aa-*` negative/auth/unknown-key/post-handshake checks (no `icr_peer` elevation from `REPLCONF aa-peer` alone), and `AACRDT.REPLAY` non-admin `NOPERM` rejection.
- **CRDT Module:** ASan/UBSan `crdt_unit_test` execution plus live 3-node PN-Counter exceeding `UINT64_MAX` (`3 * INT64_MAX = 27670116110564327421`) across `AAFRAME`, `FULLSYNC_AA`/RDB to a 4th node, and `valkey-check-rdb`, overflow fail-closed handling, OR-Set add-wins convergence and equal-HLC reset tie-breaking, Hash `HINCRBY`/`HSETEX` convergence and reset tie-breaking, and `HINCRBYFLOAT nan`/`inf` atomic rollback.

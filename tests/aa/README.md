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

## Coverage (52 Tests)

- **Identity, Failover & Multi-Shard Scaling:** UUIDv4 auto-generation, restart persistence, conflicting `--aa-shard-uuid` / `--aa-region-id` refusal, deprecated `--aa-origin-id` warning+alias, `# AA-LINEAGE-V1` fail-closed boot refusal, local HA standby `shard_uuid` + `region_id` inheritance (refusing cross-region attach and pinned-UUID mismatch), failover keeping `shard_uuid` while bumping `failover_epoch` and rotating `origin_replid` with seamless `+CONTINUE_AA`, multi-shard same-region (`region_id=1`, distinct UUIDs) convergence across `hop-slot 255`, `AA STREAM RETIRE <uuid>` precondition/persist/`-AARETIRED`/GC without ack resurrection, and 3-region equal-`(hlc, region_id)` ACI tie-breaking (`same_region_tie_total`).
- **Protocol, Lineage & Fencing:** multi-region 3-node mesh convergence, `AAFRAME` v3 (`96 B` packed LE) wire format, `hop-slot 255` overflow relay and UUID `hop_trail` loop rejection, `AAFRAME` v1/v2 unconditional rejection under proto v3, persisted `force_fullsync_peers` across restart (verified via `AA INFO` pre-connect and cleared to `-` post-sync), fenced write/script/`EXEC` rejection (`aa-debug-sim-fenced` and sticky `aa_zombie_write_fenced:1`), paced emergency tombstone GC (cooldown and minimum silence), `sync-gen` unfence gating, `merge-post-gc` rejection with PN-Counter loaded, pre-wipe quarantine dump and self-fence on quorum loss, HLC borrow exhaustion (`-TRYAGAIN`), skew rejection (`REPLCONF aa-skew`), durable AOF hold queue cap and fsync watermark progress, per-peer isolated `AUTH` with error metrics, primary-to-replica metadata preservation, pipelined `REPLCONF` + `FULLSYNC_AA` ordering and duplicate-peer stream guard, and `WAIT_REPLCONF` `-ERR` backoff with `last_error` recording.
- **Zero-Freeze Sync, Vector GC & Orphan Isolation:** live `22,000`-key concurrent `FULLSYNC_AA` latency test (`p50/p95/p99/max ms` probes every `2 ms` on both sender and receiver, asserting `fullsync_load_slices >= 5`, `fullsync_load_keys >= 22000`, `LOADING_RDB` observation, conflicting writes/`DEL`/`CLUSTER FLUSHSLOT` during Phase B, reverse probe convergence, and `< 50 ms` max latency), big-key sub-test (`10 MiB` string + `50k`-field CRDT Hash), fault recovery (mid-`RECV_RDB` disconnect, corrupt EOF CRC64, sender child `SIGKILL` with bounded retry, `0` `<defunct>` children, and `0` leftover `temp-aa-*` files), 3-region per-stream vector GC anti-resurrection (`<uuid>=<off>@<hlc>` with idle streams at offset `0`), live split-socket delay-proxy Vector GC anti-resurrection, 3-node live idle-stream GC liveness, multi-hop T4 orphan isolation with `AA_FLAG_SPLIT_RECONCILED` wire verification, and `aa-max-concurrent-fullsyncs=2` plus receiver `rlen` anti-DoS cap (`> cap`, `0`, `-1`).
- **Persistence, Metadata & Cluster Migration:** `RDB_VERSION 81` (`VALKEY081`) default-off parity vs `VALKEY082`, vanilla Valkey `9.2.0` HA replica receiving `VALKEY081` vs `REPLCONF capa aa` receiving `VALKEY082`, `RDBFLAGS_AA_MERGE` rejection of entries lacking key metadata, slot-filtered `FULLSYNC_AA ... SLOTS <rle>` non-wipe and `known_peers` preservation, `aof-use-rdb-preamble` and `aof-integrity-check yes` enforcement, `BGREWRITEAOF` tombstone + structurally verified `AA_OP_ORIGIN_LINEAGE` (`0x07`) v3 replay against stale `aa-lineage.conf` + exact `AA META` survival + `valkey-check-aof` validation, DB `1/7/15` text-only `crdtCommonAofRewrite()` (`AACRDT.REPLAY`, no RDB preamble) + `AA META` survival, real `appendfsync always` + `SIGKILL` crash recovery, corrupt AOF `#HDR` CRC64 rejection, `valkey-check-rdb` validation of opcodes `235`/`236` v2 (`Active-Active RDB version 82 detected` and forged `skip_len > 64 MiB` rejection), local `durable_offset` preservation on RDB merge, atomic `# AA-LINEAGE-V2` fail-closed boot checks and non-zero `CLUSTER RESET HARD` epoch preservation, immutable `aa-enabled`, `OBJ_MODULE` duplication safety, slot-scoped `CLUSTER FLUSHSLOT` with equal-HLC tie-breaking, real `CLUSTER MIGRATESLOTS` concurrent write drain and `TAIL-FENCE <token> <max_hlc>` destination HLC advancement past migrated `max_hlc`, and CRDT TTL replication folded as `PXAT`.
- **Security & ACLs:** default-on symmetric inbound/outbound TLS enforcement (`tls-required` with `aa-allow-insecure-plaintext no`), real mutual TLS peer handshake and replication using temporary `openssl`-generated certs, inbound plaintext rejection of `REPLCONF aa-peer`, `REPLCONF region-id`, `PSYNC_AA`, `FULLSYNC_AA`, `AAFRAME`, and `CLUSTER SYNCSLOTS ESTABLISH` on dual-port servers (`-ERR TLS required`), fenced cluster rejection of `CLUSTER FLUSHSLOT`, `CLUSTER SYNCSLOTS ESTABLISH`, and non-AOF `AAFRAME`, `REPLCONF aa-*` negative/auth/unknown-key/post-handshake checks (no `icr_peer` elevation from `REPLCONF aa-peer` alone), and `AACRDT.REPLAY` non-admin `NOPERM` rejection.
- **CRDT Module:** ASan/UBSan `crdt_unit_test` execution (including 1,000-cycle `archived_base` compaction tests), live 3-node PN-Counter exceeding `UINT64_MAX` (`3 * INT64_MAX = 27670116110564327421`) across `AAFRAME` v3, `FULLSYNC_AA`/RDB to a 4th node, and `valkey-check-rdb`, live `78 B` `OP_ARCHIVE` compaction across retired shard + `FULLSYNC_AA`/RDB survival, Hash `HSET "42"` + `HINCRBY 5` base preservation and Hash-wrapped `OP_ARCHIVE` whole-key `hlc` preservation, inline-TTL `HAS_VAL_HLC` vs `DEL` convergence, non-string `AA_FETCH_MISSING` rejection, foreign-orphan PN-Counter `SPLIT_RECONCILED` `region_id` preservation, `FULLSYNC_AA` ordinary `SET` vs local CRDT convergence, overflow fail-closed handling, OR-Set add-wins convergence and equal-HLC reset tie-breaking, Hash `HINCRBY`/`HSETEX` convergence and reset tie-breaking, and `HINCRBYFLOAT nan`/`inf` atomic rollback.

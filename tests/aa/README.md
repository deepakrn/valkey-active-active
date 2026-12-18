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

## Coverage (41 Tests)

- **Protocol, Lineage & Fencing:** multi-region 3-node mesh convergence, `AAFRAME` v2 wire format, `hop-slot 255` overflow relay and `hop_trail` loop rejection, `AAFRAME` v1 compatibility gating, persisted `force_fullsync_peers` across restart (verified via `AA INFO` pre-connect and cleared to `-` post-sync), fenced write/script/`EXEC` rejection (`aa-debug-sim-fenced` and sticky `aa_zombie_write_fenced:1`), paced emergency tombstone GC (cooldown and minimum silence), `sync-gen` unfence gating, `merge-post-gc` rejection with PN-Counter loaded, pre-wipe quarantine dump and self-fence on quorum loss, HLC borrow exhaustion (`-TRYAGAIN`), skew rejection (`REPLCONF aa-skew`), durable AOF hold queue cap and fsync watermark progress, per-peer isolated `AUTH` with error metrics, primary-to-replica metadata preservation, pipelined `REPLCONF` + `FULLSYNC_AA` ordering and duplicate-peer stream guard, and `WAIT_REPLCONF` `-ERR` backoff with `last_error` recording.
- **Zero-Freeze Sync, Vector GC & Orphan Isolation:** live `22,000`-key concurrent `FULLSYNC_AA` latency test (`p50/p95/p99/max ms` probes every `2 ms` on both sender and receiver, asserting `fullsync_load_slices >= 5`, `fullsync_load_keys >= 22000`, `LOADING_RDB` observation, conflicting writes/`DEL`/`CLUSTER FLUSHSLOT` during Phase B, reverse probe convergence, and `< 50 ms` max latency), big-key sub-test (`10 MiB` string + `50k`-field CRDT Hash), fault recovery (mid-`RECV_RDB` disconnect, corrupt EOF CRC64, sender child `SIGKILL`, `0` `<defunct>` children, and `0` leftover `temp-aa-*` files), 3-region per-origin vector GC anti-resurrection (`<orig>=<off>@<hlc>` with idle origins at offset `0`), live split-socket delay-proxy Vector GC anti-resurrection, 3-node live idle-origin GC liveness, multi-hop T4 orphan isolation with `AA_FLAG_SPLIT_RECONCILED` wire verification, and `aa-max-concurrent-fullsyncs=2` plus receiver `rlen` anti-DoS cap (`> cap`, `0`, `-1`).
- **Persistence, Metadata & Cluster Migration:** `RDB_VERSION 81` (`VALKEY081`) default-off parity vs `VALKEY082`, vanilla Valkey `9.2.0` HA replica receiving `VALKEY081` vs `REPLCONF capa aa` receiving `VALKEY082`, `RDBFLAGS_AA_MERGE` rejection of entries lacking key metadata, slot-filtered `FULLSYNC_AA ... SLOTS <rle>` non-wipe and `known_peers` preservation, `aof-use-rdb-preamble` and `aof-integrity-check yes` enforcement, `BGREWRITEAOF` tombstone + structurally verified `AA_OP_ORIGIN_LINEAGE` (`0x07`) replay against stale `aa-lineage.conf` + exact `AA META` survival + `valkey-check-aof` validation, DB `1/7/15` text-only `crdtCommonAofRewrite()` (`AACRDT.REPLAY`, no RDB preamble) + `AA META` survival, real `appendfsync always` + `SIGKILL` crash recovery, corrupt AOF `#HDR` CRC64 rejection, `valkey-check-rdb` validation of opcodes `235`/`236` (`Active-Active RDB version 82 detected` and forged `skip_len > 64 MiB` rejection), local `durable_offset` preservation on RDB merge, atomic `aa-lineage.conf` fail-closed boot checks and non-zero `CLUSTER RESET HARD` epoch preservation, immutable `aa-enabled`, `OBJ_MODULE` duplication safety, slot-scoped `CLUSTER FLUSHSLOT` with equal-HLC tie-breaking, real `CLUSTER MIGRATESLOTS` concurrent write drain verifying in-band `SYNCSLOTS TAIL-FENCE`, and CRDT TTL replication folded as `PXAT`.
- **Security & ACLs:** default-on TLS enforcement (`tls-required`), real mutual TLS peer handshake and replication using temporary `openssl`-generated certs, inbound plaintext rejection of `REPLCONF aa-peer`, `PSYNC_AA`, `FULLSYNC_AA`, and `AAFRAME` on dual-port servers (`-ERR TLS required`), `PR #5447` `REPLCONF aa-*` negative/auth/unknown-key/post-handshake checks (no `icr_peer` elevation from `REPLCONF aa-peer` alone), and `AACRDT.REPLAY` non-admin `NOPERM` rejection.
- **CRDT Module:** ASan/UBSan `crdt_unit_test` execution plus live 3-node PN-Counter exceeding `UINT64_MAX` (`3 * INT64_MAX = 27670116110564327421`) across `AAFRAME`, `FULLSYNC_AA`/RDB to a 4th node, and `valkey-check-rdb`, overflow fail-closed handling, OR-Set add-wins convergence and equal-HLC reset tie-breaking, Hash `HINCRBY`/`HSETEX` convergence and reset tie-breaking, and `HINCRBYFLOAT nan`/`inf` atomic rollback.

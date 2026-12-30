# Active-Active Multi-Deployment Replication and CRDTs

- **Status:** Work in Progress (`major-decision-pending`, Valkey 10.0 discussion)
- **Links:** [#512] · [pes#32] · [PR #5975] · [D#4933]
- **Scope:** `src/` replication/persistence/cluster hooks, `modules/valkey_aa_crdt/`, `tests/aa/`
- **Style:** Architectural design doc per [`design-docs/README.md`](README.md) (byte layouts live in `src/aa_contract.h`, `src/cluster.h`, and `src/valkeymodule.h`).

> **Open Questions:** (1) Unifying transport, peer authentication, and command naming with [PR #5975]; (2) coordinating a single per-key metadata RDB opcode with [PR #4744]; (3) validating **RGA List** hooks (`#512` `R5a`); (4) adding bus-agnostic Raft Cluster v2 hooks ([PR #3543]/[PR #5469]); (5) publishing multi-region P99 benchmarks and TLA+ TLC models (`#512` c87, [#5416]).

## Overview

Opt-in **Active-Active multi-deployment replication** for Valkey lets two or more independently writable **deployments** accept local reads and writes concurrently without wide-area round trips, then converge deterministically after reordering, partitions, cluster resharding, and local HA failovers.

A **deployment** is one independently writable participant in a replication group: either one standalone primary with its local replicas, or one Valkey Cluster including all of its shards. Physical geography does **not** define a deployment: **two independent writable clusters in the same zone need two distinct `deployment_id` values, while one cluster spanning three zones uses one `deployment_id`.** Moving placement, promoting a local replica, or migrating a slot does not create a new deployment. Deployment IDs are unique within a replication group, not globally.

Key authorship and stream identity are strictly decoupled:
- **Logical deployment authorship (`deployment_id`, `uint16_t`, `1..65,534`, `0` = unset):** Configured via `aa-deployment-id` and stored in every key's fixed 12-byte `aaKeyMeta`, tombstones, TTL provenance, and CRDT writer slots. A deployment's ID never changes when shards scale up or down.
- **Unified per-shard stream identity (`aaShardId`, 21 B packed tagged union):** One disjoint identifier per logical shard stream across failovers:
  - In **Cluster Mode Enabled (CME, `cluster-enabled yes`)**, AA reuses Valkey Cluster's native 40-char lowercase hex `myself->shard_id` (`kind = AA_SHARD_ID_CLUSTER_HEX40 = 2`, 20 B raw) and native shard epoch `nodeEpoch(myself)` (`myself->replicaof ? myself->replicaof->configEpoch : myself->configEpoch`).
  - In **standalone mode (`cluster-enabled no`)**, AA uses a random 128-bit RFC 4122 UUIDv4 (`kind = AA_SHARD_ID_UUID4 = 1`, 16 B raw + 4 zero pad bytes, 36-char lowercase text) and a persisted monotonic `failover_epoch` in `aa-lineage.conf`.

Decoupling authorship from stream identity keeps per-key RAM metadata at **12 bytes** (embedding a 16-to-20-byte shard ID per key would exceed the 16-byte aligned `12 B + 4 B` metadata slot budget) and eliminates parallel shard-ID and epoch state in CME. Conflict-free types (**PN-Counters**, **Add-Wins OR-Sets**, **Field-LWW Hashes**) live in a loadable module behind `ValkeyModuleAACRDTMethodsV3` (ABI version `4`, core contract version `VALKEY_AA_CONTRACT_VERSION = 4`) with bounded `archived_base` compaction keyed on `(deployment_id, writer_epoch, replid_tag)`. Core owns delivery, replication history, identity, retry, fencing, durable progress, and record acceptance; each registered data type owns its payload encoding, validation, merge, reset, serialization, and optional stateless maintenance classification without type-specific branches in server code.

## AA Concepts Glossary

| Term | Meaning |
| :--- | :--- |
| **`deployment_id`** | Stable logical deployment authorship ID (`1..65,534`; `0` = unset), shared by all shards in one writable deployment (cluster or standalone primary + local replicas), independent of geography, and stored in 12 B `aaKeyMeta`. Distinct from `aaShardId` and `origin_replid`. |
| **`aaShardId`** | Tagged 21 B stream identifier (`1 B kind + 20 B raw`): `kind=1` (`AA_SHARD_ID_UUID4`, 36-char standalone UUIDv4) or `kind=2` (`AA_SHARD_ID_CLUSTER_HEX40`, 40-char lowercase hex `myself->shard_id` in CME). |
| **`origin_replid` / `server.replid`** | Writer's 40-hex run ID; synced with `server.replid` on primaries, rotated on promotion or cluster reset. |
| **`aaCurrentEpoch()`** | Authoritative shard epoch accessor: `clusterGetMyShardEpoch()` (`nodeEpoch(myself)`) in CME, persisted `server.aa_failover_epoch` in standalone. `server.cluster->currentEpoch` never enters per-shard lineage. |
| **`seen_mask` / `deployment_overflow`** | Loop-prevention visited-deployment state: `deployment_id` `1..64` sets bit `deployment_id - 1` in the fixed 8 B `seen_mask`; `deployment_id` `65..65,534` appends a wire-only 2-byte LE `uint16_t` overflow entry (max `64` entries = `128 B`, excluded from canonical offsets). |
| **`aa_topology_fenced`** | Runtime soft-fence set on intra-deployment multi-primary `shard_id` overlap, strictly separate from `aaIsNodeFenced()` (zombie/quorum/sim fences). |
| **`sync-gen`** | `FULLSYNC_AA` token; ejected peers stay fenced until load completes and `aa-ack` echoes it. |
| **`v_repl` / `v_repl2`** | Per-`aaShardId` offset maps; `v_repl2` encodes `<shard_id>@<deployment_id>=<40hex>:<epoch>:<offset>:<durable_offset>`. |
| **`aa-lineage.conf` (`# AA-LINEAGE-V3`)** | CRC64-protected sidecar storing the deployment ID under frozen on-disk key `region_id` (`klen == 9`, preserved for `old <-> new` restart/rollback compatibility), plus `shard_id`, `epoch_mode` (`standalone`\|`cluster`), history, peer flags, `retired_streams`, and `retired_writers` (including `self_owned`). `nodes.conf` remains authoritative for CME `shard_id` and `configEpoch`. |
| **`SPLIT_RECONCILED`** | Flag on re-broadcast winning orphans under the active run ID and epoch (keeps `v_repl[self]` clean). |
| **`self_owned` / `is_canonical_for_writer`** | Flag on locally retired writer entries (`1` when created by local epoch bump or promotion; preserved on non-merge RDB 236 v4 loads so HA standbys inherit it). Allows the live primary holding `server.replid` to fold its own superseded slots via `OP_ARCHIVE` even when another shard is the global canonical folder. |
| **`archived_base`** | Signed 128-bit sum of folded retired PN-Counter writer slots, separate from initial string `base_val`. |
| **`RDBFLAGS_AA_MERGE`** | Merges snapshot entries commutatively into a live DB without wiping it. |
| **`CCR` vs `AA`** | CCR ([#3066]/[PR #5975]): active-passive. AA ([#512]): multi-primary. |
| **`forkless` / `bgIteration`** | In-process snapshot iterator (`src/bgiteration.c`) sharing `robj` metadata slots. |
| **`HFE`** | Core Hash Field Expiration ([#640]), separate from CRDT Hash `expire_at_ms`. |

## Motivation, Scope, and Non-Goals

Single-primary replication breaks under concurrent multi-deployment writes: arrival-order divergence, destructive full syncs, deleted-key resurrection, failover forks, relay loops, and whole-key overwrites. Maintaining a parallel shard UUID, parallel persisted failover epoch, and manual operator hop slot alongside Valkey Cluster's native `myself->shard_id` and `configEpoch` also creates split-brain identity bugs and unnecessary configuration burden.

**[#512] c87 (3-region cache):**
- *Eval vs pilot (April 2027):* Evaluation prototype today; upstream targets standalone last-writer-wins (LWW) first, CRDT module second, Cluster/Raft third.
- *Concurrent hash fields:* `aa_fhash1` (per-field LWW plus embedded PN-Counters with `archived_base` compaction).
- *Long-partition catch-up:* Rolling backlogs for short blips; non-blocking `FULLSYNC_AA` plus quorum check and `sync-gen` unfence after ejection.
- *P99 local write and 3-region visibility:* **TBD — multi-region benchmark pending**.

**Goals:** Local writes without wide-area waits; strong eventual convergence; native CME `shard_id` and `configEpoch` reuse with standalone UUIDv4 fallback; zero operator hop-slot assignment; incremental resume across 8 clean failovers and across non-failover `configEpoch` bumps; bounded key and CRDT memory; default-off parity when `aa-enabled no`.

**Non-Goals (PA/EL — available during partitions, low-latency otherwise):** (1) No cross-deployment linearizability or global locks (`SET NX` and arbitrary scripts fail closed unless opted in); (2) no eviction tombstones (authoritative AA requires `noeviction`, vs [PR #5975]'s `import-mode`); (3) `PERSIST` inline revival is capped at `10240` B; (4) no cross-key atomic multi-deployment transactions; (5) one-way persistence boundary once `aa-enabled yes` writes RDB `82`; (6) PN-Counter writer slots are bounded at `65,535` entries per key by `PN_STATE_VERSION 3`'s `uint16_t` count (`aa_pncnt1` warns past `4,096`).

## User-Visible Interfaces

All interfaces are gated behind `aa-enabled yes` (default `no`) unless noted. Authoritative layouts live in `src/aa_contract.h`, `src/cluster.h`, `src/valkeymodule.h`, and `src/config.c`.

| Surface | Interfaces & Defaults |
| :--- | :--- |
| **Core configs** | `aa-enabled` (`no`), `aa-deployment-id` (`0`; `1..65534` when enabled, immutable), `aa-shard-uuid` (`""`; standalone-only, auto-generates UUIDv4 when empty; rejected before `clusterInit()` when `cluster-enabled yes`), `aa-proto-version` (`4`; immutable, locked to `4..4`), `aa-lineage-filename` (`aa-lineage.conf`), `aa-cluster-peers` (`""`; `host:port[:<shard_id>]`), `aa-fenced-rejoin-policy` (`destructive` \| `merge-post-gc`), `aa-fenced-rejoin-dump-path` (`""`), `aa-self-fence-on-quorum-loss` (`no`), `aa-lww-fallback-on-collections` (`no`), `aa-unsafe-nx-predicates` (`no`), `aa-allow-insecure-plaintext` (`no`) |
| **Limits & timing configs** | `aa-max-hlc-borrow-ms` (`500`), `aa-max-clock-skew-ms` (`5000`), `aa-peer-eject-timeout-ms` (`3600000`), `aa-eject-cooldown-ms` (`5000`), `aa-emergency-eject-min-silence-ms` (`10000`), `aa-max-tombstone-bytes` (`256 MiB`), `aa-origin-backlog-size` (`16 MiB`), `aa-max-total-backlog-bytes` (`256 MiB`), `aa-max-outbound-hold-bytes` (`64 MiB`), `aa-max-concurrent-fullsyncs` (`2`), `aa-fullsync-stall-timeout-ms` (`60000`; `0` disables), `aa-max-fullsync-rdb-bytes` (`4 GiB`), `aa-fullsync-load-budget-us` (`2000`), `aa-fullsync-load-max-keys` (`256`), `aa-ttl-inline-value-bytes` (`10240 B`), `aa-dedup-max-entries` (`65536`), `aa-expire-grace-ms` (`10000`), `aa-embed-threshold-bytes` (`128`) |
| **Operator commands** | `AA INFO`, `AA META <key>` (reports `deployment=` and `ttl_deployment=`), `AA PEER ADD <host> <port> [<shard_id>] [AUTH <user> <pass>]`, `AA PEER LIST` (reports `deployment=` and `shard_id=`), `AA PEER DEL <host> <port>`, `AA STREAM LIST` (reports `deployment=` and `shard_id=`), `AA STREAM RETIRE <shard_id>`, `AA EJECT <shard_id>`, `AA RESET-LINEAGE FORCE` (does not clear `aa_topology_fenced`) |
| **Replication & errors** | `PSYNC_AA`, `FULLSYNC_AA`, `AAFRAME`, `AA_FETCH_MISSING <key>`, `REPLCONF capa aa` (`REPLICA_CAPA_AA`), `REPLCONF aa-proto 4 \| aa-peer \| deployment-id` (inbound) / `region-id` (outbound kept under `aa-proto 4`, inbound alias) `\| aa-slots \| replid \| epoch`, post-handshake `REPLCONF aa-ack \| aa-skew \| aa-moved`, `CLUSTER SYNCSLOTS TAIL-FENCE <token> <max_hlc> \| REQUEST-FAILOVER`, module `AACRDT.REPLAY`, errors `-AARETIRED stream retired`, `-DUPLICATE_SHARD_ID cross-deployment shard_id collision`, `-DUPLICATE_SHARD_ID intra-deployment multi-primary`, `-AAOVERFLOW_CAP path exceeds 64 deployments >=65`, `-AAFENCED_ZOMBIE <deployment_id> <epoch>` (`close_after_reply=1` on peer control replies) |
| **`INFO replication_aa` (`# Replication_AA`) & `AA INFO` fields** | Both expose canonical `aa_deployment_id`, `same_deployment_tie_total`, and `deployment_stable_horizon`, each immediately followed by its deprecated alias line (`aa_region_id`, `same_region_tie_total`, `region_stable_horizon`) with identical values, plus `aa_shard_id`, `aa_shard_id_kind` (`cluster_hex40` \| `uuid4` \| `none`), `aa_epoch_source` (`cluster_config_epoch` \| `standalone_persisted`), `aa_failover_epoch` (`aaCurrentEpoch()`), `aa_prev_failover_epoch`, `aa_topology_fenced`, `aa_duplicate_shard_id_total`, `aa_overflow_drop_total`, `aa_zombie_write_fenced`, `aa_self_fenced_quorum_loss`, `streams_retired_count`, `streams_retired_gc_total`, `crdt_archived_slots_total`, `tombstone_count`, `tombstone_mem_bytes`, `origin_stable_horizon` (per-`aaShardId`, unchanged), `force_fullsync_peers`, `v_repl`, `v_repl_fsync`, `v_repl2`, `aa_backlog_budget_exhausted_total`, `aa_hold_cap_reject_total`, `aa_hold_cap_overshoot_total`, `aa_fullsync_stalled_total`, `aa_crdt_apply_fail_total`, `aa_fullsync_backlog_evicted_total` (placed immediately after `aa_dedup_evictions_total` in both formatters), and `aa_active_fullsyncs` (preserving `outbound_hold_bytes -> aa_backlog_total_bytes -> aa_active_fullsyncs` adjacency). `INFO replication_aa` additionally prints `peer%d:shard_id=...,deployment=...`; `AA INFO` additionally prints `fullsync_load_*`, `lww_remote_*`, `unsafe_fallback_total`, and `pfcount_suppressed_total`. |
| **RDB & AOF formats** | RDB `82` (`RDB_VERSION_AA`; `81` when off or without `capa aa`); opcodes `235` slot-scoped flush epoch, `236` lineage preamble v4 (`148 B` hdr incl. `global_hlc_flush`/`global_flush_deployment`, `64 B` hist, `50 B` peer, `103 B` vrepl incl. `last_contig_hlc`/`last_contig_durable_hlc`, `27 B` retired writer w/ unconditional `rw_cnt <= 262,144`; read-only v3 compat `138 B`/`87 B`/`<= 4,096`), `237` TTL metadata, `240` tombstone, `241` key metadata (`ver=1`); legacy opcode `239` is never emitted under v4 and skipped on read when `aa_proto_version >= 3`; AOF inline `AA_OP_ORIGIN_LINEAGE` (`0x07`) v4 (`vrepl2 <shard_id>@<deployment_id>=...`), `#HDR:v1;...;vrepl2:...`, and `AAFRAME` v4 (`104 B` header, `op_type` `0x01`–`0x08`) |
| **Module API & types** | `VALKEY_AA_CONTRACT_VERSION` `4`, `VALKEYMODULE_AACRDT_VERSION` `4`, `ValkeyModuleAACRDTMethodsV3` (adds `capabilities` bitmask and optional stateless `classify_delta`; `AA_CRDT_MAX_TYPES = 256` for IDs `1..255`; ABI v3 modules rejected fail-closed at `MODULE LOAD`), `ValkeyModuleAAGcHorizon` (`version = 2`, append-only expansion binary-compatible with `version = 1`: `query_deployment` — source-API member renamed from `query_region`, `query_global_floor`, `query_writer_retired`, `alloc_fold_hlc`, `emit_archive_delta`, `is_canonical_folder`, `is_canonical_for_writer`, `mark_fold_incomplete`, `mark_writer_fold_incomplete`), `ValkeyModule_UnregisterAACRDTType`, `ValkeyModule_GetKeyAAMetaDb` (declared in `src/valkeymodule.h`); `ValkeyModule_RegisterAACRDTType` and `ValkeyModule_GetKeyAAMeta` (registered via `REGISTER_API` in `src/module.c`, pending header declaration); built-in types `aa_pncnt1` (`id=1`), `aa_orset1` (`id=2`), `aa_fhash1` (`id=3`) (`PN_STATE_VERSION` unchanged at `3`) |

**Configuration and protocol are separate.** Configure each deployment with `aa-deployment-id` only. The server rejects unknown settings rather than silently remapping an identity. The protocol v4 handshake still sends `region-id` and accepts `deployment-id` or `region-id` from a peer. Conflicting peer IDs are rejected. The checksum-protected V3 lineage file retains its `region_id` field. Neither external format defines an additional server setting.

Existing `aaParseU64Strict` (`src/replication.c`, accepts leading zeros) vs. `aaParseStrictU16` (`src/aa_lineage.c`, rejects leading zeros) strictness is unchanged. Legacy `aa-hop-slot`, `REPLCONF hop-slot`, `AA_FLAG_HAS_HOP_TRAIL`, and 16-byte UUID hop trail remain removed, `aa-proto-version` is locked to `4..4`, and `aa-allow-v1-compat yes` is rejected whenever `aa-enabled yes`. Branch-only debug controls `aa-debug-sim-fenced` (alias `aa-sim-fenced`) and `aa-sim-fsync-hold` remain hidden test/debug hooks; upstream PRs omit them along with `aa-allow-v1-compat` and legacy opcode `238`.

## Architecture and Core Replication Reuse

### Diagram 1: Multi-Deployment Shards (`deployment_id` + `aaShardId`) and Local HA Inheritance

```mermaid
flowchart TB
    subgraph DepA["Deployment 1 (deployment_id=1, seen_mask bit 0)"]
        A1["Shard 1a (CME primary)<br/>shard_id=CLUSTER_HEX40 (S1a)<br/>epoch=nodeEpoch(myself)<br/>valkey_aa_crdt.so"]
        A1R["HA Standby<br/>inherits S1a on !is_merge<br/>epoch=replicaof->configEpoch"]
        A2["Shard 1b (scale-out)<br/>shard_id=CLUSTER_HEX40 (S1b)<br/>epoch=nodeEpoch(myself)"]
        A_D[("12 B aaKeyMeta (hlc, deployment_id=1)<br/>db->tombstones | db->ttl_meta<br/>aa-lineage.conf (# AA-LINEAGE-V3, cluster)<br/>nodes.conf (authoritative shard_id/epoch)")]
        A1 --- A_D
        A1 -->|"LOCAL_HA_REPL AAFRAME v4"| A1R
        A2 -.->|"TAIL-FENCE token max_hlc"| A1
    end
    subgraph DepB["Deployment 2 (deployment_id=2, seen_mask bit 1)"]
        B_P["Shard 2a (standalone)<br/>shard_id=UUID4 (U2a)<br/>epoch=persisted failover_epoch"]
        B_R["HA Standby<br/>inherits U2a on !is_merge"]
        B_D[("12 B aaKeyMeta (hlc, deployment_id=2)<br/>aa-lineage.conf (# AA-LINEAGE-V3, standalone)")]
        B_P --- B_D
        B_P -->|"LOCAL_HA_REPL AAFRAME v4"| B_R
    end
    subgraph DepC["Deployment 65 (deployment_id=65, wire 2B LE overflow)"]
        C_P["Shard 65a (CME)<br/>shard_id=CLUSTER_HEX40 (S65a)<br/>max 64 >=65 entries (128 B)"]
        C_R["HA Standby<br/>inherits S65a"]
        C_D[("12 B aaKeyMeta (hlc, deployment_id=65)<br/>aa-lineage.conf (# AA-LINEAGE-V3, cluster)")]
        C_P --- C_D
        C_P -->|"LOCAL_HA_REPL AAFRAME v4"| C_R
    end
    A1 <-->|"Pull AAFRAME v4 + aa-ack (*11..*17), TLS<br/>-DUPLICATE_SHARD_ID on cross-dep match"| B_P
    A2 <-->|"Pull AAFRAME v4, retire via AA STREAM RETIRE"| B_P
    B_P <-->|"Pull AAFRAME v4 + overflow [65], TLS"| C_P
    A1 <-->|"Pull AAFRAME v4 + overflow [65], TLS"| C_P
```

Cross-deployment links are **pull-based** (receiver backpressure; RDB `FULLSYNC_AA` supports `SLOTS rle` filtered snapshots while live relay and `PSYNC_AA` replay remain unfiltered); Cluster Bus gossip stays intra-deployment. Multiple shards in the same deployment share `deployment_id` while maintaining independent `aaShardId` streams. Disjoint `kind` tags (`1` = 36-char UUIDv4, `2` = 40-char lowercase hex cluster `shard_id`) allow CME and standalone deployments to peer safely with zero ID collision.

### Diagram 2: Core Valkey Replication Reuse vs. Isolated AA State Machine

```mermaid
flowchart LR
    subgraph Reused["Reused Valkey Core Primitives"]
        R1["fork() + O_NONBLOCK pipe +<br/>parent-TLS ae streaming"]
        R2["connTypeOfReplication() / tls-replication"]
        R3["rio + CRC64 + rdbLoadObject / slot filter"]
        R4["lazyfree per-slot async clear"]
        R5["iAmPrimary() role check"]
        R6["myself->shard_id + nodeEpoch(myself)<br/>clusterSaveConfigSync() + cluster->shards"]
        R7["aa-peer obuf limits (512mb/128mb/60s)"]
    end
    subgraph Isolated["Isolated AA State Machine"]
        I1["aaPeerLink: N concurrent aaShardId pulls<br/>while writable primary"]
        I2["aaOriginBacklog (lazy bound_overflow)<br/>+ v_repl (aaShardId, deployment, replid, epoch, off)"]
        I3["aaFullSyncSender +<br/>aaIncrRdbLoadState (AA_MERGE)"]
        I4["aaGcHorizon (is_canonical_for_writer)<br/>+ stream retire & validated maintenance"]
        I5["PR #5447-safe REPLCONF aa-proto 4<br/>+ DUPLICATE_SHARD_ID + aa_topology_fenced"]
    end
    I3 --> R1
    I3 --> R3
    I3 --> R4
    I1 --> R2
    I1 --> R5
    I1 --> R7
    I2 --> R6
    I5 --> R5
    I5 --> R6
```

Global `server.rdb_pipe_conns` allows only one active child and collides with HA `BGSAVE`, so AA uses the `fork()`+pipe+parent-TLS pattern (`sendBulkToReplica`) on its own `server.aa_fullsync_senders` list (`aa-max-concurrent-fullsyncs = 2`). `iAmPrimary()` gates primary-role checks in `src/aa.c`, `src/module.c`, and AA handlers in `src/replication.c`, blocking outbound cross-deployment links while a node is a standby. In CME, AA reads `myself->shard_id` and `clusterGetMyShardEpoch()` directly and inspects `server.cluster->shards` via `clusterShardHasDuplicatePrimary()`.

## Causal Identity, Loop Prevention, and Failover Recovery

### Unified `aaShardId` and Epoch Reuse

Every canonical replication stream is identified by **`aaShardId`** (21 B packed: `kind` + 20 B `raw`), **`origin_replid`** (40-hex run ID, rotated on promotion or cluster reset), and **`aaCurrentEpoch()`** (`nodeEpoch(myself)` in CME; persisted `server.aa_failover_epoch` in standalone). **`deployment_id`** (`1..65,534`) accompanies every key and envelope solely as authorship, loop-prevention, and LWW tie-break metadata.

- **Disjoint validation (`aaShardIdIsValid()`):** `AA_SHARD_ID_UUID4` (`1`) requires non-zero `raw[0..15]` and all-zero `raw[16..19]` (enforced on wire, RDB 236 v4/v3, `rdbPeekPreambleAA()`, and `valkey-check-rdb`; newly minted standalone IDs and `aa-shard-uuid` config additionally enforce RFC 4122 v4 nibbles). `AA_SHARD_ID_CLUSTER_HEX40` (`2`) requires non-zero `raw[0..19]`. Text parsing accepts lowercase 36-char `8-4-4-4-12` (`UUID4`) or 40-char `[0-9a-f]{40}` (`CLUSTER_HEX40`) and rejects everything else.
- **Why tagged 21 B instead of untagged 20 B or 40 B ASCII:** Tagging prevents a zero-padded 16-byte UUID from colliding with a 40-hex cluster `shard_id` ending in `00000000`, while saving 19 B per frame/record relative to 40 B ASCII and keeping `aaFrameHdrV4` at an 8-byte-aligned **104 B**.
- **Pre-cluster mode lock (`aaCheckPreClusterStartupConfig()`):** Runs in `src/server.c` immediately before `clusterInit()` (and idempotently inside `aaCheckStartupConfig()`) to exit `1` without writing a stray `nodes.conf` if `aa-enabled yes` is combined with `cluster-enabled yes` + non-empty `aa-shard-uuid`, `aa-proto-version != 4`, `aa-allow-v1-compat yes`, or a missing, out-of-range, or inconsistently repeated `aa-deployment-id`.
- **Why `nodeEpoch(myself)` instead of `myself->configEpoch` or `server.cluster->currentEpoch`:** In Valkey Cluster, a replica's `myself->configEpoch` is always `0` — the shard epoch lives on `myself->replicaof->configEpoch`. `server.cluster->currentEpoch` is cluster-wide across all shards and is never mixed into per-shard lineage.
- **Bootstrap `configEpoch == 0`:** Valid in CME on fresh clusters. `src/module.c` passes `aaCurrentEpoch()` on command intercept (never raw `server.aa_failover_epoch`) and passes wire `hdr->failover_epoch` literally on remote apply (without substituting `vr->epoch` when `0`). When `origin_deployment == server.aa_deployment_id`, replay/merge paths use `aaCurrentEpoch()` and `server.replid`; otherwise they pass `vr ? vr->epoch : 0` verbatim.

### Visited-Deployment Loop Mask (`seen_mask`) and Overflow Sidecar

- **Deployments `1..64`:** Map directly to `seen_mask` bit `deployment_id - 1` (`bits 0..63`, `AA_DEPLOYMENT_MASK_BIT(dep)`).
- **Deployments `65..65,534`:** Append deduplicated 2-byte LE `uint16_t` entries in the wire-only `deployment_overflow` bulk string (`AA_FLAG_HAS_DEPLOYMENT_OVERFLOW = 1U << 5`) for `1..64` distinct high-ID deployments (`2 <= L <= 128`, even, unique values in `65..65,534`), placed immediately after optional `prev_hlc`/`val_hlc` and before `sub_argv[0]`. When a relay path visits `>= 65` distinct deployments `>= 65`, the wire-only trailer upgrades automatically to a canonical **`8,192 B` bitmap** (`65,536` bits, `byte = id >> 3`, `bit = 1U << (id & 7)`, bits `0..64` and `65535` zero, `popcount >= 65`), covering all valid `uint16_t` deployment IDs without saturation. Invalid lengths (including `130 B` for `65` LE16 entries) and non-wire overflow trailers (`is_aof_replay`, `is_slot_migration`, `is_local_ha_repl`) remain rejected. `aaBuildFrameRespV4()` always clears `AA_FLAG_HAS_DEPLOYMENT_OVERFLOW` when overflow length is `0`. *(Upgrade note: un-upgraded peers that only accept `2..128 B` LE16 trailers close links upon receiving an `8,192 B` bitmap trailer; upgrade all peers in a mesh before routing paths through `> 64` deployments `>= 65`.)*
- **Canonical byte-offset invariance:** `canon_frame` clears `AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW` and omits the overflow bulk string from `argv` and `*<argc>`. `seen_mask` occupies a fixed 8 B inside `aaFrameHdrV4`. `aa_origin_backlogs`, `server.aof_buf`, `origin_offset`, `aaDedupContains()`, and `aaFeedLocalHaReplicasFrame()` use `canon_frame`/`canon_len` exclusively.
- **Hard-bounded backlog budget & lazy overflow sidecar:** `aaOriginBacklog` accounts exact requested bytes (`buf + bounds + overflow pointer/length arrays + overflow entries`, including `8,192 B` bitmap slots marked with sentinel `0xFF`) in `aa_backlog_total_bytes` with `SIZE_MAX` wrap guards. Initial `bound_cap` starts at `256` (`2 KiB`, or `32` / `256 B` when remaining budget is tight, minimum usable budget `768 B`). Once `aa-max-total-backlog-bytes` is exhausted, new streams allocate zero-buffer metadata-only entries (`cap = 0`, `buf = NULL`) and increment `aa_backlog_budget_exhausted_total` rather than exceeding the budget; `bounds[]` growth evicts the oldest boundary when capped, and overflow-array allocation past budget resets the ring fail-closed. Nullable parallel arrays `bound_overflow` and `bound_overflow_len` remain unallocated (**0 B heap overhead**) for `1..64`-deployment topologies.
- **Emission and forwarding rules:** `aaEmitFrame()` always marks **`server.aa_deployment_id`** (not `eff_deployment`) so re-emitting a foreign orphan from `R65` on `R1` marks bit `0` and never loops back to `R1` or suppresses `R65`. Inbound `aaframeCommand()` drops frames whose `seen_mask` or overflow set already contains `self_dep` (skipping AOF/migration/local-HA replay), then marks `self_dep` in `canon_hdr.seen_mask` (if `1..64`). Outbound `aaSendSingleFrameToPeersSetEx()` skips self-stream, retired peers, and (except for locally authored non-`SPLIT_RECONCILED` frames sent to same-deployment siblings) `peer_dep == server.aa_deployment_id` (when `self_dep >= 65`) and any peer already present in `seen_mask` or `in_ov`. Same-deployment sibling delivery clears `self_dep` from the wire `pmask` (for `1..64`) or omits `self_dep` from the wire overflow trailer (for `>= 65`, downgrading `65 -> 64` back to `128 B` LE16 canonically), so siblings accept once and stamp `self_dep` locally without looping back.
- **Overflow capacity & malformed rejection:** Because the `8,192 B` bitmap covers all valid deployments `65..65,534`, healthy `<= 64` and `>= 65` peers remain connected across paths exceeding `64` high-ID deployments without triggering `-AAOVERFLOW_CAP`. Malformed LE16/bitmap trailers and non-wire overflow trailers still close the link immediately; `-AAOVERFLOW_CAP` backoff handling remains retained for peers enforcing older `64`-entry limits.

### HLC, Same-Deployment Ordering, and 0-RAM Tie-Break

Events carry a 64-bit **HLC** (48-bit Unix ms + 16-bit logical counter), ordered primarily by `(hlc, deployment_id)`. Local writes exceeding 65,536/ms or NTP step-backs borrow up to `aa-max-hlc-borrow-ms` (`500` ms) before failing closed with `-TRYAGAIN`; `aaCommandGateCore()` checks `aaHlcBorrowExhausted()` before mutating `db->keys`. Incoming HLCs are checked **post-carry** against `now_ms + aa-max-clock-skew-ms` (`5000` ms); rejections send `REPLCONF aa-skew`, discard pipelined bytes, keep the cursor intact, and reconnect with jittered backoff (`500 ms`–`30 s`).

- **Normal live slot migration:** `CLUSTER SYNCSLOTS TAIL-FENCE <token> <max_hlc>` carries the source shard's highest slot HLC. The destination calls `aaAdvanceLocalHlcPast(max_hlc)` before taking ownership so subsequent writes strictly exceed exported timestamps, aborting the migration before cutover if skew rejection, `HLC_MAX`, or borrow exhaustion prevents advancing.
- **Equal-`(hlc, deployment_id)` ties:** Broken deterministically with zero extra per-key RAM via `(hlc, deployment_id, kind_rank, payload_tie_key)`, where `kind_rank` is `FLUSH (4) > TOMBSTONE (3) > CRDT (2) > LIVE_STR (1)` (and descending `crdt_type_id` on differing CRDT types, incrementing `type_clash_total`), and `payload_tie_key` compares `OBJ_STRING` bytes vs canonical dump bytes plus `ABSTTL` expiry. Inline-TTL `AA_OP_LWW_BLIND` frames compare `eff_val_hlc` against tombstones so a later `PEXPIRE` cannot resurrect a deleted key. On both live `aaframeCommand()` (losing `AA_OP_LWW_BLIND` with `cmp_val < 0`) and `aaMergeRdbEntry()` (`!val_is_crdt && cur_is_crdt` losing writes), `type_clash_total++`, `aa_hooks.on_tombstone_apply()`, `signalModifiedKey()`, and `server.dirty++` execute symmetrically.

### Diagram 3: `aaShardId` Lineage, HA Standby Inheritance, and `SPLIT_RECONCILED`

```mermaid
sequenceDiagram
    participant OldP as Old Primary (S1a, dep=1, r1, ep=1)
    participant Sby as HA Standby → Primary (dep=1)
    participant PeerB as Deployment 2 (U2a, dep=2)

    Note over Sby: Initial !is_merge RDB 236 v4 load from OldP<br/>Checks deployment_id + epoch_mode + non-merge retired_writers (self_owned)<br/>CME: clusterSetMyShardIdFromSync -> clusterSaveConfigSync -> AA-LINEAGE-V3
    OldP->>PeerB: AAFRAME v4 k=v1 (S1a, dep=1, r1, ep=1, end_off=1050)
    Note over OldP,Sby: OldP crashes before Sby sees 1050 (cutover=1000)<br/>FORCE/TAKEOVER captures pre-bump prev_epoch + failover grace
    Sby->>Sby: Keep S1a · archive (r1,ep=1,0..1000) · rotate r2 · ep=2 (no double bump)<br/>Stage superseded writer (1, ep=1, tag(r1), self_owned=1) in retired_writers
    PeerB->>Sby: PSYNC_AA U2a (S1a: r1, ep=1, off=1050 > 1000)
    Sby-->>PeerB: +FULLRESYNC_AA (S1a, dep=1, r2, ep=2) + reverse pull
    PeerB->>Sby: Orphan AAFRAME v4 k=v1 (S1a, r1, ep=1, off=1050)
    Note over Sby: Self-orphan isolated (never poison v_repl[S1a] or backlog)
    Sby->>Sby: Merge k=v1 (HLC/CRDT/ACI win)
    Sby->>PeerB: Re-broadcast (S1a, r2, ep=2, new off, SPLIT_RECONCILED=1)
    Sby->>OldP: PSYNC_AA / FULLSYNC_AA (S1a, dep=1, ep=2)
    Note over Sby,OldP: Cross-deployment DUPLICATE_SHARD_ID runs BEFORE zombie fence<br/>Same deployment + same aaShardId with peer_epoch > local triggers zombie fence
    OldP-->>Sby: -AAFENCED_ZOMBIE 1 2 (self-fences, closes link)
    Note over OldP: aa_zombie_write_fenced=1 · blocks writes & mutating CLUSTER cmds
```

### CME `configEpoch` Transitions, Case 1 Relaxed Match, and Resets

Because non-failover `configEpoch` bumps (`ASM`, `CLUSTER BUMPEPOCH`, `SETSLOT NODE`, gossip slot takeover, `clusterHandleConfigEpochCollision`, `CLUSTER SET-CONFIG-EPOCH`) do **not** fork the replication stream or rotate `server.replid`, AA reuses Valkey's active run ID with a relaxed Case 1 match:

- **`aaBacklogMatchesLineage(b, replid, epoch, off)`:** Active branch matches when `replid == b->active_replid && epoch <= b->failover_epoch`. History entries match when `replid == h->replid && epoch <= h->failover_epoch && off in [start_offset, end_offset]`. `epoch > current_epoch` always returns `0` (and zombie-fences same `shard_id` + same `deployment_id`); unknown `origin_replid` returns `0` (`FORK`).
- **Relay backlog coordinates & failover lineage rotation:** `aaOriginBacklog` tracks frames in canonical `hdr.origin_offset` coordinates (via `aaBacklogAppendEx()`), rebasing empty backlogs and resetting cleanly on forward gaps, oversized frames, or higher-epoch distinct `origin_replid` rotations. `aaframeCommand()` accepts valid non-zero higher-epoch foreign failover transitions (`hdr.failover_epoch > v->epoch`, excluding `SPLIT_RECONCILED` and self-origin zombie claims) without triggering `is_foreign_orphan`, while keeping equal-epoch distinct `origin_replid` forks isolated and preserving prior-run dedup entries across delayed frames. `psyncAACommand()` stores per-origin requested offsets and replays strictly `(req_off, min(end_offset, durable_cap)]` via `aaReplayBacklogFromOffset()`, failing closed on duplicate origins or omitted active origins whose backlog is absent or starts after offset `0`. On origin restart with AOF/RDB and no preceding `BGREWRITEAOF` under `appendfsync always`, `aaGetOrCreateOriginBacklog()` seeds `self` from `v_repl` when `(epoch, origin_replid)` matches (with matching guards in `aaEmitFrame()`, `aaSendFullSyncRdb()`, and `aaBuildOriginLineageFrame()`); under `appendfsync everysec` or `no`, a crash after emitting un-fsynced frames before disk flush can still leave local state behind a peer on the same `origin_replid` and requires separate durability-mode rotation.

| Transition | Rotates `server.replid`? | Locking & Failure Handling |
| :--- | :--- | :--- |
| **ASM / `CLUSTER BUMPEPOCH` / `SETSLOT NODE` / gossip takeover** | No | Calls `clusterSaveConfigSync()` first (`bioDrainWorker(BIO_CLUSTER_SAVE)` + `fsync`); rolls back `currentEpoch` and `myself->configEpoch` on save error. On success, calls `aaOnConfigEpochBump(old_ep, new_ep)` (skipped when `takeover_pending == 1`). |
| **`clusterHandleConfigEpochCollision()`** | No | Same `clusterSaveConfigSync()`-first order + rollback on error, then `aaOnConfigEpochBump(old_ep, new_ep)`. Warns and continues if `aa_retired_writers` hits `4,096` so collision resolution cannot wedge. |
| **`CLUSTER SET-CONFIG-EPOCH`** | No | Same `clusterSaveConfigSync()`-first order + rollback on error, then `aaOnConfigEpochBump(0, epoch)` (no-op unless `aa_emitted_at_epoch != 0`). |
| **`CLUSTER FAILOVER FORCE` / auto election / `TAKEOVER`** | Yes (`shiftReplicationId`) | `aaSetTakeoverPending(1, nodeEpoch(myself))` captures pre-bump `prev_epoch`; `clusterHandleReplicaFailover()` and `TAKEOVER` call `clusterSaveConfigSync()` after mutating `myself->configEpoch` and before `clusterFailoverReplaceYourPrimary()` runs `aaOnLocalPromotionPersist()`, rolling back `currentEpoch`/`myself->configEpoch` and clearing `aaSetTakeoverPending(0, 0)` on save failure. `clusterFailoverReplaceYourPrimary()` records `aa_failover_former_primary` + `aa_failover_grace_until = mstime() + max(2000, cluster_node_timeout)`. CME `aaOnLocalPromotionPersist()` never bumps `myself->configEpoch` and rolls back AA fields on save error. `aaSetTakeoverPending(0, 0)` clears unconditionally on early return, `C_ERR`, `resetManualFailover()`, and completion. |
| **`CLUSTER RESET [SOFT\|HARD]` & `CLUSTER REPLICATE NO ONE`** | Yes (once) | Blocked under `aaIsNodeFenced()` in both `src/server.c` and `src/aa.c`. Wrapped in `aaSetResetInProgress(1)` so `shiftReplicationId()` skips `aaOnLocalPromotionPersist()`. After `myself->shard_id` regeneration and `clusterSaveConfigSync()`, calls `aaOnClusterReset(hard)` (`0` for `REPLICATE NO ONE`), aborting active fullsyncs/incremental loads, closing and freeing `aa_peer_links`/`aa_outbound_peers`, clearing tombstones, TTL metadata, flush metadata, hold queue, backlogs, `v_repl`, `known_peers`, `retired_writers`, history, `gc_floor_hlc`, `aa_emitted_at_epoch`, HLC watermarks, and `aa_aof_hdr_max_epoch`, rotating `server.replid` once via `changeReplicationId()`, resetting `aa_failover_epoch = 0` on `HARD` in standalone, and saving `aa-lineage.conf`. Failure of either save calls `exit(1)` (cannot safely roll back wiped state). |

- **`aaOnConfigEpochBump(old_ep, new_ep)` & mid-bump crash recovery:** `aaEmitFrame()` records `aa_last_emitted_epoch = eff_epoch` and `aa_emitted_at_epoch = 1`. When `old_ep < new_ep` and `aa_emitted_at_epoch && aa_last_emitted_epoch == old_ep`, `aaOnConfigEpochBump()` stages `(self_dep, old_ep, aaReplidTag64(server.replid), last_hlc, self_owned=1)` in `aa_retired_writers`, clears `aa_emitted_at_epoch`, updates `self_b->failover_epoch` and `self_v->epoch` to `new_ep`, calls `aaLineageConfSaveAtomic()`, and returns `int` (`C_OK`/`C_ERR`) — rolling back `aa_retired_writers` (including `prev_self_owned`), `aa_emitted_at_epoch`, `aa_last_emitted_epoch`, `self_b->failover_epoch`, and `self_v->epoch` on error. All 3 callers restore `currentEpoch`/`configEpoch` and re-call `clusterSaveConfigSync()` on `C_ERR` (calling `exit(1)` if rollback save fails); `shiftReplicationId()` likewise calls `exit(1)` if `aaOnLocalPromotionPersist()` returns `C_ERR`. On restart (`aaLineageConfLoadAndReconcile()`), if `sv = aaFindVRepl(&server.aa_shard_id)` has `offset > 0` and matching `server.replid`: `sv->epoch == aaCurrentEpoch()` restores `aa_emitted_at_epoch = 1`, while `sv->epoch < aaCurrentEpoch()` reconciles a crash between `clusterSaveConfigSync(new_ep)` and `aaOnConfigEpochBump(old_ep, new_ep)` by staging/saving the superseded writer with `self_owned = 1` **only when `aaFindRetiredWriter()` is `NULL`** (failing closed on register/save error, avoiding idle-restart `retired_hlc` ratcheting) and advancing `sv->epoch = cur_ep` in memory.
- **HA standby inheritance & `updateShardId()`:** Non-merge (`!is_merge`) live replication loads of RDB 236 v4 (read-only v3 compat) verify `deployment_id`, `epoch_mode`, and (in standalone) pinned `aa-shard-uuid`, and inherit `retired_writers` including `self_owned` (persisted post-EOF/CRC64 via `aa_pending_standby_adopt.persist_lineage` whenever `rw_cnt > 0 || lineage_advanced` even if `CLUSTER REPLICATE` already updated `server.aa_shard_id`). In CME, `aaRdbCommitPendingStandbyAdopt()` calls `clusterSetMyShardIdFromSync()` -> `clusterSaveConfigSync()` -> `aaLineageConfSaveAtomic()` with full rollback on error. Both `updateShardId()` branches (`node == myself` and `myself->replicaof == node`) invoke `aaOnSelfClusterShardIdChanged()` (clearing `aa_emitted_at_epoch`/`aa_last_emitted_epoch`, restored on save error) with `clusterSaveConfigSync()` before `aaLineageConfSaveAtomic()`, restoring `old_sid` and re-calling `clusterSaveConfigSync()` on rollback.
- **Residual POSIX dual-file note:** `nodes.conf` and `aa-lineage.conf` are separate files. Saving `nodes.conf` synchronously first prevents booting into a self-retired `configEpoch`; a power loss strictly between the two file renames on a `shard_id` change leaves `nodes.conf != aa-lineage.conf`, which fails closed on boot instead of silently corrupting lineage.

## Fail-Closed Checks: Duplicate Shard IDs, Topology Fence, and Boot Matrix

### Cross-Deployment `DUPLICATE_SHARD_ID` (Always Before Zombie Fence)

Every cross-deployment `shard_id` collision check runs **before** self-`shard_id` zombie-fence comparisons so a misconfigured foreign-deployment peer carrying a higher epoch can never zombie-fence a healthy shard. Control replies write via `aaWritePeerProto()` + `close_after_reply = 1` (never `addReplyError`, so `reply_off` cannot suppress them).

| Surface | Behavior on Collision |
| :--- | :--- |
| **`REPLCONF aa-peer` / `REPLCONF deployment-id` / `region-id`** (`src/replication.c`) | Inbound accepts both `$13\r\ndeployment-id\r\n` and `$9\r\nregion-id\r\n` via one shared helper (rejecting conflicting/duplicate values in the same or split commands fail-closed, with TLS/enabled/post-handshake guards strictly before parsing; outbound stays `$9\r\nregion-id\r\n`). Regardless of option order, rejects `(self shard_id && peer_dep != self_dep)` or `(existing_kp->deployment_id != 0 && existing_kp->deployment_id != peer_dep)` with `-DUPLICATE_SHARD_ID cross-deployment shard_id collision\r\n`, creates no `aaKnownPeer`, does not fence. |
| **`fullsyncAACommand()` & `psyncAACommand()`** (`src/aa.c`) | Re-checks both rules before zombie fencing; increments `aa_duplicate_shard_id_total`, logs `LL_WARNING`, writes `-DUPLICATE_SHARD_ID cross-deployment shard_id collision\r\n`, sets `close_after_reply = 1`. |
| **Outbound `aaPeerSyncHandler()`** (`src/aa.c`) | Recognizes `-DUPLICATE_SHARD_ID` in `WAIT_REPLCONF` or `WAIT_PSYNC`, increments counter, sets `last_error = "duplicate-shard-id"`, applies jittered `auth_backoff_ms`, resets connection. |
| **Live `aaframeCommand()`** (`src/aa.c`) | Skips AOF/migration/local-HA replay; on self `shard_id` with `hdr.deployment_id != self_dep`, increments counter, logs `LL_WARNING`, calls `freeClientAsync(c)` (no zombie fence). |
| **`rdbPeekPreambleAA()`** (`src/rdb.c`) | Decodes RDB 236 v4 (read-only v3 compat) `aaShardId` + `src_deployment` plus `peers[]`/`vrepls[]`. Rejects cross-deployment `DUPLICATE_SHARD_ID` collisions on the header `src_id` (against self **and** `aaFindKnownPeer(&src_id)`) or any `peers[]`/`vrepls[]` entry, increments counter, sets `errbuf = "duplicate-shard-id"`, and returns `NULL` before destructive `emptyData()` (no zombie fence). Compares `incoming_epoch > aaCurrentEpoch()` only when both `shard_id` and `deployment_id` match self. |
| **`aaRdbLoadOriginLineage()` (`is_merge`)** (`src/aa_lineage.c`) | Rejects (`C_ERR`, no zombie fence, increments counter) on header self-collision, header `aaFindKnownPeer(&src_id)` cross-deployment collision, or any `peers[]`/`vrepls[]` entry colliding across deployments with self or an existing `aaKnownPeer`. |
| **`aaRecordPeerAck()`** (`src/aa.c`) | Logs `LL_WARNING` and ignores acks carrying self `shard_id` or a mismatched `deployment_id`. |

### Intra-Deployment Multi-Primary Refusal and Decoupled `aa_topology_fenced`

`clusterShardHasDuplicatePrimary(shard_id, include_failed_empty, apply_failover_grace, out_p1, out_p2)` (`src/cluster_legacy.c`) scans `server.cluster->shards` and counts distinct primary nodes without `CLUSTER_NODE_HANDSHAKE | CLUSTER_NODE_MEET`.

- **Boot (`clusterLoadConfig()`):** Calls `(include_failed_empty=0, apply_failover_grace=0)` on every shard bucket, excluding `nodeFailed(n) && n->numslots == 0` so legitimate post-failover restarts succeed while `PFAIL` or slot-owning `FAIL` duplicates abort with `exit(1)`.
- **Runtime (`aa_topology_fenced`, decoupled from `aaIsNodeFenced()`):** `aaIsNodeFenced()` covers only `aa_zombie_write_fenced || aa_zombie_fenced || aa_self_fenced_quorum_loss || aa_debug_sim_fenced`. `aaCheckClusterTopology()` runs at **6 sites** (7 call lines): top of `aaCron()` (strictly before `if (aaIsNodeFenced()) return;`), `updateShardId()` (both branches), `clusterUpdateState()`, `REPLCONF aa-peer`, `psyncAACommand()`, and `fullsyncAACommand()`. It passes `apply_failover_grace=1`, excluding only the exact `server.aa_failover_former_primary` while `mstime() < server.aa_failover_grace_until` iff `n->numslots == 0 && n->configEpoch < myself->configEpoch` (a third rogue 0-slot lower-epoch primary is fenced immediately).
- **Blast radius while `aa_topology_fenced == 1`:** Client writes and `CMD_MAY_REPLICATE` commands (in both `call()` and `processCommand()` in `src/server.c`, plus `src/aa.c`) return `-DUPLICATE_SHARD_ID intra-deployment multi-primary\r\n`, and the same error blocks mutating `CLUSTER` subcommands (`FLUSHSLOT`, `FAILOVER`, `BUMPEPOCH`, `SET-CONFIG-EPOCH`, `SETSLOT`, `SYNCSLOTS ESTABLISH`) in both `call()` and `processCommand()`. `REPLCONF aa-peer`, `FULLSYNC_AA`, and `PSYNC_AA` return the same error via `aaWritePeerProto()` + `close_after_reply = 1`. Inbound `AAFRAME`, outbound peer pulls, `aa-ack`, `aaCron` PID reaping, `evict.c`, `expire.c`, `icr_peer`/ASM, and recovery/read commands (`CLUSTER RESET`, `CLUSTER REPLICATE`, `CLUSTER FORGET`, `CLUSTER MEET`, `CLUSTER NODES`, `AA`, `INFO`, `CONFIG`, reads) stay alive. `AA RESET-LINEAGE FORCE` does **not** clear `aa_topology_fenced`; only topology resolution clears it.
- **Zombie-fenced `CLUSTER` blocklist (`aaIsNodeFenced()`):** Both `src/server.c` and `src/aa.c` block `CLUSTER FLUSHSLOT`, `CLUSTER RESET`, `CLUSTER REPLICATE`, `CLUSTER FAILOVER`, `CLUSTER BUMPEPOCH`, `CLUSTER SET-CONFIG-EPOCH`, `CLUSTER SETSLOT`, and `CLUSTER SYNCSLOTS ESTABLISH`, while leaving `FORGET`, `MEET`, `INFO`, `AA`, and `CONFIG` open.

### Non-Empty Boot and Reload Mismatch Matrix

| Mode | Data Dir | `aa-lineage.conf` | RDB 236 / AOF `0x07` | `nodes.conf` (`myself->shard_id`) | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Standalone | Empty | Missing | None | N/A | Mint UUIDv4 (or validate `aa-shard-uuid`), write V3 (`epoch_mode standalone`). **OK.** |
| Standalone | Non-empty | Missing | Any | N/A | **Refuse (`exit(1)`).** |
| Standalone | Any | V1/V2 or `epoch_mode cluster` | Any | N/A | **Refuse (`exit(1)`).** *(Catches `cluster-enabled yes -> no`.)* |
| Standalone | Any | V3 (`standalone`) | None or matches | N/A | Refuse if on-disk V3 `region_id != aa-deployment-id` or `aa-shard-uuid != shard_id`; else **OK.** |
| Standalone | Non-empty | V3 (`standalone`) | Mismatched `deployment_id`, `shard_id`, or `epoch_mode != 1` | N/A | **Refuse (`exit(1)`).** *(Covers RDB 236 and AOF `0x07`.)* |
| CME | Empty | Missing | None | `S` | Adopt `S` (`CLUSTER_HEX40`), write V3 (`epoch_mode cluster`, `shard_id=S`). **OK.** |
| CME | Non-empty | Missing | Any | `S` | **Refuse (`exit(1)`).** |
| CME | Any | V1/V2 or `epoch_mode standalone` | Any | `S` | **Refuse (`exit(1)`).** *(Catches `cluster-enabled no -> yes`.)* |
| CME | Any | V3 (`cluster`, `S1`) | Any | `S2 != S1` | **Refuse (`exit(1)`).** *(Catches swapped/wiped `nodes.conf`.)* |
| CME | Any | V3 (`cluster`, `S`) | Mismatched `deployment_id`, `shard_id`, or `epoch_mode != 2` | `S` | **Refuse (`exit(1)`).** *(Covers RDB 236 and AOF `0x07`.)* |
| Either | Any | Self in `aa_retired_writers` | Any | Any | **Refuse (`exit(1)`).** *(Blocks boot into retired `(self_dep, cur_ep, H(self_replid))`.)* |

`aaRdbLoadOriginLineage()` calls `aaStashLoadedIdentity()` (`has`, `deployment_id`, `shard_id`, `epoch_mode`) on `!is_merge && !is_repl_sync` and rejects `aaShardIdIsValid(&server.aa_shard_id) && !aaShardIdEq(&src_shard_id, &server.aa_shard_id)` before mutating live lineage on reload. Boot calls `aaVerifyLoadedRdbIdentity("startup")` inside `aaLineageConfLoadAndReconcile()`, and `src/debug.c` calls it on `DEBUG RELOAD` (`"debug-reload"`) and `DEBUG LOADAOF` (`"debug-loadaof"`) before `aaOnNonSyncReloadLineageRotate()`. AOF `0x07` replay inside `aaframeCommand()` verifies `hdr.deployment_id == server.aa_deployment_id` and `aaShardIdEq(&hdr.shard_id, &server.aa_shard_id)` (or calls `aaStashLoadedIdentity()` during early boot before `aaLineageConfLoadAndReconcile()` sets `server.aa_shard_id`) and guards epoch updates on `!server.cluster_enabled`. `aaCheckNonEmptyDataDir()` (`src/aa_lineage.h`) ignores `nodes.conf` (written earlier by `clusterInit()`) and treats a non-empty `appendonly.aof.manifest` or non-empty data file as non-empty.

## Non-Blocking Zero-Freeze `FULLSYNC_AA`

`FULLSYNC_AA` uses a forked temp-file sender and a cooperative time-sliced receiver, keeping `$len\r\nbytes` framing, run-length-encoded (RLE) slot filters (`SLOTS rle`), and parent-thread TLS.

### Diagram 4: Async Forked Sender + Time-Sliced Incremental RDB Merge-Loader

```mermaid
sequenceDiagram
    participant C as Local Clients
    participant S as Sender Main (ae)
    participant Ch as Forked RDB Child
    participant R as Receiver Main (ae)

    R->>S: FULLSYNC_AA shard_id replid epoch [SLOTS rle]
    Note over S: aaCheckClusterTopology() + DUPLICATE_SHARD_ID before zombie<br/>Enforce active < 2 · snapshot fork-time aaShardId vector + sync_gen
    S->>Ch: pipe(O_NONBLOCK|O_CLOEXEC) + fork()
    Note over Ch: Close child_info_pipe[0..1], peer & other sender FDs<br/>Write temp-aa-send-* (RDB 82, 236 v4, RDBFLAGS_AA_SENDER) -> 9B status -> exit
    C->>S: Concurrent R/W (no main-thread freeze)
    Ch-->>S: Status (ok, rdb_size)
    Note over S: checkChildrenDone() else-branch reaps PID once
    S->>R: Drain pending replies · +FULLRESYNC_AA ... SYNCGEN gen / $rdb_size
    loop AE_WRITABLE 16 KiB chunks
        S->>R: Stream via parent TLS connWrite
    end
    S->>S: Replay fork vector w/ bound_overflow (-AAOVERFLOW_CAP on cap)<br/>unlink tmp, count-- → attach aa_outbound_peers

    Note over R: Phase A: O_CLOEXEC tmp in server.dir, aggregate cap 4 GiB, full write
    Note over R: Phase B: pause socket reads · serialize via WAIT_LOAD_SLOT
    R->>R: rdbPeekPreambleAA(): header <=82, 235/236 v4 (rw_cnt<=262144; v3 <=4096)<br/>Cross-deployment DUPLICATE_SHARD_ID -> abort before clear (no zombie fence)
    loop 1 ms ae timer: <=2000us OR <=256 keys
        R->>R: rdbLoadSingleEntryAA() via shared rdbLoadOneItem()<br/>rioGenericUpdateChecksum + RDBFLAGS_AA_MERGE
        C->>R: Local R/W execute between slices
    end
    R->>R: EOF: verify CRC64, commit pending_sync_* (epoch/regression guarded)<br/>unlink tmp, resume reads + trailing AAFRAME v4
    R->>S: REPLCONF aa-ack shard_id ... sync-gen gen (*11..*17, unfence on match)
```

- **Concurrent writes, `DEL`, and `FLUSHSLOT`:** `aaMergeRdbEntry()` merges commutatively; newer tombstones (`db->tombstones`) or flush epochs suppress older snapshot entries. Filtered destructive rejoins clear and fence only `filter_slots` via time-sliced `rdbClearStepAA()` (`HASHTABLE_ITER_SAFE` opened per slice, rewinding to `post_hdr_off` on completion).
- **Handshake and stream safety:** Pending `c->buf`/`c->reply` replies drain before attaching the streaming write handler, and `c->flag.aa_outbound_peer` is set only after full-sync admission and temp-file/pipe setup succeed (prior to `fork()`). Outbound peer handshakes use non-blocking `link->send_buf`, enforce `WAIT_REPLCONF` `+` replies, and bound control lines (`64 KiB`) and `WAIT_PSYNC` vector lines (`1 MiB`).
- **Start-vector commit, slot coverage, and post-`FULLSYNC_AA` durability:** The receiver keeps `+FULLRESYNC_AA` start vectors self-only and relies on `RDB 236` v4 (taken at the same `fork()` snapshot) for foreign `deployment_id`, `offset`, and `last_contig_hlc`, resetting dedup entries and guarding `in_valid` on `epoch > v->epoch`. Both `aaRdbLoadOriginLineage()` and `pending_sync_*` commit gate `vrepls[]` adoption on non-empty `aaSlotBitmapCoversSelf(bmp)` (unioning owned, `IMPORTING`, `getImportingSlotSource`, and pending-drain slots so partial-overlap or unattached-replica loads never advance offsets). Under `appendfsync always` (or `aa-sim-fsync-hold`), `is_merge` never copies sender `durable_offset` or `last_contig_durable_hlc`; instead, merged origins stage post-CRC64 in `aa_post_sync_promote`, suppressing premature promotion in `aaFormatVRepl2StringForFlush()` and `aaOnDurableCommit()` until an async `rewriteAppendOnlyFileBackground()` (retried on `C_ERR` or `AOF_WAIT_REWRITE`, skipped when `AOF_OFF`) persists the new AOF manifest (`persistAofManifest() == C_OK`) and `aa-sim-fsync-hold` is clear. Non-fenced peers clear `force_fullsync_persisted` after commit via `aaLineageSetPeerForceFullsync()`; fenced peers stay fenced until matching `sync-gen` ack. Incoming temp files enforce an aggregate `aa-max-fullsync-rdb-bytes` (`4 GiB`) cap.
- **Disconnect, stall reaping, tail spool, and pre-verify CRC64:** Runtime aborts use `AA_FS_KILL_ASYNC` (`SIGTERM` + `WNOHANG` + orphan PID tracking with no main-thread sleep); server shutdown uses bounded `AA_FS_KILL_SYNC` (`SIGTERM` 200 ms, then `SIGKILL` 1000 ms). Active senders track `last_progress_mstime` (initialized at creation, reset when `tmp_fd` opens post-fork, and updated strictly when `connWrite()` returns `> 0`); `aaCron()` reaps stalled senders past `aa-fullsync-stall-timeout-ms` (`60000` ms default; `0` disables) and increments `aa_fullsync_stalled_total`. Each sender opens a disk-backed tail spool (`temp-aa-tail-<pid>-<seq>`, capped by `aa-max-fullsync-rdb-bytes` and closed in fork children) prior to `fork()` and appends every post-fork frame before any zero-buffer or oversize ring reset so small backlogs under `appendfsync always` still converge cleanly; spool failure/eviction unlinks immediately, increments `aa_fullsync_backlog_evicted_total`, and triggers jittered backoff on both `RECV_RDB` and `ONLINE` EOFs (cleared only after `10 s` sustained `ONLINE`, without counting clean EOFs as TLS failures). On the receiver, `RDBFLAGS_AA_PREVERIFY_CRC` runs a cooperative `1 MiB`-per-slice CRC64 pre-pass (`rdbVerifyStepAA()`) before preamble inspection, `emptyData()`, zombie fencing, or streaming keys into `server.db`, rewinding to `post_hdr_off` and restoring `post_hdr_cksum = crc64(0, magic9, 9)` only after verifying the trailer. Extra snapshots queue in `AA_PEER_STATE_WAIT_LOAD_SLOT`. `rioGenericUpdateChecksum` runs directly without re-entrant `rdbLoadProgressCallback`.

## Vector GC, Stream Retirement, and Ejection

GC operates at two coupled levels: per-`aaShardId` **offset-gated causal stability** for live streams and tombstones (bridged to `deployment_id` via per-tick cached `deployment_floors[]`), and **scale-down stream retirement** to reclaim departed shards cleanly with bounded state.

### Diagram 5: Offset-Gated Vector GC Horizon, Stream Retirement, and Deployment Bridge

```mermaid
flowchart TB
    S["Deployment 1 deletes k at (150, dep=1)<br/>Stream U3a write (100, dep=3) still in flight<br/>U2a acked: S1a=200, U3a=50 · U3a acked: S1a=200, U3a=100"]
    S --> Bad["BROKEN scalar min(last_acked_hlc) = 200<br/>150 <= 200 -> PURGE -> U3a (100) RESURRECTS k"]
    S --> Good["Offset-Gated Per-aaShardId Horizon (ValkeyModuleAAGcHorizon)<br/>aa-ack: shard_id=off@hlc (*11/*9, strictly p->acked_origins)<br/>Idle U3a echoed by relay U2a (acked_offset==0 && acked_hlc>0 when absent from v_repl;<br/>lineage_ok: replid match && v->epoch <= kp->last_ack_epoch)<br/>horizon(S1a)=200 · horizon(U3a)=50 · deployment_floors[dep] = min(horizon(s in dep))"]
    Good --> Check["Tombstone GC: safe_h = min(deployment_floors[t.dep], global_floor)<br/>Purge iff safe_h > 0 AND delete_hlc < safe_h (strict <)<br/>150 < 50 -> FALSE (tombstone retained)"]
    Check --> Ret["AA STREAM RETIRE S1b -> persist retired_streams + retired_writers<br/>Reject reconnect: -AARETIRED (close_after_reply=1)<br/>Per-entry prune via is_canonical || self_owned once global_floor > retired_hlc"]
```

- **Idle-origin liveness:** `aaFormatVReplAckString()` emits `<self_shard_id>:<epoch>:<replid_tag16>=<self_off>@<self_hlc>` monotonically (suppressing ticks when fsync-gated with pending hold or `offset > durable_offset`). For remote streams present in `aa_v_repl`, relays adopt an authoritative self-ack when `(epoch, replid_tag)` match, `local_off >= self_ack->acked_offset`, and `self_ack->acked_hlc > local_hlc`; for idle connected peers absent from `aa_v_repl`, relays scan `aa_known_peers` and emit `0@<self_ack_hlc>` when an authoritative self-ack confirms `offset == 0 && hlc > 0` (omitting unowned transitive origins from `v_repl_fsync_v2` and skipping `0@0` placeholders in `aaBuildMergedAckState()` for confirmed idle origins).
- **Fail-closed offset-gated lookup:** `aaComputeOriginStableHorizon(shard_id)` consults direct `p->acked_origins` (preferring fresh direct acks within `tau_eject`) and merged transitive `fwd` observers (failing closed to `0` on any overflow, missing observer, or hop-cap violation), returning `0` for invalid IDs or `self` when `ack_p.acked_offset > local_off`. For remote streams trailing `ack_p.acked_offset`, contribution clamps to `last_contig_hlc` (or `last_contig_durable_hlc` when fsync-gated). Per-tick `deployment_floors[]` aggregates active non-retired streams per `deployment_id` (falling back safely to `global_floor_hlc` for retired-deployment keys), and tombstone GC uses strict `delete_hlc < safe_h`.
- **Offset-gated `aa-ack` v2 (`ack-ver 2`), transitive `fwd`, and `obs-deps`:** `REPLCONF aa-ack` emits `ack-ver 2` with per-origin lineage triples (`<shard_id>:<epoch>:<replid_tag16>=<off>@<contig_hlc>`), optional snapshot-replaced `fwd <obs_csv>|none|overflow:<src_sid>|<hops_u8>` (`<observer_sid>|<origin_sid>:<epoch>:<replid_tag16>=<off>@<contig_hlc>|<hops_1..16>`, split-horizon per direct sender, emit cap `4,096` covering `N <= 64` meshes), and optional `obs-deps <obs_dep_csv>|none` (`<observer_sid>=<deployment_id>`, cross-sender disagreements set `dep = 0` fail-closed). Preserving `(observer, origin)` records avoids min-echo deadlocks on triangles/rings, lets idle origins echo authoritatively across multi-hop lines, and keeps unidirectional rings live via `eff_last_seen = max(last_ack_mstime, last_fwd_mstime)` without ever clearing `reintegration_fenced`. When pair count exceeds `4,096` or hop count exceeds `16`, nodes emit source-attributed `fwd overflow:<src_sid>|<hops>` (never masking overflow behind monotonic HLC guards, never latching on self-echoed overflow, and aging out cleanly across cycles in `<= 16` ticks once the root cause clears). Non-self origins update monotonically only within matching `(epoch, replid_tag)` and fail closed (`conflict = 1`, `acked_hlc = 0`) on equal-epoch distinct tags until a strictly higher epoch or a persisted `sync-gen` unfence clears stale non-self entries. Direct self origins preserve authoritative same-epoch `replid` rotation. `aaFormatVReplAckString()` omits entries with `offset > 0` and zero `replid_tag` (rate-limited warning) so a missing lineage tag never drops the entire ack.
- **Scale-down retirement (`AA STREAM RETIRE <shard_id>`), `AA_OP_STREAM_RETIRE (0x08)`, & dynamic `aa_retired_writers`:** Rejects `self`, unknown, and active connected peers, stages the shard's retired writer tuple into the O(1) `hashtable` `aa_retired_writers` (soft config `aa-max-retired-writers`, default `65,536`, range `0..262,144`, `0` = hard cap only; `+1,024` promotion headroom; hard cap `262,144`, validated on load and pre-opcode-236 save), persists `retired_streams` and `retired_writers` atomically to `aa-lineage.conf` (limit `64 MiB`, checked post-checksum) with full rollback on failure, and broadcasts `AA_OP_STREAM_RETIRE (0x08)` `RETIRE` (reusing `aaFrameHdrV4` `104 B`, routed unfiltered via `relay_and_aof:`, skipped on `is_aof_replay` so GC'd entries do not resurrect before `BGREWRITEAOF`). Hubs merge `writers_csv` (max `16`) with local lineage candidates, persist save-first with rollback (freeing newly allocated peer entries on error), and close lingering direct links to the retired shard asynchronously. Global canonicality (`aaComputeIsCanonicalFolder()`) spans direct and `fwd` observers using `obs-deps` (unknown or conflicting `deployment_id` fails closed to `0`; note asymmetric-CME deployments remain scoped to canonical cluster shards). Step 6 persists deletions (`pending_prune = 1`) strictly before removing `aa_retired_writers` and emits canonical `AA_OP_STREAM_RETIRE` `PRUNED` post-iterator when HLC borrow is healthy so non-canonical hubs prune `self_owned == 0` entries cleanly. `RDB 236` `is_merge` carries remote `self_owned == 0` retired writers while continuing to skip `self_owned == 1`. *Quiesce precondition:* `AA STREAM RETIRE` requires stopping writes on the retired shard first; a delayed delta arriving after canonical `PRUNED` deleted the writer entry can be treated as a new origin, and a locally extended `retired_hlc` strictly above `pruned_hlc` conservatively retains the local entry until a higher floor clears it. Reconnects on `REPLCONF aa-peer`, `PSYNC_AA`, or `FULLSYNC_AA` reply `-AARETIRED stream retired` with `close_after_reply=1` and stop automatic peer retries; incoming non-AOF/non-migration/non-HA canonical mutating frames from a retired `aaShardId` route through `lost_frame = 1; goto relay_and_aof:`. Retired-writer `AA_OP_CRDT_DELTA` rejection is gated on closure (`rw->retired_hlc > 0 && aaComputeGlobalCausalFloor() > rw->retired_hlc`), so live pre-closure orphans still merge and re-emit `SPLIT_RECONCILED` (extending `rw->retired_hlc` and resetting `sweep_gen = 0` atomically if `hdr.hlc > rw->retired_hlc`). Once `global_floor_hlc > retired_hlc`, the empty stream drains from `v_repl`, `aa_origin_backlogs`, and `aa_known_peers`, incrementing `streams_retired_gc_total`.
- **Owner-folded `self_owned` retirement & per-writer incomplete tracking:** `aa_retired_writers` entries carry `uint8_t self_owned` (`1` when staged locally by `aaOnConfigEpochBump()` or `aaOnLocalPromotionPersist()`, persisted in `# AA-LINEAGE-V3` and non-merge RDB 236 v4; `self_owned == 1` entries are omitted on `is_merge` so remote peers never drop in-flight non-failover deltas, whereas `self_owned == 0` entries propagate) and `fold_incomplete_gen`. Promotion fails closed on cap exhaustion instead of silently skipping fencing (`shiftReplicationId()` exits `1`). Pruning no longer blocks globally behind `reintegration_fenced` peers because rejoin requires destructive `FULLSYNC_AA`. The prune loop checks `!hz_cache.is_canonical && !rw->self_owned` per entry. Via `ValkeyModuleAAGcHorizon` `version = 2` (append-only `mark_writer_fold_incomplete`, preserving `VALKEYMODULE_AACRDT_VERSION = 4` binary compatibility for `version = 1` modules), folding failures (overflow, `folded[]` cap, backward clock step with `max_w_hlc > retired_hlc`) pin only the affected retired writers on that key instead of latching the entire server, while `alloc_fold_hlc()` borrow exhaustion still sets the server-wide incomplete latch. `AA INFO` exposes `retired_writers_count`, `retired_writers_cap`, `retired_writers_hard_cap`, `retired_writers_utilization_pct`, `crdt_fold_incomplete_writers`, and per-sweep deduplicated `crdt_fold_incomplete_keys`.
- **Ejection, save-first retirement GC, and backpressure:** Self-fences for quorum loss at `50%` of `aa-peer-eject-timeout-ms` (`1 h`, when `aa-self-fence-on-quorum-loss` is enabled) and ejects silent peers at `100%` using transport liveness (`max(last_ack_mstime, last_fwd_mstime)`). Emergency eviction at `aa-max-tombstone-bytes` (`256 MiB`) tracks causal forward progress separately in `last_progress_mstime` (initialized on creation and unfence only; refreshed strictly on forward ack progress or caught-up state against `last_contig_{durable_}hlc`, pausing `fwd`-only peers during active foreign `fwd_overflow`) so frozen zero-progress acks cannot defeat emergency ejection while idle caught-up peers stay alive. `aaTombstoneGcCycle()` rolls back peer flags and `aa_last_eject_mstime` if `aaLineageConfSaveAtomic()` fails, marks retired streams `pending_gc = 1` before calling `aaLineageConfSaveAtomic()` (deleting RAM/backlog state and bumping `streams_retired_gc_total` strictly after `C_OK`), and deferred `is_merge` remote retired writers persist immediately after RDB 236 CRC64 verification (with `aaCron()` retry via `aa_lineage_save_dirty` on save failure). Destructive rejoin checks majority quorum / highest floor, supports optional quarantine RDB dump, and unfences only after load + matching `sync-gen`. Under `appendfsync always`, `aaHoldBatch` (`64 MiB`, tracking `8,192 B` bitmap overflow slots alongside frame bytes) gates `durable_offset` in commit callbacks. Local `EXPIRE*`/`PERSIST` (including `MULTI/EXEC` pending keys) estimate TTL-inline payload bytes via `aaEstimateCommandHoldBytes()`, and wire `icr_peer` `AAFRAME`s enforce the hold cap strictly pre-mutation (backing off cleanly without setting `force_fullsync=1`, counting rejections in `aa_hold_cap_reject_total`); rare post-mutation growth past pre-mutation estimates pauses inbound pulls without dropping frames and increments `aa_hold_cap_overshoot_total`.

## CRDT Module ABI v4 (Contract v4) and Type-Agnostic Boundary

Write metadata (`aaKeyMeta`, `12 B`) lives in `robj` Slot `0`; key-level tombstones (`db->tombstones`) and TTL provenance (`db->ttl_meta`) live in **separate per-DB `kvstore`s** so eviction sampling on `db->keys` stays clean. PN-Counter writer slots and OR-Set dots key on **`(deployment_id, writer_epoch, replid_tag)`** (64-bit FNV-1a tag matching core `aaReplidTag64`), keeping CRDT state `O(active deployments)` across unbounded shard churn and avoiding any CRDT binary wire-format change (`PN_STATE_VERSION` stays `3`).

Earlier revisions let server code inspect collection-specific PN-Counter and Hash encodings (`aaIsPnArchiveDeltaFrame`, `aaIsPnArchivePayload`), match registered `type_name` strings (`"string"`, `"hash"`, `"pncounter"`, `"counter"`), and tie `merge-post-gc` error messages to `"PN-Counter"`. That blocked adding new compacting types without editing core replication code. **ABI v4 replaces those hardcoded checks with declarative capabilities and an optional receiver-side payload classifier.** Wire protocol (`aa-proto-version 4`), identity config (`aa-deployment-id`), `RDB 82` (`235`–`241`), `AOF 0x07`, `# AA-LINEAGE-V3`, `VALKEY_AA_CONTRACT_VERSION` (`4`), and `ValkeyModuleAAGcHorizon` (`version = 2`, append-only expansion binary-compatible with `version = 1`) all remain unchanged.

### Diagram 6: `ValkeyModuleAACRDTMethodsV3` (ABI v4, Contract v4) and Type-Agnostic Boundary

```mermaid
flowchart TB
    subgraph Core["src/valkeymodule.h (ABI v4) / src/aa_contract.h (Contract v4)"]
        ABI["ValkeyModuleAACRDTMethodsV3 (version=4, MAX_TYPES=256)<br/>capabilities · optional stateless classify_delta<br/>intercept_cmd · merge_delta · merge_state · encode_state<br/>gc_tombstones · slot_export_meta · on_tombstone_reset"]
        HK["valkey_aa_hooks (internal core bridge)<br/>on_classify_delta · has_capability<br/>on_remote_apply(..., is_maintenance)<br/>on_fullsync_merge · on_tombstone_apply"]
        HZ["ValkeyModuleAAGcHorizon (version=2, compat w/ v1)<br/>query_deployment · query_global_floor · query_writer_retired<br/>alloc_fold_hlc · emit_archive_delta · is_canonical_folder<br/>is_canonical_for_writer · mark_fold_incomplete<br/>mark_writer_fold_incomplete"]
    end
    subgraph Mod["valkey_aa_crdt.so (AA_STATIC_ASSERT VALKEY_AA_CONTRACT_VERSION == 4)"]
        PN["PN-Counter (aa_pncnt1, id=1, PN_STATE_VERSION 3)<br/>CAP_REQUIRES_DESTRUCTIVE_REJOIN | CAP_LAZY_GET_REPLY<br/>pnClassifyDelta() · OP_ARCHIVE (7, 78 B LE) · folded[] (66 B)"]
        OR["OR-Set (aa_orset1, id=2)<br/>CAP_NONE · classify_delta=NULL"]
        FH["Field-LWW Hash (aa_fhash1, id=3)<br/>CAP_REQUIRES_DESTRUCTIVE_REJOIN · hashClassifyDelta()<br/>HF_PN compaction · atomic rollback · val_hlc==0 guard"]
        REP["AACRDT.REPLAY<br/>write deny-oom admin deny-script"]
    end
    RGA["Phase 2 / Future Types (zero src/ edits)<br/>Single-key ops via same replication path"]
    ABI --> PN
    ABI --> OR
    ABI --> FH
    HK --> ABI
    HZ --> PN
    HZ --> FH
    ABI -.->|"same contract"| RGA
```

- **Why receiver-validated classification instead of wire flags:** Every bit of `aaFrameHdrV4.flags[7:0]` is already assigned (`KEEPTTL`, `HAS_PREV_HLC`, `LOCAL_REPL_ONLY`, `FORCE_STATE`, `HAS_VAL_HLC`, `HAS_DEPLOYMENT_OVERFLOW`, `SPLIT_RECONCILED`, `LOCAL_HA_REPL`) — there are **zero spare bits**. Adding a maintenance flag on the wire would break `aa-proto-version 4` and would still be unsafe to trust from a sender: a buggy or malicious peer could set `MAINTENANCE=1` on an ordinary mutating delta to bypass retired-writer fencing and revive deleted keys. Calling the receiver's own registered `classify_delta(delta, delta_len)` keeps the wire format unchanged, inspects only payload bytes (no DB, key, HLC, or epoch inputs, so envelope metadata cannot steer classification), and removes duplicated PN-Counter/Hash parsing from `src/aa.c` and `src/module.c`.
- **`ValkeyModuleAACRDTMethodsV3` (ABI v4) and fail-closed v3 rejection:**
  - `VALKEYMODULE_AACRDT_VERSION` bumps from `3` to `4`, and `AA_CRDT_MAX_TYPES` increases from `32` to `256` so every documented `uint8_t` `crdt_type_id` in `1..255` can register (`0` stays rejected; duplicate active IDs and unknown capability bits fail closed).
  - `VM_RegisterAACRDTType()` rejects `methods->version != 4` with `VALKEYMODULE_ERR` and an explicit version-mismatch warning directing operators to upgrade the module and server together. Silently accepting an ABI v3 `.so` as `capabilities = 0, classify_delta = NULL` would disable `merge-post-gc` protection and drop retired-writer compaction deltas (risking double-counts); loading an ABI v4 `.so` on an ABI v3 server likewise fails closed via the older server's strict `methods->version != 3` check.
  - `capabilities` bitmask: `VALKEYMODULE_AACRDT_CAP_NONE` (`0`), `VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN` (`1ULL << 0`, marks types with non-idempotent post-GC history that disallow `merge-post-gc`), and `VALKEYMODULE_AACRDT_CAP_LAZY_GET_REPLY` (`1ULL << 1`, enables lazy `GET`/`MGET` dispatch on `OBJ_MODULE` keys without registering `GET`/`MGET` in `read_cmds` and without matching `type_name == "string"`).
  - `classify_delta(const char *delta, size_t delta_len)` is optional: when `NULL`, non-empty payloads classify as `VALKEYMODULE_AACRDT_DELTA_MUTATION` (`0`), never `MAINTENANCE` (`1`). Zero-length payloads are always `VALKEYMODULE_AACRDT_DELTA_INVALID` (`-1`), and any return value outside `{-1, 0, 1}` is coerced to `INVALID`.
  - Built-in registrations in `valkey_aa_crdt.so`: PN-Counter (`id=1`, `CAP_REQUIRES_DESTRUCTIVE_REJOIN | CAP_LAZY_GET_REPLY`, `pnClassifyDelta()` enforcing all stateless 78 B `OP_ARCHIVE` invariants), OR-Set (`id=2`, `CAP_NONE`, `classify_delta = NULL`), and Hash (`id=3`, `CAP_REQUIRES_DESTRUCTIVE_REJOIN`, `hashClassifyDelta()` reusing `hashParseDeltaValidate()` with exact outer/inner bounds and zero trailing or nested outer ops, delegating inner `OP_ARCHIVE` bytes to `pnClassifyDelta()`).
- **Unambiguous `merge-post-gc` lifecycle:**

| Event | Condition | Outcome |
| :--- | :--- | :--- |
| **Server startup** | `aa-enabled yes`, `aa-fenced-rejoin-policy merge-post-gc`, and any loaded type sets `CAP_REQUIRES_DESTRUCTIVE_REJOIN` | Exit `1` with generic message containing `"merge-post-gc"` (no collection name). |
| **Runtime `CONFIG SET`** | Setting `aa-fenced-rejoin-policy merge-post-gc` while `aa-enabled yes` and a loaded type sets `CAP_REQUIRES_DESTRUCTIVE_REJOIN` | Reject with `"merge-post-gc rejoin policy is unsupported with loaded CRDT capabilities"`. |
| **Runtime `MODULE LOAD`** | `aa-enabled yes`, `merge-post-gc` active, and registering module sets `CAP_REQUIRES_DESTRUCTIVE_REJOIN` | Reject registration (`VALKEYMODULE_ERR`) with warning containing `"merge-post-gc"` (zero coexistence window; `CAP_NONE` types still load). |
| **Unregistration (`ValkeyModule_UnregisterAACRDTType()`)** | Last live key removed and last `CAP_REQUIRES_DESTRUCTIVE_REJOIN` type unregistered (also called by `moduleUnregisterCleanup()` on failed `OnLoad`) | Clears registry entry; when active count reaches `0`, resets `on_classify_delta` and `has_capability` to `NULL` alongside existing hooks. Subsequent `CONFIG SET merge-post-gc` succeeds; reloading a `CAP_REQUIRES_DESTRUCTIVE_REJOIN` type under `merge-post-gc` is rejected. *(Note: upstream Valkey unconditionally refuses `MODULE UNLOAD` for any module calling `ValkeyModule_CreateDataType()`, so runtime hook clearing runs via `ValkeyModule_UnregisterAACRDTType()` rather than `MODULE UNLOAD`.)* |
| **Defense-in-depth** | `aaStartIncrRdbLoad()` / `aaCanPerformDestructiveRejoin()` | Queries `has_capability(CAP_REQUIRES_DESTRUCTIVE_REJOIN)` with generic capability wording. |

- **`MAINTENANCE` post-conditions, no-forward-reset rule, and rollback:**
  - `aaCrdtOnRemoteApply()` enforces `is_maintenance == 1` only for `AA_OP_CRDT_DELTA`, skips `server.aa_type_clash_total++` for maintenance deltas, and checks post-conditions whenever `merge_delta()` returns `VALKEYMODULE_OK`: key existence, `moduleType *`, `aaKeyMeta` (`hlc`, `deployment_id`, `flags`), and expiry (`objectGetExpire()`) must all be unchanged. Any violation logs `LL_WARNING` and returns `C_ERR` without advancing `v_repl`, dedup, relay, or AOF, **but does not automatically roll back in-place DB mutations already performed by the buggy module** (core cannot generically revert arbitrary C-module mutations without a DB snapshot). *(Trust boundary note: C modules share the server's address space, so these checks catch contract bugs and prevent remote wire spoofing, not adversarial native code.)*
  - Whenever `merge_delta()` or `merge_state()` returns `VALKEYMODULE_ERR`, the module must roll back so key existence, value, `aaKeyMeta`, and expiry stay completely unchanged.
  - **No forward reset via `OP_ARCHIVE`:** Because `MAINTENANCE` bypasses retired-stream and closed-writer drops, allowing `OP_ARCHIVE` to trigger `pnCounterOnReset()` when `delta_reset_hlc > c->reset_hlc` would let a buggy or malicious retired writer wipe live counter slots. `pnMergeArchiveDelta()` refuses any forward reset (restores its snapshot and returns `-1`, holding `v_repl` unchanged). If a legitimate `OP_ARCHIVE` overtakes a causal `DEL` tombstone from a third deployment, the stream retries until that `DEL` arrives.
- **Fail-closed dispatch and offset invariance:**
  - **No CRDT module loaded (`aa_hooks.on_remote_apply == NULL`):** Incoming `AA_OP_CRDT_DELTA` / `AA_OP_CRDT_STATE` frames never fall through to `relay_and_aof:` and never advance `v_repl` or dedup. Direct/live callers receive `-ERR` (when `!reply_off`), local HA replication logs a warning and closes the client (`freeClientAsync`), and AOF replay logs fatal and exits `1`.
  - **Arity, decoding, unknown types, and invalid payloads:** `AA_OP_CRDT_DELTA` requires `sub_argc == 2` and decodes `sub_argv[1]` via `getDecodedObject()` before `on_classify_delta()`. Unregistered/inactive `crdt_type_id` (`0`, `>= 256`, or inactive), `INVALID` payloads (including empty payloads or out-of-range callback return values), and failed `on_remote_apply()` calls do not advance `v_repl`, dedup, relay, AOF, or `rw->retired_hlc`: direct/live callers receive `-ERR` (guarded by `!c->flag.reply_off && c->id != CLIENT_ID_AOF`), authenticated `icr_peer` links log `LL_WARNING`, increment `aa_crdt_apply_fail_total`, discard buffered pipelined frames, close immediately with dedicated `apply_fail_backoff_ms` (reset only once the failed origin reaches `last_fail_offset` or completes `FULLSYNC_AA`, escalating to RAM-only `force_fullsync = 1` after `5` consecutive same-offset failures), local HA replication closes the link (`freeClientAsync`), and AOF replay logs fatal and exits `1`.
  - **Retired streams and `AA_OP_CRDT_STATE`:** Valid `MUTATION` deltas from retired streams or causally closed writers drop as `lost_frame = 1`; `AA_OP_CRDT_STATE` from a retired stream preserves `lost_frame = 1` dropping. For open retired writers, extended `rw->retired_hlc` and `sweep_gen = 0` persist save-first **before** `on_remote_apply()` runs; if persistence fails, both fields roll back cleanly, `server.db` stays untouched, and `icr_peer` closes with backoff (without incrementing `aa_crdt_apply_fail_total`). If save succeeds and `on_remote_apply()` subsequently fails, the server rolls back both fields and re-saves `aa-lineage.conf`, keeping the conservatively extended `retired_hlc` (`sweep_gen = 0`) aligned across RAM and disk only if the rollback re-save fails.
  - **HA/AOF replay, full-sync fallback, and tombstone survival:** `aaAdvanceVReplEx()` on `is_local_ha_repl` and `is_aof_replay` runs only after `hdr.dbid` validation and successful `on_remote_apply()`. `aaMergeRdbEntry()` fails closed (`return -1`) if `val_is_crdt && !aa_hooks.on_fullsync_merge` instead of overwriting via LWW. `aaRdbLoadTombstone()` checks `on_tombstone_apply() == 1` so surviving CRDT objects update `aaKeyMeta` to `(delete_hlc, deployment_id)` instead of being deleted by `dbSyncDelete()`, matching live `AAFRAME` `AA_OP_TOMBSTONE`.
  - **Non-contiguous watermark note:** When frame `O` fails and holds `v->offset` and `v->last_contig_hlc` at `O - 1`, a subsequent frame `O + 1` can still advance `v->last_applied_hlc` and `aa_applied_hlc_watermark`. `aaComputeOriginStableHorizon()` uses `local_contig_hlc` and guards `local_off >= ack_p->acked_offset` so tombstones are not purged prematurely.
- **Two-step `OP_ARCHIVE` compaction (PN-Counter & `HF_PN` Hash):**
  1. A slot `(deployment_id, writer_epoch, replid_tag)` is folded when `is_canonical_for_writer()` returns non-zero (either global canonical folder or live primary owning a `self_owned=1` slot; `is_canonical_folder` remains the fallback when `is_canonical_for_writer` is `NULL`) and `query_writer_retired()` proves `global_floor_hlc > retired_hlc`. `is_canonical_for_writer` is wired across `src/aa.h`, `src/valkeymodule.h`, `src/module.c`, `modules/valkey_aa_crdt/valkey_aa_crdt.c`, `crdt_pncounter.{h,c}`, and `crdt_hash.c`.
  2. Folding mints a fresh `fold_hlc` via `alloc_fold_hlc()` (fail-closed on borrow exhaustion), reserves a transient `66 B` `folded[]` marker (carrying `max_writer_hlc`, `folded_at_hlc`, exact `folded_p`, and `folded_n`) and atomically checked-adds `(p_val - n_val)` into **`archived_base`** (kept strictly separate from initial string `base_val`, with `10^18`-scaled fixed-point bounds for float counters) **before** deleting the slot, then emits **`PN_DELTA_OP_ARCHIVE` (`7`, `78 B` packed LE, carrying trailing `uint8_t is_float`)** via `emit_archive_delta()`. Any aborted, capped, or failed fold invokes `mark_fold_incomplete()`, and `aa_crdt_gc_sweep_gen` advances only when `is_canonical && !fold_incomplete && completed_full_sweep && !fenced`.
  3. On merge, `OP_ARCHIVE` ignores pre-reset folds via `max_writer_hlc <= (reset_hlc, reset_deployment)`, refuses forward resets (`delta_reset_hlc > c->reset_hlc`), updates `archived_max_writer_hlc`, `archived_max_writer_deployment`, and `purged_max_folded_at_hlc` strictly on marker purge inside the `34 B` `HAS_ARCHIVED` section, reconciles async GC purge skew via exact 256-bit prefix ordering (with reset-skew bypass when `archived_max_writer <= floor`, preserving `dst->purged_max_folded_at_hlc` as `skip_folded_le_hlc`), never resurrects deleted/tombstoned/`HF_STR` keys or bumps LWW `val_hlc`, reconciles concurrent crossing folds with `folded_at_hlc = max(...)`, and blocks delayed pre-fold deltas matching `folded[]`. Settled `archived_base` prefix mismatches fail closed.
  4. Transient `folded[]` markers purge strictly when **`global_floor_hlc > folded_at_hlc`**, settling back to `O(active deployments)` with zero double-counting or lost counts.
- **Lifecycle and DB coverage:** `valkey_aa_crdt.c` asserts `VALKEY_AA_CONTRACT_VERSION == 4` at compile time. Registration rejects colliding `crdt_type_id`; `ValkeyModule_UnregisterAACRDTType` refuses unload while live keys exist. Returned `delta_frame`/`state_str` objects call `autoMemoryFreed(&ctx, VALKEYMODULE_AM_STRING, ...)`. Hash `HF_STR`/`HF_TOMB` → `HF_PN` promotions merge into a staging `aaPNCounter` before mutating field state. `crdtCommonAofRewrite()` passes the active DB ID via `ValkeyModule_GetKeyAAMetaDb` across all logical DBs (`0..databases-1`). Fenced peers with any loaded CRDT type declaring `CAP_REQUIRES_DESTRUCTIVE_REJOIN` use destructive rejoin. `PN_STATE_VERSION` `3` caps `slots[]` at `65,535` entries (warning past `4,096`) and `folded[]` at `4,096` entries and validates v1/v2/v3 codecs strictly.
- **Remaining generic core coupling and module invariants:**
  - **`AA_INTERCEPT_PASSTHROUGH` hazard on writes:** If a CRDT module returns `AA_INTERCEPT_PASSTHROUGH` (`-1`) on a rejected write while `aa-enabled yes`, `call()` falls through to the native command with `AA_GATE_PASS_LOCAL_NO_AA`, mutating local state without replication. Module write handlers must return `AA_INTERCEPT_HANDLED_NO_SYNC` (`0`) with an `-ERR` reply for unsupported options or wrong-type keys.
  - **Direct generic `aaCrdt*` calls:** Classification and capability queries go through `valkey_aa_hooks`, while 8 generic bridge helpers (`aaCrdtExecuteCommand`, `aaCrdtTryGetReply`, `aaCrdtGetTypeName`, `aaCrdtCheckNonAaModuleRead`, `aaCrdtCronGc`, `aaCrdtBuildSlotMigrateFrame`, `aaCrdtEncodeObjStateForAA`, `aaCrdtPropagateLocalState`) are still invoked directly from `src/`.
  - **Single-module `AACRDT.REPLAY`:** `AACRDT.REPLAY` lives inside `valkey_aa_crdt.so` and dispatches only that module's own registered types; a separate second `.so` module cannot use HA replica replay through `AACRDT.REPLAY` without a generic core replay hook.
  - **Single-key, single-frame command execution:** `aaCrdtExecuteCommand()` assumes the key is at `argv[1]` and emits at most one frame per command. Multi-key, composite, and blocking commands remain fail-closed pending a separate generic multi-key contract.
  - **Additional disclosed edges:** `aaCrdtEncodeObjStateForAA()` passes `db = server.db[0]` and `key_obj = NULL`; when `aa-enabled no`, only `aa_crdt_read_id` (not `aa_crdt_write_id`) routes to registered modules so persisted CRDT reads succeed while writes return `WRONGTYPE`; `src/valkeymodule.h` declares `ValkeyModule_UnregisterAACRDTType` and `ValkeyModule_GetKeyAAMetaDb` while modules retrieve the other 4 registered AA APIs via `GetApi()`; `pfcountCommand` remains suppressed in `aaCommandGateCore()` unless overridden by a module's `read_cmds`; and `PN_STATE_VERSION 3` grows `slots[]` dynamically up to `65,535` (warning past `4,096` and reporting `"PN-Counter writer slot cap (65535) reached"` rather than `"out of memory"`), while `AA_MAX_PN_FOLDED = 4,096` batches retired-slot folding across multiple GC sweeps.

## Persistence, Cluster Slot Migration, and Security

- **RDB `81`/`82`, `236` v4, and forkless guard:** `rdbEmitVersion()` emits **`81`** when off, **`82`** when on (loader accepts `<= 82`). `RDB 236` v4 uses shared constants across `aa_lineage.c`, `rdb.c`, and `valkey-check-rdb.c` (`148 B` header including `21 B` `aaShardId`, `1 B` `epoch_mode`, `8 B` `global_hlc_flush`, and `2 B` `global_flush_deployment`; `64 B` history; `50 B` peer record; `103 B` vrepl record including `last_contig_hlc` and `last_contig_durable_hlc`; and `27 B` retired writer record with an unconditional 4-byte LE `uint32_t rw_cnt`, emitting `0` when `slot_filter_bmp != NULL`; read-only v3 compatibility accepts `138 B` / `87 B` with `rw_cnt <= 4,096`). Legacy `RDB 239` is never emitted under v4 and is skipped on read when `server.aa_proto_version >= AA_FRAME_HDR_VERSION_V3`. Because `bgIterator` walks `db->keys` only and the base branch lacks [PR #6063], `resolveBgsaveType()` forces forked `BGSAVE` under `aa-enabled yes` and the CRDT module omits `VALKEYMODULE_OPTIONS_HANDLE_FORKLESS`.
- **AOF and `valkey-check-rdb` bounds:** `aof-use-rdb-preamble yes` is mandatory with AA+AOF. Inline `0x07` v4 lineage writes (`aaFrameHdrV4`, `epoch = aaCurrentEpoch()`, `shard_id = server.aa_shard_id`, `vrepl2 <shard_id>@<deployment_id>=...`) and `#HDR:v1;len:...;vrepl:...;vrepl2:...;checksum:...` drain pending BIO flushes first, chain checksums on new incremental files from the base AOF's `last_checksum` when `has_checksum` is set, open new/incremental AOF files with `O_APPEND`, and roll back live-file appends on `persistAofManifest()` failure using `valkey_fstat` `pre_size`. `valkey-check-rdb` and `rdbPeekPreambleAA()` gate AA opcodes `235`–`241` on `rdbver >= RDB_VERSION_AA` (`82`), require `AA_LINEAGE_RDB_VER == 4` (with read-only v3 compatibility for `ver == 3`), `epoch_mode in {1, 2}`, valid `aaShardId` (incl. `UUID4` `raw[16..19] == 0`), lowercase hex-40 replids/history, `hist_cnt <= 8`, `peer_cnt <= 65536`, `vrepl_cnt <= 65536`, `rw_cnt <= AA_MAX_RETIRED_WRITERS_HARD` (`262,144` on v4; `4,096` on v3; `deployment_id` in `1..65534`, `replid_tag != 0`, `self_owned <= 1`), `has_slot_filter <= 1`, `skip_len <= AA_MAX_RDB_LINEAGE_SKIP_LEN` (`64 MiB`), `AA_MAX_KEY_META_LEN` (`4096`), and `ver == 1 && mlen >= 12` on `241`.
- **Standalone selective flush & `global_hlc_flush`:** Standalone remote `FLUSHDB`/`FLUSHALL` purge superseded keys, tombstones, and `db->ttl_meta` via `aaPurgeSupersededInSlots()` rather than calling `emptyData()`, preserving newer concurrent writes across all DBs. Standalone `FLUSHALL` records `global_hlc_flush` and `global_flush_deployment` in RDB 236 v4 (required zero in cluster mode), staged during preamble load and committed strictly after EOF/CRC64 verification on both `rdbLoadRioWithLoadingCtx()` and `rdbFinishIncrLoadAA()` (discarded on any error or abort).
- **Cluster `FLUSHSLOT` migration, merge, and `ttl_meta` cleanup:** `aaRewriteSlotExtrasRio()` emits `AA_OP_DB_EPOCH` `["FLUSHSLOT", slot]` using `aaBuildFrameRespV4()` to preserve `sm.flush_epoch` (including empty flushed slots), persists to the target's AOF, suppresses invalid raw `FLUSHSLOT` propagation to replicas, and forwards the `AAFRAME` to the target's local HA replicas. `aaRdbLoadDbEpoch()` calls `aaPurgeSupersededInSlot()` whenever `aaSetSlotFlushMeta()` strictly advances under `RDBFLAGS_AA_MERGE`. `CLUSTER FLUSHSLOT` calls `aaClearSlotTtlMeta(slot)` alongside `delKeysInSlot()`.
- **CRDT reset expiry cleanup:** On CRDT resets where the key survives (`AA_OP_TOMBSTONE`, losing `AA_OP_LWW_BLIND`, `aaRdbLoadTombstone`, and `aaMergeRdbEntry`), core clears superseded `expire` and `ttl_meta` entries before propagating local state so older `PEXPIRE` metadata cannot delete a recreated CRDT.
- **Restart-safe `PSYNC_AA` negotiation:** When a foreign origin lacks an in-memory replay backlog (`ob == NULL`), `psyncAACommand()` checks persisted `aa_v_repl` entries and fails closed with `+FULLRESYNC_AA` on stale, ahead, unknown non-zero, lineage-mismatched, or omitted non-self/non-peer/non-retired origins with history.

### Diagram 7: `SYNCSLOTS TAIL-FENCE <token> <max_hlc>` During Live `CLUSTER MIGRATESLOTS`

```mermaid
sequenceDiagram
    participant Src as Source Shard (dep=1, S1a)
    participant Tgt as Target Shard (dep=1, S1b)

    Src->>Tgt: AAFRAME v4 keys, tombstones, inline PXAT (SYNCSLOTS stream)
    Note over Src: token = ++server.aa_slot_fence_seq · max_hlc = slot max HLC
    Src->>Tgt: CLUSTER SYNCSLOTS TAIL-FENCE token max_hlc
    Src->>Tgt: CLUSTER SYNCSLOTS PAUSED
    Note over Tgt: aaAdvanceLocalHlcPast(max_hlc) — abort before cutover on skew/borrow err
    Tgt->>Src: CLUSTER SYNCSLOTS REQUEST-FAILOVER token
    alt token == 0 or != job.aa_tail_fence_token
        Src-->>Tgt: -TRYAGAIN AA slot export tail not yet confirmed
    else exact match
        Src-->>Tgt: FAILOVER-GRANTED (aa_tail_confirmed = 1)
    end
```

- **Security:** `REPLCONF aa-*` requires `aa_enabled == 1`; pre-sync options are rejected post-handshake ([PR #5447]); `REPLCONF deployment-id` enforces TLS, pre-handshake ordering, strict `1..65534` bounds, valid `aaShardId`, and cross-deployment `DUPLICATE_SHARD_ID` rejection before zombie checks. `aa-ack`/`aa-skew`/`aa-moved` require `icr_peer == 1`, exact odd `argc >= 5` on `aa-ack`, and reject unknown trailing `aa-ack` keys. Only `PSYNC_AA`/`FULLSYNC_AA` (post-`iAmPrimary()`/ACL/fence) sets `icr_peer = 1`. Inbound peer commands enforce fail-closed `aaIsInboundTlsAllowed()`, requiring TLS unless `aa-allow-insecure-plaintext` (`IMMUTABLE_CONFIG | PROTECTED_CONFIG`, default `no`) is set. Fenced nodes use an explicit recovery/read-only allowlist and the `CLUSTER` zombie blocklist. Outbound links require `tls-replication yes` and check TLS transport + non-empty peer cert presence before `AUTH` inside `aaPeerSyncHandler()`. `AACRDT.REPLAY` requires `write deny-oom admin deny-script` plus replicated/AOF/admin context.
- **`io-threads`, defrag, ecosystem modules:** AA mutations, merges, and GC run exclusively on the main thread. Active defrag callbacks for CRDT types/`tombstones`/`ttl_meta` and secondary-index updates for `valkey-search` remain open gaps; non-CRDT modules (`valkey-json`, `valkey-bloom`) fail closed unless `aa-lww-fallback-on-collections` is enabled.

## Upgrade, Rollback, Vanilla Valkey 9.x, and Default-Off Parity

| Property | `aa-enabled no` (Default) | `aa-enabled yes` |
| :--- | :--- | :--- |
| **RDB version** | `81` (vanilla 9.x readable) | `82` only when HA replica negotiates `REPLCONF capa aa` (`REPLICA_CAPA_AA`); vanilla `9.2.0` (`0x090200`) receives `81` |
| **Per-client overhead** | `client->aa == NULL` (lazy-allocated only for AA peers) | Allocated lazily for AA peers |
| **`REPLCONF aa-*` / `deployment-id` / `region-id`** | Rejected | [PR #5447] + post-handshake `icr_peer` + `aaIsInboundTlsAllowed()` + `DUPLICATE_SHARD_ID` (outbound stays `$9\r\nregion-id\r\n`) |
| **`nodes.conf` / pause** | Untouched; `!isImportSlotMigrationJob` behavior preserved | Authoritative in CME (`clusterSaveConfigSync()`); sidecar `aa-lineage.conf` (`# AA-LINEAGE-V3`) |

Upgrade from vanilla 9.x by taking an RDB `81` snapshot, upgrading binaries (stays `81` while off), then restarting with `aa-enabled yes`, `aa-deployment-id <1..65534>`, and `valkey_aa_crdt.so` (`aa-proto-version` defaults to `4`; CME adopts `myself->shard_id` and `nodeEpoch(myself)` automatically; standalone generates UUIDv4 on an empty directory). `replicaRdbVersion()` gates `RDB_VERSION_AA` (`82`) on `REPLICA_CAPA_AA`. Legacy `# AA-LINEAGE-V1` and `# AA-LINEAGE-V2` lineage files, RDB 236 v1/v2, and `AAFRAME` v1/v2/v3 headers refuse startup or frames fail-closed (no silent fallback or ID reassignment).

**Rolling upgrade & rollback between pre-rename and `deployment_id` AA binaries** *(separate from configuration-file format)*:
- **Saved dataset & wire compatibility (bidirectional):** `old <-> new` peering works on first RTT because outbound `REPLCONF` keeps `$9\r\nregion-id\r\n` under `aa-proto-version 4` while inbound accepts both `deployment-id` (`$13`) and `region-id` (`$9`). Existing `# AA-LINEAGE-V3` sidecars (frozen on-disk key `region_id`, CRC64 covers raw bytes), RDB `82` (`235`–`241`), AOF `#HDR:v1;` / `0x07`, and `ValkeyModuleAAGcHorizon` (`version = 2`, binary-compatible with `version = 1`) remain bidirectionally compatible in both `old -> new` restart and `new -> old` binary rollback. **Module C ABI version `3 -> 4` is a coordinated server + module upgrade:** `valkey_aa_crdt.so` (ABI v4) must be upgraded together with `valkey-server` (ABI v4). An ABI v3 `.so` loaded on an ABI v4 server fails closed at `MODULE LOAD` with an explicit version-mismatch warning, and an ABI v4 `.so` loaded on an ABI v3 server fails closed via the older server's strict version check. Out-of-tree C modules recompiling against updated headers must migrate from `ValkeyModuleAACRDTMethodsV2` to `ValkeyModuleAACRDTMethodsV3` (adding `capabilities` and optional `classify_delta`) and use `aaKeyMeta.deployment_id`, `aaFrameHdrV4.deployment_id`, and `ValkeyModuleAAGcHorizon.query_deployment`.
- **Prototype configuration:** Set `aa-deployment-id` to the same numeric ID the deployment already owns. Replace any previous identity directive before starting the server. For a rollback, restore the configuration that matches the older binary. The saved dataset needs no conversion for this naming change.

Downgrading to vanilla Valkey 9.x works directly while `aa-enabled no`; once RDB `82` / `235`–`241` is written, rollback to vanilla 9.x requires restoring the RDB `81` snapshot.

## Upstream Valkey 10.0 Alignment and Alternatives

| Thread | Upstream Direction | Status / Action |
| :--- | :--- | :--- |
| [#512] | `R1`–`R7`, Valkey 10.0, RGA lists, c87 P99 | Native LWW covers scalar keys while `aa_pncnt1`/`aa_orset1`/`aa_fhash1` address `R2` collections; `APPEND`/ZSets/Streams/RGA Lists deferred (`PR 5`); P99 TBD. |
| [pes#32] | Out-of-band tombstones, lazy `RESTORE`, c5 reset | Uses `db->tombstones` + `prev_hlc`/`AA_FETCH_MISSING`; keeps `SPLIT_RECONCILED`. |
| [#3066] / [PR #5975] | CCR active-passive, TLS pre-`AUTH`, `nodes.conf` `vars` | Adopted TLS-before-`AUTH` & `nodes.conf` parity; cert identity matching, `ccruser`/`ccrauth`, and command unification remain open. |
| [#3995] / [PR #4744] | Per-key metadata API + TLV RDB opcode | Fixed 12 B `aaKeyMeta` (`hlc`, `deployment_id`, `flags`) avoids per-write heap string parsing and avoids embedding a shard ID per key; `PR 3` coordinates a single TLV opcode. |
| [PR #4080] / [#3494] | Opaque `robj` / `dbEntry` split | `client->aa` is lazy-allocated; `dbEntry` remains a `typedef` for `serverObject` on current upstream (`d88da811d`), so `PR 1` keeps `aaKeyMeta` in Slot `0`. |
| [#5997] / [PR #4762] | `dbSetValue()` metadata preservation | `dbSetValue()` invokes `objectCopyMetadata(new, old)` in `src/db.c`. |
| [PR #5447] | Post-SYNC `REPLCONF` lockdown | Exact arity, `aa_enabled`, `icr_peer`, unknown-key reject, inbound TLS check, `deployment-id`/`region-id` binding, `DUPLICATE_SHARD_ID`. |
| [PR #5800] / [PR #6046] | `#HDR:v1`, unified AOF, `iAmPrimary()` | `iAmPrimary()` guards AA role checks; BIO drained pre-`0x07`; `#HDR:v1;vrepl2:` carries `aaShardId`. |
| [PR #3543] / [PR #5469] | Raft Cluster Bus v2 | Hooks live in `cluster_legacy.c`; `PR 6` abstracts `cluster.c` + boot guard. |
| [PR #4191] | `FLUSHSLOT` ASM + `forklessSaveCancel` | Omits `prev_dirty` guard, calls `forklessSaveCancel()`, syncs `nodes.conf` before `aaOnConfigEpochBump()`. |
| [#640] / [#5957] | Core HFE `hkey` meta & 80-field cap | Separate from `aa_fhash1`; protected via forced forked `BGSAVE`. |
| [#1754] / [#2878] / [#4604] / [#5605] / [#6000] / [PR #6063] | Forkless BGSAVE/HFE hash loss | Forced forked `BGSAVE` and `HANDLE_FORKLESS` omitted until [PR #6063] + out-of-band iteration. |
| [#5416] | `DATASETID` + TLC (353M–415M states) | Reload identity check + lineage rotation implemented; TLC model targeted for `PR 2`. |
| [#5647] / [#832] | `CLIENT PAUSE` crash / cross-slot `MULTI` | Remote applies per-key `AAFRAME`s; post-notify paths tracked. |
| [D#4933] | Review bar, core vs module, Rust note | Drives `PR 0 + 6 PRs` split; core hooks stay C. |

**Key Alternatives Rejected:** Parallel `aa_shard_uuid` and `aa_failover_epoch` in CME (drifts from `nodes.conf` and mixes cluster-wide `currentEpoch` into per-shard lineage); untagged 20 B shard ID (zero-padded UUID could collide with hex40 cluster ID); manual `aa-hop-slot` + 16 B UUID hop trail (operator burden and `1,024 B` wire trailer vs `deployment_id - 1` bitmask + `128 B` 2 B LE overflow); rotating `server.replid` on every `configEpoch` bump (triggers unnecessary `FULLSYNC_AA` storms vs relaxed Case 1 match); folding `aa_topology_fenced` into `aaIsNodeFenced()` (wedges `aaCron`, emits `-AAFENCED_ZOMBIE` instead of `-DUPLICATE_SHARD_ID`, kills eviction/expiration/ASM); eager backlog overflow array allocation (`144 KiB/backlog` for `16,384` slots vs lazy `0 B` for `<= 64` deployments); KeyDB raw-command LWW ([D#2563]); blind-write `AARESTORE` ([pes#32]); full per-key vector clocks; main-dict tombstones; external sync broker (`#512` `R1`).

## Key Architectural Decisions & Tradeoffs

| Decision | Why We Chose It & Tradeoff |
| :--- | :--- |
| **`deployment_id` (`12 B` `aaKeyMeta`) + tagged 21 B `aaShardId`** | Keeps per-key overhead at `12 B`, avoids UUID/hex40 collisions across CME and standalone peering, and keeps `aaFrameHdrV4` 8-byte-aligned at `104 B`. |
| **`nodeEpoch(myself)` + Case 1 relaxed match (`epoch <= cur_epoch`)** | Reuses native shard epoch (never replica `0` or cluster-wide `currentEpoch`) without rotating `server.replid` on ASM/`BUMPEPOCH`/collision. |
| **`seen_mask` bit `deployment_id - 1` + lazy 2 B LE overflow sidecar** | Zero operator config, `0 B` extra backlog heap for `1..64` deployments, `128 B` max trailer for `65..65,534`, full intermediate-hop preservation across `PSYNC_AA`/`FULLSYNC_AA`, bounded to `64` distinct `>= 65` deployments per relay path. |
| **`clusterSaveConfigSync()` before `aaLineageConfSaveAtomic()`** | Eliminates the `beforeSleep` crash window that could boot into a permanently retired `configEpoch`; power loss strictly between the two file renames on `shard_id` change fails closed on boot. |
| **Decoupled `aa_topology_fenced` + bounded `aa_failover_former_primary` grace** | Keeps `aaCron`, eviction, expiration, and ASM alive during transient overlap, emits `-DUPLICATE_SHARD_ID`, avoids self-fencing during `FORCE`/`TAKEOVER`, and immediately fences equal-epoch, slot-owning, or third rogue primaries. |
| **Owner-folded `self_owned` `retired_writers` (non-merge RDB 236 v4)** | Allows the owning primary to fold its own non-failover-bumped slots even when another deployment is global canonical folder, inherits cleanly across HA failovers, and avoids remote `AA_OP_CRDT_DELTA` false drops on `is_merge`. |
| **0-RAM `AA_TIE_RANK_*` total order vs evictable tie-cache** | Guarantees identical convergence across all arrival orders with zero extra per-key RAM. |
| **Offset-gated `aaComputeOriginStableHorizon()` incl. local `self`** | Prevents split-socket acks ahead of delayed data frames from purging live tombstones while keeping idle shards live. |
| **Valid losing `AAFRAME`s routed via `relay_and_aof:` (`lost_frame = 1`)** | Preserves downstream offset continuity with zero DB mutation and no bogus `SPLIT_RECONCILED` emission. |
| **`PN_STATE_VERSION 3`: `base_val` vs `archived_base` + transient `folded[]`** | Keeps CRDT binary wire format unchanged across the v4 core contract transition while preventing concurrent-fold lost counts and late-delta double counts. |
| **`REPLICA_CAPA_AA` gate on `RDB_VERSION_AA` (`82`)** | Protects vanilla Valkey `9.2.0` HA replicas attached to an AA primary. |

## Phased Upstreaming Roadmap (`PR 0 + 6 PRs`: `PR 1`–`PR 6`)

### Diagram 8: `PR 0 + 6 PRs` Upstream Decomposition Plan

```mermaid
flowchart LR
    P0["PR 0: Upstream Prereqs<br/>#6063 · #4604 · #5957 · iAmPrimary()"]
    P1["PR 1 (~450 LOC)<br/>dbEntry meta + client->aa"]
    P2["PR 2 (Docs + TLA+)<br/>RFC · TLC · P99 benches"]
    P3["PR 3 (~700 LOC)<br/>RDB 81/TLV · #HDR:v1 · reload rot"]
    P4["PR 4a/4b (~2.5K LOC)<br/>Split aa_*.c + src/unit/"]
    P5["PR 5 (~500 LOC + mod)<br/>ABI v4 / Contract v4 · OP_ARCHIVE · RGA"]
    P6["PR 6 (~600 LOC)<br/>cluster.c/Raft · native shard_id/epoch · TAIL-FENCE"]
    P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6
```

*Scope reconciliation:* The `PR 1`–`PR 6` core targets sum to roughly `~4.75K` LOC. The consolidated prototype branch carries a larger `src/` footprint because it also includes branch-only legacy/debug configs, consolidated monolith glue (targeted for the `PR 4` split), and inline persistence/replication scaffolding.

## Verification and Honest Open Gaps

*Baseline note: The table below records the pre-ABI-v4 integration baseline before the `ValkeyModuleAACRDTMethodsV3` refactor; ABI v4 refactor build, sanitizer, compatibility, and behavioral checks are recorded separately in the corresponding review diffs.*

| Gate | Status |
| :--- | :--- |
| Standard build (`BUILD_TLS=yes`: `valkey-server`, `valkey-cli`, `valkey-check-rdb`, `valkey-check-aof`, `valkey_aa_crdt.so`) | **PASS** (`0` `__asan_init` / `0` `__ubsan_handle` in `valkey-server` and `valkey-check-rdb`; `0` `__asan_` / `0` `__ubsan_` in `valkey_aa_crdt.so`; `0` AA/CRDT warnings; `crdt_unit_test` kept on disk, `4,002,064 B`) |
| Server ASan + UBSan + LSan (`MALLOC=libc BUILD_TLS=yes OPTIMIZATION=-O1`, `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:exitcode=42`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`; `valkey-server`/`valkey-check-rdb`: `__asan_init: 1`, `__ubsan_handle: 14`; `crdt_unit_test`: `__asan_init: 1`, `__ubsan_handle: 9`; `valkey_aa_crdt.so`: `__asan_` refs `27`, `__ubsan_` refs `9`; `liblua.a`: `__asan_init: 0`) | **PASS** (`crdt_unit_test` `8/8`, `ALL CRDT UNIT TESTS PASSED`; `500-int64 crdt_intset mem_usage = 4076 B (<= 4500 B vs 48000 B dict)`, `500-int64 sequential crdt_intset mem_usage = 7974 B (<= 8500 B vs 48000 B dict)`, `50-field crdt_listpack mem_usage = 2100 B (<= 2200 B vs 4800 B dict)`, `10 MB Hash 1-field (64B) HSET OP_CRDT_DELTA payload = 85 B (total AAFRAME ~ 161 B)`; `tests/aa/run_aa_tests.py` `66/66 passed, 0 failed in 188.52s`, `0` sanitizer report files, `0` stray `valkey-server`; ASan zero-freeze `0.62s`, `slices=143`, `load_keys=22020`, `max_slice_us=2045`, sender `n=262 p50=0.25ms p95=0.41ms p99=0.50ms max=2.93ms` · receiver `n=200 p50=1.10ms p95=1.24ms p99=2.01ms max=22.84ms`; ASan big-key receiver `n=36 p50=0.29ms p99=247.83ms max=376.05ms`) |
| E2E (`tests/aa/run_aa_tests.py`, standard `BUILD_TLS=yes`: `54` migrated + `12` new tests covering native CME `shard_id`/`epoch` reuse, non-failover bump Case 1 `PSYNC_AA` + owner-folding, `FORCE`/`TAKEOVER` grace & pre-bump `prev_epoch`, `configEpoch == 0` bootstrap, `CLUSTER RESET`/`REPLICATE NO ONE`, cross-deployment `-DUPLICATE_SHARD_ID` incl. RDB 236 header known-peer collision, intra-deployment multi-primary refusal & `aa_topology_fenced` `CLUSTER` subcommand blocking, non-empty boot/reload mismatch matrix, `seen_mask` `1..64` + overflow `65+` sidecar + `-AAOVERFLOW_CAP` fail-closed & backoff, cross-mode CME/standalone peering, mid-bump crash & save-failure rollback, and post-promotion pre-closure orphan `AA_OP_CRDT_DELTA` re-emission) | **PASS** (`66/66 passed, 0 failed in 139.84s`, `0` stray `valkey-server`) |
| `valkey-check-rdb` ASan spot-check on RDB 236 v3 fixture (`ver=3`, `src_region_id=1`, `epoch_mode=2`, `failover_epoch=1`, `peer_cnt=0`, `vrepl_cnt=1`, `rw_cnt=0`) | **PASS** (`Active-Active RDB version 82 detected`, `4 keys read`, `Checksum OK`, `rc=0`, `0` sanitizer report files) |
| Vanilla Valkey Tcl regression (`aa-enabled no`: `./runtest --clients 1 --single integration/aof-integrity`) | **PASS** (`54 passed, 0 failed` in `40 seconds`) |
| Zero-Freeze `FULLSYNC_AA` concurrency latency *(standard `BUILD_TLS=yes`, single-host loopback, not cross-region WAN; `22000 init + 200 mid keys`, `0.26s`, `slices=96`, `load_keys=22020`, `max_slice_us=1698`)* | Sender: `n=112 p50=0.18ms p95=0.28ms p99=0.84ms max=1.62ms` · Receiver: `n=111 p50=0.15ms p95=0.43ms p99=1.23ms max=4.38ms` |
| Single-object big-key floor *(standard `BUILD_TLS=yes`, `10MiB str + 50000 CRDT hash fields` during incremental `FULLSYNC_AA`)* | Receiver: `n=21 p50=0.23ms p99=61.67ms max=74.79ms` |
| P99 local write/read & P99 3-region WAN visibility (`#512` c87); RAM/key off vs on | **TBD — multi-region benchmark pending** |
| TLA+ TLC model (`#5416` bar) | Planned for `PR 2` |

**Open Gaps (Out of Scope / Future Work):**
- **Testing & CI:** `src/unit/` C++ unit tests, Valkey Tcl integration tests, and `.github/workflows/ci.yml` wiring.
- **Module ABI & RGA:** Multi-module `AACRDT.REPLAY` and hook dispatch (removing the 8 remaining direct `aaCrdt*` calls), multi-key/single-command dispatch beyond `argv[1]`, header declarations for the 4 AA APIs currently resolved via `GetApi()` (including `ValkeyModule_RegisterAACRDTType` and `ValkeyModule_GetKeyAAMeta`), and RGA List ABI validation (`PR 5`).
- **Core Decomposition:** Splitting `src/aa.c` (`PR 4`) and refactoring `valkeyServer` AA fields into `aaServerState *aa` (`PR 1`).
- **Formal Verification & Benchmarks:** TLA+ TLC model checking and multi-region WAN P99/RAM benchmarks (`PR 2`).
- **Non-Blocking / Persistence Floors:** `aaPurgeSupersededInSlots()` slicing, forked quarantine `rdbSave()` dump, `bioDrainWorker()` removal on `0x07` lineage writes, and single-object `rdbLoadObject()` atomicity floor during incremental `FULLSYNC_AA`.
- **Security & HA Parity:** Authorized peer certificate CN/SAN/fingerprint matching plus dedicated `ccruser`/`ccrauth` credentials ([PR #5975]), and advertising `capa aa` inside `dualChannelReplHandleHandshake()`.
- **Forkless, Cluster & Ecosystem:** `VALKEYMODULE_OPTIONS_HANDLE_FORKLESS` stays omitted until forkless snapshot iteration over `db->tombstones`/`db->ttl_meta` and [PR #6063] land; Raft `cluster-v2` hooks (`PR 6`); `valkey_aa_crdt` active defrag callbacks; `valkey-search` remote index hooks; `25%` early-warning silence log ahead of ejection; `aaPeerOriginAck` per-entry `(epoch, replid)` storage; lightweight post-GC retired-stream tombstone guard; `appendfsync everysec`/`no` crash-without-fsync origin rotation when an origin restarts behind a peer on the same `origin_replid`; removal of branch-only `aa-allow-v1-compat`, legacy `238`/`239`, and debug simulation configs in `PR 3`.

## Appendix A: Wire & Persistence Summary

Authoritative definitions live in `src/aa_contract.h`, `src/valkeymodule.h`, `modules/valkey_aa_crdt/crdt_pncounter.h`, and `src/config.c`.

| Surface | Exact Layout (`VALKEY_AA_CONTRACT_VERSION = 4`, `AA_FRAME_HDR_VERSION_V4 = 4`, `AA_LINEAGE_RDB_VER = 4`, v3 read-only compat) |
| :--- | :--- |
| **`aaShardId`** | `21 B`: `[0]` `kind` (`1` = `AA_SHARD_ID_UUID4`, `2` = `AA_SHARD_ID_CLUSTER_HEX40`), `[1..20]` `raw[20]` (`UUID4`: `raw[0..15]` non-zero, `raw[16..19] == 0`; `CLUSTER_HEX40`: `raw[0..19]` non-zero). Text: 36-char lowercase UUID or 40-char lowercase hex. |
| **`AAFRAME` (`aaFrameHdrV4`)** | **`104 B`** packed LE: `[0]` `ver` (`4`), `[1]` `op_type` (`0x01`–`0x08`, adding `AA_OP_STREAM_RETIRE = 0x08`), `[2..3]` `deployment_id` (`1..65,534`), `[4..5]` `dbid`, `[6..7]` `flags` (`[7:0]` `AA_FLAG_*` — all 8 bits assigned, zero spare bits; `[15:8]` `crdt_type_id`), `[8..15]` `hlc`, `[16..23]` `seen_mask` (bit `deployment_id - 1` for `1..64`), `[24..31]` `failover_epoch`, `[32..39]` `origin_offset`, `[40]` `shard_id_kind`, `[41..43]` `reserved[3]` (must be `0`), `[44..63]` `shard_id_raw[20]`, `[64..103]` `origin_replid[40]`. Optional RESP args: `prev_hlc` (`8 B` LE), `val_hlc` (`8 B` LE), wire-only `deployment_overflow` (`2..128 B` even unique LE `uint16_t` in `65..65,534` for `1..64` IDs, or canonical `8,192 B` bitmap with bits `0..64` & `65535` zero and `popcount >= 65` for `>= 65` IDs), then `sub_argv...`. `LOCAL_HA_REPL` (`1<<7`) and `HAS_DEPLOYMENT_OVERFLOW` (`1<<5`) are excluded from canonical offsets. Legacy `24`/`80`/`96 B` (v1/v2/v3) headers are reject-only. |
| **RDB `236` v4 (`RDB_VERSION_AA = 82`, read-only v3 compat)** | `HDR = 148 B` (`ver(1=4) + deployment_id(2) + shard_id(21) + epoch_mode(1: 1=standalone,2=cluster) + failover_epoch(8) + prev_failover_epoch(8) + replid(40) + replid2(40) + second_replid_off(8) + gc_floor_hlc(8) + global_hlc_flush(8) + global_flush_deployment(2) + hist_cnt(1)`; v3 `138 B` read-only), `HIST = 64 B` (`40+8+8+8`, max `8`), `PEER = 50 B` (`shard_id(21) + deployment_id(2) + last_acked_hlc(8) + active(1) + fenced(1) + retired(1) + sync_gen(8) + retired_hlc(8)`), `VREPL = 103 B` (`shard_id(21) + deployment_id(2) + replid(40) + epoch(8) + offset(8) + durable_offset(8) + last_contig_hlc(8) + last_contig_durable_hlc(8)`; v3 `87 B` read-only defaults both HLCs to `0`), `RETIRED_WRITER = 27 B` (`uint32_t rw_cnt <= 262,144` on v4 / `<= 4,096` on v3, validated pre-opcode on save, `0` when `slot_filter_bmp != NULL`, each `deployment_id(2) + writer_epoch(8) + replid_tag(8) + retired_hlc(8) + self_owned(1 <= 1)`, `is_merge` loads `self_owned == 0` only while non-merge loads all entries, staged post-CRC64), trailing `has_slot_filter(1) + [bmp(2048)] + skip_len`. Opcodes `235`/`237`/`240`/`241` unchanged; `238` decode-only; `239` never emitted under v4 and skipped on read when `aa_proto_version >= 3`. |
| **`aa-lineage.conf` (`# AA-LINEAGE-V3`)** | `version 3`, `region_id <1..65534>` *(frozen on-disk key for deployment ID; CRC64 covers raw bytes)*, `shard_id <36-or-40>`, `epoch_mode <standalone\|cluster>` (`failover_epoch` and `prev_failover_epoch` required in `standalone`, forbidden in `cluster`), `origin_replid`, `origin_replid2`, `second_replid_offset`, `gc_floor_hlc`, `hist_count`, `hist <i> ...`, `force_fullsync_peers`, `fenced_peers`, `retired_streams`, `retired_writers` (`<deployment_id>@<epoch>@<tag16>@<retired_hlc>@<self_owned:0\|1>`), `zombie_fenced`, `zombie_write_fenced`, trailing `checksum <16-hex-crc64>`. Rejects `# AA-LINEAGE-V1` and `# AA-LINEAGE-V2`. |
| **AOF `0x07` v4 & `#HDR:v1`** | `aaFrameHdrV4` (`ver=4`, `op_type=0x07`, `epoch=aaCurrentEpoch()`, `shard_id=server.aa_shard_id`, `seen_mask=0`), `sub_argv = ["LINEAGE", "<epoch>", "<vrepl2>"]`. `#HDR:v1;len:...;vrepl:...;vrepl2:...;checksum:...` (`vrepl`: `<shard_id>=<off>`, `vrepl2`: `<shard_id>@<deployment_id>=<40hex>:<epoch>:<offset>:<durable_offset>`). |
| **`REPLCONF`** | Handshake (`*13` with `aa-slots` / `*11` without): `REPLCONF aa-proto 4 aa-peer <shard_id> region-id <1..65534> replid <40hex> epoch <u64> [aa-slots <rle>]` *(outbound keeps `$9\r\nregion-id\r\n` under `aa-proto 4`; inbound accepts both `$13\r\ndeployment-id\r\n` and `$9\r\nregion-id\r\n` with order-independent conflict rejection)*. Ack v2 (`*11..*17` with optional `sync-gen`, `fwd`, `obs-deps`): `REPLCONF aa-ack <shard_id> <acked_hlc> <v_repl_fsync_v2> replid <40hex> epoch <u64> [sync-gen <u64>] ack-ver 2 [fwd <obs_csv>\|none\|overflow:<src_sid>\|<hops_1..16>] [obs-deps <obs_dep_csv>\|none]` (`v_repl_fsync_v2`: `<shard_id>:<epoch>:<replid_tag16>=<off>@<contig_hlc>`; `fwd`: `<observer_sid>|<origin_sid>:<epoch>:<replid_tag16>=<off>@<contig_hlc>|<hops_1..16>`, snapshot-replaced per direct sender, emit cap `4,096`; `obs-deps`: `<observer_sid>=<dep_1..65534>`). |
| **`PSYNC_AA` / `+CONTINUE_AA`** | Req: `PSYNC_AA <peer_shard_id> <peer_replid> <peer_epoch> <count \| ?> [<sid>:<replid>:<epoch>:<off> ...]`. Reply: `+CONTINUE_AA <self_shard_id> <self_replid> <self_epoch> 1 <self_shard_id>:<self_replid>:<self_epoch>:<req_self_off>\r\n`. |
| **`FULLSYNC_AA` / `+FULLRESYNC_AA`** | Req: `FULLSYNC_AA <peer_shard_id> <peer_replid> <peer_epoch> [SLOTS <rle>]`. Reply: `+FULLRESYNC_AA <self_shard_id> <self_replid> <self_epoch> <self_end> <SYNC\|FORK> 1 <self_shard_id>:<self_replid>:<self_epoch>:<self_end> SYNCGEN <sg>\r\n`. |
| **Module ABI v4 (`ValkeyModuleAACRDTMethodsV3`)** | `VALKEYMODULE_AACRDT_VERSION = 4` (v3 rejected fail-closed at `MODULE LOAD`), `AA_CRDT_MAX_TYPES = 256` (`crdt_type_id` `1..255`), `capabilities` (`CAP_NONE = 0`, `CAP_REQUIRES_DESTRUCTIVE_REJOIN = 1ULL << 0`, `CAP_LAZY_GET_REPLY = 1ULL << 1`; unknown bits rejected), optional stateless `classify_delta(delta, delta_len)` (`INVALID = -1`, `MUTATION = 0`, `MAINTENANCE = 1`; `NULL` => non-empty is `MUTATION`, empty is always `INVALID`, out-of-range coerced to `INVALID`). `ValkeyModuleAAGcHorizon` is `version = 2` (append-only `mark_writer_fold_incomplete`, binary-compatible with `version = 1` modules and cores). |
| **CRDT `PN_STATE_VERSION 3` & `OP_ARCHIVE`** | Unchanged: `12 B` header + optional `26 B` `base_val` + optional `34 B` `HAS_ARCHIVED` (`16 B` `archived_base` + `8 B` `archived_max_writer_hlc` + `2 B` `archived_max_writer_deployment` + `8 B` `purged_max_folded_at_hlc`) + `2 B` `num_slots` + `slots[]` (`66 B` LE, warn `> 4,096`, hard max `65,535`) + optional (`2 B` `num_folded` + `folded[]`, `66 B` LE, max `4,096`); `PN_DELTA_OP_ARCHIVE` (`7`) is `78 B` packed LE (trailing `uint8_t is_float`). |

## Appendix B: References

[#512]: https://github.com/valkey-io/valkey/issues/512
[pes#32]: https://github.com/pes-innovation-lab/valkey/issues/32
[#3066]: https://github.com/valkey-io/valkey/issues/3066
[PR #5975]: https://github.com/valkey-io/valkey/pull/5975
[#3995]: https://github.com/valkey-io/valkey/issues/3995
[PR #4744]: https://github.com/valkey-io/valkey/pull/4744
[PR #4080]: https://github.com/valkey-io/valkey/pull/4080
[#3494]: https://github.com/valkey-io/valkey/issues/3494
[#5997]: https://github.com/valkey-io/valkey/issues/5997
[PR #4762]: https://github.com/valkey-io/valkey/pull/4762
[PR #5447]: https://github.com/valkey-io/valkey/pull/5447
[PR #5800]: https://github.com/valkey-io/valkey/pull/5800
[PR #6046]: https://github.com/valkey-io/valkey/pull/6046
[PR #3543]: https://github.com/valkey-io/valkey/pull/3543
[PR #5469]: https://github.com/valkey-io/valkey/pull/5469
[PR #4191]: https://github.com/valkey-io/valkey/pull/4191
[#640]: https://github.com/valkey-io/valkey/issues/640
[#5957]: https://github.com/valkey-io/valkey/issues/5957
[#1754]: https://github.com/valkey-io/valkey/issues/1754
[#2878]: https://github.com/valkey-io/valkey/issues/2878
[#4604]: https://github.com/valkey-io/valkey/issues/4604
[#5605]: https://github.com/valkey-io/valkey/issues/5605
[#6000]: https://github.com/valkey-io/valkey/issues/6000
[PR #6063]: https://github.com/valkey-io/valkey/pull/6063
[#5416]: https://github.com/valkey-io/valkey/issues/5416
[#5647]: https://github.com/valkey-io/valkey/issues/5647
[#832]: https://github.com/valkey-io/valkey/issues/832
[#3864]: https://github.com/valkey-io/valkey/issues/3864
[D#2563]: https://github.com/orgs/valkey-io/discussions/2563
[D#4933]: https://github.com/orgs/valkey-io/discussions/4933

- Kulkarni et al. (2014), *Logical Physical Clocks*; Shapiro et al. (2011), *CRDTs*; Abadi (2012), *CAP/PACELC*.
- Sibling docs: [`README.md`](README.md), [`aof-header-spec.md`](aof-header-spec.md), [`atomic-slot-migration.md`](atomic-slot-migration.md), [`io-threads.md`](io-threads.md).

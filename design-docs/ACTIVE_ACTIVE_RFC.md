# Active-Active Multi-Region Replication and CRDTs

- **Status:** Work in Progress (`major-decision-pending`, Valkey 10.0 discussion)
- **Links:** [#512] · [pes#32] · [PR #5975] · [D#4933]
- **Scope:** `src/` replication/persistence/cluster hooks, `modules/valkey_aa_crdt/`, `tests/aa/`
- **Style:** Architectural design doc per [`design-docs/README.md`](README.md) (byte layouts live in `src/aa_contract.h` and `src/valkeymodule.h`).

> **Open Questions:** (1) Unifying transport, peer authentication, and command naming with [PR #5975]; (2) coordinating a single per-key metadata RDB opcode with [PR #4744]; (3) validating **RGA List** hooks (`#512` `R5a`); (4) adding bus-agnostic Raft Cluster v2 hooks ([PR #3543]/[PR #5469]); (5) publishing multi-region P99 benchmarks and TLA+ TLC models (`#512` c87, [#5416]).

## Overview

Opt-in **Active-Active multi-region replication** for Valkey lets two or more regions accept local reads and writes concurrently without wide-area round trips, then converge deterministically after reordering, partitions, cluster resharding, and local HA failovers.

Key authorship and stream identity are strictly decoupled:
- **Regional authorship (`region_id`, `uint16_t`, `1..65,534`):** Stored in every key's fixed 12-byte `aaKeyMeta`, tombstones, TTL provenance, and CRDT writer slots. A region's ID never changes when shards scale up or down.
- **Logical shard stream identity (`shard_uuid`, 128-bit UUIDv4):** One random UUID per shard (generated locally on bootstrap via `getRandomBytes()`, with no global or regional integer allocator). Stream cursors, backlogs, replication envelopes, lineage files, and zombie-fencing checks key strictly on `shard_uuid`.

Decoupling eliminates the 1,024-shard ID exhaustion limit across unbounded scale-up, scale-down, and failover cycles while keeping per-key RAM metadata at **12 bytes** (embedding a 16-byte `shard_uuid` per key would inflate `aaKeyMeta` from `12 B` to `28 B`, exceeding the 16-byte aligned `12 B + 4 B` metadata slot budget). Conflict-free types (**PN-Counters**, **Add-Wins OR-Sets**, **Field-LWW Hashes**) live in a loadable module behind `ValkeyModuleAACRDTMethodsV2` (ABI version `3`) with bounded `archived_base` compaction keyed on `(region_id, writer_epoch, replid_tag)`.

## AA Concepts Glossary

| Term | Meaning |
| :--- | :--- |
| **`region_id`** | Stable regional authorship ID (`1..65534`), shared by all shards in one region and stored in 12 B `aaKeyMeta`. |
| **`shard_uuid`** | Random 128-bit UUIDv4 identifying a single logical shard stream across failovers (`16 B` binary, `36`-char lowercase text). |
| **`origin_replid` / `server.replid`** | Writer's 40-hex run ID; synced with `server.replid` on primaries, preserved on standbys. |
| **`failover_epoch`** | Monotonic 64-bit generation persisted in `aa-lineage.conf`, RDB, and AOF. |
| **`hop_slot` / `hop_trail`** | Loop-prevention bit (`0..63`) in `seen_mask`; `-1` maps to `255` (wire-only `shard_uuid[16]` `hop_trail`, max `64` hops = `1,024 B`). |
| **`sync-gen`** | `FULLSYNC_AA` token; ejected peers stay fenced until load completes and `aa-ack` echoes it. |
| **`v_repl` / `v_repl2`** | Per-`shard_uuid` offset maps; `v_repl2` encodes `<uuid>@<region_id>=<replid>:<epoch>:<offset>:<durable_offset>`. |
| **`aa-lineage.conf` / `nodes.conf`** | `nodes.conf` stays untouched; `aa-lineage.conf` (`# AA-LINEAGE-V2`) is a CRC64 sidecar for AA lineage, fences, `retired_streams`, and `retired_writers`. |
| **`SPLIT_RECONCILED`** | Flag on re-broadcast winning orphans under the active run ID and epoch (keeps `v_repl[self]` clean). |
| **`archived_base`** | Signed 128-bit sum of folded retired PN-Counter writer slots, separate from initial string `base_val`. |
| **`RDBFLAGS_AA_MERGE`** | Merges snapshot entries commutatively into a live DB without wiping it. |
| **`CCR` vs `AA`** | CCR ([#3066]/[PR #5975]): active-passive. AA ([#512]): multi-primary. |
| **`forkless` / `bgIteration`** | In-process snapshot iterator (`src/bgiteration.c`) sharing `robj` metadata slots. |
| **`HFE`** | Core Hash Field Expiration ([#640]), separate from CRDT Hash `expire_at_ms`. |

## Motivation, Scope, and Non-Goals

Single-primary replication breaks under concurrent multi-region writes: arrival-order divergence, destructive full syncs, deleted-key resurrection, failover forks, relay loops, and whole-key overwrites. Keying per-key metadata and streams on a single 16-bit physical shard ID also exhausts ID space under continuous autoscaling and accumulates orphaned CRDT writer slots across failovers.

**[#512] c87 (3-region cache):**
- *Eval vs pilot (April 2027):* Evaluation prototype today; upstream targets standalone last-writer-wins (LWW) first, CRDT module second, Cluster/Raft third.
- *Concurrent hash fields:* `aa_fhash1` (per-field LWW plus embedded PN-Counters with `archived_base` compaction).
- *Long-partition catch-up:* Rolling backlogs for short blips; non-blocking `FULLSYNC_AA` plus quorum check and `sync-gen` unfence after ejection.
- *P99 local write and 3-region visibility:* **TBD — multi-region benchmark pending**.

**Goals:** Local writes without wide-area waits; strong eventual convergence; unbounded shard scale-up/scale-down with zero shard-ID allocator; incremental resume across 8 clean failovers; bounded key and CRDT memory; default-off parity when `aa-enabled no`.

**Non-Goals (PA/EL — available during partitions, low-latency otherwise):** (1) No cross-region linearizability or global locks (`SET NX` and arbitrary scripts fail closed unless opted in); (2) no eviction tombstones (authoritative AA requires `noeviction`, vs [PR #5975]'s `import-mode`); (3) `PERSIST` inline revival is capped at `10240` B; (4) no cross-key atomic multi-region transactions; (5) one-way persistence boundary once `aa-enabled yes` writes RDB `82`.

## User-Visible Interfaces

All interfaces are gated behind `aa-enabled yes` (default `no`) unless noted. Authoritative layouts live in `src/aa_contract.h`, `src/valkeymodule.h`, and `src/config.c`.

| Surface | Interfaces & Defaults |
| :--- | :--- |
| **Core configs** | `aa-enabled` (`no`), `aa-region-id` (`0`; `1..65534` when enabled), `aa-shard-uuid` (`""`; auto-generates UUIDv4 when empty), `aa-origin-id` (`0`; deprecated alias for `aa-region-id`), `aa-proto-version` (`3`), `aa-hop-slot` (`-1`), `aa-lineage-filename` (`aa-lineage.conf`), `aa-cluster-peers` (`""`), `aa-fenced-rejoin-policy` (`destructive` \| `merge-post-gc`), `aa-fenced-rejoin-dump-path` (`""`), `aa-self-fence-on-quorum-loss` (`no`), `aa-lww-fallback-on-collections` (`no`), `aa-unsafe-nx-predicates` (`no`), `aa-allow-insecure-plaintext` (`no`) |
| **Limits & timing configs** | `aa-max-hlc-borrow-ms` (`500`), `aa-max-clock-skew-ms` (`5000`), `aa-peer-eject-timeout-ms` (`3600000`), `aa-eject-cooldown-ms` (`5000`), `aa-emergency-eject-min-silence-ms` (`10000`), `aa-max-tombstone-bytes` (`256 MiB`), `aa-origin-backlog-size` (`16 MiB`), `aa-max-total-backlog-bytes` (`256 MiB`), `aa-max-outbound-hold-bytes` (`64 MiB`), `aa-max-concurrent-fullsyncs` (`2`), `aa-max-fullsync-rdb-bytes` (`4 GiB`), `aa-fullsync-load-budget-us` (`2000`), `aa-fullsync-load-max-keys` (`256`), `aa-ttl-inline-value-bytes` (`10240 B`), `aa-dedup-max-entries` (`65536`), `aa-expire-grace-ms` (`10000`), `aa-embed-threshold-bytes` (`128`) |
| **Operator commands** | `AA INFO`, `AA META <key>` (reports `region=`), `AA PEER ADD <host> <port> [<shard_uuid>] [AUTH <user> <pass>]`, `AA PEER LIST`, `AA PEER DEL <host> <port>`, `AA STREAM LIST`, `AA STREAM RETIRE <shard_uuid>`, `AA EJECT <shard_uuid>`, `AA RESET-LINEAGE FORCE` |
| **Replication & errors** | `PSYNC_AA`, `FULLSYNC_AA`, `AAFRAME`, `AA_FETCH_MISSING <key>`, `REPLCONF capa aa` (`REPLICA_CAPA_AA`), `REPLCONF aa-proto \| aa-peer \| region-id \| aa-slots \| hop-slot \| replid \| epoch`, post-handshake `REPLCONF aa-ack \| aa-skew \| aa-moved`, `CLUSTER SYNCSLOTS TAIL-FENCE <token> <max_hlc> \| REQUEST-FAILOVER`, module `AACRDT.REPLAY`, error `-AARETIRED stream retired` (`close_after_reply=1`) |
| **`AA INFO` key fields** | `aa_region_id`, `aa_shard_uuid`, `aa_zombie_write_fenced`, `aa_self_fenced_quorum_loss`, `same_region_tie_total`, `streams_retired_count`, `streams_retired_gc_total`, `crdt_archived_slots_total`, `origin_stable_horizon`, `region_stable_horizon`, `stable_horizon_hlc`, `fullsync_load_slices`, `fullsync_load_keys`, `fullsync_load_max_slice_us`, `force_fullsync_peers`, `v_repl`, `v_repl_fsync`, `v_repl2`, `tombstone_count`, `tombstone_mem_bytes`, `aa_active_fullsyncs` |
| **RDB & AOF formats** | RDB `82` (`RDB_VERSION_AA`; `81` when off or without `capa aa`); opcodes `235` slot-scoped flush epoch, `236` lineage preamble v2 (`132 B` hdr, `64 B` hist, `46 B` peer, `82 B` vrepl), `237` TTL metadata, `240` tombstone, `241` key metadata (`ver=1`); AOF inline `AA_OP_ORIGIN_LINEAGE` (`0x07`) v3 (`vrepl2 <uuid>@<region_id>=...`) and `AAFRAME` v3 (`96 B` header, `op_type` `0x01`–`0x07`) |
| **Module API & types** | `VALKEYMODULE_AACRDT_VERSION` `3`, `ValkeyModuleAACRDTMethodsV2`, `ValkeyModuleAAGcHorizon` (`query_region`, `query_global_floor`, `query_writer_retired`, `alloc_fold_hlc`, `emit_archive_delta`, `is_canonical_folder`, `mark_fold_incomplete`), `ValkeyModule_UnregisterAACRDTType`, `ValkeyModule_GetKeyAAMetaDb` (declared in `src/valkeymodule.h`); `ValkeyModule_RegisterAACRDTType` and `ValkeyModule_GetKeyAAMeta` (registered via `REGISTER_API` in `src/module.c`, pending header declaration); built-in types `aa_pncnt1`, `aa_orset1`, `aa_fhash1` |

> **Branch-Only Compatibility & Debug Controls:** This prototype branch carries `aa-allow-v1-compat` (default `no`), read-only legacy RDB opcode `238` (while `239` is suppressed on write when `aa-proto-version >= 2` and skipped on read when `aa-proto-version == 3`, and `AAFRAME` v1/v2 headers are reject-only under v3), hidden debug config `aa-debug-sim-fenced` (alias `aa-sim-fenced`), and hidden debug config `aa-sim-fsync-hold` (test/debug-only). Upstream PRs omit these compatibility shims and debug hooks.

## Architecture and Core Replication Reuse

### Diagram 1: Multi-Region Shards (`region_id` + `shard_uuid`) and Local HA Inheritance

```mermaid
flowchart TB
    subgraph RegA["Region 1 (region_id=1)"]
        A1["Shard 1a<br/>shard_uuid=U1a (primary)<br/>valkey_aa_crdt.so"]
        A1R["HA Standby<br/>inherits U1a on !is_merge"]
        A2["Shard 1b<br/>shard_uuid=U1b (scale-out)<br/>hop_slot=255"]
        A_D[("12 B aaKeyMeta (hlc, region_id=1)<br/>db->tombstones | db->ttl_meta<br/>aa-lineage.conf (# AA-LINEAGE-V2)")]
        A1 --- A_D
        A1 -->|"LOCAL_HA_REPL AAFRAME v3"| A1R
        A2 -.->|"TAIL-FENCE token max_hlc"| A1
    end
    subgraph RegB["Region 2 (region_id=2)"]
        B_P["Shard 2a<br/>shard_uuid=U2a"]
        B_R["HA Standby<br/>inherits U2a"]
        B_D[("12 B aaKeyMeta (hlc, region_id=2)<br/>aa-lineage.conf v2")]
        B_P --- B_D
        B_P -->|"LOCAL_HA_REPL AAFRAME v3"| B_R
    end
    subgraph RegC["Region 3 (region_id=3)"]
        C_P["Shard 3a<br/>shard_uuid=U3a"]
        C_R["HA Standby<br/>inherits U3a"]
        C_D[("12 B aaKeyMeta (hlc, region_id=3)<br/>aa-lineage.conf v2")]
        C_P --- C_D
        C_P -->|"LOCAL_HA_REPL AAFRAME v3"| C_R
    end
    A1 <-->|"Pull AAFRAME v3 + aa-ack (UUID), TLS"| B_P
    A2 <-->|"Pull AAFRAME v3, retire via AA STREAM RETIRE"| B_P
    B_P <-->|"Pull AAFRAME v3 + aa-ack (UUID), TLS"| C_P
    A1 <-->|"Pull AAFRAME v3 + aa-ack (UUID), TLS"| C_P
```

Cross-region links are **pull-based** (receiver backpressure; RDB `FULLSYNC_AA` supports `SLOTS rle` filtered snapshots while live relay and `PSYNC_AA` replay remain unfiltered); Cluster Bus gossip stays intra-region. Multiple shards in the same region share `region_id` while maintaining independent 128-bit `shard_uuid` streams; scale-out shards can run with `aa-hop-slot 255` and wire-only `shard_uuid[16]` hop trails (up to `64` hops = `1,024 B`, setting no `seen_mask` bit on overflow).

### Diagram 2: Core Valkey Replication Reuse vs. Isolated AA State Machine

```mermaid
flowchart LR
    subgraph Reused["Reused Valkey Core Primitives"]
        R1["fork() + O_NONBLOCK pipe +<br/>parent-TLS ae streaming"]
        R2["connTypeOfReplication() / tls-replication"]
        R3["rio + CRC64 + rdbLoadObject / slot filter"]
        R4["lazyfree per-slot async clear"]
        R5["iAmPrimary() role check"]
        R6["aa-peer obuf limits (512mb/128mb/60s)"]
    end
    subgraph Isolated["Isolated AA State Machine"]
        I1["aaPeerLink: N concurrent UUID pulls<br/>while writable primary"]
        I2["aaOriginBacklog + v_repl<br/>(shard_uuid, region_id, replid, epoch, off)"]
        I3["aaFullSyncSender +<br/>aaIncrRdbLoadState (AA_MERGE)"]
        I4["aaGcHorizon (region + UUID vector)<br/>+ stream retire & OP_ARCHIVE"]
        I5["PR #5447-safe REPLCONF aa-*<br/>+ region-id + icr_peer"]
    end
    I3 --> R1
    I3 --> R3
    I3 --> R4
    I1 --> R2
    I1 --> R5
    I1 --> R6
    I5 --> R5
```

Global `server.rdb_pipe_conns` allows only one active child and collides with HA `BGSAVE`, so AA uses the `fork()`+pipe+parent-TLS pattern (`sendBulkToReplica`) on its own `server.aa_fullsync_senders` list (`aa-max-concurrent-fullsyncs = 2`). `iAmPrimary()` gates primary-role checks in `src/aa.c`, `src/module.c`, and AA handlers in `src/replication.c`, blocking outbound cross-region links while a node is a standby. Multi-peer pulls, per-`shard_uuid` backlogs, non-destructive merge loading, and [PR #5447]-safe control frames stay isolated in AA.

## Causal Identity, Same-Region Ordering, and Failover Recovery

Four stream-level coordinates identify every canonical replication stream without integer-allocator limits: **`shard_uuid[16]`** (logical shard stream, unchanged on local HA failover), **`origin_replid`** (40-hex run ID, rotated on promotion), **`failover_epoch`** (64-bit monotonic, persisted pre-write), and **`hop_slot`** (`0..63`, or `255` with wire-only `shard_uuid[16]` `hop_trail` up to `64` hops). **`region_id`** (`1..65534`) accompanies every key and envelope solely as authorship and LWW tie-break metadata.

Events carry a 64-bit **HLC** (48-bit Unix ms + 16-bit logical counter), ordered primarily by `(hlc, region_id)`. Local writes exceeding 65,536/ms or NTP step-backs borrow up to `aa-max-hlc-borrow-ms` (`500` ms) before failing closed with `-TRYAGAIN`; `aaCommandGateCore()` checks `aaHlcBorrowExhausted()` before mutating `db->keys`. Incoming HLCs are checked **post-carry** against `now_ms + aa-max-clock-skew-ms` (`5000` ms); rejections send `REPLCONF aa-skew`, discard pipelined bytes, keep the cursor intact, and reconnect with jittered backoff (`500 ms`–`30 s`).

**Same-region ordering and 0-RAM total-order tie-break:**
- **Normal live slot migration:** `CLUSTER SYNCSLOTS TAIL-FENCE <token> <max_hlc>` carries the source shard's highest slot HLC. The destination calls `aaAdvanceLocalHlcPast(max_hlc)` before taking ownership so subsequent writes strictly exceed exported timestamps, aborting the migration before cutover if skew rejection, `HLC_MAX`, or borrow exhaustion prevents advancing.
- **Equal-`(hlc, region_id)` bug or manual `CLUSTER SETSLOT` ties:** Rather than storing evictable per-key tie caches (which break associativity on long partitions), ties break deterministically with zero extra per-key RAM via `(hlc, region_id, kind_rank, payload_tie_key)`, where `kind_rank` is `FLUSH (4) > TOMBSTONE (3) > CRDT (2) > LIVE_STR (1)` (and descending `crdt_type_id` on differing CRDT types, incrementing `server.aa_type_clash_total`, exposed as `type_clash_total` in `AA INFO`), and `payload_tie_key` compares `OBJ_STRING` bytes vs canonical dump bytes plus `ABSTTL` expiry. Inline-TTL `AA_OP_LWW_BLIND` frames compare `eff_val_hlc` (not the TTL header HLC) against tombstones so a later `PEXPIRE` cannot resurrect a deleted key. On both live `aaframeCommand()` (losing `AA_OP_LWW_BLIND` with `cmp_val < 0`) and `aaMergeRdbEntry()` (`!val_is_crdt && cur_is_crdt` losing writes), `server.aa_type_clash_total++`, `aa_hooks.on_tombstone_apply(db, ..., eff_val_hlc, region_id)`, `signalModifiedKey()`, and `server.dirty++` execute symmetrically so mixed-type histories converge identically across live frames and `FULLSYNC_AA`. Each resolved same-region tie increments `same_region_tie_total`, while `AAFRAME` v3 retains `(shard_uuid, failover_epoch, origin_replid)` for stream dedup, fork detection, and audit.

### Diagram 3: UUID Lineage, HA Standby Inheritance, and `SPLIT_RECONCILED`

```mermaid
sequenceDiagram
    participant OldP as Old Primary (U1a, reg=1, r1, ep=1)
    participant Sby as HA Standby → Primary (reg=1)
    participant PeerB as Region 2 (U2a, reg=2)

    Note over Sby: Initial !is_merge RDB 236 v2 load from OldP<br/>Verifies same region_id + no pinned UUID mismatch<br/>Drops throwaway UUID, inherits U1a, persists v2
    OldP->>PeerB: AAFRAME v3 k=v1 (U1a, reg=1, r1, ep=1, end_off=1050)
    Note over OldP,Sby: OldP crashes before Sby sees 1050 (cutover=1000)
    Sby->>Sby: Keep U1a · archive (r1,ep=1,0..1000) · rotate r2 · persist ep=2<br/>Stage superseded writer (1, ep=1, tag(r1)) in retired_writers
    PeerB->>Sby: PSYNC_AA U2a (U1a: r1, ep=1, off=1050 > 1000)
    Sby-->>PeerB: +FULLRESYNC_AA (U1a, reg=1, r2, ep=2) + reverse pull
    PeerB->>Sby: Orphan AAFRAME v3 k=v1 (U1a, r1, ep=1, off=1050)
    Note over Sby: Self-orphan isolated (never poison v_repl[U1a] or backlog)
    Sby->>Sby: Merge k=v1 (HLC/CRDT/ACI win)
    Sby->>PeerB: Re-broadcast (U1a, r2, ep=2, new off, SPLIT_RECONCILED=1)
    OldP->>Sby: Revived OldP sends U1a ep=1 (or sees U1a ep=2)
    Note over Sby,OldP: All 5 zombie-fence checks match shard_uuid (never region_id)
    Sby-->>OldP: -AAFENCED_ZOMBIE 1 2
    Note over OldP: aa_zombie_write_fenced=1 · reject writes, EXEC, EVAL, FCALL
```

- **HA standby `shard_uuid` inheritance:** On non-merge (`!is_merge`) live replication load (`RDBFLAGS_REPLICATION && !iAmPrimary()`) of `RDB 236` v2, a standby validates matching `region_id` and rejects any pinned `aa-shard-uuid` mismatch, then stages adoption via `aaRdb{Has,Commit,Discard}PendingStandbyAdopt()`: `server.aa_shard_uuid` updates, the throwaway bootstrap UUID drops from `aa_v_repl` and `aa_origin_backlogs`, and `# AA-LINEAGE-V2` persists atomically strictly after EOF/CRC64/stream-end checks pass (rolling back on save failure and discarding on any load error). Startup `loadDataFromDisk()` never auto-adopts or writes `aa-lineage.conf` before `aaLineageConfLoadAndReconcile()` checks for missing lineage files; when `!server.aa_enabled`, `aaRdbLoadOriginLineage()` validates framing and bounds only so offline RDB inspection and text-only AOF rewrites continue to work. Outbound cross-region links remain blocked while `!iAmPrimary()`.
- **UUID-scoped zombie fencing:** All 5 zombie-fence checks (`fullsyncAACommand`, `psyncAACommand`, `aaframeCommand`, `aaRdbLoadOriginLineage`, and `rdbInitIncrLoadAA` preamble peek) compare `shard_uuid` via `aaUuidEq()`, never `region_id`, so distinct shards in the same region never fence one another.
- **`aaAdvanceVReplEx` and orphan isolation:** `origin_replid` updates only when `epoch > v->epoch` (or empty init); `v->offset` and `last_contig_hlc` advance only on matching `(origin_replid, epoch)` and exact contiguous end-offset (`hdr.origin_offset == v->offset + canon_len`). Winning self-orphans and foreign-replid orphans are deduplicated and re-broadcast with `AA_FLAG_SPLIT_RECONCILED` via `aaReemitOrphanFrame()`: for winning orphan `AA_OP_CRDT_DELTA`/`AA_OP_CRDT_STATE` frames, the live CRDT key is encoded as an idempotent `AA_OP_CRDT_STATE` preserving the original `(region_id, author_epoch, replid_tag)` inside the payload regardless of the relay's `(epoch, replid)` (preventing PN-Counter double-counts). Losing canonical frames route through `relay_and_aof:` with zero DB mutation and no bogus `SPLIT_RECONCILED` emission, preserving backlog, relay, local HA, and AOF continuity.
- **`aa-lineage.conf` v2 and fencing:** Temp file + `fsync` + rename + dir `fsync` + CRC64 with magic header `# AA-LINEAGE-V2` (legacy `# AA-LINEAGE-V1` refuses startup fail-closed with an upgrade error). Persists `region_id`, `shard_uuid`, `force_fullsync_peers`, `fenced_peers`, `retired_streams`, and `retired_writers` (space-separated entries such as `zombie_write_fenced 1`; legacy `sim_fenced 1` promotes into sticky `aa_zombie_write_fenced = 1`). Local promotion stages superseded `(region_id, prev_epoch, replid_tag)` into `retired_writers` before the single atomic save and rolls back on failure.
- **Non-sync reloads ([#5416]):** `DEBUG RELOAD`, `DEBUG LOADAOF`, and `ValkeyModule_RdbLoad` call `aaOnNonSyncReloadLineageRotate()`.

## Non-Blocking Zero-Freeze `FULLSYNC_AA`

`FULLSYNC_AA` uses a forked temp-file sender and a cooperative time-sliced receiver, keeping `$len\r\nbytes` framing, run-length-encoded (RLE) slot filters (`SLOTS rle`), and parent-thread TLS.

### Diagram 4: Async Forked Sender + Time-Sliced Incremental RDB Merge-Loader

```mermaid
sequenceDiagram
    participant C as Local Clients
    participant S as Sender Main (ae)
    participant Ch as Forked RDB Child
    participant R as Receiver Main (ae)

    R->>S: FULLSYNC_AA shard_uuid replid epoch [SLOTS rle]
    Note over S: Enforce active < 2 · snapshot fork-time UUID vector + sync_gen
    S->>Ch: pipe(O_NONBLOCK|O_CLOEXEC) + fork()
    Note over Ch: Close child_info_pipe[0..1], peer & other sender FDs<br/>Write temp-aa-send-* (RDB 82, 236 v2, RDBFLAGS_AA_SENDER) -> 9B status -> exit
    C->>S: Concurrent R/W (no main-thread freeze)
    Ch-->>S: Status (ok, rdb_size)
    Note over S: checkChildrenDone() else-branch reaps PID once
    S->>R: Drain pending replies · +FULLRESYNC_AA ... SYNCGEN gen / $rdb_size
    loop AE_WRITABLE 16 KiB chunks
        S->>R: Stream via parent TLS connWrite
    end
    S->>S: Replay fork vector → unlink tmp, count-- → attach aa_outbound_peers

    Note over R: Phase A: O_CLOEXEC tmp in server.dir, aggregate cap 4 GiB, full write
    Note over R: Phase B: pause socket reads · serialize via WAIT_LOAD_SLOT
    R->>R: Preamble: header <=82, 235/236 v2 · filtered: async keys / sync meta clear,<br/>time-sliced across ticks, non-cluster emptyData
    loop 1 ms ae timer: <=2000us OR <=256 keys
        R->>R: rdbLoadSingleEntryAA() via shared rdbLoadOneItem()<br/>rioGenericUpdateChecksum + RDBFLAGS_AA_MERGE
        C->>R: Local R/W execute between slices
    end
    R->>R: EOF: verify CRC64, commit pending_sync_* (epoch/regression guarded)<br/>unlink tmp, resume reads + trailing AAFRAME v3
    R->>S: REPLCONF aa-ack shard_uuid ... sync-gen gen (unfence on match)
```

- **Concurrent writes, `DEL`, and `FLUSHSLOT`:** `aaMergeRdbEntry()` merges commutatively; newer tombstones (`db->tombstones`) or flush epochs suppress older snapshot entries. Filtered destructive rejoins clear and fence only `filter_slots` via time-sliced `rdbClearStepAA()` (`HASHTABLE_ITER_SAFE` opened per slice, rewinding to `post_hdr_off` on completion).
- **Handshake and stream safety:** Pending `c->buf`/`c->reply` replies drain before attaching the streaming write handler, and `c->flag.aa_outbound_peer` is set only after full-sync admission and temp-file/pipe setup succeed (prior to `fork()`). Outbound peer handshakes use non-blocking `link->send_buf`, enforce `WAIT_REPLCONF` `+` replies, and bound control lines (`64 KiB`) and `WAIT_PSYNC` vector lines (`1 MiB`).
- **Start-vector commit and disk cap:** The receiver stashes `+FULLRESYNC_AA` start vectors in `pending_sync_*` (`shard_uuid`, `region_id`, `replid`, `epoch`, `offset`) and commits them post-EOF, skipping `epoch < v->epoch` and resetting `last_contig_hlc`, `last_contig_durable_hlc`, and dedup tables on lineage change or offset regression. Non-fenced peers clear `force_fullsync_persisted` after commit via `aaLineageSetPeerForceFullsync()`, which solely owns mutating and persisting that flag (so its unchanged-flag short-circuit never skips an atomic lineage save); fenced peers stay fenced until matching `sync-gen` ack. Incoming temp files enforce an aggregate `aa-max-fullsync-rdb-bytes` (`4 GiB`) cap.
- **Disconnect and shutdown cleanup:** Runtime aborts use `AA_FS_KILL_ASYNC` (`SIGTERM` + `WNOHANG` + orphan PID tracking with no main-thread sleep); server shutdown uses bounded `AA_FS_KILL_SYNC` (`SIGTERM` 200 ms, then `SIGKILL` 1000 ms). Extra snapshots queue in `AA_PEER_STATE_WAIT_LOAD_SLOT`. `rioGenericUpdateChecksum` runs directly without re-entrant `rdbLoadProgressCallback`.

## Vector GC, Stream Retirement, and Ejection

GC operates at two coupled levels: per-`shard_uuid` **offset-gated causal stability** for live streams and tombstones (bridged to `region_id` via per-tick cached `region_floors[]`), and **scale-down stream retirement** to reclaim departed shards cleanly with bounded state.

### Diagram 5: Offset-Gated Vector GC Horizon, Stream Retirement, and Region Bridge

```mermaid
flowchart TB
    S["Region 1 deletes k at (150, reg=1)<br/>Stream U3a write (100, reg=3) still in flight<br/>U2a acked: U1a=200, U3a=50 · U3a acked: U1a=200, U3a=100"]
    S --> Bad["BROKEN scalar min(last_acked_hlc) = 200<br/>150 <= 200 -> PURGE -> U3a (100) RESURRECTS k"]
    S --> Good["Offset-Gated Per-UUID Horizon (ValkeyModuleAAGcHorizon)<br/>aa-ack: uuid=off@hlc (strictly p->acked_origins)<br/>Idle U3a echoed by relay U2a (acked_offset==0 && acked_hlc>0 when absent from v_repl;<br/>lineage-matched when v exists and local_off >= ack_off)<br/>horizon(U1a)=200 · horizon(U3a)=50 · region_floors[reg] = min(horizon(u in reg))"]
    Good --> Check["Tombstone GC: safe_h = min(region_floors[t.reg], global_floor)<br/>Purge iff safe_h > 0 AND delete_hlc < safe_h (strict <)<br/>150 < 50 -> FALSE (tombstone retained)"]
    Check --> Ret["AA STREAM RETIRE U1b -> persist retired_streams + retired_writers<br/>Reject reconnect: -AARETIRED (close_after_reply=1)<br/>Drain U1b from v_repl/backlog/known_peers once global_floor > retired_hlc"]
```

- **Idle-origin liveness:** `aaFormatVReplAckString()` emits `<self_uuid>=<self_off>@<self_hlc>` monotonically (suppressing ticks when fsync-gated with pending hold or `offset > durable_offset`). For remote streams present in `aa_v_repl`, relays echo lineage-matched entries when `local_off >= ack_off`; for idle healthy streams absent from `aa_v_repl`, relays scan `aa_known_peers` and echo entries with `acked_offset == 0 && acked_hlc > 0`, preventing a quiet shard from pinning `global_floor` at `0`.
- **Fail-closed offset-gated lookup:** `aaComputeOriginStableHorizon(shard_uuid)` reads strictly from `p->acked_origins`, returning `0` for zero UUIDs, missing `(active peer, known stream)`, or `self` when `ack_p.acked_offset > local_off`. For remote streams trailing `ack_p.acked_offset`, contribution clamps to `last_contig_hlc` (or `last_contig_durable_hlc` when fsync-gated). Per-tick `region_floors[]` aggregates active non-retired streams per `region_id` (falling back safely to `global_floor_hlc` for retired-region keys), and tombstone GC uses strict `delete_hlc < safe_h`.
- **Scale-down retirement (`AA STREAM RETIRE <shard_uuid>`):** Rejects `self`, unknown, and active connected peers, stages the shard's retired writer tuple into `aa_retired_writers` (capped fail-closed at `4,096` entries), and persists `retired_streams` and `retired_writers` in a single atomic `aa-lineage.conf` save with full rollback on failure. Reconnects on `REPLCONF aa-peer`, `PSYNC_AA`, or `FULLSYNC_AA` reply `-AARETIRED stream retired` with `close_after_reply=1` and stop automatic peer retries; incoming non-AOF/non-migration/non-HA canonical mutating frames from a retired `shard_uuid` route through `lost_frame = 1; goto relay_and_aof:` (keeping `v_repl` contiguous without mutating state, while still exempting `OP_ARCHIVE` and scoping `aaFindRetiredWriter()` to non-split `AA_OP_CRDT_DELTA`). Once `global_floor_hlc > retired_hlc`, the empty stream drains from `v_repl`, `aa_origin_backlogs`, and `aa_known_peers`, incrementing `streams_retired_gc_total`.
- **Ejection and backpressure:** Self-fences for quorum loss at `50%` of `aa-peer-eject-timeout-ms` (`1 h`, when `aa-self-fence-on-quorum-loss` is enabled) and ejects silent peers at `100%` (an earlier `25%` warning log is an open gap). `aaTombstoneGcCycle()` rolls back peer flags and `aa_last_eject_mstime` if `aaLineageConfSaveAtomic()` fails. Emergency eviction at `aa-max-tombstone-bytes` (`256 MiB`) ejects at most one peer per cycle after `5 s` cooldown and `10 s` silence. Destructive rejoin checks majority quorum / highest floor, supports optional quarantine RDB dump, and unfences only after load + matching `sync-gen`. Under `appendfsync always`, `aaHoldBatch` (`64 MiB`) gates `durable_offset` in commit callbacks; inbound *data* reads pause while outbound *control* sockets stay readable.

## CRDT Module ABI v3 and Bounded Compaction

Write metadata (`aaKeyMeta`, `12 B`) lives in `robj` Slot `0`; key-level tombstones (`db->tombstones`) and TTL provenance (`db->ttl_meta`) live in **separate per-DB `kvstore`s** so eviction sampling on `db->keys` stays clean. PN-Counter writer slots and OR-Set dots key on **`(region_id, writer_epoch, replid_tag)`** (where `replid_tag` is a 64-bit FNV-1a tag matching core `aaReplidTag64`), keeping CRDT state `O(active regions)` across unbounded shard churn.

### Diagram 6: `ValkeyModuleAACRDTMethodsV2` (ABI v3) and `OP_ARCHIVE` Compaction

```mermaid
flowchart TB
    subgraph Core["src/valkeymodule.h (ABI version 3)"]
        ABI["ValkeyModuleAACRDTMethodsV2 (version=3)<br/>intercept_cmd · merge_delta · merge_state<br/>gc_tombstones(val, const ValkeyModuleAAGcHorizon *)<br/>slot_export_meta · on_tombstone_reset · encode_state"]
        HZ["ValkeyModuleAAGcHorizon (two-step)<br/>query_region · query_global_floor · query_writer_retired<br/>alloc_fold_hlc · emit_archive_delta · is_canonical_folder · mark_fold_incomplete"]
    end
    subgraph Mod["valkey_aa_crdt.so"]
        PN["PN-Counter (aa_pncnt1, PN_STATE_VERSION 3)<br/>base_val + archived_base (34 B HAS_ARCHIVED) + slots[<=4096]<br/>OP_ARCHIVE (7, 78 B LE) + transient folded[] (66 B)"]
        OR["OR-Set (aa_orset1)<br/>dotted adds + del_region · strict < GC"]
        FH["Field-LWW Hash (aa_fhash1)<br/>per-field LWW + HF_PN OP_ARCHIVE compaction<br/>atomic rollback · val_hlc==0 decode guard"]
        REP["AACRDT.REPLAY<br/>write deny-oom admin deny-script"]
    end
    RGA["Phase 2 RGA List (#512 R5a)<br/>Verify positional IDs, range/trim & LINSERT/LSET"]
    ABI --> PN
    ABI --> OR
    ABI --> FH
    HZ --> PN
    HZ --> FH
    ABI -. Phase 2 PR 5 .-> RGA
```

- **Two-step `OP_ARCHIVE` compaction (PN-Counter & `HF_PN` Hash):**
  1. Only the **canonical folder** (lowest active non-fenced `(region_id, shard_uuid)`) folds a retired `(region_id, writer_epoch, replid_tag)` slot once `query_writer_retired()` proves `global_floor_hlc > retired_hlc`.
  2. Folding mints a fresh `fold_hlc` via `alloc_fold_hlc()` (fail-closed on borrow exhaustion), reserves a transient `66 B` `folded[]` marker (carrying `max_writer_hlc`, `folded_at_hlc`, exact `folded_p`, and `folded_n`) and atomically checked-adds `(p_val - n_val)` into **`archived_base`** (kept strictly separate from initial string `base_val`, with `10^18`-scaled fixed-point bounds for float counters) **before** deleting the slot, then emits **`PN_DELTA_OP_ARCHIVE` (`7`, `78 B` packed LE, carrying trailing `uint8_t is_float`)** via `emit_archive_delta()`. Any aborted, capped, or failed fold invokes `mark_fold_incomplete()`, and `aa_crdt_gc_sweep_gen` advances only when `is_canonical && !fold_incomplete && completed_full_sweep && !fenced`.
  3. On merge, `OP_ARCHIVE` ignores pre-reset folds via `max_writer_hlc <= (reset_hlc, reset_region)` (and `base_hlc` floor guards keep initial-string resets consistent), updates `archived_max_writer_hlc`, `archived_max_writer_region`, and `purged_max_folded_at_hlc` strictly on marker purge inside the `34 B` `HAS_ARCHIVED` section so settled `archived_base` is never wiped past its writer watermark and `pnCounterMergeObject()` reconciles async GC purge skew via exact 256-bit prefix ordering (with reset-skew bypass when `archived_max_writer <= floor`), never resurrects deleted/tombstoned/`HF_STR` keys or bumps LWW `val_hlc`, reconciles concurrent crossing folds with `folded_at_hlc = max(...)`, and blocks delayed pre-fold deltas matching `folded[]`. Settled `archived_base` prefix mismatches fail closed (never `max` on signed `crdt_i128`).
  4. Transient `folded[]` markers purge strictly when **`global_floor_hlc > folded_at_hlc`**, settling back to `O(active regions)` with zero double-counting or lost counts.
- **Lifecycle and DB coverage:** Registration rejects colliding `crdt_type_id`; `ValkeyModule_UnregisterAACRDTType` refuses unload while live keys exist. Returned `delta_frame`/`state_str` objects call `autoMemoryFreed(&ctx, VALKEYMODULE_AM_STRING, ...)` (avoiding bumping refcounts on non-AutoMemory modules while preventing the [PR #4744] `AutoMemory` hazard). Hash `HF_STR`/`HF_TOMB` → `HF_PN` promotions merge into a staging `aaPNCounter` before mutating field state (true atomic rollback on error). `crdtCommonAofRewrite()` passes the active DB ID via `ValkeyModule_GetKeyAAMetaDb` across all logical DBs (`0..databases-1`). Fenced peers with PN-Counter keys loaded use destructive rejoin (`merge-post-gc` is overridden/refused to avoid post-fold divergence). `PN_STATE_VERSION` `3` caps both `slots[]` and `folded[]` at `4,096` entries and validates v1/v2/v3 codecs strictly.

## Persistence, Cluster Slot Migration, and Security

- **RDB `81`/`82`, `236` v2, and forkless guard:** `rdbEmitVersion()` emits **`81`** when off, **`82`** when on (loader accepts `<= 82`). `RDB 236` v2 uses shared constants across `aa_lineage.c`, `rdb.c`, and `valkey-check-rdb.c` (`132 B` header, `64 B` history, `46 B` peer record including `retired_hlc`, `82 B` vrepl record); legacy `RDB 239` is suppressed on write when `aa-proto-version >= 2` and skipped on read when `aa-proto-version == 3`. Because `bgIterator` walks `db->keys` only (missing `db->tombstones`/`db->ttl_meta`) and the base branch lacks [PR #6063] (`bgIteration_expediteEntryBeforeModify`), `resolveBgsaveType()` forces forked `BGSAVE` under `aa-enabled yes` and the CRDT module omits `VALKEYMODULE_OPTIONS_HANDLE_FORKLESS`.
- **AOF and `valkey-check-rdb` bounds:** `aof-use-rdb-preamble yes` is mandatory with AA+AOF. Inline `0x07` v3 lineage writes (`vrepl2 <uuid>@<region_id>=...`) drain pending background I/O (BIO) flushes first, chain checksums on new incremental files from the base AOF's `last_checksum` when `has_checksum` is set (falling back to `0` when absent), open new/incremental AOF files with `O_APPEND`, and roll back live-file appends on `persistAofManifest()` failure using the `valkey_fstat` `pre_size` (`truncate()` + `EINTR` retry, restoring globals whenever `truncate()` succeeds and logging post-truncate `fsync()` failures separately). `valkey-check-rdb` gates AA opcodes `235`–`241` on `rdbver >= RDB_VERSION_AA` (`82`), validates `AA_LINEAGE_RDB_VER` (`2`), little-endian (LE) decoding, lowercase hex-40 `origin_replid`, slot bounds (`< CLUSTER_SLOTS` on `235`/`238`), `region_id` bounds (`1..65534` on `240`), `AA_MAX_RDB_VECTOR_ENTRIES` (`65536`), `AA_MAX_RDB_LINEAGE_SKIP_LEN` (`64 MiB`), `AA_MAX_KEY_META_LEN` (`4096`), and `ver == 1 && mlen >= 12` on `241`. `objectSetExpireWithDb()` asserts `o != NULL`.
- **Cluster & `FLUSHSLOT`:** `CLUSTER FLUSHSLOT` emits flush metadata (`server.aa_region_id`) regardless of `server.dirty == prev_dirty` and calls `forklessSaveCancel()` before detach ([PR #4191]); live exporting slots also stream writes via `feed_mig` (`clusterFeedSlotExportJobs()`). `CLUSTER MIGRATESLOTS` validates strict nonzero `REQUEST-FAILOVER` token matches, bounds unconfirmed drain waits by `job->mf_end` when `> 0` (falling back to `CLUSTER_OPERATION_TIMEOUT` when `mf_end == 0`), and fails the migration job directly on malformed `TAIL-FENCE` frames. When `has_slot_filter == 1`, `RDB 236` v2 keeps existing local peers (skips remote peer import) and registers `v_repl` streams without overwriting `epoch`, `origin_replid`, or offsets.

### Diagram 7: `SYNCSLOTS TAIL-FENCE <token> <max_hlc>` During Live `CLUSTER MIGRATESLOTS`

```mermaid
sequenceDiagram
    participant Src as Source Shard (reg=1, U1a)
    participant Tgt as Target Shard (reg=1, U1b)

    Src->>Tgt: AAFRAME v3 keys, tombstones, inline PXAT (SYNCSLOTS stream)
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

- **Security:** `REPLCONF aa-*` requires `aa_enabled == 1`; pre-sync options are rejected post-handshake ([PR #5447]); `REPLCONF region-id` enforces TLS, pre-handshake ordering, strict `1..65534` bounds, non-zero `shard_uuid`, and rejects region mismatches against existing `aaKnownPeer` records (preventing `region_floors[]` spoofing). `aa-ack`/`aa-skew`/`aa-moved` require `icr_peer == 1`, exact even arity, and reject unknown trailing `aa-ack` keys. Only `PSYNC_AA`/`FULLSYNC_AA` (post-`iAmPrimary()`/ACL/fence) sets `icr_peer = 1`. Inbound peer commands (`FULLSYNC_AA`, `PSYNC_AA`, remote `AAFRAME` — exempting only `CLIENT_ID_AOF` and `c->flag.primary` — `CLUSTER SYNCSLOTS ESTABLISH`, and all AA `REPLCONF` options) enforce symmetric fail-closed `aaIsInboundTlsAllowed()`, requiring TLS (rejecting plaintext with `-ERR TLS required`) unless `aa-allow-insecure-plaintext` is set. `aa-allow-insecure-plaintext` (default `no`) is `IMMUTABLE_CONFIG | PROTECTED_CONFIG`, a non-production opt-in permitting plaintext to any host. Fenced nodes use an explicit recovery and read-only allowlist (no blanket `CMD_ADMIN` exemption), blocking `CLUSTER FLUSHSLOT`, `CLUSTER SYNCSLOTS ESTABLISH`, and non-AOF `AAFRAME`. Outbound links require `tls-replication yes` and check **TLS transport + non-empty peer cert presence before `AUTH`** inside `aaPeerSyncHandler()` (no CN/SAN/fingerprint identity match or `ccruser`/`ccrauth` credentials yet; listed in Open Gaps). `AACRDT.REPLAY` requires `write deny-oom admin deny-script` (maps to `CMD_NOSCRIPT` in `COMMAND INFO`) plus replicated/AOF/admin context.
- **`io-threads`, defrag, ecosystem modules:** AA mutations, merges, and GC run exclusively on the main thread. Active defrag callbacks for CRDT types/`tombstones`/`ttl_meta` and secondary-index updates for `valkey-search` remain open gaps; non-CRDT modules (`valkey-json`, `valkey-bloom`) fail closed unless `aa-lww-fallback-on-collections` is enabled.

## Vanilla Valkey 9.x Upgrade, Downgrade, and Default-Off Parity

| Property | `aa-enabled no` (Default) | `aa-enabled yes` |
| :--- | :--- | :--- |
| **RDB version** | `81` (vanilla 9.x readable) | `82` only when HA replica negotiates `REPLCONF capa aa` (`REPLICA_CAPA_AA`); vanilla `9.2.0` (`0x090200`) receives `81` |
| **Per-client overhead** | `client->aa == NULL` (lazy-allocated only for AA peers) | Allocated lazily for AA peers |
| **`REPLCONF aa-*` / `region-id`** | Rejected | [PR #5447] + post-handshake `icr_peer` + `aaIsInboundTlsAllowed()` |
| **`nodes.conf` / pause** | Untouched; `!isImportSlotMigrationJob` behavior preserved | Untouched (`aa-lineage.conf` v2 sidecar) |

Upgrade from vanilla 9.x by taking an RDB `81` snapshot, upgrading binaries (stays `81` while off), then restarting with `aa-enabled yes`, `aa-region-id <1..65534>`, and `valkey_aa_crdt.so` (`aa-shard-uuid` auto-generates UUIDv4 on an empty directory; deprecated `aa-origin-id` warns and maps to `aa-region-id`). `replicaRdbVersion()` gates `RDB_VERSION_AA` (`82`) on the explicit `REPLICA_CAPA_AA` capability (`REPLCONF capa aa`, [PR #5975]/[#3864]), so vanilla Valkey `9.2.0` HA replicas safely receive RDB `81` over `CAPA EOF` replication. `dualChannelReplHandleHandshake()` does not yet advertise `capa aa` (listed in Open Gaps). Legacy `# AA-LINEAGE-V1` lineage files refuse startup fail-closed (no silent ID reassignment). Downgrading works directly while `aa-enabled no`; once RDB `82` / `235`–`241` is written, rollback requires restoring the RDB `81` snapshot.

## Upstream Valkey 10.0 Alignment and Alternatives

| Thread | Upstream Direction | Status / Action |
| :--- | :--- | :--- |
| [#512] | `R1`–`R7`, Valkey 10.0, RGA lists, c87 P99 | Native LWW covers scalar keys while `aa_pncnt1`/`aa_orset1`/`aa_fhash1` address `R2` collections (non-CRDT types fail closed unless fallback is enabled); `APPEND`/ZSets/Streams/RGA Lists deferred (`PR 5`); P99 TBD. |
| [pes#32] | Out-of-band tombstones, lazy `RESTORE`, c5 reset | Uses `db->tombstones` + `prev_hlc`/`AA_FETCH_MISSING`; keeps `SPLIT_RECONCILED`. |
| [#3066] / [PR #5975] | CCR active-passive, TLS pre-`AUTH`, `nodes.conf` `vars` | Adopted TLS-before-`AUTH` & `nodes.conf` parity; cert identity matching, `ccruser`/`ccrauth`, and command unification remain open. |
| [#3995] / [PR #4744] | Per-key metadata API + type-length-value (TLV) RDB opcode | Fixed 12 B `aaKeyMeta` (`hlc`, `region_id`, `flags`) avoids per-write heap string parsing and avoids a 28 B UUID-per-key layout; `PR 3` coordinates a single TLV opcode. |
| [PR #4080] / [#3494] | Opaque `robj` / `dbEntry` split | `client->aa` is lazy-allocated; `dbEntry` remains a `typedef` for `serverObject` on current upstream (`d88da811d`), so `PR 1` keeps `aaKeyMeta` in Slot `0` until the split lands. |
| [#5997] / [PR #4762] | `dbSetValue()` metadata preservation | `dbSetValue()` invokes `objectCopyMetadata(new, old)` in `src/db.c`. |
| [PR #5447] | Post-SYNC `REPLCONF` lockdown | Exact arity, `aa_enabled`, `icr_peer`, unknown-key reject, inbound TLS check, `region-id` binding. |
| [PR #5800] / [PR #6046] | `#HDR:v1`, unified AOF, `iAmPrimary()` | `iAmPrimary()` guards AA role checks; BIO drained pre-`0x07`; align `#HDR:v1` in `PR 3`. |
| [PR #3543] / [PR #5469] | Raft Cluster Bus v2 | Hooks live in `cluster_legacy.c`; `PR 6` abstracts `cluster.c` + boot guard. |
| [PR #4191] | `FLUSHSLOT` Atomic Slot Migration (ASM) + `forklessSaveCancel` | Omits `prev_dirty` guard and calls `forklessSaveCancel()`; `replica_version` alignment in `PR 6`. |
| [#640] / [#5957] | Core HFE `hkey` meta & 80-field cap | Separate from `aa_fhash1`; protected via forced forked `BGSAVE`. |
| [#1754] / [#2878] / [#4604] / [#5605] / [#6000] / [PR #6063] | Forkless BGSAVE/HFE hash loss | Forced forked `BGSAVE` and `HANDLE_FORKLESS` omitted until [PR #6063] + out-of-band iteration. |
| [#5416] | `DATASETID` + TLC (353M–415M states) | Reload lineage rotation implemented; TLC model targeted for `PR 2`. |
| [#5647] / [#832] | `CLIENT PAUSE` crash / cross-slot `MULTI` | Remote applies per-key `AAFRAME`s; post-notify paths tracked. |
| [D#4933] | Review bar, core vs module, Rust note | Drives `PR 0 + 6 PRs` split; core hooks stay C (Rust viable for tooling). |

**Key Alternatives Rejected:** 16-bit physical shard IDs in `aaKeyMeta` (exhausts ID space under scale-out/scale-down); 16-byte `shard_uuid` per key (`28 B` vs `12 B`, +16 B/key RAM tax); evictable per-key tie caches (break 3-region associativity on long partitions vs 0-RAM total order); KeyDB raw-command LWW ([D#2563] — diverges on `APPEND`/collections); blind-write `AARESTORE` ([pes#32] — WAN amplification); authoritative-primary orphan reset ([pes#32] c5 — discards acked orphans vs `SPLIT_RECONCILED`); full per-key vector clocks (unbounded growth vs HLC + vector GC); main-dict tombstones (`pes#32` c1 — hurts eviction sampling vs `db->tombstones`); external sync broker (`#512` `R1`); Phase 1 RGA Lists/ZSets/Streams (`PR 5`); asymmetric-first Cluster Mode Enabled (CME) (`PR 6` ships symmetric-first).

## Key Architectural Decisions & Tradeoffs (Why We Chose This Design)

| Decision | Why We Chose It & Tradeoff |
| :--- | :--- |
| **`region_id` in `aaKeyMeta` (`12 B`) + 128-bit `shard_uuid` per stream** | Embedding a 16-byte `shard_uuid` per key inflates metadata from `12 B` to `28 B` (breaking the 16-byte aligned `12 B + 4 B` metadata slot budget). Decoupling authorship from stream identity keeps per-key overhead at `12 B` while removing the 1,024-shard ID limit across unbounded autoscaling. |
| **0-RAM `AA_TIE_RANK_*` total order vs evictable tie-cache** | An evictable per-key tie cache can lose tie-break entries during long partitions and violate 3-region associativity. A pure comparison over `(hlc, region_id, kind_rank, payload_tie_key)` guarantees identical convergence across all arrival orders with zero extra per-key RAM. |
| **Offset-gated `aaComputeOriginStableHorizon()` incl. local `self`** | Checking only peer scalar acks lets a split-socket ack arriving ahead of a delayed data frame purge live tombstones and resurrect deleted keys. Including local `aa_v_repl` and comparing peer ack offsets against the contiguous received prefix prevents premature GC while keeping idle shards live. |
| **C11 CAS loop in `aaTombstoneDestructor()`** | Lazy-free teardown can run on BIO threads concurrently with main-thread tombstone allocations. A relaxed compare-exchange loop prevents unsigned underflow on `aa_tombstone_mem` without adding mutex contention. |
| **Valid losing `AAFRAME`s routed via `relay_and_aof:` (`lost_frame = 1`)** | Skipping relay/backlog/AOF for a losing canonical frame leaves a permanent offset gap on downstream relays, local HA replicas, and AOF restarts, stalling Vector GC. Routing through `relay_and_aof:` with `lost_frame = 1` preserves stream continuity with zero DB mutation and no bogus `SPLIT_RECONCILED` emission. |
| **`PN_STATE_VERSION 3`: `base_val` vs `archived_base` + transient `folded[]` + `max_writer_hlc`** | Keeping folded retired writers separate from the initial string `base_val` and retaining transient `66 B` `folded[]` markers until `global_floor_hlc > folded_at_hlc` prevents concurrent-fold lost counts and late-delta double counts while avoiding scalar-horizon drops. Carrying `max_writer_hlc` in `PN_DELTA_OP_ARCHIVE (7)` blocks pre-reset writes from resurrecting a reset counter. |
| **`REPLICA_CAPA_AA` gate on `RDB_VERSION_AA` (`82`)** | Vanilla Valkey `9.2.0` reports version `0x090200` and understands only RDB `81`. Gating RDB `82` on an explicit `REPLCONF capa aa` capability protects vanilla HA replicas attached to an AA primary. |
| **Per-slice `HASHTABLE_ITER_SAFE` + deferred rewind in `rdbClearStepAA()`** | Holding a hashtable iterator across `ae` event-loop ticks risks iterator invalidation under concurrent client writes. Opening a fresh safe iterator per slice and rewinding `fp` only after clear completes keeps filtered-slot clears cooperative and crash-safe. |
| **`RDBFLAGS_REPLICATION && !iAmPrimary()` gate in `aaRdbLoadOriginLineage()`** | Startup `loadDataFromDisk()` runs before `aaLineageConfLoadAndReconcile()`; unconditionally adopting an RDB's `shard_uuid` on startup would materialize a fresh `aa-lineage.conf` and bypass the missing-file safety refusal. Restricting adoption to live replication on standbys preserves fail-closed startup and automatic HA inheritance. |
| **`fstat` `pre_size` truncate + `restore_globals = trunc_ok` in `aof.c`** | On `persistAofManifest()` failure after appending `0x07` to a live incremental AOF file, truncating to the exact `valkey_fstat` `pre_size` and restoring globals whenever `truncate()` succeeds keeps in-memory offsets and running checksums aligned with the page cache (logging any post-truncate `fsync()` error separately). |
| **`TAIL-FENCE <token> <max_hlc>` + fail-closed migration abort** | Advancing the target shard's HLC strictly past the source slot's `max_hlc` ensures post-migration writes order after exported keys within the same `region_id`. Aborting before cutover on skew or borrow-budget failure prevents unsafe clock jumps or out-of-order writes. |

## Phased Upstreaming Roadmap (`PR 0 + 6 PRs`: `PR 1`–`PR 6`)

### Diagram 8: `PR 0 + 6 PRs` Upstream Decomposition Plan

```mermaid
flowchart LR
    P0["PR 0: Upstream Prereqs<br/>#6063 · #4604 · #5957 · iAmPrimary()"]
    P1["PR 1 (~450 LOC)<br/>dbEntry meta + client->aa"]
    P2["PR 2 (Docs + TLA+)<br/>RFC · TLC · P99 benches"]
    P3["PR 3 (~700 LOC)<br/>RDB 81/TLV · #HDR:v1 · reload rot"]
    P4["PR 4a/4b (~2.5K LOC)<br/>Split aa_*.c + src/unit/"]
    P5["PR 5 (~500 LOC + mod)<br/>ABI v3 · OP_ARCHIVE · RGA check"]
    P6["PR 6 (~600 LOC)<br/>cluster.c/Raft · sym->asym · TAIL-FENCE"]
    P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6
```

*Scope reconciliation:* The `PR 1`–`PR 6` core targets sum to roughly `~4.75K` LOC. The consolidated prototype branch carries a substantially larger `src/` footprint because it also includes branch-only legacy compatibility, debug/simulation configs, consolidated monolith glue (targeted for the `PR 4` split), and inline persistence/replication scaffolding.

## Verification and Honest Open Gaps

| Gate | Status |
| :--- | :--- |
| Standard build (`BUILD_TLS=yes`: `valkey-server`, `valkey-cli`, `valkey-check-rdb`, `valkey-check-aof`, `valkey_aa_crdt.so`) | **PASS** (`0` `__asan_init` symbols in `valkey-server` and `valkey_aa_crdt.so`; `crdt_unit_test` on disk, `3,865,624 B`) |
| Server ASan + UBSan + LSan (`MALLOC=libc BUILD_TLS=yes OPTIMIZATION=-O1`, `detect_leaks=1:halt_on_error=1`, `__asan_init` in `valkey-server`, `valkey_aa_crdt.so`, and `crdt_unit_test`) | **PASS** (`crdt_unit_test` `7/7` suites PASS incl. `purged_max_folded_at_hlc` prefix-order & 1,000-cycle `archived_base` compaction; `tests/aa/run_aa_tests.py` `53/54` in `135.02s`, `0` sanitizer reports, `0` leaks, `0` stray `valkey-server` — sole pre-fix failure was the `mixed-type-set-crdt-convergence` test fixture seeding raw `AA_OP_CRDT_DELTA` instead of `AA_OP_CRDT_STATE`, fixed and passing `54/54` in standard E2E with zero C/module changes; ASan Zero-Freeze `1.62s`, `327` slices, `load_keys=22,021`, `max_slice_us=2397`, sender `p99=2.31 ms max=6.74 ms` · receiver `p99=3.28 ms max=32.72 ms`; ASan big-key receiver `p50=0.54 ms p99=469.61 ms max=926.46 ms`) |
| E2E (`tests/aa/run_aa_tests.py`: Zero-Freeze `FULLSYNC_AA`, UUID lifecycle, HA UUID inheritance, multi-shard same-region convergence, `AA STREAM RETIRE` GC, 3-region same-region ACI tie-break, live CRDT `OP_ARCHIVE` compaction, `MIGRATESLOTS` `TAIL-FENCE <max_hlc>`, split-socket vector GC, mixed-type `SET`/CRDT convergence, `SPLIT_RECONCILED` PN no-double-count, DB `0..15` AOF rewrite, `REPLCONF capa aa`, inbound TLS reject, `valkey-check-rdb`) | **PASS** (`54/54 passed, 0 failed` in `78.25s`, `0` stray `valkey-server`) |
| Vanilla Valkey Tcl regression (`aa-enabled no`: `./runtest --clients 1 --single integration/aof-integrity`) | **PASS** (`54 passed, 0 failed` in `42s`) |
| Zero-Freeze `FULLSYNC_AA` concurrency latency *(single-host loopback, not cross-region WAN; `22,000` initial + `200` mid-Phase-B writes + conflicting `SET`/`DEL` + `CLUSTER FLUSHSLOT 777`, `budget=2000us`, `max-keys=256`, `0.26s`, `96` slices, `22,020` loaded keys, `max_slice_us=1948` / `1.95 ms`)* | Sender: `n=113, p50=0.19 ms, p95=0.28 ms, p99=1.20 ms, max=1.66 ms` · Receiver: `n=111, p50=0.19 ms, p95=0.53 ms, p99=1.07 ms, max=3.59 ms` |
| Single-object big-key floor *(`10 MiB` string + `50,000`-field CRDT Hash during incremental `FULLSYNC_AA`)* | Receiver: `n=22, p50=0.22 ms, p99=59.50 ms, max=73.45 ms` |
| P99 local write/read & P99 3-region WAN visibility (`#512` c87); RAM/key off vs on | **TBD — multi-region benchmark pending** |
| TLA+ TLC model (`#5416` bar) | Planned for `PR 2` |

**Open Gaps (Out of Scope / Future Work):**
- **Testing & CI:** `src/unit/` C++ unit tests, Valkey Tcl integration tests, and `.github/workflows/ci.yml` wiring.
- **Module ABI & RGA:** Multi-module `aa_hooks` dispatch, header declarations for `ValkeyModule_RegisterAACRDTType`/`ValkeyModule_GetKeyAAMeta`, RGA List ABI validation (`PR 5`), and reachable `OnUnload` lifecycle testing.
- **Core Decomposition:** Splitting `src/aa.c` (`PR 4`) and refactoring `valkeyServer` AA fields into `aaServerState *aa` (`PR 1`).
- **Formal Verification & Benchmarks:** TLA+ TLC model checking and multi-region WAN P99/RAM benchmarks (`PR 2`).
- **Non-Blocking / Persistence Floors:** `aaPurgeSupersededInSlots()` slicing, forked quarantine `rdbSave()` dump, `bioDrainWorker()` removal on `0x07` lineage writes, and single-object `rdbLoadObject()` atomicity floor during incremental `FULLSYNC_AA`.
- **Security & HA Parity:** Authorized peer certificate CN/SAN/fingerprint matching plus dedicated `ccruser`/`ccrauth` credentials ([PR #5975]), and advertising `capa aa` inside `dualChannelReplHandleHandshake()`.
- **Forkless, Cluster & Ecosystem:** `VALKEYMODULE_OPTIONS_HANDLE_FORKLESS` stays omitted until forkless snapshot iteration over `db->tombstones`/`db->ttl_meta` and [PR #6063] land; Raft `cluster-v2` hooks (`PR 6`); `valkey_aa_crdt` active defrag callbacks; `valkey-search` remote index hooks; `25%` early-warning silence log ahead of ejection; `aaPeerOriginAck` per-entry `(epoch, replid)` storage; lightweight post-GC retired-UUID tombstone guard; `v->offset` reset on future-epoch stream restart; removal of branch-only `aa-allow-v1-compat`, legacy `238`/`239`, deprecated `aa-origin-id`, and debug simulation configs in `PR 3`.

## Appendix A: Wire & Persistence Summary

Authoritative definitions live in `src/aa_contract.h`, `src/valkeymodule.h`, `modules/valkey_aa_crdt/crdt_pncounter.h`, and `src/config.c`.
- **`AAFRAME` v3 (`96 B` packed LE header):** `ver=3`, `op_type` (`0x01`–`0x07`), `region_id` (`1..65534`), `dbid`, `flags`/`crdt_type_id`, `hlc`, `seen_mask`, `failover_epoch`, exclusive `origin_offset`, 16-byte `shard_uuid`, 40-byte `origin_replid`; optional `prev_hlc`, `val_hlc`, and wire-only `shard_uuid[16]` `hop_trail` (max `64` entries = `1,024 B`; `LOCAL_HA_REPL`/`HAS_HOP_TRAIL` excluded from canonical offsets). v1 (`24 B`) and v2 (`80 B`) headers are reject-only under v3.
- **RDB Opcodes (`<= 241`):** `235` slot-scoped flush epoch, `236` lineage preamble v2 (`132 B` hdr, `64 B` hist, `46 B` peer w/ `retired_hlc`, `82 B` vrepl), `237` TTL metadata, `240` tombstone, `241` key metadata (`ver=1`); legacy `238` decode-only here, `239` suppressed on write when `aa-proto-version >= 2` and skipped on read when `aa-proto-version == 3`.
- **CRDT `PN_STATE_VERSION 3` & `OP_ARCHIVE`:** `12 B` header + optional `26 B` `base_val` + optional `34 B` `HAS_ARCHIVED` (`16 B` `archived_base` + `8 B` `archived_max_writer_hlc` + `2 B` `archived_max_writer_region` + `8 B` `purged_max_folded_at_hlc`) + `2 B` `num_slots` + `slots[]` (`66 B` LE each, max `4,096`) + optional (`2 B` `num_folded` + transient `folded[]`, `66 B` LE each, max `4,096`); `PN_DELTA_OP_ARCHIVE` (`7`) is `78 B` packed LE (including trailing `uint8_t is_float`).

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

# Active-Active Multi-Region Replication and CRDTs

- **Status:** Work in Progress (`major-decision-pending`, Valkey 10.0 discussion)
- **Links:** [#512] · [pes#32] · [PR #5975] · [D#4933]
- **Scope:** `src/` replication/persistence/cluster hooks, `modules/valkey_aa_crdt/`, `tests/aa/`
- **Style:** Architectural design doc per [`design-docs/README.md`](README.md) (byte layouts live in `src/aa_contract.h` and `src/valkeymodule.h`).

> **Open Questions:** (1) Unifying transport/auth/command naming with [PR #5975]; (2) coordinating a single per-key metadata RDB opcode with [PR #4744]; (3) validating **RGA List** hooks (`#512` `R5a`); (4) adding bus-agnostic Raft Cluster v2 hooks ([PR #3543]/[PR #5469]); (5) publishing P99 benchmarks and TLC models (`#512` c87, [#5416]).

## Overview

Opt-in **Active-Active multi-region replication** for Valkey lets two or more regions accept local reads and writes concurrently without wide-area round trips, then converge deterministically after reordering, partitions, and local HA failovers.

Conflict-free types (**PN-Counters**, **Add-Wins OR-Sets**, **Field-LWW Hashes**) live in a loadable module behind `ValkeyModuleAACRDTMethodsV2`. Core adds a Hybrid Logical Clock (HLC), embedded write metadata (`aaKeyMeta`), out-of-band delete tombstones (`db->tombstones`) and TTL provenance (`db->ttl_meta`), lineage-aware pull replication, zero-freeze `FULLSYNC_AA`, and a per-origin causal stability vector for GC. Branch diff: `+11,644 / -618` lines across `35` `src/` files (`src/aa.c`: `5,767` lines, split in `PR 4`), plus module and tests.

## AA Concepts Glossary

| Term | Meaning |
| :--- | :--- |
| **`origin_id`** | Stable logical shard ID (`1..65534`), unique across regions, unchanged on failover. |
| **`origin_replid` / `server.replid`** | Writer's 40-hex run ID; synced with `server.replid` on primaries, preserved on standbys. |
| **`failover_epoch`** | Monotonic 64-bit generation persisted in `aa-lineage.conf`, RDB, and AOF. |
| **`hop_slot` / `hop_trail`** | Loop-prevention bit (`0..63`) in `seen_mask`; `-1` maps to `255` (wire-only `hop_trail`). |
| **`sync-gen`** | `FULLSYNC_AA` token; ejected peers stay fenced until load completes and `aa-ack` echoes it. |
| **`v_repl` / `v_repl2`** | Per-origin offset maps; `v_repl2` adds `(replid, epoch, durable_offset)` for `#HDR:v1`. |
| **`aa-lineage.conf` / `nodes.conf`** | `nodes.conf` stays untouched; `aa-lineage.conf` is a CRC64 sidecar for AA lineage/fences. |
| **`SPLIT_RECONCILED`** | Flag on re-broadcast winning orphans under active run ID/epoch (keeps `v_repl[self]` clean). |
| **`RDBFLAGS_AA_MERGE`** | Merges snapshot entries commutatively into a live DB without wiping it. |
| **`CCR` vs `AA`** | CCR ([#3066]/[PR #5975]): active-passive. AA ([#512]): multi-primary. |
| **`forkless` / `bgIteration`** | In-process snapshot iterator (`src/bgiteration.c`) sharing `robj` meta slots. |
| **`HFE`** | Core Hash Field Expiration ([#640]), separate from CRDT Hash `expire_at_ms`. |

## Motivation, Scope, and Non-Goals

Single-primary replication breaks under concurrent multi-region writes: arrival-order divergence, destructive full syncs, deleted-key resurrection, failover forks, relay loops, and whole-key overwrites.

**[#512] c87 (3-region cache):**
- *Eval vs pilot (April 2027):* Eval prototype today; upstream targets standalone LWW first, CRDT module second, Cluster/Raft third.
- *Concurrent hash fields:* `aa_fhash1` (per-field LWW + embedded PN-Counters).
- *Long-partition catch-up:* Rolling backlogs for short blips; zero-freeze `FULLSYNC_AA` + quorum check + `sync-gen` unfence after ejection.
- *P99 local write & 3-region visibility:* **TBD — benchmark pending**.

**Goals:** Local writes without WAN waits; strong eventual convergence; incremental resume across 8 clean failovers; bounded memory; default-off parity when `aa-enabled no`.

**Non-Goals (PA/EL):** (1) No cross-region linearizability or global locks (`SET NX`/arbitrary scripts fail closed unless opted in); (2) no eviction tombstones (authoritative AA needs `noeviction`, vs [PR #5975]'s `import-mode`); (3) `PERSIST` inline revival capped at `10240` B; (4) no cross-key atomic multi-region txns; (5) one-way persistence boundary once `aa-enabled yes` writes RDB `82`.

## Architecture and Core Replication Reuse

### Diagram 1: Multi-Region and Local HA Topology

```mermaid
flowchart TB
    subgraph RegA["Region A (origin_id=1)"]
        A_P["Primary A (valkey_aa_crdt.so)"]
        A_R["Local HA Replica A"]
        A_D[("db->keys + aaKeyMeta Slot 0<br/>db->tombstones | db->ttl_meta")]
        A_P --- A_D
        A_P -->|"LOCAL_HA_REPL AAFRAME"| A_R
    end
    subgraph RegB["Region B (origin_id=2)"]
        B_P["Primary B (valkey_aa_crdt.so)"]
        B_R["Local HA Replica B"]
        B_D[("db->keys + aaKeyMeta Slot 0<br/>db->tombstones | db->ttl_meta")]
        B_P --- B_D
        B_P -->|"LOCAL_HA_REPL AAFRAME"| B_R
    end
    subgraph RegC["Region C (origin_id=3)"]
        C_P["Primary C (valkey_aa_crdt.so)"]
        C_R["Local HA Replica C"]
        C_D[("db->keys + aaKeyMeta Slot 0<br/>db->tombstones | db->ttl_meta")]
        C_P --- C_D
        C_P -->|"LOCAL_HA_REPL AAFRAME"| C_R
    end
    A_P <-->|"Pull AAFRAME + aa-ack, TLS pre-AUTH"| B_P
    B_P <-->|"Pull AAFRAME + aa-ack, TLS pre-AUTH"| C_P
    A_P <-->|"Pull AAFRAME + aa-ack, TLS pre-AUTH"| C_P
```

Cross-region links are **pull-based** (receiver backpressure, overlap-only slots); Cluster Bus gossip stays intra-region.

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
        I1["aaPeerLink: N concurrent pulls<br/>while writable primary"]
        I2["aaOriginBacklog + v_repl<br/>(id, replid, epoch, offset)"]
        I3["aaFullSyncSender +<br/>aaIncrRdbLoadState (AA_MERGE)"]
        I4["aaGcHorizon vector GC +<br/>ejection FSM"]
        I5["PR #5447-safe REPLCONF aa-*<br/>+ post-handshake icr_peer"]
    end
    I3 --> R1
    I3 --> R3
    I3 --> R4
    I1 --> R2
    I1 --> R5
    I2 --> R6
    I5 --> R5
```

Global `server.rdb_pipe_conns` allows only one active child and collides with HA `BGSAVE`, so AA reuses the `fork()`+pipe+parent-TLS pattern (`sendBulkToReplica`) on its own `server.aa_fullsync_senders` list (`aa-max-concurrent-fullsyncs = 2`). `iAmPrimary()` replaces all four primary-role checks in `src/aa.c` (plus `src/module.c` and `src/replication.c` AA sites). Multi-peer pulls, per-origin backlogs, non-destructive merge loading, and `PR #5447`-safe control frames stay isolated in AA.

## Causal Identity, Lineage, and Failover Recovery

Four orthogonal identities prevent offset aliasing and 64-region bitmask collisions: `origin_id` (`1..65534`), `origin_replid` (40 hex, rotated on promotion), `failover_epoch` (64-bit monotonic, persisted pre-write), and `hop_slot` (`0..63`, or `255` with wire-only `hop_trail` up to 128 hops).

Events carry a 64-bit **HLC** (48-bit Unix ms + 16-bit logical counter), ordered by `(hlc, origin_id)`. Local writes exceeding 65,536/ms or NTP step-backs borrow up to `aa-max-hlc-borrow-ms` (`500` ms) before failing closed with `-TRYAGAIN`. Incoming HLCs are checked **post-carry** against `now_ms + aa-max-clock-skew-ms` (`5000` ms); rejections send `REPLCONF aa-skew`, discard pipelined bytes, keep the cursor intact, and reconnect with jittered backoff (`500 ms`–`30 s`). Local HA standbys receive the same `AAFRAME` stream (`LOCAL_HA_REPL`) and retain an **8-generation failover history ring** for `+CONTINUE_AA` resumes.

### Diagram 3: 4-Identity Lineage, Failover, and Self-Orphan `SPLIT_RECONCILED`

```mermaid
sequenceDiagram
    participant OldP as Old Primary A (orig=1, r1, ep=1)
    participant Sby as Standby A -> Primary (orig=1)
    participant PeerB as Region B (orig=2)

    OldP->>PeerB: AAFRAME k=v1 (r1, ep=1, end_off=1050)
    Note over OldP,Sby: OldP crashes before Sby sees 1050 (cutover=1000)
    Sby->>Sby: Archive (r1,ep=1,0..1000) · rotate r2 · persist ep=2
    PeerB->>Sby: PSYNC_AA orig=2 (orig=1: r1, ep=1, off=1050 > 1000)
    Sby-->>PeerB: +FULLRESYNC_AA (r2, ep=2) FORK + reverse pull
    PeerB->>Sby: Orphan AAFRAME k=v1 (orig=1, r1, ep=1, off=1050)
    Note over Sby: Self-orphan isolated (never poison v_repl[self] or backlog)
    Sby->>Sby: Merge k=v1 (HLC/CRDT win)
    Sby->>PeerB: Re-broadcast (r2, ep=2, new off, SPLIT_RECONCILED=1)
    Note over PeerB: aaAdvanceVReplEx: hdr.origin_offset == v.offset + canon_len
    OldP->>Sby: Revived OldP sends ep=1 or sees ep=2
    Sby-->>OldP: -AAFENCED_ZOMBIE 1 2
    Note over OldP: aa_zombie_write_fenced=1 · reject writes, EXEC, EVAL, FCALL
```

- **`aaAdvanceVReplEx`:** Updates `origin_replid` only when `epoch > v->epoch` (or empty init); advances `v->offset` only on exact contiguous end-offset (`hdr.origin_offset == v->offset + canon_len`).
- **Self-orphan isolation:** Winning foreign-replid orphans (`origin_id == self`) re-broadcast as fresh `self` frames with `AA_FLAG_SPLIT_RECONCILED` (recursion-guarded).
- **`aa-lineage.conf` & fencing:** Temp file + `fsync` + rename + dir `fsync` + CRC64. `zombie_fenced` is restored verbatim when `1` (`0` only on older files lacking the key; missing/corrupt files fail closed). `INFO` exposes `aa_zombie_write_fenced` (replacing `aa_sim_fenced` in `INFO`; `aa_lineage.c` still parses legacy `sim_fenced`, `config.c` retains the hidden `aa-sim-fenced` alias).
- **Non-sync reloads ([#5416]):** `DEBUG RELOAD`, `DEBUG LOADAOF`, and `ValkeyModule_RdbLoad` call `aaOnNonSyncReloadLineageRotate()`.

## Non-Blocking Zero-Freeze `FULLSYNC_AA`

Replaces synchronous single-`sds` snapshots with a forked temp-file sender and cooperative time-sliced receiver, keeping `$len\r\nbytes` framing and parent-thread TLS.

### Diagram 4: Async Forked Sender + Time-Sliced Incremental RDB Merge-Loader

```mermaid
sequenceDiagram
    participant C as Local Clients
    participant S as Sender Main (ae)
    participant Ch as Forked RDB Child
    participant R as Receiver Main (ae)

    R->>S: FULLSYNC_AA orig replid epoch [SLOTS rle]
    Note over S: Enforce active < 2 · snapshot fork-time vector + sync_gen
    S->>Ch: pipe(O_NONBLOCK|O_CLOEXEC) + fork()
    Note over Ch: Close child_info_pipe[0..1], peer & other sender FDs<br/>Write temp-aa-send-* (RDB 82, RDBFLAGS_AA_SENDER) -> 9B status -> exit
    C->>S: Concurrent R/W (no main-thread freeze)
    Ch-->>S: Status (ok, rdb_size)
    Note over S: checkChildrenDone() else-branch reaps PID once
    S->>R: +FULLRESYNC_AA ... SYNCGEN gen / $rdb_size
    loop AE_WRITABLE 16 KiB chunks
        S->>R: Stream via parent TLS connWrite
    end
    S->>S: Unlink tmp, attach aa_outbound_peers, replay fork vector, count--

    Note over R: Phase A: O_CLOEXEC tmp in server.dir, cap 4 GiB, full write, backoff
    Note over R: Phase B: pause socket reads · serialize via WAIT_LOAD_SLOT
    R->>R: Slice 0: header <=82, 235/236 · filtered: lazyfree filter_slots<br/>full destructive: emptyData(-1) BEFORE FUNCTION2/235/236
    loop 1 ms ae timer: <=2000us OR <=256 keys
        R->>R: rdbLoadSingleEntryAA() via shared rdbLoadOneItem()<br/>rioGenericUpdateChecksum + RDBFLAGS_AA_MERGE
        C->>R: Local R/W execute between slices
    end
    R->>R: EOF: capture expected cksum, clear update_cksum, verify CRC64<br/>unlink tmp, resume reads + trailing AAFRAMEs
    R->>S: REPLCONF aa-ack ... sync-gen gen (unfence on match)
```

- **Concurrent writes / `DEL` / `FLUSHSLOT`:** `aaMergeRdbEntry()` merges commutatively; newer tombstones (`db->tombstones`) or flush epochs suppress older snapshot entries. Filtered destructive rejoins clear/fence only `filter_slots`.
- **Disconnect / shutdown / corrupt EOF:** `aaPeerLinkResetConn()` and `aaFreeServerState()` cancel loaders, `SIGTERM`(+`SIGKILL`)+`waitpid` senders, unlink temp files, delete timers, and free AA state (`detect_leaks=1` clean). Extra snapshots queue in `AA_PEER_STATE_WAIT_LOAD_SLOT`. Uses `rioGenericUpdateChecksum` directly (no re-entrant `rdbLoadProgressCallback`).

## Per-Origin Causal Stability Vector GC and Ejection

Scalar `min(peer.last_acked_hlc)` fails in 3+ regions: Region B acknowledging A's `200` masks a delayed `100` write from C, letting GC purge A's `150` tombstone and resurrect the key.

### Diagram 5: 3-Region Vector GC Horizon Anti-Resurrection Proof

```mermaid
flowchart TB
    S["A deletes k at (150, orig=A)<br/>C's write (100, orig=C) still in flight<br/>B acked: A=200, C=50 · C acked: A=200, C=100"]
    S --> Bad["BROKEN scalar min(last_acked_hlc) = 200<br/>150 <= 200 -> PURGE -> C's (100) RESURRECTS k"]
    S --> Good["Vector Horizon (ValkeyModuleAAGcHorizon)<br/>aa-ack: orig=off@hlc (strictly p->acked_origins)<br/>horizon(A)=200 · horizon(C)=50 (0 if missing)<br/>global_floor = min(horizon(o)) = 50"]
    Good --> Check["Purge iff global_floor > 0 AND<br/>delete_hlc <= min(horizon(t.orig), global_floor)<br/>150 <= 50 -> FALSE (tombstone retained)"]
```

- **Idle-origin liveness:** `aaSendPeriodicAcks()` always emits `<self_orig>=<self_off>@<self_safe_hlc>` advancing monotonically with local HLC (fsync-gated when applicable), preventing a quiet healthy origin from pinning `global_floor` at `0`.
- **Fail-closed lookup:** `aaComputeOriginStableHorizon()` reads strictly from `p->acked_origins` (never scalar `p->last_acked_hlc`), returning `0` for `origin_id == 0` or any missing `(active peer, known origin)`.
- **Ejection & backpressure:** Self-fences for quorum loss at `50%` of `aa-peer-eject-timeout-ms` (`1 h`, when `aa-self-fence-on-quorum-loss` is enabled) and ejects silent peers at `100%` (an earlier `25%` warning log is not yet emitted). Emergency eviction at `aa-max-tombstone-bytes` (`256 MiB`) drops at most one peer per cycle after `5 s` cooldown and `10 s` silence. Destructive rejoin checks majority quorum / highest floor, supports optional quarantine RDB dump, and unfences only after load + matching `sync-gen`. `merge-post-gc` fails closed with PN-Counter loaded. Under `appendfsync always`, `aaHoldBatch` (`64 MiB`) gates `durable_offset` in commit callbacks; inbound *data* reads pause while outbound *control* sockets (`aa-ack`/`aa-skew`/`aa-moved`) stay readable. `aa-sim-fsync-hold` is **test/debug-only**.

## CRDT Module ABI v2 and Built-In Types

Write metadata (`aaKeyMeta`, `12 B`) lives in `robj` Slot `0` (atomic lifecycle); key-level tombstones (`db->tombstones`) and TTL provenance (`db->ttl_meta`) intentionally live in **separate per-DB `kvstore`s** so eviction sampling on `db->keys` stays clean.

### Diagram 6: Single-Source `ValkeyModuleAACRDTMethodsV2` and Phase 2 RGA Path

```mermaid
flowchart TB
    subgraph Core["src/valkeymodule.h (single source of truth)"]
        ABI["ValkeyModuleAACRDTMethodsV2<br/>intercept_cmd · merge_delta · merge_state<br/>gc_tombstones(val, const ValkeyModuleAAGcHorizon *)<br/>slot_export_meta · on_tombstone_reset · encode_state"]
        LIFE["Collision reject · OnUnload cleanup<br/>AutoMemory-safe incrRefCount pre-free<br/>AA_GetKeyAAMetaDb (DB 1..15) · HANDLE_FORKLESS"]
    end
    subgraph Mod["valkey_aa_crdt.so"]
        PN["PN-Counter (aa_pncnt1)<br/>(origin,epoch,replid_tag) · 128-bit codecs"]
        OR["OR-Set (aa_orset1)<br/>dotted adds + del_origin · vector GC"]
        FH["Field-LWW Hash (aa_fhash1)<br/>per-field LWW + PN · atomic rollback<br/>val_hlc==0 decode guard"]
        REP["AACRDT.REPLAY<br/>write deny-oom admin deny-script"]
    end
    RGA["Phase 2 RGA List (#512 R5a)<br/>Verify positional IDs, range/trim & LINSERT/LSET"]
    ABI --> PN
    ABI --> OR
    ABI --> FH
    LIFE --> Mod
    ABI -. Phase 2 PR 5 .-> RGA
```

Duplicate `ValkeyModuleAACRDTMethodsV2` was deleted from `src/aa_contract.h`. Registration rejects colliding `crdt_type_id`; `ValkeyModule_UnregisterAACRDTType` cleans up on unload (refusing while live keys exist). Returned `delta_frame`/`state_str` objects call `incrRefCount()` before `moduleFreeContext()` (fixing the [PR #4744] `AutoMemory` hazard). `crdtCommonAofRewrite()` passes active DB ID via `AA_GetKeyAAMetaDb` (covering DBs `1..15`). `HINCRBYFLOAT`/`HINCRBY` roll back `HF_PN` state and `active_count` on error; `aaHashDecodeState()` rejects `val_hlc == 0` and fixes tombstoned `HF_PN` double-counts.

## Persistence, Cluster Slot Migration, and Security

- **RDB `81`/`82` & forkless guard:** `rdbEmitVersion()` emits **`81`** when off, **`82`** when on (loader accepts `<= 82`). Read-only compat for legacy `238`/`239` remains in this branch and is dropped in upstream `PR 3`. Because `bgIterator` walks `db->keys` only (missing `db->tombstones`/`db->ttl_meta`) and base lacks [PR #6063] (`bgIteration_expediteEntryBeforeModify` absent on `d88da811d`), `resolveBgsaveType()` forces forked `BGSAVE` under `aa-enabled yes` (module sets `VALKEYMODULE_OPTIONS_HANDLE_FORKLESS` ready for [PR #6063]).
- **AOF & bounds:** `aof-use-rdb-preamble yes` is mandatory with AA+AOF. Inline `0x07` lineage writes drain pending BIO flushes first, chain checksums on new incr files from the base AOF's `last_checksum` when `has_checksum` is set (falling back to `0` only when absent), open new/incr AOF files with `O_APPEND` so `writev()` never overwrites appended `0x07` records, and sync offsets. `valkey-check-rdb` enforces bounds (`AA_MAX_RDB_VECTOR_ENTRIES = 65536`, `CLUSTER_SLOTS`, `AA_MAX_KEY_META_LEN = 4096`, `ver == 1 && mlen >= 12` on `241`) and LE decoding. `objectSetExpireWithDb()` asserts `o != NULL` (`serverAssert(o != NULL)`).
- **Cluster & `FLUSHSLOT`:** `CLUSTER FLUSHSLOT` emits flush metadata even when `server.dirty == prev_dirty` and calls `forklessSaveCancel()` before detach ([PR #4191]). When `has_slot_filter == 1`, RDB `236` preserves peer/origin registration and `replid`/`epoch` metadata without advancing `v_repl[origin]` offsets past unseen non-filtered slots.

### Diagram 7: In-Band `SYNCSLOTS TAIL-FENCE` During Live `CLUSTER MIGRATESLOTS`

```mermaid
sequenceDiagram
    participant Src as Source Shard
    participant Tgt as Target Shard

    Src->>Tgt: AAFRAME keys, tombstones, inline PXAT (SYNCSLOTS stream)
    Note over Src: token = ++server.aa_slot_fence_seq (nonzero)
    Src->>Tgt: CLUSTER SYNCSLOTS TAIL-FENCE token (pushing flag)
    Src->>Tgt: CLUSTER SYNCSLOTS PAUSED
    Note over Tgt: aa_last_tail_fence_seen = token (ignores aa_v_repl)
    Tgt->>Src: CLUSTER SYNCSLOTS REQUEST-FAILOVER token
    alt token == 0 or != job->aa_tail_fence_token
        Src-->>Tgt: -TRYAGAIN AA slot export tail not yet confirmed
    else exact match
        Src-->>Tgt: FAILOVER-GRANTED (aa_tail_confirmed = 1)
    end
```

- **Security:** `REPLCONF aa-*` requires `aa_enabled == 1`; pre-sync options are rejected post-handshake ([PR #5447]); `aa-ack`/`aa-skew`/`aa-moved` require `icr_peer == 1`, exact even arity, and reject unknown trailing `aa-ack` keys. Only `PSYNC_AA`/`FULLSYNC_AA` (post-`iAmPrimary()`/ACL/fence) sets `icr_peer = 1`. Outbound links require `tls-replication yes` and verify TLS + peer cert inside `aaPeerSyncHandler()` before `AUTH` ([PR #5975]); `aa-allow-insecure-plaintext` (default `no`) is a non-production opt-in that permits plaintext to any host (no loopback restriction). `AACRDT.REPLAY` requires `write deny-oom admin deny-script` (maps to `noscript` in `COMMAND INFO`) plus replicated/AOF/admin context.
- **`io-threads`, defrag, ecosystem modules:** AA mutations/merges/GC stay main-thread-only. Active defrag callbacks for CRDT types/`tombstones`/`ttl_meta` and secondary-index updates for `valkey-search` remain open gaps; non-CRDT modules (`valkey-json`, `valkey-bloom`) fail closed unless `aa-lww-fallback-on-collections` is enabled.

## Vanilla Valkey 9.x Upgrade, Downgrade, and Default-Off Parity

| Property | `aa-enabled no` (Default) | `aa-enabled yes` |
| :--- | :--- | :--- |
| **RDB version** | `81` (vanilla 9.x readable) | `82` (`replicaRdbVersion()` sends `82` to `CAPA EOF` HA replicas with `replica_version >= 0x090200`) |
| **Per-client overhead** | `client->aa == NULL` (`2,168 B` struct kept off idle clients; `~207 MiB` / 100K, net `~206 MiB` after 8 B ptr) | Allocated lazily for AA peers |
| **`REPLCONF aa-*`** | Rejected | `PR #5447` + post-handshake `icr_peer` |
| **`nodes.conf` / pause** | Untouched; `!isImportSlotMigrationJob` restored | Untouched (`aa-lineage.conf` sidecar) |

Upgrade from vanilla 9.x by taking an RDB `81` snapshot, upgrading binaries (stays `81` while off), then restarting with `aa-enabled yes` + `valkey_aa_crdt.so`. Downgrading works directly while off; once RDB `82` / `235`–`241` is written, rollback requires restoring the RDB `81` snapshot. Mixed-version HA replicas require `REPLCONF VERSION` gating ([PR #5975]/[#3864]). Temporary `aa-allow-v1-compat` / `238`/`239` decode compat stays in this branch only and is omitted upstream.

## Upstream Valkey 10.0 Alignment and Alternatives

| Thread | Upstream Direction | Status / Action |
| :--- | :--- | :--- |
| [#512] | `R1`–`R7`, Valkey 10.0, RGA lists, c87 P99 | Aligned core; RGA check (`PR 5`), standalone-first, P99 TBD. |
| [pes#32] | Out-of-band tombstones, lazy `RESTORE`, c5 reset | Uses `db->tombstones` + `prev_hlc`/`AA_FETCH_MISSING`; keeps `SPLIT_RECONCILED`. |
| [#3066] / [PR #5975] | CCR active-passive, TLS pre-`AUTH`, `nodes.conf` `vars` | Adopted TLS-before-`AUTH` & `nodes.conf` parity; command unification open. |
| [#3995] / [PR #4744] | Per-key metadata API + RDB opcode | `AutoMemory` fixed; `PR 3` coordinates single TLV opcode. |
| [PR #4080] / [#3494] | Opaque `robj` / `dbEntry` split | `client->aa` done; `PR 1` keeps `aaKeyMeta` on `dbEntry`. |
| [#5997] / [PR #4762] | `dbSetValue()` metadata drop | Already calls `objectCopyMetadata(new, old)` in `src/db.c`. |
| [PR #5447] | Post-SYNC `REPLCONF` lockdown | Exact arity, `aa_enabled`, `icr_peer`, unknown-key reject. |
| [PR #5800] / [PR #6046] | `#HDR:v1`, unified AOF, `iAmPrimary()` | `iAmPrimary()` at AA sites (`src/aa.c` ×4, `src/module.c`, `src/replication.c`); BIO drained pre-`0x07`; align `#HDR:v1` in `PR 3`. |
| [PR #3543] / [PR #5469] | Raft Cluster Bus v2 | Hooks in `cluster_legacy.c`; `PR 6` abstracts `cluster.c` + boot guard. |
| [PR #4191] | `FLUSHSLOT` ASM + `forklessSaveCancel` | Drops `prev_dirty` check, calls `forklessSaveCancel()`; `replica_version` in `PR 6`. |
| [#640] / [#5957] | Core HFE `hkey` meta & 80-field cap | Separate from `aa_fhash1`; protected via forced forked `BGSAVE`. |
| [#1754] / [#2878] / [#4604] / [#5605] / [#6000] / [PR #6063] | Forkless BGSAVE/HFE hash loss | Forced forked `BGSAVE` until [PR #6063] + out-of-band iteration. |
| [#5416] | `DATASETID` + TLC (353M–415M states) | Added reload lineage rotation; TLC model targeted for `PR 2`. |
| [#5647] / [#832] | `CLIENT PAUSE` crash / cross-slot `MULTI` | Remote applies per-key `AAFRAME`s; post-notify paths tracked. |
| [D#4933] | Review bar, core vs module, Rust note | Drives `PR 0`–`PR 6` split; core hooks stay C (Rust viable for tooling). |

**Key Alternatives Rejected:** KeyDB raw-command LWW ([D#2563] — diverges on `APPEND`/collections); blind-write `AARESTORE` ([pes#32] — WAN amplification); authoritative-primary orphan reset ([pes#32] c5 — discards acked orphans vs `SPLIT_RECONCILED`); full per-key vector clocks (unbounded key growth vs HLC + ack vector); main-dict tombstones (`pes#32` c1 — hurts eviction sampling vs `db->tombstones`); external sync broker (`#512` `R1`); Phase 1 RGA Lists/ZSets/Streams (`PR 5`); asymmetric-first CME (`PR 6` ships symmetric-first).

## Phased Upstreaming Roadmap (`PR 0` + `PR 1`–`PR 6`)

### Diagram 8: `PR 0`–`PR 6` Upstream Decomposition Plan

```mermaid
flowchart LR
    P0["PR 0: Upstream Prereqs<br/>#6063 · #4604 · #5957 · iAmPrimary()"]
    P1["PR 1 (~450 LOC)<br/>dbEntry meta + client->aa"]
    P2["PR 2 (Docs + TLA+)<br/>RFC · TLC · P99 benches"]
    P3["PR 3 (~700 LOC)<br/>RDB 81/TLV · #HDR:v1 · reload rot"]
    P4["PR 4a/4b (~2.5K LOC)<br/>Split aa_*.c + src/unit/"]
    P5["PR 5 (~500 LOC + mod)<br/>ABI v2 · vector GC · RGA check"]
    P6["PR 6 (~600 LOC)<br/>cluster.c/Raft · sym->asym · TAIL-FENCE"]
    P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6
```

## Verification and Honest Open Gaps

| Gate | Status |
| :--- | :--- |
| Standard build (`BUILD_TLS=yes`: `valkey-server`, `valkey-cli`, `valkey-check-rdb`, `valkey-check-aof`, `valkey_aa_crdt.so`) | **PASS** (`0` warnings in modified files; ASan/UBSan `crdt_unit_test` `5/5 PASS`) |
| Server ASan + UBSan + LSan (`MALLOC=libc BUILD_TLS=yes`, `detect_leaks=1:halt_on_error=1`) | **PASS** (`__asan_init` verified in `valkey-server` and `valkey_aa_crdt.so`; `crdt_unit_test` `5/5 PASS`; `35/35` E2E PASS in `76.53s`, `0` leaks, `0` sanitizer errors, `0` stray processes; ASan loopback Zero-Freeze `22,000` + `200` writes, `0.50s`: Sender `n=300, p50=0.29 ms, p95=0.86 ms, p99=3.46 ms, max=5.25 ms` · Receiver `n=184, p50=1.14 ms, p95=11.64 ms, p99=13.40 ms, max=14.57 ms`) |
| E2E (`tests/aa/run_aa_tests.py`: Zero-Freeze `FULLSYNC_AA`, 3-region vector GC, live `> 2^64` PN-Counter, real `AOF_FSYNC_ALWAYS`/`SIGKILL`, live `MIGRATESLOTS` `TAIL-FENCE`, `RDB_VERSION 81`, `REPLCONF`/`AACRDT.REPLAY` security, `HINCRBYFLOAT nan` rollback, T4 ring orphan + `SPLIT_RECONCILED`, concurrency/`rlen` caps) | **PASS** (`35/35` in `49.71s`, `0` stray `valkey-server` processes) |
| Zero-Freeze `FULLSYNC_AA` concurrency latency *(single-host loopback, not cross-region WAN; `22,000` initial + `200` mid-Phase-B writes, `budget=2000us`, `max-keys=256`, `0.26s` total sync, `100%` convergence)* | Sender: `n=124, p50=0.25 ms, p95=3.21 ms, p99=4.31 ms, max=4.54 ms` · Receiver: `n=112, p50=0.36 ms, p95=4.50 ms, p99=6.58 ms, max=6.97 ms` |
| P99 local write/read & P99 3-region WAN visibility (`#512` c87); RAM/key off vs on | **TBD — multi-region benchmark pending** (`client->aa`: `2,168 B` struct off idle clients; net `2,160 B`/client) |
| TLA+ TLC model (`#5416` bar) | Planned for `PR 2` |

**Open Gaps:** Raft `cluster-v2` hooks (`PR 6`); forkless snapshot iteration over `db->tombstones`/`db->ttl_meta`; `valkey_aa_crdt` defrag callbacks; `valkey-search` remote index hooks; `25%` early-warning silence log ahead of ejection; RGA List ABI validation (`PR 5`); removal of `238`/`239` compat in `PR 3`; `aa-sim-fsync-hold` remains test/debug-only.

## Appendix A: Wire & Persistence Summary

Authoritative definitions live in `src/aa_contract.h`, `src/valkeymodule.h`, and `src/config.c`.
- **`AAFRAME` v2:** 80-byte LE header (`ver`, `op_type` `0x01`–`0x07`, `origin_id`, `dbid`, `flags`/`crdt_type_id`, `hlc`, `seen_mask`, `failover_epoch`, exclusive `origin_offset`, 40-byte `origin_replid`), optional `prev_hlc`, `val_hlc`, wire-only `hop_trail` (`LOCAL_HA_REPL`/`HAS_HOP_TRAIL` excluded from canonical offsets).
- **RDB Opcodes (`<= 241`):** `235` slot-scoped flush epoch, `236` lineage preamble, `237` TTL metadata, `240` tombstone, `241` key metadata (`ver=1`); legacy `238`/`239` decode-only here.
- **New Controls & Metrics:** `aa_zombie_write_fenced`, `origin_stable_horizon`, `aa-max-fullsync-rdb-bytes` (`4 GiB`), `aa-fullsync-load-budget-us` (`2000`), `aa-fullsync-load-max-keys` (`256`), `aa-allow-insecure-plaintext` (`no`).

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

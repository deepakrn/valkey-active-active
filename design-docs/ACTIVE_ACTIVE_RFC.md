# Active-Active Multi-Region Replication and CRDTs

- **Status:** Work in Progress (`major-decision-pending`, Valkey 10.0 discussion)
- **Links:** [#512] · [pes#32] · [PR #5975] · [D#4933]
- **Scope:** `src/` replication/persistence/cluster hooks, `modules/valkey_aa_crdt/`, `tests/aa/`
- **Style:** Architectural design doc per [`design-docs/README.md`](README.md) (byte layouts live in `src/aa_contract.h` and `src/valkeymodule.h`).

> **Open Questions:** (1) Unifying transport, peer authentication, and command naming with [PR #5975]; (2) coordinating a single per-key metadata RDB opcode with [PR #4744]; (3) validating **RGA List** hooks (`#512` `R5a`); (4) adding bus-agnostic Raft Cluster v2 hooks ([PR #3543]/[PR #5469]); (5) publishing multi-region P99 benchmarks and TLA+ TLC models (`#512` c87, [#5416]).

## Overview

Opt-in **Active-Active multi-region replication** for Valkey lets two or more regions accept local reads and writes concurrently without wide-area round trips, then converge deterministically after reordering, partitions, and local HA failovers.

Conflict-free types (**PN-Counters**, **Add-Wins OR-Sets**, **Field-LWW Hashes**) live in a loadable module behind `ValkeyModuleAACRDTMethodsV2`. Core adds a Hybrid Logical Clock (HLC), fixed 12-byte embedded write metadata (`aaKeyMeta`), out-of-band delete tombstones (`db->tombstones`) and TTL provenance (`db->ttl_meta`), lineage-aware pull replication, non-blocking `FULLSYNC_AA`, and an offset-gated per-origin causal stability vector for garbage collection (GC).

## AA Concepts Glossary

| Term | Meaning |
| :--- | :--- |
| **`origin_id`** | Stable logical shard ID (`1..65534`), unique across regions, unchanged on failover. |
| **`origin_replid` / `server.replid`** | Writer's 40-hex run ID; synced with `server.replid` on primaries, preserved on standbys. |
| **`failover_epoch`** | Monotonic 64-bit generation persisted in `aa-lineage.conf`, RDB, and AOF. |
| **`hop_slot` / `hop_trail`** | Loop-prevention bit (`0..63`) in `seen_mask`; `-1` maps to `255` (wire-only `hop_trail`). |
| **`sync-gen`** | `FULLSYNC_AA` token; ejected peers stay fenced until load completes and `aa-ack` echoes it. |
| **`v_repl` / `v_repl2`** | Per-origin offset maps; `v_repl2` adds `(replid, epoch, durable_offset)` for `#HDR:v1`. |
| **`aa-lineage.conf` / `nodes.conf`** | `nodes.conf` stays untouched; `aa-lineage.conf` is a CRC64 sidecar for AA lineage and fences. |
| **`SPLIT_RECONCILED`** | Flag on re-broadcast winning orphans under the active run ID and epoch (keeps `v_repl[self]` clean). |
| **`RDBFLAGS_AA_MERGE`** | Merges snapshot entries commutatively into a live DB without wiping it. |
| **`CCR` vs `AA`** | CCR ([#3066]/[PR #5975]): active-passive. AA ([#512]): multi-primary. |
| **`forkless` / `bgIteration`** | In-process snapshot iterator (`src/bgiteration.c`) sharing `robj` metadata slots. |
| **`HFE`** | Core Hash Field Expiration ([#640]), separate from CRDT Hash `expire_at_ms`. |

## Motivation, Scope, and Non-Goals

Single-primary replication breaks under concurrent multi-region writes: arrival-order divergence, destructive full syncs, deleted-key resurrection, failover forks, relay loops, and whole-key overwrites.

**[#512] c87 (3-region cache):**
- *Eval vs pilot (April 2027):* Evaluation prototype today; upstream targets standalone last-writer-wins (LWW) first, CRDT module second, Cluster/Raft third.
- *Concurrent hash fields:* `aa_fhash1` (per-field LWW plus embedded PN-Counters).
- *Long-partition catch-up:* Rolling backlogs for short blips; non-blocking `FULLSYNC_AA` plus quorum check and `sync-gen` unfence after ejection.
- *P99 local write and 3-region visibility:* **TBD — multi-region benchmark pending**.

**Goals:** Local writes without wide-area waits; strong eventual convergence; incremental resume across 8 clean failovers; bounded memory; default-off parity when `aa-enabled no`.

**Non-Goals (PA/EL — available during partitions, low-latency otherwise):** (1) No cross-region linearizability or global locks (`SET NX` and arbitrary scripts fail closed unless opted in); (2) no eviction tombstones (authoritative AA requires `noeviction`, vs [PR #5975]'s `import-mode`); (3) `PERSIST` inline revival is capped at `10240` B; (4) no cross-key atomic multi-region transactions; (5) one-way persistence boundary once `aa-enabled yes` writes RDB `82`.

## User-Visible Interfaces

All interfaces are gated behind `aa-enabled yes` (default `no`) unless noted. Authoritative layouts live in `src/aa_contract.h`, `src/valkeymodule.h`, and `src/config.c`.

| Surface | Interfaces & Defaults |
| :--- | :--- |
| **Core configs** | `aa-enabled` (`no`), `aa-origin-id` (`0`), `aa-proto-version` (`2`), `aa-hop-slot` (`-1`), `aa-lineage-filename` (`aa-lineage.conf`), `aa-cluster-peers` (`""`), `aa-fenced-rejoin-policy` (`destructive` \| `merge-post-gc`), `aa-fenced-rejoin-dump-path` (`""`), `aa-self-fence-on-quorum-loss` (`no`), `aa-lww-fallback-on-collections` (`no`), `aa-unsafe-nx-predicates` (`no`), `aa-allow-insecure-plaintext` (`no`) |
| **Limits & timing configs** | `aa-max-hlc-borrow-ms` (`500`), `aa-max-clock-skew-ms` (`5000`), `aa-peer-eject-timeout-ms` (`3600000`), `aa-eject-cooldown-ms` (`5000`), `aa-emergency-eject-min-silence-ms` (`10000`), `aa-max-tombstone-bytes` (`256 MiB`), `aa-origin-backlog-size` (`16 MiB`), `aa-max-total-backlog-bytes` (`256 MiB`), `aa-max-outbound-hold-bytes` (`64 MiB`), `aa-max-concurrent-fullsyncs` (`2`), `aa-max-fullsync-rdb-bytes` (`4 GiB`), `aa-fullsync-load-budget-us` (`2000`), `aa-fullsync-load-max-keys` (`256`), `aa-ttl-inline-value-bytes` (`10240 B`), `aa-dedup-max-entries` (`65536`), `aa-expire-grace-ms` (`10000`), `aa-embed-threshold-bytes` (`128`) |
| **Operator commands** | `AA INFO`, `AA META <key>`, `AA PEER ADD <host> <port> [origin_id] [AUTH <user> <pass>]`, `AA PEER LIST`, `AA PEER DEL <host> <port>`, `AA EJECT <origin_id>`, `AA RESET-LINEAGE FORCE` |
| **Replication & replay** | `PSYNC_AA`, `FULLSYNC_AA`, `AAFRAME`, `AA_FETCH_MISSING <key>`, `REPLCONF capa aa` (`REPLICA_CAPA_AA`), `REPLCONF aa-proto \| aa-peer \| aa-slots \| hop-slot \| replid \| epoch`, post-handshake `REPLCONF aa-ack \| aa-skew \| aa-moved`, `CLUSTER SYNCSLOTS TAIL-FENCE \| REQUEST-FAILOVER`, module `AACRDT.REPLAY` |
| **`AA INFO` key fields** | `aa_zombie_write_fenced`, `aa_self_fenced_quorum_loss`, `origin_stable_horizon`, `stable_horizon_hlc`, `fullsync_load_slices`, `fullsync_load_keys`, `fullsync_load_max_slice_us`, `force_fullsync_peers`, `v_repl`, `v_repl_fsync`, `v_repl2`, `tombstone_count`, `tombstone_mem_bytes`, `aa_active_fullsyncs` |
| **RDB & AOF formats** | RDB `82` (`RDB_VERSION_AA`; `81` when off or without `capa aa`); opcodes `235` slot-scoped flush epoch, `236` lineage preamble, `237` TTL metadata, `240` tombstone, `241` key metadata (`ver=1`); AOF inline `AA_OP_ORIGIN_LINEAGE` (`0x07`) and `AAFRAME` `op_type` `0x01`–`0x07` |
| **Module API & types** | `ValkeyModuleAACRDTMethodsV2`, `ValkeyModule_UnregisterAACRDTType`, `ValkeyModule_GetKeyAAMetaDb` (declared in `src/valkeymodule.h`); `ValkeyModule_RegisterAACRDTType` and `ValkeyModule_GetKeyAAMeta` (registered via `REGISTER_API` in `src/module.c`, pending header declaration); built-in types `aa_pncnt1`, `aa_orset1`, `aa_fhash1` |

> **Branch-Only Compatibility & Debug Controls:** This prototype branch carries `aa-allow-v1-compat` (default `no`, decode-only `AAFRAME` v1), read-only legacy RDB opcodes `238`/`239`, hidden debug config `aa-debug-sim-fenced` (alias `aa-sim-fenced`), and hidden debug config `aa-sim-fsync-hold` (test/debug-only). Upstream PRs omit these compatibility shims and debug hooks.

## Architecture and Core Replication Reuse

### Diagram 1: Multi-Region and Local HA Topology

```mermaid
flowchart TB
    subgraph RegA["Region A (origin_id=1)"]
        A_P["Primary A (valkey_aa_crdt.so)"]
        A_R["Local HA Replica A"]
        A_D[("db->keys + aaKeyMeta Slot 0<br/>db->tombstones | db->ttl_meta<br/>aa-lineage.conf")]
        A_P --- A_D
        A_P -->|"LOCAL_HA_REPL AAFRAME"| A_R
    end
    subgraph RegB["Region B (origin_id=2)"]
        B_P["Primary B (valkey_aa_crdt.so)"]
        B_R["Local HA Replica B"]
        B_D[("db->keys + aaKeyMeta Slot 0<br/>db->tombstones | db->ttl_meta<br/>aa-lineage.conf")]
        B_P --- B_D
        B_P -->|"LOCAL_HA_REPL AAFRAME"| B_R
    end
    subgraph RegC["Region C (origin_id=3)"]
        C_P["Primary C (valkey_aa_crdt.so)"]
        C_R["Local HA Replica C"]
        C_D[("db->keys + aaKeyMeta Slot 0<br/>db->tombstones | db->ttl_meta<br/>aa-lineage.conf")]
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
    I1 --> R6
    I5 --> R5
```

Global `server.rdb_pipe_conns` allows only one active child and collides with HA `BGSAVE`, so AA uses the `fork()`+pipe+parent-TLS pattern (`sendBulkToReplica`) on its own `server.aa_fullsync_senders` list (`aa-max-concurrent-fullsyncs = 2`). `iAmPrimary()` gates all primary-role checks in `src/aa.c`, `src/module.c`, and the AA handlers in `src/replication.c`. Multi-peer pulls, per-origin backlogs, non-destructive merge loading, and [PR #5447]-safe control frames stay isolated in AA.

## Causal Identity, Lineage, and Failover Recovery

Four orthogonal identities prevent offset aliasing and 64-region bitmask collisions: `origin_id` (`1..65534`), `origin_replid` (40 hex, rotated on promotion), `failover_epoch` (64-bit monotonic, persisted pre-write), and `hop_slot` (`0..63`, or `255` with wire-only `hop_trail` up to 128 hops).

Events carry a 64-bit **HLC** (48-bit Unix ms + 16-bit logical counter), ordered by `(hlc, origin_id)`. Local writes exceeding 65,536/ms or NTP step-backs borrow up to `aa-max-hlc-borrow-ms` (`500` ms) before failing closed with `-TRYAGAIN`; `aaCommandGateCore()` checks `aaHlcBorrowExhausted()` before mutating `db->keys` so `DEL`/`UNLINK` and other writes reject cleanly. Incoming HLCs are checked **post-carry** against `now_ms + aa-max-clock-skew-ms` (`5000` ms); rejections send `REPLCONF aa-skew`, discard pipelined bytes, keep the cursor intact, and reconnect with jittered backoff (`500 ms`–`30 s`). Local HA standbys receive the same `AAFRAME` stream (`LOCAL_HA_REPL`) and retain an **8-generation failover history ring** for `+CONTINUE_AA` resumes.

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
    Note over PeerB: aaAdvanceVReplEx: exact replid/epoch + contiguous end-offset
    OldP->>Sby: Revived OldP sends ep=1 or sees ep=2
    Sby-->>OldP: -AAFENCED_ZOMBIE 1 2
    Note over OldP: aa_zombie_write_fenced=1 · reject writes, EXEC, EVAL, FCALL
```

- **`aaAdvanceVReplEx`:** Updates `origin_replid` only when `epoch > v->epoch` (or empty init); advances `v->offset` and `last_contig_hlc` only when `(origin_replid, epoch)` matches and `hdr.origin_offset == v->offset + canon_len`.
- **Orphan isolation and dedup:** Winning self-orphans (`origin_id == self`) and foreign-replid orphans are deduplicated in bounded tables (never poisoning canonical foreign-origin backlogs or `v_repl[self]`) and re-broadcast as fresh `self` frames with `AA_FLAG_SPLIT_RECONCILED` (recursion-guarded). `force_fullsync_persisted` clears only when the peer is not `reintegration_fenced`.
- **`aa-lineage.conf` & fencing:** Temp file + `fsync` + rename + dir `fsync` + CRC64. `zombie_fenced` restores verbatim when `1` (`0` only on older files lacking the key; missing/corrupt files fail closed). `AA INFO` exposes `aa_zombie_write_fenced`; `aa-lineage.conf` (space-separated key/value entries such as `zombie_write_fenced 1`) accepts legacy `sim_fenced 1` and promotes it into sticky `aa_zombie_write_fenced = 1`.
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

    R->>S: FULLSYNC_AA orig replid epoch [SLOTS rle]
    Note over S: Enforce active < 2 · snapshot fork-time vector + sync_gen
    S->>Ch: pipe(O_NONBLOCK|O_CLOEXEC) + fork()
    Note over Ch: Close child_info_pipe[0..1], peer & other sender FDs<br/>Write temp-aa-send-* (RDB 82, RDBFLAGS_AA_SENDER) -> 9B status -> exit
    C->>S: Concurrent R/W (no main-thread freeze)
    Ch-->>S: Status (ok, rdb_size)
    Note over S: checkChildrenDone() else-branch reaps PID once
    S->>R: Drain pending replies · +FULLRESYNC_AA ... SYNCGEN gen / $rdb_size
    loop AE_WRITABLE 16 KiB chunks
        S->>R: Stream via parent TLS connWrite
    end
    S->>S: Unlink tmp, attach aa_outbound_peers, replay fork vector, count--

    Note over R: Phase A: O_CLOEXEC tmp in server.dir, aggregate cap 4 GiB, full write
    Note over R: Phase B: pause socket reads · serialize via WAIT_LOAD_SLOT
    R->>R: Preamble: header <=82, 235/236 · filtered: async keys / sync meta clear,<br/>time-sliced across ticks; non-cluster emptyData
    loop 1 ms ae timer: <=2000us OR <=256 keys
        R->>R: rdbLoadSingleEntryAA() via shared rdbLoadOneItem()<br/>rioGenericUpdateChecksum + RDBFLAGS_AA_MERGE
        C->>R: Local R/W execute between slices
    end
    R->>R: EOF: verify CRC64, commit pending_sync_* into v_repl<br/>unlink tmp, resume reads + trailing AAFRAMEs
    R->>S: REPLCONF aa-ack ... sync-gen gen (unfence on match)
```

- **Concurrent writes, `DEL`, and `FLUSHSLOT`:** `aaMergeRdbEntry()` merges commutatively; newer tombstones (`db->tombstones`) or flush epochs suppress older snapshot entries. Filtered destructive rejoins clear and fence only `filter_slots` via time-sliced `rdbClearStepAA()` (`HASHTABLE_ITER_SAFE` opened per slice, rewinding to `post_hdr_off` on completion).
- **Handshake and stream safety:** Pending `c->buf`/`c->reply` replies drain before attaching the streaming write handler, and `c->flag.aa_outbound_peer` is set only after full-sync admission succeeds (preventing interleaved `-TRYAGAIN` or `+OK` bytes). Outbound peer handshakes use non-blocking `link->send_buf`, enforce `WAIT_REPLCONF` `+` replies, and bound control lines (`64 KiB`) and `WAIT_PSYNC` vector lines (`1 MiB`).
- **Start-vector commit and disk cap:** The receiver stashes `+FULLRESYNC_AA` start vectors in `pending_sync_*` and commits them to `aa_v_repl` only after `rdbFinishIncrLoadAA()` succeeds. Incoming temp files enforce an aggregate `aa-max-fullsync-rdb-bytes` (`4 GiB`) cap across active and queued peers.
- **Disconnect and shutdown cleanup:** Runtime aborts use `AA_FS_KILL_ASYNC` (`SIGTERM` + `WNOHANG` + orphan PID tracking with no main-thread sleep); server shutdown uses bounded `AA_FS_KILL_SYNC` (`SIGTERM` 200 ms, then `SIGKILL` 1000 ms). `aaPeerLinkResetConn()` and `aaFreeServerState()` cancel loaders, unlink temp files, delete timers, and free AA state. Extra snapshots queue in `AA_PEER_STATE_WAIT_LOAD_SLOT`. `rioGenericUpdateChecksum` runs directly without re-entrant `rdbLoadProgressCallback`.

## Per-Origin Causal Stability Vector GC and Ejection

Scalar `min(peer.last_acked_hlc)` fails in 3+ regions: Region B acknowledging A's `200` masks a delayed `100` write from C, letting GC purge A's `150` tombstone and resurrect the key. Similarly, a split-socket ack arriving ahead of a delayed data frame must not advance the GC horizon past undelivered bytes.

### Diagram 5: Offset-Gated 3-Region Vector GC Horizon

```mermaid
flowchart TB
    S["A deletes k at (150, orig=A)<br/>C's write (100, orig=C) still in flight<br/>B acked: A=200, C=50 · C acked: A=200, C=100"]
    S --> Bad["BROKEN scalar min(last_acked_hlc) = 200<br/>150 <= 200 -> PURGE -> C's (100) RESURRECTS k"]
    S --> Good["Offset-Gated Vector Horizon (ValkeyModuleAAGcHorizon)<br/>aa-ack: orig=off@hlc (strictly p->acked_origins)<br/>Idle origin C echoed by relay B (acked_offset==0 && acked_hlc>0 when absent from v_repl;<br/>lineage-matched when v exists and local_off >= ack_off)<br/>Remote peer_safe = ack_hlc if local_off >= ack_off else last_contig_hlc<br/>horizon(A)=200 · horizon(C)=50 (0 if missing) · global_floor=50"]
    Good --> Check["Purge iff safe_h > 0 AND delete_hlc < safe_h (strict <)<br/>150 < 50 -> FALSE (tombstone retained)"]
```

- **Idle-origin liveness:** `aaFormatVReplAckString()` emits `<self_orig>=<self_off>@<self_hlc>` monotonically (suppressing ticks when fsync-gated with pending hold or `offset > durable_offset`). For remote origins present in `aa_v_repl`, relays echo lineage-matched entries when `local_off >= ack_off`; for idle healthy origins absent from `aa_v_repl`, relays scan `aa_known_peers` and echo entries with `acked_offset == 0 && acked_hlc > 0`, preventing a quiet region from pinning `global_floor` at `0`.
- **Fail-closed offset-gated lookup:** `aaComputeOriginStableHorizon()` reads strictly from `p->acked_origins` (never scalar `p->last_acked_hlc`), returning `0` for `origin_id == 0`, any missing `(active peer, known origin)`, or `self` when `ack_p.acked_offset > local_off`. For remote origins trailing `ack_p.acked_offset`, contribution clamps to `last_contig_hlc` (or `last_contig_durable_hlc` when fsync-gated). Tombstone GC uses strict `delete_hlc < safe_h` to prevent equal-HLC tiebreak resurrection.
- **Ejection and backpressure:** Self-fences for quorum loss at `50%` of `aa-peer-eject-timeout-ms` (`1 h`, when `aa-self-fence-on-quorum-loss` is enabled) and ejects silent peers at `100%` (an earlier `25%` warning log is an open gap). `aaTombstoneGcCycle()` rolls back peer flags and `aa_last_eject_mstime` if `aaLineageConfSaveAtomic()` fails. Emergency eviction at `aa-max-tombstone-bytes` (`256 MiB`) ejects at most one peer per cycle after `5 s` cooldown and `10 s` silence. Destructive rejoin checks majority quorum / highest floor, supports optional quarantine RDB dump, and unfences only after load + matching `sync-gen`. `merge-post-gc` fails closed with PN-Counter loaded. Under `appendfsync always`, `aaHoldBatch` (`64 MiB`) gates `durable_offset` in commit callbacks; inbound *data* reads pause while outbound *control* sockets (`aa-ack`/`aa-skew`/`aa-moved`) stay readable.

## CRDT Module ABI v2 and Built-In Types

Write metadata (`aaKeyMeta`, `12 B`) lives in `robj` Slot `0` (atomic lifecycle); key-level tombstones (`db->tombstones`) and TTL provenance (`db->ttl_meta`) live in **separate per-DB `kvstore`s** so eviction sampling on `db->keys` stays clean.

### Diagram 6: Single-Source `ValkeyModuleAACRDTMethodsV2` and Phase 2 RGA Path

```mermaid
flowchart TB
    subgraph Core["src/valkeymodule.h (single source of truth)"]
        ABI["ValkeyModuleAACRDTMethodsV2<br/>intercept_cmd · merge_delta · merge_state<br/>gc_tombstones(val, const ValkeyModuleAAGcHorizon *)<br/>slot_export_meta · on_tombstone_reset · encode_state"]
        LIFE["Collision reject · Unregister live-key guard<br/>AutoMemory-safe incrRefCount pre-free<br/>ValkeyModule_GetKeyAAMetaDb (0..databases-1)"]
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

`ValkeyModuleAACRDTMethodsV2` is defined solely in `src/valkeymodule.h`. Registration rejects colliding `crdt_type_id`; `ValkeyModule_UnregisterAACRDTType` refuses unload while live keys exist. Returned `delta_frame` and `state_str` objects call `incrRefCount()` before `moduleFreeContext()` (avoiding the [PR #4744] `AutoMemory` use-after-free). `crdtCommonAofRewrite()` passes the active DB ID via `ValkeyModule_GetKeyAAMetaDb` across all logical DBs (`0..databases-1`). `HINCRBYFLOAT`/`HINCRBY` roll back `HF_PN` state and `active_count` on error; `aaHashDecodeState()` rejects `val_hlc == 0` and avoids tombstoned `HF_PN` double-counts.

## Persistence, Cluster Slot Migration, and Security

- **RDB `81`/`82` and forkless guard:** `rdbEmitVersion()` emits **`81`** when off, **`82`** when on (loader accepts `<= 82`). Because `bgIterator` walks `db->keys` only (missing `db->tombstones`/`db->ttl_meta`) and the base branch lacks [PR #6063] (`bgIteration_expediteEntryBeforeModify`), `resolveBgsaveType()` forces forked `BGSAVE` under `aa-enabled yes` and the CRDT module omits `VALKEYMODULE_OPTIONS_HANDLE_FORKLESS` until forkless snapshot iteration lands.
- **AOF and `valkey-check-rdb` bounds:** `aof-use-rdb-preamble yes` is mandatory with AA+AOF. Inline `0x07` lineage writes drain pending background I/O (BIO) flushes first, chain checksums on new incremental files from the base AOF's `last_checksum` when `has_checksum` is set (falling back to `0` when absent), open new/incremental AOF files with `O_APPEND` so `writev()` preserves appended `0x07` records, and roll back live-file lineage appends via `truncate()` + `fsync()` if `persistAofManifest()` fails. `valkey-check-rdb` recognizes `RDB_VERSION_AA` (`82`), uses little-endian (LE) decoding, and enforces `AA_MAX_RDB_VECTOR_ENTRIES` (`65536`), `AA_MAX_RDB_LINEAGE_SKIP_LEN` (`64 MiB`) on opcode `236` `skip_len`, `CLUSTER_SLOTS`, `AA_MAX_KEY_META_LEN` (`4096`), and `ver == 1 && mlen >= 12` on `241`. `objectSetExpireWithDb()` asserts `o != NULL`.
- **Cluster & `FLUSHSLOT`:** `CLUSTER FLUSHSLOT` emits flush metadata regardless of `server.dirty == prev_dirty` and calls `forklessSaveCancel()` before detach ([PR #4191]). When `has_slot_filter == 1`, RDB `236` keeps existing local peers (skips remote peer import) and registers `v_repl` origins without overwriting `epoch`, `origin_replid`, or offsets.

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

- **Security:** `REPLCONF aa-*` requires `aa_enabled == 1`; pre-sync options are rejected post-handshake ([PR #5447]); `aa-ack`/`aa-skew`/`aa-moved` require `icr_peer == 1`, exact even arity, and reject unknown trailing `aa-ack` keys. Only `PSYNC_AA`/`FULLSYNC_AA` (post-`iAmPrimary()`/ACL/fence) sets `icr_peer = 1`. Inbound peer commands (`FULLSYNC_AA`, `PSYNC_AA`, remote `AAFRAME`, and all 9 AA `REPLCONF` options) enforce `aaIsInboundTlsAllowed()`, rejecting plaintext with `-ERR TLS required` when `tls-replication yes && !aa-allow-insecure-plaintext`. Outbound links require `tls-replication yes` and check **TLS transport + non-empty peer cert presence before `AUTH`** inside `aaPeerSyncHandler()` (no CN/SAN/fingerprint identity match or `ccruser`/`ccrauth` credentials yet; listed in Open Gaps). `aa-allow-insecure-plaintext` (default `no`) is a non-production opt-in permitting plaintext to any host (no loopback restriction). `AACRDT.REPLAY` requires `write deny-oom admin deny-script` (maps to `CMD_NOSCRIPT` in `COMMAND INFO`) plus replicated/AOF/admin context.
- **`io-threads`, defrag, ecosystem modules:** AA mutations, merges, and GC run exclusively on the main thread. Active defrag callbacks for CRDT types/`tombstones`/`ttl_meta` and secondary-index updates for `valkey-search` remain open gaps; non-CRDT modules (`valkey-json`, `valkey-bloom`) fail closed unless `aa-lww-fallback-on-collections` is enabled.

## Vanilla Valkey 9.x Upgrade, Downgrade, and Default-Off Parity

| Property | `aa-enabled no` (Default) | `aa-enabled yes` |
| :--- | :--- | :--- |
| **RDB version** | `81` (vanilla 9.x readable) | `82` only when HA replica negotiates `REPLCONF capa aa` (`REPLICA_CAPA_AA`); vanilla `9.2.0` (`0x090200`) receives `81` |
| **Per-client overhead** | `client->aa == NULL` (`2,168 B` struct kept off idle clients; net `2,160 B`/client, `~206 MiB` / 100K) | Allocated lazily for AA peers |
| **`REPLCONF aa-*`** | Rejected | [PR #5447] + post-handshake `icr_peer` + `aaIsInboundTlsAllowed()` |
| **`nodes.conf` / pause** | Untouched; `!isImportSlotMigrationJob` behavior preserved | Untouched (`aa-lineage.conf` sidecar) |

Upgrade from vanilla 9.x by taking an RDB `81` snapshot, upgrading binaries (stays `81` while off), then restarting with `aa-enabled yes` + `valkey_aa_crdt.so`. `replicaRdbVersion()` gates `RDB_VERSION_AA` (`82`) on the explicit `REPLICA_CAPA_AA` capability (`REPLCONF capa aa`, [PR #5975]/[#3864]), so vanilla Valkey `9.2.0` HA replicas (which report `0x090200` without `capa aa`) safely receive RDB `81` over `CAPA EOF` replication. `dualChannelReplHandleHandshake()` does not yet advertise `capa aa` (listed in Open Gaps). Downgrading works directly while `aa-enabled no`; once RDB `82` / `235`–`241` is written, rollback requires restoring the RDB `81` snapshot.

## Upstream Valkey 10.0 Alignment and Alternatives

| Thread | Upstream Direction | Status / Action |
| :--- | :--- | :--- |
| [#512] | `R1`–`R7`, Valkey 10.0, RGA lists, c87 P99 | Native LWW covers scalar keys while `aa_pncnt1`/`aa_orset1`/`aa_fhash1` address `R2` collections (non-CRDT types fail closed unless fallback is enabled); `APPEND`/ZSets/Streams/RGA Lists deferred (`PR 5`); P99 TBD. |
| [pes#32] | Out-of-band tombstones, lazy `RESTORE`, c5 reset | Uses `db->tombstones` + `prev_hlc`/`AA_FETCH_MISSING`; keeps `SPLIT_RECONCILED`. |
| [#3066] / [PR #5975] | CCR active-passive, TLS pre-`AUTH`, `nodes.conf` `vars` | Adopted TLS-before-`AUTH` & `nodes.conf` parity; cert identity matching, `ccruser`/`ccrauth`, and command unification remain open. |
| [#3995] / [PR #4744] | Per-key metadata API + type-length-value (TLV) RDB opcode | Fixed 12 B `aaKeyMeta` avoids per-write heap-allocated string parsing on hot paths vs `PR #4744`'s per-module string `METADATA` hook; `PR 3` coordinates a single TLV opcode. |
| [PR #4080] / [#3494] | Opaque `robj` / `dbEntry` split | `client->aa` is lazy-allocated; `dbEntry` remains a `typedef` for `serverObject` on current upstream (`d88da811d`), so `PR 1` keeps `aaKeyMeta` in Slot `0` until the split lands. |
| [#5997] / [PR #4762] | `dbSetValue()` metadata preservation | `dbSetValue()` invokes `objectCopyMetadata(new, old)` in `src/db.c`. |
| [PR #5447] | Post-SYNC `REPLCONF` lockdown | Exact arity, `aa_enabled`, `icr_peer`, unknown-key reject, inbound TLS check. |
| [PR #5800] / [PR #6046] | `#HDR:v1`, unified AOF, `iAmPrimary()` | `iAmPrimary()` guards AA role checks; BIO drained pre-`0x07`; align `#HDR:v1` in `PR 3`. |
| [PR #3543] / [PR #5469] | Raft Cluster Bus v2 | Hooks live in `cluster_legacy.c`; `PR 6` abstracts `cluster.c` + boot guard. |
| [PR #4191] | `FLUSHSLOT` Atomic Slot Migration (ASM) + `forklessSaveCancel` | Omits `prev_dirty` guard and calls `forklessSaveCancel()`; `replica_version` alignment in `PR 6`. |
| [#640] / [#5957] | Core HFE `hkey` meta & 80-field cap | Separate from `aa_fhash1`; protected via forced forked `BGSAVE`. |
| [#1754] / [#2878] / [#4604] / [#5605] / [#6000] / [PR #6063] | Forkless BGSAVE/HFE hash loss | Forced forked `BGSAVE` and `HANDLE_FORKLESS` omitted until [PR #6063] + out-of-band iteration. |
| [#5416] | `DATASETID` + TLC (353M–415M states) | Reload lineage rotation implemented; TLC model targeted for `PR 2`. |
| [#5647] / [#832] | `CLIENT PAUSE` crash / cross-slot `MULTI` | Remote applies per-key `AAFRAME`s; post-notify paths tracked. |
| [D#4933] | Review bar, core vs module, Rust note | Drives `PR 0 + 6 PRs` split; core hooks stay C (Rust viable for tooling). |

**Key Alternatives Rejected:** KeyDB raw-command LWW ([D#2563] — diverges on `APPEND`/collections); blind-write `AARESTORE` ([pes#32] — WAN amplification); authoritative-primary orphan reset ([pes#32] c5 — discards acked orphans vs `SPLIT_RECONCILED`); full per-key vector clocks (unbounded key growth vs HLC + ack vector); main-dict tombstones (`pes#32` c1 — hurts eviction sampling vs `db->tombstones`); external sync broker (`#512` `R1`); Phase 1 RGA Lists/ZSets/Streams (`PR 5`); asymmetric-first Cluster Mode Enabled (CME) (`PR 6` ships symmetric-first).

## Phased Upstreaming Roadmap (`PR 0 + 6 PRs`: `PR 1`–`PR 6`)

### Diagram 8: `PR 0 + 6 PRs` Upstream Decomposition Plan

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

*Scope reconciliation:* The `PR 1`–`PR 6` core targets sum to roughly `~4.75K` LOC. The consolidated prototype branch carries a substantially larger `src/` footprint because it also includes branch-only legacy v1/`238`/`239` compatibility, debug/simulation configs, consolidated monolith glue (targeted for the `PR 4` split), and inline persistence/replication scaffolding.

## Verification and Honest Open Gaps

| Gate | Status |
| :--- | :--- |
| Standard build (`BUILD_TLS=yes`: `valkey-server`, `valkey-cli`, `valkey-check-rdb`, `valkey-check-aof`, `valkey_aa_crdt.so`) | **PASS** (`0` `__asan_init` symbols in `valkey-server` and `valkey_aa_crdt.so`) |
| Server ASan + UBSan + LSan (`MALLOC=libc BUILD_TLS=yes OPTIMIZATION=-O1`, `detect_leaks=1:halt_on_error=1`, `__asan_init` in `valkey-server` and `valkey_aa_crdt.so`) | **PASS** (`crdt_unit_test` PASS; `tests/aa/run_aa_tests.py` `41/41 passed, 0 failed` in `74.84s`, `0` sanitizer reports, `0` leaks, `0` stray `valkey-server`; ASan Zero-Freeze `0.63s`, `143` slices, `max_slice_us=2060`, sender `p99=0.46 ms max=5.42 ms` · receiver `p99=1.97 ms max=20.41 ms`; ASan big-key receiver `max=464.40 ms`) |
| E2E (`tests/aa/run_aa_tests.py`: Zero-Freeze `FULLSYNC_AA`, 3-region vector GC + split-socket anti-resurrection + idle-origin liveness, DB `0..15` AOF rewrite, `REPLCONF capa aa`, inbound TLS reject, `valkey-check-rdb`, live `> 2^64` PN-Counter, `AOF_FSYNC_ALWAYS`/`SIGKILL`, `TAIL-FENCE`) | **PASS** (`41/41 passed, 0 failed` in `60.26s`, `0` stray `valkey-server`) |
| Vanilla Valkey Tcl regression (`aa-enabled no`: `./runtest --clients 1 --single integration/aof-integrity`) | **PASS** (`54 passed, 0 failed` in `41s`) |
| Zero-Freeze `FULLSYNC_AA` concurrency latency *(single-host loopback, not cross-region WAN; `22,000` initial + `200` mid-Phase-B writes + conflicting `SET`/`DEL` + `CLUSTER FLUSHSLOT 777`, `budget=2000us`, `max-keys=256`, `0.26s`, `96` slices, `22,020` loaded keys, `max_slice_us=1645` / `1.65 ms`)* | Sender: `n=114, p50=0.18 ms, p95=0.32 ms, p99=0.71 ms, max=0.74 ms` · Receiver: `n=111, p50=0.20 ms, p95=0.52 ms, p99=1.03 ms, max=3.60 ms` |
| Single-object big-key floor *(`10 MiB` string + `50,000`-field CRDT Hash during incremental `FULLSYNC_AA`)* | Receiver: `n=22, p50=0.21 ms, p99=68.71 ms, max=85.17 ms` |
| P99 local write/read & P99 3-region WAN visibility (`#512` c87); RAM/key off vs on | **TBD — multi-region benchmark pending** (`client->aa`: `2,168 B` struct off idle clients; net `2,160 B`/client) |
| TLA+ TLC model (`#5416` bar) | Planned for `PR 2` |

**Open Gaps (Out of Scope / Future Work):**
- **Testing & CI:** `src/unit/` C++ unit tests, Valkey Tcl integration tests, and `.github/workflows/ci.yml` wiring.
- **Module ABI & RGA:** Multi-module `aa_hooks` dispatch, header declarations for `ValkeyModule_RegisterAACRDTType`/`ValkeyModule_GetKeyAAMeta`, RGA List ABI v3 validation (`PR 5`), and reachable `OnUnload` lifecycle testing.
- **Core Decomposition:** Splitting `src/aa.c` (`PR 4`) and refactoring `valkeyServer` AA fields into `aaServerState *aa` (`PR 1`).
- **Formal Verification & Benchmarks:** TLA+ TLC model checking and multi-region WAN P99/RAM benchmarks (`PR 2`).
- **Non-Blocking / Persistence Floors:** `aaPurgeSupersededInSlots()` slicing, forked quarantine `rdbSave()` dump, `bioDrainWorker()` removal on `0x07` lineage writes, and single-object `rdbLoadObject()` atomicity floor during incremental `FULLSYNC_AA`.
- **Security & HA Parity:** Authorized peer certificate CN/SAN/fingerprint matching plus dedicated `ccruser`/`ccrauth` credentials ([PR #5975]), and advertising `capa aa` inside `dualChannelReplHandleHandshake()`.
- **Forkless, Cluster & Ecosystem:** `VALKEYMODULE_OPTIONS_HANDLE_FORKLESS` stays omitted until forkless snapshot iteration over `db->tombstones`/`db->ttl_meta` and [PR #6063] land; Raft `cluster-v2` hooks (`PR 6`); `valkey_aa_crdt` active defrag callbacks; `valkey-search` remote index hooks; `25%` early-warning silence log ahead of ejection; per-tick GC horizon caching and `v->offset` reset on future-epoch stream restart; removal of branch-only `aa-allow-v1-compat`, `238`/`239`, and debug simulation configs in `PR 3`.

## Appendix A: Wire & Persistence Summary

Authoritative definitions live in `src/aa_contract.h`, `src/valkeymodule.h`, and `src/config.c`.
- **`AAFRAME` v2:** 80-byte LE header (`ver`, `op_type` `0x01`–`0x07`, `origin_id`, `dbid`, `flags`/`crdt_type_id`, `hlc`, `seen_mask`, `failover_epoch`, exclusive `origin_offset`, 40-byte `origin_replid`), optional `prev_hlc`, `val_hlc`, and wire-only `hop_trail` (`LOCAL_HA_REPL`/`HAS_HOP_TRAIL` excluded from canonical offsets).
- **RDB Opcodes (`<= 241`):** `235` slot-scoped flush epoch, `236` lineage preamble, `237` TTL metadata, `240` tombstone, `241` key metadata (`ver=1`); legacy `238`/`239` decode-only on this branch.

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

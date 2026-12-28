# Valkey Active-Active — User & Configuration Guide

Active-Active lets **multiple independent Valkey deployments** accept local reads and writes with zero cross-region write waits, converging asynchronously using **Hybrid Logical Clocks (HLC)** for scalar Last-Writer-Wins (LWW) and **delta-state CRDTs** (via a loadable module) for counters, sets, and hashes.

> **Status:** Experimental prototype & design reference.
> For deeper architecture and benchmarks, see:
> - [ACTIVE_ACTIVE_RFC.md](ACTIVE_ACTIVE_RFC.md) — protocol & architecture RFC
> - [ACTIVE_ACTIVE_PERFORMANCE_AND_WORKLOAD_FIT.md](ACTIVE_ACTIVE_PERFORMANCE_AND_WORKLOAD_FIT.md) — benchmark results & workload fit
> - [Design Overview (`#2`)](https://github.com/deepakrn/valkey-active-active/issues/2) and [Wire Header, Metadata & Race Guide (`#119`)](https://github.com/deepakrn/valkey-active-active/issues/119)

---

## 1. Quick Start

### Build
```bash
make -C src BUILD_TLS=yes valkey-server valkey-cli valkey-check-aof valkey-check-rdb
make -C modules/valkey_aa_crdt all
```

### Minimal Configuration (Two Deployments)

**Deployment 1** (`aa-deployment-id 1`, permanent per independently writable deployment — **not** per shard or region):
```conf
aa-enabled yes
aa-deployment-id 1
appendonly yes
aof-use-rdb-preamble yes
loadmodule /path/to/modules/valkey_aa_crdt/valkey_aa_crdt.so

# Production requires TLS on peer links (tls-replication yes + cert/key/CA flags).
# For local testing only, explicitly opt into plaintext:
# aa-allow-insecure-plaintext yes
```

**Deployment 2** (`aa-deployment-id 2`, same settings except the ID):
```conf
aa-enabled yes
aa-deployment-id 2
appendonly yes
aof-use-rdb-preamble yes
loadmodule /path/to/modules/valkey_aa_crdt/valkey_aa_crdt.so
```

> **Important:** Assign a **unique `aa-deployment-id` (`1..65534`)** to each independently writable deployment in a replication group. Two separate clusters in the same zone need **different** IDs; one cluster spanning multiple zones shares **one** ID. Never change `aa-deployment-id` on an existing non-empty data directory.

### Peer & Verify
Run on Deployment 1 (pointing at Deployment 2) and symmetrically on Deployment 2:
```bash
valkey-cli -p 6379 AA PEER ADD <remote-host> <remote-port> [AUTH <user> <pass>]
valkey-cli -p 6379 AA PEER LIST
valkey-cli -p 6379 AA INFO
```

To inspect a key's (or tombstone's) Active-Active metadata:
```bash
valkey-cli -p 6379 AA META mykey
```

---

## 2. Configuration Reference

All defaults, ranges, and mutability match `src/config.c`.

### Core Identity & Startup (Restart-Only / Immutable)

| Setting | Default | Allowed Values | What It Does & Tradeoff |
| :--- | :--- | :--- | :--- |
| `aa-enabled` | `no` | `yes` / `no` | Enables Active-Active replication, 12 B per-key metadata, and out-of-band tombstone/TTL stores. When `no`, default Valkey behavior and RDB v81 format stay unchanged. |
| `aa-deployment-id` | `0` (unset) | `1..65534` (`0` invalid when enabled) | Permanent authorship ID stamped on every key, tombstone, TTL, and CRDT slot. Same ID across all shards of one deployment; must be unique across peer deployments. |
| `aa-proto-version` | `4` | `4` only | Wire header version (`104 B` `aaFrameHdrV4`). Legacy versions `1..3` are rejected fail-closed. |
| `aa-lineage-filename` | `aa-lineage.conf` | filename | Checksum-protected sidecar file persisting shard identity, epoch, retired writers, quorum peers, and stream history. |
| `aa-shard-uuid` | `""` (auto) | UUIDv4 (Standalone only) | Optional explicit shard UUID for Standalone mode. Auto-generated and persisted on first boot. **Rejected in Cluster Mode** (which reuses Valkey Cluster's native 40-hex shard ID). |
| `aa-cluster-peers` | `""` | peer list | Static peer list supplied at startup for cluster peering. |
| `aa-embed-threshold-bytes` | `128` | `128..144` | Metadata embedding threshold controlling inline vs. side-slot metadata layout. |
| `aa-allow-insecure-plaintext` | `no` | `yes` / `no` | **Protected, testing only.** Peer links refuse plaintext unless `tls-replication yes` is configured or this flag is set at startup. |

### Clocks & Skew Protection

| Setting | Default | Mutable | What It Does & Tradeoff |
| :--- | :--- | :---: | :--- |
| `aa-max-clock-skew-ms` | `5000` (5 s) | Yes | Rejects incoming remote updates whose **post-carry** HLC is more than this far ahead of local wall clock (closes link and reconnects with jittered backoff). **Lower:** tighter skew isolation, more transient disconnects on noisy NTP. **Higher:** tolerates more drift, lets a buggy clock pull healthy nodes further ahead. |
| `aa-max-hlc-borrow-ms` | `500` (0.5 s) | Yes | Caps locally borrowed logical milliseconds (`500 × 65,536 ≈ 32.77M` burst writes before failing closed with `-TRYAGAIN`). Protects against runaway bursts or sustained NTP step-backs without mutating state. |
| `aa-expire-grace-ms` | `10000` (10 s) | Yes | Grace window controlling TTL/expiration metadata retention around expiry boundaries. |

### Backlogs, Memory Caps & Full Sync

| Setting | Default | Mutable | What It Does & Tradeoff |
| :--- | :--- | :---: | :--- |
| `aa-origin-backlog-size` | `16 MiB` | Yes (min `1 KiB`) | Per-origin rolling ring buffer for incremental `PSYNC_AA` catch-up. **Larger:** survives longer blips without full sync, uses more RAM. **Smaller:** saves RAM, triggers `FULLSYNC_AA` sooner. |
| `aa-max-total-backlog-bytes` | `256 MiB` | Yes (min `1 KiB`) | Global cap across all origin backlogs combined (prevents unbounded RAM growth with many shards/streams). |
| `aa-max-tombstone-bytes` | `256 MiB` | Yes (`0` = disabled) | Emergency out-of-band tombstone budget. When hit, ejects the single slowest active peer (gated by silence + cooldown) so healthy nodes can reclaim tombstones. At `10k DEL/s` during an outage, `256 MiB` fills in **~2.8–4.1 min** (`108–160 B`/tombstone). |
| `aa-dedup-max-entries` | `65536` | Yes (min `1024`) | Per-stream bounded deduplication ring (protects against duplicate relay/reconnect frames while bounding RAM). |
| `aa-max-outbound-hold-bytes` | `64 MiB` | Yes | Cap on outbound frames held pending `fsync` when strict durability (`appendfsync always`) is enabled. |
| `aa-ttl-inline-value-bytes` | `10240` (10 KiB) | Yes | Max value size embedded inline on `PERSIST`/`PEXPIRE` frames (`AA_OP_LWW_BLIND`). Values above this size send lightweight `AA_OP_TTL_ONLY` frames to avoid copying megabytes on every TTL tweak (tradeoff: cannot revive an already-expired key inline if no peer still has it). |
| `aa-max-fullsync-rdb-bytes` | `4 GiB` | Yes | Upper safety bound on an incoming `FULLSYNC_AA` snapshot size. |
| `aa-max-concurrent-fullsyncs` | `2` | Yes (`1..1024`) | Limits concurrent full-sync transfers to protect CPU, network, and disk bandwidth. |
| `aa-fullsync-load-budget-us` | `2000` (2 ms) | Yes (min `100`) | Time slice budget per event-loop tick during incremental, non-blocking `FULLSYNC_AA` loading. **Lower:** smoother client tail latency, slower catch-up. **Higher:** faster catch-up, larger latency spikes. |
| `aa-fullsync-load-max-keys` | `256` | Yes (`1..1000000`) | Max keys processed per incremental `FULLSYNC_AA` slice before yielding back to client traffic. |

### Peer Ejection, Fencing & Rejoin Policies

| Setting | Default | Mutable | What It Does & Tradeoff |
| :--- | :--- | :---: | :--- |
| `aa-peer-eject-timeout-ms` | `3600000` (1 h) | Yes | Silence timeout before ejecting an unreachable peer so healthy deployments resume tombstone GC and CRDT compaction. **Lower:** bounds tombstone RAM faster, forces full syncs after shorter blips. |
| `aa-eject-cooldown-ms` | `5000` (5 s) | Yes | Minimum cooldown between consecutive emergency ejections (prevents cascade-ejecting multiple lagging peers back-to-back). |
| `aa-emergency-eject-min-silence-ms` | `10000` (10 s) | Yes | Minimum real replication-progress silence (offsets/ACKs, not heartbeats) before a peer is eligible for emergency tombstone-budget ejection. |
| `aa-self-fence-on-quorum-loss` | `no` | Yes | Opt-in guardrail: if a node loses a strict majority of peers for 50% of `aa-peer-eject-timeout-ms` (`30 min` at default `1 h`), it fences local writes to reduce split-brain divergence. **Tradeoff:** favors safety over availability during partitions. |
| `aa-fenced-rejoin-policy` | `destructive` | Yes | Policy when an ejected peer rejoins: `destructive` wipes and full-syncs from healthy peers (safe default). `merge-post-gc` is opt-in and **risks resurrection** of keys/elements whose tombstones were purged while ejected — and is **refused** whenever live CRDT counters (PN-Counters or Hash embedded counters) exist on either side. |
| `aa-fenced-rejoin-dump-path` | `""` | Yes | Optional file path to write a pre-wipe quarantine RDB dump before a destructive rejoin (useful for post-mortem inspection). |

### Compatibility & Safety Opt-Ins

| Setting | Default | Mutable | What It Does & Tradeoff |
| :--- | :--- | :---: | :--- |
| `aa-lww-fallback-on-collections` | `no` | Yes | Opt-in LWW fallback on collections instead of failing closed when CRDT semantics are unavailable. **Tradeoff:** concurrent writes to the same collection can lose updates. |
| `aa-unsafe-nx-predicates` | `no` | Yes | Opt-in flag allowing `NX`-style conditional commands under async replication. **Tradeoff:** two deployments can both see "not exists" and succeed concurrently. |
| `aa-allow-v1-compat` | `no` | Yes | Must remain `no` when `aa-enabled yes` (rejected at startup). |

*(Internal debug/test flags also exist in `src/config.c` — `aa-debug-sim-fenced` and `aa-sim-fsync-hold` — and should not be enabled in production.)*

---

## 3. Operator Commands

| Command | Purpose |
| :--- | :--- |
| `AA PEER ADD <host> <port> [<shard_id>] [AUTH <user> <pass>]` | Register and initiate a receiver-initiated peering link to a remote deployment/shard. |
| `AA PEER LIST` | List configured peer links and connection states. |
| `AA STREAM LIST` | List tracked origin streams, active/fenced/retired status, `retired_hlc`, and `acked_hlc`. |
| `AA STREAM RETIRE <shard_id>` | Permanently retire a drained shard stream during scale-down so it stops blocking causal GC. |
| `AA EJECT <shard_id>` | Manually eject an unreachable peer from the causal GC quorum (forces rejoin via full sync). |
| `AA INFO` | Show Active-Active counters, `last_hlc`, `v_repl`/`v_repl2`, skew/borrow rejections, tie counts, and GC metrics. |
| `AA META <key>` | Inspect a key's (or tombstone's) stored HLC, `deployment_id`, and flags. |
| `AA RESET-LINEAGE FORCE` | Emergency operator command to reset zombie-fenced lineage state (use carefully — see [#13](https://github.com/deepakrn/valkey-active-active/issues/13)). |

---

## 4. Supported Data Structures & Workload Fit

When `modules/valkey_aa_crdt/valkey_aa_crdt.so` is loaded, standard commands intercept transparently:

| Type | Key Commands | Conflict Semantics | Notes & Caveats |
| :--- | :--- | :--- | :--- |
| **Strings** | `SET`, `MSET`, `DEL`, `UNLINK`, `PEXPIRE`, `PERSIST` | LWW on `(HLC, deployment_id)` | `12 B`/key metadata. Natural TTL expiry stays local (never broadcasts `DEL`). |
| **PN-Counter** | `INCR`, `DECR`, `INCRBY`, `DECRBY`, `INCRBYFLOAT` | Additive per `(deployment_id, epoch, replid_tag)` writer slot | Floats use `10^18` base-10 fixed-point (`±10^18`, 18 decimal digits) to avoid IEEE-754 drift. One-way int → float upgrade; see `#18 §5.1` for the `> 10^18` int vs. concurrent float limitation. |
| **Add-Wins OR-Set** | `SADD`, `SREM`, `SPOP` | Add-Wins per element dot | Compact intset up to 512 integers; removes keep tomb-dots until causal GC passes them. |
| **Field-LWW Hash** | `HSET`, `HMSET`, `HSETEX`, `HDEL`, `HINCRBY`, `HINCRBYFLOAT`, `HEXPIRE`, `HPEXPIRE`, `HPERSIST` | Per-field LWW + embedded PN-Counter on `INCR` fields | Compact listpack up to 512 fields (`<= 64 B`). Only counter-touched fields promote to `HF_PN`. |

- **Strong fit:** Geo-local sessions, user profiles & preferences, feature flags, caches, distributed counters/metrics, regional DR without write failover.
- **Poor fit / unsupported:** Strongly consistent locks, unique reservations, atomic multi-key transfers, **FIFO queues / exact-once ordered lists**, and **cross-region Pub/Sub** (asynchronous PA/EL replication cannot guarantee global ordering or single-delivery consumption without coordination).

---

## 5. Key Tradeoffs to Understand

| Area | Choice Made | Tradeoff |
| :--- | :--- | :--- |
| **Consistency** | Asynchronous PA/EL with HLC-based LWW & delta-state CRDTs | Zero cross-region write latency and writes survive partitions — but concurrent writes to the same scalar key can lose to the higher `(HLC, deployment_id)`, and cross-type clashes follow fixed rules ([#5](https://github.com/deepakrn/valkey-active-active/issues/5)). |
| **Memory & wire overhead** | `12 B` per live key (`deployment_id` only), `104 B` wire frame header | Saves ~172 MiB per 10M keys vs. storing 20 B `shard_id` per key; tiny writes pay a fixed 104 B header on the wire ([#119](https://github.com/deepakrn/valkey-active-active/issues/119)). |
| **Heterogeneous shard layouts** | Contiguous live byte streams (`PSYNC_AA`); slot filtering on `FULLSYNC_AA` only | Prevents silent drops from stale slot maps during `CLUSTER MIGRATESLOTS` — at the cost of redundant live frames when deployments have mismatched shard counts. |
| **Garbage collection** | Global `MIN` floor from 1 s `aa-ack` vectors | Safe across hubs and live resharding with zero extra query RPCs — but one stuck shard pauses GC for all shards until `1 h` silence eject or `256 MiB` emergency tombstone cap ([#15](https://github.com/deepakrn/valkey-active-active/issues/15), [#16](https://github.com/deepakrn/valkey-active-active/issues/16)). |
| **Long outages & counters** | `destructive` rejoin mandatory when counters exist on either side | Prevents double-counting or losing compacted increments — requires a full sync wipe instead of merging post-GC writes. |
| **Durability vs. latency** | `appendfsync always` holds outbound AA frames & ACKs until flushed | Prevents peers from acknowledging or GC'ing past un-flushed writes — increases replication latency and consumes up to `aa-max-outbound-hold-bytes`. |
| **Clock skew** | `+5 s` post-carry incoming skew gate | Protects healthy deployments from runaway clocks — a node whose own clock jumps `> +1 h` ahead requires a clean rebuild (fixing NTP alone cannot unwind a monotonic HLC; see [#4 §5.5](https://github.com/deepakrn/valkey-active-active/issues/4)). |
| **Tie-breaking** | Zero-RAM deterministic order (`Flush > Tombstone > CRDT > String`, type ID, canonical bytes) | Guarantees convergence on rare exact `(HLC, deployment_id)` ties without extra per-key RAM — winner is arbitrary when two strings tie identically ([#5](https://github.com/deepakrn/valkey-active-active/issues/5)). |

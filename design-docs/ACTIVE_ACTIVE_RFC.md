# RFC: Active-Active Multi-Region Replication and Conflict-Free Data Types

- **Status:** Proposed
- **RFC Number:** TBD (assigned upon pull request submission)
- **Authors:** Valkey Active-Active Contributors
- **Target Scope:** Core replication engine (`src/`), persistence formats (point-in-time RDB snapshots and AOF durability logs), Cluster Mode slot management, and loadable CRDT module (`modules/valkey_aa_crdt/`)

> Note: Core sections (Status, RFC Number, Abstract, Motivation, Design Considerations, Specification, and References) follow the archived [Valkey RFC template](https://github.com/valkey-io/valkey-rfc/blob/main/TEMPLATE.md). Compatibility, Alternatives Considered, Unresolved Questions, and Testing Plan are supplemental sections included for review completeness (`design-docs/README.md` imposes no strict template; brief rationale and roadmap notes are kept here for self-contained review). Terms and acronyms are defined in the glossary below or on first use.

## Abstract

This RFC proposes opt-in **Active-Active multi-region replication** for Valkey, enabling two or more geographically separated clusters (or standalone deployments) to accept local writes concurrently (targeting sub-millisecond local latency when `appendfsync always` is disabled) while converging deterministically after network delays, packet reordering, partitions, and local failovers.

The design keeps the core Valkey engine small by adding only shared multi-primary primitives: a **Hybrid Logical Clock (HLC)** for causal ordering, embedded per-key causal metadata, lineage-aware **pull-based** cross-region replication, unified intra-region high-availability (HA) framing, crash-safe persistence preambles, paced delete-marker (**tombstone**) garbage collection, and Cluster Mode slot isolation. Rich mergeable data structures—**PN-Counters** (positive-negative counters), **Add-Wins OR-Sets** (observed-remove sets), and **Field-LWW Hashes** (per-field Last-Writer-Wins hashes)—live in a separately loadable **Conflict-Free Replicated Data Type (CRDT)** module connected through a narrow, versioned module application binary interface (ABI).

## Terminology and Acronyms

| Term | Definition |
| :--- | :--- |
| **ACL** | Access Control List — Valkey's per-user command and key authorization rules. |
| **AOF** | Append-Only File — Valkey's write-ahead durability log. |
| **CAP / PACELC** | Distributed-systems trade-off models: **C**onsistency, **A**vailability, **P**artition tolerance; **E**lse **L**atency vs **C**onsistency. Under **PA/EL**, during a network partition the system favors availability over linearizability; otherwise it favors low latency over cross-region strong consistency. |
| **CI** | Continuous Integration — automated build and test checks run on changes. |
| **CME** | Cluster Mode Enabled — Valkey sharding across 16,384 hash slots. |
| **CRC / CRC64** | Cyclic Redundancy Check (64-bit) — checksum detecting file or header corruption. |
| **CRDT** | Conflict-Free Replicated Data Type — a data structure whose concurrent updates merge deterministically (commutative, associative, idempotent) without central coordination. |
| **FIFO** | First-In, First-Out — queue ordering where the oldest entry commits or drains first. |
| **Field-LWW Hash** | A Hash CRDT that tracks causal timestamps per field (plus embedded per-field counters for numeric increments) instead of replacing the entire hash on conflict. |
| **FNV-1a** | Fowler–Noll–Vo 64-bit non-cryptographic hash used to compress a 40-byte hexadecimal run ID into a compact 64-bit tag inside CRDT metadata. |
| **HA** | High Availability — intra-region primary/standby replication and automatic local failover. |
| **HLC** | Hybrid Logical Clock — a 64-bit timestamp pairing physical milliseconds (upper 48 bits) with a logical counter (lower 16 bits) to order events across skewed clocks. |
| **LE** | Little-Endian — multi-byte integer encoding storing the least significant byte first. |
| **LRU / LFU** | Least Recently Used / Least Frequently Used — cache eviction policies under memory pressure. |
| **LWW** | Last-Writer-Wins — conflict resolution keeping the value with the highest `(HLC, origin_id)` pair. |
| **mTLS / X.509** | Mutual Transport Layer Security using X.509 certificates to authenticate both client and server endpoints. |
| **NTP** | Network Time Protocol — operating-system wall-clock synchronization. |
| **NVMe-PR** | NVMe Persistent Reservations — hardware-enforced block-storage fencing preventing two hosts from writing to the same shared disk simultaneously. |
| **OR-Set** | Add-Wins Observed-Remove Set — a Set CRDT tagging each addition with a unique causal "dot"; removals delete only observed dots so a concurrent add wins over a remove. |
| **PID** | Process Identifier — OS-assigned ID of a running server process. |
| **PN-Counter** | Positive-Negative Counter — a Counter CRDT storing separate monotonically growing increment (`P`) and decrement (`N`) totals per writer so concurrent edits sum without loss. |
| **RAM** | Random-Access Memory — volatile host memory holding Valkey's active dataset. |
| **RDB** | Valkey's compact point-in-time binary snapshot format. |
| **RLE** | Run-Length Encoding — compact text representation of a 16,384-slot bitmap (for example, `0-5460,5500,5502-5510`). |
| **RTT** | Round-Trip Time — elapsed network latency for a request and its reply. |
| **TCP** | Transmission Control Protocol — reliable byte-stream transport used for Valkey connections. |
| **TLA+** | Temporal Logic of Actions — formal specification language and model checker for concurrent protocols. |
| **TLS** | Transport Layer Security — encrypted network transport protocol. |
| **Tombstone** | A lightweight record marking an explicitly deleted key (or CRDT element) so delayed older writes arriving later cannot resurrect it. |
| **TTL** | Time-to-Live — automatic key expiration time. |
| **VM** | Virtual Machine — isolated virtualized host running one or more server processes. |
| **WAN** | Wide-Area Network — cross-region network links, typically 30–150 ms round-trip latency. |

## Motivation

Standard Valkey replication assumes a single primary server accepts every write, appends raw commands (`SET`, `DEL`, `INCR`, and so on) to one ordered stream, and pushes that stream to read-only standbys. Every one of those assumptions breaks when multiple geographic regions accept writes simultaneously:

1. **No single arrival order:** If Region A and Region B update the same key within the same millisecond, each sees its own write first and the remote write second. Replaying raw commands without causal timestamps leaves both regions permanently diverged.
2. **Destructive full resynchronization:** Standard full sync replaces a lagging replica's entire database. On a multi-primary peer, wiping local state during routine catch-up would destroy local writes accepted during a transient disconnect.
3. **Deleted-key resurrection:** Removing a key completely leaves no evidence that it was deleted. An older write still crossing the WAN sees an empty slot and brings the key back ("zombie resurrection").
4. **Intra-region failover forks:** If a primary writes an entry, sends it across the WAN, and crashes before its local standby receives it, the newly promoted standby starts from an earlier offset. Without explicit lineage tracking, the remote region holds an unmerged orphan write while the new primary continues writing on a diverging branch.
5. **Multi-region relay loops:** In hub-and-spoke, ring, or partial-mesh deployments spanning three or more regions, forwarding updates without explicit loop prevention sends writes cycling indefinitely.
6. **Whole-key overwrites lose concurrent edits:** On counters, sets, and large hashes, overwriting the entire key discards concurrent updates and wastes WAN bandwidth sending full values for single-field edits.

### Goals

- **Local write latency (no WAN wait):** Client reads and writes complete locally without waiting on cross-region round trips (targeting sub-millisecond latency when `appendfsync always` is disabled; durable fsync adds local disk latency when enabled); WAN replication is asynchronous.
- **Strong eventual convergence:** Once partitions heal and queues drain, all regions converge to the exact same state regardless of reordering, duplication, delays, or local failovers.
- **Incremental resume across routine local failovers:** Up to 8 consecutive clean intra-region failovers resume incrementally from the rolling replication buffer without full-database snapshot storms.
- **Bounded memory and strict durability safety:** Finite caps on replication buffers, tombstones, hold queues, and concurrent snapshots protect healthy regions during prolonged outages or slow-disk events; strict fsync modes never replicate writes ahead of confirmed disk commits.
- **Topology and sharding independence:** One protocol supports full meshes, hub-and-spoke relays, one-way rings, and asymmetric Cluster Mode shard counts with live slot migration.
- **Minimal core footprint:** Complex CRDT structures stay outside `src/` in a loadable module using a narrow, versioned ABI.

### Non-Goals

- **Cross-region linearizability or global distributed locks:** Achieving strong consistency across continents during partitions violates CAP/PACELC latency bounds; commands requiring global uniqueness (such as `SET NX`) fail closed by default.
- **Atomic cross-key multi-region transactions:** Replicating multi-key transactions atomically across independent primaries requires distributed locks or consensus protocols outside this proposal.
- **Global eviction propagation:** Local `maxmemory` evictions are intentionally not broadcast as global deletes; authoritative Active-Active databases require `noeviction`.
- **Replacing single-region durable storage:** Cross-region convergence layers above local RDB/AOF persistence and optional regional shared storage rather than replacing them.
- **Cross-region Cluster Bus gossip:** Valkey's Cluster Bus assumes one primary per hash slot and remains strictly intra-region.

## Design Considerations

### Layered Architecture and Minimal Core

To avoid inflating core Valkey maintenance cost, responsibilities are split into three layers:

1. **Core Active-Active Engine (`src/`):** Adds HLC ordering, embedded per-key causal metadata, fail-closed command gating, tombstones, absolute TTL metadata, lineage-aware pull replication, unified local standby framing, crash-safe RDB/AOF preambles, and slot-scoped cluster integration. Alone, the core supports whole-key LWW semantics (strings, deletes, expirations) while rejecting non-convergent writes.
2. **Loadable CRDT Module (`modules/valkey_aa_crdt/`):** Implements PN-Counters, Add-Wins OR-Sets, and Field-LWW Hashes behind the versioned module ABI. Concurrent edits merge mathematically and ship compact operation deltas rather than full-key snapshots. Future CRDT types (such as lists, sorted sets, or documents) can plug into the same ABI without modifying `src/`.
3. **Local and Regional Durability (Underneath):** RDB snapshots, AOF logs with mandatory RDB preambles, atomic lineage persistence (`aa-lineage.conf`), and optional regional shared block storage provide crash durability inside each region independently of WAN replication.

### Why Pull-Based Replication Instead of Push

Every Active-Active primary opens outbound replication connections to pull changes from the remote primaries whose data it needs, rather than waiting for senders to push updates:

- **Natural backpressure:** When a receiver's disk slows or its durable hold queue approaches capacity, it pauses reading from the inbound pull data stream without blocking senders from serving other regions.
- **Asymmetric slot subscriptions:** In Cluster Mode with different shard counts per region, each shard inspects its own 16,384-slot map and pulls strictly from remote shards with overlapping slots.
- **Operational fit:** Pull links reuse Valkey's existing authentication, TLS, ACL, firewall, and virtual-IP conventions.

### Comparison with Existing Replication Patterns

| Property | Standard Valkey Replication | Single-Region Cluster Mode | Proposed Active-Active |
| :--- | :--- | :--- | :--- |
| Concurrent writable regions | 1 primary | 1 primary per slot | All participating regions |
| Wire unit | Raw commands | Raw commands | Canonical causal envelope (`AAFRAME`) |
| Catch-up after failover | Offset + `replid` (`+CONTINUE`) | Offset + `replid` (`+CONTINUE`) | Offset + `replid` + epoch + 8-entry lineage ring |
| Lagging peer recovery | Destructive full sync | Destructive full sync | Non-destructive merge (destructive only post-ejection) |
| Delete handling | Removed immediately | Removed immediately | Causal tombstones with paced GC quorum |
| Multi-region write latency | WAN RTT for non-local clients | WAN RTT for non-local clients | Local (no WAN wait; disk fsync applies if `appendfsync always`) |
| Consistency class | Single-primary async | Single-primary async | PA/EL (strong eventual convergence) |

### Accepted Consistency Boundaries (PA/EL Trade-Offs)

Because WAN round trips typically span 30–150 ms, staying available for local writes during partitions places this system squarely in the **PA/EL** quadrant of **CAP** (Consistency, Availability, Partition tolerance) and **PACELC** (if Partition, Availability vs Consistency; Else, Latency vs Consistency). Rather than hiding fundamental limits behind fragile heuristics, six boundaries are stated explicitly as part of the contract:

1. **No cross-region linearizability or global uniqueness:** Asynchronous multi-primary replication cannot grant globally exclusive locks (`SET NX`) or enforce unique-key invariants across partitions without waiting on WAN consensus. Those workloads belong on single-primary or consensus-backed systems. Commands that cannot converge safely fail closed with `-ERR command '<name>' is not convergent in active-active mode`.
2. **Bounded inline value revival on `PERSIST` (`10 KiB`):** When a key expires locally in one region while another region concurrently runs `PERSIST` (or extends TTL), the sender attaches the key's value inline up to `aa-ttl-inline-value-bytes` (default `10240` bytes) so the receiver can revive an already-expired key. Above 10 KiB, sending full values on every TTL adjustment would risk saturating WAN bandwidth, so only a lightweight TTL update is sent.
3. **No tombstone broadcast on `maxmemory` eviction:** Propagating local cache evictions as global deletes would turn a single region's memory spike into worldwide data loss. Evicted keys remain alive on peers and reappear locally after a full sync. Authoritative Active-Active databases must configure `noeviction`; LRU/LFU eviction is appropriate only for disposable caches.
4. **No cross-key serializable transactions or arbitrary scripts:** `MULTI`/`EXEC`, `MSET`, and Lua scripts (`EVAL`/`EVALSHA`/`FCALL`) cannot hold cross-region locks. Multi-key commands replicate key-by-key, and non-convergent scripts fail closed. Remote readers can briefly observe one key updated before another.
5. **Write skew and cross-region read-your-writes:** Applications checking invariants spanning multiple keys (for example, `checking + savings >= 0` across two separate keys withdrawn concurrently in two regions) can experience write skew. Writing in Region A and immediately reading in Region B before WAN transit completes returns the prior value (and bouncing between regions can cause non-monotonic reads). Applications should route user sessions stickily to a home region and co-locate coupled attributes inside a single Field-LWW Hash.
6. **Irreversible upgrade format boundary:** For optional rolling upgrades from an earlier pre-upstream Active-Active frame format (not present in standard Valkey releases) with `aa-allow-v1-compat yes`, failover behavior reflects the earlier format's subset until every node runs protocol version `2`. Once the server persists lineage preamble records (RDB opcode `236`), slot-scoped flush records (`235`), or current CRDT state records, older binaries cannot read those files—creating a one-way rollback boundary mitigated by pre-upgrade snapshots and staged verification.

## Specification

### 1. Request Lifecycle and Durable Write/Ack Pipeline

```mermaid
flowchart LR
    C["Local Client Write"] --> G["1. Admission Gate<br/>(fence, hold cap, cmd class)"]
    G --> H["2. HLC Assignment<br/>(48b ms + 16b counter, 500ms borrow cap)"]
    H --> M["3. Execute & Embed Meta<br/>(LWW or CRDT Module ABI)"]
    M --> F["4. Build Canonical Frame<br/>(AAFRAME, little-endian, immutable offset)"]
    F --> B["Rolling Backlog<br/>(16 MiB/origin, 256 MiB total)"]
    F --> A["Local AOF / Hold Queue<br/>(aaHoldBatch, 64 MiB cap)"]
    F --> S["Local Standby HA Stream<br/>(local-HA flag, byte-identical)"]
    M --> OK["Return OK (target local < 1 ms;<br/>after durable commit if appendfsync always)"]
    A --> DC["Durable Commit Callback<br/>(monotonic batch seq)"]
    DC -.->|"if appendfsync always"| OK
    DC -->|"release >= durable_offset"| P["Remote Peer Pull"]
    P --> V["4-Step Validation Pipeline"]
    V --> MG["Deterministic Merge<br/>+ Client Tracking Invalidate"]
    MG -->|"control socket (never paused)"| ACK["REPLCONF aa-ack<br/>(honest applied HLC + sync-gen)"]
    ACK --> GC["Tombstone GC Horizon"]
```

On the read path, local reads (`GET`, `HGET`, `SMEMBERS`, etc.) execute straight from in-memory state in under 1 ms with zero WAN calls and zero extra metadata decoding on the hot path.

### 2. Replication Lineage and the Four Orthogonal Identities

Overloading a single identifier for multiple roles causes subtle distributed bugs (for example, wrapping a shard ID into a 64-bit hop bitmask collides past 64 shards, or tracking byte offsets without a primary run ID masks diverging histories). Every Active-Active shard separates **four orthogonal identities**:

1. **Logical Shard ID (`origin_id`, `1..65534`):** Globally unique per logical shard across all regions. Remains constant across local hardware replacements and HA failovers (for example, Region A Shard 1 keeps `origin_id = 1` when its standby promotes). Distinct shards in the same region never share an ID.
2. **Primary Run ID (`origin_replid`, 40 lowercase hex chars):** Matches Valkey's replication run ID concept. Rotates to a fresh random value on every promotion to primary. Pairing `(origin_id, origin_replid, origin_offset)` prevents silent offset aliasing when an old primary and a newly promoted standby both write frames overlapping the same byte range.
3. **Failover Generation (`failover_epoch`, 64-bit unsigned integer):** Strictly increasing counter persisted across snapshots, AOF logs, and `aa-lineage.conf`. Unlike Valkey's Cluster Bus `currentEpoch` (which does not exist in standalone mode, resets on `CLUSTER RESET HARD`, and can advance without consensus on manual takeover), `failover_epoch` is tracked independently and bumped to `max(persisted_epoch, cluster_currentEpoch) + 1` on promotion.
4. **Region Routing Slot (`hop_slot`, `0..63` or overflow `255`):** Identifies a routing region for the 64-bit `seen_mask` loop-prevention bitmask, decoupled from `origin_id`. When `aa-hop-slot` is unset (`-1`), it normalizes to the overflow sentinel `255` (never derived via modulo on `origin_id`). For topologies exceeding 64 regions, frames append a wire-only overflow trail (`hop_trail`) of up to 128 visited 16-bit unsigned shard IDs without altering canonical offsets.

#### Canonical Replication Envelope (`AAFRAME`)

All multi-byte integers on the wire and on disk use **explicit little-endian** encoding. Every mutation—overwrite, expiration update, delete tombstone, CRDT delta, CRDT state, slot-scoped flush, or inline AOF lineage checkpoint—is wrapped in an `AAFRAME` carrying an 80-byte fixed header:

| Byte Range | Field | Purpose |
| :--- | :--- | :--- |
| `0` | `ver` | Protocol frame version identifier (`2` for canonical frames). |
| `1` | `op_type` | Operation code: `0x01` LWW write, `0x02` TTL-only, `0x03` tombstone, `0x04` CRDT delta, `0x05` CRDT state, `0x06` slot/DB flush epoch, `0x07` inline AOF lineage checkpoint. |
| `2..3` | `origin_id` | Globally unique logical shard ID (`1..65534`). |
| `4..5` | `dbid` | Target logical database index. |
| `6..7` | `flags` | Low byte: frame flags (`KEEPTTL`, `HAS_PREV_HLC`, `LOCAL_REPL_ONLY`, `FORCE_STATE`, `HAS_VAL_HLC`, wire-only `HAS_HOP_TRAIL`, `SPLIT_RECONCILED`, wire-only `LOCAL_HA_REPL`). High byte: `crdt_type_id` (`0` for native core types). |
| `8..15` | `hlc` | 64-bit Hybrid Logical Clock timestamp assigned at the origin. |
| `16..23` | `seen_mask` | 64-bit bitmask of visited routing regions (`0..63`). |
| `24..31` | `failover_epoch` | Origin writer's persisted failover generation. |
| `32..39` | `origin_offset` | Canonical exclusive byte end-offset assigned once by the origin. |
| `40..79` | `origin_replid` | Origin writer's 40-byte lowercase ASCII hex run ID. |

Optional bulk-string arguments precede the command payload when enabled by flags:
- `prev_hlc` (8 B LE) when `HAS_PREV_HLC` is set.
- `val_hlc` (8 B LE) when `HAS_VAL_HLC` is set (protects CRDT metadata during cross-type clashes).
- `hop_trail` (`2 * K` B LE, `1 <= K <= 128`, even byte length `2..256`) when `HAS_HOP_TRAIL` is set.

**Canonical offset invariance:** `LOCAL_HA_REPL` and `HAS_HOP_TRAIL` are strictly wire-only flags stamped on socket write and excluded from the canonical bytes stored in the rolling backlog. Relays never modify `origin_offset`, so a downstream peer's cursor stays compatible whether pulling directly or through a relay.

Inline `AA_OP_ORIGIN_LINEAGE` (`0x07`) frames carry `["LINEAGE", "<failover_epoch_dec>", "<vrepl2_csv>"]` (or `"-"` when empty). They are applied strictly during local AOF replay to raise `failover_epoch` and merge durable offsets (never lowering them) and are never relayed to peers.

For deployments upgrading from an earlier pre-upstream Active-Active frame format (not present in standard Valkey releases), setting `aa-allow-v1-compat yes` temporarily decodes 24-byte frames into canonical headers with `failover_epoch = 0`, `origin_offset = 0`, and an all-zero (`'0' * 40`) run ID sentinel (which never matches any active run ID), incrementing `aa_v1_downgrade_frames_total`. By default (`aa-allow-v1-compat no`), those frames are rejected fail-closed; greenfield Valkey deployments can leave all pre-upstream compatibility flags disabled.

### 3. Supported Multi-Region Topologies and Relay Invariants

```mermaid
flowchart TB
    subgraph Mesh["Direct Full Mesh (2-6 regions)"]
        M1["Region A"] <--> M2["Region B"]
        M2 <--> M3["Region C"]
        M1 <--> M3
    end
    subgraph Hub["Hub-and-Spoke Relay"]
        H["Regional Hub"] <--> S1["Spoke 1"]
        H <--> S2["Spoke 2"]
        H <--> S3["Spoke 3"]
    end
    subgraph Ring["One-Way Ring"]
        R1["Region A"] --> R2["Region B"]
        R2 --> R3["Region C"]
        R3 --> R1
    end
    subgraph Asym["Asymmetric Sharded Clusters"]
        A1["A1 (0..5460)"] -.-> B1["B1 (0..8191)"]
        A2["A2 (5461..10922)"] -.-> B1
        A2 -.-> B2["B2 (8192..16383)"]
        A3["A3 (10923..16383)"] -.-> B2
    end
```

Three invariants keep multi-hop relays safe:
1. **Immutable canonical offsets:** Relays store canonical bytes without wire-only trailers and preserve the originator's `origin_offset`.
2. **Independent per-link cursors:** A shard pulling the same origin through both a direct link and a relay tracks separate cursors per link so an early indirect frame cannot skip frames on the direct link.
3. **All-origin handshake validation:** When a spoke reconnects to a hub, the hub validates saved checkpoints for **every** origin routed through that link. If another spoke's traffic wrapped the hub's 16 MiB ring for that origin—even while the hub accepted zero local writes—the hub responds with a non-destructive full sync rather than silently skipping wrapped frames.

### 4. Source of Authority and Intra-Region HA Parity

Four authority planes stay strictly isolated:

| Authority Plane | Authoritative Source | Hard Boundary |
| :--- | :--- | :--- |
| Data write ordering | Originating primary + HLC + lineage | Local standbys never re-mint HLCs on replicated frames. |
| Local shard leadership | Regional Cluster Bus / local failover control plane | Cross-region Cluster Bus gossip is strictly forbidden (would demote remote primaries owning the same slots). |
| Cross-region membership | Peer configuration / regional discovery | Reject `REPLCONF aa-peer` on non-primary servers; enforce TLS and ACL auth. |
| Tombstone GC quorum | Pre-registered peer manifest + ejection timeout | Relays never fabricate causal acks from local wall clocks. |

#### Unified Standby Framing and the 8-Generation Failover History Ring

Primaries send the exact same canonical `AAFRAME` stream (with wire-only `LOCAL_HA_REPL` set) to local standby replicas and suppress duplicate raw-command propagation. Local standbys apply the original HLC, `origin_id`, `origin_replid`, and `failover_epoch` without re-minting timestamps, strip `LOCAL_HA_REPL`, and record byte-identical canonical frames in their own rolling backlog (default 16 MiB per origin, 256 MiB total per server).

Every origin tracks an **8-generation failover history ring** of `(replid, failover_epoch, start_offset, end_offset)`. On clean promotion, the standby archives the outgoing primary's cutover interval into the ring, rotates `origin_replid`, persists `failover_epoch + 1` atomically, and continues appending right after `end_offset`.

```text
8-Generation Failover History Ring (per origin; oldest slot overwritten on 9th clean failover)
+--------------------------------------------------------------------------------------------+
| [0] r0, ep=1, [0..400)   | [1] r1, ep=2, [400..900) | ... | [7] r7, ep=8, [4100..5000)     |
+--------------------------------------------------------------------------------------------+
                                  ^
   Peer at (r1, ep=2, off=750) <= 900  --> Case 2: +CONTINUE_AA (incremental resume)
   Peer at (r1, ep=2, off=980) >  900  --> Case 3: +FULLRESYNC_AA ... FORK (orphan tail)
Active generation: r8, ep=9, appending at offset >= 5000
```

```mermaid
flowchart TD
    REQ["Incoming PSYNC_AA<br/>(peer_orig, peer_replid, peer_epoch, checkpoints)"]
    REQ --> Z{"Any checkpoint matches self origin_id<br/>with epoch > local failover_epoch?"}
    Z -->|Yes| C5["Case 5: Zombie Primary Detected<br/>Set aa_sim_fenced=1 (zombie write-fence flag);<br/>reject writes; reply -AAFENCED_ZOMBIE"]
    Z -->|No| E{"Peer marked reintegration_fenced?"}
    E -->|Yes| C6F["Case 6b: Ejected Peer<br/>Reply -AAFENCED FULLSYNC_AA required<br/>(stay fenced until RDB + sync-gen ack)"]
    E -->|No| M{"Check ALL routed origin checkpoints"}
    M -->|"Active replid & epoch,<br/>offset inside backlog"| C1["Case 1: Fast Resume<br/>+CONTINUE_AA (zero snapshot)"]
    M -->|"Matches 8-gen history ring<br/>& offset <= cutover end_offset"| C2["Case 2: Clean Failover Resume<br/>+CONTINUE_AA with new replid/epoch"]
    M -->|"Matches history ring<br/>& offset > cutover end_offset"| C3["Case 3: Forked Tail Detected<br/>+FULLRESYNC_AA ... FORK<br/>+ trigger reverse pull"]
    M -->|"Unknown replid &<br/>peer_epoch >= prev_epoch"| C4["Case 4: Diverged Branch<br/>+FULLRESYNC_AA ... FORK<br/>+ bidirectional recovery"]
    M -->|"Any routed origin offset<br/>evicted from rolling ring"| C6W["Case 6a: Backlog Wrapped<br/>+FULLRESYNC_AA ... SYNC<br/>(non-destructive merge)"]
```

#### Split-Brain Fork Recovery and Crash Safety

When a primary accepts writes, streams them across the WAN, and crashes before its local standby receives them, the promoted standby branches at an earlier cutover offset. Four rules drive convergence across all regions and standbys:

1. **Reverse pull on fork detection:** On Case 3 (`offset > cutover`) or Case 4 (unknown branch with `epoch >= prev_epoch`), the new primary replies with `+FULLRESYNC_AA ... FORK` (delivering its new writes) and simultaneously resets its own outbound pull link to that peer to request a reverse non-destructive snapshot—retrieving the orphan writes even if its outbound link appeared healthy.
2. **One-way ring recovery with loop and wrap safety:** In a unidirectional ring where the new primary cannot pull directly from the peer holding orphans, the peer receiving `FORK` re-tags forked frames past `cutover` with `SPLIT_RECONCILED` and relays them around the ring. If the ring buffer's oldest retained offset has already passed `cutover`, the node triggers ring-forwarded snapshot recovery and increments `fork_orphan_ring_evicted_total`. On chordal rings (rings with shortcut edges), Step 2 deduplicates on `(origin_id, origin_replid, origin_offset, is_split_reconciled)` so a reconciled frame bypasses echo suppression at most once per vertex and cannot cycle indefinitely.
3. **Propagation to standbys and third regions:** Merged winning orphan writes are written to the local AOF, local standbys, and the active generation's stream so lagging third regions resuming below `cutover` still receive them.
4. **Crash-safe pending-recovery flag:** `force_fullsync_peers` is persisted atomically in `aa-lineage.conf` and cleared only after the `SPLIT_RECONCILED` merge commits durably to the local AOF and receives a local standby HA `REPLCONF ACK`. A double crash mid-recovery automatically re-triggers the reverse pull on restart.

### 5. Hybrid Logical Clock (HLC) Ordering, Borrow Safety, and Skew Protection

Each server maintains a 64-bit HLC packing 48 bits of Unix milliseconds and a 16-bit logical counter (`0..65535`). Total ordering compares `(hlc, origin_id)` lexicographically, with `(failover_epoch, origin_replid)` separating same-origin split-brain forks.

- **Local write borrow budget (fail-closed):** When burst throughput exceeds 65,536 writes per millisecond or local wall time steps backward under NTP correction, the logical counter borrows into future milliseconds up to `aa-max-hlc-borrow-ms` (default `500` ms). If the borrow budget is exhausted, the server **never sleeps on the event loop and never returns a duplicate timestamp**; it fails the local write closed with `-TRYAGAIN HLC borrow budget exhausted` and increments `borrow_stalls_total`.
- **Remote clock-skew check (post-carry):** When merging an incoming remote HLC, the server checks that the merged timestamp stays within `now_ms + aa-max-clock-skew-ms` (default `5000` ms) **after** applying any logical-counter carry overflow into the physical millisecond bits—without mutating local `last_hlc` on failure. On rejection, it increments `skew_rejections_total`, sends `REPLCONF aa-skew <origin> <hlc>`, leaves the stream cursor untouched, clears buffered pipelined frames, closes the link cleanly, and reconnects using jittered exponential backoff (`500 ms` up to `30 s`).

### 6. Incoming Stream Validation: Four-Step Safety Pipeline

Every arriving `AAFRAME` passes through an ordered pipeline before mutating memory:

1. **Pre-gate (ejected-peer fence):** Drops live frames from any peer still marked ejected, and drops ejected-path frames at or below `gc_floor_hlc`.
2. **Step 1 (lineage echo, zombie, and orphan check):** When the frame's `origin_id` matches this server's `origin_id`:
   - If the frame's `failover_epoch` exceeds this server's `failover_epoch`, trigger zombie fencing (set `aa_sim_fenced = 1`, the zombie-primary write-fence flag), drop replication links, and reject writes.
   - If the frame's `(origin_replid, origin_offset)` matches this server's active run, previous run at or below `second_replid_offset`, or any of its 8 clean failover history intervals, drop it as a normal echo.
   - Otherwise (non-matching branch at or below the current epoch), admit it as a genuine split-brain orphan, merge it, and broadcast the winning state.
3. **Step 2 (bounded deduplication and cursor):** Deduplicates per `(origin_id, origin_replid)` using a contiguous byte watermark plus a bounded out-of-order set keyed by `(origin_offset, is_split_reconciled)` capped at `aa-dedup-max-entries` (default `65536`). If the out-of-order set overflows, leave the cursor unchanged and reset the link cleanly rather than silently dropping entries or exhausting RAM. The cursor advances monotonically only after Step 4 succeeds.
4. **Step 3 (loop stopper):** Drops any frame whose `seen_mask` already has this region's `hop_slot` bit set (when `0..63`), or whose `hop_trail` already contains this server's `origin_id`. On outbound relay, if `hop_slot == 255` or `HAS_HOP_TRAIL` is already set, append this server's `origin_id` (if the trail reaches 128 hops, drop the relay and log a warning).
5. **Step 4 (clock skew, slot ownership, and zero-hole abort):** Rejects frames exceeding `aa-max-clock-skew-ms` (post-carry) or targeting a hash slot this shard no longer owns. Crucially, on rejection the receiver sends `REPLCONF aa-skew` or `REPLCONF aa-moved`, **halts parsing of all subsequent pipelined frames in the TCP receive buffer**, clears the buffer, and closes the connection so reconnection resumes from the exact rejected offset with zero silent gaps.

### 7. Zombie Primary Fencing and Atomic Lineage Persistence

Whenever a server learns of a strictly higher `failover_epoch` for its own `origin_id` (via `AAFRAME`, `PSYNC_AA`, or RDB preamble `236`), it activates `aa_sim_fenced = 1` (the zombie-primary write-fence flag):

- Rejects client writes at command admission—including rejecting `EXEC`, `EVAL`, `EVALSHA`, and `FCALL` at entry of command dispatch (exempting admin and read-only commands) and re-checking per subcommand inside execution so already-queued transactions cannot slip past fencing.
- Drops peer replication links and replies `-AAFENCED_ZOMBIE <origin> <epoch>`.

To avoid reusing a prior epoch after a crash immediately following promotion, every promotion persists `aa-lineage.conf` **before** accepting the first client write or emitting the first `AAFRAME`:

- Writes a temporary file (`temp-aa-lineage-<pid>-<rand>.conf`), flushes, calls `fsync(fd)`, closes, atomically renames over `aa-lineage.conf`, and calls `fsync(dir_fd)`.
- Stores `version 1`, `origin_id`, `failover_epoch`, `prev_failover_epoch`, `origin_replid`, `origin_replid2`, `second_replid_offset`, `gc_floor_hlc`, up to 8 `hist` entries, `force_fullsync_peers`, `fenced_peers`, optional `zombie_fenced` and `sim_fenced` flags (defaulting to `0` if absent so restarts cannot silently clear an active zombie fence), and a trailing 16-hex Valkey `crc64(0, ...)` checksum covering all preceding bytes.
- Strict parser rejects unknown keys, duplicate keys, missing required keys, bad version, history count mismatch, or CRC mismatch.
- On boot, reconciles `failover_epoch = max(aa-lineage.conf, RDB 236, AOF #HDR max, cluster currentEpoch)` and keeps `server.replid` synchronized with `origin_replid`. If `aa-lineage.conf` is missing or corrupt in a non-empty Active-Active data directory (existing non-empty `rdb_filename` or AOF base/incr files), the server refuses to boot fail-closed.

### 8. Paced Tombstone Garbage Collection and Safe Long-Outage Rejoin

```mermaid
stateDiagram-v2
    [*] --> Healthy
    Healthy --> Alerted: silent at least 25 pct of eject timeout (15 min default)
    Alerted --> Healthy: valid REPLCONF aa-ack received
    Alerted --> Ejected: silent at least eject timeout (1 h default)
    Healthy --> Ejected: tombstone mem at least 256 MiB - max 1 per cycle, 5s cooldown, 10s silent
    Ejected --> Rejoining: peer reconnects - FULLSYNC_AA required
    Rejoining --> Rejoining: quorum check, optional dump, chunked snapshot
    Rejoining --> Healthy: full RDB loaded AND matching sync-gen ack
    Rejoining --> Ejected: disconnect before completion - remains fenced
```

1. **Honest causal acks and pre-registered manifests:** Peers report the highest remote HLC truly applied (never advancing it with unrelated local wall-clock time). All expected peers are pre-registered at boot (`aa-cluster-peers`) starting at ack `0`, so an unbooted peer is never ignored when computing `stable_horizon_hlc`.
2. **Paced single-peer emergency eviction:** When tombstones hit `aa-max-tombstone-bytes` (default `256 MiB`), cleanup checks with a single `if` (never a `while` loop that could eject every healthy peer in one tick while asynchronous freeing drains gradually). At most **one** peer is evicted per GC cycle, only when no drain is in progress, at least `aa-eject-cooldown-ms` (`5000 ms`) elapsed since the last ejection, and the oldest peer has been silent for at least `aa-emergency-eject-min-silence-ms` (`10000 ms`).
3. **Safe destructive rejoin (default):** Returning ejected peers trigger destructive replace only after verifying the snapshot source holds majority `active_in_quorum` or the highest reachable `gc_floor_hlc` (preventing a stale isolated hub from wiping fresher data). When `aa-fenced-rejoin-dump-path` is set, the returning node writes a pre-wipe quarantine RDB dump for audit or business-level reconciliation before clearing local memory. Operators who prefer refusing offline writes over discarding them can enable `aa-self-fence-on-quorum-loss yes` (switching to read-only after half the ejection timeout of total peer silence).
4. **Non-destructive merge restriction:** Setting `aa-fenced-rejoin-policy merge-post-gc` is rejected fail-closed with `-ERR merge-post-gc rejoin policy is unsupported with PN-Counter CRDT loaded` when a PN-Counter is registered, because cumulative `P`/`N` totals cannot distinguish pre-delete from post-delete increments without a per-write journal.
5. **Completion-gated unfencing:** `reintegration_fenced` stays `1` across every handshake and resume code path until the entire snapshot finishes loading **and** the peer echoes the matching `sync-gen` in `REPLCONF aa-ack`. A drop at 99% leaves the peer fenced.

#### Illustrative 24-Hour Regional Outage Timeline

- **Minute 0:** Region C loses WAN links. All three regions stay locally writable without WAN waits.
- **Minutes 1–15:** If connectivity heals within the 16 MiB ring, Region C resumes incrementally with zero full sync.
- **Minute 15 (25% of 1 h timeout):** Early operator alert fires—45 minutes before ejection risk.
- **Minute 60:** Region C crosses `aa-peer-eject-timeout-ms` (`3600000 ms`). Regions A and B mark C ejected, advance `gc_floor_hlc`, and reclaim tombstone RAM. (If C enabled `aa-self-fence-on-quorum-loss`, C became read-only at Minute 30.)
- **Hour 24:** Links heal. Region C verifies majority quorum / highest floor, optionally saves a quarantine dump, pulls a chunked snapshot (capped at 2 concurrent full syncs), stays fenced until snapshot load + matching `sync-gen` ack complete, and rejoins live streaming with zero deleted-key resurrection.

### 9. Backpressure, Strict Disk Durability, and Bounded Memory

- **Bounded durable hold queue (`aaHoldBatch`):** When AOF persistence is enabled with `appendfsync always`, outbound frames enter a bounded FIFO hold list (`aa-max-outbound-hold-bytes`, default `64 MiB`), each stamped with a monotonic batch sequence number, origin end-offset, and HLC watermark. `durable_offset` and `durable_hlc_watermark` advance **only** inside the durable commit callback for batches that actually succeeded—never advancing past a partial disk-flush error (under `appendfsync everysec`, `durable_offset` likewise advances only once background fsync succeeds). Incremental `PSYNC_AA` replay is capped at `durable_offset` when fsync-gated. If a severe disk stall fills the 64 MiB hold queue, new local writes fail closed with `-ERR AA AOF durable hold cap exceeded` (checked atomically at `EXEC` entry for transactions).
- **Anti-deadlock control-socket rule:** When backpressure fills the hold queue, the server pauses event-loop read notifications strictly on inbound pull *data* sockets and **never** pauses reads on outbound peer *control* sockets carrying `REPLCONF aa-ack`, `aa-skew`, and `aa-moved`. That prevents two regions experiencing simultaneous slow disks from starving each other's acknowledgments into false ejections.
- **Dedicated peer output buffer class:** Outbound peer links use a dedicated client output buffer class (`client-output-buffer-limit aa-peer 512mb 128mb 60`), excluded from client eviction and `maxmemory` accounting.
- **Snapshot storm protection & oversized frames:** Outbound full syncs are capped at `aa-max-concurrent-fullsyncs` (default `2`) using chunked streaming with `repl-timeout` (`60 s`) reclamation. If a single canonical frame exceeds half of `aa-origin-backlog-size` (`> 8 MiB` at default `16 MiB`), the backlog advances `end_offset += canonical_len`, resets `start_offset = end_offset`, and increments `aa_backlog_oversize_reset_total` rather than dynamically doubling RAM.

### 10. Crash-Safe Persistence (RDB and AOF)

Active-Active snapshots use RDB format version `82` (`RDB_VERSION_AA`). All new RDB opcodes stay at or below `241` to avoid colliding with existing Valkey opcodes (`242` and above) and use explicit little-endian encoding:

| RDB Opcode | Name | Role |
| :---: | :--- | :--- |
| `235` | `RDB_OPCODE_AA_DB_EPOCH_V2` | Slot-scoped flush epoch metadata: 2,048-byte sender slot bitmap, DB epoch, flush HLC/origin, and per-slot `(slot, flush_hlc, flush_origin, flush_epoch)` tuples (22 B each). Under merge, sweeps strictly `sender_slots ∩ myself_slots`. |
| `236` | `RDB_OPCODE_AA_ORIGIN_LINEAGE` | Preamble written **before** any `SELECTDB`: local origin ID, failover epochs, run IDs, `second_replid_offset`, `gc_floor_hlc`, up to 8 history entries, peer fencing/quorum/ack/`sync_gen` table (omitted on slot-filtered sync), replication vector, optional 2,048-byte slot filter bitmap, and a forward-skip reserved trailer length. |
| `237` | `RDB_OPCODE_AA_TTL_META` | Frozen per-key TTL causal metadata layout. |
| `238` | `RDB_OPCODE_AA_DB_EPOCH` | Optional read-only compatibility decoder for earlier pre-upstream unversioned flush records (never emitted by protocol version `2`). |
| `239` | `RDB_OPCODE_AA_REPL_VECTOR` | Optional read-only compatibility decoder for earlier pre-upstream replication vectors (suppressed on write when `aa-proto-version == 2`; never overwrites local origin offsets during merge). |
| `240` | `RDB_OPCODE_AA_TOMBSTONE` | Explicit key delete tombstones (filtered by slot bitmap on slot-filtered full sync). |
| `241` | `RDB_OPCODE_AA_KEY_META` | Frozen per-key causal metadata layout (`ver=1`). |

- **Merge safety rules:** Under snapshot merge (`RDBFLAGS_AA_MERGE`), incoming preamble `236` never overwrites the local origin's `offset` or `durable_offset`; if the preamble's local `origin_id` matches this server and its `failover_epoch` is strictly higher, zombie fencing triggers immediately; if `has_slot_filter == 1`, peer table overwrite is skipped. Any database entry lacking causal metadata during merge is rejected fail-closed rather than inventing an origin ID or minting a fresh HLC.
- **`valkey-check-rdb`:** Validates and skips opcodes `236` (including the reserved trailer) and `235` while preserving read-only checks for optional pre-upstream opcodes `238`/`239`.
- **Mandatory AOF RDB preamble:** Startup and `CONFIG SET` reject `aa-enabled yes` with `aof-use-rdb-preamble no`, because plain-text AOF rewrites drop empty databases holding tombstones, per-key HLC metadata, and TTL provenance. Before swapping a rewritten AOF manifest, the parent reconciles the rewrite child's preamble against live `failover_epoch` and appends an inline `AA_OP_ORIGIN_LINEAGE` (`0x07`) frame to the incremental AOF tail.
- **Dynamic, CRC64-gated AOF headers (`#HDR:v1;...`):** Built dynamically up to `65,536` bytes (`;vrepl2:` formatted as `<origin>=<40hex>:<epoch>:<applied_off>:<durable_off>,...`); if exceeded, `;vrepl2:` is omitted and written via an inline `0x07` frame. Recovery stages parsed offsets locally and commits them **only after** both header length bounds and CRC64 pass, protecting durable offsets from torn writes.
- **Object safety invariants:** Shared module objects are copied via the module type's duplication callback (or reused directly when unshared with reference count `1`), and debug builds assert that embedded causal metadata is present on every database insertion when `aa-enabled yes`.

### 11. Asymmetric Cluster Mode (CME) and Live Slot Migration

- **Overlap-only pull discovery:** Shards periodically inspect remote regional seed endpoints via `CLUSTER SHARDS` (never cross-region `CLUSTER MEET`) and pull only from remote shards whose 16,384 slots overlap their own.
- **Canonical RLE slot bitmap grammar:** Either `"empty"`, `"all"`, or strictly ascending, non-overlapping comma-separated `<start>` or `<start>-<end>` ranges (`0 <= start <= end <= 16383`, no whitespace, no leading zeros except `"0"`). Invalid strings fail closed.
- **Slot-scoped flushes:** Flush metadata is stored per slot (`flush_hlc`, `flush_origin`, `flush_epoch`) across all 16,384 slots with `(hlc, origin_id)` tie-breaking. `CLUSTER FLUSHSLOT` emits one slot-scoped `AA_OP_DB_EPOCH` frame (not per-key tombstones during local slot deletion), and incoming flushes/merges sweep strictly `sender_slots ∩ myself_slots` (global database wipe is forbidden in CME).
- **Lossless live slot migration (`CLUSTER MIGRATESLOTS` / `CLUSTER SYNCSLOTS`):** Designed to avoid lost updates and resurrected deletes when cutover acknowledgments complete:
  1. Source exports live keys, tombstones, and expirations inside canonical `AAFRAME` envelopes—folding `PXAT` directly inside `AA_OP_CRDT_STATE` frames (no trailing bare `PEXPIREAT` command) and failing closed rather than falling back to bare object serialization.
  2. Internal migration and primary-replication connections are exempted from re-minting HLCs or suppressing propagation inappropriately.
  3. Source retains slot data and backlog until the target confirms `export_applied_offset >= prev_end_offset` (entering read-only drain on timeout instead of early deletion), and suppresses global delete tombstones during local post-migration cleanup.
  4. On in-flight requests for a migrated slot, the source sends `REPLCONF aa-moved <slot> <new_host> <new_port> <new_epoch>` and triggers zero-hole abort. If a remote peer lags behind the pre-cutover offset, it pulls `FULLSYNC_AA <orig> <replid> <epoch> SLOTS <rle>`, which filters keys, `235`, and `240` to the requested bitmap and sets `has_slot_filter = 1` in `236` so the receiver preserves its peer table.

### 12. Deletes, Expirations (TTLs), and Cross-Type Clashes

- **Explicit deletes:** Replace the value with a tombstone carrying `(delete_hlc, origin_id)`. Older arriving writes are discarded; strictly newer writes supersede the tombstone.
- **Absolute TTL conversion & silent expiry:** Relative expirations (`EXPIRE`, `SETEX`) convert immediately to absolute Unix millisecond deadlines (`PXAT`) paired with a separate `(ttl_hlc, ttl_origin)`. Expired keys drop silently locally without broadcasting WAN tombstones, preventing midnight expiration storms.
- **`PERSIST` revival (`10 KiB` boundary):** Keys at or below `aa-ttl-inline-value-bytes` (`10240` B) include their value inside `PERSIST` envelopes so peers where the key already expired can revive it; larger keys transmit TTL-only metadata.
- **Cross-type clashes:** Concurrent incompatible types on one key (for example, String `SET` vs Set `SADD`) resolve deterministically via `(hlc, origin_id)`, clearing stale TTL metadata from the losing type and incrementing `type_clash_total`.

### 13. Loadable CRDT Module ABI and Conflict-Free Data Types

The core exposes a narrow, versioned module ABI (`VALKEYMODULE_AACRDT_VERSION = 2`) where registered types provide callbacks for:
- `intercept_cmd` (executes local write and returns compact delta frame carrying origin, epoch, and run ID)
- `merge_delta` and `merge_state` (applies remote delta or full state with writer lineage)
- `gc_tombstones` (prunes retired element tombstones below `stable_horizon_hlc`)
- `slot_export_meta` and `encode_state` (serializes state for snapshots and slot migration)
- `on_tombstone_reset` (resets internal elements cleanly on key-level delete with full `(del_hlc, del_origin, epoch, replid_tag)`)

Registration rejects any module whose ABI version does not match. The core stamps live `failover_epoch`, `origin_replid`, and canonical `origin_offset` inside `AAFRAME` headers whenever a module emits a frame.

All three bundled CRDT types derive a compact 64-bit `replid_tag` using **FNV-1a 64-bit** (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`) over the 40 lowercase ASCII hex bytes of `origin_replid` (returning `0` when absent or sentinel). All types carry explicit `reset_origin` alongside `reset_hlc` and compare resets using full `(reset_hlc, reset_origin)` lexicographical ordering—avoiding equal-millisecond delete-and-recreate divergence.

```mermaid
flowchart LR
    subgraph A["Region A (origin=1, epoch=2, replid_tag=0xA9...)"]
        A1["PN-Counter: INCRBY k 5<br/>slot (1,2,0xA9).P += 5"]
        A2["OR-Set: SADD cart shoes<br/>dot (hlc,1,2,0xA9)"]
        A3["Hash: HSET user email a@x<br/>single-field delta"]
    end
    subgraph B["Region B (origin=2, epoch=1, replid_tag=0x4F...)"]
        B1["PN-Counter: DECRBY k 2<br/>slot (2,1,0x4F).N += 2"]
        B2["OR-Set: SREM cart shoes<br/>tomb observed dots + del_origin=2"]
        B3["Hash: HSET user phone 555<br/>single-field delta"]
    end
    A1 --> M["Commutative / Associative /<br/>Idempotent Merge"]
    B1 --> M
    A2 --> M
    B2 --> M
    A3 --> M
    B3 --> M
    M --> C1["PN-Counter: sum(P) - sum(N) = +3<br/>(checked 128-bit arithmetic)"]
    M --> C2["OR-Set: 'shoes' present<br/>(concurrent unseen dot survives)"]
    M --> C3["Hash: email=a@x AND phone=555<br/>(both fields preserved)"]
```

- **PN-Counter (`PN_STATE_VERSION = 2`):** Keys each writer slot by `(origin_id, writer_epoch, replid_tag)` (18 B packed LE on wire) so even simultaneous same-origin, same-epoch split-brain writers never collide. Encodes `P` and `N` deltas in full 44-byte little-endian 128-bit integer and 128-bit fixed-point codecs, performs checked 128-bit overflow detection against the signed 128-bit maximum (`2^127 - 1`) in internal, wire, and state accumulators, and rejects overflowing increments cleanly (`"increment or decrement would overflow"`). Individual local `INCRBY` replies remain signed 64-bit integers (`-2^63` through `2^63 - 1`), matching standard Valkey integer-command semantics. Optionally reads earlier pre-upstream 18-byte and 26-byte delta/state records read-only for compatibility.
- **Add-Wins OR-Set (`ORSET_STATE_VERSION = 2`):** Stores `(hlc, origin_id, writer_epoch, replid_tag)` on every dot and `(dot_hlc, dot_origin, dot_epoch, dot_replid_tag, del_hlc, del_origin, del_epoch, del_replid_tag)` on every element tombstone, propagating the true `del_origin` across resets so equal-HLC `SREM` vs `DEL` never diverges.
- **Field-LWW Hash (`HASH_STATE_VERSION = 2`):** Tracks `(val_hlc, val_origin, expire_at_ms, ttl_hlc, ttl_origin)` and `(tomb_hlc, tomb_origin)` per field so updating one field inside a multi-megabyte hash ships only a compact single-field delta instead of the entire hash. Fields incremented via `HINCRBY`/`HINCRBYFLOAT` embed a per-field PN-Counter; a self-base equality guard prevents an out-of-order base `HSET` from resetting the counter when its `(val_hlc, val_origin)` already matches `base_hlc`/`base_origin`. Compact listpack storage promotes automatically when multi-writer metadata or embedded counters attach.

### 14. Optional Shared-Storage Deployment Note

Active-Active replication operates cleanly with standard local RDB/AOF persistence. Deployments that additionally place regional persistence files on shared network block storage protected by hardware **NVMe Persistent Reservations (NVMe-PR)** for intra-region failover durability should layer Active-Active **above** that regional storage rather than tailing a single-region AOF across regions:

- Raw AOF files contain unversioned commands lacking HLCs, writer epochs, and CRDT deltas, and single-region exclusive NVMe-PR locks prevent cross-region attachment.
- To prevent dual writers sharing one `origin_id` on the same host during container restarts or VM pauses, shared-storage deployments should enforce:
  - Lease timing anchored at I/O start, preventing stale lease extensions after stalled writes.
  - Monotonic-first clock reads, engine pause detection, and precision host time synchronization.
  - Fail-closed lease defaults when health or clock checks fail.
  - Local file locks anchored directly on the mounted shared block device (or host-level verification of prior PID exit).
  - A unique per-process incarnation ID inside the storage lease record, disabling zero-delay fast re-acquisition across isolated mount namespaces unless the incarnation ID matches or prior exit is verified.

### 15. Reference: Commands, Wire Grammar, Configuration, Errors, and Metrics

#### Commands and Replication Subcommands

| Command | Summary |
| :--- | :--- |
| `AA INFO` / `INFO replication_aa` | Report Active-Active lineage, HLC, tombstone GC, durability, and peer health (`v_repl`, `v_repl_fsync`, and `v_repl2` vector lines are emitted by `AA INFO`; `peer<i>:` status lines are emitted by `INFO replication_aa`). |
| `AA META <key>` | Inspect causal metadata (`hlc`, `origin_id`, flags) and TTL provenance (`ttl_hlc`, `ttl_origin`, `persisted`) for a key. |
| `AA PEER ADD <host> <port> [origin_id] [AUTH <user> <pass>]` | Register a peer with optional per-peer credentials isolated from `primary_auth`. |
| `AA PEER LIST` / `AA PEER DEL <host> <port>` | List or remove configured remote peers. |
| `AA EJECT <origin_id>` | Manually eject a long-offline peer and mark it fenced pending rejoin. |
| `AA RESET-LINEAGE FORCE` | Administrative recovery command resetting persisted local lineage state when operators intentionally rebuild a shard. |
| `AAFRAME` | Internal replication frame envelope command (system command, `ADMIN`). |
| `PSYNC_AA <orig> <replid> <epoch> [? \| <n> <o:r:e:off>...]` | Multi-origin incremental/fork/full handshake; replies `+CONTINUE_AA`, `+FULLRESYNC_AA ... <SYNC\|FORK> ... [SYNCGEN <u64>]`, `-AAFENCED_ZOMBIE`, or `-AAFENCED`. |
| `FULLSYNC_AA <orig> <replid> <epoch> [SLOTS <rle>]` | Non-destructive RDB snapshot sync, optionally filtered to an RLE slot bitmap. |
| `AA_FETCH_MISSING <key>` | Administrative fetch returning a key's full value and causal metadata (intended for targeted miss recovery). |
| `REPLCONF aa-proto \| aa-peer \| hop-slot \| replid \| epoch \| aa-slots \| aa-ack \| sync-gen \| aa-skew \| aa-moved` | Capability negotiation (`aa-proto 2`), `hop-slot` (`0..63 \| 255`), causal ack with optional `sync-gen`, clock-skew signal, and slot-migration redirect. |
| `CLUSTER FLUSHSLOT` / `CLUSTER MIGRATESLOTS` / `CLUSTER SYNCSLOTS` | Slot-scoped flush and lossless live slot migration. |

#### Configuration Parameters

| Parameter | Default | Notes |
| :--- | :--- | :--- |
| `aa-enabled` | `no` | Immutable at runtime; `CONFIG SET` rejected with `-ERR`. |
| `aa-proto-version` | `2` | Protocol version identifier (`2` emits 80 B `AAFRAME`, RDB `235`/`236`, suppresses `239`). |
| `aa-allow-v1-compat` | `no` | Optional rolling-upgrade compatibility accepting earlier pre-upstream 24 B frames read-only. |
| `aa-origin-id` | `0` | Must be set uniquely to `1..65534` when enabled. |
| `aa-hop-slot` | `-1` | Region routing bit `0..63`; `-1` normalizes to overflow wire sentinel `255`. |
| `aa-lineage-filename` | `aa-lineage.conf` | Atomic CRC64-checked lineage file. |
| `aa-cluster-peers` | *(empty)* | Pre-registered peer manifest (initialized at ack `0`). |
| `aa-origin-backlog-size` | `16mb` | Per-origin rolling canonical ring size. |
| `aa-max-total-backlog-bytes` | `256mb` | Global backlog cap across all routed origins (warns on startup if `num_origins * backlog > max`). |
| `aa-max-outbound-hold-bytes` | `64mb` | Bounded durable AOF hold queue cap. |
| `aa-max-tombstone-bytes` | `256mb` | Emergency tombstone cap triggering paced single-peer eviction. |
| `aa-dedup-max-entries` | `65536` | Out-of-order deduplication window cap per `(origin_id, origin_replid)`. |
| `aa-max-concurrent-fullsyncs` | `2` | Concurrent outbound snapshot limit. |
| `aa-max-hlc-borrow-ms` | `500` | Maximum logical-clock borrow into the future before `-TRYAGAIN`. |
| `aa-max-clock-skew-ms` | `5000` | Maximum accepted ahead-of-local-wall remote HLC (post-carry). |
| `aa-peer-eject-timeout-ms` | `3600000` | Silence duration before automatic ejection (1 hour). |
| `aa-eject-cooldown-ms` | `5000` | Minimum cooldown between consecutive emergency ejections. |
| `aa-emergency-eject-min-silence-ms` | `10000` | Minimum peer silence before eligibility for emergency eviction. |
| `aa-fenced-rejoin-policy` | `destructive` | `merge-post-gc` rejected when PN-Counter is loaded. |
| `aa-fenced-rejoin-dump-path` | *(empty)* | Optional pre-wipe quarantine RDB dump path on destructive rejoin. |
| `aa-self-fence-on-quorum-loss` | `no` | Switch locally read-only after `> eject_timeout / 2` total peer silence. |
| `aa-ttl-inline-value-bytes` | `10240` | Max key size carrying inline value on `PERSIST` revival. |
| `aa-embed-threshold-bytes` | `128` | Max combined embedded string-object size (bytes; range `128..144`, immutable) including key, causal metadata, optional expiry, and value before switching to separate allocation. |
| `aa-lww-fallback-on-collections` | `no` | Emit loud startup/`INFO` warning if enabled for unsafe collection fallback. |
| `aa-unsafe-nx-predicates` | `no` | Emit loud startup/`INFO` warning if enabled to allow non-convergent `NX` writes. |
| `aof-use-rdb-preamble` | `yes` | Mandatory `yes` whenever `aa-enabled yes` and AOF is enabled. |
| `client-output-buffer-limit aa-peer` | `512mb 128mb 60` | Dedicated peer output buffer class excluded from client/key eviction. |

#### Error Replies

- `-TRYAGAIN HLC borrow budget exhausted`
- `-ERR AA AOF durable hold cap exceeded`
- `-AAFENCED_ZOMBIE <origin> <epoch>`
- `-AAFENCED FULLSYNC_AA required`
- `-ERR command '<name>' is not convergent in active-active mode`
- `-ERR merge-post-gc rejoin policy is unsupported with PN-Counter CRDT loaded`

#### Key `INFO replication_aa` Metrics

- **Identity & state:** `aa_enabled`, `aa_proto_version`, `aa_origin_id`, `aa_origin_replid`, `aa_origin_replid2`, `aa_second_replid_offset`, `aa_failover_epoch`, `aa_prev_failover_epoch`, `aa_hop_slot`, `aa_sim_fenced`, `aa_self_fenced_quorum_loss`.
- **Clock & GC:** `last_hlc`, `local_borrowed_ms`, `borrow_stalls_total`, `skew_rejections_total`, `tombstone_count`, `tombstone_mem_bytes`, `ttl_meta_count`, `stable_horizon_hlc`.
- **Throughput, durability & storms:** `applied_hlc_watermark`, `durable_hlc_watermark`, `outbound_hold_bytes`, `aa_backlog_total_bytes`, `frames_sent_total`, `frames_recv_total`, `fenced_drops_total`, `fork_detected_total`, `fork_sibling_merged_total`, `fork_orphan_ring_evicted_total`, `aa_backlog_oversize_reset_total`, `aa_router_reroutes_total` (peer link reroutes after slot-migration redirects), `type_clash_total`.
- **Security & compat:** `aa_v1_downgrade_frames_total`, `aa_peer_auth_failures_total`, `aa_peer_tls_failures_total`.
- **Per-peer line (`INFO replication_aa` only):** `peer<i>:origin=...,replid=...,epoch=...,state=...,hop_slot=...,ack_ms=...,last_error=...,fenced=...,quorum=...,obuf=...`.
- **Replication vector lines (`AA INFO` only):** `v_repl`, `v_repl_fsync`, and `v_repl2` entries tracking per-origin applied and durable offsets.

### 16. Security and Operations

Existing open TCP connections mask misconfigured password or TLS certificate rotations until a later blip drops the socket—turning a silent reconnect failure into a 1-hour database wipe. Four safeguards prevent that:

1. **Authenticate before pinging:** When credentials are configured, outbound peer handshakes send `AUTH` instead of an unauthenticated `PING`, avoiding `-NOAUTH` failures under strict ACLs.
2. **Per-peer credentials and mTLS:** `AA PEER ADD ... AUTH <user> <pass>` isolates cross-region credentials from intra-region `primary_auth`, supports least-privilege replication ACLs, and pairs with mutual TLS and optional X.509 identity binding.
3. **Jittered exponential backoff:** Auth, TLS, and clock-skew failures back off from `500 ms` to `30 s` with jitter rather than spinning in tight reconnect loops, exporting `aa_peer_auth_failures_total`, `aa_peer_tls_failures_total`, and `peer<i>:last_error`.
4. **Seven actionable production alerts:**

| Signal | Recommended Threshold |
| :--- | :--- |
| Peer ack age (`ack_ms`) | Warn at 25% of `aa-peer-eject-timeout-ms` (15 min default) — 45 min ahead of ejection. |
| Fork events (`fork_detected_total`, `fork_orphan_ring_evicted_total`) | Immediate alert on any increment. |
| Zombie fence (`aa_sim_fenced == 1`) | Page immediately to drain clients from the deposed primary. |
| Tombstone RAM (`tombstone_mem_bytes`) | Warn above 60% of `aa-max-tombstone-bytes`. |
| Clock skew / borrow stalls | Alert immediately on `skew_rejections_total > 0` or `borrow_stalls_total > 0`. |
| Durable hold queue (`outbound_hold_bytes`) | Warn above 50% of `aa-max-outbound-hold-bytes`. |
| Auth / TLS failures | Alert on first occurrence. |

## Compatibility and Upgrade / Rollback

- **Disabled by default:** With `aa-enabled no` (default), behavior, memory layout, wire protocol, and RDB/AOF output match standard Valkey identically.
- **Standalone and Cluster Mode:** Both standalone primaries (with local standbys) and Cluster Mode shards are supported.
- **Immutable runtime flag:** Enabling `aa-enabled` requires restart; runtime `CONFIG SET aa-enabled yes` returns `-ERR` so existing databases never contain unannotated keys.
- **Staged rolling upgrade from pre-upstream protocol:**
  1. Take a pre-upgrade RDB snapshot and freeze manual failovers during the mixed window.
  2. Enable `aa-allow-v1-compat yes` across peers while upgrading binaries; monitor `aa_v1_downgrade_frames_total`. (Failover guarantees remain bounded to the earlier format's subset until 100% of nodes run protocol version `2`.)
  3. Once all nodes report `aa_proto_version:2`, set `aa-allow-v1-compat no` and confirm `aa_v1_downgrade_frames_total` stops incrementing.
- **One-way rollback boundary:** Once a node writes RDB `236` / `235` or new CRDT state records, older binaries cannot load them. Rollback requires restoring the pre-upgrade snapshot taken before step 2.

## Alternatives Considered

1. **Push-based replication:** Rejected because receivers could not directly exert backpressure on stalled local disks and asymmetric cluster shards would require senders to track every remote slot layout.
2. **Global Cluster Bus gossip across regions:** Rejected because Cluster Bus assumes single-primary slot ownership and would demote remote primaries; raw cluster `currentEpoch` is also insufficient because it resets on `CLUSTER RESET HARD` and is absent in standalone mode.
3. **Replicating raw commands (`SET`, `DEL`, `INCR`):** Rejected because raw commands lack causal timestamps, writer lineage, and idempotent offsets, causing divergence under reordering, local failovers, and relays.
4. **Shadow hash table for causal metadata:** Rejected due to memory overhead per million keys, extra hash lookups on every write, and leak risks on expiration. Native embedded metadata keeps overhead compact and creation/deletion atomic.
5. **Tailing single-region disk AOF logs across regions:** Rejected because raw AOFs omit HLCs, writer epochs, and CRDT deltas, incur extra write amplification and lag, and cannot attach across exclusive regional storage locks.
6. **Whole-key LWW for counters, sets, and hashes:** Rejected because concurrent increments/adds lose updates and single-field edits on multi-megabyte hashes waste WAN bandwidth.
7. **Global database wipe on remote `FLUSHDB` in CME:** Rejected because flushing a shard owning slots `0..5460` would destroy slots `5461..8191` owned by an asymmetric peer.

## Unresolved Questions and Future Roadmap

The following enhancements are intentionally excluded from the initial core specification because the default guardrails above keep production deployments safe:

1. **`WAITAA <num_peers> <timeout_ms>`:** Optional cross-region wait primitive blocking on remote `last_acked_hlc` and `durable_hlc_watermark` (today `WAIT` covers local intra-region standbys only).
2. **`KEEPTTL` provenance and CRDT TTL protection:** Preserving prior `(ttl_hlc, ttl_origin)` across `KEEPTTL` updates and skipping TTL overwrites on losing plain-string `PERSIST` cross-type clashes against CRDTs.
3. **Warm AOF-to-backlog reload on restart:** Replaying trailing `incr.aof` frames back into the 16 MiB rolling ring during cold startup so planned restarts resume via `+CONTINUE_AA` instead of full snapshots.
4. **Disk-spilled / chunked backlog segments:** Preventing a single multi-megabyte value (`> cap / 2`) from resetting partial-sync history for small keys.
5. **Extensible metadata schema evolution:** Accepting `ver >= 1` with suffix-skipping on RDB opcode `241` and adding `[u8 ver][rdbLen mlen]` framing on opcode `237` (or allocating a new opcode below `236`) prior to adding future per-key or TTL fields.
6. **Configurable lineage history cap:** Exposing `aa-lineage-history-cap` (`8..64`, default `8`) for clusters experiencing frequent cascading failovers.
7. **Shared forked snapshot artifact:** Reusing one snapshot across concurrent `FULLSYNC_AA` transfers to reduce Copy-on-Write memory spikes.
8. **PN-Counter archive folding and float-upgrade fallback:** Folding confirmed clean retired primary slots into a compact archive base without pruning unmerged forks, plus symmetric overflow alerts and safe handling when promoting an integer counter whose accumulated value exceeds exact fixed-point range to floating-point mode.
9. **Deterministic mid-interval `HSET` re-anchor policy:** Defining deterministic ordering when a concurrent `HSET` lands strictly between an initial base value and a subsequent `HINCRBY`.
10. **Pull-on-miss revival for `> 10 KiB` `PERSIST`:** Using `AA_FETCH_MISSING` to narrow the revival window for large keys whose inline value was omitted.
11. **Granular type-clash policies and counters:** Per-pair counters (for example, string vs OR-Set) and an optional `crdt-always-wins` policy alongside the default `lww-winner`.
12. **Migration redirect resilience:** Jittered exponential backoff (`250 ms -> 10 s`) on `aa-moved`, cluster configuration-epoch (`configEpoch`)-monotonic `CLUSTER SHARDS` caching, and aborting in-flight `FULLSYNC_AA ... SLOTS` transfers on mid-transfer `origin_replid` change.
13. **Automated command-classification CI check:** Exhaustively asserting every `CMD_WRITE | CMD_MAY_REPLICATE` command in `src/commands.def` has an explicit Active-Active classification.

## Testing Plan

Verification is structured across four complementary layers (all intended as ongoing release gates; none rely on unverified claims):

1. **Sanitized unit and property fuzz tests:** Exercise HLC borrow/carry limits, frame encode/decode, `aa-lineage.conf` CRC64/missing-file fail-closed handling, RLE slot-bitmap parsing, 128-bit PN-Counter overflow/codecs, OR-Set `del_origin`, Hash self-base guards, and equal-HLC reset tie-breaking under AddressSanitizer, UndefinedBehaviorSanitizer, and LeakSanitizer—paired with randomized CRDT merge-graph and malformed-frame fuzzing.
2. **Deterministic virtual-clock network simulation:** Run the real replication engine across direct meshes, hub-and-spoke relays, one-way/chordal rings, and asymmetric sharded clusters with reproducible random seeds covering clean 8-generation failovers, split-brain orphans, ring wraps, partial AOF flush failures, simultaneous slow-disk control-socket anti-deadlock, paced single-peer eviction, and 99%-dropped rejoin fencing.
3. **Formal model checking (TLA+):** Verify core safety invariants (coordinate uniqueness, zero lost split-brain orphans, loop termination, zero resurrection, strict slot isolation, monotonic failover fencing, zero-hole stream progress) and liveness guarantees across exhaustive interleavings—paired with deliberate bug-injection negative controls confirming each invariant catches real regressions.
4. **Live multi-node fault injection and hardware validation:** Run real multi-process Valkey clusters under packet loss, `SIGKILL` crashes, clock jumps, TLS/credential rotations, `CLUSTER MIGRATESLOTS` under load, and rolling upgrades—plus hardware tests for shared-storage NVMe-PR preemption, mount-namespace restarts, real WAN jitter, and power-loss fsync ordering where optional shared storage is deployed.

## References

- Kulkarni, S., Demirbas, M., Madappa, D., Avva, B., & Leone, M. (2014). *Logical Physical Clocks and Consistent Snapshots in Globally Distributed Databases.*
- Shapiro, M., Preguiça, N., Baquero, C., & Zawirski, M. (2011). *Conflict-Free Replicated Data Types (CRDTs).*
- Abadi, D. (2012). *Consistency Tradeoffs in Modern Distributed Database System Design: CAP is Only Part of the Story (PACELC).*
- Hellerstein, J. M., & Alvaro, P. (2020). *Keeping CALM: When Distributed Consistency is Easy.*
- Valkey design documents: `design-docs/aof-header-spec.md`, `design-docs/atomic-slot-migration.md`, `design-docs/README.md`.
- Valkey design-doc and RFC guidelines: `design-docs/README.md` and the archived `valkey-io/valkey-rfc` `TEMPLATE.md` (core sections: Status, RFC PR, Abstract, Motivation, Design considerations, Specification, References).

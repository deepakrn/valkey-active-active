# Valkey Active-Active: Performance, Cross-Region WAN Benchmarks, Workload Fit & Positioning

**Scope:** Performance stress-test, live kernel `tc netem` cross-region benchmark synthesis (mutual TLS, `P1`–`P4`), workload fit matrix, and vendor-neutral positioning for the Valkey Active-Active MVP design ([ACTIVE_ACTIVE_RFC.md](ACTIVE_ACTIVE_RFC.md), design issues [#2](https://github.com/deepakrn/valkey-active-active/issues/2)–[#29](https://github.com/deepakrn/valkey-active-active/issues/29), Protocol v4, Contract v4, ABI v3).

**Provenance & Unit Conventions:**
- **`[MODEL]`** — Derived algebraically from design defaults and protocol rules ([#2](https://github.com/deepakrn/valkey-active-active/issues/2)–[#29](https://github.com/deepakrn/valkey-active-active/issues/29)).
- **`[MEASURED]`** — Measured directly against the standard optimized `BUILD_TLS=yes` server binary inside an isolated Linux network namespace (`unshare -r -n` + `tc prio`/`u32`/`netem`, `lo MTU = 1500`, offloads disabled, verified `tcpi_snd_mss = 1448 B`). Full raw data and harness: [perf-benchmarks/BENCHMARK_RESULTS.md](perf-benchmarks/BENCHMARK_RESULTS.md), [perf-benchmarks/results.json](perf-benchmarks/results.json), and [perf-benchmarks/run_aa_perf_bench.py](perf-benchmarks/run_aa_perf_bench.py).
- **`[SIMULATED-FSYNC-HOLD]`** — Measured via the server's built-in `--aa-sim-fsync-hold` hook because kernel `dm-delay` requires root privileges.
- **`[LOOPBACK-EMPIRICAL]`** — Prior single-host loopback reference measurements recorded in design evaluation issues (not cross-region WAN benchmarks).
- **`[WORLD]`** — Runtime, allocator, TLS, NIC, or network planning assumption not yet directly measured.
- **Units:** Write rates, network throughput, and link capacities use decimal units (`1 KB = 1,000 B`, `1 MB = 1,000,000 B`, `10 Gbps = 1,250 MB/s` raw). RAM and buffer caps use binary units (`1 KiB = 1,024 B`, `1 MiB = 1,048,576 B`, `1 GiB = 1,073,741,824 B`).
- **Replication terminology:** All cross-region replication links are **receiver-initiated** (matching Valkey's existing downstream-initiated replica model). TCP socket buffers apply transport backpressure symmetrically regardless of which peer dials ([#9](https://github.com/deepakrn/valkey-active-active/issues/9)).

---

## 1. Executive Summary & Headline Verdict

Valkey Active-Active trades single-primary strong consistency for **PA/EL** availability (available during network partitions, low local latency during normal operation) and sub-millisecond local reads/writes across regions without cross-region consensus waits.

| Tier | Verdict Summary | Representative Workloads |
| :--- | :--- | :--- |
| **Green (Tier 1 — 6 workloads)** | Native fit for bounded, TTL-scoped multi-region state using LWW strings, PN-Counters, Add-Wins OR-Sets, and Field-LWW Hashes on aligned shards with moderate delete rates (`<= 100 DEL/s`). | Global user sessions, e-commerce carts (non-inventory), feature flags/configs, soft rate limiters, player profiles, additive clickstream/analytics counters. |
| **Yellow (Tier 2 — 6 workloads)** | Viable only with explicit application routing, memory/backlog sizing, delete throttling, and monitoring guardrails. | DR-first financial account views (home-region pinned), bounded read-through caches (`noeviction`), per-region HLL workarounds, moderate deletes (`100–1,000 DEL/s`), low-churn small hashes (`< 10 KiB`), aligned `> 100`-shard Clusters. |
| **Red (Tier 3 — 11 workloads)** | Breaks MVP semantics, fails closed (`PERMANENT_UNSUPPORTED`), or triggers deterministic resource cliffs. Do not deploy. | Hard global quotas (`<= K`), double-spend ledgers, `stock >= 0` reservations, `ZSET` leaderboards, unbounded LRU/LFU caches, `SET NX` locks, blocking queues/`XADD`, ordered `LIST`/`APPEND` feeds, `> 10k DEL/s` telemetry, multi-MB hot blobs, arbitrary `EVAL`/Lua. |

### Top 5 Empirical Findings Where Live `tc netem` Testing Shifted the Analytical Model

Analytical modeling captured WAN propagation, hot-key LWW conflict probability, and cooperative big-key stalls accurately, but live kernel `tc netem` testing shifted five quantitative figures enough to update capacity planning immediately:

| # | Metric | Analytical Estimate `[MODEL]` | Live `tc netem` Measurement `[MEASURED]` | Operational Impact |
| :-: | :--- | :---: | :---: | :--- |
| **1** | **Wire frame header & `10k`-field Hash delta** | `77–81 B` binary hdr (`~96 B` mid); `196 B` delta (**`5,350×`**) | **`104 B` `AAFRAME` v4 hdr + RESP array** (`200.0 B` str; `243.9 B` warmed / `274.0 B` unwarmed Hash delta → **`4,346.8×` / `3,868.6×`**) | Wire delta savings remain **over `3,800×`**, but small-string replication frames are `1.55–1.60×` larger than the binary-only estimate (`200 B` vs. `125–129 B`). |
| **2** | **Main-thread CPU overhead (`c_aa`)** | `c_aa = 0.25–0.50` (`1.25–1.50×`) | **`c_aa ≈ 0.73`** (`T=1` `aa_solo` `66.1%` vs. `vanilla` `38.2%`, **`1.73×`**) | Amdahl caps `T=16` `io-threads` write throughput at **`0.74–0.79×`** of single-threaded vanilla `T=1` (Python client capped QPS at `~98k`; see `F3` spin-loop caveat). |
| **3** | **OR-Set removed-dot churn under partition** | `16–96 B`/entry (`0.15–0.92 MiB/s` @ `10k rem/s` single writer) | **`314.37 B/dot` (`used`) / `321.02 B/dot` (`rss`)** → **`2.998 / 3.062 MiB/s`** | **`3.27–3.34×` worse** than the upper-bound estimate. At `R = 3`, `10k rem/s`/region consumes **`15.81–16.14 GiB` in `30 min`** with no independent dot memory cap. |
| **4** | **Tombstone byte accounting (`8 MiB` scaled cap)** | `108–160 B`/tomb (`2.80–4.14 min` to `256 MiB` @ `10k DEL/s`) | **`56.00 B/tomb` tracked** (`7.99 min` proj); transition RSS slope **`240.49 B/tomb`** (`1.86 min`) / peak **`296.11 B/tomb`** (`1.51 min`) | **`tombstone_mem_bytes` undercounts** analytical resident cost by `1.9–2.9×` (and transition-phase RSS by `4.3–5.3×`), and no emergency eject log fired inside `25 s` after crossing `8 MiB` (`F5`). |
| **5** | **Single-flow `P4` (`280 ms + 0.5%` loss) throughput & tail** | `89.57 KB/s` Reno Mathis (`MSS=1448`); `177.5` / `355.0 ms` no-loss `p99` | Linux TCP CUBIC = **`135.09 KB/s`** (`1.51×` Reno; **`2.21 h` / `1 GiB`**); 1-hop **`p99 = 462.83 ms`**, 2-hop **`p99 = 739.44 ms`** | CUBIC beats Reno by `51%`, yet `0.5%` loss still causes a **`28.74×` collapse vs. `P4 0%`** (`119.93×` vs. `P3 0%`) and inflates `p99` convergence tail by **`2.61×` / `2.08×`**. |

*(Note on Suite 1 bin sweep: Marginal small-string memory matched the analytical Cliff 2 predictions closely once the lazily allocated `16 MiB` per-origin rolling backlog was pre-warmed — `+31.85 B/key` at `24 B` value and `+15.88 B/key` flat slab at `256 B` value.)*

---

## 2. Performance Architecture & Overhead Anatomy

### 2.1 Per-Operation Memory, Wire & CPU Overhead vs. Vanilla Valkey

All comparisons run `aa-enabled yes` against default-off vanilla Valkey (`0 B` added per client, vanilla snapshot format, zero Active-Active hooks executed).

| Data Type / Operation | Extra RAM / Key | 10M-Key Total | Wire Payload / Mutation | Provenance & Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Default-Off Parity** (`aa-enabled no`) | `0 B` / client, `0 B` / key | `0 B` | Identical to vanilla | `[MODEL]` Branch skipped; safe binary rollout to Valkey 9.x fleets ([#24](https://github.com/deepakrn/valkey-active-active/issues/24)). |
| **Strings (LWW)** (`SET`/`DEL`, `16 B` key) | `12 B` raw (`8 B` HLC + `2 B` region + `2 B` flags). Marginal: **`+23.83–+24.25 B`** (`8–64 B` val), **`+31.85 B`** (`24 B` bin jump), **`+15.88 B`** (`256 B` slab) | `114.44 MiB` raw; **`+303.75 MiB`** @ `24 B` val; **`+151.44 MiB`** @ `256 B` val | **`200.0 B` `AAFRAME` v4** (`104 B` hdr + RESP array; `214.81 B` `tc` wire/peer w/ mTLS) | `[MEASURED]` Warmed backlog (excludes flat **`+16 MiB`** lazy alloc per remote origin per shard). `SET` `T=1` p50 `+5–15 µs`. |
| **TTL Metadata** (`PEXPIRE`/`EXPIRE`/`PERSIST`) | `+28 B` raw (`~80–120 B` out-of-band entry) | `267.03 MiB` raw; `0.75–1.12 GiB` est. resident | `+8 B` conditional value HLC; `PERSIST <= 10 KiB` inlines full value; `> 10 KiB` sends metadata + lazy fetch | `[MODEL]`/`[WORLD]` Large `PERSIST` returns `nil` locally until async fetch completes ([#6](https://github.com/deepakrn/valkey-active-active/issues/6)). |
| **Deletion Tombstone** (`DEL`/`UNLINK`, `32 B` key) | `44 B` raw (`32 B` key + `12 B` meta). **`56.00 B` tracked** (`tombstone_mem_bytes`). **`240.49–296.11 B` transition RSS** | Depends on un-GC'd delete rate (see Cliff 1) | `AAFRAME` v4 header + key (no value) | `[MEASURED]` Jemalloc page reuse plateaued RSS at `t=12.59–18.59 s`; analytical range was `108–160 B` `[MODEL]`/`[WORLD]`. |
| **PN-Counter** (`INCR`/`DECR`/`INCRBY`, `R=3`) | `158 B` raw (`226 B` @ `R=5`). **`496 B` `MEMORY USAGE`** (includes object header + `12 B` meta + module wrapper + 3 slots) | `1.47 GiB` raw @ `R=3`; **`~4.62 GiB`** at `496 B` `MEMORY USAGE` | **`203.0 B` `AAFRAME` v4** (`339.2 B` `tc` wire/peer); `OP_ARCHIVE` emits `78 B` packed LE | `[MEASURED]` Suite 2 (`P1`, `R=3`). `INCRBY` seq `p50/p99`: `0.131 / 0.377 ms`. |
| **Add-Wins OR-Set** (`SADD`/`SREM`, `10` elems + `10%` churn) | `10 B/dot` raw (`112 B` dots only). **`1,976 B` `MEMORY USAGE`** (`2,012.5 B` `used`/key live); **`314.37–321.02 B`/removed dot** | `953.67 MiB` dots only; **`~18.40 GiB`** live at `1,976 B`/key | **`182.0 B` `AAFRAME`** (`1`-elem `SADD`); `282.0 B` (`10`-elem) | `[MEASURED]` Suite 2 & 4b. Live size includes full element strings, dict entries, dots, and churn. |
| **Field-LWW Hash** (`10k` fields × `100 B`, `~1.06 MB` logical) | `12 B` key + `12 B/field` + `146 B`/promoted counter (`R=3`). **`254.6 B/field`** (`MEMORY USAGE` = `2,546,240 B`) | `2.24 GiB` field meta (+ `2.72 GiB` @ `10%` promoted counters) | **`243.9 B` `AAFRAME` warmed** (`274.0 B` unwarmed; `406.19 B` `tc`/peer) → **`4,346.8×` / `3,868.6×` reduction**; `HINCRBY`: `214.0 B` | `[MEASURED]` Suite 2 (`P1`). Constant `O(1)` delta size across `100`, `1,000`, and `10,000` fields (`39.1×` / `389.7×` / `4,346.8×`). |
| **Fixed Per-Shard Overhead** | `192.0 KiB` slot-flush table + `512.0 KiB` anti-entropy digests (`2 × 256 KiB`) + lazy `16 MiB`/remote-origin backlog | `704.0 KiB`/shard constant (`68.75 MiB` @ `100` shards; `343.75 MiB` @ `500`) + `16 MiB` × remote origins | `1 s` heartbeats/socket + ack vector (`~70 B`/stream; `1 MiB` cap = `14,979` streams) | `[MODEL]` + `[MEASURED]` Lazy `16 MiB` per-origin allocation confirmed on first inbound/outbound write. |

**Key memory-design decision ([#6](https://github.com/deepakrn/valkey-active-active/issues/6)):** Decoupling the permanent `2 B` `region_id` (stored per key) from the `21 B` mode-native stream shard ID (stored per stream) saves **`171.66 MiB` (`180.0 MB`) per 10M keys** compared to embedding a `20 B` shard ID inside every key.

### 2.2 Single-Threaded Main-Loop Bottleneck (`io-threads` Bypass, [#24](https://github.com/deepakrn/valkey-active-active/issues/24))

Valkey's `io-threads` offload socket reads/writes, TLS encryption/decryption, and RESP parsing. **Every Active-Active semantic step runs serially on the single main event thread:**

```mermaid
flowchart LR
    Net["Client and Peer TLS Sockets"]
    IO["io-threads Workers (T threads)<br/>Socket read/write, TLS, RESP parse"]
    Main["SINGLE Main Event Thread (Serial Ceiling)<br/>1. HLC advance and borrow check<br/>2. 12 B authorship and LWW tie-break<br/>3. CRDT module ABI delta encode/merge<br/>4. Loop mask, backlog, and dedup table<br/>5. Tombstone and TTL auxiliary stores<br/>6. 128-bit anti-entropy XOR digest<br/>7. Cooperative merge-load and GC sweeps"]

    Net <--> IO <--> Main
```

**Amdahl scaling with measured `c_aa = 0.73` (`[MODEL]` formula parameterized by `[MEASURED]` `T=1` `SET` CPU):** Throughput relative to single-threaded vanilla (`T=1`, `c_aa = 0`) is `1 / ((1 - p_io + c_aa) + p_io / T)`, where `p_io` is vanilla's parallelizable socket/TLS I/O fraction and `c_aa = (66.1 - 38.2) / 38.2 = 0.7304` (`[MEASURED]` Suite 1 `aa_solo` vs. `vanilla` `T=1` `SET` CPU%):

| Parallel I/O Fraction (`p_io`) | Added AA Serial Cost (`c_aa`) | `T = 1` | `T = 2` | `T = 4` | `T = 8` | `T = 16` | Scaling Verdict |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `0.40` | `0.00` (Vanilla) | `1.00×` | `1.25×` | `1.43×` | `1.54×` | `1.60×` | Scales `+60%` to `T=16` |
| `0.40` | `0.25` (Light est.) | `0.80×` | `0.95×` | `1.05×` | `1.11×` | `1.14×` | Breaks even at `T=4` |
| `0.40` | `0.50` (Mid est.) | `0.67×` | `0.77×` | `0.83×` | `0.87×` | `0.89×` | Never matches vanilla `T=1` |
| `0.40` | **`0.73` (`[MEASURED]` `T=1` `SET`)** | **`0.58×`** | **`0.65×`** | **`0.70×`** | **`0.72×`** | **`0.74×`** | **Capped at `0.74×` vanilla `T=1`** |
| `0.50` | `0.00` (Vanilla) | `1.00×` | `1.33×` | `1.60×` | `1.78×` | `1.88×` | Scales `+88%` to `T=16` |
| `0.50` | `0.50` (Mid est.) | `0.67×` | `0.80×` | `0.89×` | `0.94×` | `0.97×` | Still below vanilla `T=1` |
| `0.50` | **`0.73` (`[MEASURED]` `T=1` `SET`)** | **`0.58×`** | **`0.68×`** | **`0.74×`** | **`0.77×`** | **`0.79×`** | **Capped at `0.79×` vanilla `T=1`** |

**Practical implication:** Local `GET` reads bypass Active-Active hooks completely (`p50 = 0.052 ms` vs. `0.052 ms` vanilla `[MEASURED]`) and continue scaling with `io-threads`. Replicated writes and inbound merges saturate one CPU core first — scaling past single-core write throughput requires **horizontal sharding** with aligned slot layouts (to avoid Cliff 4).

---

## 3. Cross-Region Latency Physics Across 4 Regional Profiles

Local read/write latency stays decoupled from WAN RTT under PA/EL. Every table below governs cross-region convergence, conflict loss, buffer floors, tombstone lag, and new-shard admission latency.

| Profile | Description | Example Pair | Target RTT (±σ) | 1-Way Packet Loss | Verified `tc` Peer Avg / Loss `[MEASURED]` |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **P1** | Metro / Intra-Continent | US-East ↔ US-Central, London ↔ Frankfurt | `10 ms` (`±1 ms`) | `0.0%` | `10.405 ms` / `0.0%` (`n=20`) |
| **P2** | Transcontinental | US-East ↔ US-West, US-East ↔ EU-West | `70 ms` (`±3 ms`) | `0.0%` | `69.961 ms` / `0.0%` (`n=20`) |
| **P3** | Intercontinental | US-West ↔ APAC, EU ↔ APAC | `160 ms` (`±8 ms`) | `0.0%` | `162.043 ms` / `0.0%` (`n=20`) |
| **P4** | Global Extreme / Degraded | US-East ↔ Sydney/Mumbai, congested WAN | `280 ms` (`±25 ms`) | `0.5%` | `280.751 ms` / `0.4%` (`n=250`) |

### 3.1 Hot-Key LWW Silent Conflict Loss vs. CRDT Convergence

For one hot key receiving total Poisson write rate `λ_total` split 50/50 across two regions (`λ_remote = λ_total / 2`), one-way overlap probability is `P(RTT/2) = 1 - exp(-λ_remote × RTT/2)` and full bidirectional overlap is `P(RTT) = 1 - exp(-λ_remote × RTT)`. Measured `lww_remote_lost / total_writes` (`[MEASURED]` Suite 3b, mTLS) tracks `P(RTT/2)` across all 16 cells (one winner, one loser per pair):

| Profile | `10 w/s` (`act 11.2`) `P(RTT/2)` / `P(RTT)` / **`[MEASURED]`** | `100 w/s` (`act 107.2`) `P(RTT/2)` / `P(RTT)` / **`[MEASURED]`** | `1,000 w/s` (`act 998.5`) `P(RTT/2)` / **`[MEASURED]`** | `5,000 w/s` `[MEASURED]` | CRDT `PN-Counter` & `OR-Set` (`300/reg`) `[MEASURED]` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **P1 (`10 ms`)** | `2.47%` / `4.88%` / **`3.57%`** | `22.12%` / `39.35%` / **`24.25%`** | `91.79%` / **`91.34%`** | **`99.97%`** | **`600/600` (`0` lost)** |
| **P2 (`70 ms`)** | `16.05%` / `29.53%` / **`22.32%`** | `82.62%` / `96.98%` / **`85.26%`** | `100.00%` / **`99.85%`** | **`99.97%`** | **`600/600` (`0` lost)** |
| **P3 (`160 ms`)** | `32.97%` / `55.07%` / **`40.18%`** | `98.17%` / `99.97%` / **`97.76%`** | `100.00%` / **`99.85%`** | **`99.97%`** | **`600/600` (`0` lost)** |
| **P4 (`280 ms, 0.5%`)** | `50.34%` / `75.34%` / **`62.50%`** | `99.91%` / `100.00%` / **`99.81%`** | `100.00%` / **`99.85%`** | **`99.99%`** | **`600/600` (`0` lost)** |

*(The modest upward offset at `10 w/s` reflects `actual = 11.2 w/s` [`+12%`], finite `n=112`, and at `P4`, TCP retransmission stalls widening the blind window.)*

### 3.2 End-to-End Convergence Lag (1-Hop Mesh vs. 2-Hop Relay, Mutual TLS)

Measured over mutual TLS (`TLS_AES_256_GCM_SHA384`, `0` TLS errors, `3` reps × `n=350` probes/profile via `poll_get` at `0.5 ms` cadence — see `F1` in Section 5):

| Profile | 1-Hop Mesh `[MODEL]` (`p50`/`p99`*) | 1-Hop Mesh `[MEASURED]` (`p50`/`p99`) | 2-Hop Hub `[MODEL]` (`p50`/`p99`*) | 2-Hop Hub `[MEASURED]` (`p50`/`p99`) | `#29` Starting SLO (`3×RTT + 250 ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **P1 (`10 ms`)** | `5.0` / `6.5 ms` | **`5.69` / `6.89 ms`** | `10.0` / `13.0 ms` | **`10.84` / `12.72 ms`** | `< 280 ms` (**PASS**) |
| **P2 (`70 ms`)** | `35.0` / `39.5 ms` | **`35.78` / `40.28 ms`** | `70.0` / `79.0 ms` | **`70.81` / `76.88 ms`** | `< 460 ms` (**PASS**) |
| **P3 (`160 ms`)** | `80.0` / `92.0 ms` | **`81.01` / `99.97 ms`** | `160.0` / `184.0 ms` | **`161.42` / `191.72 ms`** | `< 730 ms` (**PASS**) |
| **P4 (`280 ms, 0.5%`)** | `140.0` / `177.5 ms`* | **`148.32` / `462.83 ms`** (`2.61×`!) | `280.0` / `355.0 ms`* | **`311.48` / `739.44 ms`** (`2.08×`!) | `< 1,090 ms` (**PASS** low rate) |

*\*`[MODEL]` `p99` approximates `(RTT + 3σ)/2` (1-hop) and `RTT + 3σ` (2-hop) and excludes TCP head-of-line (HoL) retransmission stalls on packet loss.*

### 3.3 Single-Flow WAN Throughput Collapse: Mathis Reno vs. Measured Linux TCP CUBIC

At `P4` (`RTT = 280 ms`, `p = 0.005`), each lost packet (1 in 200) stalls ordered TCP delivery by `~1 RTT` (`280 ms`) on fast retransmit or `~560–1,000 ms` on RTO. Classic Reno follows `BW = (MSS / RTT) × (C / sqrt(p))`:

| Bound / Measurement (`P4` unless noted) | Goodput | `cwnd` / Retrans | `100 MiB` | `1 GiB` | `4 GiB` (staging cap) | Streams for `10 / 50 / 100 MB/s` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Raw TCP `P3 (160 ms, 0%)` `[MEASURED]`** (`20.1 s`) | **`16,201.79 KB/s`** (`129.61 Mbps`) | `3,967` / `2` | `6.5 s` | `1.1 min` | `4.4 min` | `1 / 4 / 7` |
| **Raw TCP `P4 (280 ms, 0%)` `[MEASURED]`** (`20.2 s`) | **`3,883.01 KB/s`** (`31.06 Mbps`) | `1,808` / `6` | `27.0 s` | `4.6 min` | `18.4 min` | `3 / 13 / 26` |
| **Raw TCP CUBIC `P4 (280 ms, 0.5%)` `[MEASURED]`** (`24.7 s`) | **`135.09 KB/s`** (`1.08 Mbps`) | **`19` / `18`** | **`12.9 min`** | **`2.21 h`** | **`8.83 h`** | **`75 / 371 / 741`** |
| **Mathis Reno (`MSS=1460`, `C=sqrt(3/2)`) `[MODEL]`** | `90.31 KB/s` (`0.723 Mbps`) | `17.3 MSS` | `19.4 min` | `3.30 h` | `13.21 h` | `111 / 554 / 1,108` |
| **Mathis Reno (`MSS=1448`, TCP timestamps) `[MODEL]`** | `89.57 KB/s` (`0.717 Mbps`) | — | `19.5 min` | `3.33 h` | `13.32 h` | — |
| **Mathis Reno delayed-ACK (`MSS=1460`, `C=sqrt(3/4)`) `[MODEL]`** | `63.86 KB/s` (`0.511 Mbps`) | — | `27.4 min` | `4.67 h` | `18.68 h` | — |

**Key result:** Linux CUBIC outperforms classic Reno by **`1.51×`**, yet still collapses **`28.74×` vs. `P4 0%`** and **`119.93×` vs. `P3 0%`**. Because each peer shard pair uses one bulk TCP data socket per direction, any shard sustaining more than `~135 KB/s` on a `P4 0.5%`-loss link falls behind indefinitely until its rolling backlog overflows into repeated full syncs. Also note that `8.83 h` for a `4 GiB` full sync exceeds the default `1 h` silence timeout unless heartbeat/progress timers distinguish slow trickle from stalls ([#28](https://github.com/deepakrn/valkey-active-active/issues/28)).

### 3.4 Bandwidth-Delay Product (BDP) & In-Flight Backlog Floor (`[MODEL]`)

Because a sender cannot discard rolling-backlog frames until the peer's acknowledgement returns `1 RTT` later, `BDP = write_rate × RTT` is the physical minimum buffer (`%` of the `16 MiB` default per-origin cap shown):

| Profile | `10 MB/s` | `50 MB/s` | `100 MB/s` |
| :--- | :---: | :---: | :---: |
| **P1 (`10 ms`)** | `0.10 MiB` (`0.6%`) | `0.48 MiB` (`3.0%`) | `0.95 MiB` (`6.0%`) |
| **P2 (`70 ms`)** | `0.67 MiB` (`4.2%`) | `3.34 MiB` (`20.9%`) | `6.68 MiB` (`41.7%`) |
| **P3 (`160 ms`)** | `1.53 MiB` (`9.5%`) | `7.63 MiB` (`47.7%`) | `15.26 MiB` (**`95.4%`**) |
| **P4 (`280 ms`)** | `2.67 MiB` (`16.7%`) | `13.35 MiB` (**`83.4%`**) | **`26.70 MiB` (`166.9%` — exceeds `16 MiB` cap)** |

**`1-RTT` BDP break-even rate** (maximum per-origin write rate before zero-blip steady-state traffic fills the entire backlog in `1 RTT`):

| Effective Per-Origin Backlog | `P1 (10 ms)` | `P2 (70 ms)` | `P3 (160 ms)` | `P4 (280 ms)` |
| :--- | :---: | :---: | :---: | :---: |
| **`16.00 MiB` (default)** | `1,677.72 MB/s` | `239.67 MB/s` | `104.86 MB/s` | **`59.92 MB/s`** |
| **`1.28 MiB` (`R=3, N=100` scattered)** | `134.22 MB/s` | `19.17 MB/s` | `8.39 MB/s` | **`4.79 MB/s`** |
| **`0.26 MiB` (`R=3, N=500` scattered)** | `26.84 MB/s` | `3.83 MB/s` | `1.68 MB/s` | **`0.96 MB/s`** |

### 3.5 Steady-State Tombstone Floor Lag & Bootstrap Admission Latency (`[MODEL]`)

- **Healthy-link tombstone dwell:** Tombstones persist for at least `RTT + ack_cadence` (`1.0 s` default heartbeat/ack cadence). At `10k DEL/s` and `108–160 B`/tombstone `[MODEL]`, healthy steady-state retention stays under `2 MiB` across all profiles (`1.04–1.54 MiB` on `P1` to `1.32–1.95 MiB` on `P4`). At `ack = 5.0 s`, retention rises to `5.16–8.06 MiB`. Tombstone blowup happens when a peer stalls or partitions (Cliff 1), not from healthy WAN RTT alone.
- **Bootstrap 3-message admission (`PREPARE_ADMIT` / `COMMIT_ADMIT` / `COMMIT_ACK`, [#27](https://github.com/deepakrn/valkey-active-active/issues/27)):** Empty Region `C` lifts its write fence after **`2 × RTT`** (1-hop mesh) or **`4 × RTT`** (2-hop relay):

| Profile | 1-Hop Mesh (med / `~tail`) | 2-Hop Relay (med / `~tail`) | `P(>=1 control msg lost)` @ `0.5%` loss |
| :--- | :---: | :---: | :--- |
| **P1 (`10 ms ±1 ms`)** | `20 ms` / `26 ms` | `40 ms` / `52 ms` | `0%` |
| **P2 (`70 ms ±3 ms`)** | `140 ms` / `158 ms` | `280 ms` / `316 ms` | `0%` |
| **P3 (`160 ms ±8 ms`)** | `320 ms` / `368 ms` | `640 ms` / `736 ms` | `0%` |
| **P4 (`280 ms ±25 ms`, `0.5%`)** | `560 ms` / `710 ms` | `1,120 ms` / `1,420 ms` | **`R=2: 1.99%` · `R=3: 3.93%` · `R=5: 7.71%`** |

---

## 4. The 10 Workload Breaking Points (Exact Cliffs & Empirical Reality)

### Summary Matrix

| # | Cliff | Governing Limit / Default | Numerical Breaking Point (`[MODEL]` + `[MEASURED]`) | Failure Behavior |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Delete / TTL Churn Wall** ([#16](https://github.com/deepakrn/valkey-active-active/issues/16), [#29](https://github.com/deepakrn/valkey-active-active/issues/29)) | `256 MiB` emergency cap | @ `10k DEL/s`: `2.80–4.14 min` (`[MODEL]` `108–160 B`); **`7.99 min` tracked** (`56.00 B/tomb`); **`1.86 min` transition RSS** (`240.49 B`), **`1.51 min` peak** (`296.11 B`) `[MEASURED]` | Emergency ejects quietest peer (`5 s` cooldown, `10 s` min silence) — **gap found in `4a`:** no eject log fired within `25 s` of passing scaled `8 MiB` cap (`F5`). |
| **2** | **`noeviction` Mandatory Memory Cliff** ([#3](https://github.com/deepakrn/valkey-active-active/issues/3), [#6](https://github.com/deepakrn/valkey-active-active/issues/6)) | `noeviction` required | **`+15.88 B`** (`256 B` slab) to **`+31.85 B`** (`24 B` bin jump) / key `[MEASURED]`: `+151.44–+303.75 MiB` / `10M` keys (+ `16 MiB` lazy/origin) | Hard write-rejection OOM instead of LRU eviction; unbounded caches fail abruptly. |
| **3** | **OR-Set Dot Churn Accumulation** ([#18](https://github.com/deepakrn/valkey-active-active/issues/18)) | No independent dot cap | **`314.37–321.02 B/removed dot`** (`2.998–3.062 MiB/s` @ `10k rem/s`/writer `[MEASURED]`) → **`R=3, 30 min = 15.81–16.14 GiB`** (`3.3×` worse than `[MODEL]`) | Silent RSS climb until `noeviction` OOM; also converts churned sets into big keys. |
| **4** | **Scattered-Slot Collapse** ([#22](https://github.com/deepakrn/valkey-active-active/issues/22)) | `2NM` sockets; `256 MiB` global cap | `R=3, N=100`: `60k` sockets, **`1.28 MiB`/orig** (`13.4 ms` @ `100 MB/s`); `R=3, N=500`: `1.5M` sockets, **`0.26 MiB`/orig** `[MODEL]` | FD exhaustion (`EMFILE`), `2,000` probes/s/node, continuous full-sync storms. |
| **5** | **Topology Bandwidth Amplification** ([#27](https://github.com/deepakrn/valkey-active-active/issues/27), [#29](https://github.com/deepakrn/valkey-active-active/issues/29)) | `10 Gbps` NIC (`1,250 MB/s` raw / `1,125` net) | `R=10` Hub or accidental Mesh `relay=on` (`81×W`): saturates at **`13.9–15.4 MB/s`** per region `[MODEL]` | NIC egress saturation, queuing lag collapse, backlog overflow. |
| **6** | **`appendfsync always` Hold-Queue Stall** ([#21](https://github.com/deepakrn/valkey-active-active/issues/21)) | `64 MiB` hold queue | `0.671 s` @ `100 MB/s`, `1.342 s` @ `50 MB/s`, `6.711 s` @ `10 MB/s` `[MODEL]`. **`540.9 ops/s`** vs. `everysec 13,471.1` (**`24.9×` slower**); exact `67,101,354 B` cap `[SIMULATED-FSYNC-HOLD]` | Pauses `Conn 1` bulk reads (`Conn 2` control stays alive, `0` false `10 s` ejects); `ENOSPC` halts writes fail-closed. |
| **7** | **Big-Key Merge-Load & CoW Fork** ([#12](https://github.com/deepakrn/valkey-active-active/issues/12)) | `2 ms`/`256 keys` tick; `4 GiB` staging; `2` forks | `10M` keys: `39.1–117.2 s` `[MODEL]`. `50k` small: `max_slice = 1,877 µs` (`p99=0.955 ms`); **`10 MiB`+`50k` Hash: `max_slice = 81,673 µs` (`p99=37.179 / max=80.993 ms`)** `[MEASURED]`. CoW **`3×` RAM** worst case | Atomic big-key deserialization stalls event loop (`40.8×` the `2 ms` budget); `> 4 GiB` snapshot fails closed pre-transfer; fork OOM risk. |
| **8** | **Main-Thread Single-Core Ceiling** ([#24](https://github.com/deepakrn/valkey-active-active/issues/24)) | 1 event thread (`io-threads` bypass) | **`c_aa ≈ 0.73` `[MEASURED]`** → `T=16` Amdahl capped at **`0.74–0.79×`** vanilla `T=1` | Write/merge QPS plateaus on 1 core regardless of vCPU count. |
| **9** | **HLC Borrow & Writer-Slot Caps** ([#4](https://github.com/deepakrn/valkey-active-active/issues/4), [#8](https://github.com/deepakrn/valkey-active-active/issues/8), [#10](https://github.com/deepakrn/valkey-active-active/issues/10), [#19](https://github.com/deepakrn/valkey-active-active/issues/19)) | `500 ms` borrow; `4,096` writers; `64` overflow | `32.77M` burst writes; `68.27 min` @ `1 epoch/s` (`68.22 min` w/ `R=3` headroom); `65th` region `>= 65` `[MODEL]` | `-TRYAGAIN` write stall; `400.05 KiB`/maxed counter; `HOP_OVERFLOW_BLOCKED` across non-sibling peers. |
| **10** | **Compounding Multi-Factor Cliff** | `P4` + `100 MB/s` + scattered + `DEL` burst | `26.70 MiB` BDP vs. `1.28 MiB` backlog (`20.9×`); **`135.09 KB/s` CUBIC**; `13.4 ms` buffer | **Unbounded full-sync retry loop** + `0.67 s` fsync pause + `1.5–4.1 min` tombstone cliff. |

### Key Cliff Deep Dives

#### Cliff 1 — Delete / TTL Churn Wall (`256 MiB` Emergency Cap, [#16](https://github.com/deepakrn/valkey-active-active/issues/16), [#29](https://github.com/deepakrn/valkey-active-active/issues/29))

| Basis | Bytes / Tombstone | Time to `256 MiB` @ `10k DEL/s` | Safe `1 h` Partition Ceiling (`100%` / `80%`) | Multiple Faster Than `1 h` Eject |
| :--- | :---: | :---: | :---: | :---: |
| **`tombstone_mem_bytes` tracked `[MEASURED]`** | `56.00 B` | `7.99 min` | `1,331.5` / `1,065.2 DEL/s` | `7.5×` |
| **Analytical model lower bound `[MODEL]`** | `108 B` | `4.14 min` | `690` / `552 DEL/s` | `14.5×` |
| **Analytical model upper bound `[MODEL]`** | `160 B` | `2.80 min` | `466` / `373 DEL/s` | `21.5×` |
| **Transition-phase RSS slope `[MEASURED]`** | `240.49 B` | `1.86 min` | `310.1` / `248.0 DEL/s` | `32.3×` |
| **Peak-minus-before RSS `[MEASURED]`** | `296.11 B` | `1.51 min` | `251.8` / `201.5 DEL/s` | `39.7×` |

At `1,000 DEL/s`, `256 MiB` lasts `79.9 min` (tracked `56 B`), `28.0–41.4 min` (`[MODEL]` `108–160 B`), or `15.1–18.6 min` (transition RSS upper bound). Because jemalloc reused pages freed by deleted `32 B` live keys (`RSS` plateaued at `132.4–136.9 MB` across `t=12.59–18.59 s` as tombstones grew `90k → 160k`), `240.5–296.1 B/tomb` is a transition-phase upper bound, while `56.00 B` tracked vs. `108–160 B` analytical is the clean accounting undercount.

#### Cliff 3 — Uncapped OR-Set Dot Churn (`[MEASURED]` Suite 4b)

Unlike key-level tombstones (`256 MiB` emergency cap), OR-Set removed dots carry **no independent memory cap** and accumulate inside the live key until the causal floor advances or `noeviction` OOM fires. Measured single-writer churn (`32 B` element, `1,426,750` `SADD+SREM` pairs in `45.25 s`, `SCARD=0`) consumed **`314.37 B/dot` (`used`) / `321.02 B/dot` (`rss`)** — **`3.27–3.34×` worse** than the analytical `96 B` worst-case bound:

| Scenario (`[MEASURED]` rate scaled linearly) | `5 min` (`used` / `rss`) | `30 min` (`used` / `rss`) | `1 h` (`used` / `rss`) |
| :--- | :---: | :---: | :---: |
| **`R = 2`, `1k rem/s/reg`** | `179.9` / `183.7 MiB` | `1.05` / `1.08 GiB` | `2.11` / `2.15 GiB` |
| **`R = 3`, `1k rem/s/reg`** | `269.8` / `275.5 MiB` | `1.58` / `1.61 GiB` | `3.16` / `3.23 GiB` |
| **`R = 3`, `10k rem/s/reg`** | **`2.64` / `2.69 GiB`** | **`15.81` / `16.14 GiB`** | **`31.62` / `32.29 GiB`** |
| **`R = 5`, `10k rem/s/reg`** | **`4.39` / `4.48 GiB`** | **`26.35` / `26.91 GiB`** | **`52.70` / `53.82 GiB`** |

#### Cliff 4 — Scattered-Slot Connection & Backlog Collapse (`[MODEL]`, [#22](https://github.com/deepakrn/valkey-active-active/issues/22))

When slot ownership diverges across regions, each overlapping pair opens `2` directional TCP sockets (`2NM` per pair, `R(R-1)N^2` cluster-wide), slicing the `256 MiB` global cap to `min(16 MiB, 256 MiB / ((R - 1) × M))`:

| Topology (`R, N, M`) | Cluster Sockets | Sockets / Node | Socket+TLS RAM / Node (`64–256 KiB` `[WORLD]`) | Eff. Backlog / Origin | Retention @ `1 / 10 / 100 MB/s` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `R=2, N=16, M=16` | `512` | `32` | `2.0–8.0 MiB` | `16.00 MiB` | `16.78 s` / `1.68 s` / `0.17 s` |
| `R=2, N=100, M=100` | `20,000` | `200` | `12.5–50.0 MiB` | `2.56 MiB` | `2.68 s` / `0.27 s` / `0.03 s` |
| **`R=3, N=100, M=100`** | **`60,000`** | `400` | `25.0–100.0 MiB` | **`1.28 MiB`** (`12.5×` cut) | **`1.34 s` / `0.13 s` / `0.013 s`** |
| **`R=3, N=500, M=500`** | **`1,500,000`** | **`2,000`** | `125.0–500.0 MiB` | **`0.26 MiB`** (`62×` cut) | **`0.27 s` / `0.027 s` / `0.003 s`** |
| `R=5, N=100, M=100` | `200,000` | `800` | `50.0–200.0 MiB` | `0.64 MiB` | `0.67 s` / `0.07 s` / `0.007 s` |

At `R=3, N=500`, `2,000` sockets/node exceed default `ulimit -n 1024`, emit `2,000` heartbeats/s/shard, and queue full syncs behind the `2`-fork concurrency limit.

#### Cliff 5 & Cliff 9 — Key Ceiling Numbers (`[MODEL]`)

- **Topology bandwidth amplification (`10 Gbps` NIC = `1,250 MB/s` raw / `~1,125 MB/s` net):** Full Mesh `relay=off` carries `(R - 1) × W` (`R=5` max `W = 281.3 MB/s` net; `R=10` max `125.0 MB/s` net). Hub-and-Spoke or accidental Mesh `relay=on` carries `(R - 1)² × W`, collapsing `R=10` max `W` to **`13.9 MB/s` net (`15.4 MB/s` raw)** and sending `4,050 MB/s` (`32.40 Gbps`) at `W = 50 MB/s`.
- **HLC borrow (`500 ms`):** `32.77M` burst writes before `-TRYAGAIN`; a `2 s` NTP step-back borrows `3.05 ms` at `100k w/s` and saturates at `16.38M w/s`.
- **Writer-slot / retired-writer / fold-marker cap (`4,096`):** Steady-state `R=3` saves `1,365.3×` over maxed `1M` PN-Counters (`97.27 MiB` vs. `129.70 GiB`). One maxed counter = `400.05 KiB` (`10k` maxed = `3.82 GiB`). With GC pinned, `1 epoch/s` exhausts `4,096` retired writers in `68.27 min` (`68.22 min` with `R=3` headroom; `6.83 min` at `10 epoch/s`).
- **High-ID overflow cap (`64` entries for regions `>= 65`):** A `65th` distinct high-ID region on one relay path halts non-sibling replication fail-closed (`HOP_OVERFLOW_BLOCKED`).

#### Cliff 10 — Compounding Multi-Factor Cascade (`P4` + `100 MB/s` + Scattered + `DEL` Burst)

```mermaid
flowchart TB
    S0["t=0 s: P4 link (280 ms, 0.5% loss) +<br/>100 MB/s writes + R=3,N=100 scattered + 10k DEL/s"]
    S1["t=13.4 ms: 1.28 MiB per-origin backlog overflows<br/>(BDP=26.70 MiB is 20.9x larger than backlog!<br/>Buffer holds 4.8% of one RTT)"]
    S2["t=0.67 s: 64 MiB fsync hold queue saturates<br/>if disk stalls (Conn 1 paused, Conn 2 alive)"]
    S3["Measured CUBIC ceiling = 135.09 KB/s per socket<br/>(741 sockets needed for 100 MB/s!<br/>1 GiB full sync takes 2.21 h)"]
    S4["39.1 s merge-load writes 37.3 MiB even @ 1 MB/s/shard<br/>(>> 1.28 MiB backlog) -> REPEATED FULL_SYNC THRASH"]
    S5["t=1.51-4.14 min (RSS/model): 10k DEL/s breaches<br/>256 MiB tombstone budget (tracked: 7.99 min)<br/>-> emergency ejection and destructive rejoin"]

    S0 --> S1 --> S2 --> S3 --> S4 --> S5
```

---

## 5. Empirical Cross-Region Benchmark Summary & Links

Full methodology, per-run JSON payloads, and reproduction script live in this repository:
- **Report:** [perf-benchmarks/BENCHMARK_RESULTS.md](perf-benchmarks/BENCHMARK_RESULTS.md)
- **Raw Data:** [perf-benchmarks/results.json](perf-benchmarks/results.json)
- **Harness (stdlib-only Python 3):** [perf-benchmarks/run_aa_perf_bench.py](perf-benchmarks/run_aa_perf_bench.py)

**Environment:** 24-vCPU `Intel(R) Xeon(R) CPU @ 2.20GHz`, `94.29 GiB` RAM, Linux `7.3.3 (x86_64)`, standard optimized `BUILD_TLS=yes` binary (`jemalloc-5.3.0`, no ASan), `OpenSSL 3.6.5` (`TLS_AES_256_GCM_SHA384`), `tcp_congestion_control = cubic`, `tcp_timestamps = 1`, `lo MTU = 1500` with `tso`/`gso`/`gro` disabled (`tcpi_snd_mss = 1448 B`).

### 5.1 RTT Isolation Proof (`unshare -r -n` + `tc prio`/`u32`/`netem`)

| Profile | Target RTT / Loss | Local Client `127.0.0.1` Avg / Max (ms) | Peer `127.0.0.2 ↔ 127.0.0.3` Min / Avg / Max (ms) | Observed ICMP Loss | Verified `tcpi_snd_mss` | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **P1** | `10 ms ±1 ms` / `0.0%` | `0.049` / `0.102` | `8.256` / `10.405` / `11.971` | `0.0%` (`n=20`) | `1448 B` | **PASS** |
| **P2** | `70 ms ±3 ms` / `0.0%` | `0.039` / `0.057` | `66.270` / `69.961` / `73.321` | `0.0%` (`n=20`) | `1448 B` | **PASS** |
| **P3** | `160 ms ±8 ms` / `0.0%` | `0.035` / `0.046` | `152.044` / `162.043` / `173.857` | `0.0%` (`n=20`) | `1448 B` | **PASS** |
| **P4** | `280 ms ±25 ms` / `0.5%` | `0.043` / `0.059` | `241.572` / `280.751` / `348.361` | `0.4%` (`n=250`) | `1448 B` | **PASS** |

### 5.2 Headline `Predicted | Measured | Ratio | Root Cause` Summary

| Suite / Probe | Predicted `[MODEL]` | Measured `[MEASURED]` | Ratio / Delta | Root Cause |
| :--- | :---: | :---: | :---: | :--- |
| **Suite 1 `SET` CPU (`T=1`)** | `c_aa = 0.25–0.50` | `aa_solo 66.1%` vs. `vanilla 38.2%` (**`c_aa ≈ 0.73`**) | **`1.73×` CPU** | HLC + `12 B` meta + backlog + dedup + XOR digest on main thread |
| **Suite 1 Bin Sweep (warmed)** | `+16–32 B`/key | `24 B`: **`+31.85 B`**; `256 B`: **`+15.88 B`** | `0.99–1.00×` | Jemalloc bin jump at `24 B`; flat `16 B` slab at `256 B` |
| **Suite 2 `10k` Hash Delta** | `196 B` (`5,350×`) | **`243.9 B`** warmed (`274.0 B` unwarmed) → **`4,346.8×`** (`3,868.6×`) | `0.81×` win | `AAFRAME` v4 header is `104 B` + RESP array framing |
| **Suite 3a `P4` `p99` Conv (mTLS)** | `177.5` / `355.0 ms` (no loss) | **`462.83`** (1-hop) / **`739.44 ms`** (2-hop) | **`2.61×` / `2.08×`** | Real `0.5%` TCP HoL retransmission stalls |
| **Suite 3b Hot-Key `P4` `10`/`100 w/s`** | `50.34%` / `99.91%` `P(RTT/2)` | **`62.50%`** / **`99.81%`**; **CRDT `600/600` (`0` lost)** | Tracks `P(RTT/2)` | Loss widens blind window; CRDT merges commute |
| **Suite 3c Raw TCP `P4 0.5%`** | `89.57 KB/s` Reno (`MSS=1448`) | **`135.09 KB/s`** CUBIC (`24.7 s`, `cwnd=19`, `18` retrans) | **`1.51×` Reno** (`28.74×` ↓ vs. `P4 0%`) | CUBIC beats Reno but cannot defeat ordered loss stall |
| **Suite 4a Tombstones (`8 MiB` cap)** | `108–160 B`/tomb | **`56.00 B` tracked**; `240.49 B` slope / `296.11 B` peak RSS | `1.9–2.9×` vs. `[MODEL]` | `tombstone_mem_bytes` undercount + jemalloc page reuse |
| **Suite 4b OR-Set Churn (`R1`)** | `16–96 B` (`0.15–0.92 MiB/s`) | **`314.37–321.02 B/dot`** (`2.998–3.062 MiB/s` @ `10k/s`) | **`3.27–3.34×` worse** | Full element/dict/dot storage; no cap or active defrag |
| **Suite 4c Merge-Load `p99`** | Small `< 5 ms`; big `> 60 ms` | Small: **`0.955 ms`** (`max 2.143`); `10 MiB`+Hash: **`37.179 ms`** (`max 80.993`) | `40.8×` `2 ms` budget | Atomic single-tick deserialization of large objects |
| **Suite 4d `fsync` Hold `[SIMULATED-FSYNC-HOLD]`** | `64 MiB` cap; `0` false ejects | `everysec 13,471` vs. `always 541 ops/s` (`24.9×`); held `67,101,354 B`, `0` false ejects | `99.99%` exact cap | `Conn 2` control stayed live past `11.5 s`; `0.065 s` drain |
| **Suite 4e Backlog (`1.28 MiB`, `P4`)** | `0%`: `4.79 MB/s`; `0.5%`: collapse | `0%` @ `6.0 MB/s`: `5.158 MB/s` (`lag=731`); **`0.5%` @ `2.0 MB/s`: `0.245 MB/s` (`lag=8,962`)** | **`8.74 MiB` payload (`6.83×`)** / `9.83 MiB` framed (`7.7×`) | `0.5%` loss collapses goodput at `42%` of the no-loss BDP bound |

### 5.3 Transparent Methodology Caveats (`F1`–`F6`)

- **`F1` (Suite 3a probe cadence):** Used `poll_get` fallback (`0.5 ms` sleep cadence) across all runs; `350/350` delivered per run, adding `~0.5–0.7 ms` floor overhead on `P1`.
- **`F2` (Suite 4d fsync injection):** Kernel `dm-delay` requires root, so Suite 4d used `--aa-sim-fsync-hold` (tagged `[SIMULATED-FSYNC-HOLD]`).
- **`F3` (Suite 1 client cap & `io-threads` spin):** The 16-thread Python GIL client capped QPS at `~98k ops/s`, so `T=1 → T=2` CPU jumped `+61.6 pp` (`38.2% → 99.8%` vanilla) and `+75.5 pp` (`66.1% → 141.6%` `aa_solo`) due to `io-threads` spin-loop overhead rather than higher throughput. Only `T=1` CPU% (`c_aa ≈ 0.73`) is unconfounded.
- **`F4` (Suite 3c `FULLSYNC_AA` transfer size):** A `3 MB` incompressible RDB completed in `~14–18` RTTs (slow-start dominated, `649.01 KB/s` at `P4 0.5%`), so steady-state loss collapse comes from the `24.7 s` raw TCP flow (`135.09 KB/s`).
- **`F5` (Suite 4a drain & eject log):** `60,000` early tombstones drained during `t=0–6.72 s` before pure accumulation began at `t=7.56 s`, and no `"Emergency tombstone cap hit"` log appeared within `25.0 s` of crossing `8 MiB` at `t=17.76 s`. Follow-up inspection of `last_ack_mstime` / GC drain gating is tracked in Section 8.
- **`F6` (Suite 4e reconnect reset):** `AA PEER DEL` cleared peer cursor state, forcing `FULLSYNC_AA` on every Phase 2 reconnect; only `delivered_payload_MB_s_live` and `lag_ops_at_burst_end` represent unconfounded streaming overflow evidence.

---

## 6. Workload Fit Matrix: Better Supported vs. Conditional vs. Anti-Patterns

### 6.1 All 23 Concrete Workloads (6 Green / 6 Yellow / 11 Red)

| # | Workload | Tier | Valkey Type / Conflict Rule | First Breaking Point / Key Guardrail | P1–P4 Sensitivity |
| :-: | :--- | :---: | :--- | :--- | :--- |
| **1** | Global user sessions & auth tokens (bounded TTL keyset) | **Green** | `Field-LWW Hash` or `LWW String` | Enforce TTLs, `< 2 KiB` payloads (`PERSIST <= 10 KiB`), `noeviction` headroom against bot bursts | P1–P3 clean; P4 widens revocation window |
| **2** | E-commerce shopping carts (SKUs + quantities) | **Green** | `Add-Wins OR-Set` + `Field-LWW Hash` (embedded `PN-Counter`) | Use `HINCRBY` deltas only (never mix `SET`/`HSET` resets); keep `stock >= 0` in CP checkout store | P1–P3 clean; P4 lags rapid cross-region checkout |
| **3** | Feature flags, routing rules & dynamic configs | **Green** | `LWW String` / `Field-LWW Hash` | Store one flag per Hash field (never monolithic JSON blob); monitor `conflict_lww_losses_total` | P1–P4 strong (read-heavy, rare writes) |
| **4** | Soft / approximate API rate limiters & usage metering | **Green** | `PN-Counter` (`INCR`/`INCRBY`) | Use `1–5 min` buckets (not `1 s` TTLs to avoid `DEL` churn); accept `rate × RTT` soft overshoot | P1 tightest; P3–P4 need wider soft buffer |
| **5** | Gaming player profiles & match metadata | **Green** | `Field-LWW Hash` + `Add-Wins OR-Set` | Keep `ZSET` leaderboards and hard currency separate; monitor `crdt_writer_slots_max` | P1–P3 clean; P4 lags match-end sync briefly |
| **6** | Ad-tech / analytics / clickstream additive counters | **Green** | `PN-Counter` (int / fixed-point float) | Batch high-rate events; watch `T=1` main-thread ceiling (`c_aa ≈ 0.73`) and `int64` slot overflow | P1–P3 strong; P4 capped at `~135 KB/s`/flow |
| **7** | Financial account views & fraud caches (DR-first, home-region affinity) | **Yellow** | `Field-LWW Hash` / `PN-Counter` | Pin writes to home region; stamp CP ledger sequence; disclose cross-region RPO (`lag × write_rate`) | P1–P2 preferred; P3–P4 widen DR RPO |
| **8** | Geo-distributed read-through cache (bounded TTL keyset) | **Yellow** | `LWW String` / `Field-LWW Hash` | Bounded top-`K` cardinality under `noeviction` + CoW fork headroom; keep `DEL` rate inside budget | P1–P3 viable; P4 amplifies expiry backlog |
| **9** | Analytics unique-visitor dedup via HyperLogLog (MVP workaround) | **Yellow** | Per-region HLL keys (no replicated write) | `PFADD`/`PFMERGE` fail closed; `PFCOUNT` is local-only (`pfcount_suppressed_total`). Union client-side | Independent per region; union lags poll interval |
| **10** | Moderate-churn ephemeral keys (`100–1,000 DEL/s`, brief splits) | **Yellow** | `LWW String` / `PN-Counter` + tombstones | `1k DEL/s` hits `256 MiB` in `15.1–41.4 min` (`79.9 min` tracked `56 B`); throttle purges, alert at `60%/80%` | P1–P3 tolerable; P4 loss extends floor lag |
| **11** | Low-churn shared hot keys & small ML feature hashes (`< 10 KiB`) | **Yellow** | `Field-LWW Hash` / `LWW String` | Same-key LWW loss hits `22–63%` at `10 w/s` (`P2`–`P4`); partition fields by region or keep `< 1 w/s` | P1–P2 viable; P3–P4 poor for shared keys |
| **12** | Large Cluster deployments (`> 100` shards/region, aligned slots) | **Yellow** | Aligned 1:1 Cluster Mode shards | Keep `N = M` aligned; raise `ulimit -n`; cap `max-peer-connections`; avoid scattered migrations (`2NM`) | P1–P4 sensitive to `1 s` probes & full syncs |
| **13** | Strict hard-cap API quotas (`count <= K`) | **Red** | Impossible in PA/EL without escrow | Partitioned `60 + 60 = 120 > 100` ([#20](https://github.com/deepakrn/valkey-active-active/issues/20)); use per-region escrow or CP store | Breaks everywhere, worst on P3–P4 |
| **14** | Financial account balances / double-spend ledgers (cross-region writes) | **Red** | Cross-key `MULTI`/`WATCH` not atomic | Torn debit/credit + negative balance (`10 - 7 - 6 = -3`) | Breaks everywhere under concurrency |
| **15** | Global inventory / ticket reservation (`stock >= 0` hard floor) | **Red** | Bounded counter impossible without escrow | Concurrent final-unit oversell under any partition or lag | Breaks everywhere, worst on P3–P4 |
| **16** | Gaming global leaderboards & ranked matchmaking (`ZSET`) | **Red** | `ZADD`/`ZINCRBY`/`ZREM` (Phase 2+) | Fails closed (`PERMANENT_UNSUPPORTED`) in MVP | Fails identically across P1–P4 |
| **17** | Geo-distributed unbounded LRU/LFU cache | **Red** | Requires automatic eviction | Forbidden: `noeviction` mandatory ([#3](https://github.com/deepakrn/valkey-active-active/issues/3)); use Active-Passive CCR import mode | Fails identically across P1–P4 |
| **18** | Distributed locks & leader election | **Red** | `SET NX`/`XX`/`SETNX`/`MSETNX` | Fails closed; unsafe override permits dual-lock corruption | Fails identically across P1–P4 |
| **19** | Multi-region job / task queues | **Red** | `BLPOP`/`BRPOP`/`LMOVE`/`XADD` | Exact-once pop impossible in PA/EL; Streams are Phase 2+ | Fails identically across P1–P4 |
| **20** | Real-time chat / ordered activity feeds | **Red** | `LIST` (`LPUSH`/`LINSERT`) / `APPEND` | Fails closed; index replay diverges; RGA Lists are Phase 2+ | Fails identically across P1–P4 |
| **21** | High-churn ephemeral telemetry (`> 10k DEL/s`) | **Red** | `LWW String` + tombstones | Hits `256 MiB` in `1.51–4.14 min` (RSS/model; `7.99 min` tracked) -> emergency ejection & rejoin storm | Bad on P1; severe on P3–P4 |
| **22** | Multi-MB blob / hot-updated ML feature-vector store | **Red** | Large `LWW String` (`>= 1 MB`) | Breaks `2 ms` tick (`81.7 ms` @ `10 MiB`+Hash); `PERSIST > 10 KiB` lazy fetch; `4 GiB` staging; `3×` CoW | P1 saturates NIC; P4 drops to `~135 KB/s` |
| **23** | Complex Lua / Function RMW pipelines (`EVAL`/`EVALSHA`) | **Red** | Arbitrary server-side scripts | Fails closed (`PERMANENT_UNSUPPORTED`); non-idempotent RMW diverges | Fails identically across P1–P4 |

**Additional cross-cutting MVP gates ([#21](https://github.com/deepakrn/valkey-active-active/issues/21), [#24](https://github.com/deepakrn/valkey-active-active/issues/24)):** `valkey-search` lacks remote-apply secondary-index hooks (Phase 2+); writing extended Active-Active snapshots creates a **one-way persistence rollback boundary** (binary upgrades stay reversible only while disabled); and enabling Active-Active fails closed on non-empty vanilla Valkey 9.x data directories (import into a clean cluster).

### 6.2 Why This Design Excels vs. Naive Whole-Key LWW

| Mechanism | Naive Whole-Key LWW | This Valkey Active-Active Design | Deliberate MVP Constraint |
| :--- | :--- | :--- | :--- |
| **Per-key metadata** | Embeds `20 B`+ shard UUIDs (`+171.66 MiB` / `10M` keys) or `O(shards)` vectors | `12 B` logical base payload (`O(1)`), `0 B` default-off overhead | `+15.88–31.85 B` marginal `[MEASURED]`; `noeviction` mandatory |
| **Concurrent collections** | Overwrites concurrent `INCR`, disjoint `HSET`, `SADD`/`SREM` | Delta-state CRDT module ABI: PN-Counter, Add-Wins OR-Set, Field-LWW Hash (`0/600` lost `[MEASURED]`) | Lists, `ZSET`, Streams, `APPEND`, `PFADD` fail closed (Phase 2+) |
| **Large Hash updates** | Ships whole `1 MiB` object (`1,048.6 MB/s` @ `1k/s`) | **`243.9–274.0 B` `AAFRAME` delta → `3,869–4,347×` reduction `[MEASURED]`** | Multi-MB monolithic strings still ship whole & stall ticks |
| **Counter compaction** | Unbounded failover slot leak (`129.7 GiB` @ `1M × 4,096`) | Two-step fold-then-purge keeps steady state `O(active regions)` (`97.3 MiB` @ `R=3`) | `4,096` slot/marker/retired cap fails closed if GC stalls |
| **Transport & fencing** | Push-coupled senders, external lock managers | Receiver-initiated dual sockets (`Conn 1` data / `Conn 2` control), `TLS`-before-`AUTH`, software epoch fencing, `512 KiB`/shard digests | `16 MiB` backlog = `0.17 s` @ `100 MB/s`; `64` overflow hops `>= 65` |
| **Full sync** | Stop-the-world snapshot load freezes clients | Forked sender (`2` max) + cooperative `256 keys / 1 ms` merge (`0.955 ms` `p99` small keys `[MEASURED]`) | Single big key blocks atomically (`81.7 ms` @ `10 MiB`+Hash); `4 GiB` staging; `3×` CoW |

### 6.3 Five-Way Architectural Alternatives Matrix

| Dimension | Valkey Active-Active (MVP) | Single-Region Primary + Read Replicas | Active-Passive CCR | Regional Cache + CP Backing Store | External Consensus / CP DB |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Consistency** | PA/EL (HLC + CRDT eventual) | Single-primary; async stale reads | Single active; async DR | CP truth + async/TTL cache | CP/EC (linearizable) |
| **Local read / write** | Sub-ms / **sub-ms** | Sub-ms / `1 × RTT` | Sub-ms / sub-ms (active only) | Sub-ms hit / WAN RTT | Tens–hundreds of ms / `1–2 × RTT` |
| **Partition writes** | **All healthy regions** | Primary region only | Active region only | Reads warm; writes stall on minority | Majority quorum only |
| **Hard invariants / `SET NX`** | **No** (fails closed) | Yes | Yes | Yes (CP store) | **Yes** |
| **Eviction policy** | **`noeviction` only** | Full LRU/LFU/TTL | **LRU/LFU in cache import mode** | Full LRU/LFU/TTL | Disk-backed |
| **Cross-region RPO** | `lag_ms × write_rate` | `lag_ms × write_rate` | `lag_ms × write_rate` | `0` (committed CP writes) | `0` (quorum writes) |
| **Data types (MVP)** | String, PN-Counter, OR-Set, Field-LWW Hash | **All** Valkey + Lua + search | **All** Valkey + Lua | Arbitrary (incl. multi-MB blobs) | Relational / KV schemas |
| **Best fit** | Tier 1 sessions, carts, flags, soft limits, counters | Read-heavy global, `ZSET` leaderboards, Lua | Warm DR, evictable geo-caches | Unbounded LRU caches, big blobs | `stock >= 0`, ledgers, locks, hard quotas |

### 6.4 Three Hybrid Reference Architectures

1. **Global E-Commerce:** Valkey Active-Active (sessions, OR-Set/Hash carts, flags) + CP Database (checkout, `stock >= 0`, payments) + Object Store/CDN (multi-MB media).
2. **Financial Services:** Valkey Active-Active (home-region-pinned account views, fraud features, velocity counters) + CP Database (authoritative balances & double-entry transfers).
3. **Gaming & Ad-Tech:** Valkey Active-Active (profiles, cosmetics, additive `PN-Counter` rollups) + Single-Region Valkey w/ Read Replicas (`ZSET` leaderboards until Phase 2+) + region-local Valkey (`> 10k DEL/s` raw telemetry rolled up periodically).

### 6.5 Architectural Decision Tree

```mermaid
flowchart TB
    Start["New multi-region workload request"]
    Q1{"Requires linearizability, SET NX locks,<br/>stock >= 0, hard <= K quota,<br/>or cross-key atomic tx?"}
    OptCP["External Consensus / CP Database<br/>(hybrid: CP invariants + AA cache)"]
    Q2{"Needs sub-ms local WRITES in<br/>multiple regions surviving splits?"}
    Q2a{"Disposable evictable cache or<br/>warm DR cutover?"}
    OptCCR["Active-Passive CCR<br/>(import mode allows eviction)"]
    OptRR["Single-Region Primary +<br/>Cross-Region Read Replicas"]
    Q3{"Needs unbounded LRU eviction<br/>or >= 1 MB hot-updated blobs?"}
    OptRegCache["Regional LRU Cache +<br/>CP Global Backing Store"]
    Q4{"Uses MVP-unsupported ops:<br/>ZSET, LIST, STREAM, APPEND,<br/>EVAL, BLPOP, PFADD, or search index?"}
    OptAlt["Refactor to MVP CRDTs, keep<br/>single-region, or wait for Phase 2+"]
    Q5{"DEL > 1k/s, shared hot LWW > 10 w/s<br/>on P2-P4, or P4 0.5% > 135 KB/s/flow?"}
    OptGuard["Apply Tier 2 Guardrails:<br/>region-local rollup, aligned shards,<br/>sized backlog/tombstone budget"]
    OptAA["DEPLOY Valkey Active-Active<br/>(Tier 1: PA/EL, CRDT module,<br/>noeviction, TLS-before-AUTH)"]

    Start --> Q1
    Q1 -->|"Yes"| OptCP
    Q1 -->|"No"| Q2
    Q2 -->|"No"| Q2a
    Q2a -->|"Yes"| OptCCR
    Q2a -->|"No"| OptRR
    Q2 -->|"Yes"| Q3
    Q3 -->|"Yes"| OptRegCache
    Q3 -->|"No"| Q4
    Q4 -->|"Yes"| OptAlt
    Q4 -->|"No"| Q5
    Q5 -->|"Yes"| OptGuard
    Q5 -->|"No"| OptAA
    OptGuard -.->|"If guardrails fail"| OptRegCache
```

---

## 7. Product Positioning & Go-To-Market (GTM) Playbook

### 7.1 Core Positioning & Dual Audience Lens

**Category statement:** For platform teams running latency-sensitive multi-region applications, **Valkey Active-Active** provides **sub-millisecond local reads and writes with continuous regional DR** under a **PA/EL** contract, using compact metadata (`12 B` logical base payload, `0 B` default-off overhead), **delta-state CRDT convergence** for core collections, and **no external coordinator or dedicated storage fencing**.

| Dimension | OSS Valkey Community Lens | Enterprise / Managed Product Lens |
| :--- | :--- | :--- |
| **Lead value** | Lean core hooks + narrow versioned CRDT module ABI keeping vanilla Valkey untouched until opted in. | Regional DR and multi-region write locality with fail-closed boundaries, explicit sizing formulas, and SRE runbooks. |
| **Proof points** | Default-off parity on Valkey 9.x; receiver-initiated TLS-before-AUTH stream; phased upstream delivery ([#24](https://github.com/deepakrn/valkey-active-active/issues/24), [#26](https://github.com/deepakrn/valkey-active-active/issues/26)); transparent command interception with CRDT module loaded. | Bounded-lease 3-message admission, `relay=on\|off` egress control, dual-socket probes (`1 s / 10 s`), `512 KiB/shard` anti-entropy digests, `12` canonical metrics, `4` runbooks ([#27](https://github.com/deepakrn/valkey-active-active/issues/27)–[#29](https://github.com/deepakrn/valkey-active-active/issues/29)). |
| **Measured evidence** | `4,346.8×` Hash delta reduction (`243.9 B` warmed `[MEASURED]`); `0/600` CRDT lost updates; `0.955 ms` `p99` small-key merge-load. | Honest disclosure of `c_aa ≈ 0.73`, `314–321 B/dot` OR-Set churn, `56 B` vs. RSS tombstone gap, and `135.09 KB/s` `P4 0.5%` CUBIC ceiling. |

### 7.2 Four Vertical Playbooks (`P1`–`P4`)

| Vertical | Primary Value Mode | Recommended Profile | Core Types | Headline Proof Point | Hard Exclusion |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Global E-Commerce & Retail** | Active-active locality | `P2` / `P3` | OR-Set, Field-LWW Hash (+ counters) | `243.9 B` warmed delta on `1.06 MB` Hash (`4,346.8×` `[MEASURED]`); `0` lost concurrent SKU adds | Hard `stock >= 0` checkout reservation, single-use promo locks |
| **Financial Services & Payments** | DR-first + home-region affinity | `P1` / `P2` | Field-LWW Hash, PN-Counter (non-ledger) | `TLS`-before-`AUTH`, zombie self-fencing, `64 MiB` `appendfsync always` hold (`0` false `10 s` ejects `[SIMULATED-FSYNC-HOLD]`) | Double-spend ledgers, atomic multi-key transfers, "zero RPO" claim |
| **Global SaaS, Identity & Gateways** | Active-active locality + soft metering | `P2` / `P3` (`P4` low-rate) | LWW String/Hash, OR-Set, PN-Counter | `PN-Counter` `0/600` lost across `P1`–`P4` `[MEASURED]`; writer compaction bounds slot growth | Hard global `<= K` rate quotas without escrow; un-throttled `DEL` revocations |
| **Gaming, Media & Ad-Tech** | Edge locality + additive counts | `P2`–`P4` (additive/sticky) | Field-LWW Hash, PN-Counter, OR-Set | Explicit `relay=off` keeps `R=5, W=50 MB/s` at `200 MB/s` vs. `800 MB/s` relayed `[MODEL]` | `ZSET` leaderboards, ordered `LIST`, `Streams`, native HLL merge (Phase 2+) |

### 7.3 Five-Minute Customer Qualification & Disqualification Rubric

Disqualify immediately on **any single Disqualify** answer; require written sizing plus a target-RTT WAN PoC on **2+ Cautions**:

```mermaid
flowchart LR
    Q["6 Discovery Questions<br/>(5-minute intake)"] --> D{"Any Disqualify?"}
    D -->|"Yes"| Alt["Redirect to Read Replicas,<br/>Active-Passive CCR, or<br/>Regional Cache + CP Store"]
    D -->|"No"| C{"2 or more Cautions?"}
    C -->|"Yes"| PoC["Require Sizing Sign-off +<br/>Target-RTT WAN PoC"]
    C -->|"No"| Go["Qualified for Active-Active<br/>MVP Pilot"]
```

| # | Discovery Question | Pass | Caution (Size & Verify in PoC) | Disqualify (Do Not Deploy AA MVP) |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Required commands & invariants?** | Unconditional strings/TTLs/`DEL` + `INCR*`, `SADD`/`SREM`, `HSET`/`HDEL`/`HINCRBY` | `PFCOUNT` local-only, `PERSIST > 10 KiB`, opt-in coarse LWW | `SET NX`, `WATCH`/`MULTI` atomicity, `BLPOP`/`XADD`, `EVAL`, hard `>= 0`/`<= K`, MVP `LPUSH`/`ZADD`/`PFADD` |
| **2** | **Memory policy & headroom?** | `noeviction` + room for `+16–32 B`/key, `496 B` counters, `1,976 B` OR-Sets, `1.5–2×` CoW, `16 MiB`/origin | `> 70%` used RAM pre-AA or `> 10 MB/s`/shard write rate | Requires LRU/LFU eviction on authoritative dataset |
| **3** | **Peak `DEL` rate & OR-Set `SREM` rate?** | `<= 100 DEL/s` & low `SREM`, partitions `< 15 min` | `100–1,000 DEL/s` (`15–41 min` real/model to `256 MiB`) or moderate `SREM` churn | Sustained **`>= 10k DEL/s`** or **`>= 10k SREM/s`/region** (`15.8–16.1 GiB` per `30 min` @ `R=3` `[MEASURED]`) |
| **4** | **Cross-region hot-key write overlap?** | Home-region sticky or CRDTs; NTP `<= 500 ms` (`5 s` hard cap) | Moderate shared LWW on `P2`–`P3`; monitors `conflict_lww_losses_total` | Tight shared-key LWW loops on `P3`–`P4` (`22–63%` loss @ `10 w/s`), mixed `SET`+`INCRBY`, NTP `> 5 s` |
| **5** | **Region count, shards & slot alignment?** | `2–5` regions (`1..64`), aligned `N = M`, `relay=off` full mesh | `6–10` regions, hub/ring `relay=on`, moderate asymmetry | Scattered slots exhausting FDs/backlogs (`R=3, N=500` -> `0.26 MiB`) or `> 64` regions `>= 65` |
| **6** | **Max value, snapshot & `fsync` policy?** | Keys `< 10 KiB`, snapshot `<= 4 GiB`, `appendfsync everysec` | Values `10 KiB–1 MiB`, snapshot `> 4 GiB`, `always` @ `10–50 MB/s` (`24.9×` slower) | Frequent multi-MB big-key writes (`81.7 ms` stalls), `always` @ `> 100 MB/s` (`0.67 s` hold) |

### 7.4 Honest Competitive Positioning vs. Commercial CRDBs & Alternatives

- **Where open-source Valkey Active-Active leads:** Open governance and zero license lock-in; lean core hooks with `0 B` default-off overhead on Valkey 9.x; compact `12 B` base metadata and `34 B` PN-Counter writer slot; receiver-initiated dual sockets with `TLS`-before-`AUTH`; cooperative `256 keys / 1 ms` merge-loading; and a modular versioned CRDT ABI ([#17](https://github.com/deepakrn/valkey-active-active/issues/17)).
- **Where mature proprietary commercial CRDBs currently lead (until Phase 2+ lands):** Native CRDT support for **Lists, Sorted Sets, Streams, HyperLogLog, Bitfields, and JSON**, plus automated multi-region control planes and longer production history.
- **Redirect honestly** to Read Replicas (`ZSET`/Lua/single-writer), Active-Passive CCR (evictable caches, DR cutovers), or Regional Cache + CP DB (hard invariants, multi-MB blobs) whenever Section 7.3 disqualifies a workload.

### 7.5 Anti-Messaging (12 Prohibited Claims)

| Prohibited Claim | Approved Factual Replacement |
| :--- | :--- |
| **"Strongly consistent" / "linearizable" / "global ACID"** | "PA/EL with sub-ms local ops and eventual convergence via `(HLC, region ID)` and delta-state CRDTs." |
| **"Drop-in replacement for any Redis or Valkey app"** | "Direct interception for unconditional LWW and MVP CRDTs with module loaded; incompatible commands fail closed." |
| **"Zero data loss under any partition or regional outage"** | "Zero loss for already-relayed writes; sudden whole-region loss drops `replication_lag_ms × write_rate`." |
| **"Unbounded multi-region LRU/LFU cache"** | "Authoritative `noeviction` store; use Active-Passive cache import mode for evicting caches." |
| **"Zero memory overhead"** (unqualified) | "Zero overhead when disabled; when enabled, `12 B` base payload (`+15.9–31.9 B` marginal `[MEASURED]`) plus CRDT, tombstone, backlog, and CoW headroom." |
| **"Unlimited regions, shards, or delete rates"** | "Explicit fail-closed caps (`64` overflow hops, `256 MiB` tombstone budget, `4,096` writer slots, `2NM` scattered sockets)." |
| **"Instant partial-sync recovery after any blip"** | "Partial sync covers gaps inside the sized backlog (`16 MiB` = `0.17 s` @ `100 MB/s`); larger gaps run cooperative full sync." |
| **"Supports all Valkey data types in MVP"** | "MVP covers Strings (LWW), PN-Counters, OR-Sets, and Field-LWW Hashes; Lists, `ZSET`, Streams, and HLL merge are Phase 2+." |
| **"Autonomous zero-config multi-region mesh"** | "Explicit operator/control-plane peering (`add-peer`, `relay=on\|off`) with optional fallback peers." |
| **"Lossless rollback to Valkey 9.x after enabling"** | "Reversible binary upgrade while disabled; one-way persistence boundary once extended snapshots are written." |
| **"Explains every lost write automatically"** | "Read-only `debug-key-provenance` shows winning state; `conflict_lww_losses_total` tracks shard conflict rate." |
| **Promotional superlatives** | Do not use: *revolutionary, seamless, bulletproof, game-changing, magic, unbreakable, infinite, effortless, 100% consistent.* |

### 7.6 Day-0 Pilot Readiness Checklist

1. Unique permanent `region_id` (`1..65,534`; prefer `1..64` to stay inside the inline loop mask).
2. Clean empty data directory (or explicit import of vanilla Valkey 9.x data).
3. `--maxmemory-policy noeviction` with headroom for metadata, `16 MiB`/remote origin, tombstones, OR-Set churn, and CoW (`1.5–2×` or `1` fork).
4. `--appendonly yes --aof-use-rdb-preamble yes`.
5. Replication mutual TLS and `AUTH` enabled (`TLS` strictly before `AUTH`).
6. Loadable CRDT module installed before issuing `INCR*`, `SADD`/`SREM`, or `HSET`/`HDEL`/`HINCRBY`.
7. Host NTP synchronized within `500 ms` target (`5 s` hard post-carry skew ceiling).
8. `bootstrap_ready == true`, replication lag within SLO, and `audit-slots` showing `anti_entropy_drift_buckets == 0` before shifting production traffic.
9. Track Day 7 / 30 / 60 signals: `PERMANENT_UNSUPPORTED` (`0` unexpected), `pfcount_suppressed_total`, peak `tombstone_budget_pct` (`< 40%`), `crdt_writer_slots_max` (`< 16`), `clock_skew_rejections_total` (`0`), `hop_overflow_drops` (`0`), and `anti_entropy_drift_buckets` (`0`).

---

## 8. Open Performance Engineering Priorities & Phase 2+ Roadmap

Ordered directly by severity surfaced in the live `tc netem` benchmarks and analytical stress-test:

| Priority | Item | Evidence / Trigger | Proposed Engineering Action |
| :---: | :--- | :--- | :--- |
| **P0** | **Tombstone RSS accounting & emergency eject audit** | Suite 4a (`F5`): `tombstone_mem_bytes = 56.00 B` vs. `108–160 B` `[MODEL]` / `240.5–296.1 B` transition RSS; `0` eject logs in `25 s` past `8 MiB`. | Audit actual allocator overhead tracked in `tombstone_mem_bytes` (include key string + dictionary entry + metadata), verify `last_ack_mstime` / GC drain gating on emergency eject trigger, and consider `maxmemory`-proportional tombstone budgets ([#29](https://github.com/deepakrn/valkey-active-active/issues/29)). |
| **P0** | **OR-Set removed-dot cap, compaction & active defrag** | Suite 4b: **`314.37–321.02 B/removed dot`** (`15.81–16.14 GiB` per `30 min` @ `R=3, 10k rem/s/reg`), zero independent cap. | Add a per-key / global OR-Set removed-dot memory budget with fail-closed admission or alertable backpressure, compact dot metadata, and implement active-defrag callbacks for tombstone/TTL/CRDT stores ([#24](https://github.com/deepakrn/valkey-active-active/issues/24)). |
| **P1** | **Main-thread CPU optimization & `io-threads` offload** | Suite 1: `c_aa ≈ 0.73` (`66.1%` vs. `38.2%` @ `T=1`) pins `T=16` Amdahl at `0.74–0.79×` vanilla `T=1`. | Profile hot-path HLC/dedup/XOR-digest work on `SET` and move frame encoding/hashing toward `io-threads` or batching. Re-run Suite 1 with C `valkey-benchmark` (replacing the Python GIL client) to measure true `io-threads` QPS ceilings above `100k ops/s`. |
| **P1** | **Multi-stream / loss-resilient WAN transport for `P4`** | Suite 3c & 4e: single-flow CUBIC collapses to **`135.09 KB/s`** (`28.74×` vs. `P4 0%`; `2.21 h` / `1 GiB`); `2.0 MB/s` lags `8.74 MiB` payload. | Add parallel replication streams (per-slot-range striping or QUIC) and re-run Suite 3c with a `> 20 MiB` incompressible RDB (`F4`) and Suite 4e with a real TCP `RST`/socket drop (`F6`) to verify `PSYNC_AA` vs. `FULLSYNC_AA` transitions. |
| **P1** | **Streaming / chunked big-key merge-load & async purge** | Suite 4c: `10 MiB`+`50k` Hash blocked the event loop for **`81.67 ms`** (`max 80.99 ms`, `40.8×` the `2 ms` budget). | Stream/chunk oversized string and CRDT Hash deserialization across multiple cooperative ticks; slice superseded-key purging and inline AOF lineage checkpoints ([#12](https://github.com/deepakrn/valkey-active-active/issues/12), [#21](https://github.com/deepakrn/valkey-active-active/issues/21)). |
| **P2** | **Scattered-slot multiplexing relay** | Cliff 4: `R=3, N=100` creates `60k` sockets (`1.28 MiB`/origin); `R=3, N=500` creates `1.5M` (`0.26 MiB`/origin). | Optional per-region multiplexing relay to eliminate `2NM` connection explosions when shard layouts diverge ([#22](https://github.com/deepakrn/valkey-active-active/issues/22)). |
| **P2** | **Phase 2+ CRDT types & `valkey-search` remote hooks** | Tier 2 #9 & Tier 3 #16, #19, #20: `ZSET`, `LIST` (RGA), `Streams`, native `12 KiB` HLL, secondary indexes. | Prioritize next CRDT module types ([#20](https://github.com/deepakrn/valkey-active-active/issues/20)) and add remote-apply/tombstone/GC hooks for `valkey-search` ([#24](https://github.com/deepakrn/valkey-active-active/issues/24)). |
| **P3** | **Optional losing-write provenance ring** | Tier 2 #11: MVP cannot report losing write's exact HLC/region. | Add bounded opt-in ring buffer for losing LWW headers to aid hot-key incident triage ([#29](https://github.com/deepakrn/valkey-active-active/issues/29)). |

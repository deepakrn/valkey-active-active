# Valkey Active-Active: Live `tc netem` Cross-Region Benchmark Results

**Related docs & raw artifacts:** [Performance, Workload Fit & Positioning (`ACTIVE_ACTIVE_PERFORMANCE_AND_WORKLOAD_FIT.md`)](../ACTIVE_ACTIVE_PERFORMANCE_AND_WORKLOAD_FIT.md) · [Raw Data (`results.json`)](results.json) · [Benchmark Harness (`run_aa_perf_bench.py`)](run_aa_perf_bench.py)

**Status:** Complete empirical run across Suites 1–4 and Regional Profiles `P1`–`P4` (3 repetitions per profile with mutual TLS on Suite 3). All metrics below come directly from recorded runs in [results.json](results.json), reproduced by [run_aa_perf_bench.py](run_aa_perf_bench.py) (stdlib-only Python 3, zero third-party packages).

**Units & Provenance Tags:**
- **Decimal rates:** Write rates, network throughput, and link capacities use decimal units (`1 KB = 1,000 B`, `1 MB = 1,000,000 B`, `1 GB = 1,000,000,000 B`).
- **Binary memory:** RAM, RSS (resident set size), object memory, and buffer caps use binary units (`1 KiB = 1,024 B`, `1 MiB = 1,048,576 B`, `1 GiB = 1,073,741,824 B`).
- **`[MODEL]`** — Analytical estimate derived from design defaults and protocol rules.
- **`[MEASURED]`** — Measured directly against the standard optimized `BUILD_TLS=yes` binary inside an isolated Linux network namespace.
- **`[SIMULATED-FSYNC-HOLD]`** — Measured via the server's built-in `--aa-sim-fsync-hold` hook because kernel `dm-delay` requires root privileges.

---

## 1. Test Environment, Build Prerequisites & Methodology

| Parameter | Measured Value |
| :--- | :--- |
| **CPU** | `Intel(R) Xeon(R) CPU @ 2.20GHz` (`24` vCPUs, AES-NI / AVX2 present) |
| **Memory** | `94.29 GiB` total |
| **Kernel / Arch** | Linux `7.3.3 (x86_64)` |
| **Valkey Binary** | `Valkey server v=255.255.255 sha=338d5a4a:1 malloc=jemalloc-5.3.0 bits=64 build=82067fcfd39752ae` (standard optimized `BUILD_TLS=yes`, no ASan [AddressSanitizer]) |
| **OpenSSL / TLS** | `OpenSSL 3.6.5 29 Sep 2026` · Negotiated cipher: `TLS_AES_256_GCM_SHA384` (`TLSv1.3`, `256-bit`) |
| **Python / `tc`** | `Python 3.13.18` · `tc utility, iproute2-7.1.0, libbpf 1.7.0` |
| **TCP Stack** | `tcp_congestion_control = cubic`, `tcp_timestamps = 1`, `lo MTU = 1500`, `ethtool -K lo tso off gso off gro off` (TSO [TCP Segmentation Offload], GSO [Generic Segmentation Offload], GRO [Generic Receive Offload] disabled), verified `tcpi_snd_mss = 1448 B` |
| **Network Shaping** | `unshare -r -n` + `tc prio` (`4` bands) + `u32` filter + `netem` (`limit 100000`, `distribution normal`) on peer aliases `127.0.0.2–127.0.0.4`; local clients stay on `127.0.0.1` (`pfifo`, `0 ms`, `0%` loss) |
| **Run Timestamps** | Full run: `2026-12-22T20:40:24Z` · Targeted warmup / incompressible-3c / 4a patch: `2026-12-22T20:51:50Z` |

**Build & reproduction prerequisites:**
1. Build the server and loadable CRDT (Conflict-Free Replicated Data Type) module from the repository root with TLS enabled: `make BUILD_TLS=yes` and build the module under `modules/valkey_aa_crdt/`.
2. Required host utilities: `python3` (3.10+), `unshare` (user + network namespaces, `unshare -r -n`), `ip`, `tc` (`iproute2`), `ethtool`, `ping`, and `openssl`.
3. Run the harness:
```bash
python3 run_aa_perf_bench.py \
  --valkey-bin <path/to/valkey-server> \
  --crdt-module <path/to/valkey_aa_crdt.so> \
  --out-dir <out-dir>
```

**Why `lo MTU = 1500` with offloads disabled matters:** Loopback defaults to `MTU = 65536` with GSO/TSO enabled, which inflates TCP MSS (Maximum Segment Size) by ~45× relative to Ethernet and masks Mathis loss collapse. Setting `ip link set lo mtu 1500 up` and disabling TSO/GSO/GRO yields `tcpi_pmtu = 1500` and `tcpi_snd_mss = 1448 B` (verified via socket `TCP_INFO`), matching the analytical TCP-timestamps Mathis baseline (`89.57 KB/s` at `P4` `0.5%` loss; `90.31 KB/s` at `MSS = 1460 B`).

**Targeted patch-run parameter note:** After the full run (`2026-12-22T20:40:24Z`), a targeted patch run (`2026-12-22T20:51:50Z`) updated [results.json](results.json) with pre-warmed backlogs (`backlog_warmed`), an incompressible `3 MB` RDB (snapshot) in Suite 3c (`dataset_target_MB: 3` vs. default `5` in the committed harness), a `24.742 s` raw TCP flow for `P4 0.5%` (vs. `20.0 s` default), and a `25.0 s` **total** wait window in Suite 4a (vs. `22.0 s` in the original harness; the committed harness now defaults to `35.0 s` so post-crossing silence exceeds `10 s`). Patch-only keys in [results.json](results.json) include `patch_run_utc`, `backlog_warmed`, `log_aa_tail`, `final_tombstone_count`, `fullsync_compressed_note`, and `reconnect_methodology_note`. Suite 4e `AA PEER LIST` output prints `region=0` as a server display quirk.

> **Benchmark Blind Spots & Non-Extrapolation Warning:** These single-host `tc netem` results validate protocol mechanics, WAN (Wide Area Network) delay/loss curves, and relative overheads — they are **not** multi-datacenter production SLA (Service Level Agreement) benchmarks. Specific limits:
> - **Shared host resources:** All 3 server instances and the load generator shared one 24-vCPU host's L3 cache, memory bus, and scheduler.
> - **No physical NIC or middleboxes:** Loopback emulation omits hardware NIC rings, TLS offload engines, ECMP (Equal-Cost Multi-Path) routing, firewalls, and real WAN bufferbloat.
> - **`0 ms` local client path:** Local clients traversed `127.0.0.1` (`< 0.11 ms`), hiding VPC/AZ (availability zone) client RTT.
> - **Persistence disabled on most suites:** AOF (Append-Only File) was disabled on Suites 1, 3, 4a–4c, and 4e (`--appendonly yes` was exercised only in Suite 4d); Suite 3c transferred a `3 MB` RDB, not multi-GiB production snapshots with heavy Copy-on-Write (CoW) fork load.

---

## 2. RTT Isolation Proof Table

Measured inside the active `unshare -r -n` namespace before Suites 2–4:

| Profile | Target RTT / Jitter / 1-Way Loss | Client `127.0.0.1` Avg / Max (ms, `n=20`) | Peer `127.0.0.2 ↔ 127.0.0.3` Min / Avg / Max (ms) | `mdev` (ms) | ICMP Loss | `tcpi_snd_mss` | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **P1** | `10 ms ±1 ms` / `0.0%` | `0.049` / `0.102` | `8.256` / `10.405` / `11.971` | `0.853` | `0.0%` (`n=20`) | `1448 B` | **PASS** |
| **P2** | `70 ms ±3 ms` / `0.0%` | `0.039` / `0.057` | `66.270` / `69.961` / `73.321` | `2.100` | `0.0%` (`n=20`) | `1448 B` | **PASS** |
| **P3** | `160 ms ±8 ms` / `0.0%` | `0.035` / `0.046` | `152.044` / `162.043` / `173.857` | `5.226` | `0.0%` (`n=20`) | `1448 B` | **PASS** |
| **P4** | `280 ms ±25 ms` / `0.5%` | `0.043` / `0.059` | `241.572` / `280.751` / `348.361` | `18.193` | `0.4%` (`n=250`) | `1448 B` | **PASS** |

*(`mdev` = mean deviation of round-trip time.)* Local client traffic stayed strictly under `0.11 ms` across all four profiles (`200×–6,500×` lower than peer WAN RTT).

---

## 3. Suite 1: Baseline Vanilla vs. AA & `io-threads` Scaling (`0 ms` loopback)

### 3.1 Throughput, CPU% & Latency (`120,000` ops, `16` clients × pipeline `16`; sequential latency `n=2,000`)

| Mode | `io-threads` | `SET` ops/s (`CPU%` 1-core) | `GET` ops/s (`CPU%`) | `50/50` Mixed ops/s (`CPU%`) | `SET` p50 / p95 / p99 (ms) | `GET` p50 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `vanilla` | `1` | `97,534` (`38.2%`) | `86,858` (`33.3%`) | `87,807` (`38.0%`) | `0.052` / `0.083` / `0.130` | `0.052` / `0.141` |
| `vanilla` | `2` | `98,931` (`99.8%`) | `92,613` (`77.2%`) | `91,947` (`34.5%`) | `0.052` / `0.082` / `0.125` | `0.052` / `0.117` |
| `vanilla` | `4` | `98,265` (`93.4%`) | `90,173` (`81.9%`) | `86,623` (`119.1%`) | `0.053` / `0.089` / `0.138` | `0.056` / `0.157` |
| `vanilla` | `8` | `95,742` (`98.1%`) | `94,795` (`79.0%`) | `95,400` (`101.0%`) | `0.061` / `0.082` / `0.114` | `0.053` / `0.148` |
| `aa_solo` | `1` | `95,554` (`66.1%`) | `88,686` (`37.0%`) | `87,379` (`48.1%`) | `0.067` / `0.092` / `0.146` | `0.067` / `0.142` |
| `aa_solo` | `2` | `94,368` (`141.6%`) | `97,736` (`42.4%`) | `91,456` (`134.9%`) | `0.056` / `0.091` / `0.134` | `0.053` / `0.150` |
| `aa_solo` | `4` | `98,277` (`139.2%`) | `94,605` (`44.9%`) | `90,687` (`133.0%`) | `0.061` / `0.087` / `0.129` | `0.052` / `0.100` |
| `aa_solo` | `8` | `99,855` (`135.6%`) | `95,324` (`64.3%`) | `94,405` (`133.7%`) | `0.056` / `0.092` / `0.143` | `0.052` / `0.125` |
| `aa_peered` | `1` | `94,204` (`65.9%`) | `93,571` (`35.9%`) | `91,250` (`50.2%`) | `0.057` / `0.091` / `0.150` | `0.052` / `0.119` |
| `aa_peered` | `2` | `94,150` (`149.9%`) | `88,993` (`83.1%`) | `94,442` (`101.5%`) | `0.053` / `0.073` / `0.116` | `0.052` / `0.112` |
| `aa_peered` | `4` | `97,242` (`154.0%`) | `90,288` (`80.5%`) | `92,052` (`106.6%`) | `0.056` / `0.080` / `0.114` | `0.052` / `0.121` |
| `aa_peered` | `8` | `96,488` (`148.8%`) | `94,714` (`80.5%`) | `90,168` (`139.8%`) | `0.056` / `0.079` / `0.122` | `0.051` / `0.143` |

| Metric | Analytical Model `[MODEL]` | Measured `[MEASURED]` | Ratio / Delta | Root Cause |
| :--- | :---: | :---: | :---: | :--- |
| **`T=1` `SET` CPU (`aa` vs. `vanilla`)** | `c_aa = 0.25–0.50` (`1.25–1.50×`) | `66.1%` vs. `38.2%` (`1.73×`, `c_aa ≈ 0.73`; op-normalized `1.766×` / `c_aa = 0.766` `aa_solo`, `1.786×` / `c_aa = 0.786` `aa_peered`) | `+0.23–0.29` above midpoint | HLC (Hybrid Logical Clock) + `12 B` meta + backlog append + dedup + digest add serial main-thread work per `SET` |
| **`io-threads` `T=1 → 8` QPS scaling (`F3`)** | Vanilla scales `+43–60%`; AA caps lower | `94–99k ops/s` flat across all modes | **Client-capped (`F3`)** | **Caveat `F3`:** The 16-thread Python GIL (Global Interpreter Lock) client topped out at `~98k ops/s` while `vanilla T=1` used only `38.2%` CPU. Stepping `T=1 → T=2` jumped CPU by `+61.6 pp` (`38.2% → 99.8%` vanilla) and `+75.5 pp` (`66.1% → 141.6%` `aa_solo`) from `io-threads` spin-loop overhead at constant QPS. Do not extrapolate `T=2..8` CPU linearly (note anomalous `T=2` swings: `vanilla` mixed `34.5%`, `aa_solo` `GET` `42.4%`). Only `T=1` CPU% is unconfounded. |
| **Local `GET` latency (`aa` vs. `vanilla`)** | `~0 ms` delta | `p50: 0.052` vs. `0.052 ms`; `p99: 0.119–0.142` vs. `0.141 ms` | `~1.00×` | Local reads bypass HLC, conflict checks, CRDT merges, and backlog appends |
| **Local `SET` latency (`T=1`, `aa` vs. `vanilla`)** | Minor serial hook overhead | `p50: 0.057–0.067` vs. `0.052 ms` (`+5–15 µs`); `p99: 0.146–0.150` vs. `0.130 ms` | `+10%–29%` p50 | Main-thread write hook adds `~5–15 µs` per unpipelined `SET` |

### 3.2 Small-String Memory & Allocator Bin-Jump Sweep (`50,000` keys, `16 B` key, backlog pre-warmed)

*Measurement note:* On a cold server, the first write lazily allocates the `16 MiB` (`16,777,216 B`) per-origin rolling backlog. An unwarmed sweep smeared that fixed `16 MiB` across `50k` keys (`+335.5 B/key` artifact, preserved in [results.json](results.json) under `memory_bin_sweep_raw_unwarmed`). Warming with one `SET`/`DEL` before sampling `used_memory` isolates the marginal per-key overhead:

| Value Size | Vanilla `used` B/key | AA `used` B/key | Analytical Delta `[MODEL]` | Measured Delta `[MEASURED]` | Ratio / Delta | Root Cause |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `8 B` | `53.57` | `77.82` | `+16 B` bin / `12 B` raw | **`+24.25 B`** | `+8.25 B` above `16 B` | `12 B` meta + inline string / jemalloc alignment bin |
| `16 B` | `61.56` | `85.41` | `+0–16 B` | **`+23.85 B`** | `+7.85 B` above `16 B` | Extended `24 B` allocator slot |
| **`24 B`** | `69.54` | `101.39` | **`+16 B` bin jump** | **`+31.85 B`** | Matches `~32 B` upper bound | `+8 B` jemalloc class-boundary jump |
| `32 B` | `77.93` | `101.85` | `+0–16 B` | **`+23.92 B`** | In `16–32 B` range | Fits inside same `102 B` AA class as `24 B` |
| `44 B` | `93.96` | `117.79` | `+16 B` bin jump | **`+23.83 B`** | In `16–32 B` range | Same `+24 B` allocator step |
| `64 B` | `109.91` | `133.82` | `+0–16 B` | **`+23.91 B`** | In `16–32 B` range | Same `+24 B` allocator step |
| **`256 B`** | `374.02` | `389.90` | **`+16 B` flat slab** | **`+15.88 B`** | `0.99×` (`-0.12 B`) | Heap-separated value buffer; AA adds flat `16 B` slab |

At `10M` keys, `24 B` values add **`+303.75 MiB`** (matching the `305.18 MiB` `@ 32 B` analytical bound), while `256 B` values add **`+151.44 MiB`** (matching `152.59 MiB` `@ 16 B`).

---

## 4. Suite 2: CRDT Microbenchmarks & Wire Efficiency (`P1` `10 ms`, `R=3` writers)

All rows below come consistently from **warmed** `suite2_crdt_and_wire` in [results.json](results.json) (prior `suite2_crdt_and_wire_raw_unwarmed` rows are kept separate in JSON for auditability).

| Workload / Metric | Analytical Model `[MODEL]` | Measured `[MEASURED]` (warmed) | Ratio / Delta | Root Cause & Notes |
| :--- | :---: | :---: | :---: | :--- |
| **LWW String** (`32 B` val, `16 B` key): seq `p50` / `p99` | Sub-ms | `0.145` / `0.359 ms` (`85,102.7 ops/s` pipelined, `97.9%` CPU) | — | Fast path (LWW = Last-Writer-Wins) |
| **LWW String**: `used` B/key / wire B/op | `~102 B` / `125–129 B` bin (`144–148 B` TLS) | `102.7 B` / **`200.0 B` `AAFRAME`** (`214.8 B` `tc` wire/peer) | `1.55–1.60×` wire | `AAFRAME` v4 header is **`104 B`** (vs. `77–81 B` binary-only estimate) + RESP (REdis Serialization Protocol) array framing |
| **PN-Counter (`R=3`)**: seq `p50` / `p99` | Higher than string (module ABI) | `0.131` / `0.377 ms` (`94,712.4 ops/s` create pipelined, `90.0%` CPU) | `1.05×` p99 | Module ABI (Application Binary Interface) dispatch fast under `INCRBY` |
| **PN-Counter (`R=3`)**: `MEMORY USAGE` / wire B/op | `158 B` raw (`250–320 B` resident) | **`496 B` key obj** / **`203.0 B` `AAFRAME`** (`339.2 B` `tc` wire/peer) | `1.55–1.98×` RAM | Includes Valkey object header + `12 B` authorship metadata + module wrapper + 3 writer slots (`used_memory` delta `2,398.5 B/key` also reflects `2 × 16 MiB` remote-origin backlogs allocated on first inbound sync from `R2`/`R3`) |
| **OR-Set** (`10` elems + `10%` churn): seq `p50` / `p99` | Higher than string | `0.124` / `0.364 ms` (`72,772.5 ops/s` pipelined, **`101.9%` CPU**) | `1.01×` p99 | Main thread saturated during pipelined `SADD` |
| **OR-Set** (`10` elems + `10%` churn): `MEMORY USAGE` / wire B/op | `112 B` live dots only (`10 B`/dot) | **`1,976 B` key obj** (`2,012.5 B` `used`/key) / **`182.0 B` `AAFRAME`** (1-elem `SADD`; `319.5 B` `tc`/peer), `282.0 B` (10-elem) | `17.6×` vs. dots only | Analytical model counted raw `10 B` dot tags only; live OR-Set stores full element strings + dictionary entries + dot metadata + removed-dot churn |
| **Field-LWW Hash (`100` fields, `100 B`/field)** | `O(field)` delta | `26,008 B` (`260.1 B`/field) / **`271.0 B` `AAFRAME`** (`39.1×` vs. `10.6 KB` whole hash; `322.9 B` `tc`/peer); `HINCRBY`: `211.0 B` | — | Warmed `p50/p99`: `HSET 0.136 / 0.342 ms`, `HINCRBY 0.120 / 0.279 ms`. *Anomaly disclosure:* `used_bytes_total` recorded `-2,040 B` (`-20.4 B`/field) due to background allocator reclamation between snapshots (`MEMORY USAGE` is exact). |
| **Field-LWW Hash (`1,000` fields, `100 B`/field)** | `O(field)` delta | `252,792 B` (`252.8 B`/field) / **`272.0 B` `AAFRAME`** (`389.7×` vs. `106 KB`; `423.3 B` `tc`/peer); `HINCRBY`: `212.0 B` | — | Constant `O(1)` delta size regardless of field count |
| **Field-LWW Hash (`10,000` fields, `~1.06 MB` logical)** | `196 B` delta (`5,350×` reduction) | `2,546,240 B` (`254.6 B`/field) / **`274.0 B` `AAFRAME`** → **`3,868.6×` reduction** (`405.6–406.2 B` `tc`/peer; `HINCRBY`: `214.0 B`) | `0.72×` reduction (`1.40×` larger frame) | **Flush-timing note:** Warmed `hash_10000_fields` reported `243.86 B` (`4,346.8×`), which equals `178 × 274 / 200` exactly — `22/200` frames remained in the unflushed append buffer during the file-size check. Flat `tc` wire bytes (`406.19 B` warmed vs. `405.62 B` unwarmed, `0.14%` diff; includes TCP ACKs, TLS records, and `1 s` heartbeats) confirm **`274.0 B` (`3,868.6×`)** is the true frame size. |

---

## 5. Suite 3: Cross-Region RTT Sweep (`P1`–`P4`, Mutual TLS Enabled)

All peer replication ran over mutual TLS (`TLS_AES_256_GCM_SHA384`, `--tls-auth-clients yes`, `--aa-allow-insecure-plaintext no`), with **`0` TLS failures** across all 12 runs (`3` reps × `4` profiles, `n = 350` convergence probes per run).

### 5.1 End-to-End Replication Convergence Latency (`3` reps; median of rep p50/p99, `[min–max]`)

| Profile | 1-Hop Mesh `[MODEL]` (`p50`/`p99`) | 1-Hop Mesh `[MEASURED]` (`p50`/`p99`, `[min–max]`) | 2-Hop Hub `[MODEL]` (`p50`/`p99`) | 2-Hop Hub `[MEASURED]` (`p50`/`p99`, `[min–max]`) | SLO (`3×RTT+250`, [#29](https://github.com/deepakrn/valkey-active-active/issues/29)) | Root Cause of Delta |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **P1 (`10 ms`)** | `5.0` / `6.5 ms` | **`5.69` / `6.89 ms`** (`[5.66–5.70]` / `[6.81–7.03]`) | `10.0` / `13.0 ms` | **`10.84` / `12.72 ms`** (`[10.81–10.93]` / `[12.36–12.82]`) | `< 280 ms` (**PASS**) | `+0.7 ms` local polling (`0.5 ms` sleep) + TLS/event loop |
| **P2 (`70 ms`)** | `35.0` / `39.5 ms` | **`35.78` / `40.28 ms`** (`[35.74–35.82]` / `[40.24–40.91]`) | `70.0` / `79.0 ms` | **`70.81` / `76.88 ms`** (`[70.80–70.92]` / `[76.30–77.03]`) | `< 460 ms` (**PASS**) | Matches propagation model within `< 1 ms` |
| **P3 (`160 ms`)** | `80.0` / `92.0 ms` | **`81.01` / `99.97 ms`** (`[80.52–81.01]` / `[95.86–107.44]`) | `160.0` / `184.0 ms` | **`161.42` / `191.72 ms`** (`[161.39–161.78]` / `[186.78–197.67]`) | `< 730 ms` (**PASS**) | Matches propagation model within `~1%` p50, `+8%` p99 |
| **P4 (`280 ms, 0.5%`)** | `140.0` / `177.5 ms`* | **`148.32` / `462.83 ms`** (`[144.31–151.87]` / `[269.70–478.88]`) | `280.0` / `355.0 ms`* | **`311.48` / `739.44 ms`** (`[307.59–345.98]` / `[637.13–845.78]`) | `< 1,090 ms` (**PASS** low rate) | `2.61×` (1-hop) / `2.08×` (2-hop) p99 tail from real `0.5%` TCP head-of-line (HoL) retransmit stalls (`[MODEL]` excluded HoL stalls) |

*(Caveat **`F1`**: Convergence probes fell back to `poll_get` with a `0.5 ms` sleep cadence across all runs; `350/350` keys were delivered in every run.)*

### 5.2 Hot-Key LWW Concurrent Conflict-Loss Rate vs. CRDT Exact Convergence

| Profile | Rate (`target` / `actual w/s`, `n`) | `[MODEL]` `P(RTT/2)` / `P(RTT)` | `[MEASURED]` `lww_remote_lost / total_writes` | Delta vs. `P(RTT/2)` | CRDT `PN-Counter` & `OR-Set` (`300/reg`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **P1** | `10` / `11.2 w/s` (`n=112`) | `2.47%` / `4.88%` | **`3.57%`** (`4` lost, `108` won, `0` ties) | `+1.10 pp` | **`600/600` (`0` lost)** |
| **P1** | `100` / `107.2 w/s` (`n=536`) | `22.12%` / `39.35%` | **`24.25%`** (`130` lost, `406` won) | `+2.13 pp` | — |
| **P1** | `1,000` / `998.5 w/s` (`n=1,997`) | `91.79%` / `99.33%` | **`91.34%`** (`1,824` lost, `173` won) | `-0.45 pp` | — |
| **P1** | `5,000` / `4,999.3 w/s` (`n=7,499`) | `100.00%` / `100.00%` | **`99.97%`** (`7,497` lost, `2` won) | `-0.03 pp` | — |
| **P2** | `10` / `11.2 w/s` (`n=112`) | `16.05%` / `29.53%` | **`22.32%`** (`25` lost, `87` won) | `+6.27 pp` | **`600/600` (`0` lost)** |
| **P2** | `100` / `107.2 w/s` (`n=536`) | `82.62%` / `96.98%` | **`85.26%`** (`457` lost, `79` won) | `+2.64 pp` | — |
| **P2** | `1,000` / `998.5 w/s` (`n=1,997`) | `100.00%` / `100.00%` | **`99.85%`** (`1,994` lost, `3` won) | `-0.15 pp` | — |
| **P2** | `5,000` / `4,998.7 w/s` (`n=7,498`) | `100.00%` / `100.00%` | **`99.97%`** (`7,496` lost, `2` won) | `-0.03 pp` | — |
| **P3** | `10` / `11.2 w/s` (`n=112`) | `32.97%` / `55.07%` | **`40.18%`** (`45` lost, `67` won) | `+7.21 pp` | **`600/600` (`0` lost)** |
| **P3** | `100` / `107.2 w/s` (`n=536`) | `98.17%` / `99.97%` | **`97.76%`** (`524` lost, `12` won) | `-0.41 pp` | — |
| **P3** | `1,000` / `998.5 w/s` (`n=1,997`) | `100.00%` / `100.00%` | **`99.85%`** (`1,994` lost, `3` won) | `-0.15 pp` | — |
| **P3** | `5,000` / `5,000.0 w/s` (`n=7,500`) | `100.00%` / `100.00%` | **`99.97%`** (`7,498` lost, `2` won) | `-0.03 pp` | — |
| **P4** | `10` / `11.2 w/s` (`n=112`) | `50.34%` / `75.34%` | **`62.50%`** (`70` lost, `42` won) | `+12.16 pp` | **`600/600` (`0` lost)** |
| **P4** | `100` / `107.2 w/s` (`n=536`) | `99.91%` / `100.00%` | **`99.81%`** (`535` lost, `1` won) | `-0.10 pp` | — |
| **P4** | `1,000` / `998.5 w/s` (`n=1,997`) | `100.00%` / `100.00%` | **`99.85%`** (`1,994` lost, `3` won) | `-0.15 pp` | — |
| **P4** | `5,000` / `5,000.0 w/s` (`n=7,500`) | `100.00%` / `100.00%` | **`99.99%`** (`7,499` lost, `1` won) | `-0.01 pp` | — |

When two LWW writes overlap within `RTT/2`, one wins and one loses, so `lost / total_writes` tracks `P(RTT/2)`. The modest upward shift at `10 w/s` (`+1.1 pp` to `+12.2 pp`) reflects `actual_total_wps = 11.2` (`+12%`), finite sample variance (`n=112`), and at `P4`, TCP retransmission widening of the blind window.

### 5.3 Single-Flow Sustained Throughput Collapse (`P3 0%` vs. `P4 0%` vs. `P4 0.5%`, `MSS = 1448 B`)

| Test Case | `[MODEL]` (Reno Mathis) | `[MEASURED]` Goodput | `cwnd` / `retrans` | Ratio / Delta | Root Cause |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Raw TCP `P3 (160 ms, 0%)`** (`20.1 s`, `325.4 MB`) | Buffer/BDP limited | **`16,201.79 KB/s`** (`129.61 Mbps`) | `3,967` / `2` | Baseline | Healthy CUBIC window ramp (BDP = Bandwidth-Delay Product) |
| **Raw TCP `P4 (280 ms, 0%)`** (`20.2 s`, `78.3 MB`) | Buffer/BDP limited | **`3,883.01 KB/s`** (`31.06 Mbps`) | `1,808` / `6` | `0.24×` vs. `P3` | Longer RTT slows CUBIC ramp over `20 s` |
| **Raw TCP `P4 (280 ms, 0.5%)`** (`24.742 s`, `3.34 MB`) | `90.31 KB/s` (`MSS=1460`) / `89.57 KB/s` (`MSS=1448`) | **`135.09 KB/s`** (`1.08 Mbps`) | **`19` / `18`** | `1.51×` Reno (`28.74×` drop vs. `P4 0%`, `119.93×` vs. `P3 0%`) | Linux CUBIC exceeds classic Reno by `51%`, yet `0.5%` loss reduces a single flow to `~135 KB/s` (`2.21 h` projected for `1 GiB` vs. `3.30 h` Reno) |
| **`FULLSYNC_AA` mTLS `P3 (0%)`** (`2.999 MB` incompressible) | Short-flow startup | **`1,356.45 KB/s`** (`2.211 s`) | — | `0` TLS err | Slow-start dominated (`~14` RTTs) |
| **`FULLSYNC_AA` mTLS `P4 (0%)`** (`2.999 MB` incompressible) | Short-flow startup | **`597.18 KB/s`** (`5.021 s`) | — | `0` TLS err | Slow-start dominated (`~18` RTTs) |
| **`FULLSYNC_AA` mTLS `P4 (0.5%)`** (`2.999 MB` incompressible, **`F4`**) | Steady-state collapse | **`649.01 KB/s`** (`4.620 s`) | — | Short-flow variance | **Caveat `F4`:** A `3 MB` transfer finishes in `~16` RTTs before steady-state random drops pin `cwnd` (unlike the `24.742 s` raw TCP flow above). An earlier `5 MB` run with repetitive `"Z"*10240` values compressed to `75,493 B` in the RDB and was replaced with incompressible random bytes. |

---

## 6. Suite 4: Breaking-Point Stress Probes (`4a`–`4e`)

| Probe | `[MODEL]` Prediction | `[MEASURED]` Headline | Status / Caveat |
| :--- | :--- | :--- | :--- |
| **`4a` Delete-Burst Tombstone Wall** | `108–160 B`/tomb; `2.80–4.14 min` to `256 MiB` @ `10k DEL/s` | `56.00 B/tomb` tracked (`7.99 min` proj); `240.49–296.11 B` transition RSS (`1.51–1.86 min` proj) | **P0 Finding + `F5`** (see §6.1) |
| **`4b` OR-Set Dot Churn (`R1`)** | `16–96 B`/dot (`0.15–0.92 MiB/s` @ `10k rem/s`) | `314.37 B/dot` `used` / `321.02 B/dot` `rss` (`2.998–3.062 MiB/s`) | `3.27–3.34×` worse (see §6.2) |
| **`4c` Merge-Load `p99`** | Small `< 5 ms`; big `> 60 ms` | Small `0.955 ms`; `4 MiB` `4.833 ms`; `10 MiB`+`50k` Hash `37.179 ms` (`max 80.993`) | Atomic big-key stall (see §6.3) |
| **`4d` `appendfsync always` Hold** | `64 MiB` cap; `0` false `10 s` ejects | `everysec 13,471` vs. `always 541 ops/s` (`24.9×`); `63.99 / 64.00 MiB` | **`[SIMULATED-FSYNC-HOLD]` `F2`** (see §6.4) |
| **`4e` Backlog Overflow (`1.28 MiB`, `P4`)** | `0%`: `4.79 MB/s`; `0.5%`: collapses | `0%` @ `6.0 MB/s`: `5.158 MB/s`; `0.5%` @ `2.0 MB/s`: `0.245 MB/s` (`8.75 MiB` payload lag) | **Caveat `F6`** (see §6.5) |

### 6.1 Probe `4a` — Delete-Burst Tombstone Wall (`P1`, `32 B` keys, scaled `8 MiB` cap, `F5`)

- **Setup:** `220,000` seeded keys, `12k DEL/s` target rate, `25.0 s` **total** elapsed window (note: the original committed harness used `22.0 s`; the updated harness defaults to `35.0 s`). Patch samples recorded `tombstone_count`, `tombstone_mem_bytes`, and `rss_bytes` (omitting `used_memory`).
- **Tracked vs. RSS:**
  - Tracked `tombstone_mem_bytes`: **`56.00 B/tomb`** (`8,960,056 B / 160,001` exact) → projected `256 MiB` at `10k DEL/s` = **`7.99 min`** (`1,331.5 DEL/s` 1 h max).
  - Transition-phase RSS slope (`t = 7.56–18.59 s`): **`240.49 B/tomb`** (`+29.77 MiB / 129,800` tombs) → **`1.86 min`** (`310.1 DEL/s` 1 h max).
  - Peak-minus-before RSS (`t = 18.59 s`): **`296.11 B/tomb`** (`128.54 MiB - 83.36 MiB = +45.18 MiB / 160,001` tombs) → **`1.51 min`** (`251.8 DEL/s` 1 h max).
  - Transient RSS peak (`t = 12.59 s`): **`562.67 B/tomb`** (`131.76 MiB` at `90,201` tombstones), followed by a jemalloc page-reuse plateau at **`126.27–130.59 MiB`** (`t = 12.59–18.59 s`, `90k → 160k` tombstones) as freed `32 B` live-key pages offset new tombstones.
- **Ratio & server-implementation findings (`F5` — P0 reliability blocker):**
  1. `tombstone_mem_bytes` tracks only the entry struct plus key bytes (`56.00 B`), omitting hash-table slots, rehashing, and fragmentation — a **`1.9–2.9×` undercount** vs. `[MODEL]` `108–160 B`, and **`4.3–5.3×`** vs. the `240.5–296.1 B` transition-phase RSS upper bound.
  2. **Caveat `F5` — Emergency ejection did not fire:** `60,000` early tombstones drained during `t = 0–6.72 s` before pure accumulation began at `t = 7.56 s`. The run crossed `8 MiB` at `t = 17.76 s` and ended at `t = 25.0 s` — only **`7.24 s` post-crossing** (shorter than the `10 s` min-silence gate; `18.28 s` after the last drain at `t = 6.72 s`), and logged `0` emergency-eject messages (the prior `22.0 s` script gave only `4.24 s` post-crossing). Separately, the GC (garbage collection) purge cap (`1,024` entries per `100 ms` tick = `10,240/s`) can hold a drain-in-progress guard active and suppress emergency ejection indefinitely whenever `DEL/s > 10,240` while the causal floor advances. Emergency ejection cannot be relied upon until audited with a `>= 35 s` test window.

### 6.2 Probe `4b` — OR-Set Dot Churn Under Partition (`P1`, single-writer `R1`, `32 B` elem, `45.25 s`)

- **`1,426,750` `SADD+SREM` pairs (`31,532.2 pairs/s`), `SCARD = 0`:** `used_memory` delta = **`427.744 MiB`**, RSS delta = **`436.801 MiB`**, `MEMORY USAGE` = **`410.69 MiB`**.
- **Per-removed-dot cost:** **`314.37 B/dot` (`used`) / `321.02 B/dot` (`rss`)** → normalized to `10k rem/s`: **`2.998 MiB/s` (`used`) / `3.062 MiB/s` (`rss`)** (`9.45 MiB/s` actual).
- **Delta vs. `[MODEL]` (`96 B`, `0.916 MiB/s` upper bound):** **`3.27–3.34×` worse** (`R = 3`, `10k rem/s`/region reaches **`15.81–16.14 GiB` in `30 min`**). Active defragmentation and an independent dot memory cap are absent. *(Caveat: linear extrapolation from one key, `32 B` elements, and `45.25 s` excludes larger elements, `2×` hash-table resize spikes, and multi-key overhead.)*

### 6.3 Probe `4c` — Cooperative `FULLSYNC_AA` Merge-Load `p99` (`P1`, `BUILD_TLS=yes`, `2 ms` / `256 keys` budget)

| Payload Case | Client Probes (`n`, duration) | Load Slices | Max Slice (`µs`) | Receiver `p50` / `p99` / `max` (ms) | Verdict |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`50k` small keys** | `n = 278` (`0.590 s`) | `196` | `1,877` | `0.168` / **`0.955`** / `2.143` | **PASS** (`< 2 ms` slice budget) |
| **`4 MiB` string** | `n = 70` (`0.122 s`) | `9` | `15,471` | `0.154` / `4.833` / `14.715` | `7.7×` over `2 ms` budget |
| **`10 MiB` str + `50k`-field Hash** | `n = 99` (`0.292 s`) | `10` | **`81,673`** | `0.186` / **`37.179`** / **`80.993`** | **`40.8×` over `2 ms` budget** (`1.08×` prior `74.8 ms` ref) |

Cooperative slicing bounds small-key stalls, while single big-key deserialization blocks the main event loop atomically inside one tick.

### 6.4 Probe `4d` — `appendfsync always` vs. `everysec` & Hold Queue (`[SIMULATED-FSYNC-HOLD]`, `F2`)

- **Caveat `F2`:** Because kernel `dm-delay` requires root privileges, the hold pause used `--aa-sim-fsync-hold`.
- **Throughput:** `everysec` = **`13,471.1 ops/s`** (`p50 = 0.064 / p99 = 0.176 ms`, `n = 2,000`); `always` = **`540.9 ops/s`** (`p50 = 1.803 / p99 = 2.674 / max = 13.769 ms` — **`24.9×` slower**, roughly **`8.86 MB/s`** decimal at `16 KiB` writes).
- **Hold-queue cap (`64 MiB` = `64.00 MiB` / `67,108,864 B`):** `4,056 × 16 KiB` writes held **`63.99 MiB`** (`67,101,354 B`, `99.99%` of cap) in `9.044 s` (`7.42 MB/s` before `ERR AA AOF durable hold cap exceeded`). `peer_online_after_11_5s_hold = true`, `c2_received_held_key_before_release = false`, drained in **`0.065 s`**. Zero false `10 s` ejections.

### 6.5 Probe `4e` — Rolling-Backlog Overflow (`1.28 MiB`, `P4`, `F6`)

| Sub-probe (`6 s` burst) | Target Rate | Actual Offered | Live Delivered | Lag at Burst End |
| :--- | :---: | :---: | :---: | :---: |
| **`P4 0%` loss** | `2.0 MB/s` | `1.774 MB/s` | `1.698 MB/s` | `445` keys |
| **`P4 0%` loss** | `4.5 MB/s` | `3.971 MB/s` | `2.141 MB/s` | `10,738` keys* |
| **`P4 0%` loss** | `6.0 MB/s` | `5.282 MB/s` | `5.158 MB/s` | `731` keys |
| **`P4 0%` loss** | `8.0 MB/s` | `7.016 MB/s` | `2.976 MB/s` | `23,695` keys* |
| **`P4 0.5%` loss** | `0.1 MB/s` | `0.088 MB/s` | `0.086 MB/s` | `12` keys |
| **`P4 0.5%` loss** | `0.25 MB/s` | `0.222 MB/s` | `0.211 MB/s` | `62` keys |
| **`P4 0.5%` loss** | `0.5 MB/s` | `0.443 MB/s` | `0.415 MB/s` | `164` keys |
| **`P4 0.5%` loss** | `1.0 MB/s` | `0.888 MB/s` | `0.743 MB/s` | `850` keys |
| **`P4 0.5%` loss** | **`2.0 MB/s`** | **`1.773 MB/s`** | **`0.245 MB/s`** | **`8,962` keys (`8.75 MiB` payload [`6.84×`] / `9.83 MiB` framed [`7.7×`])** |

- *Variance & framing notes:* On `P4 0%`, transient single-flow slow-start spikes caused high variance at `4.5` and `8.0 MB/s`, whereas `6.0 MB/s` sustained `5.158 MB/s` live (`lag = 731`). Comparing **`P4 0.5%` at `2.0 MB/s` offered (`8,962` keys lag)** against **`P4 0%` at `6.0 MB/s` offered (`731` keys lag)** yields the `12.3×` lag ratio. Exact payload lag = `8,962 × 1,024 B = 8.75 MiB` (`6.84×` of `1.28 MiB`); the framed estimate (`~9.83 MiB`, `7.7×`) applies a `[MODEL]`-derived `~1,150 B`/frame header estimate.
- **Caveat `F6`:** `AA PEER DEL` cleared peer cursor state, so Phase 2 reconnect always triggered `FULLSYNC_AA` as a fresh join. Only `delivered_payload_MB_s_live` and `lag_ops_at_burst_end` represent unconfounded streaming overflow evidence.

---

## 7. Key Empirical Takeaways & Follow-Ups

1. **WAN physics tracked the analytical model closely:** Convergence `p50` matched `RTT/2` (1-hop) and `RTT` (2-hop) within `1 ms` on `P1`–`P3`; hot-key LWW loss tracked `P(RTT/2)` across all 16 cells (`62.50%` at `P4` `10 w/s`, `99.81%` at `100 w/s`) while CRDT PN-Counter and OR-Set hit **`0` lost updates (`600/600`)**; single-flow `P4 0.5%` loss dropped **`28.74×`** (`135.09 KB/s` CUBIC vs. `89.57 KB/s` Reno Mathis) and drove `P4` 1-hop `p99` lag to **`462.83 ms`** (`2.61×` the no-loss model).
2. **Three areas were worse than modeled and require engineering priority:**
   - **OR-Set churn memory (`4b`):** **`314.37–321.02 B/removed dot` (`2.998–3.062 MiB/s` per `10k rem/s` writer)** — **`3.27–3.34×` worse** than the `96 B` upper bound, with no independent cap.
   - **Tombstone RSS accounting & eject audit (`4a`, `F5`):** `tombstone_mem_bytes` tracks **`56.00 B/tomb`** vs. `108–160 B` `[MODEL]` (`1.9–2.9×` undercount) and `240.49–296.11 B` transition RSS (`562.67 B` transient peak at `t = 12.59 s`), and emergency ejection did not fire inside `7.24 s` post-crossing.
   - **Per-op main-thread CPU & wire header (Suites 1 & 2):** `SET` CPU at `T=1` rose from `38.2%` to **`66.1%` (`1.73×`, `c_aa ≈ 0.73`; op-normalized `0.766–0.786`)**, and `AAFRAME` v4 (`104 B` hdr + RESP array) produces `200–274 B` frames (`1.40–1.60×` binary estimate), placing the `10k`-field Hash delta win at **`3,868.6×` (`274.0 B`)**.
3. **Lazy backlog allocation confirmed:** Each remote origin allocates `16 MiB` lazily per shard on first traffic; operators must budget `(R - 1) × 16 MiB`/shard alongside marginal `+15.88–31.85 B/key` metadata.
4. **Follow-ups for future runs:** (a) Replace the Python GIL load generator in Suite 1 with C `valkey-benchmark` (or multi-process workers) to measure `io-threads` QPS above `100k ops/s`; (b) use a `> 20 MiB` incompressible RDB in Suite 3c (`F4`) so `FULLSYNC_AA` crosses past slow-start; (c) re-run Suite 4a with `>= 35 s` total wait (`F5`) and audit the GC drain-in-progress guard + tombstone byte accounting; (d) trigger a real TCP `RST`/socket drop (not `AA PEER DEL`) in Suite 4e (`F6`) to observe `PSYNC_AA` vs. `FULLSYNC_AA` transitions directly.

---

## 8. Cleanup & Hygiene Verification

- Stray `valkey-server` / `aa_perf_bench` processes: **`0`**
- Leftover temporary benchmark directories: **`0`**
- Target repository `git status --short`: **empty (clean read-only execution)**
- Artifacts: [run_aa_perf_bench.py](run_aa_perf_bench.py), [results.json](results.json), `BENCHMARK_RESULTS.md`

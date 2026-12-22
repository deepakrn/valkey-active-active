# Valkey Active-Active: Wave 2 Live `tc netem` Cross-Region Benchmark Results

**Status:** Complete empirical run across Suites 1–4 and Regional Profiles `P1`–`P4` (3 reps/profile with mutual TLS on Suite 3). Every metric below comes directly from actual runs recorded in `results.json`, reproduced by `run_aa_perf_bench.py` (stdlib-only Python 3 harness, zero third-party packages).

---

## 1. Test Environment & Methodology

| Parameter | Measured Value |
| :--- | :--- |
| **CPU** | `Intel(R) Xeon(R) CPU @ 2.20GHz` (`24` vCPUs, AES-NI / AVX2 present) |
| **Memory** | `94.29 GiB` total |
| **Kernel / Arch** | Linux `7.3.3 (x86_64)` |
| **Valkey Binary** | `Valkey server v=255.255.255 sha=338d5a4a:1 malloc=jemalloc-5.3.0 bits=64 build=82067fcfd39752ae` (standard optimized `BUILD_TLS=yes`, no ASan) |
| **OpenSSL / TLS** | `OpenSSL 3.6.5 29 Sep 2026` · Negotiated cipher: `TLS_AES_256_GCM_SHA384` (`TLSv1.3`, `256-bit`) |
| **Python / `tc`** | `Python 3.13.18` · `tc utility, iproute2-7.1.0, libbpf 1.7.0` |
| **TCP Stack** | `tcp_congestion_control = cubic`, `tcp_timestamps = 1`, `lo MTU = 1500`, `ethtool -K lo tso off gso off gro off` (`enabled: true`), verified `tcpi_snd_mss = 1448 B` |
| **Network Shaping** | `unshare -r -n` + `tc prio` (`4` bands) + `u32` filter + `netem` (`limit 100000`, `distribution normal`) on peer aliases `127.0.0.2–127.0.0.4`; local clients stay on `127.0.0.1` (`pfifo`, `0 ms`, `0%` loss) |
| **Run Timestamps** | Full run: `2026-12-22T20:40:24Z` · Targeted warmup / incompressible-3c / 4a patch: `2026-12-22T20:51:50Z` |

**Reproduction command:**
```bash
python3 run_aa_perf_bench.py \
  --valkey-bin <path/to/valkey-server> \
  --crdt-module <path/to/valkey_aa_crdt.so> \
  --out-dir <out-dir>
```

**Why `lo MTU = 1500` + offloads disabled matters:** Loopback defaults to `MTU = 65536` with GSO/TSO enabled, which artificially inflates TCP `MSS` by `~45×` relative to Ethernet and masks Mathis loss collapse. Setting `ip link set lo mtu 1500 up` and disabling `tso`/`gso`/`gro` yields real `tcpi_pmtu = 1500` and `tcpi_snd_mss = 1448 B` (verified directly via `getsockopt(TCP_INFO)`), matching M1's TCP-timestamps Mathis baseline (`89.57 KB/s` at `P4` `0.5%` loss; `90.31 KB/s` at `MSS = 1460`).

---

## 2. RTT Isolation Proof Table

Measured inside the active `unshare -r -n` namespace before executing Suites 2–4:

| Profile | Target RTT / Jitter / 1-Way Loss | Local Client `127.0.0.1` Avg / Max (ms, `n=20`) | Cross-Region Peer `127.0.0.2 ↔ 127.0.0.3` Min / Avg / Max (ms) | Peer `mdev` (ms) | Observed ICMP Loss | Verified `tcpi_snd_mss` | Isolated? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **P1** | `10 ms ±1 ms` / `0.0%` | `0.049` / `0.102` | `8.256` / `10.405` / `11.971` | `0.853` | `0.0%` (`n=20`) | `1448 B` | **PASS** (`< 0.5 ms` client) |
| **P2** | `70 ms ±3 ms` / `0.0%` | `0.039` / `0.057` | `66.270` / `69.961` / `73.321` | `2.100` | `0.0%` (`n=20`) | `1448 B` | **PASS** (`< 0.5 ms` client) |
| **P3** | `160 ms ±8 ms` / `0.0%` | `0.035` / `0.046` | `152.044` / `162.043` / `173.857` | `5.226` | `0.0%` (`n=20`) | `1448 B` | **PASS** (`< 0.5 ms` client) |
| **P4** | `280 ms ±25 ms` / `0.5%` | `0.043` / `0.059` | `241.572` / `280.751` / `348.361` | `18.193` | `0.4%` (`n=250`) | `1448 B` | **PASS** (`< 0.5 ms` client) |

Local client traffic stayed strictly under `0.11 ms` across all four profiles (`200×–6,500×` lower than peer WAN RTT).

---

## 3. Suite 1: Baseline Vanilla vs. AA & `io-threads` Scaling (`0 ms` loopback)

### 3.1 Throughput, CPU% & Latency (`120,000` ops, `16` clients × pipeline `16`; seq latency `n=2,000`)

| Mode | `io-threads` | `SET` ops/s (`CPU%` 1-core) | `GET` ops/s | `50/50` Mixed ops/s | `SET` p50 / p95 / p99 (ms) | `GET` p50 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `vanilla` | `1` | `97,534` (`38.2%`) | `86,858` | `87,807` | `0.052` / `0.083` / `0.130` | `0.052` / `0.141` |
| `vanilla` | `2` | `98,931` (`99.8%`) | `92,613` | `91,947` | `0.052` / `0.082` / `0.125` | `0.052` / `0.117` |
| `vanilla` | `4` | `98,265` (`93.4%`) | `90,173` | `86,623` | `0.053` / `0.089` / `0.138` | `0.056` / `0.157` |
| `vanilla` | `8` | `95,742` (`98.1%`) | `94,795` | `95,400` | `0.061` / `0.082` / `0.114` | `0.053` / `0.148` |
| `aa_solo` | `1` | `95,554` (`66.1%`) | `88,686` | `87,379` | `0.067` / `0.092` / `0.146` | `0.067` / `0.142` |
| `aa_solo` | `2` | `94,368` (`141.6%`) | `97,736` | `91,456` | `0.056` / `0.091` / `0.134` | `0.053` / `0.150` |
| `aa_solo` | `4` | `98,277` (`139.2%`) | `94,605` | `90,687` | `0.061` / `0.087` / `0.129` | `0.052` / `0.100` |
| `aa_solo` | `8` | `99,855` (`135.6%`) | `95,324` | `94,405` | `0.056` / `0.092` / `0.143` | `0.052` / `0.125` |
| `aa_peered` | `1` | `94,204` (`65.9%`) | `93,571` | `91,250` | `0.057` / `0.091` / `0.150` | `0.052` / `0.119` |
| `aa_peered` | `2` | `94,150` (`149.9%`) | `88,993` | `94,442` | `0.053` / `0.073` / `0.116` | `0.052` / `0.112` |
| `aa_peered` | `4` | `97,242` (`154.0%`) | `90,288` | `92,052` | `0.056` / `0.080` / `0.114` | `0.052` / `0.121` |
| `aa_peered` | `8` | `96,488` (`148.8%`) | `94,714` | `90,168` | `0.056` / `0.079` / `0.122` | `0.051` / `0.143` |

| Metric | Predicted (M1) | Measured (M2) | Ratio / Delta | Root Cause |
| :--- | :---: | :---: | :---: | :--- |
| **`T=1` `SET` CPU cost (`aa` vs `vanilla`)** | `c_aa = 0.25–0.50` (`1.25–1.50×`) | `66.1%` vs `38.2%` (**`1.73×`**, `c_aa ≈ 0.73`!) | **`+0.23` above midpoint** | HLC + `12 B` meta + backlog append + dedup + digest add substantial single-thread CPU per `SET` |
| **`io-threads` `T=1 → 4` QPS scaling** | Vanilla scales `+43–60%`; AA caps lower | `94–99k ops/s` flat across both | **Client-capped** | **Methodology disclosure:** The 16-thread Python GIL client topped out at `~98k ops/s` (server `vanilla T=1` only used `38.2%` CPU). **CPU% per op** is therefore the unconfounded signal: `aa_peered T=4` consumed **`154.0%`** CPU (`1.65×` `vanilla T=4`'s `93.4%`) for the same `~98k ops/s`! |
| **Local `GET` latency (`aa` vs `vanilla`)** | `~0 ms` delta (bypasses AA hooks) | `p50: 0.052` vs `0.052 ms`; `p99: 0.119–0.142` vs `0.141 ms` | **`~1.00×`** | Confirmed: local reads bypass HLC, conflict checks, CRDT merges, and backlog appends |
| **Local `SET` latency (`T=1`, `aa` vs `vanilla`)** | Minor serial hook overhead | `p50: 0.057–0.067` vs `0.052 ms` (`+5–15 µs`); `p99: 0.146–0.150` vs `0.130 ms` | **`+10%–29%` p50** | Main-thread AA write hook adds `~5–15 µs` per unpipelined `SET` |

### 3.2 Small-String Memory & Allocator Bin-Jump Sweep (`50,000` keys, `16 B` key, backlog pre-warmed)

*Measurement discovery:* On a cold server, the very first write lazily allocates the `16 MiB` (`16,777,216 B`) per-origin rolling backlog. An unwarmed sweep erroneously smeared that fixed `16 MiB` across `50k` keys (`+335.5 B/key` artifact, preserved in `results.json` under `memory_bin_sweep_raw_unwarmed`). Warming with one `SET`/`DEL` before sampling `used_memory` reveals the **exact marginal per-key overhead**:

| Value Size | Vanilla `used` B/key | AA `used` B/key | Predicted AA Delta (M1 Cliff 2) | Measured AA Delta (`used` B/key) | Ratio / Delta | Root Cause |
| :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `8 B` | `53.57` | `77.82` | `+16 B` bin / `12 B` raw | **`+24.25 B`** | `+8.25 B` above `16 B` | `12 B` meta + embstr/jemalloc alignment bin |
| `16 B` | `61.56` | `85.41` | `+0–16 B` | **`+23.85 B`** | `+7.85 B` above `16 B` | Separate/extended `24 B` allocator slot |
| **`24 B`** | `69.54` | `101.39` | **`+16 B` bin jump** | **`+31.85 B`** | **Matches `~32 B` upper bound** | **Exact `+8 B` jemalloc bin jump** crossing class boundary! |
| `32 B` | `77.93` | `101.85` | `+0–16 B` | **`+23.92 B`** | In `16–32 B` range | Fits inside same `102 B` AA class as `24 B` |
| `44 B` | `93.96` | `117.79` | `+16 B` bin jump | **`+23.83 B`** | In `16–32 B` range | Same `+24 B` allocator step |
| `64 B` | `109.91` | `133.82` | `+0–16 B` | **`+23.91 B`** | In `16–32 B` range | Same `+24 B` allocator step |
| **`256 B`** | `374.02` | `389.90` | **`+16 B` flat slab** | **`+15.88 B`** | **`0.99×` (`-0.12 B`)** | Raw heap string separates value buffer; AA adds flat **`16 B` slab**! |

*Takeaway:* At `10M` keys, `24 B` values add **`+303.7 MiB`** (matching M1's `305.18 MiB` `@ 32 B` bound), while `256 B` values add **`+151.4 MiB`** (matching M1's `152.59 MiB` `@ 16 B` bound).

---

## 4. Suite 2: CRDT Microbenchmarks & Wire Efficiency (`P1` `10 ms`, `R=3` writers)

| Workload / Metric | Predicted (M1) | Measured (M2) | Ratio / Delta | Root Cause |
| :--- | :---: | :---: | :---: | :--- |
| **LWW String** (`32 B` val, `16 B` key): seq `p50` / `p99` | Low sub-ms | `0.145` / `0.359 ms` (`97,646 ops/s` pipelined) | — | Fast path; `87.9%` 1-core CPU |
| **LWW String**: `used` B/key (warmed) / wire B/op | `~102 B` / `125–129 B` bin (`144–148 B` TLS) | `102.7 B` / **`200.0 B` `AAFRAME` (`214.8 B` `tc` wire/peer)** | **`1.55–1.60×` wire** | `AAFRAME` v4 header is **`104 B`** (vs. `77–81 B` M1 binary estimate) + RESP array framing (`*3\r\n$7\r\nAAFRAME\r\n...`) |
| **PN-Counter (`R=3`)**: seq `p50` / `p99` | Higher than string (module ABI) | `0.131` / `0.377 ms` (`96,925 ops/s` create pipelined) | **`1.05×` p99** | Module ABI dispatch fast under `INCRBY`; `96.9%` 1-core CPU |
| **PN-Counter (`R=3`)**: `MEMORY USAGE` / wire B/op | `158 B` raw (`250–320 B` resident) | **`496 B` key obj** / **`203.0 B` `AAFRAME` (`339.2 B` `tc` wire/peer)** | **`1.55–1.98×` RAM** | Includes Valkey object header + 12 B authorship metadata + module wrapper + 3 writer slots (`used_memory` delta `2,398.5 B/key` also reflects `2 × 16 MiB` remote-origin backlogs allocated on first inbound sync from `R2`/`R3`!) |
| **OR-Set** (`10` elems + `10%` churn): seq `p50` / `p99` | Higher than string | `0.124` / `0.364 ms` (`82,804 ops/s` pipelined) | **`1.01×` p99** | `99.4%` 1-core CPU during pipelined `SADD` |
| **OR-Set** (`10` elems + `10%` churn): `MEMORY USAGE` / wire B/op | `112 B` live dots only (`10 B/dot`) | **`1,976 B` key obj** (`2,012.5 B` `used`/key) / **`182.0 B` `AAFRAME` (1-elem `SADD`)**, `282.0 B` (10-elem) | **`17.6×` vs dots-only** | M1 counted raw `10 B` dot tags only; live OR-Set stores full element strings + dict/hash entries + dot metadata + removed-dot churn |
| **Field-LWW Hash (`100` fields, `100 B`/field)**: `MEMORY USAGE` / delta wire | `O(field)` delta | `26,008 B` (`260.1 B/field`) / **`271.0 B` `AAFRAME`** (`39.1×` vs `10.6 KB` whole hash); `HINCRBY`: `211.0 B` | — | `p50/p99`: `HSET 0.112/0.235 ms`, `HINCRBY 0.105/0.269 ms` |
| **Field-LWW Hash (`1,000` fields, `100 B`/field)** | `O(field)` delta | `252,792 B` (`252.8 B/field`) / **`272.0 B` `AAFRAME`** (**`389.7×`** vs `106 KB`); `HINCRBY`: `212.0 B` | — | Constant `O(1)` delta size regardless of field count |
| **Field-LWW Hash (`10,000` fields, `~1.06 MB` logical)** | `196 B` delta (**`5,350×`** reduction) | `2,546,240 B` (`254.6 B/field`) / **`243.9 B` `AAFRAME`** (`274.0 B` unwarmed; `406.2 B` `tc`/peer warmed, `405.6 B` unwarmed) → **`4,346.8×`** (`3,868.6×` @ `274 B`) | **`0.81×` reduction** (`1.24–1.40×` larger frame) | Same `104 B` `AAFRAME` v4 header + RESP framing vs. analytical `96 B` midpoint. Partial-update win remains **over 3,800× (`3,869×–4,347×`)**! |

---

## 5. Suite 3: Cross-Region RTT Sweep (`P1`–`P4`, Mutual TLS Enabled)

All peer replication ran over mutual TLS (`TLS_AES_256_GCM_SHA384`, `--tls-auth-clients yes`, `--aa-allow-insecure-plaintext no`), with **`0` TLS failures** across all 12 runs (`3` reps × `4` profiles, `n = 350` convergence probes per run).

### 5.1 End-to-End Replication Convergence Latency (`3` reps; median of rep p50/p99, `[min–max]`)

| Profile | 1-Hop Mesh M1 Pred (`p50`/`p99`) | 1-Hop Mesh M2 Measured (`p50`/`p99`, `[min–max]`) | 2-Hop Hub M1 Pred (`p50`/`p99`) | 2-Hop Hub M2 Measured (`p50`/`p99`, `[min–max]`) | `#29` SLO (`3×RTT+250`) | Root Cause of Delta |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **P1 (`10 ms`)** | `5.0` / `6.5 ms` | **`5.69` / `6.89 ms`** (`[5.66–5.70]` / `[6.81–7.03]`) | `10.0` / `13.0 ms` | **`10.84` / `12.72 ms`** (`[10.81–10.93]` / `[12.36–12.82]`) | `< 280 ms` (**PASS**) | `+0.7 ms` local polling (`0.5 ms` sleep) + TLS/event loop |
| **P2 (`70 ms`)** | `35.0` / `39.5 ms` | **`35.78` / `40.28 ms`** (`[35.74–35.82]` / `[40.24–40.91]`) | `70.0` / `79.0 ms` | **`70.81` / `76.88 ms`** (`[70.80–70.92]` / `[76.30–77.03]`) | `< 460 ms` (**PASS**) | Matches propagation model within `< 1 ms` |
| **P3 (`160 ms`)** | `80.0` / `92.0 ms` | **`81.01` / `99.97 ms`** (`[80.52–81.01]` / `[95.86–107.44]`) | `160.0` / `184.0 ms` | **`161.42` / `191.72 ms`** (`[161.39–161.78]` / `[186.78–197.67]`) | `< 730 ms` (**PASS**) | Matches propagation model within `~1%` p50, `+8%` p99 |
| **P4 (`280 ms, 0.5%`)** | `140.0` / `177.5 ms`* | **`148.32` / `462.83 ms`** (`[144.31–151.87]` / `[269.70–478.88]`) | `280.0` / `355.0 ms`* | **`311.48` / `739.44 ms`** (`[307.59–345.98]` / `[637.13–845.78]`) | `< 1,090 ms` (**PASS** low rate) | **`2.61×` (1-hop) / `2.08×` (2-hop) p99 tail blowup** from real `0.5%` TCP HoL retransmit stalls (M1 explicitly excluded HoL stalls!) |

*(Convergence probe method: fallback `poll_get` with `0.5 ms` cadence across all runs, `350/350` delivered in every run.)*

### 5.2 Hot-Key LWW Concurrent Conflict-Loss Rate vs. CRDT Exact Convergence

| Profile | Rate (`target` / `actual w/s`, `n`) | M1 `P(RTT/2)` / `P(RTT)` | M2 Measured `lww_remote_lost / total_writes` | Delta vs `P(RTT/2)` | CRDT `PN-Counter` & `OR-Set` (`300/reg`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **P1** | `10` / `11.2 w/s` (`n=112`) | `2.47%` / `4.88%` | **`3.57%`** (`4` lost, `108` won, `0` ties) | `+1.10 pp` | **`600/600` (`0` lost)** |
| **P1** | `100` / `107.2 w/s` (`n=536`) | `22.12%` / `39.35%` | **`24.25%`** (`130` lost, `406` won) | `+2.13 pp` | — |
| **P1** | `1,000` / `998.5 w/s` (`n=1,997`) | `91.79%` / `99.33%` | **`91.34%`** (`1,824` lost, `173` won) | **`-0.45 pp`** | — |
| **P1** | `5,000` / `4,999.3 w/s` (`n=7,499`) | `100.00%` / `100.00%` | **`99.97%`** (`7,497` lost, `2` won) | `-0.03 pp` | — |
| **P2** | `10` / `11.2 w/s` (`n=112`) | `16.05%` / `29.53%` | **`22.32%`** (`25` lost, `87` won) | `+6.27 pp` | **`600/600` (`0` lost)** |
| **P2** | `100` / `107.2 w/s` (`n=536`) | `82.62%` / `96.98%` | **`85.26%`** (`457` lost, `79` won) | `+2.64 pp` | — |
| **P2** | `1,000` / `998.5 w/s` (`n=1,997`) | `100.00%` / `100.00%` | **`99.85%`** (`1,994` lost, `3` won) | `-0.15 pp` | — |
| **P2** | `5,000` / `4,998.7 w/s` (`n=7,498`) | `100.00%` / `100.00%` | **`99.97%`** (`7,496` lost, `2` won) | `-0.03 pp` | — |
| **P3** | `10` / `11.2 w/s` (`n=112`) | `32.97%` / `55.07%` | **`40.18%`** (`45` lost, `67` won) | `+7.21 pp` | **`600/600` (`0` lost)** |
| **P3** | `100` / `107.2 w/s` (`n=536`) | `98.17%` / `99.97%` | **`97.76%`** (`524` lost, `12` won) | **`-0.41 pp`** | — |
| **P3** | `1,000` / `998.5 w/s` (`n=1,997`) | `100.00%` / `100.00%` | **`99.85%`** (`1,994` lost, `3` won) | `-0.15 pp` | — |
| **P3** | `5,000` / `5,000.0 w/s` (`n=7,500`) | `100.00%` / `100.00%` | **`99.97%`** (`7,498` lost, `2` won) | `-0.03 pp` | — |
| **P4** | `10` / `11.2 w/s` (`n=112`) | `50.34%` / `75.34%` | **`62.50%`** (`70` lost, `42` won) | `+12.16 pp` | **`600/600` (`0` lost)** |
| **P4** | `100` / `107.2 w/s` (`n=536`) | `99.91%` / `100.00%` | **`99.81%`** (`535` lost, `1` won) | **`-0.10 pp`** | — |
| **P4** | `1,000` / `998.5 w/s` (`n=1,997`) | `100.00%` / `100.00%` | **`99.85%`** (`1,994` lost, `3` won) | `-0.15 pp` | — |
| **P4** | `5,000` / `5,000.0 w/s` (`n=7,500`) | `100.00%` / `100.00%` | **`99.99%`** (`7,499` lost, `1` won) | `-0.01 pp` | — |

**Root cause of exact match to `P(RTT/2)` (slightly higher at `10 w/s`):** In LWW, when two writes overlap within `RTT/2`, *one* wins and *one* loses—so `lost / total_writes` tracks `P(RTT/2)` directly. The small upward shift at `10 w/s` (`+1.1 pp` to `+12.2 pp`) comes from `actual_total_wps = 11.2` (`12%` above `10`), finite sample variance (`n=112`), and at `P4` TCP retransmit widening of the blind window.

### 5.3 Single-Flow Sustained Throughput Collapse (`P3 0%` vs `P4 0%` vs `P4 0.5%`, `MSS = 1448 B`)

| Test Case | M1 Predicted (Reno Mathis) | M2 Measured Goodput | `cwnd` / `retrans` | Ratio / Delta | Root Cause |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Raw TCP `P3 (160 ms, 0%)`** (`20.1 s`, `325.4 MB`) | Buffer/BDP limited | **`16,201.79 KB/s`** (`129.61 Mbps`) | `3,967` / `2` | Baseline | Healthy CUBIC window ramp |
| **Raw TCP `P4 (280 ms, 0%)`** (`20.2 s`, `78.3 MB`) | Buffer/BDP limited | **`3,883.01 KB/s`** (`31.06 Mbps`) | `1,808` / `6` | `0.24×` vs `P3` | Longer RTT slows CUBIC ramp over `20 s` |
| **Raw TCP `P4 (280 ms, 0.5%)`** (`24.7 s`, `3.34 MB`) | `90.31 KB/s` (`MSS=1460`) / `89.57 KB/s` (`MSS=1448`) | **`135.09 KB/s`** (`1.08 Mbps`) | **`19` / `18`** | **`1.51×` Reno** (**`28.7×` collapse vs `P4 0%`, `119.9×` vs `P3 0%`!**) | Linux CUBIC beats classic Reno by `51%`, yet `0.5%` loss still crushes a single flow to **`~135 KB/s`** (projected `1 GiB` full sync = **`2.21 h`** vs M1's `3.30 h`!) |
| **`FULLSYNC_AA` mTLS `P3 (0%)`** (`2.999 MB` incompressible) | Short-flow startup | **`1,356.45 KB/s`** (`2.211 s`) | — | `0` TLS err | Slow-start dominated (~`14` RTTs) |
| **`FULLSYNC_AA` mTLS `P4 (0%)`** (`2.999 MB` incompressible) | Short-flow startup | **`597.18 KB/s`** (`5.021 s`) | — | `0` TLS err | Slow-start dominated (~`18` RTTs) |
| **`FULLSYNC_AA` mTLS `P4 (0.5%)`** (`2.999 MB` incompressible) | Steady-state collapses | **`649.01 KB/s`** (`4.620 s`) | — | Short-flow variance | **Honest caveat:** A `3 MB` transfer finishes in `~16` RTTs before steady-state random drops pin `cwnd` (unlike the `24.7 s` raw TCP flow above). An earlier `5 MB` run with `"Z"*10240` compressed to `75,493 B` in RDB and was replaced with incompressible `os.urandom` bytes. |

---

## 6. Suite 4: Breaking-Point Stress Probes (`4a`–`4e`)

| Probe | Predicted (M1) | Measured (M2) | Ratio / Delta | Root Cause & Findings |
| :--- | :--- | :--- | :--- | :--- |
| **`4a` Delete-Burst Tombstone Wall** (`P1`, `32 B` keys, scaled **`8 MiB`** cap, `12k DEL/s` target, `220k` seed keys) | `108–160 B`/tomb; `2.80–4.14 min` to `256 MiB` @ `10k DEL/s`; `466–690 DEL/s` 1 h safe max | Tracked `tombstone_mem_bytes`: **`56.00 B/tomb`** (`8,960,056 B` / `160,001` tombs exact; **`7.99 min`** proj, `1,331.5 DEL/s` 1 h max). Transition-phase RSS slope (`t=7.56–18.59 s`): **`240.5 B/tomb`** (`+31.2 MB` / `129.8k` tombs → **`1.86 min`**, `310 DEL/s` 1 h max); peak-minus-before total: **`296.1 B/tomb`** (`+47.4 MB` / `160.0k` tombs → **`1.51 min`**, `252 DEL/s` 1 h max). | **`0.35–0.52×` tracked**, **`1.5–2.7×` transition RSS** (**`4.3–5.3×` undercounting gap!**) | **Two genuine prototype findings:** (1) `tombstone_mem_bytes` tracks only `56.00 B`/entry (vs. `108–160 B` analytical estimate, a `1.9–2.9×` undercount; RSS climbed `87.4 MB → 138.2 MB` at `t=12.59 s` then plateaued/oscillated at `132.4–136.9 MB` across `t=12.59–18.59 s` as jemalloc reused freed `32 B` live-key pages, making `240.5–296.1 B/tomb` a transition-phase upper bound); (2) emergency ejection did **not** fire inside the `25.0 s` window even after crossing `8 MiB` at `t=17.76 s` (`0` `AA:` log lines), and `60,000` early tombstones drained during `t=0–6.72 s` before pure accumulation began at `t=7.56 s` (needs targeted follow-up on `last_ack_mstime` / GC drain gating). |
| **`4b` OR-Set Dot Churn Under Partition** (`P1`, single-writer `R1`, `32 B` elem, `45.25 s`) | `16–96 B`/entry → **`0.15–0.92 MiB/s`** (single writer `R1` @ `10k rem/s`) | `1,426,750` `SADD+SREM` pairs (`31,532 pairs/s`), `SCARD=0`; `used_delta = 427.744 MiB`, `rss_delta = 436.801 MiB`, `key_mem_usage = 430.6 MB` → **`314.37 B/dot` (`used`) / `321.02 B/dot` (`rss`)** → **`2.998 MiB/s` (`used`) / `3.062 MiB/s` (`rss`)** normalized to `10k rem/s` (`9.45 MiB/s` actual!) | **`3.26–3.33×` worse than M1 upper bound** | **Major finding:** Uncapped removed-dot accumulation is **over `3×` more severe** than M1's `96 B` worst-case estimate (`~9.0–9.2 MiB/s` at `R=3`, `~16 GiB` in `30 min`!). Active defrag and an independent dot cap are absent. |
| **`4c` Cooperative `FULLSYNC_AA` Merge-Load p99** (`P1`, `--aa-fullsync-load-budget-us 2000 --aa-fullsync-load-max-keys 256`, `BUILD_TLS=yes`) | Small keys `p99 < 5 ms`; big key `p99 > 60 ms` (`max 74.8 ms` ref) | **(i) `50k` small keys** (`n=278`, `0.590 s`): `196` slices, `max_slice_us = 1,877`, receiver **`p50=0.168 / p99=0.955 / max=2.143 ms`**.<br>**(ii) `4 MiB` string** (`n=70`, `0.122 s`): `9` slices, `max_slice_us = 15,471`, **`p50=0.154 / p99=4.833 / max=14.715 ms`**.<br>**(iii) `10 MiB` str + `50k`-field CRDT Hash** (`n=99`, `0.292 s`): `10` slices, `max_slice_us = 81,673`, **`p50=0.186 / p99=37.179 / max=80.993 ms`**. | Small keys **PASS** (`5.2×` headroom); `10 MiB`+Hash `max` = **`1.08×` ref** (`40.8×` the `2 ms` budget!) | Cooperative slicing strictly bounds small-key stalls (`max_slice = 1.88 ms < 2 ms`), while single big-key deserialization blocks the main event loop atomically (`15.5 ms` at `4 MiB`; `81.7 ms` at `10 MiB`+`50k` Hash). |
| **`4d` `appendfsync always` vs `everysec` & Hold Queue** `[SIMULATED-FSYNC-HOLD]` (`--aa-sim-fsync-hold`; `dm-delay` requires root) | `64 MiB` fills in `0.671 s` @ `100 MB/s` / `6.711 s` @ `10 MB/s`; `0` false `10 s` ejects | `everysec`: **`13,471.1 ops/s`** (`p50=0.064 / p99=0.176 ms`, `n=2,000`).<br>`always`: **`540.9 ops/s`** (`p50=1.803 / p99=2.674 ms`, `max=13.769 ms` — **`24.9×` slower!**).<br>`64 MiB` hold (`67,108,864 B`): `4,056` × `16 KiB` writes filled **`67,101,354 B`** in `9.044 s` (`7.42 MB/s` → `ERR AA AOF durable hold cap exceeded`), **`peer_online_after_11_5s_hold = true`**, `c2_received_held_key_before_release = false`, drained in **`0.065 s`**. | **`0.67 s` @ `100 MB/s` scales linearly**; **`0` false ejects PASS** | Exact cap enforcement (`67.10 MB / 67.11 MB = 99.99%`) with `Conn 2` control/acks staying healthy past the `10 s` disconnect window and clean `65 ms` drain on release. |
| **`4e` Rolling-Backlog Overflow (`1.28 MiB`, `P4`)** | **(i) `0%` loss:** `1-RTT` BDP break-even `4.79 MB/s`.<br>**(ii) `0.5%` loss:** collapses far below `4.79 MB/s` (near `~90–135 KB/s`) | **(i) `P4 0%` loss live delivery (`6 s` burst):**<br>`2.0 MB/s` target (`1.774` act) → `1.698 MB/s` delivered (`lag = 445` keys)<br>`4.5 MB/s` (`3.971` act) → `2.141 MB/s` (`lag = 10,738`)*<br>`6.0 MB/s` (`5.282` act) → `5.158 MB/s` (`lag = 731`)<br>`8.0 MB/s` (`7.016` act) → `2.976 MB/s` (`lag = 23,695`)*<br>**(ii) `P4 0.5%` loss live delivery (`6 s` burst):**<br>`0.1 MB/s` → `0.086 MB/s` (`lag = 12`)<br>`0.25 MB/s` → `0.211 MB/s` (`lag = 62`)<br>`0.5 MB/s` → `0.415 MB/s` (`lag = 164`)<br>`1.0 MB/s` → `0.743 MB/s` (`lag = 850`)<br>**`2.0 MB/s` → `0.245 MB/s` (`lag = 8,962` keys; `8.74 MiB` payload [`6.83×`] / `9.83 MiB` framed [`7.7×`])** | **`P4 0.5%` live lag exploded `12.3×` vs `P4 0%` at `6.0 MB/s`** (`245 KB/s` delivered at `2.0 MB/s` target!) | **Two honest disclosures:** (1) On `P4 0%`, transient single-flow slow-start spikes caused high variance at `4.5`/`8.0 MB/s`, whereas `6.0 MB/s` sustained `5.16 MB/s` live because the live TCP socket stayed connected; (2) `AA PEER DEL` cleared peer cursor state, so Phase 2 reconnect always triggered `FULLSYNC_AA` as a fresh join — only `delivered_payload_MB_s_live` and `lag_ops_at_burst_end` represent true streaming overflow evidence. Under `0.5%` loss, `2.0 MB/s` (only `42%` of the `4.79 MB/s` BDP bound) already collapsed delivery to **`245 KB/s`**, leaving **`8.74 MiB` of payload (`6.83×`)** — or `~9.83 MiB` framed (`7.7×`, at `~1,150 B`/frame) — behind the `1.28 MiB` backlog! |

---

## 7. Key Empirical Takeaways (M2 vs. M1)

1. **M1's WAN physics predictions tracked closely:** Convergence `p50` matched `RTT/2` (1-hop) and `RTT` (2-hop) within `1 ms` on `P1`–`P3`; hot-key LWW silent loss matched `P(RTT/2)` closely across all 16 cells (`62.50%` at `P4` `10 w/s`, `99.81%` at `100 w/s`) while CRDT PN-Counter and OR-Set hit **`0` lost updates (`600/600`)**; single-flow `P4` `0.5%` loss collapsed **`28.7×` (`135.09 KB/s` CUBIC vs `89.57 KB/s` Reno Mathis)** and drove `P4` 1-hop `p99` lag to **`462.83 ms`** (`2.61×` the no-loss model).
2. **Three areas are *worse* than M1 estimated and deserve priority engineering attention:**
   - **OR-Set churn memory (`4b`):** **`314–321 B/removed dot` (`3.00–3.06 MiB/s` per `10k rem/s` writer)** — **`3.3×` worse** than M1's `96 B` worst-case bound, with no independent dot memory cap.
   - **Tombstone RSS undercounting (`4a`):** `tombstone_mem_bytes` tracks **`56.00 B/tomb`**, while transition-phase RSS grew at **`240.5 B/tomb`** slope (`1.86 min` proj; **`296.1 B/tomb`** peak-minus-before = `1.51 min` proj; jemalloc reuse plateau observed at `t=12.59–18.59 s`), delaying the `256 MiB` emergency cap well past actual memory pressure.
   - **Per-op main-thread CPU & wire header (`Suite 1` & `Suite 2`):** `SET` CPU at `T=1` rose from `38.2%` to **`66.1%` (`1.73×`, `c_aa ≈ 0.73`)**, and `AAFRAME` v4 (`104 B` hdr + RESP array) produces `200–274 B` frames (`1.24–1.60×` M1's binary estimate), lowering the `10k`-field Hash delta win from `5,350×` to **`3,869×–4,347×`** (still over `3,800×`).
3. **One architectural subtlety confirmed:** `16 MiB` per-origin rolling backlogs allocate lazily on the first write from each origin (`+16 MiB` flat per remote writer per shard), which operators must account for alongside the measured marginal `+15.9–31.9 B/key` metadata + jemalloc bin overhead.
4. **Follow-ups for M3 / future runs:** (a) Replace the Python GIL load generator in Suite 1 with C `valkey-benchmark` (or multi-process async workers) to isolate `io-threads` QPS scaling above `100k ops/s`; (b) use a `> 20 MiB` incompressible RDB in Suite `3c` so `FULLSYNC_AA` crosses past slow-start into steady-state Mathis/CUBIC collapse; (c) investigate why `4a` drained `60k` tombstones before stalling and did not fire `"Emergency tombstone cap hit"` within `25 s` of passing `8 MiB`; (d) trigger a genuine TCP `RST`/socket drop (not `AA PEER DEL`) in `4e` Phase 2 to observe `PSYNC_AA` vs `FULLSYNC_AA` fallback directly across the `4.79 MB/s` vs `~135 KB/s` thresholds.

---

## 8. Cleanup & Hygiene Verification

- Stray `valkey-server` / `aa_perf_bench` processes: **`0`**
- Leftover temporary benchmark directories: **`0`**
- Prototype repository `git status --short`: **empty (clean read-only execution)**
- Raw artifacts: `run_aa_perf_bench.py`, `results.json`, `BENCHMARK_RESULTS.md`

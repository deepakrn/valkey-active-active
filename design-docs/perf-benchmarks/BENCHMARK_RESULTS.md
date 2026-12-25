# Valkey Active-Active performance tests: what the numbers mean

**A fast write and a fresh remote read are different outcomes.** One test timed
how quickly Valkey replied to the writer. Another timed how long a reader in a
different deployment waited to see a new key. The tests used different loads and
network settings. Don't add the results or treat one as a prediction of the
other.

These are measurements of a prototype on **one Linux machine**. We ran separate
Valkey processes as independently writable **deployments** (labeled as simulated
regions in the recorded archive) and added network delay between them. Each
deployment is identified by a numeric `deployment_id` (`--aa-deployment-id`,
`1..65534`; legacy `--aa-region-id` remains accepted for compatibility). Two
independent clusters in the same zone need distinct IDs; one cluster spanning
three zones uses one ID. We did not deploy servers in different countries or
test a complete application. The raw numbers and labels in `results.json` are
preserved unchanged as recorded.

[Choose a workload](../ACTIVE_ACTIVE_PERFORMANCE_AND_WORKLOAD_FIT.md) ·
[Recorded measurements](results.json) · [Test program](run_aa_perf_bench.py) ·
[Run the tests](#how-to-repeat-the-tests)

## Choose the question you need to answer

If you are asking…                                     | Read this experiment
------------------------------------------------------ | --------------------
Will enabling replication slow down local requests?    | [Local cost](#what-does-active-active-cost-locally)
Can a user switch deployments and immediately see an edit? | [Remote visibility](#when-does-a-remote-reader-see-a-write)
Do two concurrent edits both survive?                      | [Overwrites and merges](#what-happens-when-two-deployments-edit-the-same-key)
Does changing one field send the whole object?         | [Update size](#how-much-data-does-one-edit-send)
What happens when the network drops packets?           | [Replication under load](#can-the-link-keep-up)
How much memory will an outage consume?                | [Set removals](#why-can-an-empty-set-use-memory) and [key deletions](#does-the-deletion-budget-protect-the-server)
Can a recovering deployment still serve clients?           | [Snapshot loading](#can-clients-keep-writing-during-a-full-sync)
How much does local durability cost?                   | [Disk writes and buffering](#what-does-waiting-for-disk-cost)

**How to read the numbers:** The median, or p50, is the middle observation. The
99th percentile, or p99, is the time about 99% of observations met or beat. The
maximum is the slowest request we saw. None of these bounds future requests.
Network rates use decimal MB/s. Memory uses binary MiB, where 1 MiB is 1,048,576
bytes.

## What does Active-Active cost locally?

**Question.** If we enable Active-Active without adding distance, how much extra
work does the server do?

**Test.** We used the same binary with the feature off, on without a peer, and
on with a nearby peer. We wrote 32-byte values and read from a pool of 20,000
keys. The throughput test sent 120,000 operations with 16 clients, each sending
batches of 16 commands. A separate latency test sent 2,000 requests one at a
time. Neither test waited for disk persistence.

With one input/output thread, we saw:

Server mode       | Batched writes/s | CPU during writes, as % of one core | Single write p99 | Single read p99
----------------- | ---------------: | ----------------------------------: | ---------------: | --------------:
Feature off       | 97,534           | 38.2%                               | 0.130 ms         | 0.141 ms
Enabled, no peer  | 95,554           | 66.1%                               | 0.146 ms         | 0.142 ms
Enabled, one peer | 94,204           | 65.9%                               | 0.150 ms         | 0.119 ms

**Interpretation.** The peered server spent about 7.0 microseconds of CPU per
write, versus 3.9 with the feature off. That's roughly **79% more CPU per
write**, even though the client saw similar throughput. The estimate divides CPU
seconds used per second by completed writes per second. It excludes the other
server's CPU.

**What this doesn't establish.** The Python client flattened out near 100,000
writes/s. Increasing input/output threads from one to eight did not produce a
reliable server capacity curve. The latency test did not run at the reported
batched throughput. Use a stronger load generator to find the rate where your
local latency starts to rise.

### How much memory does each string add?

We inserted 50,000 keys with 16-byte names at each value size. We first made one
write and deletion so the server had already allocated its replication history.
Otherwise a one-time 16 MiB allocation would look like another 336 bytes on
**every** key in this sample.

Value size | Bytes per key, feature off | Bytes per key, feature on | Extra bytes per key
---------- | -------------------------: | ------------------------: | ------------------:
8 bytes    | 53.57                      | 77.82                     | 24.25
24 bytes   | 69.54                      | 101.39                    | 31.85
64 bytes   | 109.91                     | 133.82                    | 23.91
256 bytes  | 374.02                     | 389.90                    | 15.88

The design adds 12 bytes of information to identify a write. The memory
allocator rounds allocations to available sizes, so the increase in Valkey's
`used_memory` depends on value size. These are marginal costs, not a complete
memory budget. The raw data also includes the initial run without warmup.

## When does a remote reader see a write?

**Question.** If a user writes in A, how long until a reader in C can see the
change? Does routing through B matter?

```mermaid
flowchart LR
    subgraph Direct
        A1["A writes"] -->|One link| C1["C reads"]
    end
    subgraph Relayed
        A2["A writes"] -->|First link| B["B forwards"] -->|Second link| C2["C reads"]
    end
```

**Test.** We started the timer just before `SET` in A. We used a different key
each time so a later write couldn't hide an earlier one. A client in C
repeatedly issued `GET` until it found the key. The timer therefore includes
local command handling and polling, not just travel time on the network.

We compared a mesh, where each of three deployments connects to both others, against
a chain where the only route was through B. We applied the same delay to each
link. The servers authenticated each other and encrypted replication traffic
using mutual TLS. Each row summarizes three runs per route, 350 writes per run.
All 350 appeared in every run.

Round-trip time per link | Direct median | Direct p99 | Via B median | Via B p99
------------------------ | ------------: | ---------: | -----------: | --------:
10 ms                    | 5.68 ms       | 6.89 ms    | 10.84 ms     | 12.72 ms
70 ms                    | 35.78 ms      | 40.28 ms   | 70.81 ms     | 76.88 ms
160 ms                   | 81.01 ms      | 99.97 ms   | 161.42 ms    | 191.72 ms
280 ms and 0.5% loss     | 148.32 ms     | 462.83 ms  | 311.47 ms    | 739.44 ms

**Interpretation.** On the 70 ms link, a direct update usually needed about 35
ms because the data traveled one way. Forwarding it through B added another
one-way trip. With packet loss, a missing packet can hold up later data while
the sender retransmits it. That's why a typical time can look reasonable while
the slowest requests take much longer.

**Limits.** We report the median of the three runs' percentiles. On the lossy
path, direct p99 ranged from 270 to 479 ms. We paused 0.5 ms between batches of
reads. We spaced writes by 5 ms on the two shorter paths and 10 ms on the two
longer paths. These are light-load visibility measurements, not a test of peak
throughput, durable storage, or how long a disconnected deployment takes to recover.

## What happens when two deployments edit the same key?

**Question.** If two users update one value before seeing each other's changes,
what does the receiving deployment keep?

**Test A: replace a string.** Two writers repeatedly ran `SET` on the same key,
one in each of two deployments. Each value identified the writer and its sequence
number. After the writers stopped, the harness waited for the two values to
agree. It then counted remote updates the two writers' servers ignored because a
newer version already existed.

Read each cell as **remote updates ignored out of local writes issued**, not
failed requests. Both writers contribute to the totals.

Round trip per link  | Target 10 writes/s total | Target 100 writes/s total
-------------------- | -----------------------: | ------------------------:
10 ms                | 4 of 112                 | 130 of 536
70 ms                | 25 of 112                | 457 of 536
160 ms               | 45 of 112                | 524 of 536
280 ms and 0.5% loss | 70 of 112                | 535 of 536

**What “535 of 536” means.** Imagine A writes `blue` while B writes `red`. B
already has the newer version when `blue` arrives, so B ignores `blue`. A later
accepts `red`. Both local writes can succeed, both deployments can agree, and one
user's choice can disappear. The table counts such remote comparisons relative
to writes issued. **It does not measure failed client requests, network packet
loss, or the fraction of customers who lost data.**

The 10 and 100 writes/s targets produced 11.2 and 107.2 writes/s over 10 and 5
seconds. The rate is **per shared key**, not per server. A million users
updating different keys are not equivalent to a million updates of one key. The
raw results also include 1,000 and 5,000 writes/s targets. Each rate ran once
per profile.

**Test B: merge additions.** Each deployment incremented one counter 300 times and
added 300 distinct names to one set. After synchronization, both writers read
**600** from the counter and **600** as the set size on every network profile.
The module merged the changes instead of choosing a single replacement value.

This second test checked final totals, not how quickly both deployments agreed. It
did not test removals, duplicate client retries, a hard spending limit, or the
same offered rates as Test A. It shows why counting events and authorizing
purchases are different requirements.

## How much data does one edit send?

**Question.** Does editing one field of a large profile require sending the
whole profile?

**Test.** On a three-deployment setup with a 10 ms round trip, we created hashes
with 100-byte values and six-byte field names. We issued 200 edits, changing one
field per `HSET`. We compared the size of the logical contents with local
append-only log growth and network traffic. The network estimate divides traffic
across both peers by two and by the number of edits.

Fields | Logical size of the whole hash | Approximate network bytes per edit per peer
-----: | -----------------------------: | ------------------------------------------:
100    | 10,600 bytes                   | 323
1,000  | 106,000 bytes                  | 423
10,000 | 1,060,000 bytes                | 406

**Interpretation.** The hash grew 100-fold, but the traffic for a one-field edit
stayed in the hundreds of bytes. The design sends the field and the information
needed to merge it, not the other 9,999 fields. Replacing one large JSON string
instead would send the new string. The test did not run a second system that
always replicated the whole hash.

**Why the raw data has two byte counts.** For 10,000 fields, the earlier run
recorded 274 bytes per edit in the local log. The warmed run recorded 243.86.
The latter is consistent with seeing 178 of 200 records at the file-size check.
The network estimates were about 406 in both runs. Log bytes are not wire bytes.
Dividing 1,060,000 by 274 compares a logical object with a log record, not a
measured network speedup.

### What about other commands?

The same setup measured these operations separately. The latency column uses one
request at a time. The traffic column includes protocol overhead and background
traffic during the sampling window.

Operation                                        | Local p99 | Approximate network bytes per peer
------------------------------------------------ | --------: | ---------------------------------:
Replace a 32-byte string with `SET`              | 0.359 ms  | 215
Change a counter with `INCRBY`                   | 0.377 ms  | 339
Add one set member with `SADD`                   | 0.364 ms  | 320
Change one field of a 100-field hash with `HSET` | 0.342 ms  | 323

The three-writer counter sample occupied 496 bytes. A set sample with ten
members and some removals occupied 1,976 bytes. Neither is a universal cost per
key. For the 100-field hash, server-wide memory fell by 2,040 bytes between
samples even as the object grew. Use the object measurement of 26,008 bytes for
that sample, not the negative server delta.

## Can the link keep up?

**Question.** Can the other deployment absorb changes as quickly as the application
produces them? We used two different experiments because moving bytes and
applying writes are different jobs.

### Replicating actual writes

We sent new 1 KiB values for six seconds on a 280 ms link. Each server kept 1.28
MiB of recent changes per source for replay after a disconnection. We counted
how many keys had arrived when the burst ended. Both runs targeted 2 MB/s
including estimated record overhead. The measured rates below count only value
bytes.

Packet loss per direction | Values written | Values visible remotely | Keys still missing at the end of the burst
------------------------- | -------------: | ----------------------: | -----------------------------------------:
None                      | 1.774 MB/s     | 1.698 MB/s              | 445
0.5%                      | 1.773 MB/s     | 0.245 MB/s              | 8,962

**Interpretation.** In the lossy run, the missing values alone represented 8.75
MiB, well beyond the configured history size. They were **late**, not
necessarily lost. If lag continues to grow, a short disruption can leave too
little history for an incremental restart.

**What remains unknown.** The reconnect step removed and re-added the peer,
which also cleared its saved position. A full copy followed even with little
lag. This test therefore cannot tell us the precise point at which an ordinary
network interruption forces a full copy. The six-second results also varied
across offered rates. Repeat with a real link interruption that preserves peer
state and a longer steady load.

### Moving bytes without Valkey

A separate test sent bytes over one TCP connection for roughly 20–25 seconds. We
also timed a small, roughly 3 MB Valkey snapshot over an encrypted link.

Network               | Raw TCP received per second | Time to transfer the snapshot
--------------------- | --------------------------: | ----------------------------:
160 ms, no added loss | 16.20 MB/s                  | 2.21 s
280 ms, no added loss | 3.88 MB/s                   | 5.02 s
280 ms, 0.5% loss     | 0.135 MB/s                  | 4.62 s

The long TCP transfer slowed sharply with loss. The short snapshot happened to
finish slightly faster in the lossy run. Short transfers spend much of their
time starting up and can see different packet loss by chance. **135 KB/s is one
observed TCP rate, not a Valkey throughput ceiling.** Neither test establishes
how long a production deployment will take to recover.

## Why can an empty set use memory?

**Test.** We disconnected two peers. One writer repeatedly added a new 32-byte
member to a single set, then immediately removed it. After 45.25 seconds, the
writer had completed 1,426,750 pairs. A client asking for the number of members
with `SCARD` got zero.

What we measured                               | Change during the test
---------------------------------------------- | ---------------------:
Visible members                                | 0 at the end
Memory in use according to Valkey              | +427.7 MiB
Physical memory occupied by the server process | +436.8 MiB

**Why.** A delayed copy of an old addition might arrive after the removal. The
set needs to remember which additions the removal covered. During the partition,
that history could not be discarded as quickly as the writer created it.

**Decision.** A cart with occasional changes poses less risk than a set used as
a constantly rotating list of online devices. The measured increase averaged 314
bytes of Valkey memory per add/remove pair. It includes other server
allocations. We didn't measure a long-run steady state, repeated edits to just
one member, or how quickly memory returned after reconnection.

## Does the deletion budget protect the server?

**Test.** This time we deleted whole keys, not set members. We synchronized
220,000 keys with 32-byte names, cut the peer link, and deleted the keys at a
target of 12,000 per second. We reduced the deletion-history budget from 256 MiB
to 8 MiB to reach it quickly.

**Observation.** The server reclaimed some records early. It eventually retained
160,001 deletion records, or tombstones. Its counter reported 8,960,056 bytes,
exactly 56 bytes per retained record. The process occupied about 45 MiB more
physical memory than before the deletes at that sample.

**Why those numbers differ.** The counter covers a specific part of the server's
bookkeeping. Process memory also includes other structures, buffers, and memory
the allocator may reuse. Process memory rose and then leveled off while the
tombstone count kept increasing. Dividing the process change by the count does
**not** isolate the cost of one tombstone.

**Unresolved safety check.** The first recorded sample above 8 MiB was at 17.76
seconds. The run ended at 25 seconds. We saw no emergency peer removal in the
remaining 7.24 seconds. The design also checks how long a peer has been silent
and whether cleanup is progressing. Time above budget alone doesn't establish
eligibility. This run proves neither that the safeguard works nor that it is
broken.

Before relying on it, sustain pressure through the eligibility checks, record
why the server acts or waits, and verify that memory stabilizes. Test
synchronized key expirations separately: this experiment issued `DEL`, not a
burst of expirations.

## Can clients keep writing during a full sync?

**Test.** A new receiver copied a snapshot while a client repeatedly wrote a
tiny, unrelated value to that same receiver. We timed those `SET` requests and
separately recorded the longest uninterrupted chunk of snapshot loading. The
receiver aimed to yield after 256 keys or 2 ms of work.

Snapshot contents                                        | Client samples | Local write p99 | Slowest local write | Longest loading chunk
-------------------------------------------------------- | -------------: | --------------: | ------------------: | --------------------:
50,000 small values                                      | 278            | 0.95 ms         | 2.14 ms             | 1.88 ms
4 MiB string plus 2,000 small values                     | 70             | 4.83 ms         | 14.72 ms            | 15.47 ms
10 MiB string, 50,000-field hash, and 2,000 small values | 99             | 37.18 ms        | 80.99 ms            | 81.67 ms

**Interpretation.** The receiver can pause between keys. It may have to finish
one large key before it can serve the next client. A 2 ms target is not a
maximum pause. The combined test cannot tell us how much of the delay came from
the string versus the hash.

**Limits.** The large-object runs had fewer than 100 client samples each. Treat
the slow requests as evidence of a stall, not a reliable estimate of a
production percentile. Run longer tests with your largest real objects and
normal background traffic.

## What does waiting for disk cost?

**Test A: real disk policy comparison.** A single client issued 2,000 sequential
writes of **128 bytes** with the append-only log enabled. We changed how often
Valkey asked the operating system to flush that log to storage.

Policy                                 | Median write | Write p99 | Sequential writes/s
-------------------------------------- | -----------: | --------: | ------------------:
Flush about once a second (`everysec`) | 0.064 ms     | 0.176 ms  | 13,471
Flush for every write (`always`)       | 1.803 ms     | 2.674 ms  | 541

Waiting for each flush made this client roughly 25 times slower. That comparison
applies to this storage and one outstanding request. It does not establish the
server's limit with concurrent clients. Choose a durability policy based on how
much data you can afford to lose, then measure that policy.

**Test B: simulated delay in releasing writes to a peer.** This was a separate
two-server test with **16 KiB** values. A test hook held outgoing updates as
though a required disk flush had not completed. After 4,056 writes, the queue
held nearly 64 MiB and the next write returned a capacity error. Filling it took
9.04 seconds.

The peer remained connected during an additional 11.5-second hold, but it could
not read the first held key. After release, the queue emptied and that key
appeared within 65 ms. We did not simulate a physical disk failure or verify
every queued key at that instant. A connected peer can still be behind.

## How to repeat the tests

The recorded run used a 24-vCPU Linux host with 94 GiB of memory, Python 3.13,
and an optimized TLS-enabled Valkey build. All processes shared CPU, memory, and
storage. No traffic crossed a physical network. Most tests disabled the
append-only log. The update-size test enabled it on the writer, and the
durability tests enabled it explicitly.

The harness uses Linux network namespaces and `tc netem` to delay peer traffic
without delaying the local client. **Round-trip time** is the time for a message
to travel to the peer and back. The settings below apply in each direction
independently.

Raw profile | Delay and jitter per direction | Added loss per direction | Measured mean peer round trip
----------- | ------------------------------ | -----------------------: | ----------------------------:
P1          | 5 ms with 0.5 ms jitter        | 0%                       | 10.41 ms
P2          | 35 ms with 1.5 ms jitter       | 0%                       | 69.96 ms
P3          | 80 ms with 4 ms jitter         | 0%                       | 162.04 ms
P4          | 140 ms with 12.5 ms jitter     | 0.5%                     | 280.75 ms

Local ping probes stayed below 0.11 ms. The longest route changes both distance
and packet loss. Only the tests that also ran at 280 ms without loss isolate the
effect of adding loss at that distance.

Use a Linux test host that permits isolated user and network namespaces. Install
the Valkey build tools, TLS development headers, Python 3.10 or later,
`unshare`, `ip`, `tc`, `ethtool`, `ping`, and `openssl`. From the repository
root, run:

```bash
make BUILD_TLS=yes
make -C modules/valkey_aa_crdt
python3 design-docs/perf-benchmarks/run_aa_perf_bench.py \
  --valkey-bin src/valkey-server \
  --crdt-module modules/valkey_aa_crdt/valkey_aa_crdt.so \
  --out-dir "$HOME/aa-perf-run"
```

Use a fresh output directory. Add `--quick` for a smoke test with fewer samples.
For only the network sweep, add `--suites 3 --profiles P1,P2,P3,P4`.

**Differences from the recorded run.** The archive combines the full run with
selected repeat measurements. The snapshot test used about 3 MB of
incompressible data rather than the current 5 MB default. The longest lossy TCP
flow ran for 24.74 seconds rather than 20. The deletion test observed 25 seconds
rather than the current 35. These instructions repeat the method, not the exact
historical run.

### Find the underlying measurements

The [results file](results.json) contains these sections. The
[harness](run_aa_perf_bench.py) defines the commands and timing boundaries.

Question                                                     | JSON section
------------------------------------------------------------ | ------------
Host and simulated links                                     | `metadata.client_vs_peer_rtt_verification`
Local CPU, latency, and string memory                        | `suite1_baseline_and_iothreads`
Command traffic and object sizes                             | `suite2_crdt_and_wire` and `suite2_crdt_and_wire_raw_unwarmed`
Visibility and concurrent writes                             | `suite3_rtt_sweep_tls.profiles`
TCP and snapshot transfers                                   | `suite3_rtt_sweep_tls.single_flow_throughput`
Deletions, set removals, recovery, durability, and burst lag | `suite4_stress_probes` in probes `4a` through `4e`, respectively

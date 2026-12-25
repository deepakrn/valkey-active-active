# Is Valkey Active-Active a good fit for your application?

**Use Active-Active when two independently writable deployments need to accept
writes independently and the application can reconcile those writes later.** A
**deployment** (configured with `aa-deployment-id`, `1..65534`; legacy
`aa-region-id` remains accepted for compatibility) is one standalone primary with
its local replicas, or one Valkey Cluster including all of its shards. Physical
geography does not define a deployment: two independent clusters in the same
zone need distinct IDs, while one cluster spanning three zones uses one ID.

A shopper can add a book in one deployment (for example, in one geographic
region) and a pen in another. Both additions can survive. Selling the last copy
of the book is a different problem: two deployments could each promise it to a
different buyer.

Each deployment replies to its own clients and sends changes to the other
deployments in the background. Until those changes arrive, readers can see
different values. **A successful local write can still be lost if its deployment
fails permanently before replication.**

This guide evaluates the prototype in this branch, not a released Valkey
feature. The tests ran on one machine with simulated network conditions
(separate processes representing deployments across simulated wide-area links).
They measured individual operations, not complete applications.

-   [What happens when two deployments write at once?](#what-happens-when-two-deployments-write-at-once)
-   [Find your workload](#find-your-workload)
-   [How far apart can the deployments be?](#how-far-apart-can-the-deployments-be)
-   [What will run out first?](#what-will-run-out-first)
-   [How to run a pilot](#how-to-run-a-pilot)
-   [How to position the feature](#how-to-position-the-feature)

For the evidence, read the
[performance experiments](perf-benchmarks/BENCHMARK_RESULTS.md), inspect the
[recorded results](perf-benchmarks/results.json), or run the
[benchmark harness](perf-benchmarks/run_aa_perf_bench.py). For the proposed
protocol, see the [design RFC](ACTIVE_ACTIVE_RFC.md).

## What happens when two deployments write at once?

Imagine a cart that starts with just a mug. Two devices read the same cart. Each
adds a different item before either deployment learns about the other change.

```mermaid
flowchart TD
    Start["Both devices see a mug"] --> A["Deployment A adds a book"]
    Start --> B["Deployment B adds a pen"]
    A --> Replace["Replace the entire cart"]
    B --> Replace
    A --> Merge["Merge individual additions"]
    B --> Merge
    Replace --> One["Mug and book OR mug and pen"]
    Merge --> Both["Mug, book and pen"]
```

Both devices can receive a successful local reply in either design. **The data
model determines what remains after replication.**

If your application means…                       | Represent it as…                               | What happens when writes overlap?
------------------------------------------------ | ---------------------------------------------- | ---------------------------------
“Replace my preferred language.”                 | A string written with `SET`                    | One version wins according to the write timestamp and tie-break rules. The other value disappears.
“Change my language without touching my avatar.” | Separate fields in a hash, written with `HSET` | Edits to different fields survive. Edits to the same field still compete.
“Add this product to my cart.”                   | A set of product IDs, using `SADD` and `SREM`  | Distinct additions survive. A remove cancels additions it has seen. A concurrent, unseen addition survives.
“Record another page view.”                      | A counter updated with `INCRBY`                | Two increments of one contribute two to the eventual total. Each deployment may show a smaller total in the meantime.

The first rule is **last writer wins**. The other examples use the prototype's
merge-aware data types, also called **conflict-free replicated data types
(CRDTs)**. They require the corresponding module and compatible keys. Storing a
JSON cart in a string does not give it set semantics.

**Two limits matter even for a good fit.** A set records membership, not
quantity. Adding the same product twice does not mean “buy two.” And a counter
that eventually totals every increment cannot tell a deployment whether another
deployment just used the last available unit. Recheck price, quantity, and stock in
the checkout system.

## Find your workload

**Do you need writes in more than one deployment?** If not, a simpler setup may
meet your needs:

-   For local reads, use one writer with regional read replicas.
-   For disaster recovery alone, use active-passive replication and test how
    long it takes to promote the standby and reroute clients.
-   For data you can rebuild, use regional caches over a shared source of truth.

If you do need local writes, start with what the application promises the user.
Then check command support and the capacity of the busiest shard. A shard is the
part of the dataset served by one primary.

### Good candidates for a pilot

These workloads get value from local writes. The examples assume bounded data,
enough memory during an outage, and an application that tolerates stale remote
reads.

Workload                                | Why it fits                                                           | Keep this boundary
--------------------------------------- | --------------------------------------------------------------------- | ------------------
Session preferences and recent activity | Most writes affect one user's state in one deployment.                | Don't depend on immediate global logout or token revocation.
Shopping carts and wish lists           | Merge independent item additions instead of overwriting a whole cart. | Keep reservations and payment outside the cart. Test remove-versus-add behavior.
Feature flags and configuration         | Small, infrequent changes can reach many local readers.               | Use only where an old setting is temporarily safe. If only one deployment writes, read replicas may suffice.
Usage metering and soft rate limits     | Per-deployment increments combine without waiting for a global decision. | Allow temporary overshoot. Make client retries safe so they don't count twice.
Player preferences and profile fields   | Separate updates to a name and an avatar can both survive.            | Keep purchases, currency, and globally ranked scores elsewhere.
Ad impressions and engagement totals    | Independent events add to the same count.                             | Spread popular campaigns across multiple counters. Keep an event log if you need an audit trail.

### Conditional fits

These workloads can work if you change how the application routes writes, stores
data, or handles failures.

Workload                                    | What can go wrong?                                                                                        | What makes it viable?
------------------------------------------- | --------------------------------------------------------------------------------------------------------- | ---------------------
Account summaries and fraud signals         | A surviving deployment may show an old balance.                                                               | Treat the copy as advisory. Keep debits on the authoritative ledger, even during failover.
Read-through cache with a fixed working set | The design rejects writes when memory runs out instead of evicting older keys.                            | Bound the key count and expiry rate. Use a regional cache if automatic eviction is essential.
Unique-visitor estimates                    | The prototype cannot merge the compact visitor summaries that HyperLogLog uses to estimate unique counts. | Maintain sketches outside the replicated dataset and combine them downstream. Don't sum overlapping visitor counts.
Short-lived records                         | Deletion history can grow while a peer is offline.                                                        | Spread expirations over time and measure memory during the longest outage you need to survive.
Frequently read feature hashes              | Many deployments overwriting one field can discard each other's edits.                                        | Give each field one usual writer or choose a merge rule that matches the business operation.
Large sharded clusters                      | Different key placement across deployments can multiply connections and shorten recovery history.             | Align shard boundaries where possible. Test a reshard and a deployment restart together.

### Choose another design

There are three different reasons to say no. More hardware helps only with the
third.

**The application needs an immediate global decision.** Even an idle system with
a fast network can make two conflicting decisions during a partition.

Workload                             | Why it fails                                                                                                                 | Better approach
------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- | ---------------
Hard global quota                    | Two deployments each see one request left and both grant it.                                                                 | Allocate separate per-deployment budgets or use one authority.
Balance transfers and payments       | Two deployments can spend the same balance. Routing writes to a home deployment doesn't protect against two writers during failover. | Use a transactional ledger that serializes debits.
Last-item inventory and ticket sales | Merging two successful reservations cannot unpromise a seat.                                                                 | Reserve through one authority or preallocate inventory.
Locks and leader election            | Both deployments can believe they acquired the same lock.                                                                    | Use a coordination service or a single owner.

**The prototype lacks the command behavior the application relies on.** These
are scope limits of this design, not claims about every multi-region database.

Workload                                       | Missing behavior                                                                            | Better approach
---------------------------------------------- | ------------------------------------------------------------------------------------------- | ---------------
Ranked leaderboards                            | Replicated sorted-set updates such as `ZADD`                                                | Build rankings from events in a separate service.
Shared worker queue                            | One consumer must claim a job globally. Blocking pops and moves don't provide that here.    | Use a queue with explicit ownership and acknowledgement.
Ordered chat or activity feed                  | Concurrent list appends need a defined order.                                               | Use an ordered log or a single writer per conversation.
Multi-key scripts and conditional transactions | Arbitrary scripts and local compare-and-set checks cannot enforce global invariants.        | Move the decision to a transactional store.
Unbounded cache                                | Applications expect automatic eviction when memory fills. The design requires `noeviction`. | Use independent regional caches backed by a durable source.

**The command works, but the workload can exhaust resources.** The last two
cases need a different data model before a pilot.

Workload                                                 | What breaks first?                                                                           | Better approach
-------------------------------------------------------- | -------------------------------------------------------------------------------------------- | ---------------
Rapidly changing membership or disposable telemetry keys | Removed entries can consume memory even when the visible set is empty.                       | Aggregate events into time buckets or keep short-lived state local.
Frequently rewritten multi-megabyte objects              | Each replacement sends the full value. Restoring one large key can delay unrelated requests. | Store the object separately and replicate a small reference or independently updated fields.

See the
[command compatibility discussion](https://github.com/deepakrn/valkey-active-active/issues/3)
and [merge rules](https://github.com/deepakrn/valkey-active-active/issues/18)
before migrating an existing application. Test the actual commands, options,
module configuration, and key types you use.

## How far apart can the deployments be?

Ask two questions separately: **How fast must the person writing get a reply?
How soon must someone elsewhere see that write?** The first depends on the local
server and its durability settings. The second also depends on the network and
the work waiting to replicate.

The test wrote a new key in one deployment and checked when a reader in another
could see it. The **99th percentile (p99)** means roughly 99 out of 100
observations finished within that time. The table gives the median p99 across
three runs, not a worst-case guarantee.

Simulated round trip per link              | Direct connection | Through one intermediate deployment
------------------------------------------ | ----------------: | ------------------------------:
10 ms                                      | 6.9 ms            | 12.7 ms
70 ms                                      | 40.3 ms           | 76.9 ms
160 ms                                     | 100.0 ms          | 191.7 ms
280 ms with 0.5% packet loss per direction | 462.8 ms          | 739.4 ms

**Example: a 150 ms freshness target.** With a 160 ms round trip, the direct
route met that target in this test. The route through an intermediate deployment
missed it. A direct update can arrive in less than one round trip because the
reader does not have to wait for an acknowledgement to travel back.

If the shopper switches deployments immediately after adding the book, the next
page can still show only the mug. Keep that shopper on the original deployment
when possible, or display pending changes until the new deployment catches up. If the
application cannot tolerate a stale read at all, a favorable p99 isn't enough.

The
[visibility experiment](perf-benchmarks/BENCHMARK_RESULTS.md#when-does-a-remote-reader-see-a-write)
used light traffic. During a disconnected interval there is no finite freshness
guarantee. Surviving deployments can serve local traffic, but clients still need a
route to them.

## What will run out first?

Use the busiest shard, the largest keys, and the worst network path rather than
cluster averages. The examples below are estimates, not universal limits. Rates
in MB/s use decimal megabytes. One MiB is 1,048,576 bytes.

### Can the link carry new writes and catch up?

If a shard generates 2 MB of replication data per second but its peer can apply
only 1.5 MB per second, the gap grows by 30 MB every minute. A bigger history
buffer buys time. It cannot close that gap.

A **backlog** is a rolling history of changes. If the missing changes have
rolled out, the receiver may need a fresh copy of the data instead of a replay.
For a single stream with 16 MiB of history and 2 MiB/s of changes, the window is
about **8 seconds**. The window shrinks if more streams share the same memory
budget.

```mermaid
flowchart TD
    A["Can the peer apply changes faster than new ones arrive?"] -->|No| B["Lag keeps growing. Reduce traffic or add capacity."]
    A -->|Yes| C["Is the missing history still available and compatible?"]
    C -->|Yes| D["Replay the missing changes"]
    C -->|No| E["Transfer a snapshot, then apply newer changes"]
```

**Worked recovery estimate:** A one-minute outage at 2 MiB/s creates 120 MiB of
missing changes. If you retain that history and apply 5 MiB/s while new writes
continue at 2 MiB/s, the spare 3 MiB/s clears the gap in about 40 seconds. With
only 16 MiB retained, don't count on that replay time. Measure a full recovery
instead.

In the
[lossy link test](perf-benchmarks/BENCHMARK_RESULTS.md#can-the-link-keep-up),
the sender generated 1.77 MB/s of values, but the other deployment received only
0.25 MB/s during the six-second burst. That observation matters more for sizing
than the nominal link speed.

### How much memory does deleted data need?

A remote deployment may resend an old value. To prevent that value from reappearing,
Valkey keeps a record of a deletion, called a **tombstone**, until it can safely
forget it. Sets also retain information about removed members.

In the
[set churn experiment](perf-benchmarks/BENCHMARK_RESULTS.md#why-can-an-empty-set-use-memory),
one set ended with **zero members** while server memory grew by **428 MiB**. The
writer added and removed over 1.4 million distinct members while disconnected. A
dashboard that showed only the set size would miss the problem.

For a first estimate, multiply removals per second by the time cleanup cannot
progress and the measured bytes per removal. At 1,000 removals/s for 30 minutes,
the observed 314 bytes per pair would imply about **539 MiB** of extra memory
for one writer. This extrapolates from a 45-second test, not a measured
30-minute run.

**Before relying on automatic protection:** The
[key deletion test](perf-benchmarks/BENCHMARK_RESULTS.md#does-the-deletion-budget-protect-the-server)
did not establish that the emergency memory safeguard works under sustained
pressure. Watch both the deletion counter and total process memory. Do not
approve a delete-heavy workload on the strength of that counter alone.

### Can local requests stay fast during recovery?

The receiver normally loads a snapshot in small batches so it can serve clients
between batches. A single large value can occupy the server longer than the
intended batch time.

During
[full synchronization](perf-benchmarks/BENCHMARK_RESULTS.md#can-clients-keep-writing-during-a-full-sync),
the slowest unrelated local write took **2.1 ms** with 50,000 small keys and
**81.0 ms** with a 10 MiB string and a 50,000-field hash. The test changed both
key size and type. It doesn't establish a universal safe key size.

A large hash can therefore be economical to update one field at a time and still
be expensive to restore. Test a restart with your largest real objects, not just
an average-sized sample.

### What else should a capacity plan include?

Resource          | How to estimate it                                                                                                                                                      | What to check in a pilot
----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------
Local CPU         | At similar write rates, the peered server used about 1.8 times as much CPU per `SET` as the baseline.                                                                   | Include incoming merges. More shards spread many keys, not a single popular key.
Live key memory   | The design stores 12 bytes of authorship information, but allocation increased by about 16–32 bytes per string in the test.                                             | Ten million 24-byte values would add about 304 MiB before expiry records, history, and recovery space.
Network traffic   | Three directly connected deployments send each local update to two peers. A relay also sends other deployments' writes.                                                         | Measure outgoing bytes per peer, not just the value size. Use the [field update test](perf-benchmarks/BENCHMARK_RESULTS.md#how-much-data-does-one-edit-send) as a starting point.
Disk durability   | Waiting for each write to reach disk increased sequential write latency in the [durability test](perf-benchmarks/BENCHMARK_RESULTS.md#what-does-waiting-for-disk-cost). | Repeat with your storage, concurrency, and durability policy. A local disk flush doesn't confirm a remote copy.
Recovery headroom | A snapshot needs temporary disk space. Writes during snapshot creation can also require extra copies of memory pages.                                                   | Test simultaneous rejoins with normal writes running. Measure memory peaks and time until all peers catch up.

<details>
<summary>Planning numbers for operators: shard layout, traffic, and configured limits</summary>

These are design calculations, not tests of a large cluster. Check the deployed
configuration before using the examples.

-   **Connections.** With two connections per overlapping shard pair, 100
    perfectly aligned shards on each side need 200 connections between deployments.
    If all 100 overlap all 100, that rises to 20,000. With N and M shards, the
    steady-state bound for slot overlap is twice the smaller of N × M and the
    16,384 slots. Migration can temporarily keep old and new paths open. See
    [slot migration](https://github.com/deepakrn/valkey-active-active/issues/22).
-   **Shared history.** With 200 equally active incoming streams sharing 256
    MiB, the average share is only 1.28 MiB. At 2 MiB/s per stream that buys
    about 0.64 seconds. Actual retention depends on traffic and allocation
    policy.
-   **Topology.** Suppose each of five deployments originates 10 MB/s. A direct
    mesh with forwarding disabled sends 40 MB/s per deployment. In a star, the
    hub sends its own 40 MB/s plus 120 MB/s forwarding the other four
    deployments' changes to three more peers each. A chain saves connections
    but adds delay and makes intermediate deployments critical. See
    [topology choices](https://github.com/deepakrn/valkey-active-active/issues/27).
-   **Recovery.** The design budgets 4 GiB of aggregate snapshot staging space
    and two simultaneous snapshot senders per source by default. Two incoming
    snapshots of 2.1 GiB each exceed that staging budget together. Stagger
    transfers and count the writes that accumulate while each receiver waits.
-   **Durability queue.** At 100 MB/s of encoded updates, a 64 MiB queue fills
    in about 0.67 seconds if nothing drains. This is a buffer calculation, not a
    measured write capacity.
-   **Cleanup.** At 10,000 retained deletes/s and 56 tracked bytes per deletion,
    256 MiB of tracked history would take about eight minutes to fill. That
    ignores cleanup and additional process memory. Repeated failovers can also
    exhaust the design's 4,096 retired-writer entries if reclamation stalls.
    Monitor both counts.

</details>

## How to run a pilot

Pick a user action and write down the promise before running a benchmark. For
example: “A shopper can save a cart locally during a deployment or regional outage.
Under normal load, 99% of additions appear in the other deployment within
150 ms. Checkout
always revalidates stock.”

Use these six checks to decide whether to proceed:

1.  **Exercise conflicting actions.** Add different items in two deployments, remove
    and re-add the same item, and retry an increment after a timeout. Compare
    the final cart with the user's intent, not just with the other replica.
2.  **Measure local replies and remote visibility separately.** Repeat with
    normal traffic, a peak burst, and the worst observed delay and loss. Check
    the slowest one percent of requests as well as the median.
3.  **Find the sustainable write rate.** Raise the offered load in steps. Hold
    each step long enough to see whether lag stabilizes. Stop when lag keeps
    growing, requests exceed the latency budget, or writes fail. Check that the
    load generator can drive the server harder.
4.  **Disconnect a deployment.** Keep deleting keys and removing members. Check
    whether memory fits for the full outage and returns toward baseline after
    recovery. Repeat with many keys expiring together.
5.  **Reconnect under load.** Force both replay and full synchronization. Check
    the time to catch up, the slowest local requests, and peak disk and memory
    usage. Include a shard move if you plan to rescale.
6.  **Route users to a surviving deployment.** Check what happens to a recent write
    that never arrived. Decide whether the application can retry, reconstruct
    the state, or must stop the action.

Proceed only if the application accepts the merged result **and** the busiest
shard meets all the targets during failure and recovery. A passing average with
steadily growing replication lag is a failed pilot.

## How to position the feature

**Lead with independent local updates.** For teams running applications in
multiple regions, the value is that a user can update nearby state without
waiting for a distant writer. The cost is a period when deployments disagree.
Demonstrate two simultaneous edits and show exactly what survives.

Audience           | Show this                                                                     | Don't promise this
------------------ | ----------------------------------------------------------------------------- | ------------------
Retail             | Two devices add products while the deployments cannot communicate.                | Guaranteed inventory or payment approval.
Software platforms | Two deployments update different profile fields, or count requests independently. | Immediate access revocation or a strict global rate limit.
Gaming and media   | Player preferences and engagement counts remain writable locally.             | One globally ordered feed, ranking, or currency ledger.
Financial services | A surviving deployment can display a recent, advisory account view.               | The displayed value authorizes a withdrawal.

For an open-source evaluation, demonstrate the merge rules with familiar
commands and publish the test conditions. For a managed service, also show
traffic routing, lag alerts, recovery time, and the memory budget for an outage.
Don't sell a simulated network result as a production service guarantee.

When comparing multi-region offerings, run the same conflicting edits, outage,
and recovery tests on each. Ask which value a user sees during the outage and
after the deployments reconnect. Two products can support the same command name and
give different answers.

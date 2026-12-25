# Draft A: Basic LWW Sorted Set POC (Frozen Core ABI v4)

> **Status:** Standalone **Proof of Concept (POC)** on private branch `poc/zset-lww-basic`, rooted at frozen core commit `cf6741c097edb680943f90d5e77386fa05e649f8`. **Not part of the Active-Active MVP** and **not merged into PR #1**. Zero files under `src/` were modified.

## Purpose

This POC tests whether a brand-new collection type — a basic Sorted Set with absolute score assignment — can be added cleanly inside `modules/valkey_aa_crdt/` against the frozen ABI v4 core without adding any collection-specific logic, wire header changes, or hooks to `src/`.

## Registration & Boundary Fit

- **`crdt_type_id`:** `4` (`CRDT_TYPE_ZSET`)
- **Module data type:** `aa_lzset1` (encoding version `0`)
- **`type_name`:** `"zset"`
- **`capabilities`:** `VALKEYMODULE_AACRDT_CAP_NONE` (no compaction archives, no destructive-rejoin requirement)
- **`classify_delta`:** `NULL` (all non-empty payloads classify as ordinary mutations under ABI v4)
- **Local HA / AOF rewrite:** Reuses `AACRDT.REPLAY` inside `valkey_aa_crdt.so`
- **Core edits (`src/`):** **0 files, 0 bytes**

## Supported Subset

| Command | Supported Syntax | Behavior |
| :--- | :--- | :--- |
| `ZADD` | `ZADD key score member [score member ...]` | Basic absolute finite scores only; duplicate members in one call collapse to last score and return distinct newly added count. Emits delta even when local score is unchanged so concurrent removals cannot silently erase a later write. |
| `ZREM` | `ZREM key member [member ...]` | Removes live members, writes per-member tombstones, returns removed count. |
| `ZSCORE` | `ZSCORE key member` | Returns member score (or `nil` if absent/deleted). |
| `ZRANGE` | `ZRANGE key start stop [WITHSCORES]` | Supports negative indices, clamping, and `start > stop`; returns flat `[member, score, ...]` with `WITHSCORES` in RESP2. |
| `ZCARD` | `ZCARD key` | Returns live member count. |

## Conflict & Ordering Rules

- **Per-member state:** Each member stores `(score, hlc, deployment_id, is_deleted)`.
- **Whole-key reset watermark:** `(reset_hlc, reset_deployment)` advances on `DEL` / key replacement / tombstone callback; writes with `(hlc, deployment_id) <= (reset_hlc, reset_deployment)` are dropped so stale writes cannot revive a deleted key.
- **Per-member LWW merge:** Higher `(hlc, deployment_id)` wins. At an exact equal `(hlc, deployment_id)`, a removal tombstone beats a live write; identical live writes break ties deterministically by higher score.
- **Score normalization & ordering:** `-0.0` is normalized to `+0.0`. `NaN`, `±inf`, hex floats, and whitespace-padded strings are rejected. Local ordering is rebuilt lazily as `(score ascending, member bytes lexicographically ascending)`.
- **Atomic delta validation & OOM rollback:** `aaZSetMergeDelta()` validates the entire delta (version, entry count bounded to `remaining_bytes / 12`, opcodes, non-zero timestamp/deployment, finite scores, exact end-of-buffer) before applying into a staging clone and swapping on success. `aaZSetMergeObject()`, `aaZSetLocalAdd()`, and `aaZSetLocalRem()` likewise stage mutations so OOM leaves existing state untouched and never emits corrupt empty deltas or stores a `NULL` module value pointer. `aaZSetDecodeState()` also rejects `reset_hlc == 0 && reset_deployment != 0` and zombie entries with `hlc <= reset_hlc`.
- **Tombstone GC:** Per-member tombstones are reclaimed strictly when `query_deployment(ctx, deployment_id) > tombstone_hlc`.

## Rejected Unsupported Commands & Options (Fail-Closed)

Unsupported `ZADD` modifiers (`NX`, `XX`, `GT`, `LT`, `CH`, `INCR`), unsupported `ZRANGE` options (`BYSCORE`, `BYLEX`, `REV`, `LIMIT`), `ZINCRBY` (reserved for Draft B), and destructive/multi-key/blocking sorted-set writes (`ZPOPMIN`, `ZPOPMAX`, `BZPOPMIN`, `BZPOPMAX`, `ZREMRANGEBYRANK`, `ZREMRANGEBYSCORE`, `ZREMRANGEBYLEX`, `ZRANGESTORE`, `ZUNIONSTORE`, `ZINTERSTORE`, `ZDIFFSTORE`, `ZMPOP`, `BZMPOP`) are registered in `zset_writes[]` and explicitly rejected via `AA_INTERCEPT_HANDLED_NO_SYNC`. None can fall through `AA_INTERCEPT_PASSTHROUGH` or `aa-lww-fallback-on-collections yes` to create a native sorted set.

## Known Limitations (POC)

- **No additive `ZINCRBY`:** Concurrent score increments are intentionally excluded from Draft A (addressed separately in Draft B stacked on top of Draft A).
- **No exclusive pops, blocking waits, or multi-key store operations:** `ZPOP*`, `BZPOP*`, `Z*STORE`, and `ZMPOP` cannot preserve single-winner or cross-key atomic semantics without coordination.
- **No `ZRANGE` score/lex/reverse/limit options or rank commands (`ZRANK`, `ZREVRANK`, `ZCOUNT`, `ZSCAN`, etc.):** Read commands not registered return `WRONGTYPE` on `aa_lzset1` keys.
- **Empty key retention vs. native Valkey:** Removing the last member via `ZREM` leaves `EXISTS == 1, TYPE == "zset", ZCARD == 0` while pending tombstones wait for GC, and `zsetGcCB()` does not delete the empty `aa_lzset1` key even after the final tombstone is purged (until `DEL`).
- **Non-finite scores vs. native Valkey:** Native Valkey accepts `ZADD inf`/`-inf`; Draft A rejects non-finite scores (`NaN`, `±inf`) and hex floats.
- **`TYPE` reports `"zset"`** via ABI v4 `type_name = "zset"` (while the underlying module encoding name stored in RDB is `aa_lzset1`).
- **Single-module `AACRDT.REPLAY`:** Draft A lives inside `valkey_aa_crdt.so` rather than a separate `.so` because `AACRDT.REPLAY` currently dispatches inside `valkey_aa_crdt.c`.
- **Unsupported/old-module peers:** An ABI v4 peer loaded without `crdt_type_id = 4` fails closed (`-ERR`) and holds its peer offset without crashing. By contrast, an older ABI v3 peer (from pre-M2 `84a2c4a79` + v3 `.so`) receiving `id=4` replies `+OK` while silently dropping the frame (`EXISTS == 0`, offset `0:0`) due to pre-M2 `C1` behavior.
- **Index rebuild & batch dedup cost:** `aaZSetRange()` rebuilds and sorts a derived live-entry pointer array via `qsort` whenever dirty (`O(N log N)` on write-then-read), and `aaZSetLocalAdd()`/`aaZSetLocalRem()` deduplicate batch members with `O(N^2)` scans. Both are acceptable for a small POC and not tuned for large leaderboards or huge single-command batches.
- **Pending tombstone memory:** Deleted members retain tombstones until every peer's stable watermark advances past the tombstone timestamp.
- **Public symbol namespace:** All public functions in `crdt_zset.{h,c}` use the `aaZSet` prefix so none collide with Valkey core symbols (such as `zsetScore` in `src/t_zset.c`).
- **Versioned state/delta codecs (`v1`):** Designed so Draft B can extend deltas/state without breaking `v1` decode.

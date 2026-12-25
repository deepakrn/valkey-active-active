# Draft B: Additive `ZINCRBY` & Retired-Writer Compaction Sorted Set POC (Frozen Core ABI v4)

> **Status:** Standalone **Proof of Concept (POC)** on private branch `poc/zset-additive-zincrby`, stacked on Draft A (`poc/zset-lww-basic`, `fb97f9f618d7ca1c24f9122fe8cdfbaeb0601dda`) over frozen core commit `cf6741c097edb680943f90d5e77386fa05e649f8`. **Not part of the Active-Active MVP** and **not merged into PR #1**. Zero files under `src/` were modified relative to either Draft A or the frozen core.

## Purpose

This POC extends the Draft A Sorted Set prototype with concurrent additive `ZINCRBY` and retired-writer slot compaction — reusing the existing `aaPNCounter` fixed-point engine per member inside `modules/valkey_aa_crdt/` without adding any Sorted Set logic, wire header changes, or hooks to `src/`.

## Registration & Boundary Fit

- **`crdt_type_id`:** `4` (`CRDT_TYPE_ZSET`)
- **Module data type:** `aa_lzset1` (encoding version `0`)
- **`type_name`:** `"zset"`
- **`capabilities`:** `VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN` (automatically blocks `merge-post-gc` at startup, `CONFIG SET`, and runtime `MODULE LOAD` via ABI v4)
- **`classify_delta`:** `aaZSetClassifyDelta` (stateless classifier returning `INVALID`, `MUTATION`, or `MAINTENANCE`)
- **Local HA / AOF rewrite:** Reuses `AACRDT.REPLAY` inside `valkey_aa_crdt.so`
- **Core edits (`src/`):** **0 files, 0 bytes** vs. both Draft A (`fb97f9f61`) and frozen core (`cf6741c09`)

## Exact Score Domain (No Full IEEE-754 Parity)

Native Valkey sorted sets store IEEE-754 `double` values (`±1.8×10^308`, binary rounding, scientific formatting). Binary floating-point addition is non-associative, which breaks order-independent CRDT convergence.

This POC restricts scores and increments to **exact base-10 fixed-point** values (`crdt_i128` scaled by `PN_FP_SCALE = 10^18`, `is_float = 1`):

- **Supported range:** `[-10^18, +10^18]` with up to `18` fractional digits for local writes and per-writer accumulators (exact decimal addition; `0.1 + 0.2 == "0.3"`, `0.3 - 0.3 == "0"`). Remotely, `pnEvalRawChecked()` permits concurrent sums across writers up to `INT128_MAX` (`≈ 1.701×10^38` scaled, i.e., `≈ 1.701×10^20` unscaled) so two valid concurrent writes (e.g., `+6×10^17` each) do not stall replication; exceeding `INT128_MAX` rolls back atomically and holds `v_repl2`.
- **Direct parser (`aaZSetParseFixed128`):** Parses decimal and scientific notation directly into a 37-position base-10 accumulator (never delegates to `pnParseFixed128()`).
  - Accepts `"-0"`, `"-0.0"`, `"-0e99"` (normalized to `"0"`), `"1e-18"`, `"0.0000000000000000001e1"`, `"10000000000000000000e-1"`, `"0.00000000000000000000000000000000000000001e41"`.
  - Rejects whitespace, hex floats (`0x1p2`), `NaN`, `±inf`, `|exp10| > 100` (including `"0e999"`), precision past `10^-18` (`"1e-19"`, `"1.5e-18"`), and magnitudes outside `[-10^18, +10^18]` **pre-mutation** with zero rounding or truncation.
- **Formatting:** Reuses `pnCounterFormatValue()` with `char buf[128]` across `ZSCORE`, `ZRANGE WITHSCORES`, and `ZINCRBY` replies. Never emits `"-0"` or scientific notation (so `"1000000000000000000"` differs from native `"1e+18"`, and `0.1 + 0.2` prints `"0.3"` rather than native `"0.29999999999999999"`).
- **Exact equal-score ordering:** Sorts live entries by exact `crdt_i128` score ascending, breaking ties by unsigned `memcmp()` lexicographical order of member bytes.

## Supported Subset

| Command | Supported Syntax | Behavior |
| :--- | :--- | :--- |
| `ZADD` | `ZADD key score member [score member ...]` | Absolute exact decimal assignment; resets pre-base increments. Same-member, same-score `ZADD` still emits a delta. |
| `ZINCRBY` | `ZINCRBY key increment member` | Concurrent additive increment via per-member `aaPNCounter` (`is_float = 1`). Returns bulk-string formatted score. `ZINCRBY z 0 m` inserts missing member with `"0"`. |
| `ZREM` | `ZREM key member [member ...]` | Advances per-member tombstone watermark and resets the member's `aaPNCounter` atomically. |
| `ZSCORE` | `ZSCORE key member` | Formatted exact score or `nil`. |
| `ZRANGE` | `ZRANGE key start stop [WITHSCORES]` | Negative indices, clamping, `start > stop`, flat `[member, score, ...]`. |
| `ZCARD` | `ZCARD key` | Live member count. |

Unsupported `ZADD` modifiers (`NX`, `XX`, `GT`, `LT`, `CH`, `INCR`), `ZRANGE` modifiers (`BYSCORE`, `BYLEX`, `REV`, `LIMIT`), and destructive/multi-key/blocking commands (`ZPOP*`, `BZPOP*`, `ZREMRANGEBY*`, `Z*STORE`, `ZMPOP`, `BZMPOP`) remain rejected fail-closed via `AA_INTERCEPT_HANDLED_NO_SYNC`.

## Conflict, Lifetime & Compaction Rules

- **Per-member state (`aaZSetEntry`):** Stores `(tomb_hlc, tomb_deployment, is_deleted, aaPNCounter *pn, cached_score)`. Whole-key `reset` and per-member `tomb` watermarks keep `(hlc == 0) == (dep == 0)` and enforce `pn->reset == max(key_reset, tomb)` for live entries.
- **Concurrent `+/- ZINCRBY`:** Distinct writer slots `(deployment_id, writer_epoch, replid_tag)` merge commutatively using each operation's own `(op.hlc, op.dep)`. Duplicate and reordered replays are idempotent.
- **Equal `(base_hlc, base_dep)` `ZADD` tie:** Keeps the larger exact `crdt_i128` `base_val` without wiping post-base `slots[]`.
- **`ZREM`/`DEL` + recreate + delayed old-lifetime `ZINCRBY`:** `ZREM@200` and `DEL@200` advance `tomb`/`key_reset` watermarks. A later `ZADD@300 10` preserves `reset = 200, base = 300`, so a delayed `ZINCRBY@100 +5` is dropped and the score remains `10`.
- **`ZINCRBY` overtaking `ZREM`:** `ZSET_V2_OP_PN_DELTA (3)` carries `(member_reset_hlc, member_reset_dep)` matching the inner 44 B delta's reset tuple and `inner[1]` flag byte, allowing an overtaking increment to advance `e->tomb` cleanly without losing the reset.
- **Atomic staging & rollback:** `aaZSetLocalAdd()`, `aaZSetLocalRem()`, `aaZSetLocalIncrBy()`, `aaZSetOnReset()`, `aaZSetMergeDelta()` (mutations), and `aaZSetMergeObject()` clone before mutating so OOM, overflow, or purged-prefix `-1` returns leave existing state untouched.
- **v2-only wire codec (4 opcodes):**
  - `ZSET_V2_OP_SET (1)`: absolute score with `member_reset` and `u128` scaled value.
  - `ZSET_V2_OP_REM (2)`: member removal tombstone.
  - `ZSET_V2_OP_PN_DELTA (3)`: mutation-only 44 B inner float PN delta (`inner[0]` in `{8, 9}`, exact `inner[1]` flag match, outer==inner `(drh, drd)`).
  - `ZSET_V2_OP_PN_ARCHIVE (4)`: maintenance-only single-op wrapper (`op_count == 1`, exact EOF) carrying a 78 B `is_float == 1` `PN_DELTA_OP_ARCHIVE (7)` frame. A dedicated opcode avoids synthesizing fake outer `hlc`/`dep` fields because `ValkeyModuleAAGcHorizon` exposes no `self_deployment` API.
- **Compaction & forward-reset protection:** `zsetMergeImpl()` classifies `MAINTENANCE` frames before creating or replacing keys, never stamps `aaKeyMeta` or modifies expiry, and ignores missing/tombstoned members. Forward resets (`delta_reset_hlc > pn->reset_hlc`) are rejected via snapshot rollback (`modules/valkey_aa_crdt/crdt_pncounter.c:1507-1513`), holding `v_repl` until the causal `DEL` arrives.
- **Tombstone GC:** Reclaims tombstones strictly when `query_deployment(ctx, tomb_deployment) > tomb_hlc`.

## Known Limitations (POC)

- **Not compatible with Draft A v1:** Draft B uses `ZSET_STATE_VERSION = 2` and `ZSET_DELTA_VERSION = 2` and rejects Draft A v1 state/delta bytes fail-closed rather than silently rounding IEEE-754 `double` values.
- **No full IEEE-754 parity / concurrent-sum limits:** Scores outside `[-10^18, +10^18]`, fractional precision past `10^-18`, `|exp10| > 100`, `NaN`, `±inf`, and hex floats are rejected pre-mutation. Remotely, `pnEvalRawChecked()` permits concurrent sums up to `INT128_MAX` (`≈ 1.701×10^38` scaled) so two valid concurrent `+6×10^17` writes do not stall replication; however, two inherited `crdt_pncounter.c` limits apply once a member exceeds `±10^18`:
  1. `pnAddI128Checked()` (`crdt_pncounter.c:78-83`) checks `|next| <= 10^36` (not `|next| < |cur|`), so even `ZINCRBY -1` and `ZINCRBY 0` fail closed until a single large decrement brings the score back inside `[-10^18, +10^18]` or `ZADD`/`ZREM`/`DEL` resets it.
  2. `pnAddArchivedDeltaChecked()` (`crdt_pncounter.c:116-126`) caps `|archived_base| <= 10^18`, so folding retired writers whose sum exceeds `±10^18` latches `mark_fold_incomplete()` and retains the slot/lineage entry fail-closed until reset.
- **Same-writer monotone-slot `ZADD` interaction:** Because each writer holds a monotone `(p_val, n_val)` accumulator, if writer `D1` runs `ZINCRBY@100 +10` and `ZINCRBY@250 +3` *before* observing `D2`'s `ZADD@200 50`, both nodes converge deterministically to `63` (whereas observing `ZADD@200` first produces `53`).
- **Single-writer monotone ceiling:** `p_val` and `n_val` are each bounded by `10^18` scaled (`10^36`). Repeatedly oscillating increments on the same writer (e.g., `+6×10^17`, `-6×10^17`, `+6×10^17`) fail closed pre-mutation with `-ERR increment would overflow`.
- **Zeroed slot retention after `ZADD` overwrite:** Overwriting a member that has `ZINCRBY` slots leaves zeroed `aaPNSlot` entries until retired-writer compaction folds them (inherited from `aaPNCounter`).
- **Empty key retention & `zsetOnTombstoneReset()` core contract:** Removing the last member leaves an empty `aa_lzset1` key (`EXISTS == 1`, `TYPE == "zset"`, `ZCARD == 0`) until `DEL`. Core ignores `on_tombstone_reset`'s return value (`src/module.c:16353`), so staging inside `aaZSetOnReset()` ensures existing state stays intact on `-1`.
- **Complexity & packaging:** `aaZSetClone()` is `O(N)` per mutation/merge, batch dedup is `O(N^2)`, `aaZSetRange()` sorts lazily in `O(N log N)`, and `AACRDT.REPLAY` keeps this POC inside `valkey_aa_crdt.so`.

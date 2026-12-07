//! The reservoir scheduler model (flamejob v2.7.0, Phase 2 — the behavioral
//! core of D1 "reservoir + dispatch-on-free-eligible-slot" and D2 "speculative
//! tail re-slice").
//!
//! This is the one genuinely new pure-logic build of the release. Like
//! [`crate::fairness`], [`crate::preempt`], and [`crate::cloud::plan`], it is
//! **pure, clock-free, and does no IO**: it decides *what keyspace a chunk
//! should cover*, and the caller (the scheduler) persists the decision. CI has
//! no GPU and no Postgres, so every method here is unit-testable in isolation.
//!
//! # The model (per the build plan §1.1)
//!
//! Per job, the remaining keyspace `[0, K)` (K = hashcat `--keyspace` for the
//! attack) is tracked as three **disjoint-by-construction** regions:
//!
//! - **Reservoir** = `[dispatch_hw, K)` — never dispatched to anyone.
//!   `dispatch_hw` (dispatch high-water) is a single monotonically-increasing
//!   job-level cursor.
//! - **In-flight** = the running chunks, each a [`KeyRange`] with a live
//!   `progress_offset` (updated from agent telemetry, the #36 EMA/offset).
//! - **Exhausted** = a [`CoverageSet`] ledger of ranges proven searched (a
//!   chunk completed, or a sub-range reported exhausted).
//!
//! ## Invariants
//!
//! - **I1 (no skip):** `Reservoir ∪ {in-flight ranges} ∪ Exhausted == [0, K)`
//!   at all times — nothing falls out of coverage. Checked by
//!   [`Reservoir::covers_keyspace`]. This is the HARD invariant: a cracking
//!   tool may *duplicate* work (wasted cycles) but must never *skip* it (a
//!   missed hash).
//! - **I2 (carve-ahead only):** every speculative chunk covers only indices
//!   **strictly greater** than its parent chunk's current `progress_offset`;
//!   you never carve behind a live cursor. Checked by
//!   [`Reservoir::carve_ahead_ok`].
//! - **I3 (atomic mutation):** each mutation here (a `draw`, a speculative
//!   carve, a `complete`/`cancel`) maps to **one Postgres transaction at the
//!   call site**, so a crash leaves either the pre-state or the post-state,
//!   never a half-applied one. This module only computes the post-state; the
//!   scheduler wraps the persistence in a txn.
//!
//! # How the scheduler drives this module
//!
//! - **`draw` on the free-eligible-slot event.** `fill_fleet` fires on submit
//!   (fan-out), chunk completion (steady state), and agent enroll/free
//!   (widening + burst). For a free slot, `fairness::select_job` picks the job;
//!   the scheduler then calls [`Reservoir::draw`] once per free eligible slot,
//!   looping on submit to fill every free eligible slot in the first pass
//!   (fan-out at t=0). Each `draw` advances `dispatch_hw` and yields one
//!   [`InFlight`] whose range the caller writes as a `tasks` row — one txn (I3).
//!   Fan-out, local widening, and cloud-burst enrollment all ride this single
//!   draw path; selection stays *through* fairness, never around it.
//!
//! - **`plan_speculative` + `insert_speculative` for the tail re-slice (D2).**
//!   When `select_job` picks a job whose reservoir is empty but which still has
//!   a long-running chunk and an idle eligible agent, hashcat offers no live
//!   `--limit` reduction — the only realization is a fresh dispatch over the
//!   *tail* of the running chunk. [`Reservoir::plan_speculative`] picks the
//!   running non-speculative chunk with the most remaining work and carves a
//!   tail `[M, end)` with `M` strictly ahead of the parent's progress (I2),
//!   respecting the `SHIELD_FRAC` shield. The caller dispatches that tail as an
//!   ordinary `RunnerTask` (`--skip M --limit end-M`, `speculative = true`,
//!   `parent_task_id = parent`) and records it via
//!   [`Reservoir::insert_speculative`] — again one txn (I3). Both agents now
//!   cover `[M, end)`; as either reports a sub-range exhausted the caller folds
//!   it in with [`Reservoir::mark_exhausted`] (idempotent), and when one crosses
//!   the boundary the caller cancels the loser's overlap. This can only ever
//!   duplicate work, never skip it.

// This is the frozen reservoir contract (build plan §1). Its full public surface
// is exercised by the inline property suites below and reserved for the Phase-3
// widen/burst build (e.g. `remaining_chunks` is the job-scoped burst demand
// signal); the Phase-2 IO shell consumes only part of it. Allow the as-yet-
// uncalled-from-non-test members rather than churn the frozen API.
#![allow(dead_code)]

use uuid::Uuid;

/// The repo's task id type. A chunk is a `tasks` row, keyed by `uuid::Uuid`
/// (see `flamejob_core::RunnerTask::task_id` and the `tasks.id` column). Opaque
/// to this module — only equality is used.
pub type ChunkId = Uuid;

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

/// Overflow-safe ceil of `a / b`.
///
/// Returns `0` when `b == 0` (never panics / divides by zero). Equivalent to
/// the manual `(a + b - 1) / b` the build plan mandates (signed `div_ceil` is
/// unstable on the pinned toolchain), but written as `(a - 1) / b + 1` so it
/// does **not** overflow when `a` is near `u64::MAX` — the `a + b - 1` form
/// would. Keyspace sizes (95^7 ≈ 7e13) are well within `u64`, but the burst
/// demand term multiplies them, so overflow-safety is load-bearing.
pub fn ceil_div(a: u64, b: u64) -> u64 {
    if b == 0 || a == 0 {
        return 0;
    }
    (a - 1) / b + 1
}

/// Target-duration chunk sizing: `clamp(rate_per_sec * target_secs, min_len,
/// max_len)`.
///
/// `rate_per_sec` is the #36 observed-rate EMA (or a conservative cold default
/// on an agent's first chunk); `target_secs` is the per-pool target chunk
/// duration (~900–1200 s in the field). `min_len`/`max_len` are the
/// `t_pmin_len`/`t_pmax_len` floor/ceiling that prevent sub-second slivers and
/// multi-hour un-preemptible chunks.
///
/// Uses `saturating_mul` so a huge rate × duration can never wrap, and clamps
/// with `.min().max()` (rather than [`u64::clamp`], which panics on
/// `min > max`) so a misconfigured `min_len > max_len` yields `min_len` instead
/// of a panic. Per the contract we assume `min_len <= max_len` and
/// `max_len > 0`; the defensive form just never panics on empty/zero inputs.
pub fn chunk_len(rate_per_sec: u64, target_secs: u64, min_len: u64, max_len: u64) -> u64 {
    rate_per_sec
        .saturating_mul(target_secs)
        .min(max_len)
        .max(min_len)
}

// ---------------------------------------------------------------------------
// KeyRange
// ---------------------------------------------------------------------------

/// A half-open keyspace range `[start, end)` with the invariant
/// `start <= end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRange {
    pub start: u64,
    pub end: u64,
}

impl KeyRange {
    /// Construct a range, upholding `start <= end` without panicking: an
    /// inverted `end < start` is clamped up to `start` (an empty range at
    /// `start`).
    pub fn new(start: u64, end: u64) -> Self {
        KeyRange {
            start,
            end: end.max(start),
        }
    }

    /// Width of the range. Saturating so an (impossible, given the invariant)
    /// inverted range yields `0` rather than wrapping.
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Whether the range covers no indices (`start >= end`).
    pub fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// Whether `idx` lies in `[start, end)`.
    pub fn contains(&self, idx: u64) -> bool {
        self.start <= idx && idx < self.end
    }

    /// The overlap of two ranges, or `None` if they are disjoint (or either is
    /// empty).
    pub fn intersect(&self, other: &KeyRange) -> Option<KeyRange> {
        let start = self.start.max(other.start);
        let end = self.end.min(other.end);
        if start < end {
            Some(KeyRange { start, end })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// InFlight
// ---------------------------------------------------------------------------

/// One running chunk: a `tasks` row in state `running`.
///
/// Invariant `range.start <= progress_offset <= range.end`. `speculative` and
/// `parent` mirror the `tasks.speculative` / `tasks.parent_task_id` columns
/// (migration 0015): a speculative chunk is a tail carved off `parent` by
/// [`Reservoir::plan_speculative`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlight {
    pub id: ChunkId,
    pub range: KeyRange,
    /// Last durable progress cursor (from agent telemetry). Monotonic
    /// non-decreasing, clamped into `range`.
    pub progress_offset: u64,
    /// `true` for a speculative tail re-slice (bounded overlap with `parent`).
    pub speculative: bool,
    /// The chunk this tail was carved from, for a speculative chunk; `None` for
    /// a reservoir draw.
    pub parent: Option<ChunkId>,
}

// ---------------------------------------------------------------------------
// CoverageSet
// ---------------------------------------------------------------------------

/// A sorted, disjoint, merged set of [`KeyRange`]s — the exhausted-keyspace
/// ledger.
///
/// Internally the ranges are kept sorted by `start` and non-overlapping; any
/// two that touch or overlap are merged into one. `add` is therefore
/// idempotent: adding a range already covered is a no-op. The scheduler UPSERTs
/// each reported sub-range into this ledger keyed on its offset, so a
/// re-reported range (common under speculative overlap) collapses harmlessly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoverageSet {
    /// Sorted by `start`, disjoint, and gap-merged (no two entries touch).
    ranges: Vec<KeyRange>,
}

impl CoverageSet {
    /// An empty ledger.
    pub fn new() -> Self {
        CoverageSet { ranges: Vec::new() }
    }

    /// Read-only view of the merged ranges (sorted, disjoint).
    pub fn ranges(&self) -> &[KeyRange] {
        &self.ranges
    }

    /// Add a range, merging it with any existing ranges it overlaps or touches.
    /// Idempotent: adding an already-covered range leaves the set unchanged.
    pub fn add(&mut self, r: KeyRange) {
        if r.is_empty() {
            return;
        }
        // Gather the merged extent by absorbing every stored range that
        // overlaps or is adjacent to `r` (adjacency: end == start, so touching
        // ranges coalesce and the set stays gap-merged).
        let mut lo = r.start;
        let mut hi = r.end;
        let mut merged: Vec<KeyRange> = Vec::with_capacity(self.ranges.len() + 1);
        let mut inserted = false;
        for existing in self.ranges.drain(..) {
            if existing.end < lo || existing.start > hi {
                // Disjoint and non-adjacent. Keep it, preserving sort order:
                // emit the new merged range first if it sorts before `existing`.
                if existing.start > hi && !inserted {
                    merged.push(KeyRange { start: lo, end: hi });
                    inserted = true;
                }
                merged.push(existing);
            } else {
                // Overlaps or touches — absorb into the growing merged range.
                lo = lo.min(existing.start);
                hi = hi.max(existing.end);
            }
        }
        if !inserted {
            merged.push(KeyRange { start: lo, end: hi });
        }
        self.ranges = merged;
    }

    /// Whether `[r.start, r.end)` is fully covered. An empty query is trivially
    /// covered. Because the set is merged, a covered range is covered by a
    /// single stored entry.
    pub fn contains_range(&self, r: KeyRange) -> bool {
        if r.is_empty() {
            return true;
        }
        self.ranges
            .iter()
            .any(|e| e.start <= r.start && r.end <= e.end)
    }

    /// Total number of covered indices.
    pub fn covered_len(&self) -> u64 {
        self.ranges.iter().fold(0u64, |acc, e| acc + e.len())
    }

    /// The sub-ranges of `query` that are **not** covered, in order. Empty when
    /// `query` is fully covered.
    pub fn gaps_within(&self, query: KeyRange) -> Vec<KeyRange> {
        let mut gaps = Vec::new();
        if query.is_empty() {
            return gaps;
        }
        let mut cursor = query.start;
        for e in &self.ranges {
            if e.end <= cursor {
                continue; // entirely before the remaining query window
            }
            if e.start >= query.end {
                break; // past the query window (ranges are sorted)
            }
            if e.start > cursor {
                gaps.push(KeyRange {
                    start: cursor,
                    end: e.start.min(query.end),
                });
            }
            cursor = cursor.max(e.end);
            if cursor >= query.end {
                break;
            }
        }
        if cursor < query.end {
            gaps.push(KeyRange {
                start: cursor,
                end: query.end,
            });
        }
        gaps
    }

    /// Whether the set covers the whole keyspace `[0, k)`. `k == 0` is trivially
    /// full (an empty keyspace is complete).
    pub fn is_full(&self, k: u64) -> bool {
        self.contains_range(KeyRange { start: 0, end: k })
    }
}

// ---------------------------------------------------------------------------
// Reservoir
// ---------------------------------------------------------------------------

/// A sensible absolute floor on a speculative carve: never carve a zero-width
/// tail even if the caller passes `min_len == 0`. The real floor is the
/// `t_pmin_len` passed as `min_len`; this just guarantees a non-empty chunk.
const SPECULATIVE_MIN_FLOOR: u64 = 1;

/// Per-job scheduler state over the keyspace `[0, keyspace)`.
///
/// Pure and clock-free: every method computes a decision or a post-state; the
/// scheduler persists it (each mutation = one Postgres txn, I3). Never panics
/// on empty/zero inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservoir {
    /// Total keyspace `K` for the attack (`--keyspace`).
    pub keyspace: u64,
    /// Dispatch high-water: `[dispatch_hw, keyspace)` is undispatched. Monotonic
    /// non-decreasing.
    pub dispatch_hw: u64,
    /// Running chunks.
    pub in_flight: Vec<InFlight>,
    /// Ledger of keyspace proven searched.
    pub exhausted: CoverageSet,
}

impl Reservoir {
    /// A fresh reservoir over `[0, keyspace)`: nothing dispatched, nothing in
    /// flight, nothing exhausted.
    pub fn new(keyspace: u64) -> Self {
        Reservoir {
            keyspace,
            dispatch_hw: 0,
            in_flight: Vec::new(),
            exhausted: CoverageSet::new(),
        }
    }

    /// Undispatched keyspace width: `keyspace - dispatch_hw` (saturating, so a
    /// drawn-dry reservoir reads `0` rather than wrapping).
    pub fn reservoir_len(&self) -> u64 {
        self.keyspace.saturating_sub(self.dispatch_hw)
    }

    /// Whether any undispatched keyspace remains.
    pub fn has_reservoir(&self) -> bool {
        self.reservoir_len() > 0
    }

    /// How many chunks of width `chunk_len` the remaining reservoir would take —
    /// the job-scoped widen/burst demand signal (`ceil(remaining / chunk_len)`,
    /// clamped to `max_instances` by the caller). `chunk_len == 0` yields `0`
    /// via [`ceil_div`].
    pub fn remaining_chunks(&self, chunk_len: u64) -> u64 {
        ceil_div(self.reservoir_len(), chunk_len)
    }

    /// Draw one target-duration-sized chunk from the head of the reservoir.
    ///
    /// Called from `fill_fleet` once per free eligible slot (looped on submit
    /// for fan-out at t=0). Returns `None` when the reservoir is empty.
    /// Otherwise the chunk width is `min(chunk_len(...), reservoir_len)` (never
    /// over-draw the tail), its range is `[dispatch_hw, dispatch_hw + len)`,
    /// `dispatch_hw` advances by `len` (monotonic — the reservoir path never
    /// overlaps), and the resulting non-speculative [`InFlight`] is recorded and
    /// returned for the caller to persist as a `tasks` row (one txn, I3).
    pub fn draw(
        &mut self,
        id: ChunkId,
        rate_per_sec: u64,
        target_secs: u64,
        min_len: u64,
        max_len: u64,
    ) -> Option<InFlight> {
        let avail = self.reservoir_len();
        if avail == 0 {
            return None;
        }
        let len = chunk_len(rate_per_sec, target_secs, min_len, max_len).min(avail);
        let start = self.dispatch_hw;
        let range = KeyRange::new(start, start + len);
        // Monotonic advance of the single job-level cursor.
        self.dispatch_hw = start + len;
        let chunk = InFlight {
            id,
            range,
            progress_offset: start,
            speculative: false,
            parent: None,
        };
        self.in_flight.push(chunk);
        Some(chunk)
    }

    /// Record a durable progress report for a running chunk.
    ///
    /// Monotonic non-decreasing and clamped into the chunk's range: a stale or
    /// out-of-range telemetry value can neither rewind the cursor nor push it
    /// past the chunk. Unknown `id` is ignored.
    pub fn update_progress(&mut self, id: ChunkId, progress_offset: u64) {
        if let Some(c) = self.in_flight.iter_mut().find(|c| c.id == id) {
            let clamped = progress_offset.clamp(c.range.start, c.range.end);
            c.progress_offset = c.progress_offset.max(clamped);
        }
    }

    /// Fold a proven-searched range into the exhausted ledger. Idempotent
    /// (merging) — re-reporting a covered range is a no-op. This is the UPSERT
    /// target for the bounded speculative overlap: both the parent and its tail
    /// re-slice report into the same ledger and collapse.
    pub fn mark_exhausted(&mut self, r: KeyRange) {
        self.exhausted.add(r);
    }

    /// Retire a chunk that finished its whole range: mark `[start, end)`
    /// exhausted, then remove it from the in-flight set. Unknown `id` is a
    /// no-op. (One txn at the call site: ledger UPSERT + task row delete.)
    pub fn complete(&mut self, id: ChunkId) {
        if let Some(pos) = self.in_flight.iter().position(|c| c.id == id) {
            let range = self.in_flight[pos].range;
            self.exhausted.add(range);
            self.in_flight.remove(pos);
        }
    }

    /// Retire a chunk that was cancelled mid-run (the losing side of a
    /// speculative overlap, or an evicted agent): mark only the proven-searched
    /// head `[start, progress_offset)` exhausted — **not** the unsearched tail,
    /// which stays uncovered and will be re-dispatched (preserving I1) — then
    /// remove it. Unknown `id` is a no-op. (One txn at the call site.)
    pub fn cancel(&mut self, id: ChunkId) {
        if let Some(pos) = self.in_flight.iter().position(|c| c.id == id) {
            let c = self.in_flight[pos];
            self.exhausted
                .add(KeyRange::new(c.range.start, c.progress_offset));
            self.in_flight.remove(pos);
        }
    }

    /// Plan a speculative tail re-slice (D2) for an idle eligible agent.
    ///
    /// Only valid when the reservoir is empty (`!has_reservoir()`) — otherwise a
    /// plain [`draw`](Self::draw) is strictly better (zero overlap) and this
    /// returns `None`. Otherwise it:
    ///
    /// 1. picks the running **non-speculative** chunk with the greatest
    ///    remaining work `range.end - progress_offset` (don't re-slice a
    ///    re-slice);
    /// 2. bails (`None`) if the job is past `shield_frac` searched — a new agent
    ///    then costs more than it saves (the #48 `SHIELD_FRAC` shield);
    /// 3. carves `len = min(chunk_len(...), remaining - 1)` so the carve point
    ///    `M = end - len` is **strictly greater** than the parent's current
    ///    `progress_offset` (invariant I2 — never carve behind a live cursor);
    /// 4. bails (`None`) if there is no room — the parent's remaining is too
    ///    small to leave a non-empty tail at or above the `min_len` floor.
    ///
    /// Returns the speculative [`InFlight`] `[M, end)` (not yet inserted — the
    /// caller dispatches `--skip M --limit end-M` and then calls
    /// [`insert_speculative`](Self::insert_speculative), one txn, I3). The
    /// progress-proxy for the shield is the exhausted fraction
    /// ([`searched_fraction`](Self::searched_fraction)).
    pub fn plan_speculative(
        &self,
        new_id: ChunkId,
        rate_per_sec: u64,
        target_secs: u64,
        min_len: u64,
        max_len: u64,
        shield_frac: f64,
    ) -> Option<InFlight> {
        // Reservoir draw dominates: never re-slice while undispatched keyspace
        // remains.
        if self.has_reservoir() {
            return None;
        }
        // The shield: too close to done, a fresh agent isn't worth it.
        if self.searched_fraction() >= shield_frac {
            return None;
        }
        // Pick the non-speculative parent with the most remaining work.
        let parent = self
            .in_flight
            .iter()
            .filter(|c| !c.speculative)
            .max_by_key(|c| c.range.end.saturating_sub(c.progress_offset))?;

        let remaining = parent.range.end.saturating_sub(parent.progress_offset);
        // Need at least 2 indices of remaining to leave a non-empty tail that
        // still begins strictly ahead of the live cursor.
        if remaining < 2 {
            return None;
        }
        // Carve ahead-only (I2): len <= remaining - 1 forces
        // M = end - len >= progress_offset + 1 > progress_offset.
        let desired = chunk_len(rate_per_sec, target_secs, min_len, max_len);
        let len = desired.min(remaining - 1);
        // Floor: never carve a sliver below t_pmin (min_len), nor an empty tail.
        if len < min_len || len < SPECULATIVE_MIN_FLOOR {
            return None;
        }
        let m = parent.range.end - len; // safe: len <= remaining-1 <= end
        Some(InFlight {
            id: new_id,
            range: KeyRange::new(m, parent.range.end),
            progress_offset: m,
            speculative: true,
            parent: Some(parent.id),
        })
    }

    /// Record a planned speculative chunk as in-flight (after the caller has
    /// dispatched it). Separate from [`plan_speculative`](Self::plan_speculative)
    /// so the plan can be inspected/audited before it is committed.
    pub fn insert_speculative(&mut self, spec: InFlight) {
        self.in_flight.push(spec);
    }

    /// Whether the whole keyspace has been searched: `Exhausted == [0, K)`.
    pub fn is_complete(&self) -> bool {
        self.exhausted.is_full(self.keyspace)
    }

    /// Fraction of the keyspace proven searched: `covered_len / keyspace`.
    /// Guards `keyspace == 0`: an empty keyspace is complete (`1.0`), otherwise
    /// `0.0`.
    pub fn searched_fraction(&self) -> f64 {
        if self.keyspace == 0 {
            return if self.is_complete() { 1.0 } else { 0.0 };
        }
        self.exhausted.covered_len() as f64 / self.keyspace as f64
    }

    /// **Invariant I1 (no skip).** Whether
    /// `union(reservoir [dispatch_hw, K), all in-flight ranges, Exhausted)`
    /// equals `[0, K)` with no gap. The hard correctness property: a cracking
    /// tool must never skip a hash.
    pub fn covers_keyspace(&self) -> bool {
        let mut cov = self.exhausted.clone();
        cov.add(KeyRange::new(self.dispatch_hw, self.keyspace));
        for c in &self.in_flight {
            cov.add(c.range);
        }
        cov.is_full(self.keyspace)
    }

    /// **Invariant I2 (carve-ahead only).** Whether every speculative chunk
    /// begins strictly ahead of its (still-live) parent's `progress_offset`. A
    /// speculative chunk whose parent has already retired has nothing to carve
    /// ahead of and is trivially ok.
    pub fn carve_ahead_ok(&self) -> bool {
        for spec in self.in_flight.iter().filter(|c| c.speculative) {
            if let Some(pid) = spec.parent {
                if let Some(parent) = self.in_flight.iter().find(|c| c.id == pid) {
                    if spec.range.start <= parent.progress_offset {
                        return false;
                    }
                }
            }
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Tests (focused per-function unit tests; the big property/coverage suite is
// owned by a separate agent).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> ChunkId {
        Uuid::new_v4()
    }

    // --- ceil_div ---------------------------------------------------------

    #[test]
    fn ceil_div_basics_and_zero() {
        assert_eq!(ceil_div(0, 5), 0);
        assert_eq!(ceil_div(1, 5), 1);
        assert_eq!(ceil_div(5, 5), 1);
        assert_eq!(ceil_div(6, 5), 2);
        assert_eq!(ceil_div(10, 5), 2);
        assert_eq!(ceil_div(11, 5), 3);
        // b == 0 never panics.
        assert_eq!(ceil_div(10, 0), 0);
        assert_eq!(ceil_div(0, 0), 0);
    }

    #[test]
    fn ceil_div_no_overflow_near_max() {
        // The (a + b - 1) form would wrap here; the (a - 1)/b + 1 form must not.
        assert_eq!(ceil_div(u64::MAX, 1), u64::MAX);
        assert_eq!(ceil_div(u64::MAX, 2), (u64::MAX / 2) + 1);
        assert_eq!(ceil_div(u64::MAX - 1, u64::MAX), 1);
    }

    // --- chunk_len --------------------------------------------------------

    #[test]
    fn chunk_len_clamps_to_floor_and_ceiling() {
        // rate*secs = 1000, inside [100, 5000] → 1000.
        assert_eq!(chunk_len(100, 10, 100, 5000), 1000);
        // Below the floor → min_len.
        assert_eq!(chunk_len(1, 10, 100, 5000), 100);
        // Above the ceiling → max_len.
        assert_eq!(chunk_len(1_000_000, 10, 100, 5000), 5000);
    }

    #[test]
    fn chunk_len_saturates_and_never_panics() {
        // rate * secs would overflow u64 → saturates to u64::MAX, then clamps
        // down to max_len.
        assert_eq!(chunk_len(u64::MAX, u64::MAX, 1, 10_000), 10_000);
        // Zero rate → floor, no panic.
        assert_eq!(chunk_len(0, 900, 64, 1 << 20), 64);
    }

    // --- KeyRange ---------------------------------------------------------

    #[test]
    fn keyrange_len_empty_contains() {
        let r = KeyRange::new(10, 30);
        assert_eq!(r.len(), 20);
        assert!(!r.is_empty());
        assert!(r.contains(10));
        assert!(r.contains(29));
        assert!(!r.contains(30));
        assert!(!r.contains(9));
        let e = KeyRange::new(5, 5);
        assert!(e.is_empty());
        assert_eq!(e.len(), 0);
        // Inverted input is clamped to an empty range, never a wrapping len.
        let inv = KeyRange::new(30, 10);
        assert!(inv.is_empty());
        assert_eq!(inv.len(), 0);
    }

    #[test]
    fn keyrange_intersect() {
        let a = KeyRange::new(0, 100);
        let b = KeyRange::new(50, 150);
        assert_eq!(a.intersect(&b), Some(KeyRange::new(50, 100)));
        // Disjoint.
        assert_eq!(a.intersect(&KeyRange::new(100, 200)), None);
        // Touching at a point → half-open, so no overlap.
        assert_eq!(a.intersect(&KeyRange::new(100, 101)), None);
    }

    // --- CoverageSet ------------------------------------------------------

    #[test]
    fn coverage_add_merges_and_is_idempotent() {
        let mut c = CoverageSet::new();
        c.add(KeyRange::new(0, 10));
        c.add(KeyRange::new(20, 30));
        assert_eq!(c.covered_len(), 20);
        assert_eq!(c.ranges().len(), 2);
        // Bridge the gap → the two merge into one.
        c.add(KeyRange::new(10, 20));
        assert_eq!(c.ranges().len(), 1);
        assert_eq!(c.ranges()[0], KeyRange::new(0, 30));
        assert_eq!(c.covered_len(), 30);
        // Re-adding a covered range is a no-op (idempotent).
        c.add(KeyRange::new(5, 25));
        assert_eq!(c.ranges().len(), 1);
        assert_eq!(c.covered_len(), 30);
        // Empty add is a no-op.
        c.add(KeyRange::new(40, 40));
        assert_eq!(c.ranges().len(), 1);
    }

    #[test]
    fn coverage_add_absorbs_multiple_overlapping() {
        let mut c = CoverageSet::new();
        c.add(KeyRange::new(0, 10));
        c.add(KeyRange::new(20, 30));
        c.add(KeyRange::new(40, 50));
        // A range spanning all three coalesces them into one.
        c.add(KeyRange::new(5, 45));
        assert_eq!(c.ranges().len(), 1);
        assert_eq!(c.ranges()[0], KeyRange::new(0, 50));
    }

    #[test]
    fn coverage_contains_range_and_gaps() {
        let mut c = CoverageSet::new();
        c.add(KeyRange::new(0, 10));
        c.add(KeyRange::new(20, 30));
        assert!(c.contains_range(KeyRange::new(0, 10)));
        assert!(c.contains_range(KeyRange::new(2, 8)));
        assert!(!c.contains_range(KeyRange::new(0, 11)));
        // A range spanning the gap is not fully covered.
        assert!(!c.contains_range(KeyRange::new(5, 25)));
        // Empty range is trivially contained.
        assert!(c.contains_range(KeyRange::new(7, 7)));
        // Gaps within [0, 30) → just the hole [10, 20).
        assert_eq!(
            c.gaps_within(KeyRange::new(0, 30)),
            vec![KeyRange::new(10, 20)]
        );
        // Gaps within a window that overhangs both ends.
        assert_eq!(
            c.gaps_within(KeyRange::new(0, 40)),
            vec![KeyRange::new(10, 20), KeyRange::new(30, 40)]
        );
    }

    #[test]
    fn coverage_is_full() {
        let mut c = CoverageSet::new();
        assert!(c.is_full(0)); // empty keyspace trivially full
        assert!(!c.is_full(10));
        c.add(KeyRange::new(0, 10));
        assert!(c.is_full(10));
        assert!(!c.is_full(11));
    }

    // --- Reservoir::draw --------------------------------------------------

    #[test]
    fn draw_advances_hw_and_records_chunk() {
        let mut r = Reservoir::new(1000);
        assert_eq!(r.reservoir_len(), 1000);
        assert!(r.has_reservoir());
        let a = id();
        // rate 10 * 20s = 200, within [50, 500] → 200.
        let c = r.draw(a, 10, 20, 50, 500).expect("draw");
        assert_eq!(c.range, KeyRange::new(0, 200));
        assert_eq!(c.progress_offset, 0);
        assert!(!c.speculative);
        assert_eq!(c.parent, None);
        assert_eq!(r.dispatch_hw, 200);
        assert_eq!(r.reservoir_len(), 800);
        assert_eq!(r.in_flight.len(), 1);
        // Second draw starts exactly where the first left off (no overlap).
        let c2 = r.draw(id(), 10, 20, 50, 500).expect("draw");
        assert_eq!(c2.range, KeyRange::new(200, 400));
        assert_eq!(r.dispatch_hw, 400);
    }

    #[test]
    fn draw_clamps_last_chunk_to_reservoir_len() {
        let mut r = Reservoir::new(150);
        // chunk_len would be 1000, but only 150 remains → draw exactly 150.
        let c = r.draw(id(), 100, 10, 1, 100_000).expect("draw");
        assert_eq!(c.range, KeyRange::new(0, 150));
        assert_eq!(r.dispatch_hw, 150);
        assert!(!r.has_reservoir());
        // Empty reservoir → None.
        assert!(r.draw(id(), 100, 10, 1, 100_000).is_none());
    }

    #[test]
    fn draw_on_empty_keyspace_is_none() {
        let mut r = Reservoir::new(0);
        assert!(!r.has_reservoir());
        assert!(r.draw(id(), 10, 10, 1, 10).is_none());
    }

    // --- update_progress --------------------------------------------------

    #[test]
    fn update_progress_is_monotonic_and_clamped() {
        let mut r = Reservoir::new(1000);
        let a = id();
        r.draw(a, 10, 20, 200, 200).unwrap(); // range [0,200)
        r.update_progress(a, 50);
        assert_eq!(r.in_flight[0].progress_offset, 50);
        // Stale/lower report is ignored (monotonic).
        r.update_progress(a, 30);
        assert_eq!(r.in_flight[0].progress_offset, 50);
        // Beyond-range report is clamped to range.end.
        r.update_progress(a, 9999);
        assert_eq!(r.in_flight[0].progress_offset, 200);
        // Unknown id is a no-op.
        r.update_progress(id(), 10);
        assert_eq!(r.in_flight[0].progress_offset, 200);
    }

    // --- mark_exhausted / complete / cancel -------------------------------

    #[test]
    fn mark_exhausted_is_idempotent_and_merges() {
        let mut r = Reservoir::new(1000);
        r.mark_exhausted(KeyRange::new(0, 100));
        r.mark_exhausted(KeyRange::new(100, 200));
        r.mark_exhausted(KeyRange::new(50, 150)); // overlaps both
        assert_eq!(r.exhausted.ranges().len(), 1);
        assert_eq!(r.exhausted.covered_len(), 200);
        // Re-adding covered range changes nothing.
        r.mark_exhausted(KeyRange::new(0, 200));
        assert_eq!(r.exhausted.covered_len(), 200);
    }

    #[test]
    fn complete_exhausts_whole_range_and_removes() {
        let mut r = Reservoir::new(1000);
        let a = id();
        r.draw(a, 10, 20, 300, 300).unwrap(); // [0,300)
        r.update_progress(a, 120);
        r.complete(a);
        // Whole range is exhausted even though progress was only 120.
        assert_eq!(r.exhausted.covered_len(), 300);
        assert!(r.exhausted.contains_range(KeyRange::new(0, 300)));
        assert!(r.in_flight.is_empty());
    }

    #[test]
    fn cancel_exhausts_only_searched_head() {
        let mut r = Reservoir::new(1000);
        let a = id();
        r.draw(a, 10, 20, 300, 300).unwrap(); // [0,300)
        r.update_progress(a, 120);
        r.cancel(a);
        // Only [0,120) is proven searched; the tail stays uncovered for re-dispatch.
        assert_eq!(r.exhausted.covered_len(), 120);
        assert!(r.exhausted.contains_range(KeyRange::new(0, 120)));
        assert!(!r.exhausted.contains_range(KeyRange::new(0, 121)));
        assert!(r.in_flight.is_empty());
    }

    // --- plan_speculative -------------------------------------------------

    #[test]
    fn plan_speculative_none_when_reservoir_nonempty() {
        let mut r = Reservoir::new(10_000);
        let a = id();
        r.draw(a, 10, 20, 200, 200).unwrap(); // reservoir still has plenty
        assert!(r.has_reservoir());
        assert!(r.plan_speculative(id(), 10, 20, 50, 500, 0.90).is_none());
    }

    #[test]
    fn plan_speculative_carves_ahead_of_parent() {
        // Keyspace fully dispatched into one big running chunk.
        let mut r = Reservoir::new(1000);
        let parent = id();
        r.draw(parent, 1000, 1, 1000, 1000).unwrap(); // one chunk [0,1000)
        assert!(!r.has_reservoir());
        r.update_progress(parent, 100); // live cursor at 100, remaining 900
                                        // idle agent rate carves ~200 off the tail.
        let spec = r
            .plan_speculative(id(), 10, 20, 50, 500, 0.90)
            .expect("spec");
        assert!(spec.speculative);
        assert_eq!(spec.parent, Some(parent));
        // len = min(200, remaining-1=899) = 200 → M = 1000-200 = 800.
        assert_eq!(spec.range, KeyRange::new(800, 1000));
        assert_eq!(spec.progress_offset, 800);
        // Strictly ahead of the parent's progress_offset (I2).
        assert!(spec.range.start > 100);
        // Inserting it and checking I2 holds.
        r.insert_speculative(spec);
        assert!(r.carve_ahead_ok());
    }

    #[test]
    fn plan_speculative_respects_shield() {
        let mut r = Reservoir::new(1000);
        let parent = id();
        r.draw(parent, 1000, 1, 1000, 1000).unwrap(); // [0,1000)
        r.update_progress(parent, 50);
        // 950 of 1000 already exhausted → searched_fraction 0.95 >= shield 0.90.
        r.mark_exhausted(KeyRange::new(0, 950));
        assert!(r.searched_fraction() >= 0.90);
        assert!(r.plan_speculative(id(), 10, 20, 50, 500, 0.90).is_none());
    }

    #[test]
    fn plan_speculative_none_when_no_room() {
        let mut r = Reservoir::new(1000);
        let parent = id();
        r.draw(parent, 1000, 1, 1000, 1000).unwrap(); // [0,1000)
                                                      // Cursor near the end: remaining = 40, below the min_len floor of 50.
        r.update_progress(parent, 960);
        assert!(r.plan_speculative(id(), 10, 20, 50, 500, 0.90).is_none());
    }

    #[test]
    fn plan_speculative_ignores_speculative_parents() {
        // Only a speculative chunk is in flight → no non-speculative parent to
        // re-slice.
        let mut r = Reservoir::new(1000);
        r.dispatch_hw = 1000; // reservoir dry
        r.insert_speculative(InFlight {
            id: id(),
            range: KeyRange::new(500, 1000),
            progress_offset: 500,
            speculative: true,
            parent: Some(id()),
        });
        assert!(r.plan_speculative(id(), 10, 20, 50, 500, 0.90).is_none());
    }

    // --- invariants -------------------------------------------------------

    #[test]
    fn covers_keyspace_holds_across_draws_and_retire() {
        let mut r = Reservoir::new(1000);
        assert!(r.covers_keyspace()); // all reservoir
        let a = id();
        r.draw(a, 10, 30, 300, 300).unwrap(); // [0,300) in flight, [300,1000) reservoir
        assert!(r.covers_keyspace());
        r.complete(a); // [0,300) exhausted, [300,1000) reservoir
        assert!(r.covers_keyspace());
        // Drain the rest.
        while r.has_reservoir() {
            let c = r.draw(id(), 10, 30, 300, 300).unwrap();
            r.complete(c.id);
        }
        assert!(r.covers_keyspace());
        assert!(r.is_complete());
    }

    #[test]
    fn searched_fraction_guards_zero_keyspace() {
        let r0 = Reservoir::new(0);
        assert!(r0.is_complete());
        assert_eq!(r0.searched_fraction(), 1.0);
        let mut r = Reservoir::new(200);
        assert_eq!(r.searched_fraction(), 0.0);
        r.mark_exhausted(KeyRange::new(0, 100));
        assert_eq!(r.searched_fraction(), 0.5);
    }

    #[test]
    fn remaining_chunks_signal() {
        let mut r = Reservoir::new(1000);
        assert_eq!(r.remaining_chunks(300), 4); // ceil(1000/300)
        r.draw(id(), 10, 30, 300, 300).unwrap();
        assert_eq!(r.remaining_chunks(300), 3); // ceil(700/300)
        assert_eq!(r.remaining_chunks(0), 0); // guard
    }
}

// ===========================================================================
// Coverage-ledger property/invariant suite (appended from
// reservoir_coverage_tests.rs). SourceTestUtils-style randomized split-and-cover
// proving I1 (no skip) / I2 (carve-ahead) / bounded-overlap / completion.
// ===========================================================================

#[cfg(test)]
mod coverage {
    use super::*;
    use std::collections::HashMap;
    use uuid::Uuid;

    // ------------------------------------------------------------------
    // Seeded deterministic PRNG (SplitMix64). Tiny, dependency-free, and
    // reproducible: the full sequence of a failing run is recoverable from
    // the printed seed.
    // ------------------------------------------------------------------
    struct Rng {
        state: u64,
    }
    impl Rng {
        fn new(seed: u64) -> Self {
            // Avoid the all-zero fixed point; still deterministic in seed.
            Rng {
                state: seed ^ 0x2545_F491_4F6C_DD1D,
            }
        }
        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        /// Uniform in [0, n). Returns 0 for n == 0.
        fn below(&mut self, n: u64) -> u64 {
            if n == 0 {
                0
            } else {
                self.next_u64() % n
            }
        }
        /// Uniform inclusive in [lo, hi]. Requires hi >= lo and hi - lo < u64::MAX.
        fn range_incl(&mut self, lo: u64, hi: u64) -> u64 {
            debug_assert!(hi >= lo);
            lo + self.below(hi - lo + 1)
        }
        fn chance(&mut self, num: u64, den: u64) -> bool {
            self.below(den) < num
        }
        /// A fresh, deterministic chunk id.
        fn chunk_id(&mut self) -> ChunkId {
            let hi = self.next_u64() as u128;
            let lo = self.next_u64() as u128;
            Uuid::from_u128((hi << 64) | lo)
        }
    }

    // ------------------------------------------------------------------
    // Independent interval algebra (the test's own "truth", never the module's).
    // Ranges are half-open (start, end) with end >= start; empties drop out.
    // ------------------------------------------------------------------
    fn merge(mut rs: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
        rs.retain(|&(s, e)| e > s);
        rs.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(rs.len());
        for (s, e) in rs {
            match out.last_mut() {
                Some(last) if s <= last.1 => {
                    if e > last.1 {
                        last.1 = e;
                    }
                }
                _ => out.push((s, e)),
            }
        }
        out
    }

    /// True iff the merged union of `rs` is exactly [0, k) (no gap, no shortfall).
    fn covers_exactly(rs: Vec<(u64, u64)>, k: u64) -> bool {
        if k == 0 {
            // Nothing to cover: vacuously whole.
            return true;
        }
        let m = merge(rs);
        m.len() == 1 && m[0].0 == 0 && m[0].1 == k
    }

    /// Overlap length of two half-open ranges.
    fn overlap_len(a: (u64, u64), b: (u64, u64)) -> u64 {
        let lo = a.0.max(b.0);
        let hi = a.1.min(b.1);
        hi.saturating_sub(lo)
    }

    fn rng_to_pair(r: &KeyRange) -> (u64, u64) {
        (r.start, r.end)
    }

    // ------------------------------------------------------------------
    // The shadow "world": a small fleet of agent slots, the chunks the test
    // dispatched (with locally tracked progress), and the ranges the test knows
    // were exhausted. Everything the properties need is derivable from here, so
    // the module is checked against an independent reconstruction rather than
    // trusted to grade itself.
    // ------------------------------------------------------------------
    struct World {
        rng: Rng,
        seed: u64,
        k: u64,
        res: Reservoir,
        // One slot per agent; Some(id) = running that chunk, None = free.
        agents: Vec<Option<ChunkId>>,
        rates: Vec<u64>,
        // Shadow of in-flight chunks, keyed by id, with test-tracked progress.
        inflight: HashMap<ChunkId, InFlight>,
        // Every range the test knows is exhausted (idempotent union).
        exhausted: Vec<(u64, u64)>,
        // Monotonicity trackers.
        prev_dispatch_hw: u64,
        prev_fraction: f64,
        // Sizing config for this world.
        target_secs: u64,
        min_len: u64,
        max_len: u64,
        shield_frac: f64,
    }

    impl World {
        fn new(seed: u64) -> Self {
            let mut rng = Rng::new(seed);
            // A spread of keyspace sizes incl. tiny edge values. Kept modest so
            // the number of chunks per sequence (ceil(K / chunk_len)) stays in
            // the low tens even when rate=0 forces chunk_len down to min_len —
            // otherwise a huge K with min_len=1 would mint millions of
            // length-1 chunks and make the invariant replay quadratic. The
            // *property* needs many randomized SEQUENCES, not a giant keyspace;
            // the large-K tiling is covered by the dedicated edge tests.
            let k = match rng.below(10) {
                0 => 0,
                1 => 1,
                2 => rng.range_incl(2, 64),
                3 | 4 => rng.range_incl(64, 1_000),
                _ => rng.range_incl(1_000, 8_000),
            };
            let n_agents = rng.range_incl(1, 8) as usize;
            let rates = (0..n_agents)
                .map(|_| match rng.below(6) {
                    0 => 0, // rate=0 path: chunk still advances via min_len
                    _ => rng.range_incl(1, 20_000),
                })
                .collect();
            // Floor min_len relative to K so chunk count stays bounded (<~ 64)
            // regardless of rate; still exercises the rate=0 => chunk_len==min_len
            // clamp and the min/max clamp generally.
            let min_floor = (k / 48).max(1);
            let min_len = rng.range_incl(min_floor, min_floor + 64);
            let max_len = min_len + rng.range_incl(0, k.max(1));
            let shield_frac = match rng.below(4) {
                0 => 0.90,
                1 => rng.range_incl(50, 99) as f64 / 100.0,
                _ => 0.90,
            };
            World {
                res: Reservoir::new(k),
                seed,
                k,
                agents: vec![None; n_agents],
                rates,
                inflight: HashMap::new(),
                exhausted: Vec::new(),
                prev_dispatch_hw: 0,
                prev_fraction: 0.0,
                target_secs: rng.range_incl(1, 2_000),
                min_len,
                max_len,
                shield_frac,
                rng,
            }
        }

        fn dump(&self) -> String {
            let infl: Vec<String> = self
                .inflight
                .values()
                .map(|c| {
                    format!(
                        "[{}..{}) p={} spec={} parent={:?}",
                        c.range.start, c.range.end, c.progress_offset, c.speculative, c.parent
                    )
                })
                .collect();
            format!(
                "seed={} K={} dispatch_hw={} res_len={} inflight={:?} exhausted={:?}",
                self.seed,
                self.k,
                self.dispatch_hw(),
                self.res.reservoir_len(),
                infl,
                merge(self.exhausted.clone()),
            )
        }

        /// dispatch_hw derived from the public API alone: reservoir == [hw, K),
        /// so hw = K - reservoir_len(). Avoids depending on field visibility.
        fn dispatch_hw(&self) -> u64 {
            self.k - self.res.reservoir_len()
        }

        fn reservoir_region(&self) -> (u64, u64) {
            (self.dispatch_hw(), self.k)
        }

        fn free_agent(&self) -> Option<usize> {
            self.agents.iter().position(|s| s.is_none())
        }

        fn running_ids(&self) -> Vec<ChunkId> {
            self.agents.iter().filter_map(|s| *s).collect()
        }

        fn assign(&mut self, slot: usize, chunk: InFlight) {
            self.agents[slot] = Some(chunk.id);
            self.inflight.insert(chunk.id, chunk);
        }

        fn free_slot_of(&mut self, id: ChunkId) {
            for s in self.agents.iter_mut() {
                if *s == Some(id) {
                    *s = None;
                }
            }
        }

        // ---- the operations the scheduler can take ----

        /// D1 reservoir draw onto a free, eligible slot. Returns true if a chunk
        /// was drawn. Non-speculative; never overlaps.
        fn op_draw(&mut self) -> bool {
            let Some(slot) = self.free_agent() else {
                return false;
            };
            if !self.res.has_reservoir() {
                return false;
            }
            let hw_before = self.dispatch_hw();
            let id = self.rng.chunk_id();
            let rate = self.rates[slot];
            let drawn = self
                .res
                .draw(id, rate, self.target_secs, self.min_len, self.max_len);
            match drawn {
                Some(chunk) => {
                    // I2 for reservoir draws: carve starts at the old high-water.
                    assert_eq!(
                        chunk.range.start,
                        hw_before,
                        "draw must carve at dispatch_hw (I2). {}",
                        self.dump()
                    );
                    assert!(
                        !chunk.speculative,
                        "reservoir draw must be non-speculative. {}",
                        self.dump()
                    );
                    assert!(
                        chunk.parent.is_none(),
                        "reservoir draw has no parent. {}",
                        self.dump()
                    );
                    assert!(
                        chunk.range.end > chunk.range.start
                            && chunk.range.len() >= self.min_len.min(self.k - hw_before)
                            && chunk.range.len() <= self.max_len,
                        "drawn chunk length out of [min,max] bounds. got {:?} min={} max={} {}",
                        rng_to_pair(&chunk.range),
                        self.min_len,
                        self.max_len,
                        self.dump()
                    );
                    self.assign(slot, chunk);
                    true
                }
                None => false,
            }
        }

        /// D2 speculative tail re-slice: only when the reservoir is dry, a chunk
        /// still has room, and the shield has not been reached.
        fn op_speculate(&mut self) -> bool {
            let Some(slot) = self.free_agent() else {
                return false;
            };
            if self.res.has_reservoir() {
                return false; // plan_speculative only fires with a dry reservoir
            }
            // Pick a running, non-speculative parent that still has room and has
            // no live speculative child yet (keep "overlap only parent<->child").
            let has_child: std::collections::HashSet<ChunkId> = self
                .inflight
                .values()
                .filter_map(|c| if c.speculative { c.parent } else { None })
                .collect();
            let candidate = self
                .running_ids()
                .into_iter()
                .filter_map(|id| self.inflight.get(&id).cloned())
                .filter(|c| {
                    !c.speculative
                        && !has_child.contains(&c.id)
                        && c.range.end > c.progress_offset + self.min_len
                })
                .max_by_key(|c| c.range.end - c.progress_offset);
            if candidate.is_none() {
                return false;
            }
            let new_id = self.rng.chunk_id();
            let rate = self.rates[slot];
            // `plan_speculative` is side-effect-free (the contract splits it from
            // `insert_speculative`), so if we decline the plan below nothing has
            // to be rolled back.
            let planned = self.res.plan_speculative(
                new_id,
                rate,
                self.target_secs,
                self.min_len,
                self.max_len,
                self.shield_frac,
            );
            let Some(spec) = planned else {
                // None past shield or no room — a legitimate outcome.
                return false;
            };
            // The module chooses the parent; grade the carve against the ACTUAL
            // parent it named, not our pre-chosen candidate.
            assert!(
                spec.speculative,
                "plan_speculative must flag speculative. {}",
                self.dump()
            );
            let pid = spec
                .parent
                .expect("a speculative carve must name its parent chunk");
            let parent = self
                .inflight
                .get(&pid)
                .cloned()
                .expect("speculative parent must be a live in-flight chunk");
            // Keep the world within "one live speculative child per parent" so
            // P4's "overlap only parent<->child" stays well-defined; if the
            // module picked a parent that already has a child, decline the plan
            // (no insert, no state change).
            let already_has_child = self
                .inflight
                .values()
                .any(|c| c.speculative && c.parent == Some(pid));
            if already_has_child {
                return false;
            }
            // P3 (I2 carve-ahead), checked at the carve itself, against the real
            // parent's progress captured now (no op intervenes before insert).
            assert!(
                spec.range.start > parent.progress_offset,
                "I2: speculative carve start {} must be strictly > parent.progress_offset {}. {}",
                spec.range.start,
                parent.progress_offset,
                self.dump()
            );
            // The carved tail must be a subset of its live parent's window
            // (gap-safety precondition for cancel-the-loser).
            assert!(
                parent.range.start <= spec.range.start && spec.range.end <= parent.range.end,
                "speculative carve {:?} must lie inside its parent {:?}. {}",
                rng_to_pair(&spec.range),
                rng_to_pair(&parent.range),
                self.dump()
            );
            self.res.insert_speculative(spec);
            // P3: module-level carve-ahead invariant holds after insertion.
            assert!(
                self.res.carve_ahead_ok(),
                "carve_ahead_ok() must hold after insert_speculative (I2). {}",
                self.dump()
            );
            self.assign(slot, spec);
            true
        }

        /// Advance a random running chunk's progress (monotonic, within range).
        fn op_progress(&mut self) {
            let running = self.running_ids();
            if running.is_empty() {
                return;
            }
            let id = running[self.rng.below(running.len() as u64) as usize];
            let (s, e, p) = {
                let c = &self.inflight[&id];
                (c.range.start, c.range.end, c.progress_offset)
            };
            // If this chunk is a parent with a live speculative child, keep its
            // progress strictly below the child's start. That preserves
            // child.start > parent.progress every step, so `carve_ahead_ok()`
            // holds as a *live* invariant regardless of whether the module reads
            // it as live or carve-time — the strictly-stronger reading. (The two
            // agents still share [M,end); resolution is modeled by cancel/complete,
            // not by letting the parent's shadow cursor cross M.)
            let e_eff = self
                .inflight
                .values()
                .filter(|c| c.speculative && c.parent == Some(id))
                .map(|c| c.range.start)
                .min()
                .map_or(e, |child_start| e.min(child_start));
            if e_eff <= p {
                return;
            }
            // New absolute offset in [p, e_eff); clamp echoes the module's contract.
            let target = self.rng.range_incl(p, e_eff - 1);
            self.res.update_progress(id, target);
            if let Some(c) = self.inflight.get_mut(&id) {
                c.progress_offset = target.clamp(c.progress_offset, e).max(s);
            }
        }

        /// Mark a sub-range of a running chunk's *consumed* head exhausted
        /// (idempotent ledger upsert; also exercised double for idempotency).
        fn op_mark_exhausted(&mut self) {
            let running = self.running_ids();
            if running.is_empty() {
                return;
            }
            let id = running[self.rng.below(running.len() as u64) as usize];
            let (s, p) = {
                let c = &self.inflight[&id];
                (c.range.start, c.progress_offset)
            };
            if p <= s {
                return;
            }
            let a = self.rng.range_incl(s, p);
            let b = self.rng.range_incl(s, p);
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            if hi <= lo {
                return;
            }
            let kr = KeyRange { start: lo, end: hi };
            self.res.mark_exhausted(kr);
            if self.rng.chance(1, 3) {
                // idempotence: a second mark of the same range must not break I1.
                self.res.mark_exhausted(KeyRange { start: lo, end: hi });
            }
            self.exhausted.push((lo, hi));
        }

        /// Complete a random running chunk: its WHOLE range becomes exhausted.
        /// Always gap-safe (coverage only grows).
        fn op_complete(&mut self) {
            let running = self.running_ids();
            if running.is_empty() {
                return;
            }
            let id = running[self.rng.below(running.len() as u64) as usize];
            self.complete_id(id);
        }

        fn complete_id(&mut self, id: ChunkId) {
            let range = self.inflight[&id].range;
            self.res.complete(id);
            self.exhausted.push(rng_to_pair(&range));
            self.inflight.remove(&id);
            self.free_slot_of(id);
        }

        /// Cancel-the-loser: ONLY a speculative child whose remaining tail is
        /// still covered by a live parent (child range is a subset of the
        /// parent). This is the only invariant-safe cancel — cancelling a lone
        /// chunk or the parent would strand [progress, end) and break I1, which
        /// the scheduler never does. `cancel` exhausts [start, progress).
        fn op_cancel_loser(&mut self) {
            let child = self
                .inflight
                .values()
                .find(|c| {
                    c.speculative
                        && c.parent.is_some()
                        && self.inflight.contains_key(&c.parent.unwrap())
                        && {
                            // tail [progress, end) covered by the still-live parent
                            let p = &self.inflight[&c.parent.unwrap()];
                            p.range.start <= c.range.start && c.range.end <= p.range.end
                        }
                })
                .cloned();
            let Some(child) = child else {
                return;
            };
            self.res.cancel(child.id);
            // cancel exhausts only the consumed head; the tail stays covered by
            // the live parent, so I1 is preserved.
            self.exhausted
                .push((child.range.start, child.progress_offset));
            self.inflight.remove(&child.id);
            self.free_slot_of(child.id);
        }

        // ---- invariants ----

        /// Asserted after EVERY operation.
        fn assert_step_invariants(&mut self, step: usize) {
            // Cheap owned context for failure messages. Deliberately does NOT
            // call the (expensive) full `dump()`: this runs on every step of
            // every sequence, and because the whole run is seeded, the seed+step
            // pair alone deterministically replays the exact failing sequence
            // (re-run that one seed for a full dump). Kept as an owned String so
            // it holds no borrow of `self` across the prev_* updates below.
            let ctx = format!(
                "[seed={} step={} K={} hw={} inflight={} exh_ranges={}]",
                self.seed,
                step,
                self.k,
                self.dispatch_hw(),
                self.inflight.len(),
                self.exhausted.len()
            );

            // P2: dispatch_hw monotonic non-decreasing and in [0, K].
            let hw = self.dispatch_hw();
            assert!(
                hw >= self.prev_dispatch_hw,
                "P2: dispatch_hw went backwards {}->{}. {}",
                self.prev_dispatch_hw,
                hw,
                ctx
            );
            assert!(
                hw <= self.k,
                "P2: dispatch_hw {} > K {}. {}",
                hw,
                self.k,
                ctx
            );
            assert!(
                self.res.reservoir_len() <= self.k,
                "P2: reservoir_len {} > K {}. {}",
                self.res.reservoir_len(),
                self.k,
                ctx
            );
            self.prev_dispatch_hw = hw;

            // P1: independent recompute — union(reservoir, in-flight, exhausted)
            // == [0, K) with NO gap. Collected from the test's own shadow, not
            // the module.
            let mut all: Vec<(u64, u64)> = Vec::new();
            all.push(self.reservoir_region());
            for c in self.inflight.values() {
                all.push(rng_to_pair(&c.range));
            }
            all.extend(self.exhausted.iter().copied());
            assert!(
                covers_exactly(all.clone(), self.k),
                "P1/I1: independent coverage has a gap or shortfall vs [0,{}). merged={:?} {}",
                self.k,
                merge(all),
                ctx
            );
            // P1: and the module agrees with its own method.
            assert!(
                self.res.covers_keyspace(),
                "P1/I1: module covers_keyspace() == false. {}",
                ctx
            );

            // P3 (module side): carve-ahead invariant always holds.
            assert!(
                self.res.carve_ahead_ok(),
                "P3/I2: carve_ahead_ok() == false. {}",
                ctx
            );
            // P3 (independent): every live speculative child starts strictly
            // ahead of its (live) parent's progress AND is a subset of it.
            for c in self.inflight.values().filter(|c| c.speculative) {
                if let Some(pid) = c.parent {
                    if let Some(p) = self.inflight.get(&pid) {
                        assert!(
                            c.range.start > p.progress_offset,
                            "P3/I2: child start {} not > parent progress {}. {}",
                            c.range.start,
                            p.progress_offset,
                            ctx
                        );
                        assert!(
                            p.range.start <= c.range.start && c.range.end <= p.range.end,
                            "P3: child {:?} not subset of parent {:?}. {}",
                            rng_to_pair(&c.range),
                            rng_to_pair(&p.range),
                            ctx
                        );
                    }
                }
            }

            // P4: bounded overlap. The only intersecting in-flight pairs are
            // (parent, its speculative child); non-speculative chunks are
            // pairwise disjoint; total overlap <= sum of speculative lengths.
            let infl: Vec<InFlight> = self.inflight.values().cloned().collect();
            let mut total_overlap: u64 = 0;
            for i in 0..infl.len() {
                for j in (i + 1)..infl.len() {
                    let a = &infl[i];
                    let b = &infl[j];
                    let ov = overlap_len(rng_to_pair(&a.range), rng_to_pair(&b.range));
                    if ov > 0 {
                        let ok = (a.speculative && a.parent == Some(b.id))
                            || (b.speculative && b.parent == Some(a.id));
                        assert!(
                            ok,
                            "P4: unexpected overlap between {:?} and {:?} (neither is the other's speculative child). {}",
                            rng_to_pair(&a.range),
                            rng_to_pair(&b.range),
                            ctx
                        );
                        total_overlap += ov;
                    }
                }
            }
            let spec_len: u64 = infl
                .iter()
                .filter(|c| c.speculative)
                .map(|c| c.range.len())
                .sum();
            assert!(
                total_overlap <= spec_len,
                "P4: total overlap {} exceeds sum of speculative lengths {}. {}",
                total_overlap,
                spec_len,
                ctx
            );

            // P5 (per-step): is_complete() implies full exhaustion; equivalently
            // is_complete() is false before full coverage by the exhausted ledger.
            let exhausted_full = covers_exactly(self.exhausted.clone(), self.k);
            if self.res.is_complete() {
                assert!(
                    exhausted_full,
                    "P5: is_complete() true but exhausted ledger != [0,{}). {}",
                    self.k, ctx
                );
            }

            // P5 (per-step): searched_fraction in [0,1], monotonic non-decreasing,
            // and == 1.0 exactly when complete.
            let frac = self.res.searched_fraction();
            assert!(
                (0.0..=1.0).contains(&frac),
                "P5: searched_fraction {} out of [0,1]. {}",
                frac,
                ctx
            );
            assert!(
                frac + 1e-9 >= self.prev_fraction,
                "P5: searched_fraction decreased {}->{}. {}",
                self.prev_fraction,
                frac,
                ctx
            );
            self.prev_fraction = frac;
            if self.res.is_complete() {
                assert!(
                    (frac - 1.0).abs() < 1e-9,
                    "P5: complete but searched_fraction {} != 1.0. {}",
                    frac,
                    ctx
                );
            }
        }

        /// Drive the world to a terminal state: drain the reservoir onto free
        /// slots, then complete every in-flight chunk. Guaranteed to terminate
        /// (each step shrinks either the reservoir or the in-flight set).
        fn drive_to_completion(&mut self, step: &mut usize) {
            loop {
                // Fill every free eligible slot from the reservoir first.
                while self.free_agent().is_some() && self.res.has_reservoir() {
                    self.op_draw();
                    *step += 1;
                    self.assert_step_invariants(*step);
                }
                if self.inflight.is_empty() && !self.res.has_reservoir() {
                    break;
                }
                // No reservoir room / no free slot progress possible: complete
                // one in-flight chunk (whole-range exhaust — always gap-safe).
                if let Some(id) = self.running_ids().into_iter().next() {
                    self.complete_id(id);
                    *step += 1;
                    self.assert_step_invariants(*step);
                } else if !self.res.has_reservoir() {
                    break;
                }
            }
        }
    }

    // ==================================================================
    // P1–P6: the randomized driver. >=1000 sequences across many seeds.
    // ==================================================================
    #[test]
    fn randomized_coverage_invariants() {
        const SEQUENCES: u64 = 2000; // >= 1000 as required
        for seed in 0..SEQUENCES {
            let mut w = World::new(seed);
            let mut step = 0usize;

            // Fan-out at t=0: fill every currently-free eligible slot in the
            // first pass (D1), asserting invariants after each draw.
            while w.free_agent().is_some() && w.res.has_reservoir() {
                if !w.op_draw() {
                    break;
                }
                step += 1;
                w.assert_step_invariants(step);
            }

            // Random operation sequence.
            let n_ops = w.rng.range_incl(30, 150);
            for _ in 0..n_ops {
                match w.rng.below(7) {
                    0 => {
                        w.op_draw();
                    }
                    1 => {
                        w.op_speculate();
                    }
                    2 | 3 => w.op_progress(),
                    4 => w.op_mark_exhausted(),
                    5 => w.op_complete(),
                    _ => w.op_cancel_loser(),
                }
                step += 1;
                w.assert_step_invariants(step);
            }

            // P5/P6: drive to terminal and assert the completion properties.
            w.drive_to_completion(&mut step);

            let final_ctx = w.dump();
            assert!(
                w.res.is_complete(),
                "P5: run did not end complete. {}",
                final_ctx
            );
            assert!(
                !w.res.has_reservoir() && w.res.reservoir_len() == 0,
                "P5: reservoir not empty at completion. {}",
                final_ctx
            );
            assert!(
                w.inflight.is_empty(),
                "P5: in-flight not empty at completion. {}",
                final_ctx
            );
            assert!(
                w.res.covers_keyspace(),
                "P6: covers_keyspace() false at completion. {}",
                final_ctx
            );
            // P6: the exhausted ledger alone equals [0,K) exactly — no gap, and
            // the only duplication was bounded speculative overlap (removed at
            // completion when every chunk is exhausted). "split-and-cover == original".
            assert!(
                covers_exactly(w.exhausted.clone(), w.k),
                "P6: exhausted union != [0,{}) at completion. merged={:?} {}",
                w.k,
                merge(w.exhausted.clone()),
                final_ctx
            );
            let frac = w.res.searched_fraction();
            assert!(
                (frac - 1.0).abs() < 1e-9,
                "P5: searched_fraction {} != 1.0 at completion. {}",
                frac,
                final_ctx
            );
        }
    }

    // ==================================================================
    // remaining_chunks must equal ceil_div(reservoir_len, chunk_len) across a
    // randomized sequence (ledger/ceil-math cross-check, manual (a+b-1)/b).
    // ==================================================================
    #[test]
    fn remaining_chunks_matches_ceil_div() {
        for seed in 0..500 {
            let mut w = World::new(seed.max(1));
            let mut step = 0usize;
            let ops = w.rng.range_incl(10, 60);
            for _ in 0..ops {
                match w.rng.below(5) {
                    0 => {
                        w.op_draw();
                    }
                    1 => w.op_progress(),
                    2 => w.op_complete(),
                    _ => w.op_mark_exhausted(),
                }
                step += 1;
                w.assert_step_invariants(step);

                let cl = w.rng.range_incl(1, 5000);
                assert_eq!(
                    w.res.remaining_chunks(cl),
                    ceil_div(w.res.reservoir_len(), cl),
                    "remaining_chunks({}) != ceil_div({}, {}). {}",
                    cl,
                    w.res.reservoir_len(),
                    cl,
                    w.dump()
                );
            }
        }
    }

    // ==================================================================
    // Edge cases (explicit, non-random).
    // ==================================================================

    #[test]
    fn edge_k_zero() {
        let mut r = Reservoir::new(0);
        assert_eq!(r.reservoir_len(), 0);
        assert!(!r.has_reservoir());
        assert!(r.covers_keyspace(), "empty keyspace is vacuously covered");
        assert!(r.is_complete(), "empty keyspace is complete at birth");
        assert!(r.carve_ahead_ok());
        assert!(
            r.draw(Uuid::from_u128(1), 100, 900, 16, 4096).is_none(),
            "no chunk can be drawn from an empty keyspace"
        );
        assert!((r.searched_fraction() - 1.0).abs() < 1e-9);
        assert_eq!(r.remaining_chunks(100), 0);
    }

    #[test]
    fn edge_k_one() {
        let mut r = Reservoir::new(1);
        assert!(r.has_reservoir());
        assert!(!r.is_complete());
        let id = Uuid::from_u128(7);
        let c = r.draw(id, 0, 900, 1, 4096).expect("one-index draw");
        assert_eq!((c.range.start, c.range.end), (0, 1));
        assert!(!r.has_reservoir(), "single index exhausts the reservoir");
        assert!(r.covers_keyspace());
        assert!(!r.is_complete(), "still in-flight, not yet exhausted");
        r.complete(id);
        assert!(r.is_complete());
        assert!(r.covers_keyspace());
        assert!((r.searched_fraction() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn edge_rate_zero_still_advances() {
        // rate=0 => chunk_len clamps up to min_len; the draw must make progress,
        // never a zero-width chunk (which would stall the job forever).
        let mut r = Reservoir::new(10_000);
        let hw0 = 10_000 - r.reservoir_len();
        assert_eq!(hw0, 0);
        let c = r
            .draw(Uuid::from_u128(3), 0, 900, 64, 4096)
            .expect("rate-0 draw must still yield a chunk");
        assert_eq!(c.range.start, 0);
        assert_eq!(c.range.len(), 64, "rate 0 clamps chunk_len up to min_len");
        assert_eq!(
            10_000 - r.reservoir_len(),
            64,
            "dispatch_hw advanced by min_len"
        );
    }

    #[test]
    fn edge_single_agent_tiles_without_overlap_or_gap() {
        // One agent drawing sequentially must tile [0,K) contiguously: each new
        // chunk starts exactly where the previous ended; no overlap, no gap.
        let k = 100_000u64;
        let mut r = Reservoir::new(k);
        let mut prev_end = 0u64;
        let mut covered: Vec<(u64, u64)> = Vec::new();
        let mut i = 0u128;
        while r.has_reservoir() {
            i += 1;
            let id = Uuid::from_u128(i);
            let c = r
                .draw(id, 500, 900, 16, 7000)
                .expect("draw while reservoir full");
            assert_eq!(
                c.range.start, prev_end,
                "sequential draws must be contiguous (no overlap, no gap)"
            );
            assert!(c.range.end > c.range.start);
            prev_end = c.range.end;
            covered.push((c.range.start, c.range.end));
            r.complete(id);
            assert!(r.covers_keyspace());
        }
        assert_eq!(prev_end, k, "tiling reached exactly K");
        assert!(covers_exactly(covered, k), "sequential tiling == [0,K)");
        assert!(r.is_complete());
    }

    #[test]
    fn edge_many_agents_fanout_distinct_chunks() {
        // Fan-out at t=0: filling many free slots in the first pass yields
        // distinct, pairwise non-overlapping, contiguous chunks from 0.
        let k = 1_000_000u64;
        let mut r = Reservoir::new(k);
        let n_slots = 16u128;
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for i in 0..n_slots {
            if !r.has_reservoir() {
                break;
            }
            let c = r
                .draw(Uuid::from_u128(1000 + i), 800, 900, 16, 9000)
                .expect("fan-out draw");
            ranges.push((c.range.start, c.range.end));
        }
        assert!(ranges.len() >= 2, "expected a genuine fan-out");
        // Pairwise disjoint.
        for a in 0..ranges.len() {
            for b in (a + 1)..ranges.len() {
                assert_eq!(
                    overlap_len(ranges[a], ranges[b]),
                    0,
                    "fan-out chunks must not overlap: {:?} vs {:?}",
                    ranges[a],
                    ranges[b]
                );
            }
        }
        // Contiguous tiling from 0 up to the current dispatch_hw.
        let mut sorted = ranges.clone();
        sorted.sort_unstable();
        let mut cur = 0u64;
        for (s, e) in &sorted {
            assert_eq!(*s, cur, "fan-out must tile contiguously from 0");
            cur = *e;
        }
        assert_eq!(
            cur,
            k - r.reservoir_len(),
            "fan-out filled up to dispatch_hw"
        );
        assert!(r.covers_keyspace());
    }

    #[test]
    fn edge_shield_boundary_blocks_speculation() {
        // Past searched_fraction() >= shield_frac, no speculative chunk is
        // planned: a new agent costs more than it saves (§1.4 guard).
        let k = 100_000u64;
        let shield = 0.90f64;
        let mut r = Reservoir::new(k);

        // One big running chunk covering the whole keyspace (reservoir dry).
        let parent = Uuid::from_u128(42);
        let c = r
            .draw(parent, 10_000_000, 900, 16, k)
            .expect("draw whole keyspace");
        assert_eq!(
            c.range.len(),
            k,
            "chunk_len clamp(max=K) takes the whole keyspace"
        );
        assert!(
            !r.has_reservoir(),
            "reservoir dry => speculation path is eligible"
        );

        // Below the shield: speculation is allowed (there is room ahead of
        // progress). Advance progress to a modest point first.
        r.update_progress(parent, 10_000);
        let early = r.plan_speculative(Uuid::from_u128(43), 500, 900, 16, 4096, shield);
        assert!(
            early.is_some(),
            "below shield with room ahead, a speculative carve should be planned"
        );

        // Push searched_fraction to/over the shield by exhausting most of the
        // keyspace, then speculation must be refused.
        r.mark_exhausted(KeyRange {
            start: 0,
            end: (k as f64 * shield) as u64 + 1,
        });
        assert!(
            r.searched_fraction() >= shield,
            "precondition: fraction {} must have reached shield {}",
            r.searched_fraction(),
            shield
        );
        let blocked = r.plan_speculative(Uuid::from_u128(44), 500, 900, 16, 4096, shield);
        assert!(
            blocked.is_none(),
            "at/over the shield ({} >= {}), no speculative chunk may be planned",
            r.searched_fraction(),
            shield
        );
    }

    // ==================================================================
    // Free functions: ceil_div and chunk_len (manual (a+b-1)/b ceil math,
    // signed div_ceil is unstable on the pinned toolchain — §1.2).
    // ==================================================================
    #[test]
    fn ceil_div_math() {
        assert_eq!(ceil_div(0, 7), 0);
        assert_eq!(ceil_div(1, 1), 1);
        assert_eq!(ceil_div(6, 3), 2);
        assert_eq!(ceil_div(7, 3), 3);
        assert_eq!(ceil_div(9, 3), 3);
        assert_eq!(ceil_div(10, 3), 4);
        // Large but overflow-safe keyspace values. NOTE: the mandated manual
        // `(a + b - 1) / b` (build plan §1.2) overflows u64 for `a` within
        // `b - 1` of u64::MAX, so we deliberately stay well below that — a real
        // edge the module inherits (see coverage_tests_notes.md).
        assert_eq!(ceil_div(1_000_000_000_000, 1), 1_000_000_000_000);
        assert_eq!(ceil_div(1_000_000_000_001, 2), 500_000_000_001);
        // Randomized cross-check against float-free identity.
        let mut rng = Rng::new(0xC0FFEE);
        for _ in 0..5000 {
            let a = rng.range_incl(0, 10_000_000);
            let b = rng.range_incl(1, 100_000);
            let cd = ceil_div(a, b);
            assert!(cd * b >= a, "ceil_div({a},{b}) under-covers");
            assert!(cd == 0 || (cd - 1) * b < a, "ceil_div({a},{b}) not minimal");
        }
    }

    #[test]
    fn chunk_len_clamps() {
        // rate=0 clamps up to the floor; a huge rate clamps down to the ceiling.
        assert_eq!(chunk_len(0, 900, 16, 100_000), 16);
        assert_eq!(chunk_len(1_000_000_000, 900, 16, 100_000), 100_000);
        assert_eq!(chunk_len(10, 900, 16, 100_000), 9_000);
        // Result always within [min, max].
        let mut rng = Rng::new(0xBEEF);
        for _ in 0..5000 {
            let rate = rng.range_incl(0, 1_000_000);
            let target = rng.range_incl(1, 2_000);
            let min = rng.range_incl(1, 1_000);
            let max = min + rng.range_incl(0, 100_000);
            let cl = chunk_len(rate, target, min, max);
            assert!(
                cl >= min && cl <= max,
                "chunk_len out of [{min},{max}] = {cl}"
            );
        }
    }

    // ==================================================================
    // KeyRange algebra (half-open, u64).
    // ==================================================================
    #[test]
    fn keyrange_ops() {
        let a = KeyRange { start: 2, end: 5 };
        assert_eq!(a.len(), 3);
        assert!(!a.is_empty());
        assert!(a.contains(2) && a.contains(4));
        assert!(!a.contains(5), "half-open: end is exclusive");
        assert!(!a.contains(1));

        let empty = KeyRange { start: 5, end: 5 };
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);

        // Overlap.
        let i = KeyRange { start: 0, end: 10 }
            .intersect(&KeyRange { start: 5, end: 15 })
            .expect("overlap");
        assert_eq!((i.start, i.end), (5, 10));
        // Containment.
        let i = KeyRange { start: 0, end: 10 }
            .intersect(&KeyRange { start: 3, end: 4 })
            .expect("contained overlap");
        assert_eq!((i.start, i.end), (3, 4));
        // Touching but disjoint (half-open) => no intersection.
        assert!(KeyRange { start: 0, end: 5 }
            .intersect(&KeyRange { start: 5, end: 10 })
            .is_none_or(|r| r.is_empty()));
        // Fully disjoint.
        assert!(KeyRange { start: 0, end: 3 }
            .intersect(&KeyRange { start: 7, end: 9 })
            .is_none_or(|r| r.is_empty()));
    }

    // ==================================================================
    // CoverageSet: the "split-and-cover equals original" ledger property on
    // its own, independent of the Reservoir (SourceTestUtils style).
    // ==================================================================
    #[test]
    fn coverage_set_split_and_cover_equals_original() {
        for seed in 0..1000 {
            let mut rng = Rng::new(seed.max(1));
            let k = rng.range_incl(1, 50_000);
            // Split [0,k) into contiguous pieces, shuffle insertion order, add
            // some overlaps, and assert the ledger reconstructs exactly [0,k).
            let n_pieces = rng.range_incl(1, 40);
            let mut cuts: Vec<u64> = (0..n_pieces).map(|_| rng.range_incl(0, k)).collect();
            cuts.push(0);
            cuts.push(k);
            cuts.sort_unstable();
            cuts.dedup();

            let mut pieces: Vec<(u64, u64)> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
            // Inject deterministic overlaps (duplicate/extend some pieces).
            let mut extra: Vec<(u64, u64)> = Vec::new();
            for &(s, e) in &pieces {
                if rng.chance(1, 3) {
                    extra.push((s, (e + rng.range_incl(0, 50)).min(k)));
                }
            }
            pieces.extend(extra);
            // Shuffle (Fisher-Yates with the seeded PRNG).
            for i in (1..pieces.len()).rev() {
                let j = rng.below((i + 1) as u64) as usize;
                pieces.swap(i, j);
            }

            let mut cs = CoverageSet::default();
            for (s, e) in &pieces {
                cs.add(KeyRange { start: *s, end: *e });
            }
            assert!(
                cs.is_full(k),
                "[seed={seed}] CoverageSet not full after covering [0,{k}); pieces={pieces:?}"
            );
            assert_eq!(
                cs.covered_len(),
                k,
                "[seed={seed}] covered_len must equal K with no double-counting"
            );
            assert!(
                cs.contains_range(KeyRange { start: 0, end: k }),
                "[seed={seed}] contains_range([0,{k})) must hold"
            );
            assert!(
                cs.gaps_within(KeyRange { start: 0, end: k }).is_empty(),
                "[seed={seed}] no gaps within a fully covered keyspace"
            );
        }
    }

    #[test]
    fn coverage_set_reports_gaps() {
        let mut cs = CoverageSet::default();
        cs.add(KeyRange { start: 0, end: 10 });
        cs.add(KeyRange { start: 20, end: 30 });
        assert!(!cs.is_full(30));
        assert_eq!(cs.covered_len(), 20);
        let gaps = cs.gaps_within(KeyRange { start: 0, end: 30 });
        assert_eq!(gaps.len(), 1, "exactly one gap [10,20)");
        assert_eq!((gaps[0].start, gaps[0].end), (10, 20));
        assert!(!cs.contains_range(KeyRange { start: 5, end: 25 }));
        assert!(cs.contains_range(KeyRange { start: 0, end: 10 }));
        // Idempotent re-add of an overlapping range must not change covered_len.
        cs.add(KeyRange { start: 0, end: 5 });
        assert_eq!(cs.covered_len(), 20);
    }
}

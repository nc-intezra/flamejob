//! flamejob v2.7.0 — Phase 2 pure fill-pass planner (the fan-out decision).
//!
//! Clock-free, IO-free. The fan-out/fairness decision used to be embedded in the
//! `fill_fleet` loop + the per-slot DB/AgentHub calls; it is extracted here so
//! the fan-out-width-vs-fairness property (build plan §4 TOP RISK) is unit-
//! testable with no Postgres and no agents. The IO shell in `scheduler.rs`
//! snapshots live state into [`JobSlot`]s, calls [`plan_fill_pass`], then
//! persists + dispatches each [`Assignment`] (one txn each, invariant I3).
//!
//! It consumes the frozen [`crate::reservoir`] contract (nothing is added to
//! that module) and runs the identical [`crate::fairness::select_job`] in its
//! loop, so fairness is never bypassed and eligibility is always respected.

use std::collections::{HashMap, HashSet, VecDeque};
use uuid::Uuid;

use flamejob_api::FanoutMode;

use crate::fairness::{select_job, Candidate, Quota};
use crate::reservoir::{ChunkId, KeyRange, Reservoir};

/// Target-duration sizing knobs (the `Scheduler` config fields), passed in so
/// the planner stays config/clock-free.
#[derive(Clone, Copy, Debug)]
pub struct Sizing {
    pub target_secs: u64,
    pub min_len: u64,
    pub max_len: u64,
}

/// One job's materialized state for the pass.
#[derive(Clone, Debug)]
pub struct JobSlot {
    pub job_id: Uuid,
    pub group: String,
    pub priority: i32,
    pub created_at: i64,
    pub fanout: FanoutMode,
    /// Server-derived eligible agent set; `None` = unrestricted. Assumed DISTINCT
    /// (as `eligible_agents_for` returns it).
    pub allowed_agents: Option<Vec<Uuid>>,
    /// Per-slot sizing rate (job EMA max, or the cold default: [`pick_rate`]).
    pub rate: u64,
    /// Existing `pending` task rows to re-dispatch before any draw, each carrying
    /// its REAL `tasks.id` so the IO shell adopts (UPDATEs) the row rather than
    /// inserting a duplicate — the chunk id the agent reports under must equal the
    /// persisted row id.
    pub pending: VecDeque<(ChunkId, KeyRange)>,
    /// Materialized reservoir + in-flight (re-slice parents live here).
    pub reservoir: Reservoir,
    /// Chunks of this job already in flight at pass start.
    pub in_flight_seed: i64,
    /// Whether the clock-bound D2 guards the IO shell owns (per-job cooldown + the
    /// SQL `overall_progress` shield) currently permit a carve. The pure
    /// `SHIELD_FRAC` shield is still enforced inside `plan_speculative`; the
    /// per-parent MIN_RUN_SECS(`started_at`) check is re-validated in the IO shell
    /// on the proposed parent (it can't be pure — it needs the clock).
    pub reslice_ready: bool,
}

/// One placement the pass decided: a `range` of `job_id` onto `agent_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub job_id: Uuid,
    pub agent_id: Uuid,
    pub chunk_id: ChunkId,
    pub range: KeyRange,
    pub speculative: bool,
    pub parent: Option<ChunkId>,
    /// `true` when `chunk_id` names an EXISTING `tasks` row (a pending retry /
    /// preempt-resume remainder) the IO shell should adopt (mark running) rather
    /// than INSERT. A reservoir draw / speculative carve is a fresh row
    /// (`adopt = false`).
    pub adopt: bool,
}

/// Free eligible slots for a job — the second half of the build-plan §1.3
/// `fan_out_width = min(eligible_free_slots, fair_share_budget)`.
fn eligible_free(allowed: Option<&Vec<Uuid>>, free: &HashMap<Uuid, u32>) -> u32 {
    match allowed {
        None => free.values().copied().sum(),
        Some(set) => set.iter().filter_map(|a| free.get(a)).copied().sum(),
    }
}

/// Pick the eligible agent with a free slot (deterministic: lowest id).
fn pick_agent(allowed: Option<&Vec<Uuid>>, free: &HashMap<Uuid, u32>) -> Option<Uuid> {
    let mut best: Option<Uuid> = None;
    match allowed {
        None => {
            for (a, n) in free {
                if *n > 0 {
                    best = Some(best.map_or(*a, |b| b.min(*a)));
                }
            }
        }
        Some(set) => {
            for a in set {
                if free.get(a).copied().unwrap_or(0) > 0 {
                    best = Some(best.map_or(*a, |b| b.min(*a)));
                }
            }
        }
    }
    best
}

fn dec(free: &mut HashMap<Uuid, u32>, agent: Uuid) {
    if let Some(n) = free.get_mut(&agent) {
        *n = n.saturating_sub(1);
    }
}

fn job_has_work(j: &JobSlot) -> bool {
    !j.pending.is_empty()
        || j.reservoir.has_reservoir()
        || (j.reslice_ready && j.reservoir.in_flight.iter().any(|c| !c.speculative))
}

/// Serve ONE free slot for `job`: pending → draw → speculative re-slice.
fn serve_one(
    job: &mut JobSlot,
    free: &mut HashMap<Uuid, u32>,
    sizing: Sizing,
    shield_frac: f64,
    cur_inflight: i64,
    mint: &mut impl FnMut() -> ChunkId,
) -> Option<Assignment> {
    // (1) Re-dispatch an existing pending row (retry / preempt-resume tail). The
    // row already exists, so carry its real id and mark the assignment `adopt`.
    if let Some((id, range)) = job.pending.front().copied() {
        let agent = pick_agent(job.allowed_agents.as_ref(), free)?;
        dec(free, agent);
        job.pending.pop_front();
        return Some(Assignment {
            job_id: job.job_id,
            agent_id: agent,
            chunk_id: id,
            range,
            speculative: false,
            parent: None,
            adopt: true,
        });
    }
    // `single` opt-out: at most one in-flight chunk for the job.
    if matches!(job.fanout, FanoutMode::Single) && cur_inflight >= 1 {
        return None;
    }
    // Bound fan-out to slots an eligible agent can actually take now.
    if eligible_free(job.allowed_agents.as_ref(), free) == 0 {
        return None;
    }
    // (2) Reservoir draw (fan-out / steady state / widening — one path).
    if job.reservoir.has_reservoir() {
        let id = mint();
        if let Some(chunk) = job.reservoir.draw(
            id,
            job.rate,
            sizing.target_secs,
            sizing.min_len,
            sizing.max_len,
        ) {
            let agent = pick_agent(job.allowed_agents.as_ref(), free)
                .expect("eligible_free > 0 guarantees a free eligible agent");
            dec(free, agent);
            return Some(Assignment {
                job_id: job.job_id,
                agent_id: agent,
                chunk_id: chunk.id,
                range: chunk.range,
                speculative: false,
                parent: None,
                adopt: false,
            });
        }
    }
    // (3) Reservoir dry → speculative tail re-slice (D2), under the guards.
    if job.reslice_ready {
        let id = mint();
        if let Some(spec) = job.reservoir.plan_speculative(
            id,
            job.rate,
            sizing.target_secs,
            sizing.min_len,
            sizing.max_len,
            shield_frac,
        ) {
            let agent = pick_agent(job.allowed_agents.as_ref(), free)
                .expect("eligible_free > 0 guarantees a free eligible agent");
            dec(free, agent);
            job.reservoir.insert_speculative(spec);
            return Some(Assignment {
                job_id: job.job_id,
                agent_id: agent,
                chunk_id: spec.id,
                range: spec.range,
                speculative: true,
                parent: spec.parent,
                adopt: false,
            });
        }
    }
    None
}

/// Plan ONE `fill_fleet` pass. Fairness ([`select_job`]) is in the loop exactly
/// as the IO shell ran it; the result is the ordered placements to persist.
///
/// Guarantees (build-plan §4 fan-out-width-vs-fairness property): total
/// placements ≤ `capacity - Σ in_flight_seed`; a job's placements ≤ its eligible
/// free slots AND ≤ what repeated `select_job` grants; no agent slot assigned
/// twice; `Single` caps a job at one in-flight chunk, `Spread` fans out; intra-
/// job in-flight overlap only within a parent↔speculative pair.
pub fn plan_fill_pass(
    jobs: &mut [JobSlot],
    free_slots: &HashMap<Uuid, u32>,
    quotas: &HashMap<String, Quota>,
    sizing: Sizing,
    shield_frac: f64,
    capacity: usize,
    mut mint: impl FnMut() -> ChunkId,
) -> Vec<Assignment> {
    let mut free: HashMap<Uuid, u32> = free_slots.clone();
    let mut assigns: Vec<Assignment> = Vec::new();
    let mut if_job: HashMap<Uuid, i64> =
        jobs.iter().map(|j| (j.job_id, j.in_flight_seed)).collect();
    let group_of: HashMap<Uuid, String> =
        jobs.iter().map(|j| (j.job_id, j.group.clone())).collect();
    let total_seed: i64 = jobs.iter().map(|j| j.in_flight_seed).sum();
    let mut blocked: HashSet<Uuid> = HashSet::new();

    loop {
        // Capacity ceiling (mirrors `inflight.lock().len() >= want`).
        if total_seed + assigns.len() as i64 >= capacity as i64 {
            break;
        }
        // Group in-flight from the live per-job counts.
        let mut if_group: HashMap<String, i64> = HashMap::new();
        for (jid, n) in &if_job {
            let g = group_of.get(jid).cloned().unwrap_or_default();
            *if_group.entry(g).or_insert(0) += *n;
        }
        // Candidates: non-blocked running jobs that still have work.
        let cands: Vec<Candidate> = jobs
            .iter()
            .filter(|j| !blocked.contains(&j.job_id) && job_has_work(j))
            .map(|j| Candidate {
                job_id: j.job_id,
                group: j.group.clone(),
                priority: j.priority,
                created_at: j.created_at,
                in_flight_job: *if_job.get(&j.job_id).unwrap_or(&0),
            })
            .collect();
        if cands.is_empty() {
            break;
        }
        // Fair-share picks WHOSE slot this is — never bypassed.
        let Some(job_id) = select_job(&cands, &if_group, quotas) else {
            break; // every eligible group is at its ceiling
        };
        let idx = jobs
            .iter()
            .position(|j| j.job_id == job_id)
            .expect("select_job returns a candidate id");
        let cur = *if_job.get(&job_id).unwrap_or(&0);
        match serve_one(
            &mut jobs[idx],
            &mut free,
            sizing,
            shield_frac,
            cur,
            &mut mint,
        ) {
            Some(a) => {
                *if_job.entry(job_id).or_insert(0) += 1;
                assigns.push(a);
            }
            None => {
                blocked.insert(job_id);
            }
        }
    }
    assigns
}

// ---------------------------------------------------------------------------
// Materialization: pure core of `reservoir_for`.
// ---------------------------------------------------------------------------

/// One `tasks` row, as read for materialization. `speculative`/`parent_task_id`
/// are the 0015 columns; both default-false/NULL so a pre-0015 row reads as a
/// plain reservoir chunk.
#[derive(Clone, Debug)]
pub struct TaskRow {
    pub id: Uuid,
    pub offset: i64,
    pub len: i64,
    pub progress: f64,
    pub state: String,
    pub speculative: bool,
    pub parent_task_id: Option<Uuid>,
}

/// Rebuild a job's [`Reservoir`] from its `tasks` rows (clock/IO-free):
///   dispatch_hw = MAX(offset+len) over non-speculative, len>0 rows (→ K)
///   exhausted   = union of `done` ranges
///   in_flight   = `running` rows, progress_offset = offset + floor(len*prog)
pub fn reservoir_from_rows(rows: &[TaskRow], total_keyspace: i64) -> Reservoir {
    use crate::reservoir::InFlight;
    let keyspace = total_keyspace.max(0) as u64;
    let mut r = Reservoir::new(keyspace);
    let hw = rows
        .iter()
        .filter(|t| !t.speculative && t.len > 0)
        .map(|t| (t.offset + t.len).max(0) as u64)
        .max()
        .unwrap_or(0);
    r.dispatch_hw = hw.min(keyspace);
    for t in rows {
        if t.len <= 0 {
            continue;
        }
        let start = t.offset.max(0) as u64;
        let end = (t.offset + t.len).max(0) as u64;
        match t.state.as_str() {
            "done" => r.mark_exhausted(KeyRange::new(start, end)),
            "running" => {
                let consumed = ((t.len as f64) * t.progress.clamp(0.0, 1.0)).floor() as i64;
                let prog_off = (t.offset + consumed).max(0) as u64;
                r.in_flight.push(InFlight {
                    id: t.id,
                    range: KeyRange::new(start, end),
                    progress_offset: prog_off.clamp(start, end),
                    speculative: t.speculative,
                    parent: t.parent_task_id,
                });
            }
            _ => {}
        }
    }
    r
}

/// Cold-rate sizing fallback: the observed per-job EMA max if any live chunk has
/// a positive sample, else the conservative cold default (≥1 so a draw always
/// makes progress — never a zero-width chunk).
pub fn pick_rate(observed_max: Option<u64>, cold_rate: u64) -> u64 {
    match observed_max {
        Some(s) if s > 0 => s,
        _ => cold_rate.max(1),
    }
}

// ===========================================================================
// Wiring-level pure-property suite (appended from reservoir_scheduler_tests.rs):
// fan-out-width-vs-fairness (§4 TOP RISK), materialization round-trip,
// speculative gating / I2, cancel-the-loser no-gap, cold-rate sizing.
// ===========================================================================
#[cfg(test)]
mod sched_tests {
    use std::collections::{HashMap, HashSet, VecDeque};
    use uuid::Uuid;

    use crate::fairness::Quota;
    use crate::fill_plan::{
        pick_rate, plan_fill_pass, reservoir_from_rows, Assignment, JobSlot, Sizing, TaskRow,
    };
    use crate::reservoir::{chunk_len, ChunkId, InFlight, KeyRange, Reservoir};
    use flamejob_api::FanoutMode;

    // -----------------------------------------------------------------------
    // Seeded deterministic PRNG (SplitMix64) — same style as the coverage suite.
    // -----------------------------------------------------------------------
    struct Rng {
        state: u64,
    }
    impl Rng {
        fn new(seed: u64) -> Self {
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
        fn below(&mut self, n: u64) -> u64 {
            if n == 0 {
                0
            } else {
                self.next_u64() % n
            }
        }
        fn range_incl(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.below(hi - lo + 1)
        }
    }

    fn uid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    /// Deterministic chunk-id minter for the pure planner (production uses
    /// `Uuid::new_v4`).
    fn minter(start: u128) -> impl FnMut() -> ChunkId {
        let mut n = start;
        move || {
            n += 1;
            Uuid::from_u128(n)
        }
    }

    fn sizing() -> Sizing {
        Sizing {
            target_secs: 900,
            min_len: 16,
            max_len: 1 << 20,
        }
    }

    /// A `Spread` JobSlot with a full reservoir of width `k`, no pending, no seed.
    fn job(id: u128, group: &str, k: u64, allowed: Option<Vec<Uuid>>) -> JobSlot {
        JobSlot {
            job_id: uid(id),
            group: group.to_string(),
            priority: 100,
            created_at: id as i64,
            fanout: FanoutMode::Spread,
            allowed_agents: allowed,
            rate: 10, // 10 * 900 = 9000, clamped into [16, 1<<20]
            pending: VecDeque::new(),
            reservoir: Reservoir::new(k),
            in_flight_seed: 0,
            reslice_ready: false,
        }
    }

    fn eligible_free_of(allowed: Option<&Vec<Uuid>>, free: &HashMap<Uuid, u32>) -> u32 {
        match allowed {
            None => free.values().copied().sum(),
            Some(set) => set.iter().filter_map(|a| free.get(a)).copied().sum(),
        }
    }

    // =======================================================================
    // 1. FAN-OUT WIDTH vs FAIRNESS — the build-plan §4 TOP RISK.
    // =======================================================================

    /// A lone Spread job with a large reservoir fans out to fill every free
    /// eligible slot in one pass (fan-out at t=0), bounded by capacity.
    #[test]
    fn spread_fans_out_to_all_free_slots() {
        let mut jobs = vec![job(1, "", 10_000_000, None)];
        let free = HashMap::from([(uid(10), 3u32), (uid(11), 3), (uid(12), 2)]); // 8 free
        let assigns = plan_fill_pass(
            &mut jobs,
            &free,
            &HashMap::new(),
            sizing(),
            0.90,
            8,
            minter(0),
        );
        assert_eq!(
            assigns.len(),
            8,
            "fan-out must fill every free slot up to capacity"
        );
        assert_no_double_assign(&assigns, &free);
        assert_job_ranges_disjoint_or_parent_spec(&assigns);
    }

    /// `Single` caps the job at exactly one in-flight chunk regardless of free slots.
    #[test]
    fn single_caps_job_at_one_inflight() {
        let mut jobs = vec![job(1, "", 10_000_000, None)];
        jobs[0].fanout = FanoutMode::Single;
        let free = HashMap::from([(uid(10), 4u32), (uid(11), 4)]);
        let assigns = plan_fill_pass(
            &mut jobs,
            &free,
            &HashMap::new(),
            sizing(),
            0.90,
            8,
            minter(0),
        );
        assert_eq!(assigns.len(), 1, "single mode: at most one chunk in flight");

        // With a chunk already in flight, single yields nothing this pass.
        let mut jobs2 = vec![job(1, "", 10_000_000, None)];
        jobs2[0].fanout = FanoutMode::Single;
        jobs2[0].in_flight_seed = 1;
        let assigns2 = plan_fill_pass(
            &mut jobs2,
            &free,
            &HashMap::new(),
            sizing(),
            0.90,
            8,
            minter(0),
        );
        assert!(
            assigns2.is_empty(),
            "single mode with one in flight places nothing"
        );
    }

    /// Eligibility is respected: a job never gets a slot on an agent outside its
    /// server-derived allowed set, and its placements ≤ its eligible free slots.
    #[test]
    fn eligibility_is_respected_and_bounds_width() {
        let allowed = vec![uid(10), uid(11)];
        let mut jobs = vec![job(1, "", 10_000_000, Some(allowed.clone()))];
        // Free slots on allowed (A,B) AND ineligible (C,D).
        let free = HashMap::from([(uid(10), 2u32), (uid(11), 1), (uid(12), 5), (uid(13), 5)]);
        let assigns = plan_fill_pass(
            &mut jobs,
            &free,
            &HashMap::new(),
            sizing(),
            0.90,
            32,
            minter(0),
        );
        // Only 3 eligible free slots (A:2 + B:1) despite 10 C/D slots.
        assert_eq!(
            assigns.len(),
            3,
            "width bounded by eligible free slots, not total"
        );
        for a in &assigns {
            assert!(
                allowed.contains(&a.agent_id),
                "assignment landed on an ineligible agent {:?}",
                a.agent_id
            );
        }
        assert_no_double_assign(&assigns, &free);
    }

    /// A group's fair-share ceiling bounds total placements to that group (the
    /// `fair_share_budget` half of `min(eligible_free, fair_share_budget)`). The
    /// decision goes THROUGH `select_job`.
    #[test]
    fn fairness_ceiling_bounds_group_width() {
        // Group A ceil 2, group B uncapped; both have a big-reservoir job; ample free.
        let mut jobs = vec![job(1, "A", 10_000_000, None), job(2, "B", 10_000_000, None)];
        let free = HashMap::from([(uid(10), 10u32)]);
        let quotas = HashMap::from([(
            "A".to_string(),
            Quota {
                weight: 100.0,
                floor: 0,
                ceil: Some(2),
            },
        )]);
        let assigns = plan_fill_pass(&mut jobs, &free, &quotas, sizing(), 0.90, 10, minter(0));
        let a_count = assigns.iter().filter(|a| a.job_id == uid(1)).count();
        let b_count = assigns.iter().filter(|a| a.job_id == uid(2)).count();
        assert_eq!(a_count, 2, "group A capped at its ceiling of 2");
        assert_eq!(b_count, 8, "group B takes the remaining capacity (10 - 2)");
        assert_eq!(assigns.len(), 10);
    }

    /// Randomized property sweep: across many seeds the pass never double-assigns
    /// a slot, never exceeds capacity, respects eligibility, keeps a job within
    /// its eligible free slots, keeps every ceiled group within seed+ceil, and
    /// overlaps in-flight ranges only within a parent↔speculative pair.
    #[test]
    fn randomized_fanout_width_vs_fairness() {
        for seed in 0..1500u64 {
            let mut rng = Rng::new(seed.max(1));
            let n_agents = rng.range_incl(1, 6) as usize;
            let agents: Vec<Uuid> = (0..n_agents).map(|i| uid(1000 + i as u128)).collect();
            let mut free: HashMap<Uuid, u32> = HashMap::new();
            for a in &agents {
                free.insert(*a, rng.range_incl(0, 4) as u32);
            }
            let total_free: u32 = free.values().sum();

            let groups = ["", "A", "B"];
            let n_jobs = rng.range_incl(1, 4) as usize;
            let mut jobs: Vec<JobSlot> = Vec::new();
            for j in 0..n_jobs {
                let g = groups[rng.below(groups.len() as u64) as usize];
                let k = match rng.below(4) {
                    0 => 0,
                    1 => rng.range_incl(1, 200),
                    _ => rng.range_incl(200, 2_000_000),
                };
                // Eligibility: unrestricted, or a random subset of agents.
                let allowed = if rng.below(2) == 0 {
                    None
                } else {
                    let mut set: Vec<Uuid> = agents
                        .iter()
                        .copied()
                        .filter(|_| rng.below(2) == 0)
                        .collect();
                    set.sort();
                    set.dedup();
                    Some(set)
                };
                let mut js = job(10 + j as u128, g, k, allowed);
                js.fanout = if rng.below(4) == 0 {
                    FanoutMode::Single
                } else {
                    FanoutMode::Spread
                };
                js.in_flight_seed = rng.range_incl(0, 2) as i64;
                js.rate = rng.range_incl(0, 50_000);
                jobs.push(js);
            }

            // Quotas: sometimes cap A.
            let mut quotas: HashMap<String, Quota> = HashMap::new();
            if rng.below(2) == 0 {
                quotas.insert(
                    "A".to_string(),
                    Quota {
                        weight: 100.0,
                        floor: 0,
                        ceil: Some(rng.range_incl(0, 3) as i64),
                    },
                );
            }

            let total_seed: i64 = jobs.iter().map(|j| j.in_flight_seed).sum();
            let capacity = (total_seed as u64 + rng.range_incl(0, 10)) as usize;

            // Snapshot per-job eligible free slots and allowed sets BEFORE the pass.
            let elig_before: HashMap<Uuid, u32> = jobs
                .iter()
                .map(|j| (j.job_id, eligible_free_of(j.allowed_agents.as_ref(), &free)))
                .collect();
            let allowed_of: HashMap<Uuid, Option<Vec<Uuid>>> = jobs
                .iter()
                .map(|j| (j.job_id, j.allowed_agents.clone()))
                .collect();
            let fanout_of: HashMap<Uuid, FanoutMode> =
                jobs.iter().map(|j| (j.job_id, j.fanout)).collect();
            let seed_of: HashMap<Uuid, i64> =
                jobs.iter().map(|j| (j.job_id, j.in_flight_seed)).collect();
            let group_of: HashMap<Uuid, String> =
                jobs.iter().map(|j| (j.job_id, j.group.clone())).collect();

            let assigns = plan_fill_pass(
                &mut jobs,
                &free,
                &quotas,
                sizing(),
                0.90,
                capacity,
                minter(seed as u128 * 100_000),
            );

            let ctx = format!("seed={seed} total_free={total_free} capacity={capacity}");

            // Capacity bound.
            assert!(
                total_seed + assigns.len() as i64 <= capacity as i64,
                "capacity exceeded. {ctx}"
            );

            // No slot double-assigned (per agent).
            assert_no_double_assign(&assigns, &free);

            // Per-job: eligibility respected + width ≤ eligible free slots at start.
            let mut per_job: HashMap<Uuid, u32> = HashMap::new();
            for a in &assigns {
                let allowed = &allowed_of[&a.job_id];
                if let Some(set) = allowed {
                    assert!(
                        set.contains(&a.agent_id),
                        "ineligible agent assignment. {ctx}"
                    );
                }
                *per_job.entry(a.job_id).or_insert(0) += 1;
            }
            for (jid, n) in &per_job {
                assert!(
                    *n <= elig_before[jid],
                    "job {jid:?} got {n} > eligible_free {}. {ctx}",
                    elig_before[jid]
                );
                // Single caps seed+placed ≤ 1.
                if matches!(fanout_of[jid], FanoutMode::Single) {
                    assert!(
                        seed_of[jid] + *n as i64 <= 1,
                        "single job {jid:?} exceeded one in flight. {ctx}"
                    );
                }
            }

            // Fair-share: every ceiled group stays within seed + ceil.
            for (g, q) in &quotas {
                if let Some(ceil) = q.ceil {
                    let seed_g: i64 = seed_of
                        .iter()
                        .filter(|(jid, _)| &group_of[jid] == g)
                        .map(|(_, s)| *s)
                        .sum();
                    let placed_g: i64 =
                        assigns.iter().filter(|a| &group_of[&a.job_id] == g).count() as i64;
                    // The pass may add nothing beyond the ceil; a group already over
                    // a (since-lowered) ceil simply gets zero placements this pass.
                    let headroom = (ceil - seed_g).max(0);
                    assert!(
                        placed_g <= headroom,
                        "group {g} placed {placed_g} > headroom {headroom} (seed {seed_g}, ceil {ceil}). {ctx}"
                    );
                }
            }

            // In-flight range overlap only within a parent↔speculative pair.
            assert_job_ranges_disjoint_or_parent_spec(&assigns);
        }
    }

    fn assert_no_double_assign(assigns: &[Assignment], free: &HashMap<Uuid, u32>) {
        let mut used: HashMap<Uuid, u32> = HashMap::new();
        for a in assigns {
            *used.entry(a.agent_id).or_insert(0) += 1;
        }
        for (agent, n) in &used {
            let cap = free.get(agent).copied().unwrap_or(0);
            assert!(
                *n <= cap,
                "agent {agent:?} assigned {n} chunks but had only {cap} free slots"
            );
        }
    }

    /// Among one job's pass assignments, non-speculative ranges are pairwise
    /// disjoint; a speculative range may overlap only its named parent's range.
    fn assert_job_ranges_disjoint_or_parent_spec(assigns: &[Assignment]) {
        let by_job: HashSet<Uuid> = assigns.iter().map(|a| a.job_id).collect();
        for jid in by_job {
            let group: Vec<&Assignment> = assigns.iter().filter(|a| a.job_id == jid).collect();
            for i in 0..group.len() {
                for j in (i + 1)..group.len() {
                    let a = group[i];
                    let b = group[j];
                    let ov = a.range.intersect(&b.range).map_or(0, |r| r.len());
                    if ov > 0 {
                        let ok = (a.speculative && a.parent == Some(b.chunk_id))
                            || (b.speculative && b.parent == Some(a.chunk_id));
                        assert!(
                            ok,
                            "unexpected intra-job overlap {:?} vs {:?}",
                            (a.range.start, a.range.end),
                            (b.range.start, b.range.end)
                        );
                    }
                }
            }
        }
    }

    // =======================================================================
    // 2. MATERIALIZATION ROUND-TRIP — reservoir_from_rows.
    // =======================================================================

    #[test]
    fn materialization_reconstructs_regions() {
        // K=1000. done [0,200), running non-spec [200,600) at 50% (prog_off 400),
        // reservoir tail [600,1000).
        let rows = vec![
            TaskRow {
                id: uid(1),
                offset: 0,
                len: 200,
                progress: 1.0,
                state: "done".into(),
                speculative: false,
                parent_task_id: None,
            },
            TaskRow {
                id: uid(2),
                offset: 200,
                len: 400,
                progress: 0.5,
                state: "running".into(),
                speculative: false,
                parent_task_id: None,
            },
        ];
        let r = reservoir_from_rows(&rows, 1000);
        assert_eq!(
            r.dispatch_hw, 600,
            "dispatch_hw = MAX(offset+len) over non-spec"
        );
        assert_eq!(r.reservoir_len(), 400);
        assert_eq!(
            r.exhausted.covered_len(),
            200,
            "exhausted = union of done ranges"
        );
        assert_eq!(r.in_flight.len(), 1);
        assert_eq!(
            r.in_flight[0].progress_offset, 400,
            "offset + floor(len*progress)"
        );
        assert!(r.covers_keyspace(), "I1 holds on a tiling row set");
        assert!(r.carve_ahead_ok());
    }

    #[test]
    fn materialization_speculative_pair_round_trip() {
        // K=1000. One running parent [0,1000) at 10% (prog_off 100), and a
        // speculative child [800,1000) carved off it — ahead of the parent cursor.
        let rows = vec![
            TaskRow {
                id: uid(1),
                offset: 0,
                len: 1000,
                progress: 0.10,
                state: "running".into(),
                speculative: false,
                parent_task_id: None,
            },
            TaskRow {
                id: uid(2),
                offset: 800,
                len: 200,
                progress: 0.0,
                state: "running".into(),
                speculative: true,
                parent_task_id: Some(uid(1)),
            },
        ];
        let r = reservoir_from_rows(&rows, 1000);
        // Speculative row (end 1000) must NOT advance the cursor beyond the parent.
        assert_eq!(
            r.dispatch_hw, 1000,
            "non-spec parent end sets hw; spec doesn't exceed it"
        );
        assert!(!r.has_reservoir());
        assert_eq!(r.in_flight.len(), 2);
        assert!(
            r.covers_keyspace(),
            "parent covers [0,1000); union is whole"
        );
        assert!(
            r.carve_ahead_ok(),
            "child start 800 > parent progress 100 (I2)"
        );
    }

    #[test]
    fn materialization_random_tiling_covers_keyspace() {
        for seed in 0..1000u64 {
            let mut rng = Rng::new(seed.max(1));
            let k = rng.range_incl(1, 50_000);
            // Tile [0,K) into contiguous pieces; assign each a state.
            let n = rng.range_incl(1, 20);
            let mut cuts: Vec<u64> = (0..n).map(|_| rng.range_incl(0, k)).collect();
            cuts.push(0);
            cuts.push(k);
            cuts.sort_unstable();
            cuts.dedup();
            let pieces: Vec<(u64, u64)> = cuts.windows(2).map(|w| (w[0], w[1])).collect();

            let mut rows: Vec<TaskRow> = Vec::new();
            let mut max_end_nonspec = 0u64;
            // Decide a dispatched frontier: the first `d` pieces are dispatched
            // (done/running); the rest stay reservoir (no row).
            let d = rng.below(pieces.len() as u64 + 1) as usize;
            for (i, (s, e)) in pieces.iter().enumerate() {
                if i >= d {
                    break; // remainder is the reservoir tail
                }
                let running = rng.below(2) == 0;
                rows.push(TaskRow {
                    id: uid(100 + i as u128),
                    offset: *s as i64,
                    len: (*e - *s) as i64,
                    progress: if running {
                        rng.range_incl(0, 100) as f64 / 100.0
                    } else {
                        1.0
                    },
                    state: if running {
                        "running".into()
                    } else {
                        "done".into()
                    },
                    speculative: false,
                    parent_task_id: None,
                });
                max_end_nonspec = max_end_nonspec.max(*e);
            }
            let r = reservoir_from_rows(&rows, k as i64);
            assert_eq!(
                r.dispatch_hw, max_end_nonspec,
                "seed={seed}: dispatch_hw must be the dispatched frontier"
            );
            assert!(
                r.covers_keyspace(),
                "seed={seed}: reconstructed reservoir must cover [0,{k})"
            );
            assert!(r.carve_ahead_ok(), "seed={seed}");
        }
    }

    // =======================================================================
    // 3. SPECULATIVE GATING + I2.
    // =======================================================================

    #[test]
    fn no_carve_at_or_past_shield_frac() {
        let mut r = Reservoir::new(1000);
        let parent = uid(1);
        r.draw(parent, 1000, 1, 1000, 1000).unwrap(); // one chunk [0,1000)
        r.update_progress(parent, 50);
        // Below the shield: a carve is planned.
        assert!(r.plan_speculative(uid(2), 10, 90, 16, 500, 0.90).is_some());
        // Push searched fraction to the shield → refused.
        r.mark_exhausted(KeyRange::new(0, 901));
        assert!(r.searched_fraction() >= 0.90);
        assert!(r.plan_speculative(uid(3), 10, 90, 16, 500, 0.90).is_none());
    }

    #[test]
    fn carve_strictly_ahead_of_parent_progress() {
        let mut r = Reservoir::new(1000);
        let parent = uid(1);
        r.draw(parent, 1000, 1, 1000, 1000).unwrap();
        r.update_progress(parent, 300);
        let spec = r
            .plan_speculative(uid(2), 1, 100, 16, 100, 0.90)
            .expect("carve");
        assert!(
            spec.range.start > 300,
            "I2: carve must start strictly ahead of cursor 300"
        );
        assert_eq!(spec.range.end, 1000);
        r.insert_speculative(spec);
        assert!(r.carve_ahead_ok());
    }

    /// The MIN_RUN_SECS / cooldown guard is the IO shell's responsibility,
    /// surfaced to the pure planner as `reslice_ready`. When false, no speculative
    /// placement is made even though a re-sliceable parent exists and the
    /// reservoir is dry.
    #[test]
    fn min_run_secs_guard_gates_speculation_via_reslice_ready() {
        let make = |ready: bool| {
            let mut js = job(1, "", 1000, None);
            // Dry reservoir with one long-running non-spec parent.
            js.reservoir = Reservoir::new(1000);
            js.reservoir.dispatch_hw = 1000;
            js.reservoir.in_flight.push(InFlight {
                id: uid(99),
                range: KeyRange::new(0, 1000),
                progress_offset: 100,
                speculative: false,
                parent: None,
            });
            js.reslice_ready = ready;
            js.in_flight_seed = 1; // the parent
            js
        };
        let free = HashMap::from([(uid(10), 1u32)]);

        // Guard NOT satisfied → no speculative assignment.
        let mut jobs = vec![make(false)];
        let a0 = plan_fill_pass(
            &mut jobs,
            &free,
            &HashMap::new(),
            sizing(),
            0.90,
            4,
            minter(0),
        );
        assert!(
            a0.is_empty(),
            "reslice_ready=false must block the carve (MIN_RUN_SECS)"
        );

        // Guard satisfied → exactly one speculative carve, ahead of the parent.
        let mut jobs = vec![make(true)];
        let a1 = plan_fill_pass(
            &mut jobs,
            &free,
            &HashMap::new(),
            sizing(),
            0.90,
            4,
            minter(0),
        );
        assert_eq!(a1.len(), 1, "reslice_ready=true yields one carve");
        assert!(a1[0].speculative);
        assert_eq!(a1[0].parent, Some(uid(99)));
        assert!(
            a1[0].range.start > 100,
            "carve ahead of parent progress (I2)"
        );
    }

    // =======================================================================
    // 4. CANCEL-THE-LOSER — bounded overlap, zero gap.
    // =======================================================================

    #[test]
    fn cancel_loser_parent_wins_no_gap() {
        // Parent [0,1000); speculative tail carved; parent reaches the carve point
        // and wins → cancel the speculative loser. No gap, bounded overlap.
        let mut r = Reservoir::new(1000);
        let parent = uid(1);
        r.draw(parent, 1000, 1, 1000, 1000).unwrap();
        r.update_progress(parent, 200);
        let spec = r
            .plan_speculative(uid(2), 1, 200, 16, 200, 0.90)
            .expect("carve");
        let m = spec.range.start;
        r.insert_speculative(spec);
        assert!(r.covers_keyspace() && r.carve_ahead_ok());

        // Overlap is bounded to the speculative tail [M,1000).
        let overlap = 1000 - m;
        assert_eq!(
            spec.range.len(),
            overlap,
            "overlap bounded to the carved tail"
        );

        // Parent advances up to and past M (it is winning the tail).
        r.update_progress(parent, m);
        // Cancel the speculative loser: its searched head [M, spec.progress) is
        // exhausted; the live parent still covers [M,1000) → no gap.
        r.cancel(spec.id);
        assert!(
            r.covers_keyspace(),
            "no gap after cancelling the speculative loser"
        );
        // Parent finishes the whole range.
        r.complete(parent);
        assert!(r.is_complete() && r.covers_keyspace());
    }

    #[test]
    fn cancel_loser_speculative_wins_no_gap() {
        // Speculative tail wins the race; cancel the parent's overlapping remainder.
        // The parent's head [0,M) is already exhausted by the time its cursor hits
        // M, so cancelling at M forfeits no searched work and leaves no gap.
        let mut r = Reservoir::new(1000);
        let parent = uid(1);
        r.draw(parent, 1000, 1, 1000, 1000).unwrap();
        r.update_progress(parent, 100);
        let spec = r
            .plan_speculative(uid(2), 1, 300, 16, 300, 0.90)
            .expect("carve");
        let m = spec.range.start;
        r.insert_speculative(spec);

        // Parent progresses to M (its head [0,M) searched); speculative is ahead.
        r.update_progress(parent, m);
        r.update_progress(spec.id, 1000); // spec finished the tail
                                          // Cancel the parent loser at M: exhausts [0,M); spec completes [M,1000).
        r.cancel(parent);
        assert!(
            r.covers_keyspace(),
            "parent-head [0,M) covers up to the winner's start"
        );
        r.complete(spec.id);
        assert!(
            r.is_complete() && r.covers_keyspace(),
            "spec tail completes the keyspace"
        );
    }

    // =======================================================================
    // 5. COLD-RATE SIZING FALLBACK.
    // =======================================================================

    #[test]
    fn pick_rate_uses_cold_default_then_reweights() {
        let cold = 1_000u64;
        // No sample / zero sample → conservative cold default.
        assert_eq!(pick_rate(None, cold), cold);
        assert_eq!(pick_rate(Some(0), cold), cold);
        // cold_rate floored at 1 so a draw always advances.
        assert_eq!(pick_rate(None, 0), 1);
        // A real observed sample re-weights off the cold default.
        assert_eq!(pick_rate(Some(5_000), cold), 5_000);
    }

    #[test]
    fn first_chunk_sized_by_cold_rate_then_observed() {
        let (target, min, max) = (900u64, 16u64, 1u64 << 20);
        let cold = 1_000u64;

        // First chunk, no EMA: sized by the cold default.
        let r0 = pick_rate(None, cold);
        let mut res = Reservoir::new(10_000_000);
        let c0 = res.draw(uid(1), r0, target, min, max).unwrap();
        assert_eq!(
            c0.range.len(),
            chunk_len(cold, target, min, max),
            "first chunk uses the conservative cold default"
        );

        // After telemetry yields an observed rate, sizing re-weights to it.
        let observed = 25u64;
        let r1 = pick_rate(Some(observed), cold);
        assert_eq!(r1, observed);
        let c1 = res.draw(uid(2), r1, target, min, max).unwrap();
        assert_eq!(
            c1.range.len(),
            chunk_len(observed, target, min, max),
            "subsequent chunks re-weight to the observed EMA"
        );
        assert_ne!(
            chunk_len(cold, target, min, max),
            chunk_len(observed, target, min, max),
            "the two sizings genuinely differ (cold default is not the observed rate)"
        );
    }
}

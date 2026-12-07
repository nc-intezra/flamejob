//! Pure, provider-agnostic cloud-pool scaling decision (flamejob cloud
//! autoscaler, PR1). The loop in `crate::cloud::scaler` supplies a live demand
//! snapshot per cloud pool; this module decides *how many* instances to launch
//! or terminate. Pure, so it is unit-tested without a driver, DB, or clock —
//! the same split used by `crate::fairness` and `crate::preempt`.
//!
//! Model (per `claude/flamejob-cloud-provider-landscape.md` §1b, queue-driven
//! autoscaling):
//!
//! - **Unmet demand** = `pending_chunks - free_slots`. When positive, grow the
//!   owned fleet by that many instances (each instance adds `gpus_per_instance`
//!   slots; the loop passes demand already expressed in instance units).
//! - **Idle slack** (no unmet demand and owned capacity sitting free) → shrink
//!   back toward `min`, releasing at most the idle instances.
//! - The result is always clamped to `[min, max]`, and the fleet never scales
//!   below `min` (a warm floor) nor above `max` (the cost ceiling).
//!
//! The planner works in whole instances. Wall-clock guards that cannot be
//! expressed as counts — per-instance minimum lifetime before termination, and
//! a per-pool cooldown between scaling actions — live in the loop, which owns
//! the clock; `plan_scaling` is deliberately clock-free.

/// Live snapshot of one cloud-backed pool, in **instance units**. The loop
/// converts raw chunk/slot counts to instances (dividing by
/// `gpus_per_instance`) before calling the planner, so every field here counts
/// whole instances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolDemand {
    /// Pending chunks this pool's agents are eligible to run, in instance units
    /// (ceil-divided by GPUs/instance by the caller).
    pub pending: i64,
    /// Free GPU slots currently available in this pool, in instance units.
    pub free: i64,
    /// Cloud instances this autoscaler currently owns for this pool
    /// (reconciled against the driver's live list each tick).
    pub owned: i64,
    /// Warm floor: never scale below this many owned instances.
    pub min: i64,
    /// Cost ceiling: never scale above this many owned instances.
    pub max: i64,
}

/// What to do this tick: counts of instances to add / remove. Exactly one of
/// the two is non-zero (or both zero for a no-op).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalingPlan {
    pub launch: i64,
    pub terminate: i64,
}

impl ScalingPlan {
    pub const NOOP: ScalingPlan = ScalingPlan {
        launch: 0,
        terminate: 0,
    };
    pub fn is_noop(&self) -> bool {
        self.launch == 0 && self.terminate == 0
    }
}

/// Decide the scaling action for one pool from its demand snapshot.
///
/// Returns the delta as launch/terminate counts. Guarantees:
/// - the resulting owned count lands within `[min, max]` (min clamped not above
///   max defensively);
/// - growth never exceeds unmet demand;
/// - shrink never releases more than the idle (free) owned capacity;
/// - a healthy steady state (demand met, no idle slack, within bounds) is a
///   no-op.
pub fn plan_scaling(d: &PoolDemand) -> ScalingPlan {
    // The cost ceiling `max` dominates: a misconfigured `min > max` is clamped
    // down to `max`, never the other way, so a bad config can't overspend.
    let max = d.max.max(0);
    let min = d.min.clamp(0, max);

    // Unmet demand this pool's current free capacity cannot cover.
    let deficit = d.pending - d.free;

    let desired = if deficit > 0 {
        // Grow by exactly the unmet demand.
        d.owned + deficit
    } else {
        // No unmet demand. Release only capacity that is idle *beyond* what
        // pending work needs (free and pending can coexist for a tick while the
        // scheduler places chunks — those free slots are about to be used, not
        // idle), and never more than we own.
        let surplus = (d.free - d.pending).max(0);
        d.owned - surplus.min(d.owned)
    };

    let desired = desired.clamp(min, max);
    let delta = desired - d.owned;
    if delta > 0 {
        ScalingPlan {
            launch: delta,
            terminate: 0,
        }
    } else if delta < 0 {
        ScalingPlan {
            launch: 0,
            terminate: -delta,
        }
    } else {
        ScalingPlan::NOOP
    }
}

// ---------------------------------------------------------------------------
// Job-scoped burst demand (v2.7.0 Phase 3)
// ---------------------------------------------------------------------------
//
// Steady-state scaling (above) tracks a *pool's* aggregate queue demand. A job
// burst (`POST /jobs/{id}/scale` with a `burst` block) adds a *second*,
// job-scoped demand term on top: the job's undispatched reservoir, expressed in
// instance units, clamped by the per-job instance cap and the per-job spend cap,
// and zeroed entirely when the job's hashlist is sensitive (un-burstable).
//
// These stay pure (no driver/DB/clock) so they unit-test like `plan_scaling`.
// The reservoir chunk count is supplied by the scheduler — it is the frozen
// `reservoir::Reservoir::remaining_chunks(chunk_len)` signal, computed where the
// keyspace K lives — and the two cost ceilings (per-pool `max`, per-job spend)
// are applied here and in `plan_scaling`'s clamp respectively.

/// How many instances a job's burst asks of its target cloud pool, after every
/// per-job guard. Pure.
///
/// - `reservoir_chunks` — the job's `reservoir.remaining_chunks(chunk_len)`: how
///   many target-duration chunks its undispatched keyspace would take. This is
///   the raw burst demand signal.
/// - `job_pending_in_pool` — the job's OWN chunks already counted in the pool's
///   aggregate `PoolDemand.pending`. Subtracted so a chunk is never counted
///   twice (the double-counting guard the build plan §2 mandates). In the
///   reservoir model drawn chunks are `running`, not `pending`, so this is
///   usually 0 — but subtracting it is correct and cheap, and matters for a job
///   that also has resumed/pending tail rows.
/// - `max_instances` — the request's per-job instance cap.
/// - `spend_cap_instances` — instances the per-job `max_spend` can afford (see
///   [`spend_cap_instances`]); `i64::MAX` when price is unknown / uncapped.
/// - `sensitive` — the hashlist's sensitivity flag; `true` ⇒ un-burstable ⇒ 0.
///
/// Returns the clamped, non-negative extra-instance demand for this job.
pub fn job_burst_instances(
    reservoir_chunks: u64,
    job_pending_in_pool: i64,
    max_instances: i64,
    spend_cap_instances: i64,
    sensitive: bool,
) -> i64 {
    if sensitive {
        // Un-burstable: a sensitive hashlist must never reach a rented GPU.
        return 0;
    }
    // Saturate the (u64) chunk count into i64 range before signed arithmetic;
    // keyspace/chunk counts are tiny next to i64::MAX, this is just defensive.
    let raw = reservoir_chunks.min(i64::MAX as u64) as i64;
    let net = (raw - job_pending_in_pool.max(0)).max(0);
    net.min(max_instances.max(0))
        .min(spend_cap_instances.max(0))
}

/// How many instances a per-job `max_spend` budget can afford.
///
/// A launched burst instance is guaranteed to live at least its minimum lifetime
/// (so a spin-up is never paid only to be killed), so the budget must cover
/// `usd_per_hour * (min_lifetime_secs / 3600)` per instance. Returns the whole
/// number of instances the budget covers at that floor.
///
/// Price-unknown escape hatch: when `usd_per_hour <= 0` (not configured) or
/// `min_lifetime_secs == 0`, there is no price floor to divide by, so the spend
/// cap cannot bind — returns `i64::MAX` (uncapped by price; the per-job
/// `max_instances` and the per-pool `max` still bound the launch). Documented,
/// not silent: `GET /cloud/status` and the launch audit record the estimate.
pub fn spend_cap_instances(max_spend: f64, usd_per_hour: f64, min_lifetime_secs: u64) -> i64 {
    if !max_spend.is_finite() || max_spend <= 0.0 {
        // No budget ⇒ no burst instances affordable.
        return 0;
    }
    if usd_per_hour <= 0.0 || min_lifetime_secs == 0 {
        // Unknown price ⇒ not price-capped (other ceilings still apply).
        return i64::MAX;
    }
    let floor_cost = usd_per_hour * (min_lifetime_secs as f64 / 3600.0);
    if floor_cost <= 0.0 {
        return i64::MAX;
    }
    let n = (max_spend / floor_cost).floor();
    if !n.is_finite() || n <= 0.0 {
        0
    } else if n >= i64::MAX as f64 {
        i64::MAX
    } else {
        n as i64
    }
}

/// Decide a pool's scaling action with a job-scoped burst demand folded in.
///
/// The burst's extra instance demand (from [`job_burst_instances`], already
/// guarded + clamped per job) is added to the pool's aggregate `pending`; the
/// result is then fed to the ordinary [`plan_scaling`], so the per-pool `[min,
/// max]` cost ceiling still bounds the launch exactly as in steady state. Pure.
pub fn plan_with_burst(pool: &PoolDemand, extra_burst_instances: i64) -> ScalingPlan {
    let effective = PoolDemand {
        pending: pool.pending.saturating_add(extra_burst_instances.max(0)),
        ..*pool
    };
    plan_scaling(&effective)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(pending: i64, free: i64, owned: i64, min: i64, max: i64) -> PoolDemand {
        PoolDemand {
            pending,
            free,
            owned,
            min,
            max,
        }
    }

    #[test]
    fn grows_by_unmet_demand() {
        // 5 pending, 1 free, own 2 → deficit 4 → launch 4 (→ 6, under max 10).
        assert_eq!(
            plan_scaling(&d(5, 1, 2, 0, 10)),
            ScalingPlan {
                launch: 4,
                terminate: 0
            }
        );
    }

    #[test]
    fn growth_is_capped_at_max() {
        // deficit 8 from owned 2 would want 10, but max is 5 → launch 3.
        assert_eq!(
            plan_scaling(&d(8, 0, 2, 0, 5)),
            ScalingPlan {
                launch: 3,
                terminate: 0
            }
        );
    }

    #[test]
    fn steady_state_is_noop() {
        // demand exactly met (pending == free), no idle beyond, within bounds.
        assert_eq!(plan_scaling(&d(3, 3, 3, 0, 10)), ScalingPlan::NOOP);
    }

    #[test]
    fn releases_idle_down_toward_zero_min() {
        // nothing pending, 3 free of 3 owned, min 0 → terminate all 3.
        assert_eq!(
            plan_scaling(&d(0, 3, 3, 0, 10)),
            ScalingPlan {
                launch: 0,
                terminate: 3
            }
        );
    }

    #[test]
    fn never_shrinks_below_min_floor() {
        // idle would release 4, but min floor is 2 → only terminate 2.
        assert_eq!(
            plan_scaling(&d(0, 4, 4, 2, 10)),
            ScalingPlan {
                launch: 0,
                terminate: 2
            }
        );
    }

    #[test]
    fn grows_from_zero_to_min_even_without_demand() {
        // warm floor: own 0, min 2, no demand → launch 2.
        assert_eq!(
            plan_scaling(&d(0, 0, 0, 2, 10)),
            ScalingPlan {
                launch: 2,
                terminate: 0
            }
        );
    }

    #[test]
    fn only_releases_idle_not_busy_capacity() {
        // own 5, but only 1 free (4 busy), no pending → release just the 1 idle.
        assert_eq!(
            plan_scaling(&d(0, 1, 5, 0, 10)),
            ScalingPlan {
                launch: 0,
                terminate: 1
            }
        );
    }

    #[test]
    fn deficit_with_free_slots_nets_out() {
        // 4 pending, 4 free → no deficit; no idle beyond demand → noop.
        assert_eq!(plan_scaling(&d(4, 4, 4, 0, 10)), ScalingPlan::NOOP);
    }

    #[test]
    fn min_above_max_is_clamped_defensively() {
        // Misconfig min>max: treat max as the floor too, never launch past it.
        let p = plan_scaling(&d(100, 0, 0, 9, 3));
        assert_eq!(p.launch, 3);
        assert_eq!(p.terminate, 0);
    }

    // --- job-scoped burst (Phase 3) ------------------------------------------

    #[test]
    fn burst_demand_clamped_to_max_instances() {
        // reservoir wants 20 chunks but the per-job cap is 4 → 4 (spend uncapped).
        assert_eq!(job_burst_instances(20, 0, 4, i64::MAX, false), 4);
    }

    #[test]
    fn burst_demand_subtracts_already_pending() {
        // 10 reservoir chunks, 3 of the job's chunks already in the pool's
        // aggregate pending → only 7 extra (no double-count), under caps.
        assert_eq!(job_burst_instances(10, 3, 100, i64::MAX, false), 7);
    }

    #[test]
    fn sensitive_hashlist_is_unburstable() {
        // Any reservoir demand, any caps → 0 when the hashlist is sensitive.
        assert_eq!(job_burst_instances(1_000_000, 0, 50, i64::MAX, true), 0);
    }

    #[test]
    fn burst_demand_clamped_to_spend_cap() {
        // Budget affords only 2 instances though the job + per-job cap want more.
        assert_eq!(job_burst_instances(20, 0, 10, 2, false), 2);
    }

    #[test]
    fn burst_demand_never_negative() {
        // More already-pending than reservoir chunks (stale snapshot) → 0, not <0.
        assert_eq!(job_burst_instances(2, 5, 10, i64::MAX, false), 0);
    }

    #[test]
    fn spend_cap_affordable_instances() {
        // $10 budget, $1/hr, 1h floor → 10 instances; $9.50 → 9 (floor).
        assert_eq!(spend_cap_instances(10.0, 1.0, 3600), 10);
        assert_eq!(spend_cap_instances(9.5, 1.0, 3600), 9);
        // 5-minute floor at $1.20/hr costs $0.10/instance → $1 affords 10.
        assert_eq!(spend_cap_instances(1.0, 1.20, 300), 10);
    }

    #[test]
    fn spend_cap_edge_cases() {
        // No budget ⇒ 0 affordable.
        assert_eq!(spend_cap_instances(0.0, 1.0, 3600), 0);
        assert_eq!(spend_cap_instances(-5.0, 1.0, 3600), 0);
        // Unknown price (or zero lifetime floor) ⇒ not price-capped.
        assert_eq!(spend_cap_instances(10.0, 0.0, 3600), i64::MAX);
        assert_eq!(spend_cap_instances(10.0, 1.0, 0), i64::MAX);
        // Budget below one instance's floor cost ⇒ 0.
        assert_eq!(spend_cap_instances(0.05, 1.20, 300), 0);
    }

    #[test]
    fn plan_with_burst_grows_by_folded_demand() {
        // Pool is in steady state (3 pending, 3 free, own 3); a 4-instance burst
        // lifts effective pending to 7 → deficit 4 → launch 4 (under max 10).
        let pool = d(3, 3, 3, 0, 10);
        assert_eq!(
            plan_with_burst(&pool, 4),
            ScalingPlan {
                launch: 4,
                terminate: 0
            }
        );
    }

    #[test]
    fn plan_with_burst_still_bounded_by_pool_max() {
        // A huge burst demand cannot exceed the per-pool cost ceiling (max 5).
        let pool = d(0, 0, 2, 0, 5);
        assert_eq!(
            plan_with_burst(&pool, 100),
            ScalingPlan {
                launch: 3,
                terminate: 0
            }
        );
    }

    #[test]
    fn plan_with_burst_zero_is_plain_scaling() {
        // No burst demand ⇒ identical to the steady-state decision.
        let pool = d(5, 1, 2, 0, 10);
        assert_eq!(plan_with_burst(&pool, 0), plan_scaling(&pool));
    }
}

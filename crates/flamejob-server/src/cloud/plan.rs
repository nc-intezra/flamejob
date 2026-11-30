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
}

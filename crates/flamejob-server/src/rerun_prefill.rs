//! flamejob v2.7.0 Phase 1 — pure helpers for re-run / extend (clone-with-overrides).
//!
//! NEW MODULE: `crates/flamejob-server/src/rerun_prefill.rs`
//!
//! Everything here is **pure** (no clock, no DB, no axum, no GPU), mirroring the
//! posture of `hcargs.rs` and `fairness.rs`: the IO handler in
//! `rerun` (see phase1_rerun.rs) composes these, and the server re-runs
//! `hcargs::validate` on the result exactly as a normal submit. Keeping the
//! transform/keyspace/cap/arity logic here makes it unit-testable without a
//! server crate or Postgres (see phase1_rerun_tests.rs).
//!
//! Design anchors confirmed against the real tree:
//!  - `flamejob_api::{JobConfig, ArgMode}` — the persisted config shape.
//!  - hashcat's keyspace index resets per mask ⇒ there is NO valid parent
//!    `--skip` offset for a re-run, and `--skip`/`--limit` are Managed/DENY in
//!    `hcargs`. So anti-redundancy is a mask/increment transform, never an offset.
//!  - `-O` candidate-length cap is a WARNING surface, never a block.
//!  - A mode change alters positional arity → the handler re-runs
//!    `flamejob_core::attack_argv`; the arity precondition check lives here.

use flamejob_api::{ArgMode, JobConfig};
use flamejob_core::attack::{attack_uses, check_feed_args, check_mask, unsupported_mode, Need};
use uuid::Uuid;

// ===========================================================================
// 1. Override-merge
// ===========================================================================

/// The re-run request body, expressed as **override intent only**. Every field
/// is optional: `Some` replaces the parent's value, `None` inherits it. There is
/// deliberately NO field that names a target agent / pool / group — the server
/// re-derives eligibility via `compute_eligibility`, so the wire cannot pick
/// where the clone runs (invariant I1: server-derived eligibility).
#[derive(Debug, Clone, Default)]
pub struct RerunOverrides {
    /// New attack mode (`-a`). `Some` enables mode escalation (e.g. 3 → 1/6/7).
    pub attack_mode: Option<i16>,
    /// New mask (`-a 3` brute / hybrid mask side). Replaces the parent mask.
    pub mask: Option<String>,
    /// New arg-composition mode. Usually inherited; override to switch a clone
    /// into semi/full-custom.
    pub arg_mode: Option<ArgMode>,
    /// New raw custom command (full/semi-custom provenance). Replaces parent.
    pub custom_raw: Option<String>,
    /// First wordlist. Replaces the parent's, or supplies one when the parent
    /// had none (a mask-only job switching to a wordlist-based attack). An
    /// already-ingested resource UUID (no re-upload).
    pub wordlist_file_id: Option<Uuid>,
    /// Second wordlist for combinator / hybrid modes. Reuses an already-ingested
    /// resource UUID (no re-upload).
    pub wordlist_file_id2: Option<Uuid>,
    /// Replacement rule files, in order. `Some(vec![])` removes them all; `None`
    /// inherits the parent's.
    pub rule_file_ids: Option<Vec<Uuid>>,
    /// Replacement tuning flags (`extra_args`). When `Some`, replaces the
    /// parent's `extra_args` wholesale; when `None`, the parent's are inherited.
    /// Either way the result is re-validated through `hcargs::validate`.
    pub extra_args: Option<Vec<String>>,
    /// Replacement attack settings. `None` keeps the parent's while the attack mode
    /// stays the same; they mean nothing to another mode.
    pub feed_args: Option<Vec<String>>,
    /// The re-run lengthens the parent's mask (`extend_to_len`).
    pub extend: bool,
}

/// Build the clone's `(JobConfig, attack_mode)` by seeding from the parent's
/// persisted config + attack_mode, then applying the body overrides. Pure.
///
/// Resource UUIDs (`wordlist_file_id`, `rule_file_ids`) are **reused** from the
/// parent unless overridden with other already-ingested files — a re-run never
/// re-uploads. The result still passes through `hcargs::validate` in the handler;
/// this function performs no validation.
///
/// Changing any input of a full-custom parent (attack, mask, wordlists, rules,
/// flags or length) without a new command turns the clone into a structured job.
/// A full-custom submit re-derives everything from `custom_raw`, which would
/// silently run the original command again; the parent's stored config already holds
/// the resolved files, mask and flags of that command, so nothing is lost.
pub fn merge_config(
    parent: &JobConfig,
    parent_attack_mode: i16,
    ov: &RerunOverrides,
) -> (JobConfig, i16) {
    let attack_mode = ov.attack_mode.unwrap_or(parent_attack_mode);
    let mut cfg = JobConfig {
        // Reused resource UUIDs — never re-uploaded.
        wordlist_file_id: ov.wordlist_file_id.or(parent.wordlist_file_id),
        wordlist_file_id2: ov.wordlist_file_id2.or(parent.wordlist_file_id2),
        rule_file_ids: ov
            .rule_file_ids
            .clone()
            .unwrap_or_else(|| parent.rule_file_ids.clone()),
        // Override-or-inherit scalars.
        mask: ov.mask.clone().or_else(|| parent.mask.clone()),
        feed_args: match &ov.feed_args {
            Some(f) => f.clone(),
            None if attack_mode == parent_attack_mode => parent.feed_args.clone(),
            None => Vec::new(),
        },
        extra_args: ov
            .extra_args
            .clone()
            .unwrap_or_else(|| parent.extra_args.clone()),
        custom_raw: ov.custom_raw.clone().or_else(|| parent.custom_raw.clone()),
        arg_mode: ov.arg_mode.unwrap_or(parent.arg_mode),
        // A re-run inherits the parent's fan-out policy (no override field).
        fanout: parent.fanout,
        // A clone is a fresh job with its own keyspace; burst is a runtime
        // scaling decision, never inherited into a new submit.
        burst: None,
    };
    let changes_inputs = attack_mode != parent_attack_mode
        || ov.mask.is_some()
        || ov.wordlist_file_id.is_some()
        || ov.wordlist_file_id2.is_some()
        || ov.rule_file_ids.is_some()
        || ov.extra_args.is_some()
        || ov.feed_args.is_some()
        || ov.extend;
    let wants_command = ov.custom_raw.is_some() || ov.arg_mode == Some(ArgMode::FullCustom);
    if changes_inputs && !wants_command && cfg.arg_mode == ArgMode::FullCustom {
        cfg.arg_mode = ArgMode::Structured;
        cfg.custom_raw = None;
    }
    (cfg, attack_mode)
}

// ===========================================================================
// 2. Mask charset model + keyspace (preview K)
// ===========================================================================

/// One parsed mask position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskToken {
    /// A hashcat built-in charset (`?l ?u ?d ?s ?a ?h ?H ?b`).
    Builtin(char),
    /// A custom charset placeholder (`?1 ?2 ?3 ?4`) — cardinality is unknown here
    /// unless the caller supplies it (hashcat `--custom-charsetN`).
    Custom(u8),
    /// A literal character (including an escaped `??`).
    Literal(char),
}

/// Cardinality of a hashcat built-in charset. `None` for an unrecognised code.
pub fn builtin_cardinality(code: char) -> Option<u64> {
    Some(match code {
        'l' | 'u' => 26,
        'd' => 10,
        's' => 33, // 32 printable specials + space
        'a' => 95, // ?l?u?d?s
        'h' | 'H' => 16,
        'b' => 256,
        _ => return None,
    })
}

/// Tokenize a hashcat mask into positions. `?x` with a known code is a charset,
/// `?1..?4` a custom charset, `??` a literal `?`, anything else a literal char.
pub fn parse_mask(mask: &str) -> Vec<MaskToken> {
    let mut out = Vec::new();
    let mut chars = mask.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '?' {
            match chars.next() {
                Some('?') => out.push(MaskToken::Literal('?')),
                Some(code @ ('1'..='4')) => out.push(MaskToken::Custom(code as u8 - b'0')),
                Some(code) if builtin_cardinality(code).is_some() => {
                    out.push(MaskToken::Builtin(code))
                }
                // `?` followed by an unknown code: treat the pair as two literals
                // so the position count stays faithful to hashcat's own parse.
                Some(other) => {
                    out.push(MaskToken::Literal('?'));
                    out.push(MaskToken::Literal(other));
                }
                None => out.push(MaskToken::Literal('?')),
            }
        } else {
            out.push(MaskToken::Literal(c));
        }
    }
    out
}

/// Number of candidate positions in a mask (hashcat's password length for a
/// single-length mask). `?a?a?a` → 3.
pub fn mask_position_count(mask: &str) -> usize {
    parse_mask(mask).len()
}

/// Preview keyspace K for a **single-length** mask: the product of per-position
/// cardinalities, as `u128` to tolerate long masks.
///
/// Returns `None` when the mask uses a custom charset (`?1..?4`) not supplied in
/// `custom_cards`, or when the product would overflow `u128` — in both cases the
/// authoritative K is the hashcat `--keyspace` probe the scheduler already runs
/// at dispatch (see scheduler.rs `prepare_inputs`), and the preview says so.
///
/// NOTE: this is a UX preview, not the dispatch value. hashcat's real
/// `--keyspace` for a mask can differ (it reports the keyspace of a base-loop
/// slice, scaled internally), so the handler labels this "preview K".
pub fn mask_keyspace(mask: &str, custom_cards: &[u64; 4]) -> Option<u128> {
    let mut k: u128 = 1;
    for t in parse_mask(mask) {
        let card: u64 = match t {
            MaskToken::Builtin(code) => builtin_cardinality(code)?,
            MaskToken::Literal(_) => 1,
            MaskToken::Custom(n) => {
                let c = custom_cards[(n - 1) as usize];
                if c == 0 {
                    return None; // undefined custom charset ⇒ indeterminate here
                }
                c
            }
        };
        k = k.checked_mul(card as u128)?;
    }
    Some(k)
}

// ===========================================================================
// 3. Anti-redundancy transform (the key subtlety)
// ===========================================================================

/// How a length extension avoids re-searching the parent's covered space.
///
/// Both forms are expressible with Tuning-category flags only (never `--skip`,
/// which is Managed/DENY and meaningless across a per-mask keyspace reset).
#[derive(Debug, Clone, PartialEq)]
pub enum AntiRedundancyPlan {
    /// A fresh fixed-length mask covering ONLY the new length — no `--increment`,
    /// so lengths `<= parent_len` are never re-emitted. This is the default: it
    /// searches exactly the new-length slice.
    LengthOnlyMask {
        /// The new mask string (e.g. `?a?a?a?a?a?a?a` for length 7).
        mask: String,
        /// Tuning flags to add (empty — a plain fixed-length mask needs none).
        extra_args: Vec<String>,
    },
    /// Keep an incrementing mask but floor the minimum length past the parent's,
    /// so lengths `[parent_len+1, new_len]` run and `[1, parent_len]` are skipped.
    /// Emits `--increment --increment-min <parent_len+1> --increment-max <new_len>`.
    IncrementFrom {
        /// The mask carried to `new_len` positions.
        mask: String,
        /// `parent_len + 1`.
        increment_min: usize,
        /// `new_len`.
        increment_max: usize,
        extra_args: Vec<String>,
    },
}

/// Which anti-redundancy form the operator asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendStyle {
    /// Search only the new length (fixed-length mask, no increment). Default.
    LengthOnly,
    /// Search every length strictly greater than the parent, up to the new length.
    IncrementFrom,
}

/// Outcome of planning a length extension: the plan plus the preview keyspace of
/// exactly the region the re-run will cover, and a provenance line.
#[derive(Debug, Clone)]
pub struct ExtendPreview {
    pub plan: AntiRedundancyPlan,
    /// Preview keyspace covered by THIS re-run (new-length-only, or the sum over
    /// the incremented lengths). `None` ⇒ indeterminate (custom charset/overflow).
    pub new_keyspace: Option<u128>,
    /// e.g. "derived from job #<id>; that job searched keyspace 95^6 = 735091890625".
    pub provenance: String,
}

/// Build a length extension of a **uniform** mask (every position the same token)
/// from `parent_len` to `new_len` positions.
///
/// The common field case — `?a?a?a?a?a?a` (len 6) → length 7. Produces either the
/// length-7-only mask `?a?a?a?a?a?a?a` (no increment) or the increment-from form,
/// and computes the preview K for exactly the covered region. It NEVER auto-emits
/// `--skip`, and the length-only form is explicitly NOT `--increment-max 7`
/// (which would re-search lengths 1..6).
///
/// Errors (as `Err(String)`) when the parent mask is non-uniform (mixed tokens),
/// empty, or `new_len <= parent_len` (not an extension).
pub fn plan_length_extension(
    parent_mask: &str,
    new_len: usize,
    style: ExtendStyle,
    custom_cards: &[u64; 4],
    parent_job_display: &str,
) -> Result<ExtendPreview, String> {
    let toks = parse_mask(parent_mask);
    if toks.is_empty() {
        return Err("parent mask is empty".into());
    }
    let parent_len = toks.len();
    if new_len <= parent_len {
        return Err(format!(
            "new length {new_len} must be greater than the parent's {parent_len} to extend"
        ));
    }
    // Require a uniform mask: every position identical. A mixed mask has no single
    // "unit" to repeat, so the UI must ask for an explicit new mask instead.
    let unit = &toks[0];
    if !toks.iter().all(|t| t == unit) {
        return Err(
            "parent mask is not uniform; supply an explicit mask override to extend".into(),
        );
    }
    let unit_str = render_token(unit);
    let new_mask: String = unit_str.repeat(new_len);

    let parent_k = mask_keyspace(parent_mask, custom_cards);
    let parent_prov = match parent_k {
        Some(k) => format!("{} = {}", pow_sig(unit, parent_len), k),
        None => "an operator-defined keyspace".to_string(),
    };
    let provenance =
        format!("derived from job {parent_job_display}; that job searched keyspace {parent_prov}");

    match style {
        ExtendStyle::LengthOnly => {
            // Covered region = exactly the new length.
            let new_keyspace = mask_keyspace(&new_mask, custom_cards);
            Ok(ExtendPreview {
                plan: AntiRedundancyPlan::LengthOnlyMask {
                    mask: new_mask,
                    extra_args: Vec::new(),
                },
                new_keyspace,
                provenance,
            })
        }
        ExtendStyle::IncrementFrom => {
            let imin = parent_len + 1;
            let imax = new_len;
            // Covered region = sum over lengths [imin, imax] of card^len.
            let per_card = match unit {
                MaskToken::Builtin(code) => builtin_cardinality(*code),
                MaskToken::Literal(_) => Some(1),
                MaskToken::Custom(n) => {
                    let c = custom_cards[(*n - 1) as usize];
                    if c == 0 {
                        None
                    } else {
                        Some(c)
                    }
                }
            };
            let new_keyspace = per_card.and_then(|c| sum_pow_range(c, imin, imax));
            Ok(ExtendPreview {
                plan: AntiRedundancyPlan::IncrementFrom {
                    mask: new_mask,
                    increment_min: imin,
                    increment_max: imax,
                    extra_args: vec![
                        "--increment".into(),
                        "--increment-min".into(),
                        imin.to_string(),
                        "--increment-max".into(),
                        imax.to_string(),
                    ],
                },
                new_keyspace,
                provenance,
            })
        }
    }
}

/// Render a single mask token back to its string form.
fn render_token(t: &MaskToken) -> String {
    match t {
        MaskToken::Builtin(code) => format!("?{code}"),
        MaskToken::Custom(n) => format!("?{n}"),
        MaskToken::Literal('?') => "??".into(),
        MaskToken::Literal(c) => c.to_string(),
    }
}

/// A human "card^len" string for a uniform token, for provenance lines.
fn pow_sig(unit: &MaskToken, len: usize) -> String {
    match unit {
        MaskToken::Builtin(code) => {
            let c = builtin_cardinality(*code).unwrap_or(0);
            format!("{c}^{len}")
        }
        MaskToken::Literal(_) => format!("1^{len}"),
        MaskToken::Custom(n) => format!("|?{n}|^{len}"),
    }
}

/// Sum of `base^len` for len in [lo, hi], as `u128`; `None` on overflow.
fn sum_pow_range(base: u64, lo: usize, hi: usize) -> Option<u128> {
    let mut total: u128 = 0;
    for len in lo..=hi {
        let mut p: u128 = 1;
        for _ in 0..len {
            p = p.checked_mul(base as u128)?;
        }
        total = total.checked_add(p)?;
    }
    Some(total)
}

// ===========================================================================
// 4. `-O` / --optimized-kernel-enable candidate-length cap (warning, never block)
// ===========================================================================

/// Default per-mode optimized-kernel password-length cap in bytes. hashcat prints
/// the real limit in the run banner; most modes are ~55 under `-O`. A few are far
/// lower (handled via `mode_cap_bytes`).
pub const DEFAULT_O_CAP_BYTES: usize = 55;

/// The far-lower optimized caps for the special modes called out in the plan.
/// Values are conservative advisory figures for the WARNING; the authoritative
/// limit is hashcat's run-banner print. `None` ⇒ use `DEFAULT_O_CAP_BYTES`.
pub fn mode_cap_bytes(hash_type: Option<i32>) -> usize {
    match hash_type {
        // LM (3000): 7; descrypt (1500): 8; these are brute-force-length bound.
        Some(3000) => 7,
        Some(1500) | Some(14000) => 8, // descrypt / DES(PT=PT) collider-ish
        _ => DEFAULT_O_CAP_BYTES,
    }
}

/// Decide whether enabling `-O` on this (re)run should surface a warning.
///
/// Returns `Some(msg)` to warn, `None` to stay quiet. Never an error — `-O` is a
/// Tuning flag, so it is accepted; this only adds a preview WARNING.
///
/// Logic:
///  - `-O` off ⇒ never warn.
///  - mask attack (`-a 3`) ⇒ max candidate length is the mask's position count;
///    warn iff it exceeds the cap. Short masks (6–7 `?a`) stay silent.
///  - wordlist / hybrid (`-a 0/1/6/7`) ⇒ candidate length is data-dependent and
///    cannot be proven under the cap, so warn whenever `-O` is on (the plan's
///    "risky on escalation to wordlist/hybrid").
pub fn optimized_cap_warning(
    attack_mode: i16,
    mask: Option<&str>,
    optimized_enabled: bool,
    hash_type: Option<i32>,
) -> Option<String> {
    if !optimized_enabled {
        return None;
    }
    let cap = mode_cap_bytes(hash_type);
    match attack_mode {
        3 => {
            let len = mask.map(mask_position_count).unwrap_or(0);
            if len > cap {
                Some(format!(
                    "-O/--optimized-kernel-enable caps candidate length near {cap} bytes for this \
                     mode, but the mask is {len} positions — hashcat may refuse or silently skip \
                     longer candidates. Check the run banner's actual limit."
                ))
            } else {
                None
            }
        }
        _ => Some(format!(
            "-O/--optimized-kernel-enable is on with a wordlist/hybrid attack (-a {attack_mode}); \
             candidate length is data-dependent and words longer than ~{cap} bytes may be skipped \
             under the optimized kernel. Consider dropping -O if the corpus has long candidates."
        )),
    }
}

// ===========================================================================
// 5. Mode-escalation arity precondition
// ===========================================================================

/// Check that a job's config has what its attack mode needs. Returns `Err(msg)`
/// naming exactly what is missing or not allowed (handlers map this to `400`). Pure.
/// `flamejob_core::attack::attack_uses` says which inputs each mode takes.
pub fn check_attack_inputs(attack_mode: i16, cfg: &JobConfig) -> Result<(), String> {
    let uses = attack_uses(attack_mode).ok_or_else(|| unsupported_mode(attack_mode))?;
    let mask = cfg.mask.as_deref().filter(|m| !m.trim().is_empty());
    if uses.wordlist == Need::Required && cfg.wordlist_file_id.is_none() {
        return Err(if attack_mode == 13 {
            "-a 13 needs a token file: a wordlist with one token per line (wordlist_file_id)".into()
        } else {
            format!("-a {attack_mode} needs a wordlist (wordlist_file_id)")
        });
    }
    if uses.wordlist2 == Need::Required && cfg.wordlist_file_id2.is_none() {
        return Err(format!(
            "-a {attack_mode} needs a second wordlist (wordlist_file_id2)"
        ));
    }
    if uses.mask == Need::Required && mask.is_none() {
        return Err(format!("-a {attack_mode} needs a mask"));
    }
    if !uses.rules && !cfg.rule_file_ids.is_empty() {
        return Err(format!(
            "rule files can only be used with a wordlist attack (-a 0), not -a {attack_mode}"
        ));
    }
    if let Some(m) = mask {
        check_mask(attack_mode, m, cfg.wordlist_file_id2.is_some())?;
    }
    check_feed_args(attack_mode, &cfg.feed_args, mask.is_some())
}

/// Drop the inputs `attack_mode` does not take, so a stored config says what the job
/// actually runs.
pub fn drop_unused_inputs(attack_mode: i16, cfg: &mut JobConfig) {
    let Some(uses) = attack_uses(attack_mode) else {
        return;
    };
    if !uses.wordlist.used() {
        cfg.wordlist_file_id = None;
    }
    if !uses.wordlist2.used() {
        cfg.wordlist_file_id2 = None;
    }
    if !uses.mask.used() {
        cfg.mask = None;
    }
    if !uses.rules {
        cfg.rule_file_ids.clear();
    }
    if !uses.settings {
        cfg.feed_args.clear();
    }
}

/// Remove cloud-backed agents from a job's candidate agents (pure). Used when
/// the job's hashlist is sensitive, so its chunks never go to rented hardware.
pub fn exclude_agents(candidates: Vec<Uuid>, excluded: &[Uuid]) -> Vec<Uuid> {
    candidates
        .into_iter()
        .filter(|a| !excluded.contains(a))
        .collect()
}

// ===========================================================================
// 6. Lineage ancestry ordering (pure part of GET /jobs/{id}/lineage)
// ===========================================================================

use std::collections::HashMap;

/// Order a parent-chain into ancestry, newest (the start job) first, walking
/// `parent_of[child] = parent` until the root or a missing/`None` parent. Pure;
/// the handler populates `parent_of` from the DB. A cycle (should never happen
/// with FK integrity) is bounded by `visited` so this always terminates.
pub fn order_ancestry(start: Uuid, parent_of: &HashMap<Uuid, Option<Uuid>>) -> Vec<Uuid> {
    let mut chain = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut cur = Some(start);
    while let Some(id) = cur {
        if !visited.insert(id) {
            break; // cycle guard
        }
        chain.push(id);
        cur = parent_of.get(&id).and_then(|p| *p);
    }
    chain
}

#[cfg(test)]
mod rerun_tests {
    use super::*;
    use flamejob_api::{ArgMode, FanoutMode, JobConfig};
    use uuid::Uuid;

    // ---- SplitMix64: deterministic, dependency-free PRNG for property tests ----
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            SplitMix64(seed)
        }
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn boolean(&mut self) -> bool {
            self.next() & 1 == 1
        }
    }

    fn parent_mask_cfg(mask: &str, extra: &[&str]) -> JobConfig {
        JobConfig {
            wordlist_file_id: None,
            wordlist_file_id2: None,
            rule_file_ids: vec![],
            mask: Some(mask.to_string()),
            feed_args: vec![],
            extra_args: extra.iter().map(|s| s.to_string()).collect(),
            custom_raw: None,
            arg_mode: ArgMode::Structured,
            fanout: FanoutMode::Spread,
            burst: None,
        }
    }

    // =====================================================================
    // 1. Override-merge correctness
    // =====================================================================

    #[test]
    fn merge_inherits_when_no_overrides() {
        let wl = Uuid::new_v4();
        let rule = Uuid::new_v4();
        let parent = JobConfig {
            wordlist_file_id: Some(wl),
            wordlist_file_id2: None,
            rule_file_ids: vec![rule],
            mask: Some("?a?a".into()),
            feed_args: vec![],
            extra_args: vec!["-O".into()],
            custom_raw: None,
            arg_mode: ArgMode::SemiCustom,
            fanout: FanoutMode::Spread,
            burst: None,
        };
        let (cfg, am) = merge_config(&parent, 3, &RerunOverrides::default());
        assert_eq!(am, 3);
        assert_eq!(cfg.wordlist_file_id, Some(wl));
        assert_eq!(cfg.rule_file_ids, vec![rule]);
        assert_eq!(cfg.mask.as_deref(), Some("?a?a"));
        assert_eq!(cfg.extra_args, vec!["-O".to_string()]);
        assert_eq!(cfg.arg_mode, ArgMode::SemiCustom);
    }

    #[test]
    fn merge_applies_overrides_and_keeps_resource_uuids() {
        let wl = Uuid::new_v4();
        let wl2 = Uuid::new_v4();
        let parent = parent_mask_cfg("?d?d?d", &["--increment"]);
        let mut p = parent.clone();
        p.wordlist_file_id = Some(wl);
        let ov = RerunOverrides {
            attack_mode: Some(1),
            mask: Some("?l?l?l?l".into()),
            wordlist_file_id2: Some(wl2),
            extra_args: Some(vec!["--kernel-accel".into(), "2".into()]),
            ..Default::default()
        };
        let (cfg, am) = merge_config(&p, 3, &ov);
        assert_eq!(am, 1);
        assert_eq!(cfg.mask.as_deref(), Some("?l?l?l?l"));
        assert_eq!(cfg.wordlist_file_id, Some(wl)); // reused, not re-uploaded
        assert_eq!(cfg.wordlist_file_id2, Some(wl2)); // added by override
        assert_eq!(
            cfg.extra_args,
            vec!["--kernel-accel".to_string(), "2".into()]
        );
    }

    #[test]
    fn merge_rules_replace_remove_or_inherit() {
        let (r1, r2, r3) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut p = parent_mask_cfg("?a", &[]);
        p.rule_file_ids = vec![r1, r2];
        let with = |rules: Option<Vec<Uuid>>| {
            let ov = RerunOverrides {
                rule_file_ids: rules,
                ..Default::default()
            };
            merge_config(&p, 0, &ov).0.rule_file_ids
        };
        assert_eq!(with(None), vec![r1, r2]);
        assert_eq!(with(Some(vec![r3, r1])), vec![r3, r1]); // order kept
        assert!(with(Some(vec![])).is_empty());
    }

    #[test]
    fn changing_rules_on_a_full_custom_parent_keeps_its_inputs_and_flags() {
        let (wl, r1, r2) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut p = parent_mask_cfg("", &["-O"]);
        p.mask = None;
        p.wordlist_file_id = Some(wl);
        p.rule_file_ids = vec![r1];
        p.arg_mode = ArgMode::FullCustom;
        p.custom_raw = Some("-a 0 -O words.txt -r one.rule".into());

        // Untouched rules: still the typed command.
        let (same, _) = merge_config(&p, 0, &RerunOverrides::default());
        assert_eq!(same.arg_mode, ArgMode::FullCustom);
        assert_eq!(same.custom_raw, p.custom_raw);

        // Changed rules: structured, so the submit can't re-read the old `-r`.
        let ov = RerunOverrides {
            rule_file_ids: Some(vec![r1, r2]),
            ..Default::default()
        };
        let (cfg, am) = merge_config(&p, 0, &ov);
        assert_eq!(am, 0);
        assert_eq!(cfg.arg_mode, ArgMode::Structured);
        assert_eq!(cfg.custom_raw, None);
        assert_eq!(cfg.wordlist_file_id, Some(wl));
        assert_eq!(cfg.rule_file_ids, vec![r1, r2]);
        assert_eq!(cfg.extra_args, vec!["-O".to_string()]);
    }

    #[test]
    fn changing_any_input_of_a_full_custom_parent_leaves_the_typed_command() {
        let mut p = parent_mask_cfg("?a?a", &[]);
        p.arg_mode = ArgMode::FullCustom;
        p.custom_raw = Some("-a 3 ?a?a".into());
        let id = Some(Uuid::new_v4());
        let d = RerunOverrides::default;
        #[rustfmt::skip]
        let changes = [
            RerunOverrides { attack_mode: Some(0), ..d() },
            RerunOverrides { mask: Some("?d".into()), ..d() },
            RerunOverrides { wordlist_file_id: id, ..d() },
            RerunOverrides { wordlist_file_id2: id, ..d() },
            RerunOverrides { extra_args: Some(vec![]), ..d() },
            RerunOverrides { extend: true, ..d() },
        ];
        for ov in changes {
            let (cfg, _) = merge_config(&p, 3, &ov);
            assert_eq!(cfg.arg_mode, ArgMode::Structured, "{ov:?}");
            assert_eq!(cfg.custom_raw, None);
        }
        // The same attack again, or a new command, stays full-custom.
        let same = RerunOverrides {
            attack_mode: Some(3),
            ..d()
        };
        assert_eq!(merge_config(&p, 3, &same).0.arg_mode, ArgMode::FullCustom);
        let typed = RerunOverrides {
            custom_raw: Some("-a 3 ?d".into()),
            mask: Some("?d".into()),
            ..d()
        };
        assert_eq!(merge_config(&p, 3, &typed).0.arg_mode, ArgMode::FullCustom);
    }

    #[test]
    fn merge_property_idempotent_and_total_under_random_overrides() {
        // Property: an empty override is the identity; a double-applied override
        // equals a single application (merge is a pure field selection).
        let mut rng = SplitMix64::new(0xFEED_FACE_C0FF_EE01);
        for _ in 0..2000 {
            let parent = JobConfig {
                wordlist_file_id: if rng.boolean() {
                    Some(Uuid::new_v4())
                } else {
                    None
                },
                wordlist_file_id2: if rng.boolean() {
                    Some(Uuid::new_v4())
                } else {
                    None
                },
                rule_file_ids: (0..rng.below(3)).map(|_| Uuid::new_v4()).collect(),
                mask: if rng.boolean() {
                    Some("?a?a?a".into())
                } else {
                    None
                },
                feed_args: vec![],
                extra_args: if rng.boolean() {
                    vec!["-O".into()]
                } else {
                    vec![]
                },
                custom_raw: None,
                arg_mode: ArgMode::Structured,
                fanout: FanoutMode::Spread,
                burst: None,
            };
            let pam = (rng.below(8)) as i16;

            // Identity.
            let (id_cfg, id_am) = merge_config(&parent, pam, &RerunOverrides::default());
            assert_eq!(id_am, pam);
            assert_eq!(id_cfg.wordlist_file_id, parent.wordlist_file_id);
            assert_eq!(id_cfg.mask, parent.mask);
            assert_eq!(id_cfg.extra_args, parent.extra_args);

            // Random override, applied once vs twice (second seeds from the first
            // result's resource UUIDs, which are inherited unchanged).
            let ov = RerunOverrides {
                attack_mode: if rng.boolean() {
                    Some((rng.below(8)) as i16)
                } else {
                    None
                },
                mask: if rng.boolean() {
                    Some("?l?l".into())
                } else {
                    None
                },
                extra_args: if rng.boolean() {
                    Some(vec!["--slow-candidates".into()])
                } else {
                    None
                },
                ..Default::default()
            };
            let (once, am1) = merge_config(&parent, pam, &ov);
            let (twice, am2) = merge_config(&once, am1, &ov);
            assert_eq!(am1, am2);
            assert_eq!(once.mask, twice.mask);
            assert_eq!(once.extra_args, twice.extra_args);
            assert_eq!(once.wordlist_file_id, twice.wordlist_file_id);
        }
    }

    // =====================================================================
    // 2. Anti-redundancy transform (the key subtlety)
    // =====================================================================

    #[test]
    fn extend_6_to_7_produces_length_7_only_mask_and_k_95pow7() {
        let cards = [0u64; 4];
        let prev = plan_length_extension("?a?a?a?a?a?a", 7, ExtendStyle::LengthOnly, &cards, "#42")
            .expect("uniform extension");
        match &prev.plan {
            AntiRedundancyPlan::LengthOnlyMask { mask, extra_args } => {
                assert_eq!(mask, "?a?a?a?a?a?a?a"); // seven ?a, no increment
                assert!(
                    extra_args.is_empty(),
                    "length-only must NOT inject --increment*"
                );
            }
            other => panic!("expected LengthOnlyMask, got {other:?}"),
        }
        // New K = 95^7.
        let expected: u128 = (95u128).pow(7);
        assert_eq!(prev.new_keyspace, Some(expected));
        assert_eq!(expected, 69_833_729_609_375_u128);
        assert!(prev.provenance.contains("#42"));
        assert!(prev.provenance.contains("95^6"));
    }

    #[test]
    fn length_only_is_not_increment_max_7() {
        // The critical distinction: a plain `--increment-max 7` would re-search
        // lengths 1..=7 (redundant). The length-only plan carries NO increment
        // flags at all, so lengths <= 6 are never re-emitted.
        let cards = [0u64; 4];
        let prev = plan_length_extension("?a?a?a?a?a?a", 7, ExtendStyle::LengthOnly, &cards, "#1")
            .unwrap();
        if let AntiRedundancyPlan::LengthOnlyMask { extra_args, .. } = &prev.plan {
            assert!(!extra_args.iter().any(|a| a.contains("increment")));
        } else {
            panic!("expected length-only");
        }
        // And its K is exactly the length-7 slice, NOT the sum 95^1..95^7.
        let sum_1_7: u128 = (1..=7).map(|n| (95u128).pow(n as u32)).sum();
        assert_ne!(prev.new_keyspace, Some(sum_1_7));
        assert_eq!(prev.new_keyspace, Some((95u128).pow(7)));
    }

    #[test]
    fn increment_from_covers_only_new_lengths() {
        let cards = [0u64; 4];
        let prev =
            plan_length_extension("?a?a?a?a?a?a", 8, ExtendStyle::IncrementFrom, &cards, "#7")
                .unwrap();
        match &prev.plan {
            AntiRedundancyPlan::IncrementFrom {
                mask,
                increment_min,
                increment_max,
                extra_args,
            } => {
                assert_eq!(mask, "?a?a?a?a?a?a?a?a"); // carried to 8 positions
                assert_eq!(*increment_min, 7); // parent_len + 1
                assert_eq!(*increment_max, 8);
                assert_eq!(
                    extra_args,
                    &vec![
                        "--increment".to_string(),
                        "--increment-min".into(),
                        "7".into(),
                        "--increment-max".into(),
                        "8".into()
                    ]
                );
            }
            other => panic!("expected IncrementFrom, got {other:?}"),
        }
        // Covered K = 95^7 + 95^8 (lengths 7 and 8 only; 1..6 skipped).
        let expected = (95u128).pow(7) + (95u128).pow(8);
        assert_eq!(prev.new_keyspace, Some(expected));
    }

    #[test]
    fn extend_rejects_non_uniform_and_non_extension() {
        let cards = [0u64; 4];
        assert!(plan_length_extension("?a?d?a", 5, ExtendStyle::LengthOnly, &cards, "#1").is_err());
        assert!(plan_length_extension("?a?a?a", 3, ExtendStyle::LengthOnly, &cards, "#1").is_err());
        assert!(plan_length_extension("?a?a?a", 2, ExtendStyle::LengthOnly, &cards, "#1").is_err());
        assert!(plan_length_extension("", 3, ExtendStyle::LengthOnly, &cards, "#1").is_err());
    }

    #[test]
    fn mask_keyspace_builtins_and_literals_and_overflow() {
        let cards = [0u64; 4];
        assert_eq!(mask_keyspace("?d?d?d", &cards), Some(1000));
        assert_eq!(mask_keyspace("?l?l", &cards), Some(676));
        assert_eq!(mask_keyspace("?a", &cards), Some(95));
        // A literal prefix contributes cardinality 1.
        assert_eq!(mask_keyspace("Pass?d?d", &cards), Some(100));
        // Custom charset without a definition ⇒ indeterminate.
        assert_eq!(mask_keyspace("?1?1", &cards), None);
        let defined = [62u64, 0, 0, 0];
        assert_eq!(mask_keyspace("?1?1", &defined), Some(62 * 62));
        // A long ?b mask overflows u128 ⇒ None (defer to hashcat --keyspace).
        let big = "?b".repeat(20); // 256^20 > u128::MAX
        assert_eq!(mask_keyspace(&big, &cards), None);
    }

    // =====================================================================
    // 3. `-O` cap warning
    // =====================================================================

    #[test]
    fn optimized_cap_silent_for_short_mask() {
        // 7 x ?a under -O on a normal mode (cap ~55): safe, no warning.
        assert_eq!(
            optimized_cap_warning(3, Some("?a?a?a?a?a?a?a"), true, Some(0)),
            None
        );
        // -O off: never warn, even for a long mask.
        assert_eq!(
            optimized_cap_warning(3, Some(&"?a".repeat(80)), false, Some(0)),
            None
        );
    }

    #[test]
    fn optimized_cap_fires_past_cap() {
        // 60-position mask under -O on a default-cap mode (55): warns.
        let m = "?a".repeat(60);
        assert!(optimized_cap_warning(3, Some(&m), true, Some(0)).is_some());
        // LM (mode 3000, cap 7): an 8-position mask warns.
        assert!(optimized_cap_warning(3, Some("?a?a?a?a?a?a?a?a"), true, Some(3000)).is_some());
        // LM at exactly the cap (7): silent.
        assert_eq!(
            optimized_cap_warning(3, Some("?a?a?a?a?a?a?a"), true, Some(3000)),
            None
        );
    }

    #[test]
    fn optimized_cap_warns_on_wordlist_hybrid_escalation() {
        // Escalating to wordlist/hybrid with -O: length is data-dependent → warn.
        assert!(optimized_cap_warning(0, None, true, Some(0)).is_some());
        assert!(optimized_cap_warning(6, Some("?d?d"), true, Some(0)).is_some());
        // Without -O: no warning.
        assert_eq!(optimized_cap_warning(0, None, false, Some(0)), None);
    }

    // =====================================================================
    // 4. Mode-escalation arity
    // =====================================================================

    fn avail(w1: bool, w2: bool, mask: bool) -> JobConfig {
        let mut c = parent_mask_cfg("?d?d", &[]);
        c.wordlist_file_id = w1.then(Uuid::new_v4);
        c.wordlist_file_id2 = w2.then(Uuid::new_v4);
        if !mask {
            c.mask = None;
        }
        c
    }

    fn with_rules(mut c: JobConfig) -> JobConfig {
        c.rule_file_ids = vec![Uuid::new_v4()];
        c
    }

    #[test]
    fn attack_inputs_name_what_is_missing() {
        // -a 0: one wordlist.
        assert!(check_attack_inputs(0, &avail(true, false, false)).is_ok());
        assert!(check_attack_inputs(0, &avail(false, false, true)).is_err());
        // -a 1: two wordlists.
        assert!(check_attack_inputs(1, &avail(true, true, false)).is_ok());
        assert!(check_attack_inputs(1, &avail(true, false, true)).is_err());
        assert!(check_attack_inputs(1, &avail(false, true, false)).is_err());
        // -a 3: a mask, and no wordlist needed.
        assert!(check_attack_inputs(3, &avail(false, false, true)).is_ok());
        assert!(check_attack_inputs(3, &avail(true, true, false)).is_err());
        // -a 6 and -a 7 both take the FIRST wordlist plus a mask; a second
        // wordlist neither helps nor is required.
        for m in [6, 7] {
            assert!(check_attack_inputs(m, &avail(true, false, true)).is_ok());
            assert!(check_attack_inputs(m, &avail(true, true, false)).is_err());
            assert!(check_attack_inputs(m, &avail(false, true, true)).is_err());
        }
    }

    #[test]
    fn attack_inputs_reject_rules_outside_wordlist_mode_and_unknown_modes() {
        assert!(check_attack_inputs(0, &with_rules(avail(true, false, false))).is_ok());
        assert!(check_attack_inputs(1, &with_rules(avail(true, true, false))).is_err());
        assert!(check_attack_inputs(6, &with_rules(avail(true, false, true))).is_err());
        assert!(check_attack_inputs(2, &avail(true, true, true)).is_err());
        assert!(check_attack_inputs(9, &avail(true, true, true)).is_err());
    }

    #[test]
    fn new_attack_inputs_are_checked() {
        let cfg = |w1, w2, mask: &str, feed: &[&str]| {
            let mut c = avail(w1, w2, !mask.is_empty());
            if !mask.is_empty() {
                c.mask = Some(mask.into());
            }
            c.feed_args = feed.iter().map(|s| s.to_string()).collect();
            c
        };
        let ok = |a, c: &JobConfig| check_attack_inputs(a, c).is_ok();
        assert!(ok(4, &cfg(false, false, "", &[])));
        assert!(ok(4, &cfg(false, false, "?l?d", &["omen=0"])));
        assert!(!ok(4, &cfg(false, false, "", &["/etc/passwd"])));
        assert!(ok(10, &cfg(true, false, "", &["pw-min=8"])));
        assert!(!ok(10, &cfg(false, false, "", &[])));
        assert!(ok(12, &cfg(true, false, "?d?w", &[])));
        assert!(ok(12, &cfg(true, true, "?w?q", &[])));
        assert!(!ok(12, &cfg(true, false, "?d?d", &[])));
        assert!(ok(13, &cfg(true, false, "?1?1", &[])));
        assert!(!ok(13, &cfg(false, false, "?1?1", &[])));
        // Settings belong to -a 4 and -a 10 only.
        assert!(!ok(0, &cfg(true, false, "", &["omen=0"])));
        assert!(!ok(4, &with_rules(cfg(false, false, "", &[]))));
    }

    #[test]
    fn changing_the_attack_leaves_its_settings_behind() {
        let mut parent = avail(true, false, false);
        parent.feed_args = vec!["pw-min=8".into()];
        let (same, _) = merge_config(&parent, 10, &RerunOverrides::default());
        assert_eq!(same.feed_args, parent.feed_args);
        let ov = RerunOverrides {
            attack_mode: Some(4),
            ..Default::default()
        };
        let (mut c, a) = merge_config(&parent, 10, &ov);
        drop_unused_inputs(a, &mut c);
        assert!(c.feed_args.is_empty() && c.wordlist_file_id.is_none());
        assert!(check_attack_inputs(a, &c).is_ok());
    }

    #[test]
    fn exclude_agents_removes_only_the_excluded() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(exclude_agents(vec![a, b, c], &[b]), vec![a, c]);
        assert_eq!(exclude_agents(vec![a], &[]), vec![a]);
        assert!(exclude_agents(vec![b], &[b]).is_empty());
    }

    // =====================================================================
    // 5. Lineage-chain walk
    // =====================================================================

    #[test]
    fn lineage_walk_orders_newest_to_root() {
        use std::collections::HashMap;
        let root = Uuid::new_v4();
        let mid = Uuid::new_v4();
        let leaf = Uuid::new_v4();
        let mut parent_of = HashMap::new();
        parent_of.insert(leaf, Some(mid));
        parent_of.insert(mid, Some(root));
        parent_of.insert(root, None);
        assert_eq!(order_ancestry(leaf, &parent_of), vec![leaf, mid, root]);
        assert_eq!(order_ancestry(mid, &parent_of), vec![mid, root]);
        assert_eq!(order_ancestry(root, &parent_of), vec![root]);
    }

    #[test]
    fn lineage_walk_is_cycle_safe() {
        use std::collections::HashMap;
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut parent_of = HashMap::new();
        // Pathological cycle (FK should prevent this; the walk must still halt).
        parent_of.insert(a, Some(b));
        parent_of.insert(b, Some(a));
        let chain = order_ancestry(a, &parent_of);
        assert_eq!(chain, vec![a, b]); // halts, no infinite loop
    }
}

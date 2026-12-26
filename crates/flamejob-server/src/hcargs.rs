//! `hcargs` — pure, allowlist-first validation for the free-form hashcat
//! argument channel (`JobConfig.extra_args`).
//!
//! `extra_args` is appended verbatim to the hashcat argv the runner assembles
//! (`flamejob-runner::build_args`). hashcat is spawned argv-style with **no
//! shell**, so there is no classic command-injection surface, but until now
//! nothing validated the contents: any client holding `SubmitJobs` could pass
//! options that override flamejob-managed flags (`--session`, `--outfile`,
//! `--skip`/`--limit`) and break status parsing / result collection / keyspace
//! handoff, or point hashcat at arbitrary agent files (`--outfile=…`,
//! `--debug-file=…`, `--markov-hcstat2=…`). This is security-audit finding
//! FJ-004.
//!
//! This module is both the fix and the groundwork for the planned "custom
//! cracking method" UI: a single, shared, deterministic validator. It is
//! **allowlist-first / fail-closed** — an option is accepted only if it is
//! catalogued as a safe tuning/shaping flag *and* its value type-checks.
//! Everything else — unknown, flamejob-managed, host-reaching, informational,
//! a resource reference, or a bare positional — is rejected.
//!
//! Scope today is the *semi-custom* model: the structured dropdowns stay
//! authoritative for the attack identity (`-m`/`-a`), the hash file and the
//! wordlist/rule/mask resources; `extra_args` may only *add* vetted tuning
//! flags on top. A full free-form command mode (parsing `-m`/`-a` and resolving
//! typed resource names to ingested file ids) is deferred to the UI phase — see
//! `claude/custom-cracking-args-design.md`.

use flamejob_core::attack::{self, attack_uses};

/// How flamejob treats a given hashcat option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// flamejob sets this itself; a user duplicate breaks run management
    /// (status parsing, result collection, keyspace handoff).
    Managed,
    /// Reaches the agent host filesystem or defeats result capture.
    Dangerous,
    /// Meaningless inside a managed job run.
    Informational,
    /// Needs a real file; resources come from the structured pickers (by
    /// ingested UUID), never from free text in semi-custom mode.
    Resource,
    /// Safe tuning / shaping flag — the only category that is accepted.
    Tuning,
}

/// Whether an option consumes a value, and of what shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// A bare switch (takes no value).
    Flag,
    /// A signed integer.
    Int,
    /// A free string (custom-charset literal, device list, rule expression …).
    Str,
}

/// One catalogued hashcat option. `long` is the canonical long name without the
/// leading `--` (empty when the option is short-only); `short` is its single
/// character alias, if any.
#[derive(Debug, Clone, Copy)]
struct OptSpec {
    long: &'static str,
    short: Option<char>,
    value: ValueKind,
    category: Category,
}

use Category::*;
use ValueKind::*;

/// The static option catalogue — the policy surface maintainers tune. Anything
/// not present here is treated as unknown and rejected (allowlist).
const TABLE: &[OptSpec] = &[
    // ---- Managed: flamejob owns these; a user override corrupts the run ----
    OptSpec {
        long: "hash-type",
        short: Some('m'),
        value: Str,
        category: Managed,
    },
    OptSpec {
        long: "attack-mode",
        short: Some('a'),
        value: Int,
        category: Managed,
    },
    OptSpec {
        long: "workload-profile",
        short: Some('w'),
        value: Int,
        category: Managed,
    },
    OptSpec {
        long: "session",
        short: None,
        value: Str,
        category: Managed,
    },
    OptSpec {
        long: "potfile-path",
        short: None,
        value: Str,
        category: Managed,
    },
    OptSpec {
        long: "outfile",
        short: Some('o'),
        value: Str,
        category: Managed,
    },
    OptSpec {
        long: "outfile-format",
        short: None,
        value: Str,
        category: Managed,
    },
    OptSpec {
        long: "restore-file-path",
        short: None,
        value: Str,
        category: Managed,
    },
    OptSpec {
        long: "restore",
        short: None,
        value: Flag,
        category: Managed,
    },
    OptSpec {
        long: "skip",
        short: Some('s'),
        value: Int,
        category: Managed,
    },
    OptSpec {
        long: "limit",
        short: Some('l'),
        value: Int,
        category: Managed,
    },
    OptSpec {
        long: "status",
        short: None,
        value: Flag,
        category: Managed,
    },
    OptSpec {
        long: "status-json",
        short: None,
        value: Flag,
        category: Managed,
    },
    OptSpec {
        long: "status-timer",
        short: None,
        value: Int,
        category: Managed,
    },
    OptSpec {
        long: "quiet",
        short: None,
        value: Flag,
        category: Managed,
    },
    // ---- Dangerous: host-reaching file/dir options, or defeat result capture ----
    OptSpec {
        long: "debug-file",
        short: None,
        value: Str,
        category: Dangerous,
    },
    OptSpec {
        long: "induction-dir",
        short: None,
        value: Str,
        category: Dangerous,
    },
    OptSpec {
        long: "markov-hcstat2",
        short: None,
        value: Str,
        category: Dangerous,
    },
    OptSpec {
        long: "stdout",
        short: None,
        value: Flag,
        category: Dangerous,
    },
    OptSpec {
        long: "remove",
        short: None,
        value: Flag,
        category: Dangerous,
    },
    OptSpec {
        long: "remove-timer",
        short: None,
        value: Int,
        category: Dangerous,
    },
    OptSpec {
        long: "potfile-disable",
        short: None,
        value: Flag,
        category: Dangerous,
    },
    // ---- Informational: no effect inside a managed job run ----
    OptSpec {
        long: "help",
        short: Some('h'),
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "version",
        short: Some('V'),
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "benchmark",
        short: Some('b'),
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "speed-only",
        short: None,
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "progress-only",
        short: None,
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "show",
        short: None,
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "left",
        short: None,
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "identify",
        short: None,
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "backend-info",
        short: None,
        value: Flag,
        category: Informational,
    },
    OptSpec {
        long: "keyspace",
        short: None,
        value: Flag,
        category: Informational,
    },
    // ---- Resource: a real file; comes from the structured pickers only ----
    OptSpec {
        long: "rules-file",
        short: Some('r'),
        value: Str,
        category: Resource,
    },
    // ---- Tuning / shaping: accepted (value type-checked) ----
    OptSpec {
        long: "optimized-kernel-enable",
        short: Some('O'),
        value: Flag,
        category: Tuning,
    },
    OptSpec {
        long: "kernel-accel",
        short: Some('n'),
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "kernel-loops",
        short: Some('u'),
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "kernel-threads",
        short: Some('T'),
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "slow-candidates",
        short: Some('S'),
        value: Flag,
        category: Tuning,
    },
    OptSpec {
        long: "backend-devices",
        short: Some('d'),
        value: Str,
        category: Tuning,
    },
    OptSpec {
        long: "spin-damp",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "hwmon-temp-abort",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "hwmon-disable",
        short: None,
        value: Flag,
        category: Tuning,
    },
    OptSpec {
        long: "increment",
        short: Some('i'),
        value: Flag,
        category: Tuning,
    },
    OptSpec {
        long: "increment-min",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "increment-max",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "custom-charset1",
        short: Some('1'),
        value: Str,
        category: Tuning,
    },
    OptSpec {
        long: "custom-charset2",
        short: Some('2'),
        value: Str,
        category: Tuning,
    },
    OptSpec {
        long: "custom-charset3",
        short: Some('3'),
        value: Str,
        category: Tuning,
    },
    OptSpec {
        long: "custom-charset4",
        short: Some('4'),
        value: Str,
        category: Tuning,
    },
    OptSpec {
        long: "rule-left",
        short: Some('j'),
        value: Str,
        category: Tuning,
    },
    OptSpec {
        long: "rule-right",
        short: Some('k'),
        value: Str,
        category: Tuning,
    },
    OptSpec {
        long: "generate-rules",
        short: Some('g'),
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "generate-rules-func-min",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "generate-rules-func-max",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "generate-rules-seed",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "markov-threshold",
        short: Some('t'),
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "markov-classic",
        short: None,
        value: Flag,
        category: Tuning,
    },
    OptSpec {
        long: "markov-disable",
        short: None,
        value: Flag,
        category: Tuning,
    },
    OptSpec {
        long: "runtime",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "segment-size",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "bitmap-min",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "bitmap-max",
        short: None,
        value: Int,
        category: Tuning,
    },
    OptSpec {
        long: "loopback",
        short: None,
        value: Flag,
        category: Tuning,
    },
];

fn lookup_long(name: &str) -> Option<&'static OptSpec> {
    TABLE.iter().find(|o| o.long == name)
}

fn lookup_short(c: char) -> Option<&'static OptSpec> {
    TABLE.iter().find(|o| o.short == Some(c))
}

/// The canonical display form of an option (prefers the long name).
fn canonical(spec: &OptSpec) -> String {
    if spec.long.is_empty() {
        format!("-{}", spec.short.unwrap_or('?'))
    } else {
        format!("--{}", spec.long)
    }
}

/// The context the structured part of the submit form supplies, so custom flags
/// can be cross-checked against the chosen attack. (Semi-custom mode: the
/// dropdowns are authoritative.)
#[derive(Debug, Clone, Copy)]
pub struct Ctx {
    /// hashcat attack mode as chosen in the dropdown (`-a`).
    pub attack_mode: i16,
}

/// One rejected token, with enough context to point the operator at it.
#[derive(Debug, Clone)]
pub struct Diagnostic {
    /// Index of the offending token within the input slice.
    pub index: usize,
    /// The token as supplied.
    pub token: String,
    /// Why it was rejected, in plain language.
    pub reason: String,
}

/// The outcome of validating a token list.
#[derive(Debug, Clone)]
pub struct Report {
    /// True iff every token was accepted.
    pub ok: bool,
    /// The accepted tokens, echoed verbatim (empty when `ok` is false).
    pub normalized: Vec<String>,
    /// One entry per rejected token.
    pub errors: Vec<Diagnostic>,
}

impl Report {
    /// A single human-readable line summarising the rejections, for an API
    /// error body.
    pub fn error_summary(&self) -> String {
        if self.errors.is_empty() {
            return "invalid custom arguments".to_string();
        }
        let joined = self
            .errors
            .iter()
            .map(|d| format!("`{}`: {}", d.token, d.reason))
            .collect::<Vec<_>>()
            .join("; ");
        format!("custom hashcat arguments rejected — {joined}")
    }
}

fn diag(index: usize, token: &str, reason: impl Into<String>) -> Diagnostic {
    Diagnostic {
        index,
        token: token.to_string(),
        reason: reason.into(),
    }
}

/// Cross-check an accepted tuning option against the structured attack mode.
/// Returns a rejection reason when the option can't apply to this attack.
fn cross_check(spec: &OptSpec, ctx: &Ctx) -> Option<String> {
    let name = canonical(spec);
    let is_increment = matches!(spec.long, "increment" | "increment-min" | "increment-max");
    let is_charset = spec.long.starts_with("custom-charset");
    if is_increment && !matches!(ctx.attack_mode, 3 | 13) {
        return Some(format!(
            "{name} applies only to mask attacks (-a 3 and -a 13); this job uses -a {}",
            ctx.attack_mode
        ));
    }
    if ctx.attack_mode == 13 && matches!(spec.long, "custom-charset1" | "custom-charset2") {
        return Some(format!(
            "{name} is set from the job's token files for -a 13; use -3 or -4 for a charset of your own"
        ));
    }
    if is_charset && !matches!(ctx.attack_mode, 3 | 4 | 12 | 13) {
        return Some(format!(
            "{name} applies only to attacks with a full mask (-a 3, -a 4, -a 12 and -a 13); this job uses -a {}",
            ctx.attack_mode
        ));
    }
    let is_rule_lr = matches!(spec.long, "rule-left" | "rule-right");
    if is_rule_lr && !matches!(ctx.attack_mode, 1 | 12) {
        return Some(format!(
            "{name} applies only to attacks that join words (-a 1 and -a 12); this job uses -a {}",
            ctx.attack_mode
        ));
    }
    None
}

/// Split already-validated flags into the ones to keep and the ones `drop`
/// selects (each with its value). Unknown tokens are kept: `validate` runs on
/// the result and is what rejects them.
fn partition(tokens: &[String], drop: impl Fn(&OptSpec) -> bool) -> (Vec<String>, Vec<String>) {
    let (mut kept, mut dropped) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        let (spec, inline) = if let Some(rest) = tok.strip_prefix("--") {
            let name = rest.split('=').next().unwrap_or(rest);
            (lookup_long(name), rest.contains('='))
        } else if let Some(rest) = tok.strip_prefix('-') {
            let mut chars = rest.chars();
            let spec = chars.next().and_then(lookup_short);
            (spec, chars.next().is_some())
        } else {
            (None, false)
        };
        let takes_next = spec.is_some_and(|s| s.value != Flag) && !inline;
        let end = (i + if takes_next { 2 } else { 1 }).min(tokens.len());
        let out = if spec.is_some_and(&drop) {
            &mut dropped
        } else {
            &mut kept
        };
        out.extend_from_slice(&tokens[i..end]);
        i = end;
    }
    (kept, dropped)
}

/// Separate out the flags that can't be used with `attack_mode`, by the same
/// rule `validate` rejects them. Returns `(kept, dropped)`.
pub fn split_inapplicable(tokens: &[String], attack_mode: i16) -> (Vec<String>, Vec<String>) {
    let ctx = Ctx { attack_mode };
    partition(tokens, |s| cross_check(s, &ctx).is_some())
}

/// Remove `--increment`, `--increment-min` and `--increment-max`.
pub fn without_increment(tokens: &[String]) -> Vec<String> {
    partition(tokens, |s| {
        matches!(s.long, "increment" | "increment-min" | "increment-max")
    })
    .0
}

/// Take one option's value out of a flag list (`-1 x`, `-1x`, `--custom-charset1=x`).
fn take_value(tokens: &[String], long: &str) -> (Vec<String>, Option<String>) {
    let (kept, taken) = partition(tokens, |s| s.long == long);
    let value = match taken.as_slice() {
        [] => None,
        [one] if one.starts_with("--") => one.split_once('=').map(|(_, v)| v.to_string()),
        [one] => Some(one.chars().skip(2).collect()),
        [.., last] => Some(last.clone()),
    };
    (kept, value.filter(|v: &String| !v.is_empty()))
}

/// Validate a pre-tokenised argument list (e.g. `JobConfig.extra_args`) in
/// semi-custom mode against `ctx`. Pure and deterministic.
pub fn validate(tokens: &[String], ctx: &Ctx) -> Report {
    let mut errors: Vec<Diagnostic> = Vec::new();
    let mut normalized: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let idx = i;
        let tok = tokens[idx].clone();
        i += 1;

        if tok.is_empty() {
            errors.push(diag(idx, &tok, "empty argument"));
            continue;
        }
        if !tok.starts_with('-') {
            errors.push(diag(
                idx,
                &tok,
                "stray value — wordlists, rules and masks come from the structured fields, not custom args",
            ));
            continue;
        }

        // Resolve the option spec plus any inline/attached value.
        let (spec_opt, name_disp, inline_val): (Option<&OptSpec>, String, Option<String>) =
            if let Some(rest) = tok.strip_prefix("--") {
                if rest.is_empty() {
                    errors.push(diag(idx, &tok, "`--` is not a valid option"));
                    continue;
                }
                match rest.split_once('=') {
                    Some((n, v)) => (lookup_long(n), format!("--{n}"), Some(v.to_string())),
                    None => (lookup_long(rest), format!("--{rest}"), None),
                }
            } else {
                // Single-dash token: first char is the short option, any
                // remainder is an attached value (e.g. `-1?l?d`).
                let mut chars = tok[1..].chars();
                let c = match chars.next() {
                    Some(c) => c,
                    None => {
                        errors.push(diag(idx, &tok, "`-` is not a valid option"));
                        continue;
                    }
                };
                let attached: String = chars.collect();
                let val = if attached.is_empty() {
                    None
                } else {
                    Some(attached)
                };
                (lookup_short(c), format!("-{c}"), val)
            };

        let spec = match spec_opt {
            Some(s) => s,
            None => {
                errors.push(diag(
                    idx,
                    &tok,
                    format!("unknown or unsupported option {name_disp}"),
                ));
                continue;
            }
        };

        match spec.category {
            Managed => {
                errors.push(diag(
                    idx,
                    &tok,
                    format!("{name_disp} is set by flamejob and can't be overridden here"),
                ));
                continue;
            }
            Dangerous => {
                errors.push(diag(
                    idx,
                    &tok,
                    format!("{name_disp} is not allowed — it can read or write files on the agent, or defeat result capture"),
                ));
                continue;
            }
            Informational => {
                errors.push(diag(
                    idx,
                    &tok,
                    format!("{name_disp} has no effect inside a job run"),
                ));
                continue;
            }
            Resource => {
                errors.push(diag(
                    idx,
                    &tok,
                    format!("{name_disp}: wordlists, rules and masks come from the structured pickers, not custom args"),
                ));
                continue;
            }
            Tuning => {}
        }

        // Value handling for an accepted (Tuning) option. `separate_value`
        // holds a value that arrived as its own token, so it can be echoed back
        // into `normalized`; an inline/attached value is already part of `tok`.
        let mut separate_value: Option<String> = None;
        match spec.value {
            Flag => {
                if inline_val.is_some() {
                    errors.push(diag(idx, &tok, format!("{name_disp} takes no value")));
                    continue;
                }
            }
            Int | Str => {
                let (value, was_separate) = if let Some(v) = inline_val {
                    (v, false)
                } else if i < tokens.len() {
                    let v = tokens[i].clone();
                    i += 1;
                    (v, true)
                } else {
                    errors.push(diag(idx, &tok, format!("{name_disp} expects a value")));
                    continue;
                };
                if value.is_empty() {
                    errors.push(diag(
                        idx,
                        &tok,
                        format!("{name_disp} expects a non-empty value"),
                    ));
                    continue;
                }
                if spec.value == Int && value.parse::<i64>().is_err() {
                    errors.push(diag(
                        idx,
                        &tok,
                        format!("{name_disp} expects an integer, got `{value}`"),
                    ));
                    continue;
                }
                // hashcat reads a charset value that names a file from that file. In
                // -a 13 each line would become a guess, so a path is refused.
                if ctx.attack_mode == 13
                    && spec.long.starts_with("custom-charset")
                    && value.contains(['/', '\\'])
                {
                    errors.push(diag(
                        idx,
                        &tok,
                        format!("{name_disp} can't contain a slash in -a 13: hashcat would read it as a file on the agent"),
                    ));
                    continue;
                }
                if was_separate {
                    separate_value = Some(value);
                }
            }
        }

        if let Some(reason) = cross_check(spec, ctx) {
            errors.push(diag(idx, &tok, reason));
            continue;
        }

        // Accept: echo the tokens verbatim into the normalized list.
        normalized.push(tok);
        if let Some(v) = separate_value {
            normalized.push(v);
        }
    }

    Report {
        ok: errors.is_empty(),
        normalized: if errors.is_empty() {
            normalized
        } else {
            Vec::new()
        },
        errors,
    }
}

/// Split a raw custom-args string into argv tokens, shell-free. Honours single
/// and double quotes and backslash escapes, but performs **no** shell expansion:
/// no command substitution, globbing, variable expansion, or operators. A bare
/// shell operator (`;`, `|`, `&`, `$(...)`, backtick, redirection) is not
/// interpreted — it becomes part of a token, which `validate` then rejects as
/// unknown or as a stray positional. Never fails: an unterminated quote simply
/// runs to the end of the input.
pub fn tokenize(raw: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            '\'' => {
                has_token = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    cur.push(q);
                }
            }
            '"' => {
                has_token = true;
                while let Some(q) = chars.next() {
                    if q == '"' {
                        break;
                    }
                    if q == '\\' {
                        if let Some(&next) = chars.peek() {
                            if next == '"' || next == '\\' {
                                cur.push(next);
                                chars.next();
                                continue;
                            }
                        }
                    }
                    cur.push(q);
                }
            }
            '\\' => {
                has_token = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            other => {
                has_token = true;
                cur.push(other);
            }
        }
    }
    if has_token {
        tokens.push(cur);
    }
    tokens
}

/// Build a representative full argv for display — the flamejob-managed core
/// (identity, session, result capture; placeholders stand in for server-chosen
/// paths) followed by the accepted custom flags. Mirrors the shape assembled by
/// `flamejob-runner::build_args`; for preview only.
pub fn effective_preview(attack_mode: i16, extra: &[String]) -> Vec<String> {
    let mut v: Vec<String> = vec![
        "hashcat".into(),
        "-m".into(),
        "<hash-type>".into(),
        "-a".into(),
        attack_mode.to_string(),
        "<hash-file>".into(),
        "<wordlist|mask>".into(),
        "--session=<id>".into(),
        "--status".into(),
        "--status-json".into(),
        "--potfile-path=<managed>".into(),
        "--outfile=<managed>".into(),
        "--quiet".into(),
    ];
    v.extend(extra.iter().cloned());
    v
}

/// A wordlist/rule reference parsed from a full-custom command. `hcargs` is
/// DB-free: it only parses the reference, leaving resolution against the
/// ingested files to the caller. A plain token is a name; `@wordlist:<uuid>` /
/// `@rule:<uuid>` carries an explicit id (for disambiguation when names clash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRef {
    /// The reference exactly as typed.
    pub raw: String,
    /// The id, when the token was an `@kind:<uuid>` reference that parsed.
    pub explicit_id: Option<uuid::Uuid>,
}

impl ResourceRef {
    fn looks_explicit(raw: &str) -> bool {
        raw.starts_with("@wordlist:") || raw.starts_with("@rule:")
    }

    fn parse(raw: &str) -> Self {
        let id = raw
            .strip_prefix("@wordlist:")
            .or_else(|| raw.strip_prefix("@rule:"))
            .and_then(|s| uuid::Uuid::parse_str(s).ok());
        ResourceRef {
            raw: raw.to_string(),
            explicit_id: id,
        }
    }
}

/// The result of parsing a full-custom hashcat command. The attack identity and
/// resource references are extracted; tuning flags are validated through the
/// same semi-custom allowlist and returned in `extra_args`. The caller resolves
/// `wordlist`/`rules` to file ids and checks `hash_type` against the hashlist.
#[derive(Debug, Clone)]
pub struct FullParse {
    pub ok: bool,
    pub attack_mode: Option<i16>,
    pub hash_type: Option<i32>,
    pub wordlist: Option<ResourceRef>,
    /// Second wordlist, for the attacks that take one.
    pub wordlist2: Option<ResourceRef>,
    pub rules: Vec<ResourceRef>,
    pub mask: Option<String>,
    /// Attack settings of `-a 4` and `-a 10`.
    pub feed_args: Vec<String>,
    pub extra_args: Vec<String>,
    pub errors: Vec<Diagnostic>,
}

/// Parse a positional that must be a dictionary into a `ResourceRef`, recording
/// a diagnostic for a malformed `@`-reference.
fn dict_ref(errors: &mut Vec<Diagnostic>, idx: usize, raw: &str) -> Option<ResourceRef> {
    if ResourceRef::looks_explicit(raw) && ResourceRef::parse(raw).explicit_id.is_none() {
        errors.push(diag(
            idx,
            raw,
            "invalid reference (expected @wordlist:<uuid>)",
        ));
        None
    } else {
        Some(ResourceRef::parse(raw))
    }
}

impl FullParse {
    /// A single human-readable line summarising the rejections, for an API
    /// error body.
    pub fn error_summary(&self) -> String {
        if self.errors.is_empty() {
            return "invalid custom command".to_string();
        }
        let joined = self
            .errors
            .iter()
            .map(|d| format!("`{}`: {}", d.token, d.reason))
            .collect::<Vec<_>>()
            .join("; ");
        format!("custom command rejected — {joined}")
    }
}

/// Parse a full-custom command (the whole hashcat invocation, typed by the
/// operator) into its identity, resources and tuning flags. Pure and
/// deterministic; DB-free. Supports every mode in `flamejob_core::attack`. In
/// `-a 13` the values of `-1` and `-2` name ingested token files. Tuning flags are
/// validated via the same allowlist as semi-custom mode; `-m`/`-a`/`-r` and the
/// positionals are extracted.
pub fn parse_full(tokens: &[String]) -> FullParse {
    let mut errors: Vec<Diagnostic> = Vec::new();
    let mut attack_mode: Option<i16> = None;
    let mut hash_type: Option<i32> = None;
    let mut positionals: Vec<(usize, String)> = Vec::new();
    let mut rules: Vec<ResourceRef> = Vec::new();
    // Non-identity options (and their values) are deferred to the semi-custom
    // validator so tuning flags share one allowlist and one set of rules.
    let mut rest: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < tokens.len() {
        let idx = i;
        let tok = tokens[idx].clone();
        i += 1;

        if tok.is_empty() {
            errors.push(diag(idx, &tok, "empty argument"));
            continue;
        }
        if !tok.starts_with('-') {
            positionals.push((idx, tok));
            continue;
        }

        let (spec_opt, name_disp, inline_val): (Option<&OptSpec>, String, Option<String>) =
            if let Some(after) = tok.strip_prefix("--") {
                if after.is_empty() {
                    errors.push(diag(idx, &tok, "`--` is not a valid option"));
                    continue;
                }
                match after.split_once('=') {
                    Some((n, v)) => (lookup_long(n), format!("--{n}"), Some(v.to_string())),
                    None => (lookup_long(after), format!("--{after}"), None),
                }
            } else {
                let mut chars = tok[1..].chars();
                let c = match chars.next() {
                    Some(c) => c,
                    None => {
                        errors.push(diag(idx, &tok, "`-` is not a valid option"));
                        continue;
                    }
                };
                let attached: String = chars.collect();
                let val = if attached.is_empty() {
                    None
                } else {
                    Some(attached)
                };
                (lookup_short(c), format!("-{c}"), val)
            };

        let spec = match spec_opt {
            Some(s) => s,
            None => {
                errors.push(diag(
                    idx,
                    &tok,
                    format!("unknown or unsupported option {name_disp}"),
                ));
                continue;
            }
        };

        // Identity / resource options are extracted here; everything else is
        // deferred to the semi-custom validator below.
        if matches!(spec.long, "hash-type" | "attack-mode" | "rules-file") {
            let value = if let Some(v) = inline_val {
                v
            } else if i < tokens.len() {
                let v = tokens[i].clone();
                i += 1;
                v
            } else {
                errors.push(diag(idx, &tok, format!("{name_disp} expects a value")));
                continue;
            };
            if value.is_empty() {
                errors.push(diag(
                    idx,
                    &tok,
                    format!("{name_disp} expects a non-empty value"),
                ));
                continue;
            }
            match spec.long {
                "hash-type" => match value.parse::<i32>() {
                    Ok(v) => hash_type = Some(v),
                    Err(_) => errors.push(diag(
                        idx,
                        &tok,
                        format!("-m expects an integer, got `{value}`"),
                    )),
                },
                "attack-mode" => match value.parse::<i16>() {
                    Ok(v) => attack_mode = Some(v),
                    Err(_) => errors.push(diag(
                        idx,
                        &tok,
                        format!("-a expects an integer, got `{value}`"),
                    )),
                },
                "rules-file" => {
                    if ResourceRef::looks_explicit(&value)
                        && ResourceRef::parse(&value).explicit_id.is_none()
                    {
                        errors.push(diag(
                            idx,
                            &tok,
                            format!("invalid reference `{value}` (expected @rule:<uuid>)"),
                        ));
                    } else {
                        rules.push(ResourceRef::parse(&value));
                    }
                }
                _ => unreachable!(),
            }
            continue;
        }

        // Defer to the semi-custom validator: push the option and, when it takes
        // a separate value token, that too.
        rest.push(tok);
        if spec.value != Flag && inline_val.is_none() && i < tokens.len() {
            rest.push(tokens[i].clone());
            i += 1;
        }
    }

    let am = match attack_mode {
        Some(a) if attack_uses(a).is_some() => Some(a),
        Some(other) => {
            errors.push(diag(
                0,
                &format!("-a {other}"),
                format!("full-custom supports -a {}", attack::ATTACK_MODES_TEXT),
            ));
            None
        }
        None => {
            errors.push(diag(0, "-a", "missing required -a (attack mode)"));
            None
        }
    };

    // -a 13: `-1` and `-2` name token files, which are ingested wordlists.
    let mut tokens13 = (None, None);
    if am == Some(13) {
        let (r, t1) = take_value(&rest, "custom-charset1");
        let (r, t2) = take_value(&r, "custom-charset2");
        rest = r;
        tokens13 = (t1, t2);
    }

    // Tuning flags share the semi-custom allowlist and attack-mode cross-checks.
    let semi = validate(
        &rest,
        &Ctx {
            attack_mode: am.unwrap_or(0),
        },
    );
    errors.extend(semi.errors);
    let extra_args = semi.normalized;

    // `-r` rule files apply only to a straight wordlist attack; combinator uses
    // -j/-k (tuning flags) and hybrids take no rules.
    if !rules.is_empty() && am.is_some() && am != Some(0) {
        errors.push(diag(
            0,
            "-r",
            "rules (-r) apply only to a straight wordlist attack (-a 0)",
        ));
    }

    let mut wordlist = None;
    let mut wordlist2 = None;
    let mut mask = None;
    let mut feed_args: Vec<String> = Vec::new();
    let np = positionals.len();
    let pos = |i: usize| positionals.get(i).map(|(idx, raw)| (*idx, raw.clone()));
    match am {
        Some(0) => {
            if np != 1 {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a wordlist attack (-a 0) takes exactly one wordlist",
                ));
            }
            if let Some((i, p)) = pos(0) {
                wordlist = dict_ref(&mut errors, i, &p);
            }
        }
        Some(1) => {
            if np != 2 {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a combinator attack (-a 1) takes exactly two wordlists (left then right)",
                ));
            }
            if let Some((i, p)) = pos(0) {
                wordlist = dict_ref(&mut errors, i, &p);
            }
            if let Some((i, p)) = pos(1) {
                wordlist2 = dict_ref(&mut errors, i, &p);
            }
        }
        Some(3) => {
            if np != 1 {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a mask attack (-a 3) takes exactly one mask",
                ));
            }
            if let Some((_, p)) = pos(0) {
                mask = Some(p);
            }
        }
        Some(6) => {
            if np != 2 {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a hybrid attack (-a 6) takes a wordlist then a mask",
                ));
            }
            if let Some((i, p)) = pos(0) {
                wordlist = dict_ref(&mut errors, i, &p);
            }
            if let Some((_, p)) = pos(1) {
                mask = Some(p);
            }
        }
        Some(7) => {
            if np != 2 {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a hybrid attack (-a 7) takes a mask then a wordlist",
                ));
            }
            if let Some((_, p)) = pos(0) {
                mask = Some(p);
            }
            if let Some((i, p)) = pos(1) {
                wordlist = dict_ref(&mut errors, i, &p);
            }
        }
        Some(4) => {
            for (_, p) in &positionals {
                match p.strip_prefix("mask=") {
                    Some(m) => mask = Some(m.to_string()),
                    None => feed_args.push(p.clone()),
                }
            }
        }
        Some(10) => {
            if np == 0 {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a PRINCE attack (-a 10) takes a wordlist, then settings such as pw-min=8",
                ));
            }
            if let Some((i, p)) = pos(0) {
                wordlist = dict_ref(&mut errors, i, &p);
            }
            feed_args = positionals.iter().skip(1).map(|(_, p)| p.clone()).collect();
        }
        Some(12) => {
            if !(2..=3).contains(&np) {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a hybrid attack (-a 12) takes a mask with ?w, then one or two wordlists",
                ));
            }
            if let Some((_, p)) = pos(0) {
                mask = Some(p);
            }
            if let Some((i, p)) = pos(1) {
                wordlist = dict_ref(&mut errors, i, &p);
            }
            if let Some((i, p)) = pos(2) {
                wordlist2 = dict_ref(&mut errors, i, &p);
            }
        }
        Some(13) => {
            if np != 1 {
                errors.push(diag(
                    0,
                    "(positionals)",
                    "a token mask attack (-a 13) takes exactly one mask",
                ));
            }
            if let Some((_, p)) = pos(0) {
                mask = Some(p);
            }
            match &tokens13.0 {
                Some(t) => wordlist = dict_ref(&mut errors, 0, t),
                None => errors.push(diag(
                    0,
                    "-1",
                    "-a 13 needs -1 with the name of an ingested token file (a wordlist with one token per line)",
                )),
            }
            if let Some(t) = &tokens13.1 {
                wordlist2 = dict_ref(&mut errors, 0, t);
            }
        }
        _ => {}
    }
    if let Some(a) = am {
        if let Err(e) = attack::check_feed_args(a, &feed_args, mask.is_some()) {
            errors.push(diag(0, "(settings)", e));
        }
        if let Some(m) = &mask {
            if let Err(e) = attack::check_mask(a, m, wordlist2.is_some()) {
                errors.push(diag(0, m, e));
            }
        }
    }

    FullParse {
        ok: errors.is_empty(),
        attack_mode: am,
        hash_type,
        wordlist,
        wordlist2,
        rules,
        mask,
        feed_args,
        extra_args,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    const MASK: Ctx = Ctx { attack_mode: 3 };
    const WORDLIST: Ctx = Ctx { attack_mode: 0 };
    const COMBINATOR: Ctx = Ctx { attack_mode: 1 };

    #[test]
    fn empty_is_ok() {
        let r = validate(&[], &WORDLIST);
        assert!(r.ok);
        assert!(r.normalized.is_empty());
    }

    #[test]
    fn accepts_safe_tuning_flags() {
        let r = validate(
            &toks(&["-O", "--kernel-accel", "2", "--kernel-loops", "128"]),
            &WORDLIST,
        );
        assert!(r.ok, "errors: {:?}", r.errors);
        assert_eq!(
            r.normalized,
            toks(&["-O", "--kernel-accel", "2", "--kernel-loops", "128"])
        );
    }

    #[test]
    fn accepts_inline_and_attached_values() {
        let r = validate(&toks(&["--kernel-accel=4", "-d1"]), &WORDLIST);
        assert!(r.ok, "errors: {:?}", r.errors);
        assert_eq!(r.normalized, toks(&["--kernel-accel=4", "-d1"]));
    }

    #[test]
    fn rejects_outfile_redirect() {
        let r = validate(&toks(&["--outfile=/etc/cron.d/x"]), &WORDLIST);
        assert!(!r.ok);
        assert_eq!(r.errors.len(), 1);
        assert!(r.errors[0].reason.contains("set by flamejob"));
    }

    #[test]
    fn rejects_dangerous_debug_file() {
        let r = validate(
            &toks(&["--debug-file", "/home/agent/.ssh/authorized_keys"]),
            &WORDLIST,
        );
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("agent"));
    }

    #[test]
    fn rejects_managed_session() {
        let r = validate(&toks(&["--session", "pwn"]), &WORDLIST);
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("flamejob"));
    }

    #[test]
    fn rejects_informational() {
        let r = validate(&toks(&["--benchmark"]), &WORDLIST);
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("no effect"));
    }

    #[test]
    fn rejects_resource_rules_in_text() {
        let r = validate(&toks(&["-r", "best64.rule"]), &WORDLIST);
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("structured pickers"));
    }

    #[test]
    fn rejects_bare_shell_like_input() {
        // The classic abuse string: no shell is involved, but every token is
        // rejected (positional / resource / positional).
        let r = validate(&toks(&["rm", "-rf", "/"]), &WORDLIST);
        assert!(!r.ok);
        assert_eq!(r.errors.len(), 3);
    }

    #[test]
    fn rejects_unknown_option() {
        let r = validate(&toks(&["--frobnicate"]), &WORDLIST);
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("unknown"));
    }

    #[test]
    fn rejects_non_integer_value() {
        let r = validate(&toks(&["--kernel-accel", "lots"]), &WORDLIST);
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("integer"));
    }

    #[test]
    fn rejects_flag_with_value() {
        let r = validate(&toks(&["-O5"]), &WORDLIST);
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("takes no value"));
    }

    #[test]
    fn rejects_value_at_end_of_input() {
        let r = validate(&toks(&["--increment-max"]), &MASK);
        assert!(!r.ok);
        assert!(r.errors[0].reason.contains("expects a value"));
    }

    #[test]
    fn flags_are_split_with_their_values() {
        let t = toks(&[
            "-O",
            "-1",
            "?l?d",
            "--increment",
            "--increment-min=3",
            "--increment-max",
            "8",
            "-n",
            "4",
            "-2?u",
        ]);
        let (kept, dropped) = split_inapplicable(&t, 0);
        assert_eq!(kept, toks(&["-O", "-n", "4"]));
        assert!(validate(&kept, &WORDLIST).ok);
        assert_eq!(dropped.len(), 7);
        assert_eq!(split_inapplicable(&t, 3), (t.clone(), vec![]));
        assert_eq!(
            without_increment(&t),
            toks(&["-O", "-1", "?l?d", "-n", "4", "-2?u"])
        );
    }

    #[test]
    fn increment_requires_mask_attack() {
        let bad = validate(&toks(&["--increment-max", "8"]), &WORDLIST);
        assert!(!bad.ok);
        assert!(bad.errors[0].reason.contains("mask"));
        let good = validate(&toks(&["--increment", "--increment-max", "8"]), &MASK);
        assert!(good.ok, "errors: {:?}", good.errors);
    }

    #[test]
    fn rule_left_right_requires_combinator() {
        let bad = validate(&toks(&["-j", "c"]), &WORDLIST);
        assert!(!bad.ok);
        let good = validate(&toks(&["-j", "c", "-k", "u"]), &COMBINATOR);
        assert!(good.ok, "errors: {:?}", good.errors);
    }

    #[test]
    fn custom_charset_requires_mask_and_is_accepted() {
        let good = validate(&toks(&["-1", "?l?d", "--increment"]), &MASK);
        assert!(good.ok, "errors: {:?}", good.errors);
        assert_eq!(good.normalized, toks(&["-1", "?l?d", "--increment"]));
    }

    #[test]
    fn error_summary_is_readable() {
        let r = validate(&toks(&["--session", "x"]), &WORDLIST);
        let s = r.error_summary();
        assert!(s.starts_with("custom hashcat arguments rejected"));
        assert!(s.contains("--session") || s.contains("session"));
    }

    #[test]
    fn tokenize_splits_on_whitespace() {
        assert_eq!(
            tokenize("-O  --kernel-accel   2"),
            toks(&["-O", "--kernel-accel", "2"])
        );
        assert!(tokenize("   ").is_empty());
        assert!(tokenize("").is_empty());
    }

    #[test]
    fn tokenize_honours_quotes_and_escapes() {
        assert_eq!(tokenize("-1 '?l ?d'"), toks(&["-1", "?l ?d"]));
        assert_eq!(tokenize("-1 \"?l ?d\""), toks(&["-1", "?l ?d"]));
        assert_eq!(tokenize(r"-1 a\ b"), toks(&["-1", "a b"]));
    }

    #[test]
    fn tokenize_does_not_interpret_shell_operators() {
        // No shell: operators are literal and then rejected by `validate`.
        let t = tokenize("-O; rm -rf /");
        let r = validate(&t, &WORDLIST);
        assert!(!r.ok);
    }

    #[test]
    fn effective_preview_shows_core_then_flags() {
        let p = effective_preview(0, &toks(&["-O"]));
        assert_eq!(p[0], "hashcat");
        assert!(p.contains(&"--quiet".to_string()));
        assert_eq!(p.last().unwrap(), "-O");
    }

    // ---- full-custom parser ----

    #[test]
    fn full_wordlist_attack_parses() {
        let p = parse_full(&toks(&["-m", "1000", "-a", "0", "rockyou.txt", "-O"]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.attack_mode, Some(0));
        assert_eq!(p.hash_type, Some(1000));
        assert_eq!(p.wordlist.as_ref().unwrap().raw, "rockyou.txt");
        assert!(p.mask.is_none());
        assert_eq!(p.extra_args, toks(&["-O"]));
    }

    #[test]
    fn full_wordlist_with_rules() {
        let p = parse_full(&toks(&[
            "-a",
            "0",
            "rockyou.txt",
            "-r",
            "best64.rule",
            "-r",
            "d3ad0ne.rule",
        ]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.rules.len(), 2);
        assert_eq!(p.rules[1].raw, "d3ad0ne.rule");
    }

    #[test]
    fn full_mask_attack_parses() {
        let p = parse_full(&toks(&["-a", "3", "?u?l?l?l?d?d"]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.attack_mode, Some(3));
        assert_eq!(p.mask.as_deref(), Some("?u?l?l?l?d?d"));
        assert!(p.wordlist.is_none());
    }

    #[test]
    fn full_rejects_rules_on_mask_attack() {
        let p = parse_full(&toks(&["-a", "3", "?d?d", "-r", "x.rule"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("straight wordlist")));
    }

    #[test]
    fn full_requires_attack_mode() {
        let p = parse_full(&toks(&["rockyou.txt"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("missing required -a")));
    }

    #[test]
    fn full_rejects_unsupported_attack_mode() {
        let p = parse_full(&toks(&["-a", "9", "x"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("full-custom supports")));
    }

    #[test]
    fn full_rejects_missing_wordlist() {
        let p = parse_full(&toks(&["-a", "0"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("exactly one wordlist")));
    }

    #[test]
    fn full_rejects_extra_positional() {
        let p = parse_full(&toks(&["-a", "0", "a.txt", "b.txt"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("exactly one wordlist")));
    }

    #[test]
    fn full_rejects_managed_option_in_command() {
        let p = parse_full(&toks(&["-a", "0", "rockyou.txt", "--session", "pwn"]));
        assert!(!p.ok);
        assert!(p.errors.iter().any(|e| e.reason.contains("flamejob")));
    }

    #[test]
    fn full_rejects_dangerous_option_in_command() {
        let p = parse_full(&toks(&["-a", "0", "rockyou.txt", "--outfile=/tmp/x"]));
        assert!(!p.ok);
    }

    #[test]
    fn full_tuning_cross_checks_use_parsed_attack_mode() {
        // --increment-max is mask-only; valid under -a 3, rejected under -a 0.
        let good = parse_full(&toks(&[
            "-a",
            "3",
            "?d?d?d",
            "--increment",
            "--increment-max",
            "6",
        ]));
        assert!(good.ok, "errors: {:?}", good.errors);
        let bad = parse_full(&toks(&["-a", "0", "rockyou.txt", "--increment-max", "6"]));
        assert!(!bad.ok);
        assert!(bad.errors.iter().any(|e| e.reason.contains("mask")));
    }

    #[test]
    fn full_explicit_wordlist_reference() {
        let id = uuid::Uuid::nil();
        let p = parse_full(&toks(&["-a", "0", &format!("@wordlist:{id}")]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.wordlist.as_ref().unwrap().explicit_id, Some(id));
    }

    #[test]
    fn full_rejects_bad_explicit_reference() {
        let p = parse_full(&toks(&["-a", "0", "@wordlist:not-a-uuid"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("invalid reference")));
    }

    #[test]
    fn full_m_not_integer_errors() {
        let p = parse_full(&toks(&["-m", "NTLM", "-a", "0", "rockyou.txt"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("-m expects an integer")));
    }

    #[test]
    fn full_combinator_two_dicts() {
        let p = parse_full(&toks(&["-a", "1", "left.txt", "right.txt"]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.attack_mode, Some(1));
        assert_eq!(p.wordlist.as_ref().unwrap().raw, "left.txt");
        assert_eq!(p.wordlist2.as_ref().unwrap().raw, "right.txt");
        assert!(p.mask.is_none());
    }

    #[test]
    fn full_combinator_requires_exactly_two() {
        let one = parse_full(&toks(&["-a", "1", "only.txt"]));
        assert!(!one.ok);
        assert!(one.errors.iter().any(|e| e.reason.contains("exactly two")));
        let three = parse_full(&toks(&["-a", "1", "a", "b", "c"]));
        assert!(!three.ok);
    }

    #[test]
    fn full_combinator_allows_rule_left_right() {
        // -j/-k are combinator-only and were unusable while -a 1 was rejected.
        let p = parse_full(&toks(&[
            "-a",
            "1",
            "left.txt",
            "right.txt",
            "-j",
            "c",
            "-k",
            "u",
        ]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.extra_args, toks(&["-j", "c", "-k", "u"]));
    }

    #[test]
    fn full_combinator_rejects_rules_file() {
        let p = parse_full(&toks(&["-a", "1", "a.txt", "b.txt", "-r", "x.rule"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("straight wordlist")));
    }

    #[test]
    fn full_hybrid_6_dict_then_mask() {
        let p = parse_full(&toks(&["-a", "6", "rockyou.txt", "?d?d?d"]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.attack_mode, Some(6));
        assert_eq!(p.wordlist.as_ref().unwrap().raw, "rockyou.txt");
        assert_eq!(p.mask.as_deref(), Some("?d?d?d"));
        assert!(p.wordlist2.is_none());
    }

    #[test]
    fn full_hybrid_7_mask_then_dict() {
        let p = parse_full(&toks(&["-a", "7", "?d?d?d", "rockyou.txt"]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.attack_mode, Some(7));
        assert_eq!(p.mask.as_deref(), Some("?d?d?d"));
        assert_eq!(p.wordlist.as_ref().unwrap().raw, "rockyou.txt");
    }

    #[test]
    fn full_hybrid_wrong_positional_count() {
        let p = parse_full(&toks(&["-a", "6", "rockyou.txt"]));
        assert!(!p.ok);
        assert!(p
            .errors
            .iter()
            .any(|e| e.reason.contains("wordlist then a mask")));
    }

    #[test]
    fn flags_follow_the_new_attacks() {
        let v = |a, t: &[&str]| validate(&toks(t), &Ctx { attack_mode: a });
        assert!(v(12, &["-1", "?l?d", "-j", "c", "-k", "u"]).ok);
        assert!(!v(12, &["--increment"]).ok);
        assert!(v(13, &["--increment", "-3", "abc"]).ok);
        // The token files own -1 and -2; a path would be read off the agent's disk.
        assert!(!v(13, &["-1", "abc"]).ok);
        assert!(!v(13, &["-3", "/etc/shadow"]).ok);
        assert!(!v(13, &["-4etc/shadow"]).ok);
        assert!(!v(10, &["-1", "abc"]).ok);
        assert!(v(4, &["-1", "tT", "-O"]).ok);
    }

    #[test]
    fn full_pcfg() {
        let p = parse_full(&toks(&["-a", "4"]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert!(p.wordlist.is_none() && p.feed_args.is_empty());
        let p = parse_full(&toks(&[
            "-m",
            "0",
            "-a",
            "4",
            "default-passwords",
            "omen=0",
            "mask=?u?l?l?d",
        ]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.feed_args, toks(&["default-passwords", "omen=0"]));
        assert_eq!(p.mask.as_deref(), Some("?u?l?l?d"));
        for bad in ["/root/rules", "hintfile=/etc/passwd", "lookup=x"] {
            assert!(!parse_full(&toks(&["-a", "4", bad])).ok, "{bad}");
        }
    }

    #[test]
    fn full_prince() {
        let p = parse_full(&toks(&[
            "-a",
            "10",
            "words.txt",
            "pw-min=8",
            "elem-cnt-max=3",
        ]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.wordlist.as_ref().unwrap().raw, "words.txt");
        assert_eq!(p.feed_args, toks(&["pw-min=8", "elem-cnt-max=3"]));
        assert!(!parse_full(&toks(&["-a", "10"])).ok);
        assert!(!parse_full(&toks(&["-a", "10", "a.txt", "b.txt"])).ok);
    }

    #[test]
    fn full_hybrid_12() {
        let p = parse_full(&toks(&["-a", "12", "?w-?q!", "a.txt", "b.txt"]));
        assert!(p.ok, "errors: {:?}", p.errors);
        assert_eq!(p.mask.as_deref(), Some("?w-?q!"));
        assert_eq!(p.wordlist.as_ref().unwrap().raw, "a.txt");
        assert_eq!(p.wordlist2.as_ref().unwrap().raw, "b.txt");
        assert!(!parse_full(&toks(&["-a", "12", "?d?d", "a.txt"])).ok);
        assert!(!parse_full(&toks(&["-a", "12", "?w?d"])).ok);
    }

    #[test]
    fn full_token_mask_takes_its_token_files_from_1_and_2() {
        for t in [
            &[
                "-a",
                "13",
                "?1?2?d",
                "-1",
                "greek.txt",
                "-2",
                "emoji.txt",
                "-O",
            ][..],
            &[
                "-a",
                "13",
                "?1?2?d",
                "-1greek.txt",
                "--custom-charset2=emoji.txt",
                "-O",
            ][..],
        ] {
            let p = parse_full(&toks(t));
            assert!(p.ok, "errors: {:?}", p.errors);
            assert_eq!(p.wordlist.as_ref().unwrap().raw, "greek.txt");
            assert_eq!(p.wordlist2.as_ref().unwrap().raw, "emoji.txt");
            assert_eq!(p.extra_args, toks(&["-O"]));
        }
        assert!(!parse_full(&toks(&["-a", "13", "?1?d"])).ok);
    }
}

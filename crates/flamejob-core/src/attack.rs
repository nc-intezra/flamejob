//! What each hashcat attack mode takes, and how its command line is built.
//!
//! The single source of truth for the control plane (submit checks, previews, the
//! local runner) and the agent, so a job can't be checked one way and run another.

/// The attack modes flamejob can run.
pub const ATTACK_MODES: [i16; 9] = [0, 1, 3, 4, 6, 7, 10, 12, 13];

/// The same list for messages.
pub const ATTACK_MODES_TEXT: &str = "0, 1, 3, 4, 6, 7, 10, 12 or 13";

/// hashcat's own message when an attack has no countable keyspace.
pub const KEYSPACE_UNSTATED: &str = "keyspace cannot be stated";

/// The rulesets hashcat 8.1.0 ships for `-a 4`. Only these can be named: hashcat
/// takes any other name as a path on the agent.
pub const PCFG_RULESETS: [&str; 12] = [
    "default-passwords",
    "hints",
    "keyboard-walks-arabic",
    "keyboard-walks-czech",
    "keyboard-walks-english",
    "keyboard-walks-french",
    "keyboard-walks-greek",
    "keyboard-walks-hebrew",
    "keyboard-walks-persian",
    "keyboard-walks-russian",
    "keyboard-walks-thai",
    "keyboard-walks-vietnamese",
];

/// Longest single attack setting accepted.
const MAX_FEED_ARG: usize = 4096;

/// Whether an attack takes an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    No,
    Optional,
    Required,
}

impl Need {
    pub fn used(self) -> bool {
        self != Need::No
    }
}

/// The inputs an attack mode takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttackUses {
    pub wordlist: Need,
    pub wordlist2: Need,
    pub mask: Need,
    /// Rule files (`-r`).
    pub rules: bool,
    /// `feed_args`: rulesets and `key=value` settings.
    pub settings: bool,
}

/// What `attack_mode` takes, or `None` for a mode flamejob can't run.
///
/// - `-a 0` wordlist (and rules), `-a 1` two wordlists, `-a 3` mask
/// - `-a 6` wordlist + mask, `-a 7` mask + wordlist
/// - `-a 4` PCFG: settings only; a mask narrows it to one shape
/// - `-a 10` PRINCE: wordlist and settings
/// - `-a 12` mask with `?w` (and `?q`): one or two wordlists
/// - `-a 13` token mask: a mask whose `?1` (and `?2`) come from token files, which
///   are wordlists with one token per line
pub fn attack_uses(attack_mode: i16) -> Option<AttackUses> {
    use Need::*;
    let u = |wordlist, wordlist2, mask, rules, settings| {
        Some(AttackUses {
            wordlist,
            wordlist2,
            mask,
            rules,
            settings,
        })
    };
    match attack_mode {
        0 => u(Required, No, No, true, false),
        1 => u(Required, Required, No, false, false),
        3 => u(No, No, Required, false, false),
        4 => u(No, No, Optional, false, true),
        6 | 7 => u(Required, No, Required, false, false),
        10 => u(Required, No, No, false, true),
        12 | 13 => u(Required, Optional, Required, false, false),
        _ => None,
    }
}

/// Modes whose candidate order comes from a hashcat feed's own algorithm and data
/// files. A chunk's offsets only mean the same thing on the same hashcat release.
pub fn is_release_ordered(attack_mode: i16) -> bool {
    matches!(attack_mode, 4 | 10 | 13)
}

/// The inputs of one attack, already resolved to paths.
#[derive(Debug, Clone, Default)]
pub struct AttackInputs {
    pub wordlist: Option<String>,
    pub wordlist2: Option<String>,
    pub mask: Option<String>,
    pub feed_args: Vec<String>,
}

/// The attack's share of a hashcat command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackArgv {
    /// Follow the hash file, in order.
    pub positionals: Vec<String>,
    /// Options that carry an input (the token files of `-a 13`).
    pub options: Vec<String>,
}

/// Build the attack's arguments. `Err` names the missing input.
pub fn attack_argv(attack_mode: i16, i: &AttackInputs) -> Result<AttackArgv, String> {
    let wl = || {
        i.wordlist
            .clone()
            .ok_or_else(|| format!("-a {attack_mode} needs a wordlist"))
    };
    let mask = || {
        i.mask
            .clone()
            .ok_or_else(|| format!("-a {attack_mode} needs a mask"))
    };
    let mut options = Vec::new();
    let positionals = match attack_mode {
        0 => vec![wl()?],
        1 => vec![
            wl()?,
            i.wordlist2
                .clone()
                .ok_or("-a 1 needs a second input (the right-hand wordlist)")?,
        ],
        3 => vec![mask()?],
        6 => vec![wl()?, mask()?],
        7 => vec![mask()?, wl()?],
        4 => {
            let mut p = i.feed_args.clone();
            if let Some(m) = i.mask.as_deref().filter(|m| !m.is_empty()) {
                p.push(format!("mask={m}"));
            }
            p
        }
        10 => {
            let mut p = vec![wl()?];
            p.extend(i.feed_args.iter().cloned());
            p
        }
        12 => {
            let mut p = vec![mask()?, wl()?];
            p.extend(i.wordlist2.clone());
            p
        }
        13 => {
            options.extend(["-1".to_string(), wl()?]);
            if let Some(t2) = &i.wordlist2 {
                options.extend(["-2".to_string(), t2.clone()]);
            }
            vec![mask()?]
        }
        other => return Err(unsupported_mode(other)),
    };
    Ok(AttackArgv {
        positionals,
        options,
    })
}

pub fn unsupported_mode(attack_mode: i16) -> String {
    format!("unsupported attack mode -a {attack_mode} (use {ATTACK_MODES_TEXT})")
}

/// The codes that follow `?` in a mask, in order. `??` is a literal and is skipped.
fn mask_codes(mask: &str) -> Vec<char> {
    let mut out = Vec::new();
    let mut chars = mask.chars();
    while let Some(c) = chars.next() {
        if c == '?' {
            match chars.next() {
                Some('?') | None => {}
                Some(code) => out.push(code),
            }
        }
    }
    out
}

/// Check that the mask of `-a 12` / `-a 13` places the inputs the job has.
pub fn check_mask(attack_mode: i16, mask: &str, has_second: bool) -> Result<(), String> {
    let codes = mask_codes(mask);
    let count = |c| codes.iter().filter(|x| **x == c).count();
    match attack_mode {
        12 => {
            if count('w') != 1 {
                return Err(
                    "the mask of -a 12 must contain ?w exactly once: it marks where the word goes, e.g. ?d?w?d?d"
                        .into(),
                );
            }
            match (count('q'), has_second) {
                (0, false) => Ok(()),
                (0, true) => Err(
                    "a second wordlist was given, but the mask has no ?q to say where it goes"
                        .into(),
                ),
                (1, true) => {
                    let at = |c| codes.iter().position(|x| *x == c);
                    if at('q') < at('w') {
                        Err("?q must come after ?w in the mask".into())
                    } else {
                        Ok(())
                    }
                }
                (1, false) => Err("the mask uses ?q, so -a 12 needs a second wordlist".into()),
                _ => Err("the mask may contain ?q only once".into()),
            }
        }
        13 => {
            if count('1') == 0 {
                return Err(
                    "the mask of -a 13 must use ?1, the tokens in the token file, e.g. ?1?1?d"
                        .into(),
                );
            }
            match (count('2') > 0, has_second) {
                (true, false) => Err("the mask uses ?2, so -a 13 needs a second token file".into()),
                (false, true) => {
                    Err("a second token file was given, but the mask has no ?2".into())
                }
                _ => Ok(()),
            }
        }
        _ => Ok(()),
    }
}

/// Check the settings of `-a 4` and `-a 10`: allowlisted names, typed values.
/// Everything that could read a file on the agent, or change what the run reports,
/// is refused.
pub fn check_feed_args(attack_mode: i16, args: &[String], has_mask: bool) -> Result<(), String> {
    if args.is_empty() {
        return Ok(());
    }
    if !attack_uses(attack_mode).is_some_and(|u| u.settings) {
        return Err(format!(
            "attack settings are only for -a 4 and -a 10, not -a {attack_mode}"
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    let mut rulesets = 0usize;
    let value_of = |k: &str| -> Option<String> {
        args.iter()
            .find_map(|a| a.strip_prefix(k)?.strip_prefix('=').map(String::from))
    };
    for a in args {
        if a.len() > MAX_FEED_ARG || a.chars().any(char::is_control) {
            return Err("an attack setting is too long or holds a control character".into());
        }
        let Some((key, val)) = a.split_once('=') else {
            if attack_mode != 4 {
                return Err(format!("`{a}` is not a setting: write it as name=value"));
            }
            if !PCFG_RULESETS.contains(&a.as_str()) {
                return Err(format!(
                    "`{a}` is not a ruleset hashcat ships. Use one of: {}",
                    PCFG_RULESETS.join(", ")
                ));
            }
            if !seen.is_empty() {
                return Err("name the rulesets before the settings".into());
            }
            rulesets += 1;
            continue;
        };
        if seen.contains(&key) {
            return Err(format!("`{key}` is set twice"));
        }
        seen.push(key);
        let num = |lo: u64, hi: u64| match val.parse::<u64>() {
            Ok(n) if (lo..=hi).contains(&n) => Ok(()),
            _ => Err(format!("`{key}` must be a number from {lo} to {hi}")),
        };
        match (attack_mode, key) {
            (4, "scale" | "costmax") => num(1, 64)?,
            (4, "omen" | "hintrepeat") => num(0, 1)?,
            (4, "pwmin" | "pwmax") => num(0, 256)?,
            (4, "weights") => {
                if val.is_empty() || !val.split(':').all(|w| w.parse::<u32>().is_ok()) {
                    return Err("`weights` is a list such as 9:1, one number per ruleset".into());
                }
            }
            (4, "hintrank") => {
                if !matches!(val, "zipf" | "linear" | "flat") {
                    return Err("`hintrank` must be zipf, linear or flat".into());
                }
            }
            (4, "hintwords" | "contains") => {
                if val.split(',').any(str::is_empty) {
                    return Err(format!(
                        "`{key}` is a comma-separated list with no empty parts"
                    ));
                }
            }
            (4, "mask") => return Err("put the mask in the job's mask field".into()),
            (10, "pw-min" | "pw-max" | "elem-cnt-min") => num(1, 256)?,
            (10, "elem-cnt-max") => num(1, 8)?,
            (10, "wl-max") => num(0, u64::MAX)?,
            (10, "wl-dist-len") => num(0, 1)?,
            _ => {
                return Err(format!(
                    "`{key}` is not a setting flamejob allows for -a {attack_mode}"
                ))
            }
        }
    }
    if attack_mode == 4 {
        if args.iter().any(|a| a == "hints") && !seen.contains(&"hintwords") {
            return Err("the `hints` ruleset needs hintwords=word,word".into());
        }
        if has_mask && seen.contains(&"contains") {
            return Err("`contains` can't be combined with a mask".into());
        }
        if value_of("omen").as_deref() == Some("1") && (has_mask || seen.contains(&"contains")) {
            return Err("omen=1 can't be combined with a mask or `contains`".into());
        }
        if let Some(w) = value_of("weights") {
            if w.split(':').count() != rulesets.max(1) {
                return Err("`weights` needs one number per ruleset".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(w1: &str, w2: &str, mask: &str, feed: &[&str]) -> AttackInputs {
        let o = |s: &str| (!s.is_empty()).then(|| s.to_string());
        AttackInputs {
            wordlist: o(w1),
            wordlist2: o(w2),
            mask: o(mask),
            feed_args: feed.iter().map(|s| s.to_string()).collect(),
        }
    }
    fn argv(mode: i16, i: AttackInputs) -> (Vec<String>, Vec<String>) {
        let a = attack_argv(mode, &i).unwrap();
        (a.positionals, a.options)
    }
    fn feed(mode: i16, args: &[&str], mask: bool) -> Result<(), String> {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        check_feed_args(mode, &v, mask)
    }

    #[test]
    fn classic_modes_order_their_inputs() {
        assert_eq!(argv(0, inputs("d1", "d2", "m", &[])).0, ["d1"]);
        assert_eq!(argv(1, inputs("l", "r", "", &[])).0, ["l", "r"]);
        assert_eq!(argv(3, inputs("d1", "", "?a?a", &[])).0, ["?a?a"]);
        assert_eq!(argv(6, inputs("d", "", "?d?d", &[])).0, ["d", "?d?d"]);
        assert_eq!(argv(7, inputs("d", "", "?d?d", &[])).0, ["?d?d", "d"]);
    }

    #[test]
    fn new_modes_order_their_inputs() {
        assert!(argv(4, inputs("", "", "", &[])).0.is_empty());
        assert_eq!(
            argv(4, inputs("", "", "?l?d", &["default-passwords", "omen=0"])).0,
            ["default-passwords", "omen=0", "mask=?l?d"]
        );
        assert_eq!(
            argv(10, inputs("d", "", "", &["pw-min=8"])).0,
            ["d", "pw-min=8"]
        );
        assert_eq!(argv(12, inputs("d", "", "?d?w", &[])).0, ["?d?w", "d"]);
        assert_eq!(
            argv(12, inputs("d", "e", "?w-?q", &[])).0,
            ["?w-?q", "d", "e"]
        );
        let (p, o) = argv(13, inputs("t1", "t2", "?1?2", &[]));
        assert_eq!(p, ["?1?2"]);
        assert_eq!(o, ["-1", "t1", "-2", "t2"]);
    }

    #[test]
    fn a_missing_input_is_an_error_not_a_shorter_command() {
        for m in [0, 1, 3, 6, 7, 10, 12, 13] {
            assert!(attack_argv(m, &AttackInputs::default()).is_err(), "-a {m}");
        }
        assert!(attack_argv(1, &inputs("l", "", "", &[])).is_err());
        assert!(attack_argv(9, &inputs("l", "r", "m", &[])).is_err());
        for m in ATTACK_MODES {
            assert!(attack_uses(m).is_some());
        }
    }

    #[test]
    fn hybrid_mask_markers() {
        for ok in ["?w", "?d?w?d?d", "pre?w??", "?1?w"] {
            assert!(check_mask(12, ok, false).is_ok(), "{ok}");
        }
        for bad in ["?d?d", "??w", "?w?w", "?w?q", ""] {
            assert!(check_mask(12, bad, false).is_err(), "{bad}");
        }
        assert!(check_mask(12, "?w-?q!", true).is_ok());
        assert!(check_mask(12, "?q?w", true).is_err());
        assert!(check_mask(12, "?w?d", true).is_err());
    }

    #[test]
    fn token_mask_markers() {
        assert!(check_mask(13, "?1?1?d", false).is_ok());
        assert!(check_mask(13, "?1?2", true).is_ok());
        assert!(check_mask(13, "?d?d", false).is_err());
        assert!(check_mask(13, "?1?2", false).is_err());
        assert!(check_mask(13, "?1?d", true).is_err());
    }

    #[test]
    fn feed_settings_are_allowlisted() {
        assert!(feed(4, &[], false).is_ok());
        assert!(feed(
            4,
            &["default-passwords", "keyboard-walks-russian", "weights=9:1"],
            false
        )
        .is_ok());
        assert!(feed(4, &["hints", "hintwords=tom,1992"], true).is_ok());
        assert!(feed(4, &["contains=19?d?d,tom", "pwmin=8", "pwmax=12"], false).is_ok());
        assert!(feed(10, &["pw-min=8", "pw-max=16", "elem-cnt-max=4"], false).is_ok());
        // Anything that names a file on the agent, or an unknown name.
        for bad in [
            "/etc/shadow",
            "../x",
            "my-ruleset",
            "hintfile=/etc/passwd",
            "lookup=x",
            "hintaccount=1",
            "mask=?d",
            "--stdout",
            "scale=0",
            "scale=x",
            "weights=1:1",
            "hintwords=a,,b",
        ] {
            assert!(feed(4, &[bad], false).is_err(), "{bad}");
        }
        assert!(feed(4, &["hints"], false).is_err());
        assert!(feed(4, &["omen=0", "omen=0"], false).is_err());
        assert!(feed(4, &["omen=0", "default-passwords"], false).is_err());
        assert!(feed(4, &["contains=a"], true).is_err());
        assert!(feed(4, &["omen=1"], true).is_err());
        for bad in [
            "words.txt",
            "elem-cnt-max=9",
            "pw-min=0",
            "kbits=4",
            "omen=0",
        ] {
            assert!(feed(10, &[bad], false).is_err(), "{bad}");
        }
        assert!(feed(0, &["omen=0"], false).is_err());
        assert!(feed(12, &["omen=0"], false).is_err());
    }
}

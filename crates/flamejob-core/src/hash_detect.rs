//! Which hashcat hash types could a hash line be?
//!
//! Every hashcat module describes its hash format as a list of tokens (lengths,
//! separators, signatures, character sets). `hash_formats` holds those
//! descriptions, recorded from hashcat's own modules, and `matches` applies them
//! the way hashcat's parser does. So this answers what `hashcat --identify`
//! answers, without needing hashcat or an agent.
//!
//! Most formats are shared: 32 hex digits may be MD5, NTLM, MD4 or others, and
//! nothing in the hash can tell them apart. The result is therefore a ranked
//! list, and `suggested` is only set when one answer stands out.

use crate::hash_formats::FORMATS;

/// One token of a format. Lengths are in bytes; `min`/`max` are -1 when the
/// format sets no limit.
pub(crate) struct Token {
    pub attr: u16,
    /// Exact length, for a `FIXED` token.
    pub len: i32,
    pub min: i32,
    pub max: i32,
    /// Separator that ends the token (unless `FIXED` or last).
    pub sep: u8,
}

/// A format and the hash types that use it.
pub(crate) struct Format {
    pub modes: &'static [i32],
    pub signatures: &'static [&'static str],
    pub tokens: &'static [Token],
}

pub(crate) const fn t(attr: u16, len: i32, min: i32, max: i32, sep: u8) -> Token {
    Token {
        attr,
        len,
        min,
        max,
        sep,
    }
}

// hashcat's TOKEN_ATTR_* bits.
const FIXED: u16 = 1;
const SEPARATOR_FARTHEST: u16 = 1 << 1;
const OPTIONAL_ROUNDS: u16 = 1 << 2;
const SIGNATURE: u16 = 1 << 3;
const DIGIT: u16 = 1 << 5;
const FLOAT: u16 = 1 << 6;
const HEX: u16 = 1 << 7;
const BASE64A: u16 = 1 << 8;
const BASE64B: u16 = 1 << 9;
const BASE64C: u16 = 1 << 10;
const BASE58: u16 = 1 << 11;
const BECH32: u16 = 1 << 12;
const ANY_CLASS: u16 =
    DIGIT | FLOAT | HEX | BASE64A | BASE64B | BASE64C | BASE58 | BECH32 | SIGNATURE;

/// The types people meet most, in the order to offer them. Used to rank types
/// that share a format, and shown first in the dashboard's picker.
pub const COMMON_HASH_TYPES: &[i32] = &[
    0, 1000, 100, 1400, 1700, 900, 500, 1800, 7400, 3200, 1500, 400, 3000, 5500, 5600, 1100, 2100,
    13100, 19600, 19700, 18200, 22000,
];

/// How many lines of a file are worth looking at.
pub const MAX_DETECT_LINES: usize = 50;

/// What `detect` found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Detection {
    /// Types every line fits, likeliest first.
    pub candidates: Vec<i32>,
    /// The type to preselect, when one clearly stands out.
    pub suggested: Option<i32>,
    /// Set when the first line is a known format but no single type fits all the
    /// lines: the 1-based number (blank lines not counted) of the first line
    /// that doesn't fit the ones before it.
    pub mixed_at: Option<usize>,
}

/// Identify the hash type shared by `lines` (blank ones are ignored, and only
/// the first `MAX_DETECT_LINES` others are read).
pub fn detect<'a>(lines: impl IntoIterator<Item = &'a str>) -> Detection {
    let mut common: Option<Vec<Match>> = None;
    let lines = lines.into_iter().map(str::trim).filter(|l| !l.is_empty());
    for (i, line) in lines.take(MAX_DETECT_LINES).enumerate() {
        let found = matches(line);
        if found.is_empty() {
            return Detection {
                mixed_at: (i > 0).then_some(i + 1),
                ..Default::default()
            };
        }
        common = Some(match common {
            None => found,
            Some(prev) => {
                let both: Vec<Match> = prev
                    .into_iter()
                    .filter(|p| found.iter().any(|f| f.mode == p.mode))
                    .collect();
                if both.is_empty() {
                    return Detection {
                        mixed_at: Some(i + 1),
                        ..Default::default()
                    };
                }
                both
            }
        });
    }
    let mut found = common.unwrap_or_default();
    found.sort_by_key(|m| (std::cmp::Reverse(m.score), common_rank(m.mode), m.mode));
    Detection {
        suggested: suggest(&found),
        candidates: found.iter().map(|m| m.mode).collect(),
        mixed_at: None,
    }
}

fn common_rank(mode: i32) -> usize {
    COMMON_HASH_TYPES
        .iter()
        .position(|m| *m == mode)
        .unwrap_or(usize::MAX)
}

/// The first type, if it is the only one, or if no other common type fits as well
/// and the format is more than "a hash and any salt" (which dozens share).
fn suggest(found: &[Match]) -> Option<i32> {
    let first = found.first()?;
    let is_common = |m: &Match| common_rank(m.mode) != usize::MAX;
    let stands_out = found.len() == 1
        || (is_common(first)
            && !found[1..]
                .iter()
                .any(|m| is_common(m) && m.score >= first.score)
            && (!first.has_free_token || found.len() <= 3));
    stands_out.then_some(first.mode)
}

#[derive(Debug, Clone, Copy)]
struct Match {
    mode: i32,
    /// How much of the line the format pins down; higher is stronger evidence.
    score: u32,
    /// Some token accepts anything (a salt, a user name).
    has_free_token: bool,
}

/// Every hash type whose format `line` fits.
fn matches(line: &str) -> Vec<Match> {
    if is_pwdump(line) {
        // user:rid:LM:NT:::, which hashcat reads whole for these two types.
        return [1000, 3000]
            .map(|mode| Match {
                mode,
                score: if mode == 1000 { 1 } else { 0 },
                has_free_token: false,
            })
            .to_vec();
    }
    let mut out: Vec<Match> = Vec::new();
    for f in FORMATS {
        if !fits(line.as_bytes(), f) {
            continue;
        }
        let score = f.tokens.iter().map(token_score).sum();
        let has_free_token = f.tokens.iter().any(|t| token_score(t) == 0);
        for &mode in f.modes {
            match out.iter_mut().find(|m| m.mode == mode) {
                Some(m) if m.score >= score => {}
                Some(m) => {
                    m.score = score;
                    m.has_free_token = has_free_token;
                }
                None => out.push(Match {
                    mode,
                    score,
                    has_free_token,
                }),
            }
        }
    }
    out
}

fn token_score(t: &Token) -> u32 {
    if t.attr & SIGNATURE != 0 {
        return 100;
    }
    let exact = t.attr & FIXED != 0 || (t.min >= 0 && t.min == t.max);
    let class = t.attr & ANY_CLASS != 0;
    u32::from(exact) * 2 + u32::from(class)
}

/// `user:rid:LM:NT:::` as written by pwdump, secretsdump and similar.
fn is_pwdump(line: &str) -> bool {
    let p: Vec<&str> = line.split(':').collect();
    let hash = |s: &str| s.len() == 32 && in_class(s.as_bytes(), HEX);
    p.len() >= 6 && !p[1].is_empty() && in_class(p[1].as_bytes(), DIGIT) && hash(p[2]) && hash(p[3])
}

/// hashcat's `input_tokenizer`: split `line` by the format, then check each part.
fn fits(line: &[u8], f: &Format) -> bool {
    let mut rest = line;
    for (i, t) in f.tokens.iter().enumerate() {
        let last = i + 1 == f.tokens.len();
        let part;
        if t.attr & FIXED != 0 {
            let len = t.len as usize;
            if rest.len() < len || (last && rest.len() != len) {
                return false;
            }
            (part, rest) = rest.split_at(len);
        } else if last {
            (part, rest) = (rest, &[]);
        } else {
            if t.attr & OPTIONAL_ROUNDS != 0 {
                rest = skip_rounds(rest);
            }
            let mut seps = rest.iter();
            let pos = if t.attr & SEPARATOR_FARTHEST != 0 {
                seps.rposition(|b| *b == t.sep)
            } else {
                seps.position(|b| *b == t.sep)
            };
            let Some(pos) = pos else { return false };
            part = &rest[..pos];
            rest = &rest[pos + 1..];
        }
        if !token_ok(part, t, f.signatures) {
            return false;
        }
    }
    true
}

fn token_ok(part: &[u8], t: &Token, signatures: &[&str]) -> bool {
    let len = part.len() as i32;
    if (t.min >= 0 && len < t.min) || (t.max >= 0 && len > t.max) {
        return false;
    }
    // Like hashcat, compare only as much as the token holds: some modules declare
    // a signature longer than its token.
    if t.attr & SIGNATURE != 0 && !signatures.iter().any(|s| s.as_bytes().starts_with(part)) {
        return false;
    }
    [DIGIT, FLOAT, HEX, BASE64A, BASE64B, BASE64C, BASE58, BECH32]
        .iter()
        .all(|c| t.attr & c == 0 || in_class(part, *c))
}

/// Skip a `rounds=5000$` prefix, as in sha512crypt.
fn skip_rounds(s: &[u8]) -> &[u8] {
    let Some(rest) = s.strip_prefix(b"rounds=") else {
        return s;
    };
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    match rest.get(digits) {
        Some(b'$') => &rest[digits + 1..],
        _ => s,
    }
}

fn in_class(s: &[u8], class: u16) -> bool {
    s.iter().all(|b| {
        let an = b.is_ascii_alphanumeric();
        match class {
            DIGIT => b.is_ascii_digit(),
            FLOAT => b.is_ascii_digit() || *b == b'.',
            HEX => b.is_ascii_hexdigit(),
            BASE64A => an || matches!(b, b'+' | b'/' | b'='),
            BASE64B => an || matches!(b, b'.' | b'/' | b'='),
            BASE64C => an || matches!(b, b'_' | b'-' | b'='),
            BASE58 => an && !matches!(b, b'0' | b'O' | b'I' | b'l'),
            BECH32 => b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(b),
            _ => true,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX32: &str = "8846f7eaee8fb117ad06bdd830b7586c";

    fn one(line: &str) -> Detection {
        detect([line])
    }

    /// hashcat's own example hash for each type (see tools/hash-types).
    #[test]
    fn every_hashcat_example_is_detected_as_its_type() {
        let mut n = 0;
        for row in include_str!("../tests/hash_examples.tsv").lines() {
            let (mode, hash) = row.split_once('\t').unwrap();
            let found = one(hash).candidates;
            assert!(
                found.contains(&mode.parse().unwrap()),
                "{mode}: {hash} gave {found:?}"
            );
            n += 1;
        }
        assert!(n > 350, "only {n} examples");
    }

    #[test]
    fn every_detectable_type_has_a_name() {
        let named = |m: &i32| crate::hash_type_name(*m).is_some();
        assert!(FORMATS.iter().flat_map(|f| f.modes).all(named));
        assert!(COMMON_HASH_TYPES.iter().all(named));
    }

    #[test]
    fn ambiguous_hashes_are_ranked_and_not_preselected() {
        let d = one(HEX32);
        assert_eq!(d.candidates[..3], [0, 1000, 900]);
        assert_eq!(d.suggested, None);
        // A hash with a salt could be one of dozens.
        let d = one(&format!("{HEX32}:salt"));
        assert!(d.candidates.len() > 10);
        assert_eq!(d.suggested, None);
    }

    #[test]
    fn distinctive_hashes_are_preselected() {
        assert_eq!(one(&"a".repeat(40)).suggested, Some(100));
        let bcrypt = "$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou";
        assert_eq!(one(bcrypt).suggested, Some(3200));
        let v2 = format!("admin::CORP:1122334455667788:{HEX32}:0101000000000000");
        assert_eq!(one(&v2).suggested, Some(5600));
        assert_eq!(
            one("$6$rounds=5000$saltsalt$iBn9BNFTR2SwQkOPBeQYs5tqvrCJ0OYpHYAyr5EWI8vpJAkY1OSCJT/rGFDDTvOOjtnNVLVTNAfbDpr2ZLPvP/").candidates,
            [1800]
        );
    }

    #[test]
    fn kerberos_tickets_are_told_apart_by_encryption_type() {
        let (sum, data) = ("a".repeat(24), "b".repeat(80));
        let aes = |e: u8| format!("$krb5tgs${e}$svc$CORP.LOCAL${sum}${data}");
        assert_eq!(one(&aes(17)).candidates, [19600]);
        assert_eq!(one(&aes(18)).candidates, [19700]);
        let spn = format!("$krb5tgs$18$svc$CORP.LOCAL$*CORP.LOCAL/svc*${sum}${data}");
        assert_eq!(one(&spn).candidates, [19700]);
        let rc4 = format!("$krb5tgs$23$*svc$CORP.LOCAL$http/web*${HEX32}${data}");
        assert_eq!(one(&rc4).candidates, [13100]);
        let asrep = format!("$krb5asrep$23$user@CORP.LOCAL:{HEX32}${data}");
        assert_eq!(one(&asrep).candidates, [18200]);
        // A mixed file has no one type; say where it changes.
        let d = detect([rc4.as_str(), "", rc4.as_str(), aes(18).as_str()]);
        assert_eq!((d.candidates.len(), d.mixed_at), (0, Some(3)));
    }

    #[test]
    fn pwdump_lines_are_ntlm() {
        let l = format!("Administrator:500:aad3b435b51404eeaad3b435b51404ee:{HEX32}:::");
        let d = one(&l);
        assert_eq!((d.candidates, d.suggested), (vec![1000, 3000], Some(1000)));
    }

    #[test]
    fn lines_together_narrow_the_answer_and_junk_is_refused() {
        // Upper-case letters rule out nothing, but a second line's length does.
        assert_eq!(detect([HEX32, &"a".repeat(40)]).mixed_at, Some(2));
        assert_eq!(detect([HEX32, "# comment"]).mixed_at, Some(2));
        for junk in ["", "hello world", "$nope$1$2", "é"] {
            assert_eq!(one(junk), Detection::default(), "{junk}");
        }
    }
}

//! The hashcat release flamejob needs.
//!
//! Attack modes 10 and 13 first shipped in hashcat 8.1.0, and 4 and 12 in 8.0.0.
//! One floor for every machine keeps the rule simple and stops a job being sized
//! by one release and searched by an older one that orders candidates differently.

/// The oldest hashcat flamejob runs with.
pub const MIN_HASHCAT: (u32, u32, u32) = (8, 1, 0);

/// Read `X.Y.Z` out of `hashcat --version` (`v8.1.0`, `v8.1.0-12-gabcdef`).
pub fn parse_hashcat_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches('v');
    let mut parts = s.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let digits: String = parts
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    Some((major, minor, digits.parse().ok()?))
}

/// `8.1.0`, for messages.
pub fn min_hashcat_str() -> String {
    let (a, b, c) = MIN_HASHCAT;
    format!("{a}.{b}.{c}")
}

/// Accept a reported version, or say why it can't be used.
pub fn check_hashcat_version(reported: &str) -> Result<(u32, u32, u32), String> {
    let min = min_hashcat_str();
    match parse_hashcat_version(reported) {
        Some(v) if v >= MIN_HASHCAT => Ok(v),
        Some((a, b, c)) => Err(format!(
            "hashcat {a}.{b}.{c} is too old: flamejob needs hashcat {min} or newer (install it with install-hashcat.sh)"
        )),
        None => Err(format!(
            "could not read a hashcat version from `{}`: flamejob needs hashcat {min} or newer",
            reported.trim()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read_and_compared_as_numbers() {
        assert_eq!(parse_hashcat_version("v8.1.0\n"), Some((8, 1, 0)));
        assert_eq!(parse_hashcat_version("v8.1.0-12-gabc"), Some((8, 1, 0)));
        assert_eq!(parse_hashcat_version("8.10.2+x"), Some((8, 10, 2)));
        assert_eq!(parse_hashcat_version("nope"), None);
        for old in ["v6.2.5", "v6.2.6", "v7.1.2", "v8.0.0"] {
            let e = check_hashcat_version(old).unwrap_err();
            assert!(e.contains("too old") && e.contains("8.1.0"), "{e}");
        }
        for new in ["v8.1.0", "v8.1.1", "v8.10.0", "v9.0.0"] {
            assert!(check_hashcat_version(new).is_ok(), "{new}");
        }
        assert!(check_hashcat_version("").is_err());
    }
}

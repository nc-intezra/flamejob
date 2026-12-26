//! Recording found passwords.
//!
//! hashcat reports a crack with the hash in its own standard form, which is often not
//! the line that was imported: hex in lower case, a NetNTLMv2 user name in capitals,
//! only the NT hash of a pwdump line. Matching the text exactly lost those cracks
//! without a word: the job read "searched everything, 0 found".
use uuid::Uuid;

use crate::state::AppState;

/// Store the cracks an agent (or the local runner) reported for a hashlist. Returns
/// how many matched no line in it.
pub async fn record(state: &AppState, hashlist_id: Uuid, items: &[(&str, &str)]) -> usize {
    if items.is_empty() {
        return 0;
    }
    let hash_type: Option<i32> =
        sqlx::query_scalar("SELECT hash_type FROM hashlists WHERE id = $1")
            .bind(hashlist_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let mut left: Vec<(String, &str)> = items.iter().map(|(h, p)| (h.to_string(), *p)).collect();
    // The exact line first. Only for cracks that have no such line, found or not, try
    // the forms hashcat rewrites, each in one pass over the hashlist.
    let mut rules = vec!["h.hash", "lower(h.hash)"];
    match hash_type {
        // pwdump: user:rid:lm:nt:::
        Some(1000) => rules.push("lower(split_part(h.hash, ':', 4))"),
        Some(22000) => rules.push(WIFI_KEY),
        _ => {}
    }
    for (n, rule) in rules.into_iter().enumerate() {
        if left.is_empty() {
            break;
        }
        for (hash, _) in left.iter_mut() {
            if rule == WIFI_KEY {
                if let Some(key) = wifi_key(hash) {
                    *hash = key;
                }
            } else if n > 0 {
                *hash = hash.to_lowercase();
            }
        }
        left = match store(state, hashlist_id, left.clone(), rule).await {
            Ok(rest) => rest,
            Err(e) => {
                tracing::error!(%hashlist_id, error = %e, "could not record cracks");
                break;
            }
        };
    }
    if !left.is_empty() {
        tracing::warn!(
            %hashlist_id, ?hash_type, unmatched = left.len(), reported = items.len(),
            "cracks reported by hashcat match no line of the hashlist and were not recorded"
        );
        metrics::counter!("flamejob_unmatched_cracks_total").increment(left.len() as u64);
    }
    refresh_count(state, hashlist_id).await;
    left.len()
}

/// Give each line whose `rule` equals a reported hash its password, if it has none
/// yet. Returns the reports that matched no line.
async fn store<'a>(
    state: &AppState,
    list: Uuid,
    items: Vec<(String, &'a str)>,
    rule: &str,
) -> Result<Vec<(String, &'a str)>, sqlx::Error> {
    let mut rest = Vec::new();
    for part in items.chunks(5000) {
        let hashes: Vec<&str> = part.iter().map(|(h, _)| h.as_str()).collect();
        let secrets: Vec<Vec<u8>> = part
            .iter()
            .map(|(_, p)| state.cipher.encrypt(p.as_bytes()))
            .collect();
        let hit: Vec<i64> = sqlx::query_scalar(&format!(
            "WITH got AS (SELECT * FROM unnest($2::text[], $3::bytea[]) WITH ORDINALITY g(hash, plain, n)), \
                  hit AS (SELECT h.id, g.plain, g.n, h.plain IS NULL AS open \
                            FROM hashes h JOIN got g ON {rule} = g.hash WHERE h.hashlist_id = $1), \
                  put AS (UPDATE hashes u SET plain = hit.plain, cracked_at = now() \
                            FROM hit WHERE u.id = hit.id AND hit.open AND u.plain IS NULL) \
             SELECT DISTINCT n FROM hit"
        ))
        .bind(list)
        .bind(&hashes)
        .bind(&secrets)
        .fetch_all(&state.db)
        .await?;
        let hit: std::collections::HashSet<i64> = hit.into_iter().collect();
        rest.extend(
            part.iter()
                .enumerate()
                .filter(|(i, _)| !hit.contains(&(*i as i64 + 1)))
                .map(|(_, x)| x.clone()),
        );
    }
    Ok(rest)
}

/// `mic*ap*station` of a Wi-Fi line, `WPA*01*mic*ap*station*essid-in-hex*...`.
const WIFI_KEY: &str = "lower(split_part(h.hash, '*', 3) || '*' || split_part(h.hash, '*', 4) || '*' || split_part(h.hash, '*', 5))";

/// The same for how hashcat before 8.0 reports it, `mic:ap:station:essid`.
fn wifi_key(hash: &str) -> Option<String> {
    let mut parts = hash.splitn(4, ':');
    let (mic, ap, sta, _essid) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let hex = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    (hex(mic, 32) && hex(ap, 12) && hex(sta, 12))
        .then(|| format!("{mic}*{ap}*{sta}").to_ascii_lowercase())
}

/// Fill in passwords flamejob already knows from other hashlists of the same type.
/// It saves the work, and it is needed: an agent remembers what it has cracked and
/// does not report it a second time, so a repeated hash would stay "not found".
pub async fn reuse_known(state: &AppState, hashlist_id: Uuid) -> Result<u64, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE hashes u SET plain = k.plain, cracked_at = now() \
           FROM hashes h JOIN hashlists l ON l.id = h.hashlist_id CROSS JOIN LATERAL ( \
                SELECT o.plain FROM hashes o JOIN hashlists ol ON ol.id = o.hashlist_id \
                 WHERE o.plain IS NOT NULL AND ol.hash_type = l.hash_type \
                   AND hashtextextended(lower(o.hash), 0) = hashtextextended(lower(h.hash), 0) \
                   AND lower(o.hash) = lower(h.hash) \
                   AND o.salt IS NOT DISTINCT FROM h.salt LIMIT 1) k \
          WHERE h.hashlist_id = $1 AND h.plain IS NULL AND u.id = h.id AND u.plain IS NULL",
    )
    .bind(hashlist_id)
    .execute(&state.db)
    .await?
    .rows_affected();
    if n > 0 {
        refresh_count(state, hashlist_id).await;
        tracing::info!(%hashlist_id, reused = n, "passwords already known from other hashlists");
    }
    Ok(n)
}

async fn refresh_count(state: &AppState, hashlist_id: Uuid) {
    let _ = sqlx::query(
        "UPDATE hashlists SET cracked = \
         (SELECT count(*) FROM hashes WHERE hashlist_id = $1 AND plain IS NOT NULL) WHERE id = $1",
    )
    .bind(hashlist_id)
    .execute(&state.db)
    .await;
}

#[cfg(test)]
mod tests {
    use super::wifi_key;

    #[test]
    fn wifi_key_only_for_the_old_form() {
        let mic = "4d4fe7aac3a2cecab195321ceb99a7d0";
        assert_eq!(
            wifi_key(&format!("{mic}:FC690C158264:f4747f87f9f4:my:net")).unwrap(),
            format!("{mic}*fc690c158264*f4747f87f9f4")
        );
        for other in ["", "a:b:c:d", mic, "%:fc690c158264:f4747f87f9f4:x"] {
            assert_eq!(wifi_key(other), None, "{other}");
        }
    }
}

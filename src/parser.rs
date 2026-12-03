//! Parser for RIR `delegated-*-extended` statistics files.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use chrono::NaiveDate;

use crate::net::{range_to_prefixes, Prefix};

/// One allocated or assigned block, split into CIDR prefixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RirEntry {
    pub registry: String,
    pub cc: String,
    pub prefix: Prefix,
    pub date: NaiveDate,
    pub status: String,
}

/// A prefix claimed by more than one registry with different countries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub prefix: Prefix,
    pub entries: Vec<(String, String, NaiveDate)>,
    pub chosen: (String, String, NaiveDate),
}

fn fallback_date() -> NaiveDate {
    NaiveDate::from_ymd_opt(1900, 1, 1).expect("valid date")
}

fn parse_date(field: &str) -> NaiveDate {
    if field.len() == 8 && field.bytes().all(|b| b.is_ascii_digit()) {
        NaiveDate::parse_from_str(field, "%Y%m%d").unwrap_or_else(|_| fallback_date())
    } else {
        fallback_date()
    }
}

/// Parse one line. Returns `None` for headers, summaries, comments, and
/// records that are not allocated/assigned IPv4 or IPv6 space.
pub fn parse_line(line: &str, registry: &str) -> Option<Vec<RirEntry>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let parts: Vec<&str> = line.split('|').map(str::trim).collect();
    if parts.len() < 7 {
        return None;
    }
    let (cc, kind, start, value, date, status) = (parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]);
    if !matches!(kind, "ipv4" | "ipv6") || !matches!(status, "allocated" | "assigned") {
        return None;
    }
    if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }

    let prefixes = if kind == "ipv4" {
        let count: i64 = value.parse().ok()?;
        let first = u32::from(start.parse::<Ipv4Addr>().ok()?) as i64;
        if count <= 0 || first + count - 1 > u32::MAX as i64 {
            return None;
        }
        range_to_prefixes(first as u128, (first + count - 1) as u128, 32)
    } else {
        let len: u8 = value.parse().ok().filter(|&l| l <= 128)?;
        vec![Prefix::v6(u128::from(start.parse::<Ipv6Addr>().ok()?), len)?]
    };
    if prefixes.is_empty() {
        return None;
    }

    let cc = cc.to_ascii_uppercase();
    let date = parse_date(date);
    Some(
        prefixes
            .into_iter()
            .map(|prefix| RirEntry {
                registry: registry.to_string(),
                cc: cc.clone(),
                prefix,
                date,
                status: status.to_string(),
            })
            .collect(),
    )
}

/// Parse file contents. Invalid UTF-8 bytes are dropped.
pub fn parse_content(content: &str, registry: &str) -> Vec<RirEntry> {
    content.lines().filter_map(|l| parse_line(l, registry)).flatten().collect()
}

/// Parse a file from disk.
pub fn parse_file(path: &Path, registry: &str) -> std::io::Result<Vec<RirEntry>> {
    let bytes = fs::read(path)?;
    let text = String::from_utf8_lossy(&bytes).replace('\u{FFFD}', "");
    Ok(parse_content(&text, registry))
}

/// Keep one entry per prefix: the most recent date wins, then the
/// lexicographically first registry. First-seen prefix order is preserved.
pub fn deduplicate(entries: Vec<RirEntry>) -> (Vec<RirEntry>, Vec<Conflict>) {
    let mut order: Vec<Prefix> = Vec::new();
    let mut groups: HashMap<Prefix, Vec<RirEntry>> = HashMap::new();
    for e in entries {
        groups
            .entry(e.prefix)
            .or_insert_with(|| {
                order.push(e.prefix);
                Vec::new()
            })
            .push(e);
    }

    let mut out = Vec::with_capacity(order.len());
    let mut conflicts = Vec::new();
    for prefix in order {
        let mut group = groups.remove(&prefix).expect("group exists");
        if group.len() == 1 {
            out.push(group.pop().expect("one entry"));
            continue;
        }
        let best = group
            .iter()
            .enumerate()
            .min_by(|a, b| (Reverse(a.1.date), &a.1.registry).cmp(&(Reverse(b.1.date), &b.1.registry)))
            .map(|(i, _)| i)
            .expect("non-empty group");
        let first_cc = &group[0].cc;
        if group.iter().any(|e| &e.cc != first_cc) {
            let c = &group[best];
            conflicts.push(Conflict {
                prefix,
                entries: group.iter().map(|e| (e.registry.clone(), e.cc.clone(), e.date)).collect(),
                chosen: (c.registry.clone(), c.cc.clone(), c.date),
            });
        }
        out.push(group.swap_remove(best));
    }
    (out, conflicts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ranges_into_cidrs() {
        let e = parse_line("apnic|AU|ipv4|1.0.0.0|768|20110811|assigned|A91872ED", "apnic").unwrap();
        let p: Vec<String> = e.iter().map(|e| e.prefix.to_string()).collect();
        assert_eq!(p, ["1.0.0.0/23", "1.0.2.0/24"]);
        assert_eq!(e[0].date, NaiveDate::from_ymd_opt(2011, 8, 11).unwrap());
    }

    #[test]
    fn parses_ipv6_and_rejects_noise() {
        let e = parse_line("ripencc|de|ipv6|2001:db8::1|32|bogus|allocated", "ripe").unwrap();
        assert_eq!(e[0].prefix.to_string(), "2001:db8::/32");
        assert_eq!(e[0].cc, "DE");
        assert_eq!(e[0].date, fallback_date());
        for l in [
            "# comment",
            "2|apnic|20250101|1|19830613|20250101|+1000",
            "apnic|*|ipv4|*|5|summary",
            "apnic|AU|asn|1|1|20110811|assigned",
            "apnic|AU|ipv4|1.0.0.0|256|20110811|available",
            "apnic|A1|ipv4|1.0.0.0|256|20110811|assigned",
            "apnic|AU|ipv4|1.0.0.0|0|20110811|assigned",
            "apnic|AU|ipv4|255.255.255.0|512|20110811|assigned",
            "apnic|AU|ipv6|::|129|20110811|assigned",
        ] {
            assert!(parse_line(l, "apnic").is_none(), "{l}");
        }
    }

    #[test]
    fn dedup_prefers_newest_then_registry() {
        let mut a = parse_content("x|US|ipv4|8.8.8.0|256|20200101|allocated", "arin");
        a.extend(parse_content("x|NL|ipv4|8.8.8.0|256|20210101|allocated", "ripe"));
        a.extend(parse_content("x|DE|ipv4|8.8.8.0|256|20210101|allocated", "apnic"));
        let (d, c) = deduplicate(a);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].cc, "DE");
        assert_eq!(c.len(), 1);
    }
}

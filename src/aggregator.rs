//! Per-country CIDR aggregation.

use std::collections::HashMap;

use crate::net::{collapse_prefixes, Prefix};

/// Collapse prefixes per country code and sort by (family, network).
///
/// Countries are processed in first-seen order and the final sort is stable,
/// so the output order matches the Python implementation exactly.
pub fn aggregate<S: AsRef<str>>(pairs: &[(Prefix, S)]) -> Vec<(Prefix, String)> {
    let mut order: Vec<(String, bool)> = Vec::new();
    let mut groups: HashMap<(String, bool), Vec<Prefix>> = HashMap::new();
    for (p, cc) in pairs {
        let key = (cc.as_ref().to_string(), p.is_ipv4());
        groups
            .entry(key.clone())
            .or_insert_with(|| {
                order.push(key);
                Vec::new()
            })
            .push(*p);
    }
    let mut out: Vec<(Prefix, String)> = Vec::with_capacity(pairs.len());
    for key in order {
        let prefixes = &groups[&key];
        out.extend(collapse_prefixes(prefixes).into_iter().map(|p| (p, key.0.clone())));
    }
    out.sort_by_key(|(p, _)| (!p.is_ipv4(), p.network()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_per_country() {
        let e = |s: &str, c: &str| (s.parse::<Prefix>().unwrap(), c.to_string());
        let out = aggregate(&[
            e("10.0.1.0/24", "US"),
            e("10.0.0.0/24", "US"),
            e("10.0.2.0/24", "CA"),
            e("2001:db8::/33", "US"),
            e("2001:db8:8000::/33", "US"),
        ]);
        let s: Vec<String> = out.iter().map(|(p, c)| format!("{p},{c}")).collect();
        assert_eq!(s, ["10.0.0.0/23,US", "10.0.2.0/24,CA", "2001:db8::/32,US"]);
    }
}

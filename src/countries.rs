//! Country names and currencies keyed by ISO 3166-1 alpha-2 code.
//!
//! The table mirrors `ipmapper/countries.py` entry for entry, including the
//! RIR pseudo-codes `EU` and `AP` and the user-assigned `XK` (Kosovo).

use serde::Serialize;

pub(crate) use crate::countries_data::COUNTRIES;

/// One row of the country table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Country {
    pub code: &'static str,
    pub name: &'static str,
    /// ISO 4217 currency code, or `None` where the territory has no currency
    /// of its own (`AQ`, `AP`).
    pub currency: Option<&'static str>,
}

/// Result of [`get_country_info`]. Unknown codes report `"Unknown"` for both
/// name and currency, matching the Python package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CountryInfo {
    pub code: String,
    pub name: &'static str,
    pub currency: Option<&'static str>,
}

const UNKNOWN: &str = "Unknown";

/// Every known country, sorted by code.
pub fn all_countries() -> &'static [Country] {
    COUNTRIES
}

/// Look up a country row. The code is trimmed and upper-cased first.
pub fn find_country(country_code: &str) -> Option<&'static Country> {
    let code = country_code.trim().to_ascii_uppercase();
    COUNTRIES.binary_search_by(|c| c.code.cmp(code.as_str())).ok().map(|i| &COUNTRIES[i])
}

/// Country name for a code, or `"Unknown"`.
pub fn get_country_name(country_code: &str) -> &'static str {
    find_country(country_code).map_or(UNKNOWN, |c| c.name)
}

/// Currency for a code. Unknown codes give `Some("Unknown")`; known codes
/// without a currency give `None`.
pub fn get_country_currency(country_code: &str) -> Option<&'static str> {
    find_country(country_code).map_or(Some(UNKNOWN), |c| c.currency)
}

/// Full record for a code.
pub fn get_country_info(country_code: &str) -> CountryInfo {
    let code = country_code.trim().to_ascii_uppercase();
    match find_country(&code) {
        Some(c) => CountryInfo { code, name: c.name, currency: c.currency },
        None => CountryInfo { code, name: UNKNOWN, currency: Some(UNKNOWN) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_complete() {
        assert_eq!(COUNTRIES.len(), 252);
        assert!(COUNTRIES.windows(2).all(|w| w[0].code < w[1].code));
    }

    #[test]
    fn lookups_match_python() {
        assert_eq!(get_country_name(" us "), "United States of America");
        assert_eq!(get_country_currency("aq"), None);
        assert_eq!(get_country_currency("AP"), None);
        assert_eq!(get_country_currency("ZZ"), Some("Unknown"));
        assert_eq!(get_country_name("ZZ"), "Unknown");
        assert_eq!(get_country_name("AX"), "\u{c5}land Islands");
        let info = get_country_info("de");
        assert_eq!(info.code, "DE");
        assert_eq!(info.currency, Some("EUR"));
    }
}

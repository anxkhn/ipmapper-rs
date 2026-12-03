//! Fast offline IP-to-country lookup built from Regional Internet Registry
//! (RIR) delegation data.
//!
//! A gzipped `IPMP` v1 snapshot is compiled into the crate, so lookups work
//! with no network access and no setup. The format is byte-compatible with
//! the Python `ipmapper` package: either tool can read the other's files.
//!
//! ```
//! use ipmapper_rs::IpLookup;
//!
//! let db = IpLookup::new().unwrap();
//! let r = db.lookup("8.8.8.8");
//! assert_eq!(r.country_code.as_deref(), Some("US"));
//! assert_eq!(db.get_country_code("::ffff:1.1.1.1"), Some("AU"));
//! ```
//!
//! Dataset precedence:
//! 1. [`IpLookup::from_dir`]: only that directory, error if missing or corrupt.
//! 2. [`IpLookup::new`]: `~/.ipmapper/processed/` when it holds a readable dataset.
//! 3. Otherwise the bundled snapshot ([`DatasetSource::Bundled`]).

pub mod aggregator;
pub mod bundle;
pub mod countries;
mod countries_data;
pub mod error;
pub mod fetcher;
pub mod lookup;
pub mod net;
pub mod parser;
pub mod server;
pub mod snapshot;
pub mod update;
pub mod util;
pub mod writer;

use std::sync::OnceLock;

pub use countries::{get_country_currency, get_country_info, get_country_name, Country, CountryInfo};
pub use error::{Error, Result};
pub use lookup::{parse_ip, DatasetSource, IpLookup, IpVersion, LookupResult};
pub use net::Prefix;
pub use snapshot::{
    build_index_from_entries, deserialize_snapshot, flatten_prefixes, load_snapshot_file, serialize_snapshot,
    write_snapshot_gz, IntervalIndex,
};

/// Crate version, also the Python `ipmapper` version this port tracks.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Process-wide engine using the default dataset precedence. Initialized on
/// first use.
pub fn global() -> &'static IpLookup {
    static GLOBAL: OnceLock<IpLookup> = OnceLock::new();
    GLOBAL.get_or_init(|| IpLookup::new().expect("bundled snapshot is valid"))
}

/// Look up an IP with the global engine.
pub fn lookup(ip: &str) -> LookupResult {
    global().lookup(ip)
}

/// Look up many IPs with the global engine.
pub fn lookup_batch<I, S>(ips: I, version: Option<IpVersion>) -> Vec<LookupResult>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    global().lookup_batch(ips, version)
}

/// Country code for an IP, using the global engine.
pub fn get_country_code_for_ip(ip: &str) -> Option<&'static str> {
    global().get_country_code(ip)
}

/// Country name for an IP, using the global engine.
pub fn get_country_name_for_ip(ip: &str) -> Option<&'static str> {
    global().get_country_name(ip)
}

/// Currency for an IP, using the global engine.
pub fn get_country_currency_for_ip(ip: &str) -> Option<&'static str> {
    global().get_country_currency(ip)
}

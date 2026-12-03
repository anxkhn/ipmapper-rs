//! IP-to-country lookups over an [`IntervalIndex`], with dataset discovery.

use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::snapshot::{
    build_index_from_entries, load_bundled_snapshot, load_snapshot_file, parse_csv_entries, CcInfo, IntervalIndex,
};

/// Restrict a lookup to one address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

impl FromStr for IpVersion {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "ipv4" => Ok(IpVersion::V4),
            "ipv6" => Ok(IpVersion::V6),
            other => Err(Error::Other(format!("invalid ip version {other:?} (expected ipv4 or ipv6)"))),
        }
    }
}

/// Where the active dataset came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DatasetSource {
    /// A directory passed explicitly by the caller.
    Explicit,
    /// The user's `~/.ipmapper/processed/` directory.
    User,
    /// The snapshot compiled into the crate.
    Bundled,
}

impl DatasetSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DatasetSource::Explicit => "explicit",
            DatasetSource::User => "user",
            DatasetSource::Bundled => "bundled",
        }
    }
}

impl fmt::Display for DatasetSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lookup outcome. Fields are `None` when the address is invalid or unassigned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LookupResult {
    pub ip: String,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub currency: Option<String>,
}

impl LookupResult {
    fn empty(ip: String) -> Self {
        Self { ip, country_code: None, country_name: None, currency: None }
    }
}

/// Default user data root: `~/.ipmapper`.
pub fn default_data_root() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".ipmapper")
}

/// Default processed dataset directory: `~/.ipmapper/processed`.
pub fn default_processed_dir() -> PathBuf {
    default_data_root().join("processed")
}

/// Parse an address the way the Python package does: trim whitespace and drop
/// an IPv6 zone ID. Returns `None` for anything that is not an IP literal.
pub fn parse_ip(ip: &str) -> Option<IpAddr> {
    let s = ip.trim();
    let s = s.split_once('%').map_or(s, |(a, _)| a);
    if s.is_empty() {
        return None;
    }
    if s.contains(':') {
        s.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        s.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    }
}

fn ipv4_mapped(v6: u128) -> Option<u32> {
    (v6 >> 32 == 0xFFFF).then_some(v6 as u32)
}

fn bundled_shared() -> Result<Arc<IntervalIndex>> {
    static BUNDLED: OnceLock<Arc<IntervalIndex>> = OnceLock::new();
    if let Some(idx) = BUNDLED.get() {
        return Ok(idx.clone());
    }
    let idx = Arc::new(load_bundled_snapshot()?);
    Ok(BUNDLED.get_or_init(|| idx).clone())
}

/// Load `prefixes.bin`, `prefixes.bin.gz`, or the aggregated CSVs from a
/// directory. `Ok(None)` means the directory holds no dataset.
fn load_dir(dir: &Path) -> Result<Option<(IntervalIndex, serde_json::Value)>> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let meta_file = dir.join("metadata.json");
    let metadata = if meta_file.is_file() {
        serde_json::from_slice(&fs::read(meta_file)?)?
    } else {
        serde_json::Value::Object(Default::default())
    };
    for name in ["prefixes.bin", "prefixes.bin.gz"] {
        let snap = dir.join(name);
        if snap.is_file() {
            return Ok(Some((load_snapshot_file(snap)?, metadata)));
        }
    }
    let v4 = dir.join("prefixes_ipv4_agg.csv");
    let v6 = dir.join("prefixes_ipv6_agg.csv");
    if v4.is_file() && v6.is_file() {
        let (a, b) = parse_csv_entries(&v4, &v6)?;
        return Ok(Some((build_index_from_entries(&a, &b, None)?, metadata)));
    }
    Ok(None)
}

/// Offline IP-to-country lookup engine. Cheap to clone; the index is shared.
#[derive(Debug, Clone)]
pub struct IpLookup {
    index: Arc<IntervalIndex>,
    source: DatasetSource,
    data_dir: Option<PathBuf>,
    metadata: serde_json::Value,
}

impl IpLookup {
    /// Use `~/.ipmapper/processed/` if it holds a readable dataset, otherwise
    /// the bundled snapshot.
    pub fn new() -> Result<Self> {
        Self::with_user_dir(default_processed_dir())
    }

    /// Like [`IpLookup::new`] with a custom user directory. An unreadable or
    /// corrupt user dataset falls back to the bundled snapshot.
    pub fn with_user_dir(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        if let Ok(Some((index, metadata))) = load_dir(&dir) {
            return Ok(Self { index: Arc::new(index), source: DatasetSource::User, data_dir: Some(dir), metadata });
        }
        Self::bundled()
    }

    /// Load only from `dir`. Fails if it is missing, empty or corrupt; never
    /// falls back to another dataset.
    pub fn from_dir(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        match load_dir(&dir)? {
            Some((index, metadata)) => {
                Ok(Self { index: Arc::new(index), source: DatasetSource::Explicit, data_dir: Some(dir), metadata })
            }
            None => Err(Error::DatasetNotFound(dir)),
        }
    }

    /// Use the snapshot compiled into the crate.
    pub fn bundled() -> Result<Self> {
        Ok(Self {
            index: bundled_shared()?,
            source: DatasetSource::Bundled,
            data_dir: None,
            metadata: serde_json::json!({"source": "bundled"}),
        })
    }

    /// Wrap an existing index.
    pub fn from_index(index: IntervalIndex, source: DatasetSource) -> Self {
        Self { index: Arc::new(index), source, data_dir: None, metadata: serde_json::Value::Null }
    }

    pub fn source(&self) -> DatasetSource {
        self.source
    }

    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    /// Contents of `metadata.json` for directory datasets.
    pub fn metadata(&self) -> &serde_json::Value {
        &self.metadata
    }

    pub fn index(&self) -> &IntervalIndex {
        &self.index
    }

    /// Resolve a parsed address. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) falls
    /// back to the IPv4 table when the IPv6 table has no match.
    pub fn lookup_addr(&self, addr: IpAddr, version: Option<IpVersion>) -> Option<&CcInfo> {
        let idx = &*self.index;
        match addr {
            IpAddr::V4(v4) => match version {
                Some(IpVersion::V6) => None,
                _ => idx.lookup_v4_info(u32::from(v4)),
            },
            IpAddr::V6(v6) => {
                let val = u128::from(v6);
                match version {
                    Some(IpVersion::V4) => ipv4_mapped(val).and_then(|m| idx.lookup_v4_info(m)),
                    Some(IpVersion::V6) => idx.lookup_v6_info((val >> 64) as u64),
                    None => idx
                        .lookup_v6_info((val >> 64) as u64)
                        .or_else(|| ipv4_mapped(val).and_then(|m| idx.lookup_v4_info(m))),
                }
            }
        }
    }

    fn resolve(&self, ip: &str, version: Option<IpVersion>) -> Option<&CcInfo> {
        parse_ip(ip).and_then(|a| self.lookup_addr(a, version))
    }

    /// Look up country code, name and currency.
    pub fn lookup(&self, ip: &str) -> LookupResult {
        self.lookup_with(ip, None)
    }

    /// Look up with an optional address-family filter.
    pub fn lookup_with(&self, ip: &str, version: Option<IpVersion>) -> LookupResult {
        let ip_str = ip.trim().to_string();
        match self.resolve(ip, version) {
            Some(info) => LookupResult {
                ip: ip_str,
                country_code: Some(info.code.clone()),
                country_name: Some(info.name.to_string()),
                currency: info.currency.map(str::to_string),
            },
            None => LookupResult::empty(ip_str),
        }
    }

    /// Look up many addresses.
    pub fn lookup_batch<I, S>(&self, ips: I, version: Option<IpVersion>) -> Vec<LookupResult>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        ips.into_iter().map(|ip| self.lookup_with(ip.as_ref(), version)).collect()
    }

    /// ISO 3166-1 alpha-2 code for an IP.
    pub fn get_country_code(&self, ip: &str) -> Option<&str> {
        self.resolve(ip, None).map(|i| i.code.as_str())
    }

    /// Country name for an IP.
    pub fn get_country_name(&self, ip: &str) -> Option<&'static str> {
        self.resolve(ip, None).map(|i| i.name)
    }

    /// Currency code for an IP.
    pub fn get_country_currency(&self, ip: &str) -> Option<&'static str> {
        self.resolve(ip, None).and_then(|i| i.currency)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_rules() {
        assert_eq!(parse_ip(" 8.8.8.8 "), Some("8.8.8.8".parse().unwrap()));
        assert_eq!(parse_ip("fe80::1%en0"), Some("fe80::1".parse().unwrap()));
        assert_eq!(parse_ip(""), None);
        assert_eq!(parse_ip("8.8.8"), None);
        assert_eq!(parse_ip("not-an-ip"), None);
    }

    #[test]
    fn bundled_known_addresses() {
        let l = IpLookup::bundled().unwrap();
        assert_eq!(l.source(), DatasetSource::Bundled);
        let r = l.lookup("8.8.8.8");
        assert_eq!(r.country_code.as_deref(), Some("US"));
        assert_eq!(r.currency.as_deref(), Some("USD"));
        assert_eq!(l.get_country_code("1.1.1.1"), Some("AU"));
        assert_eq!(l.get_country_code("2001:4860:4860::8888"), Some("US"));
        assert_eq!(l.get_country_code("::ffff:8.8.8.8"), Some("US"));
        assert_eq!(l.lookup("10.0.0.1").country_code, None);
        assert_eq!(l.lookup("garbage"), LookupResult::empty("garbage".into()));
    }

    #[test]
    fn version_filter() {
        let l = IpLookup::bundled().unwrap();
        assert_eq!(l.lookup_with("8.8.8.8", Some(IpVersion::V6)).country_code, None);
        assert_eq!(l.lookup_with("::ffff:8.8.8.8", Some(IpVersion::V4)).country_code.as_deref(), Some("US"));
        assert_eq!(l.lookup_with("2001:4860::1", Some(IpVersion::V4)).country_code, None);
        assert_eq!(l.lookup_with("::ffff:8.8.8.8", Some(IpVersion::V6)).country_code, None);
    }

    #[test]
    fn explicit_dir_never_falls_back() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(IpLookup::from_dir(tmp.path().join("missing")), Err(Error::DatasetNotFound(_))));
        assert!(IpLookup::from_dir(tmp.path()).is_err());
        fs::write(tmp.path().join("prefixes.bin.gz"), b"\x1f\x8bjunk").unwrap();
        assert!(IpLookup::from_dir(tmp.path()).is_err());
        // The default path tolerates a broken user dataset.
        assert_eq!(IpLookup::with_user_dir(tmp.path()).unwrap().source(), DatasetSource::Bundled);
    }

    #[test]
    fn csv_dataset_loads() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("prefixes_ipv4_agg.csv"), "8.8.8.0/24,DE\r\n").unwrap();
        fs::write(tmp.path().join("prefixes_ipv6_agg.csv"), "2001:db8::/32,FR\r\n").unwrap();
        let l = IpLookup::from_dir(tmp.path()).unwrap();
        assert_eq!(l.get_country_code("8.8.8.8"), Some("DE"));
        assert_eq!(l.get_country_name("2001:db8::1"), Some("France"));
        assert_eq!(IpLookup::with_user_dir(tmp.path()).unwrap().source(), DatasetSource::User);
    }
}

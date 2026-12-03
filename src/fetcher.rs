//! Parallel download of RIR delegated files with mirror fallback.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::error::{Error, Result};
use crate::util::{sha256_file, to_pretty_json, utc_now_iso, write_atomic};

/// Mirror list per registry, in preference order.
pub const RIR_SOURCES: &[(&str, &[&str])] = &[
    (
        "apnic",
        &[
            "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
            "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-extended-latest",
        ],
    ),
    (
        "arin",
        &[
            "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
            "https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest",
            "https://ftp.apnic.net/stats/arin/delegated-arin-extended-latest",
        ],
    ),
    (
        "ripe",
        &[
            "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
            "https://ftp.apnic.net/stats/ripe-ncc/delegated-ripencc-extended-latest",
            "https://ftp.lacnic.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
        ],
    ),
    (
        "lacnic",
        &[
            "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
            "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
        ],
    ),
    (
        "afrinic",
        &[
            "https://ftp.afrinic.net/stats/afrinic/delegated-afrinic-extended-latest",
            "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
            "https://ftp.apnic.net/stats/afrinic/delegated-afrinic-extended-latest",
        ],
    ),
];

/// Per-file download cap.
pub const MAX_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024;
const MAX_RETRIES: u32 = 3;
const USER_AGENT: &str =
    concat!("ipmapper-rs/", env!("CARGO_PKG_VERSION"), " (+https://github.com/anxkhn/ipmapper-rs)");

/// Outcome of fetching one registry file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchStatus {
    Success { url: String },
    Skipped,
    Failed { error: String },
}

/// Manages `<root>/raw` and `<root>/processed`.
#[derive(Debug, Clone)]
pub struct DataFetcher {
    pub data_dir: PathBuf,
    pub raw_dir: PathBuf,
    pub processed_dir: PathBuf,
}

impl DataFetcher {
    /// Create the directory layout under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let data_dir = root.into();
        let raw_dir = data_dir.join("raw");
        let processed_dir = data_dir.join("processed");
        fs::create_dir_all(&raw_dir)?;
        fs::create_dir_all(&processed_dir)?;
        Ok(Self { data_dir, raw_dir, processed_dir })
    }

    pub fn raw_path(&self, rir: &str) -> PathBuf {
        self.raw_dir.join(format!("delegated-{rir}-extended-latest"))
    }

    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .user_agent(USER_AGENT)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .timeout_recv_body(Some(Duration::from_secs(600)))
            .build()
            .into()
    }

    fn download_once(agent: &ureq::Agent, url: &str, target: &Path) -> std::result::Result<(), (bool, String)> {
        let mut resp = agent.get(url).call().map_err(|e| {
            let retry = match &e {
                ureq::Error::StatusCode(c) => matches!(c, 500 | 502 | 503 | 504),
                _ => true,
            };
            (retry, e.to_string())
        })?;
        let declared = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        if declared > MAX_DOWNLOAD_BYTES {
            return Err((false, "remote file exceeds size cap".into()));
        }
        let dir = target.parent().unwrap_or(Path::new("."));
        let mut tmp = tempfile::Builder::new()
            .prefix(".dl-")
            .suffix(".part")
            .tempfile_in(dir)
            .map_err(|e| (false, e.to_string()))?;
        let mut reader = resp.body_mut().with_config().limit(MAX_DOWNLOAD_BYTES + 1).reader();
        let mut buf = vec![0u8; 64 * 1024];
        let mut written: u64 = 0;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err((true, e.to_string())),
            };
            written += n as u64;
            if written > MAX_DOWNLOAD_BYTES {
                return Err((false, "downloaded bytes exceeded safety cap".into()));
            }
            tmp.write_all(&buf[..n]).map_err(|e| (false, e.to_string()))?;
        }
        if written == 0 {
            return Err((false, "empty response from RIR server".into()));
        }
        tmp.as_file().sync_all().map_err(|e| (false, e.to_string()))?;
        tmp.persist(target).map_err(|e| (false, e.error.to_string()))?;
        Ok(())
    }

    fn download_single(&self, rir: &str, urls: &[&str], force: bool) -> FetchStatus {
        let target = self.raw_path(rir);
        if !force && fs::metadata(&target).map(|m| m.len() > 0).unwrap_or(false) {
            return FetchStatus::Skipped;
        }
        let agent = Self::agent();
        let mut last_error = String::from("no mirrors configured");
        for url in urls {
            for attempt in 0..=MAX_RETRIES {
                if attempt > 0 {
                    thread::sleep(Duration::from_secs(1 << (attempt - 1)));
                }
                match Self::download_once(&agent, url, &target) {
                    Ok(()) => return FetchStatus::Success { url: url.to_string() },
                    Err((retry, e)) => {
                        last_error = format!("{url}: {e}");
                        if !retry {
                            break;
                        }
                    }
                }
            }
        }
        FetchStatus::Failed { error: last_error }
    }

    /// Download every registry file in parallel and write
    /// `download_metadata.json`. Fails only if no file is available at all.
    pub fn download_rir_data(&self, force: bool) -> Result<Value> {
        let timestamp = utc_now_iso();
        println!("Downloading RIR delegated files...");
        let results: Vec<(&str, FetchStatus)> = thread::scope(|s| {
            let handles: Vec<_> = RIR_SOURCES
                .iter()
                .map(|&(rir, urls)| (rir, s.spawn(move || self.download_single(rir, urls, force))))
                .collect();
            handles
                .into_iter()
                .map(|(rir, h)| {
                    (rir, h.join().unwrap_or(FetchStatus::Failed { error: "download thread panicked".into() }))
                })
                .collect()
        });

        let mut sources = Map::new();
        for (rir, status) in &results {
            match status {
                FetchStatus::Success { url } => println!("  {}: downloaded from {url}", rir.to_uppercase()),
                FetchStatus::Skipped => println!("  {} data already exists, skipping...", rir.to_uppercase()),
                FetchStatus::Failed { error } => {
                    eprintln!("  Failed to download {}, skipping... ({error})", rir.to_uppercase())
                }
            }
            let path = self.raw_path(rir);
            let Ok(meta) = fs::metadata(&path) else { continue };
            let sha = sha256_file(&path)?;
            let url = match status {
                FetchStatus::Success { url } => url.clone(),
                _ => RIR_SOURCES.iter().find(|(r, _)| r == rir).map(|(_, u)| u[0].to_string()).unwrap_or_default(),
            };
            println!("  {}: {} bytes (SHA256: {}...)", rir.to_uppercase(), group_thousands(meta.len()), &sha[..16]);
            sources.insert(
                rir.to_string(),
                json!({"url": url, "file_path": path.display().to_string(), "file_size": meta.len(), "sha256": sha}),
            );
        }
        if sources.len() < RIR_SOURCES.len() {
            let missing: Vec<&str> = RIR_SOURCES
                .iter()
                .map(|(r, _)| *r)
                .filter(|r| !sources.contains_key(*r))
                .collect();
            return Err(Error::Download(format!(
                "incomplete RIR download (missing: {}); existing dataset was not overwritten",
                missing.join(", ")
            )));
        }
        let metadata = json!({"download_timestamp": timestamp, "sources": sources, "files": {}});
        write_atomic(&self.data_dir.join("download_metadata.json"), ".dlmeta-", to_pretty_json(&metadata).as_bytes())?;
        println!("\nRIR data download complete");
        println!("Data stored in: {}", self.data_dir.display());
        Ok(metadata)
    }

    /// Raw files present on disk, in registry order.
    pub fn data_files(&self) -> Vec<(&'static str, PathBuf)> {
        RIR_SOURCES.iter().map(|(r, _)| (*r, self.raw_path(r))).filter(|(_, p)| p.exists()).collect()
    }

    /// Delete the raw download directory.
    pub fn cleanup_raw_data(&self) {
        if self.raw_dir.exists() {
            match fs::remove_dir_all(&self.raw_dir) {
                Ok(()) => println!("Cleaned up raw data directory: {}", self.raw_dir.display()),
                Err(e) => eprintln!("Warning: Failed to cleanup raw data: {e}"),
            }
        }
    }
}

/// `1234567` -> `1,234,567`.
pub fn group_thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn thousands() {
        assert_eq!(super::group_thousands(0), "0");
        assert_eq!(super::group_thousands(999), "999");
        assert_eq!(super::group_thousands(1234567), "1,234,567");
    }
}

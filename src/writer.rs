//! Writes aggregated CSVs, the binary snapshot and `metadata.json`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::fetcher::group_thousands;
use crate::net::Prefix;
use crate::parser::Conflict;
use crate::snapshot::{build_index_from_entries, compress_snapshot};
use crate::util::{sha256_file, to_pretty_json, utc_now_iso, write_atomic};

/// Writes processed output into one directory, each file atomically.
#[derive(Debug, Clone)]
pub struct OutputWriter {
    pub output_dir: PathBuf,
}

fn csv_bytes(entries: &[(Prefix, String)]) -> Vec<u8> {
    let mut sorted: Vec<&(Prefix, String)> = entries.iter().collect();
    sorted.sort_by_key(|(p, _)| p.network());
    let mut s = String::with_capacity(entries.len() * 24);
    for (p, cc) in sorted {
        let _ = write!(s, "{p},{cc}\r\n");
    }
    s.into_bytes()
}

fn file_info(path: &Path, extra: Value) -> Result<Value> {
    let mut v = json!({
        "path": path.display().to_string(),
        "size": fs::metadata(path)?.len(),
        "sha256": sha256_file(path)?,
    });
    if let (Some(obj), Value::Object(extra)) = (v.as_object_mut(), extra) {
        obj.extend(extra);
    }
    Ok(v)
}

impl OutputWriter {
    pub fn new(output_dir: impl Into<PathBuf>) -> Result<Self> {
        let output_dir = output_dir.into();
        fs::create_dir_all(&output_dir)?;
        Ok(Self { output_dir })
    }

    /// Write both CSVs and `prefixes.bin.gz`; returns the `files` metadata map.
    pub fn write_aggregated(&self, ipv4: &[(Prefix, String)], ipv6: &[(Prefix, String)]) -> Result<Map<String, Value>> {
        println!("Writing aggregated CSV and binary snapshot files...");
        let mut files = Map::new();

        for (name, entries) in [("prefixes_ipv4_agg.csv", ipv4), ("prefixes_ipv6_agg.csv", ipv6)] {
            let path = self.output_dir.join(name);
            write_atomic(&path, ".csv-", &csv_bytes(entries))?;
            files.insert(name.into(), file_info(&path, json!({"count": entries.len()}))?);
        }

        let index = build_index_from_entries(ipv4, ipv6, None)?;
        let gz = compress_snapshot(&index)?;
        let snap = self.output_dir.join("prefixes.bin.gz");
        write_atomic(&snap, ".snap-", &gz)?;
        files.insert(
            "prefixes.bin.gz".into(),
            file_info(&snap, json!({"ipv4_runs": index.ipv4_runs(), "ipv6_runs": index.ipv6_runs()}))?,
        );

        println!(
            "  IPv4 aggregated: {} prefixes ({} interval runs)",
            group_thousands(ipv4.len() as u64),
            group_thousands(index.ipv4_runs() as u64)
        );
        println!(
            "  IPv6 aggregated: {} prefixes ({} interval runs)",
            group_thousands(ipv6.len() as u64),
            group_thousands(index.ipv6_runs() as u64)
        );
        println!("  Binary snapshot: {} bytes (prefixes.bin.gz)", group_thousands(gz.len() as u64));
        Ok(files)
    }

    /// Write `metadata.json` atomically.
    pub fn write_metadata(
        &self,
        download: &Value,
        files: &Map<String, Value>,
        conflicts: &[Conflict],
    ) -> Result<Value> {
        println!("Writing metadata...");
        let sources = download.get("sources").cloned().unwrap_or_else(|| json!({}));
        let count = |name: &str| files.get(name).and_then(|f| f.get("count")).cloned().unwrap_or(json!(0));
        let conflicts: Vec<Value> = conflicts
            .iter()
            .map(|c| {
                json!({
                    "prefix": c.prefix.to_string(),
                    "entries": c.entries.iter().map(|(r, cc, d)| json!([r, cc, d.to_string()])).collect::<Vec<_>>(),
                    "chosen": [c.chosen.0, c.chosen.1, c.chosen.2.to_string()],
                })
            })
            .collect();
        let metadata = json!({
            "generated_timestamp": utc_now_iso(),
            "generator": "ipmapper",
            "version": env!("CARGO_PKG_VERSION"),
            "license": "MIT",
            "description": "IP-to-country mapping derived from RIR delegated files",
            "sources": sources,
            "download_info": {
                "timestamp": download.get("download_timestamp").cloned().unwrap_or(Value::Null),
                "sources_count": sources.as_object().map_or(0, |m| m.len()),
            },
            "files": files,
            "statistics": {
                "total_ipv4_aggregated": count("prefixes_ipv4_agg.csv"),
                "total_ipv6_aggregated": count("prefixes_ipv6_agg.csv"),
            },
            "conflicts": conflicts,
            "usage_note": "This dataset is derived from public RIR delegated files and inherits their usage terms.",
        });
        write_atomic(&self.output_dir.join("metadata.json"), ".meta-", to_pretty_json(&metadata).as_bytes())?;
        println!("  Metadata written");
        Ok(metadata)
    }
}

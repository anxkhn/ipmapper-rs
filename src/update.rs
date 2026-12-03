//! The full `update` pipeline: download, parse, deduplicate, aggregate, write.

use std::path::PathBuf;
use std::time::Instant;

use crate::aggregator::aggregate;
use crate::error::{Error, Result};
use crate::fetcher::DataFetcher;
use crate::parser::{deduplicate, parse_file};
use crate::writer::OutputWriter;

/// Summary of a finished update.
#[derive(Debug, Clone)]
pub struct UpdateReport {
    pub data_dir: PathBuf,
    pub ipv4_prefixes: usize,
    pub ipv6_prefixes: usize,
    pub conflicts: usize,
    pub elapsed_secs: f64,
}

/// Download fresh RIR data into `root` (default `~/.ipmapper`) and rebuild
/// `root/processed`. Raw downloads are removed afterwards.
pub fn run_update(root: impl Into<PathBuf>, force: bool) -> Result<UpdateReport> {
    let start = Instant::now();
    let fetcher = DataFetcher::new(root)?;
    let writer = OutputWriter::new(&fetcher.processed_dir)?;
    let download = fetcher.download_rir_data(force)?;

    println!("\nParsing RIR files...");
    let files = fetcher.data_files();
    if files.is_empty() {
        return Err(Error::Other("no RIR files available to parse".into()));
    }
    let mut all = Vec::new();
    for (rir, path) in &files {
        println!("Parsing {} file...", rir.to_uppercase());
        let entries = parse_file(path, rir)?;
        println!("  Parsed {} entries from {}", entries.len(), rir.to_uppercase());
        all.extend(entries);
    }
    println!("\nTotal parsed entries: {}", all.len());

    println!("Deduplicating entries...");
    let (dedup, conflicts) = deduplicate(all);
    if !conflicts.is_empty() {
        println!("  Resolved {} conflicts (chose most recent, then lexicographically first registry)", conflicts.len());
        for c in conflicts.iter().take(5) {
            let entries: Vec<String> = c.entries.iter().map(|(r, cc, d)| format!("{r}:{cc}:{d}")).collect();
            println!("    {}: [{}] -> {}:{}:{}", c.prefix, entries.join(", "), c.chosen.0, c.chosen.1, c.chosen.2);
        }
        if conflicts.len() > 5 {
            println!("    ... and {} more", conflicts.len() - 5);
        }
    }
    println!("  Deduplicated to {} unique entries", dedup.len());

    let (v4, v6): (Vec<_>, Vec<_>) = dedup.into_iter().map(|e| (e.prefix, e.cc)).partition(|(p, _)| p.is_ipv4());
    println!("  IPv4 entries: {}", v4.len());
    println!("  IPv6 entries: {}", v6.len());

    println!("\nAggregating prefixes...");
    let v4_agg = aggregate(&v4);
    let v6_agg = aggregate(&v6);
    for (label, before, after) in [("IPv4", v4.len(), v4_agg.len()), ("IPv6", v6.len(), v6_agg.len())] {
        let reduction = if before > 0 { 100.0 * (1.0 - after as f64 / before as f64) } else { 0.0 };
        println!("  {label}: aggregated {before} -> {after} prefixes ({reduction:.1}% reduction)");
    }

    println!("\nWriting output files...");
    let files_info = writer.write_aggregated(&v4_agg, &v6_agg)?;
    writer.write_metadata(&download, &files_info, &conflicts)?;

    println!("Cleaning up raw data...");
    fetcher.cleanup_raw_data();

    let report = UpdateReport {
        data_dir: fetcher.data_dir.clone(),
        ipv4_prefixes: v4_agg.len(),
        ipv6_prefixes: v6_agg.len(),
        conflicts: conflicts.len(),
        elapsed_secs: start.elapsed().as_secs_f64(),
    };
    println!("\nUpdate completed in {:.1}s", report.elapsed_secs);
    println!("Data directory: {}", report.data_dir.display());
    Ok(report)
}

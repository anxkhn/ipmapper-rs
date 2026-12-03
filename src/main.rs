use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};

use ipmapper_rs::bundle::{export_bundle, import_bundle};
use ipmapper_rs::fetcher::group_thousands;
use ipmapper_rs::lookup::default_data_root;
use ipmapper_rs::server::{Server, DEFAULT_WORKERS};
use ipmapper_rs::snapshot::{load_bundled_snapshot, BUNDLED_SNAPSHOT_GZ};
use ipmapper_rs::update::run_update;
use ipmapper_rs::util::to_pretty_json;
use ipmapper_rs::{IpLookup, IpVersion, Result};

#[derive(Parser)]
#[command(name = "ipmapper-rs", version, about = "Fast offline IP-to-country lookup using RIR data.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
    Csv,
}

#[derive(Clone, Copy, ValueEnum)]
enum Family {
    Ipv4,
    Ipv6,
}

impl From<Family> for IpVersion {
    fn from(f: Family) -> Self {
        match f {
            Family::Ipv4 => IpVersion::V4,
            Family::Ipv6 => IpVersion::V6,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Look up country information for IP addresses.
    Lookup {
        #[arg(required = true)]
        ips: Vec<String>,
        #[arg(long, value_enum, default_value = "table")]
        format: Format,
        /// Include country names.
        #[arg(long)]
        country_name: bool,
        /// Include currency codes.
        #[arg(long)]
        currency: bool,
        /// Restrict lookup to IPv4 or IPv6.
        #[arg(long, value_enum)]
        ip_version: Option<Family>,
        /// Data root; the dataset is read from <DATA_DIR>/processed.
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Get the country name for an IP address.
    Country {
        ip: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Get the country code for an IP address.
    #[command(name = "country_code")]
    CountryCode {
        ip: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Get the currency for an IP address.
    Currency {
        ip: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Download and process fresh RIR data.
    Update {
        /// Re-download even if raw files exist.
        #[arg(long)]
        force: bool,
        /// Data root (default ~/.ipmapper).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Show the active dataset and local files.
    Status {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Export the processed dataset as a verified ZIP bundle.
    ExportBundle {
        output_zip: PathBuf,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Verify and atomically import a ZIP bundle.
    ImportBundle {
        bundle_zip: PathBuf,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Run the internal HTTP JSON lookup service.
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Worker threads (maximum concurrent requests).
        #[arg(long, default_value_t = DEFAULT_WORKERS)]
        workers: usize,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Benchmark load time, memory and lookup throughput on the bundled snapshot.
    Bench {
        /// Lookups per measured phase.
        #[arg(long, default_value_t = 5_000_000)]
        iterations: usize,
    },
}

fn engine(data_dir: Option<&Path>) -> Result<IpLookup> {
    match data_dir {
        Some(root) => IpLookup::from_dir(root.join("processed")),
        None => IpLookup::new(),
    }
}

type Row = Vec<(&'static str, Option<String>)>;

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn print_rows(rows: &[Row], format: Format) {
    match format {
        Format::Json => {
            let v: Vec<serde_json::Map<String, serde_json::Value>> = rows
                .iter()
                .map(|r| {
                    r.iter()
                        .map(|(k, v)| (k.to_string(), v.clone().map_or(serde_json::Value::Null, Into::into)))
                        .collect()
                })
                .collect();
            println!("{}", to_pretty_json(&v));
        }
        Format::Csv => {
            let Some(first) = rows.first() else { return };
            println!("{}", first.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(","));
            for r in rows {
                println!(
                    "{}",
                    r.iter().map(|(_, v)| csv_field(v.as_deref().unwrap_or(""))).collect::<Vec<_>>().join(",")
                );
            }
        }
        Format::Table => {
            let Some(first) = rows.first() else {
                println!("No results found.");
                return;
            };
            let cell = |v: &Option<String>| v.clone().unwrap_or_else(|| "None".into());
            let widths: Vec<usize> = first
                .iter()
                .enumerate()
                .map(|(i, (k, _))| rows.iter().map(|r| cell(&r[i].1).chars().count()).max().unwrap_or(0).max(k.len()))
                .collect();
            let pad = |s: &str, w: usize| format!("{s}{}", " ".repeat(w.saturating_sub(s.chars().count())));
            println!("{}", first.iter().zip(&widths).map(|((k, _), w)| pad(k, *w)).collect::<Vec<_>>().join(" | "));
            println!("{}", widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>().join("-+-"));
            for r in rows {
                println!(
                    "{}",
                    r.iter().zip(&widths).map(|((_, v), w)| pad(&cell(v), *w)).collect::<Vec<_>>().join(" | ")
                );
            }
        }
    }
}

fn status(data_dir: Option<&Path>) -> Result<()> {
    let root = data_dir.map_or_else(default_data_root, Path::to_path_buf);
    let processed = root.join("processed");
    let engine = engine(data_dir);
    println!("IPMapper Status");
    println!("{}", "=".repeat(50));
    match &engine {
        Ok(e) => {
            println!("Active dataset source: {}", e.source());
            println!("IPv4 interval runs:    {}", group_thousands(e.index().ipv4_runs() as u64));
            println!("IPv6 interval runs:    {}", group_thousands(e.index().ipv6_runs() as u64));
        }
        Err(err) => println!("Active dataset source: none ({err})"),
    }
    println!("Local data directory:  {} ({})", root.display(), if root.exists() { "exists" } else { "not created" });
    println!("\nLocal processed files:");
    for name in ["prefixes.bin.gz", "prefixes_ipv4_agg.csv", "prefixes_ipv6_agg.csv", "country.mmdb", "metadata.json"] {
        match fs::metadata(processed.join(name)) {
            Ok(m) if m.is_file() => println!("  [OK] {name}: {} bytes", group_thousands(m.len())),
            _ => println!("  [MISSING] {name}"),
        }
    }
    let meta = processed.join("metadata.json");
    if meta.is_file() {
        let v: serde_json::Value = serde_json::from_slice(&fs::read(meta)?)?;
        println!("\nLast update: {}", v.get("generated_timestamp").and_then(|t| t.as_str()).unwrap_or("Unknown"));
    }
    Ok(())
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn bench(iterations: usize) -> Result<()> {
    let iterations = iterations.max(1);
    let t = Instant::now();
    let index = load_bundled_snapshot()?;
    let cold_ms = t.elapsed().as_secs_f64() * 1e3;
    let mem = index.memory_bytes();

    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let v4: Vec<u32> = (0..iterations).map(|_| rng.next() as u32).collect();
    let v6: Vec<u64> = (0..iterations).map(|_| 0x2000_0000_0000_0000 | (rng.next() >> 4)).collect();

    let t = Instant::now();
    let mut hits = 0usize;
    for &ip in &v4 {
        hits += black_box(index.lookup_v4(black_box(ip))).is_some() as usize;
    }
    let v4_rate = iterations as f64 / t.elapsed().as_secs_f64();

    let t = Instant::now();
    for &hi in &v6 {
        hits += black_box(index.lookup_v6_hi(black_box(hi))).is_some() as usize;
    }
    let v6_rate = iterations as f64 / t.elapsed().as_secs_f64();

    let engine = IpLookup::from_index(index.clone(), ipmapper_rs::DatasetSource::Bundled);
    let n_str = (iterations / 5).max(1);
    let strings: Vec<String> = v4[..n_str].iter().map(|&ip| std::net::Ipv4Addr::from(ip).to_string()).collect();
    let t = Instant::now();
    for s in &strings {
        hits += black_box(engine.lookup(black_box(s))).country_code.is_some() as usize;
    }
    let full_rate = n_str as f64 / t.elapsed().as_secs_f64();

    println!("ipmapper-rs {} bench (bundled snapshot)", ipmapper_rs::VERSION);
    println!("{}", "=".repeat(50));
    println!("Snapshot (gzipped):     {} bytes", group_thousands(BUNDLED_SNAPSHOT_GZ.len() as u64));
    println!(
        "IPv4 / IPv6 runs:       {} / {}",
        group_thousands(index.ipv4_runs() as u64),
        group_thousands(index.ipv6_runs() as u64)
    );
    println!("Cold load:              {cold_ms:.2} ms (gunzip + CRC + decode)");
    println!("Index memory:           {} bytes ({:.2} MB)", group_thousands(mem as u64), mem as f64 / 1_048_576.0);
    println!("IPv4 lookups/sec:       {}", group_thousands(v4_rate as u64));
    println!("IPv6 lookups/sec:       {}", group_thousands(v6_rate as u64));
    println!("Full lookups/sec:       {} (parse string + build LookupResult)", group_thousands(full_rate as u64));
    println!(
        "(random addresses, {} per phase, {} assigned hits)",
        group_thousands(iterations as u64),
        group_thousands(hits as u64)
    );
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Lookup { ips, format, country_name, currency, ip_version, data_dir } => {
            let engine = engine(data_dir.as_deref())?;
            let rows: Vec<Row> = ips
                .iter()
                .map(|ip| {
                    let r = engine.lookup_with(ip, ip_version.map(Into::into));
                    let mut row: Row = vec![("ip", Some(r.ip)), ("country_code", r.country_code)];
                    if country_name {
                        row.push(("country_name", r.country_name));
                    }
                    if currency {
                        row.push(("currency", r.currency));
                    }
                    row
                })
                .collect();
            print_rows(&rows, format);
        }
        Command::Country { ip, data_dir } => {
            println!("{}", engine(data_dir.as_deref())?.get_country_name(&ip).unwrap_or("Unknown"));
        }
        Command::CountryCode { ip, data_dir } => {
            println!("{}", engine(data_dir.as_deref())?.get_country_code(&ip).unwrap_or("Unknown"));
        }
        Command::Currency { ip, data_dir } => {
            println!("{}", engine(data_dir.as_deref())?.get_country_currency(&ip).unwrap_or("Unknown"));
        }
        Command::Update { force, data_dir } => {
            run_update(data_dir.unwrap_or_else(default_data_root), force)?;
        }
        Command::Status { data_dir } => status(data_dir.as_deref())?,
        Command::ExportBundle { output_zip, data_dir } => {
            let m = export_bundle(&output_zip, data_dir.as_deref())?;
            println!("Exported {} files to {}", m["files"].as_object().map_or(0, |f| f.len()), output_zip.display());
        }
        Command::ImportBundle { bundle_zip, data_dir } => {
            let m = import_bundle(&bundle_zip, data_dir.as_deref())?;
            println!(
                "Imported {} verified files from {}",
                m["files"].as_object().map_or(0, |f| f.len()),
                bundle_zip.display()
            );
        }
        Command::Serve { host, port, workers, data_dir } => {
            let engine = engine(data_dir.as_deref())?;
            let source = engine.source();
            let server = Server::bind((host.as_str(), port), engine, workers)?;
            println!(
                "IPMapper HTTP service listening on http://{} (source={source}, workers={workers})",
                server.local_addr()?
            );
            println!("Endpoints: GET /lookup/<ip>, GET /lookup?ip=<ip>, POST /batch, GET /health, GET /stats");
            server.run()?;
        }
        Command::Bench { iterations } => bench(iterations)?,
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

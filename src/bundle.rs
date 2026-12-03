//! Verified ZIP bundles for moving a dataset into air-gapped environments.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{Error, Result};
use crate::lookup::default_data_root;
use crate::snapshot::load_snapshot_file;
use crate::util::{sha256_file, to_pretty_json};

/// The only member names an imported bundle may contain.
pub const ALLOWED_MEMBERS: &[&str] = &[
    "manifest.json",
    "prefixes.bin.gz",
    "prefixes_ipv4_agg.csv",
    "prefixes_ipv6_agg.csv",
    "metadata.json",
    "country.mmdb",
];
pub const MAX_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_MEMBER_BYTES: u64 = 80 * 1024 * 1024;
pub const MAX_TOTAL_EXPANDED: u64 = 150 * 1024 * 1024;

const EXPORT_CANDIDATES: &[&str] =
    &["prefixes.bin.gz", "prefixes_ipv4_agg.csv", "prefixes_ipv6_agg.csv", "metadata.json", "country.mmdb"];

fn bad(msg: impl Into<String>) -> Error {
    Error::Bundle(msg.into())
}

/// Export `<root>/processed` (or `root` itself if it has no `processed`
/// subdirectory) into a ZIP with a SHA-256 manifest. Returns the manifest.
pub fn export_bundle(output_zip: &Path, data_dir: Option<&Path>) -> Result<Value> {
    let root = data_dir.map_or_else(default_data_root, Path::to_path_buf);
    let processed = if root.join("processed").is_dir() { root.join("processed") } else { root };

    let present: Vec<&str> = EXPORT_CANDIDATES.iter().copied().filter(|n| processed.join(n).is_file()).collect();
    let has_csvs = present.contains(&"prefixes_ipv4_agg.csv") && present.contains(&"prefixes_ipv6_agg.csv");
    if !present.contains(&"prefixes.bin.gz") && !has_csvs {
        return Err(Error::DatasetNotFound(processed));
    }

    let mut files = Map::new();
    for name in &present {
        let p = processed.join(name);
        files.insert(name.to_string(), json!({"size": fs::metadata(&p)?.len(), "sha256": sha256_file(&p)?}));
    }
    let manifest = json!({"schema_version": 1, "created_at": crate::util::utc_now_iso(), "files": files});

    let parent = output_zip.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = tempfile::Builder::new().prefix(".bundle-").suffix(".zip.tmp").tempfile_in(parent)?;
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated).unix_permissions(0o644);
    let mut zw = ZipWriter::new(tmp.reopen()?);
    zw.start_file("manifest.json", opts)?;
    zw.write_all(to_pretty_json(&manifest).as_bytes())?;
    for name in &present {
        zw.start_file(*name, opts)?;
        std::io::copy(&mut File::open(processed.join(name))?, &mut zw)?;
    }
    zw.finish()?.sync_all()?;
    tmp.persist(output_zip).map_err(|e| e.error)?;
    Ok(manifest)
}

/// Validate a bundle and atomically activate its files into
/// `<root>/processed`. Nothing is activated unless every check passes.
pub fn import_bundle(bundle_zip: &Path, data_dir: Option<&Path>) -> Result<Value> {
    let meta = fs::metadata(bundle_zip).map_err(|_| bad(format!("bundle not found: {}", bundle_zip.display())))?;
    if !meta.is_file() {
        return Err(bad(format!("bundle not found: {}", bundle_zip.display())));
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(bad("bundle archive exceeds maximum allowed size"));
    }

    let root: PathBuf = data_dir.map_or_else(default_data_root, Path::to_path_buf);
    let processed = root.join("processed");
    fs::create_dir_all(&processed)?;
    let staging = tempfile::Builder::new().prefix(".import-").tempdir_in(&root)?;

    let mut archive = ZipArchive::new(File::open(bundle_zip)?)?;
    let mut seen: Vec<String> = Vec::new();
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let name = {
            let raw = archive.by_index_raw(i)?;
            let name = raw.name()?.into_owned();
            if seen.contains(&name) {
                return Err(bad(format!("duplicate ZIP member: {name}")));
            }
            if !ALLOWED_MEMBERS.contains(&name.as_str()) || raw.is_dir() {
                return Err(bad(format!("disallowed ZIP member: {name}")));
            }
            if raw.encrypted() {
                return Err(bad(format!("encrypted ZIP member not allowed: {name}")));
            }
            if raw.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
                return Err(bad(format!("symlink ZIP member not allowed: {name}")));
            }
            seen.push(name.clone());
            name
        };

        let mut src = archive.by_index(i)?;
        let mut dst = File::create(staging.path().join(&name))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut written: u64 = 0;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            written += n as u64;
            total += n as u64;
            if written > MAX_MEMBER_BYTES {
                return Err(bad(format!("member exceeds size cap: {name}")));
            }
            if total > MAX_TOTAL_EXPANDED {
                return Err(bad("expanded bundle exceeds total size cap"));
            }
            dst.write_all(&buf[..n])?;
        }
        dst.sync_all()?;
    }

    let manifest_path = staging.path().join("manifest.json");
    if !manifest_path.is_file() {
        return Err(bad("bundle is missing manifest.json"));
    }
    let manifest: Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    if manifest.get("schema_version").and_then(Value::as_f64) != Some(1.0) {
        return Err(bad(format!(
            "unsupported bundle schema_version: {}",
            manifest.get("schema_version").unwrap_or(&Value::Null)
        )));
    }
    let files = match manifest.get("files") {
        Some(Value::Object(m)) if !m.is_empty() => m.clone(),
        _ => return Err(bad("bundle manifest lists no files")),
    };
    for (name, meta) in &files {
        if !ALLOWED_MEMBERS.contains(&name.as_str()) || name == "manifest.json" {
            return Err(bad(format!("invalid manifest file entry: {name}")));
        }
        let fp = staging.path().join(name);
        if !fp.is_file() {
            return Err(bad(format!("manifest file missing from archive: {name}")));
        }
        if meta.get("sha256").and_then(Value::as_str) != Some(sha256_file(&fp)?.as_str()) {
            return Err(bad(format!("SHA256 mismatch for {name}")));
        }
    }

    let snap = staging.path().join("prefixes.bin.gz");
    if files.contains_key("prefixes.bin.gz") {
        load_snapshot_file(&snap)?;
    } else if !(files.contains_key("prefixes_ipv4_agg.csv") && files.contains_key("prefixes_ipv6_agg.csv")) {
        return Err(bad("bundle contains neither prefixes.bin.gz nor aggregated CSVs"));
    }

    for name in files.keys() {
        fs::rename(staging.path().join(name), processed.join(name))?;
    }
    for stale in [
        "prefixes.bin",
        "prefixes.bin.gz",
        "prefixes_ipv4_agg.csv",
        "prefixes_ipv6_agg.csv",
        "metadata.json",
        "country.mmdb",
    ] {
        if !files.contains_key(stale) {
            let p = processed.join(stale);
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup::IpLookup;
    use crate::snapshot::BUNDLED_SNAPSHOT_GZ;

    fn zip_with(path: &Path, members: &[(&str, &[u8])]) {
        let mut zw = ZipWriter::new(File::create(path).unwrap());
        for (n, d) in members {
            zw.start_file(*n, SimpleFileOptions::default()).unwrap();
            zw.write_all(d).unwrap();
        }
        zw.finish().unwrap();
    }

    #[test]
    fn export_then_import_roundtrip() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("processed")).unwrap();
        fs::write(src.path().join("processed/prefixes.bin.gz"), BUNDLED_SNAPSHOT_GZ).unwrap();
        let zip = src.path().join("out/bundle.zip");
        let m = export_bundle(&zip, Some(src.path())).unwrap();
        assert_eq!(m["files"].as_object().unwrap().len(), 1);
        import_bundle(&zip, Some(dst.path())).unwrap();
        let l = IpLookup::from_dir(dst.path().join("processed")).unwrap();
        assert_eq!(l.get_country_code("8.8.8.8"), Some("US"));
    }

    #[test]
    fn rejects_bad_members_and_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let z = dir.path().join("b.zip");

        zip_with(&z, &[("../evil", b"x")]);
        assert!(import_bundle(&z, Some(dir.path())).is_err());

        let manifest = br#"{"schema_version":1,"files":{"prefixes.bin.gz":{"sha256":"00"}}}"#;
        zip_with(&z, &[("manifest.json", manifest), ("prefixes.bin.gz", BUNDLED_SNAPSHOT_GZ)]);
        let err = import_bundle(&z, Some(dir.path())).unwrap_err().to_string();
        assert!(err.contains("SHA256 mismatch"), "{err}");
        assert!(!dir.path().join("processed/prefixes.bin.gz").exists());

        let mut zw = ZipWriter::new(File::create(&z).unwrap());
        zw.add_symlink("prefixes.bin.gz", "/etc/passwd", SimpleFileOptions::default()).unwrap();
        zw.finish().unwrap();
        let err = import_bundle(&z, Some(dir.path())).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
    }
}

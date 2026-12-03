//! Small file and JSON helpers shared by the update, bundle and CLI code.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// Hex SHA-256 of a file.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Write `data` to `target` through a uniquely named temp file in the same
/// directory, fsync it, then rename over the target.
pub fn write_atomic(target: &Path, prefix: &str, data: &[u8]) -> io::Result<()> {
    let dir = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut tmp = tempfile::Builder::new().prefix(prefix).suffix(".tmp").tempfile_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

/// Escape every non-ASCII character as `\uXXXX`, like Python's
/// `json.dumps(ensure_ascii=True)`. Safe on serialized JSON because non-ASCII
/// text can only occur inside string literals.
pub fn ascii_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

/// Pretty JSON with two-space indent and ASCII escaping.
pub fn to_pretty_json<T: Serialize + ?Sized>(v: &T) -> String {
    ascii_json(&serde_json::to_string_pretty(v).expect("serializable"))
}

/// Compact JSON with ASCII escaping.
pub fn to_compact_json<T: Serialize + ?Sized>(v: &T) -> String {
    ascii_json(&serde_json::to_string(v).expect("serializable"))
}

/// UTC timestamp formatted like Python's `datetime.now(UTC).isoformat()` with `Z`.
pub fn utc_now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_escaping() {
        assert_eq!(ascii_json("\"\u{c5}land\""), "\"\\u00c5land\"");
        assert_eq!(ascii_json("\u{1F600}"), "\\ud83d\\ude00");
    }
}

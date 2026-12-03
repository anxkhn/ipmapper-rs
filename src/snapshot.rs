//! Compact disjoint-interval index and the `IPMP` v1 binary snapshot codec.
//!
//! The format is byte-compatible with `ipmapper/snapshot.py`. All integers are
//! little-endian:
//!
//! ```text
//! magic "IPMP" | u16 version=1 | u16 flags=0 | u32 build_ts | u16 n_cc
//! n_cc x 2-byte ASCII country codes (index 0 is "\0\0" = unassigned)
//! u32 n4 | n4 x u32 IPv4 run starts | n4 x u8 country index
//! u32 n6 | n6 x u64 IPv6 run starts (upper 64 bits) | n6 x u8 country index
//! u32 CRC32 of everything above
//! ```

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};

use crate::countries::get_country_info;
use crate::error::{Error, Result};
use crate::net::Prefix;

pub const MAGIC: &[u8; 4] = b"IPMP";
pub const FORMAT_VERSION: u16 = 1;
const HEADER_LEN: usize = 14;
/// Upper bound on a decompressed snapshot, as a guard against gzip bombs.
const MAX_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;

/// The gzipped snapshot compiled into the crate.
pub static BUNDLED_SNAPSHOT_GZ: &[u8] = include_bytes!("../data/prefixes.bin.gz");

/// Country details resolved once per country-table slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcInfo {
    pub code: String,
    pub name: &'static str,
    pub currency: Option<&'static str>,
}

/// Sorted, disjoint interval runs for IPv4 and the upper 64 bits of IPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntervalIndex {
    pub starts4: Vec<u32>,
    pub cc4: Vec<u8>,
    pub starts6_hi: Vec<u64>,
    pub cc6: Vec<u8>,
    pub cc_table: Vec<String>,
    pub build_ts: u32,
    cc_info: Vec<Option<CcInfo>>,
}

impl IntervalIndex {
    /// Assemble an index from raw arrays. Validates lengths, ordering and
    /// country indices so lookups can never index out of bounds.
    pub fn new(
        starts4: Vec<u32>,
        cc4: Vec<u8>,
        starts6_hi: Vec<u64>,
        cc6: Vec<u8>,
        cc_table: Vec<String>,
        build_ts: u32,
    ) -> Result<Self> {
        let bad = |m: &str| Err(Error::Snapshot(m.to_string()));
        if starts4.len() != cc4.len() || starts6_hi.len() != cc6.len() {
            return bad("start and country arrays differ in length");
        }
        if cc_table.is_empty() || cc_table.len() > 256 {
            return bad("country table must hold 1..=256 entries");
        }
        if cc4.iter().chain(&cc6).any(|&i| i as usize >= cc_table.len()) {
            return bad("country index out of range");
        }
        if !starts4.windows(2).all(|w| w[0] < w[1]) || !starts6_hi.windows(2).all(|w| w[0] < w[1]) {
            return bad("interval starts are not strictly increasing");
        }
        let cc_info = cc_table
            .iter()
            .map(|code| {
                (!code.is_empty()).then(|| {
                    let info = get_country_info(code);
                    CcInfo { code: code.clone(), name: info.name, currency: info.currency }
                })
            })
            .collect();
        Ok(Self { starts4, cc4, starts6_hi, cc6, cc_table, build_ts, cc_info })
    }

    #[inline]
    fn slot_v4(&self, ip: u32) -> Option<u8> {
        let i = self.starts4.partition_point(|&s| s <= ip);
        i.checked_sub(1).map(|i| self.cc4[i])
    }

    #[inline]
    fn slot_v6(&self, hi: u64) -> Option<u8> {
        let i = self.starts6_hi.partition_point(|&s| s <= hi);
        i.checked_sub(1).map(|i| self.cc6[i])
    }

    /// Country code for an IPv4 address, `None` if unassigned.
    #[inline]
    pub fn lookup_v4(&self, ip: u32) -> Option<&str> {
        self.slot_v4(ip).map(|i| self.cc_table[i as usize].as_str()).filter(|s| !s.is_empty())
    }

    /// Country code for the upper 64 bits of an IPv6 address.
    #[inline]
    pub fn lookup_v6_hi(&self, hi: u64) -> Option<&str> {
        self.slot_v6(hi).map(|i| self.cc_table[i as usize].as_str()).filter(|s| !s.is_empty())
    }

    #[inline]
    pub fn lookup_v4_info(&self, ip: u32) -> Option<&CcInfo> {
        self.slot_v4(ip).and_then(|i| self.cc_info[i as usize].as_ref())
    }

    #[inline]
    pub fn lookup_v6_info(&self, hi: u64) -> Option<&CcInfo> {
        self.slot_v6(hi).and_then(|i| self.cc_info[i as usize].as_ref())
    }

    pub fn ipv4_runs(&self) -> usize {
        self.starts4.len()
    }

    pub fn ipv6_runs(&self) -> usize {
        self.starts6_hi.len()
    }

    /// Bytes held by the lookup arrays and country table.
    pub fn memory_bytes(&self) -> usize {
        self.starts4.capacity() * 4
            + self.cc4.capacity()
            + self.starts6_hi.capacity() * 8
            + self.cc6.capacity()
            + self.cc_table.iter().map(|s| s.capacity() + std::mem::size_of::<String>()).sum::<usize>()
            + self.cc_info.capacity() * std::mem::size_of::<Option<CcInfo>>()
    }
}

/// Flatten possibly overlapping `(prefix, cc)` pairs into disjoint sorted runs.
///
/// Longest-prefix-match semantics are preserved: a more specific prefix nested
/// inside a broader one wins. `width` is 32 for IPv4 or 64 for IPv6, where
/// only the upper 64 bits are indexed. Returns `(starts, cc_indices,
/// cc_table)` with `cc_table[0] == ""` for uncovered space.
pub fn flatten_prefixes<S: AsRef<str>>(
    entries: &[(Prefix, S)],
    width: u32,
) -> Result<(Vec<u64>, Vec<u8>, Vec<String>)> {
    if width != 32 && width != 64 {
        return Err(Error::Snapshot(format!("unsupported width {width}")));
    }
    let max_val: u64 = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };

    let mut seen: HashMap<(u64, u8), (u64, String)> = HashMap::with_capacity(entries.len());
    for (net, cc) in entries {
        let cc_clean = cc.as_ref().trim().to_ascii_uppercase();
        if cc_clean.is_empty() {
            continue;
        }
        let plen = net.prefix_len();
        let start: u64 = match (*net, width) {
            (Prefix::V4 { addr, .. }, 32) => addr as u64,
            (Prefix::V6 { addr, len }, 64) => {
                if len > 64 {
                    return Err(Error::Snapshot(format!(
                        "IPv6 prefix length > 64 not supported in 64-bit mode: {net}"
                    )));
                }
                (addr >> 64) as u64
            }
            _ => return Err(Error::Snapshot(format!("prefix {net} does not match width {width}"))),
        };
        let host_bits = width - plen as u32;
        let end = if host_bits == 64 { u64::MAX } else { start | ((1u64 << host_bits) - 1) };
        seen.insert((start, plen), (end, cc_clean));
    }

    let mut intervals: Vec<(u64, u8, u64, String)> = seen.into_iter().map(|((s, p), (e, c))| (s, p, e, c)).collect();
    intervals.sort_unstable_by_key(|x| (x.0, x.1));

    let mut cc_to_idx: HashMap<String, u8> = HashMap::from([(String::new(), 0)]);
    let mut cc_table = vec![String::new()];
    let mut starts: Vec<u64> = Vec::new();
    let mut ccs: Vec<u8> = Vec::new();

    let mut emit = |run_start: u64, run_end: u64, idx: u8| {
        if run_start > run_end || ccs.last() == Some(&idx) {
            return;
        }
        starts.push(run_start);
        ccs.push(idx);
    };

    // `cursor` is the first address not yet emitted. `exhausted` marks that the
    // whole space has been emitted, which `cursor` alone cannot express at u64::MAX.
    let mut cursor: u64 = 0;
    let mut exhausted = false;
    let mut stack: Vec<(u64, u8)> = Vec::new();

    fn close(end: u64, idx: u8, cursor: &mut u64, exhausted: &mut bool, emit: &mut dyn FnMut(u64, u64, u8)) {
        if !*exhausted && *cursor <= end {
            emit(*cursor, end, idx);
            if end == u64::MAX {
                *exhausted = true;
            } else {
                *cursor = end + 1;
            }
        }
    }

    for (start, _plen, end, code) in intervals {
        let idx = match cc_to_idx.get(&code) {
            Some(&i) => i,
            None => {
                let i = cc_table.len();
                if i > 255 {
                    return Err(Error::Snapshot("more than 255 distinct country codes in snapshot".into()));
                }
                cc_to_idx.insert(code.clone(), i as u8);
                cc_table.push(code);
                i as u8
            }
        };

        while let Some(&(top_end, top_cc)) = stack.last() {
            if top_end >= start {
                break;
            }
            stack.pop();
            close(top_end, top_cc, &mut cursor, &mut exhausted, &mut emit);
        }

        if !exhausted && cursor < start {
            let parent = stack.last().map_or(0, |t| t.1);
            emit(cursor, start - 1, parent);
            cursor = start;
        }
        stack.push((end, idx));
    }
    while let Some((top_end, top_cc)) = stack.pop() {
        close(top_end, top_cc, &mut cursor, &mut exhausted, &mut emit);
    }
    if !exhausted && cursor <= max_val {
        emit(cursor, max_val, 0);
    }
    drop(emit);
    Ok((starts, ccs, cc_table))
}

/// Build an index from IPv4 and IPv6 `(prefix, cc)` lists with one shared
/// country table (IPv4 codes first, then new IPv6 codes).
pub fn build_index_from_entries<S: AsRef<str>>(
    ipv4: &[(Prefix, S)],
    ipv6: &[(Prefix, S)],
    build_ts: Option<u32>,
) -> Result<IntervalIndex> {
    let build_ts = build_ts.unwrap_or_else(|| chrono::Utc::now().timestamp() as u32);
    let (s4, c4, t4) = flatten_prefixes(ipv4, 32)?;
    let (s6, c6, t6) = flatten_prefixes(ipv6, 64)?;

    let mut cc_to_idx: HashMap<String, u8> = HashMap::from([(String::new(), 0)]);
    let mut cc_table = vec![String::new()];
    let mut remap = |local: &[u8], table: &[String]| -> Result<Vec<u8>> {
        let mut map = Vec::with_capacity(table.len());
        for code in table {
            let idx = match cc_to_idx.get(code) {
                Some(&i) => i,
                None => {
                    let i = u8::try_from(cc_table.len())
                        .map_err(|_| Error::Snapshot("more than 255 distinct country codes in snapshot".into()))?;
                    cc_to_idx.insert(code.clone(), i);
                    cc_table.push(code.clone());
                    i
                }
            };
            map.push(idx);
        }
        Ok(local.iter().map(|&b| map[b as usize]).collect())
    };
    let cc4 = remap(&c4, &t4)?;
    let cc6 = remap(&c6, &t6)?;
    let starts4 = s4.into_iter().map(|s| s as u32).collect();
    IntervalIndex::new(starts4, cc4, s6, cc6, cc_table, build_ts)
}

/// Serialize to raw (uncompressed) `IPMP` v1 bytes.
pub fn serialize_snapshot(index: &IntervalIndex) -> Result<Vec<u8>> {
    let n_cc = u16::try_from(index.cc_table.len()).map_err(|_| Error::Snapshot("country table too large".into()))?;
    let mut buf = Vec::with_capacity(HEADER_LEN + 12 + index.starts4.len() * 5 + index.starts6_hi.len() * 9);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&index.build_ts.to_le_bytes());
    buf.extend_from_slice(&n_cc.to_le_bytes());
    for code in &index.cc_table {
        if !code.is_ascii() {
            return Err(Error::Snapshot(format!("non-ASCII country code {code:?}")));
        }
        let mut raw = [0u8; 2];
        for (d, s) in raw.iter_mut().zip(code.bytes()) {
            *d = s;
        }
        buf.extend_from_slice(&raw);
    }
    buf.extend_from_slice(&(index.starts4.len() as u32).to_le_bytes());
    for s in &index.starts4 {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    buf.extend_from_slice(&index.cc4);
    buf.extend_from_slice(&(index.starts6_hi.len() as u32).to_le_bytes());
    for s in &index.starts6_hi {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    buf.extend_from_slice(&index.cc6);
    let crc = crc32fast::hash(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

fn u16_at(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}

fn u32_at(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().expect("4 bytes"))
}

/// Parse and CRC-verify raw `IPMP` v1 bytes.
pub fn deserialize_snapshot(data: &[u8]) -> Result<IntervalIndex> {
    let bad = |m: String| Error::Snapshot(m);
    if data.len() < HEADER_LEN + 4 {
        return Err(bad("snapshot data is truncated".into()));
    }
    let body_len = data.len() - 4;
    if crc32fast::hash(&data[..body_len]) != u32_at(data, body_len) {
        return Err(bad("CRC32 mismatch (file corrupted)".into()));
    }
    if &data[..4] != MAGIC {
        return Err(bad(format!("invalid magic {:?}", &data[..4])));
    }
    let version = u16_at(data, 4);
    if version != FORMAT_VERSION {
        return Err(bad(format!("unsupported version {version}")));
    }
    let build_ts = u32_at(data, 8);
    let n_cc = u16_at(data, 12) as usize;

    let mut off = HEADER_LEN;
    let cc_end = off + n_cc * 2;
    if cc_end + 8 > body_len {
        return Err(bad("country table truncated".into()));
    }
    let mut cc_table = Vec::with_capacity(n_cc);
    for raw in data[off..cc_end].as_chunks::<2>().0 {
        if *raw == [0, 0] {
            cc_table.push(String::new());
        } else if raw.is_ascii() {
            cc_table.push(String::from_utf8(raw.to_vec()).expect("ASCII"));
        } else {
            return Err(bad("non-ASCII country code".into()));
        }
    }
    off = cc_end;

    let n4 = u32_at(data, off) as usize;
    off = off.checked_add(4).ok_or_else(|| bad("offset overflow".into()))?;
    let s4_bytes = n4.checked_mul(4).ok_or_else(|| bad("IPv4 size overflow".into()))?;
    let v4_total = n4.checked_mul(5).ok_or_else(|| bad("IPv4 size overflow".into()))?;
    if off.checked_add(v4_total).and_then(|x| x.checked_add(4)).is_none_or(|x| x > body_len) {
        return Err(bad("IPv4 table truncated".into()));
    }
    let starts4: Vec<u32> =
        data[off..off + s4_bytes].as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
    off += s4_bytes;
    let cc4 = data[off..off + n4].to_vec();
    off += n4;

    let n6 = u32_at(data, off) as usize;
    off = off.checked_add(4).ok_or_else(|| bad("offset overflow".into()))?;
    let s6_bytes = n6.checked_mul(8).ok_or_else(|| bad("IPv6 size overflow".into()))?;
    let v6_total = n6.checked_mul(9).ok_or_else(|| bad("IPv6 size overflow".into()))?;
    if off.checked_add(v6_total) != Some(body_len) {
        return Err(bad("IPv6 table size mismatch".into()));
    }
    let starts6: Vec<u64> =
        data[off..off + s6_bytes].as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect();
    off += s6_bytes;
    let cc6 = data[off..off + n6].to_vec();

    IntervalIndex::new(starts4, cc4, starts6, cc6, cc_table, build_ts)
}

/// Gunzip with a size cap.
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    let cap = data.len().saturating_mul(3).min(16 * 1024 * 1024);
    let mut out = Vec::with_capacity(cap);
    GzDecoder::new(data).take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(Error::Snapshot("decompressed snapshot exceeds size cap".into()));
    }
    Ok(out)
}

/// Decode snapshot bytes, gunzipping first if they start with the gzip magic.
pub fn load_snapshot_bytes(data: &[u8]) -> Result<IntervalIndex> {
    if data.starts_with(&[0x1f, 0x8b]) {
        deserialize_snapshot(&gunzip(data)?)
    } else {
        deserialize_snapshot(data)
    }
}

/// Load a `.bin` or `.bin.gz` snapshot from disk.
pub fn load_snapshot_file(path: impl AsRef<Path>) -> Result<IntervalIndex> {
    load_snapshot_bytes(&fs::read(path)?)
}

/// Decode the snapshot embedded in the crate.
pub fn load_bundled_snapshot() -> Result<IntervalIndex> {
    load_snapshot_bytes(BUNDLED_SNAPSHOT_GZ)
}

/// Gzip (level 9, mtime 0) a serialized snapshot.
pub fn compress_snapshot(index: &IntervalIndex) -> Result<Vec<u8>> {
    let raw = serialize_snapshot(index)?;
    let mut enc = GzBuilder::new().mtime(0).write(Vec::new(), Compression::best());
    enc.write_all(&raw)?;
    Ok(enc.finish()?)
}

/// Write a gzipped snapshot and return its compressed size. Not atomic; see
/// [`crate::writer`] for the atomic variant used by `update`.
pub fn write_snapshot_gz(index: &IntervalIndex, path: impl AsRef<Path>) -> Result<usize> {
    let gz = compress_snapshot(index)?;
    fs::write(path, &gz)?;
    Ok(gz.len())
}

/// Parse `prefixes_ipv4_agg.csv` / `prefixes_ipv6_agg.csv` style content.
/// Malformed lines and wrong-family prefixes are skipped.
pub fn parse_csv_prefixes(content: &str, want_v4: bool) -> PrefixEntries {
    content
        .lines()
        .filter_map(|line| {
            let (cidr, cc) = line.trim().split_once(',')?;
            let p: Prefix = cidr.trim().parse().ok()?;
            (p.is_ipv4() == want_v4).then(|| (p, cc.trim().to_ascii_uppercase()))
        })
        .collect()
}

/// A list of `(prefix, country code)` pairs.
pub type PrefixEntries = Vec<(Prefix, String)>;

/// Read both aggregated CSV files.
pub fn parse_csv_entries(ipv4_file: &Path, ipv6_file: &Path) -> Result<(PrefixEntries, PrefixEntries)> {
    let v4 = parse_csv_prefixes(&fs::read_to_string(ipv4_file)?, true);
    let v6 = parse_csv_prefixes(&fs::read_to_string(ipv6_file)?, false);
    Ok((v4, v6))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(s: &str, cc: &str) -> (Prefix, String) {
        (s.parse().unwrap(), cc.to_string())
    }

    #[test]
    fn nested_prefixes_prefer_most_specific() {
        let v4 = vec![e("10.0.0.0/8", "US"), e("10.1.0.0/16", "CA"), e("10.1.2.0/24", "US"), e("11.0.0.0/8", "US")];
        let idx = build_index_from_entries(&v4, &[], Some(1)).unwrap();
        let ip = |s: &str| u32::from(s.parse::<std::net::Ipv4Addr>().unwrap());
        assert_eq!(idx.lookup_v4(ip("9.255.255.255")), None);
        assert_eq!(idx.lookup_v4(ip("10.0.0.1")), Some("US"));
        assert_eq!(idx.lookup_v4(ip("10.1.0.1")), Some("CA"));
        assert_eq!(idx.lookup_v4(ip("10.1.2.3")), Some("US"));
        assert_eq!(idx.lookup_v4(ip("10.1.3.0")), Some("CA"));
        assert_eq!(idx.lookup_v4(ip("10.2.0.0")), Some("US"));
        assert_eq!(idx.lookup_v4(ip("11.255.255.255")), Some("US"));
        assert_eq!(idx.lookup_v4(ip("12.0.0.0")), None);
        assert_eq!(idx.lookup_v4(u32::MAX), None);
    }

    #[test]
    fn full_space_edges() {
        let v4 = vec![e("0.0.0.0/0", "AU"), e("255.255.255.255/32", "NZ")];
        let v6 = vec![e("::/0", "DE"), e("ffff:ffff:ffff:ffff::/64", "FR")];
        let idx = build_index_from_entries(&v4, &v6, Some(0)).unwrap();
        assert_eq!(idx.lookup_v4(0), Some("AU"));
        assert_eq!(idx.lookup_v4(u32::MAX), Some("NZ"));
        assert_eq!(idx.lookup_v6_hi(0), Some("DE"));
        assert_eq!(idx.lookup_v6_hi(u64::MAX), Some("FR"));
        assert_eq!(idx.lookup_v6_hi(u64::MAX - 1), Some("DE"));
        assert_eq!(idx.ipv6_runs(), 2);
    }

    #[test]
    fn rejects_long_ipv6_prefix() {
        assert!(flatten_prefixes(&[e("2001:db8::/65", "US")], 64).is_err());
    }

    #[test]
    fn roundtrip_and_corruption() {
        let idx = build_index_from_entries(&[e("1.0.0.0/24", "AU")], &[e("2001:db8::/32", "NL")], Some(42)).unwrap();
        let raw = serialize_snapshot(&idx).unwrap();
        assert_eq!(deserialize_snapshot(&raw).unwrap(), idx);
        let gz = compress_snapshot(&idx).unwrap();
        assert_eq!(load_snapshot_bytes(&gz).unwrap(), idx);

        let mut bad = raw.clone();
        bad[20] ^= 1;
        assert!(deserialize_snapshot(&bad).is_err());
        assert!(deserialize_snapshot(&raw[..10]).is_err());
    }

    #[test]
    fn bundled_snapshot_roundtrips_byte_for_byte() {
        let raw = gunzip(BUNDLED_SNAPSHOT_GZ).unwrap();
        let idx = deserialize_snapshot(&raw).unwrap();
        assert!(idx.ipv4_runs() > 100_000);
        assert_eq!(serialize_snapshot(&idx).unwrap(), raw);
    }

    #[test]
    fn csv_parsing_skips_junk() {
        let v = parse_csv_prefixes("1.0.0.0/24,au\r\n\nbad\nx/1,US\n2001:db8::/32,NL\n1.0.1.5/24, cn \n", true);
        assert_eq!(v, vec![e("1.0.0.0/24", "AU"), e("1.0.1.0/24", "CN")]);
    }
}

# ipmapper-rs

Offline IP-to-country lookup for Rust, built from the five Regional Internet Registry (RIR) delegation files. It is a port of the Python [IPMapper](https://github.com/anxkhn/IPMapper) 2.0.0 and reads and writes the same `IPMP` v1 snapshot format, byte for byte.

A 527 KB gzipped snapshot is compiled into the crate. Lookups work on a machine that has never touched the network, with no setup step and no API key.

```
$ ipmapper-rs lookup 8.8.8.8 1.1.1.1 2001:4860:4860::8888 ::ffff:8.8.8.8 --country-name --currency
ip                   | country_code | country_name             | currency
---------------------+--------------+--------------------------+---------
8.8.8.8              | US           | United States of America | USD
1.1.1.1              | AU           | Australia                | AUD
2001:4860:4860::8888 | US           | United States of America | USD
::ffff:8.8.8.8       | US           | United States of America | USD
```

## Numbers

Measured with `ipmapper-rs bench` on an Apple M5, release build. Runs vary by a few percent, and the first run after a build is slower:

| | |
|---|---|
| Cold load of the bundled snapshot | 3 to 12 ms (gunzip, CRC check, decode) |
| Index memory | 2.0 MB for 151,547 IPv4 and 137,587 IPv6 runs |
| IPv4 lookups | 70 to 83 million per second on one core |
| IPv6 lookups | about 95 million per second on one core |
| String in, `LookupResult` out | about 9 million per second on one core |
| Release binary | 3.4 MB |

A lookup is one binary search over a sorted `Vec<u32>` (IPv4) or `Vec<u64>` (upper 64 bits of IPv6), then a byte that indexes the country table. RIRs never delegate IPv6 space smaller than a /64 in these files, so the lower half of the address carries no information.

## Install

```
cargo install ipmapper-rs
```

Or as a library:

```toml
[dependencies]
ipmapper-rs = "2"
```

## Library

```rust
use ipmapper_rs::{IpLookup, IpVersion};

let db = IpLookup::new().expect("bundled snapshot loads");

let r = db.lookup("8.8.8.8");
assert_eq!(r.country_code.as_deref(), Some("US"));
assert_eq!(r.currency.as_deref(), Some("USD"));

assert_eq!(db.get_country_code("1.1.1.1"), Some("AU"));
assert_eq!(db.get_country_name("2001:4860:4860::8888"), Some("United States of America"));
assert_eq!(db.get_country_currency("::ffff:8.8.8.8"), Some("USD"));

// Only consult the IPv4 table. IPv4-mapped IPv6 addresses still resolve.
let r = db.lookup_with("::ffff:8.8.8.8", Some(IpVersion::V4));

let rows = db.lookup_batch(["8.8.8.8", "1.1.1.1", "not an ip"], None);
```

`IpLookup` is `Clone + Send + Sync` and shares its index through an `Arc`, so one instance can serve every thread. There are also free functions (`lookup`, `lookup_batch`, `get_country_code_for_ip` and friends) backed by a lazily built global instance.

Country metadata is available on its own and matches `countries.py` entry for entry, all 252 codes including `EU`, `AP` and `XK`:

```rust
use ipmapper_rs::{get_country_name, get_country_currency, get_country_info};

assert_eq!(get_country_name("de"), "Germany");
assert_eq!(get_country_currency("AQ"), None);              // no currency
assert_eq!(get_country_currency("ZZ"), Some("Unknown"));   // unknown code
let info = get_country_info("JP");
```

Invalid input never panics. Anything that is not an IP literal, and any address in unassigned space, comes back with `None` fields. Surrounding whitespace and IPv6 zone IDs (`fe80::1%en0`) are stripped first, the same as the Python package.

## Which dataset gets used

1. `IpLookup::from_dir(path)`, or `--data-dir ROOT` on the CLI (which reads `ROOT/processed`). Only that directory is used. If it is missing or the snapshot fails its CRC check, you get an error. It never quietly falls back to other data.
2. `IpLookup::new()` uses `~/.ipmapper/processed/` when it holds a readable dataset. That is where `ipmapper-rs update` and the Python `ipmapper update` both write.
3. Otherwise the snapshot compiled into the binary (`DatasetSource::Bundled`).

A dataset directory can hold `prefixes.bin`, `prefixes.bin.gz`, or the two aggregated CSVs (`prefixes_ipv4_agg.csv`, `prefixes_ipv6_agg.csv`), checked in that order.

## CLI

```
ipmapper-rs lookup <IPS>... [--format table|json|csv] [--country-name] [--currency]
                            [--ip-version ipv4|ipv6] [--data-dir PATH]
ipmapper-rs country <IP>        [--data-dir PATH]
ipmapper-rs country_code <IP>   [--data-dir PATH]
ipmapper-rs currency <IP>       [--data-dir PATH]
ipmapper-rs update [--force] [--data-dir PATH]
ipmapper-rs status [--data-dir PATH]
ipmapper-rs export-bundle <ZIP> [--data-dir PATH]
ipmapper-rs import-bundle <ZIP> [--data-dir PATH]
ipmapper-rs serve [--host 127.0.0.1] [--port 8080] [--workers 16] [--data-dir PATH]
ipmapper-rs bench [--iterations N]
```

Output formats match the Python CLI, including its JSON escaping and the `None` placeholder in table mode.

### update

Downloads the APNIC, ARIN, RIPE NCC, LACNIC and AFRINIC `delegated-*-extended-latest` files in parallel, with up to three mirrors per registry, three retries with backoff on transport errors and 5xx responses, and a 100 MiB cap per file. It then keeps only `allocated` and `assigned` IPv4 and IPv6 records, splits IPv4 ranges into CIDR blocks, resolves prefixes claimed by two registries (newest date wins, then the alphabetically first registry), merges adjacent blocks per country and writes:

- `processed/prefixes.bin.gz`, the `IPMP` v1 snapshot
- `processed/prefixes_ipv4_agg.csv` and `processed/prefixes_ipv6_agg.csv`
- `processed/metadata.json` with source URLs, SHA-256 hashes and conflict records

Every file goes through a temp file in the same directory and a rename, so a failed run leaves the previous dataset in place. On the same input files the CSVs and the decompressed snapshot are byte-identical to what Python `ipmapper` produces. Parsing through writing takes about 0.4 s; the download dominates.

### Air-gapped transfer

On a connected machine:

```
ipmapper-rs update
ipmapper-rs export-bundle ipmapper-2026-12.zip
```

On the isolated one:

```
ipmapper-rs import-bundle ipmapper-2026-12.zip
```

Import only accepts the six known member names, rejects duplicates, encrypted members, directories and symlinks, caps the archive at 100 MiB, each member at 80 MiB and the expanded total at 150 MiB, checks every file against the SHA-256 in `manifest.json` and decodes the snapshot before anything is moved into `processed/`. Bundles are interchangeable with the Python package.

### serve

A small HTTP/1.1 JSON service meant for an internal network, bound to loopback by default.

```
GET  /lookup/<ip>
GET  /lookup?ip=<ip>
POST /batch        {"ips": ["8.8.8.8", "1.1.1.1"]}
GET  /health
GET  /stats
```

```
$ curl -s localhost:8080/lookup/8.8.8.8
{"ip":"8.8.8.8","country_code":"US","country_name":"United States of America","currency":"USD"}
```

Requests are handled by a fixed pool of `--workers` threads fed through a bounded queue. Each connection gets one request and a 5 second deadline for reading it. Bodies over 64 KiB get a 413, batches over 1000 addresses a 400, and `Transfer-Encoding` is refused. Addresses must be bare literals: CIDR suffixes, zone IDs, whitespace and leading-zero IPv4 octets all return 400. Every response carries `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. Submitted addresses are not logged.

## Snapshot format

All integers little-endian, CRC32 (IEEE) over everything before the trailer:

```
"IPMP" | u16 version = 1 | u16 flags = 0 | u32 build_ts | u16 n_cc
n_cc x [u8; 2] country codes, index 0 is "\0\0" for unassigned space
u32 n4 | n4 x u32 IPv4 run starts | n4 x u8 country index
u32 n6 | n6 x u64 IPv6 run starts (upper 64 bits) | n6 x u8 country index
u32 crc32
```

`flatten_prefixes` turns overlapping prefixes into these disjoint runs with a sweep line, so a more specific prefix nested inside a broader one still wins, as with longest-prefix match. The crate exposes `serialize_snapshot`, `deserialize_snapshot`, `build_index_from_entries` and `write_snapshot_gz` if you want to build snapshots from your own prefix lists.

## Data and accuracy

The data says which country a registry delegated a block to. That is usually where the network operates, but not always: anycast resolvers, cloud regions, VPNs and mobile carriers routinely sit somewhere else. If you need city-level or routing-aware results, use a commercial database. The bundled snapshot is a point-in-time copy; run `update` to refresh it.

RIR delegation files are published by the registries under their own terms. The data in this crate is derived from them.

## License

MIT. See [LICENSE](LICENSE).

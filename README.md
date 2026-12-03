<div align="center">

<img src="https://labs.anaskhan.me/ipmapper/icon.svg" alt="ipmapper-rs logo" width="84" height="84" />

# ipmapper-rs

**Native Rust port of IPMapper: 70-95M offline IPv4/IPv6 lookups/sec in 1.92 MB RAM with a 515 KB embedded global RIR snapshot.**

[![License: MIT](https://img.shields.io/badge/License-MIT-0f172a.svg)](https://opensource.org/licenses/MIT)
[![Crates.io](https://img.shields.io/crates/v/ipmapper-rs?color=ef4444)](https://crates.io/crates/ipmapper-rs)
[![Rust](https://img.shields.io/badge/rust-2021-orange.svg)](https://www.rust-lang.org/)
[![Python Counterpart](https://img.shields.io/badge/Python-ipmapper-3b82f6.svg)](https://github.com/anxkhn/IPMapper)

[Live RIR Map &amp; Docs](https://labs.anaskhan.me/ipmapper/) &middot; [Crates.io](https://crates.io/crates/ipmapper-rs) &middot; [Python Repo (`IPMapper`)](https://github.com/anxkhn/IPMapper)

<br />

<a href="https://labs.anaskhan.me/ipmapper/">
  <img src="https://labs.anaskhan.me/ipmapper/preview.png" alt="IPMapper interactive Regional Internet Registry map" width="100%" />
</a>

</div>

---

> [!NOTE]
> **Full drop-in parity with Python [`ipmapper`](https://github.com/anxkhn/IPMapper) v2.0.0.** Both implementations read and write byte-identical `IPMP` v1 binary snapshots, expose the same CLI subcommands and HTTP microservice routes, and agree on 84,012 differential lookups with **0 mismatches**.

## Measured benchmarks

Measured with `./target/release/ipmapper-rs bench` on Apple Silicon (5,000,000 random addresses per phase, full global 5-RIR dataset):

| Metric | `ipmapper-rs` (Rust) | `ipmapper` (Python) |
| --- | --- | --- |
| Release binary / snapshot | 3.4 MB binary (515 KB snapshot embedded) | 515 KB snapshot in wheel |
| Cold load (gunzip + CRC32 + decode) | 3.3 ms steady | 4.17 ms |
| Index RAM | 1.92 MB (2,015,696 bytes) | 2.04 MB |
| Raw IPv4 lookups/sec | ~70-83 million | ~2.2 million |
| Raw IPv6 lookups/sec | ~95-97 million | ~2.2 million |
| Full string lookup (`LookupResult`) | ~9.2 million/sec | ~1.0 million/sec |
| Full 5-RIR parse + aggregate + build | 0.4 s | ~6 s |

## Architecture

```mermaid
flowchart LR
  RIR["5 Public RIRs\nAPNIC · ARIN · RIPE · LACNIC · AFRINIC"] --> Update["ipmapper-rs update\nparallel fetch + parse + aggregate"]
  Update --> Snap["prefixes.bin.gz\n515 KB · IPMP v1 · CRC32"]
  Embed["Embedded Snapshot\ninclude_bytes! in binary"] --> Engine["IntervalIndex\nVec&lt;u32&gt; + Vec&lt;u64&gt; · binary_search"]
  Snap --> Engine
  Engine --> Lib["Rust Crate\nipmapper_rs::IpLookup"]
  Engine --> CLI["CLI\nlookup · country · currency · bench"]
  Engine --> HTTP["ipmapper-rs serve\nbounded-pool HTTP JSON service"]
```

## Installation

```bash
# Install CLI binary from crates.io (embeds the 515 KB RIR snapshot)
cargo install ipmapper-rs

# Or add as a library dependency
cargo add ipmapper-rs
```

> [!TIP]
> **Zero-config air-gapped deployment:** Copy the single 3.4 MB `ipmapper-rs` binary onto an offline host. Every lookup works immediately with no external files or internet access.

## Usage

### Rust library

```rust
use ipmapper_rs::IpLookup;

fn main() {
    let engine = IpLookup::load_default().expect("load bundled snapshot");
    let res = engine.lookup_full("8.8.8.8");
    println!("{:?}", res);
    // LookupResult { ip: "8.8.8.8", country_code: Some("US"), country_name: Some("United States of America"), currency: Some("USD") }
}
```

### CLI

```bash
# Look up IPv4, IPv6, and IPv4-mapped IPv6 addresses
ipmapper-rs lookup 8.8.8.8 1.1.1.1 2001:4860:4860::8888 ::ffff:8.8.8.8 --country-name --currency
ipmapper-rs lookup 8.8.8.8 --country-name --currency --format json
ipmapper-rs lookup 8.8.8.8 --country-name --currency --format csv

# Single-field shortcuts
ipmapper-rs country 8.8.8.8
ipmapper-rs country_code 8.8.8.8
ipmapper-rs currency 8.8.8.8

# Refresh local RIR dataset, export/import air-gapped ZIP bundles, or benchmark
ipmapper-rs update
ipmapper-rs export-bundle rir-snapshot.zip
ipmapper-rs import-bundle rir-snapshot.zip
ipmapper-rs status
ipmapper-rs bench
```

### Internal HTTP microservice (`ipmapper-rs serve`)

```bash
ipmapper-rs serve --host 127.0.0.1 --port 8080 --workers 16
```

| Endpoint | Description |
| --- | --- |
| `GET /lookup/<ip>` | Single literal IPv4 or IPv6 lookup (`400` on invalid input) |
| `GET /lookup?ip=<ip>` | Query-string single lookup |
| `POST /batch` | JSON `{"ips": [...]}` (max 1,000 IPs, 64 KiB body cap) |
| `GET /health` | Readiness, version, and active dataset source |
| `GET /stats` | Uptime, interval counts, and aggregate counters |

> [!IMPORTANT]
> `ipmapper-rs serve` binds `127.0.0.1` by default, bounds worker threads and queued connections via a fixed-size channel (`try_send`), enforces a 5s total request deadline per connection, rejects invalid `Content-Length` / `Transfer-Encoding`, and sends `X-Content-Type-Options: nosniff`.

<details>
<summary>Testing and verification</summary>

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./target/release/ipmapper-rs bench
```

</details>

## License

MIT License. See [LICENSE](LICENSE). IP allocation data inherits the public terms of the respective Regional Internet Registries.

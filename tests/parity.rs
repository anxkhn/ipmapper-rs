//! Cross-implementation checks against output produced by Python `ipmapper`.

use std::path::Path;

use ipmapper_rs::snapshot::{deserialize_snapshot, parse_csv_entries};
use ipmapper_rs::{build_index_from_entries, serialize_snapshot, IpLookup};

#[test]
fn rust_writer_matches_python_bytes() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (v4, v6) = parse_csv_entries(&fx.join("v4.csv"), &fx.join("v6.csv")).unwrap();
    let index = build_index_from_entries(&v4, &v6, Some(1_234_567_890)).unwrap();
    let python = std::fs::read(fx.join("python.bin")).unwrap();
    assert_eq!(serialize_snapshot(&index).unwrap(), python);
    assert_eq!(deserialize_snapshot(&python).unwrap(), index);
}

#[test]
fn global_api() {
    assert_eq!(ipmapper_rs::get_country_code_for_ip("8.8.8.8"), Some("US"));
    assert_eq!(ipmapper_rs::get_country_name_for_ip("1.1.1.1"), Some("Australia"));
    assert_eq!(ipmapper_rs::get_country_currency_for_ip("2001:4860:4860::8888"), Some("USD"));
    let batch = ipmapper_rs::lookup_batch(["8.8.8.8", "bogus"], None);
    assert_eq!(batch[1].country_code, None);
    assert!(IpLookup::new().is_ok());
}

#[test]
fn readme_examples() {
    use ipmapper_rs::{get_country_currency, get_country_info, get_country_name, IpVersion};

    let db = IpLookup::new().expect("bundled snapshot loads");
    assert_eq!(db.get_country_name("2001:4860:4860::8888"), Some("United States of America"));
    assert_eq!(db.get_country_currency("::ffff:8.8.8.8"), Some("USD"));
    assert_eq!(db.lookup_with("::ffff:8.8.8.8", Some(IpVersion::V4)).country_code.as_deref(), Some("US"));
    assert_eq!(db.lookup_batch(["8.8.8.8", "1.1.1.1", "not an ip"], None).len(), 3);
    assert_eq!(get_country_name("de"), "Germany");
    assert_eq!(get_country_currency("AQ"), None);
    assert_eq!(get_country_currency("ZZ"), Some("Unknown"));
    assert_eq!(get_country_info("JP").currency, Some("JPY"));

    fn assert_send_sync<T: Send + Sync + Clone>() {}
    assert_send_sync::<IpLookup>();
}

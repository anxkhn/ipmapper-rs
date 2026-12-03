//! Minimal CIDR prefix type with the range and collapse helpers the update
//! pipeline needs (equivalents of Python's `summarize_address_range` and
//! `collapse_addresses`).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// IPv4 or IPv6 network prefix. The address is always masked to the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Prefix {
    V4 { addr: u32, len: u8 },
    V6 { addr: u128, len: u8 },
}

impl Prefix {
    /// Build a prefix, masking off host bits (like `strict=False`).
    pub fn v4(addr: u32, len: u8) -> Option<Self> {
        (len <= 32).then(|| Prefix::V4 { addr: addr & mask(len, 32) as u32, len })
    }

    /// Build a prefix, masking off host bits (like `strict=False`).
    pub fn v6(addr: u128, len: u8) -> Option<Self> {
        (len <= 128).then(|| Prefix::V6 { addr: addr & mask(len, 128), len })
    }

    pub fn is_ipv4(&self) -> bool {
        matches!(self, Prefix::V4 { .. })
    }

    /// Address family width in bits.
    pub fn width(&self) -> u8 {
        match self {
            Prefix::V4 { .. } => 32,
            Prefix::V6 { .. } => 128,
        }
    }

    pub fn prefix_len(&self) -> u8 {
        match *self {
            Prefix::V4 { len, .. } | Prefix::V6 { len, .. } => len,
        }
    }

    /// Network address as an integer.
    pub fn network(&self) -> u128 {
        match *self {
            Prefix::V4 { addr, .. } => addr as u128,
            Prefix::V6 { addr, .. } => addr,
        }
    }

    /// Last address covered by the prefix.
    pub fn broadcast(&self) -> u128 {
        self.network() | host_mask(self.prefix_len(), self.width())
    }

    fn from_parts(addr: u128, len: u8, width: u8) -> Self {
        if width == 32 {
            Prefix::V4 { addr: addr as u32, len }
        } else {
            Prefix::V6 { addr, len }
        }
    }
}

fn max_value(width: u8) -> u128 {
    if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    }
}

fn host_mask(len: u8, width: u8) -> u128 {
    max_value(width - len)
}

fn mask(len: u8, width: u8) -> u128 {
    max_value(width) & !host_mask(len, width)
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Prefix::V4 { addr, len } => write!(f, "{}/{}", Ipv4Addr::from(addr), len),
            Prefix::V6 { addr, len } => write!(f, "{}/{}", Ipv6Addr::from(addr), len),
        }
    }
}

/// Error for a string that is not a valid CIDR prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixParseError(pub String);

impl fmt::Display for PrefixParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid prefix: {}", self.0)
    }
}

impl std::error::Error for PrefixParseError {}

impl FromStr for Prefix {
    type Err = PrefixParseError;

    /// Parse `addr` or `addr/len`. Host bits are masked off.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || PrefixParseError(s.to_string());
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let parse_len = |l: Option<&str>, max: u8| -> Result<u8, PrefixParseError> {
            match l {
                None => Ok(max),
                Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) => {
                    l.parse::<u8>().ok().filter(|&n| n <= max).ok_or_else(err)
                }
                Some(_) => Err(err()),
            }
        };
        if let Ok(a) = addr.parse::<Ipv4Addr>() {
            Prefix::v4(u32::from(a), parse_len(len, 32)?).ok_or_else(err)
        } else if let Ok(a) = addr.parse::<Ipv6Addr>() {
            Prefix::v6(u128::from(a), parse_len(len, 128)?).ok_or_else(err)
        } else {
            Err(err())
        }
    }
}

/// Minimal list of CIDR blocks covering `first..=last` in a `width`-bit space.
pub fn range_to_prefixes(first: u128, last: u128, width: u8) -> Vec<Prefix> {
    let mut out = Vec::new();
    if first > last || last > max_value(width) {
        return out;
    }
    let mut cur = first;
    loop {
        let align = if cur == 0 { width as u32 } else { cur.trailing_zeros().min(width as u32) };
        let span = last - cur;
        let fit = if span == u128::MAX { 128 } else { 127 - (span + 1).leading_zeros() };
        let bits = align.min(fit);
        out.push(Prefix::from_parts(cur, width - bits as u8, width));
        let block_last = cur + max_value(bits as u8);
        if block_last >= last {
            break;
        }
        cur = block_last + 1;
    }
    out
}

/// Merge overlapping and adjacent prefixes of one family into the minimal
/// sorted set of CIDR blocks covering their union.
pub fn collapse_prefixes(prefixes: &[Prefix]) -> Vec<Prefix> {
    let Some(first) = prefixes.first() else {
        return Vec::new();
    };
    let width = first.width();
    let mut ranges: Vec<(u128, u128)> = prefixes.iter().map(|p| (p.network(), p.broadcast())).collect();
    ranges.sort_unstable();
    let mut out = Vec::new();
    let (mut lo, mut hi) = ranges[0];
    for &(s, e) in &ranges[1..] {
        if hi == u128::MAX || s <= hi + 1 {
            hi = hi.max(e);
        } else {
            out.extend(range_to_prefixes(lo, hi, width));
            lo = s;
            hi = e;
        }
    }
    out.extend(range_to_prefixes(lo, hi, width));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn parse_and_display() {
        assert_eq!(p("10.1.2.3/8").to_string(), "10.0.0.0/8");
        assert_eq!(p("2001:db8::1/32").to_string(), "2001:db8::/32");
        assert_eq!(p("0.0.0.0/0").broadcast(), u32::MAX as u128);
        assert_eq!(p("::/0").broadcast(), u128::MAX);
        assert!("1.2.3.4/33".parse::<Prefix>().is_err());
        assert!("1.2.3.4/+1".parse::<Prefix>().is_err());
        assert!("nope".parse::<Prefix>().is_err());
    }

    #[test]
    fn summarize_range() {
        let r: Vec<String> = range_to_prefixes(
            u32::from(Ipv4Addr::new(1, 0, 0, 0)) as u128,
            u32::from(Ipv4Addr::new(1, 0, 2, 255)) as u128,
            32,
        )
        .iter()
        .map(|p| p.to_string())
        .collect();
        assert_eq!(r, ["1.0.0.0/23", "1.0.2.0/24"]);
        assert_eq!(range_to_prefixes(0, u32::MAX as u128, 32), vec![p("0.0.0.0/0")]);
        assert_eq!(range_to_prefixes(0, u128::MAX, 128), vec![p("::/0")]);
        assert_eq!(
            range_to_prefixes(u128::MAX, u128::MAX, 128),
            vec![p("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")]
        );
    }

    #[test]
    fn collapse() {
        let c = collapse_prefixes(&[p("10.0.1.0/24"), p("10.0.0.0/24"), p("10.0.0.0/25"), p("10.0.3.0/24")]);
        let s: Vec<String> = c.iter().map(|p| p.to_string()).collect();
        assert_eq!(s, ["10.0.0.0/23", "10.0.3.0/24"]);
    }
}

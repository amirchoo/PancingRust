//! Static CT API data tile parsing (https://c2sp.org/static-ct-api).
//! Hand-rolled TLS-style length-prefixed decoding; no crates.

use anyhow::{Result, bail};

pub const TILE_WIDTH: u64 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    X509,
    Precert,
}

/// One TileLeaf. `der` is the leaf certificate (x509) or the TBSCertificate (precert).
#[derive(Debug)]
pub struct Leaf<'a> {
    pub timestamp_ms: u64,
    pub entry_type: EntryType,
    pub der: &'a [u8],
}

/// Encode a tile index as a Static CT path: 1234067 -> "x001/x234/067", 5 -> "005".
pub fn tile_path(n: u64) -> String {
    let mut groups = Vec::new();
    let mut v = n;
    loop {
        groups.push(format!("{:03}", v % 1000));
        v /= 1000;
        if v == 0 {
            break;
        }
    }
    groups.reverse();
    let last = groups.len() - 1;
    groups
        .iter()
        .enumerate()
        .map(|(i, g)| if i < last { format!("x{g}") } else { g.clone() })
        .collect::<Vec<_>>()
        .join("/")
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len());
        let Some(end) = end else {
            bail!("truncated: need {n} bytes at offset {}", self.pos);
        };
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn uint(&mut self, n: usize) -> Result<u64> {
        Ok(self.take(n)?.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64))
    }
    fn vec(&mut self, len_bytes: usize) -> Result<&'a [u8]> {
        let len = self.uint(len_bytes)? as usize;
        self.take(len)
    }
}

/// Parse every TileLeaf in a (decompressed) data tile.
pub fn parse_tile(buf: &[u8]) -> Result<Vec<Leaf<'_>>> {
    let mut r = Reader { buf, pos: 0 };
    let mut out = Vec::with_capacity(TILE_WIDTH as usize);
    while r.pos < buf.len() {
        let start = r.pos;
        let timestamp_ms = r.uint(8)?;
        let (entry_type, der) = match r.uint(2)? {
            0 => (EntryType::X509, r.vec(3)?),
            1 => {
                r.take(32)?; // issuer_key_hash
                (EntryType::Precert, r.vec(3)?)
            }
            t => bail!("unknown entry_type {t} at offset {start}"),
        };
        r.vec(2)?; // CtExtensions
        if entry_type == EntryType::Precert {
            r.vec(3)?; // pre_certificate (names already in TBS)
        }
        let chain = r.vec(2)?; // issuer fingerprints, skipped
        if chain.len() % 32 != 0 {
            bail!("chain length {} not a multiple of 32 at offset {start}", chain.len());
        }
        out.push(Leaf { timestamp_ms, entry_type, der });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tile_path_encoding() {
        assert_eq!(tile_path(0), "000");
        assert_eq!(tile_path(5), "005");
        assert_eq!(tile_path(999), "999");
        assert_eq!(tile_path(1000), "x001/000");
        assert_eq!(tile_path(1234067), "x001/x234/067");
        assert_eq!(tile_path(5985108), "x005/x985/108");
    }

    #[test]
    fn parses_real_fixture() {
        let buf = include_bytes!("../tests/fixtures/sycamore2027h1_tile_5985108.bin");
        let leaves = parse_tile(buf).unwrap();
        assert_eq!(leaves.len(), 256);
        let x509 = leaves.iter().filter(|l| l.entry_type == EntryType::X509).count();
        assert_eq!(x509, 139);
        // every DER blob should start with an ASN.1 SEQUENCE tag
        assert!(leaves.iter().all(|l| l.der.first() == Some(&0x30)));
    }

    #[test]
    fn truncated_tile_errors() {
        let buf = include_bytes!("../tests/fixtures/sycamore2027h1_tile_5985108.bin");
        assert!(parse_tile(&buf[..buf.len() - 10]).is_err());
    }
}

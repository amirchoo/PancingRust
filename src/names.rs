//! DER -> domain names (SAN dNSNames + subject CN), lowercased and deduplicated.

use crate::leaf::{EntryType, Leaf};
use anyhow::{Result, anyhow};
use std::collections::BTreeSet;
use x509_parser::certificate::TbsCertificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Names from one leaf. x509 entries hold a full cert; precerts hold a bare TBSCertificate.
pub fn leaf_names(leaf: &Leaf) -> Result<Vec<String>> {
    match leaf.entry_type {
        EntryType::X509 => {
            let (_, cert) = X509Certificate::from_der(leaf.der).map_err(|e| anyhow!("cert: {e}"))?;
            Ok(tbs_names(&cert.tbs_certificate))
        }
        EntryType::Precert => {
            let (_, tbs) = TbsCertificate::from_der(leaf.der).map_err(|e| anyhow!("tbs: {e}"))?;
            Ok(tbs_names(&tbs))
        }
    }
}

fn tbs_names(tbs: &TbsCertificate) -> Vec<String> {
    let mut set = BTreeSet::new();
    // A malformed SAN extension shouldn't drop the CN, so ignore the error here.
    if let Ok(Some(san)) = tbs.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let GeneralName::DNSName(s) = gn {
                insert(&mut set, s);
            }
        }
    }
    for cn in tbs.subject.iter_common_name() {
        if let Ok(s) = cn.as_str() {
            insert(&mut set, s);
        }
    }
    set.into_iter().collect()
}

/// Keep only things that look like hostnames (CNs can be free text like "My Org CA").
fn insert(set: &mut BTreeSet<String>, raw: &str) {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = name.contains('.')
        && !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'*' | b'_'));
    if ok {
        set.insert(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leaf::parse_tile;

    #[test]
    fn extracts_names_from_every_leaf_in_fixture() {
        let buf = include_bytes!("../tests/fixtures/sycamore2027h1_tile_5985108.bin");
        let leaves = parse_tile(buf).unwrap();
        let mut empty = 0;
        for l in &leaves {
            let names = leaf_names(l).expect("every real leaf should parse");
            if names.is_empty() {
                empty += 1;
            }
            // CA URLs (crl/ocsp hosts) must not leak in like the regex spike did
            assert!(names.iter().all(|n| !n.ends_with(".lencr.org")), "{names:?}");
        }
        assert_eq!(empty, 0);
        let all: Vec<_> = leaves.iter().flat_map(|l| leaf_names(l).unwrap()).collect();
        assert!(all.contains(&"www.snuggleworks.com".to_string()));
        assert!(all.contains(&"*.frame.wiz2022.workers.dev".to_string()));
    }

    #[test]
    fn insert_normalises_and_filters() {
        let mut s = BTreeSet::new();
        insert(&mut s, "WWW.Example.COM.");
        insert(&mut s, "My Org CA");
        insert(&mut s, "localhost");
        assert_eq!(s.into_iter().collect::<Vec<_>>(), vec!["www.example.com"]);
    }
}

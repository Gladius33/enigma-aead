use std::collections::HashSet;

use crate::nonce::NonceGenerator;

#[test]
fn random_nonce_has_expected_length() {
    let nonce = NonceGenerator::random_nonce24();
    assert_eq!(nonce.as_slice().len(), 24);
}

#[test]
fn random_nonce_sample_has_no_duplicates() {
    let mut set: HashSet<[u8; 24]> = HashSet::new();
    for _ in 0..10_000 {
        let nonce = NonceGenerator::random_nonce24();
        let inserted = set.insert(nonce.0);
        assert!(inserted);
    }
    assert_eq!(set.len(), 10_000);
}

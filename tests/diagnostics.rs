//! The codes, their facts and their texts (feature `liaise`).

use honest_shamir::ShamirError;
use liaise::{ErrorRegistry, Liaise};

/// Every variant with its code, slug and evidence, written down here and not read from the crate.
#[allow(clippy::type_complexity)] // one row of the table: error, number, slug, facts
fn check<E: Liaise + ErrorRegistry + std::fmt::Display>(expected: &[(E, u16, &str, &[(&str, &str)])]) {
    let codes: Vec<u16> = expected.iter().map(|e| e.1).collect();
    assert_eq!(E::ALL_CODES, codes, "every code and no other");
    for (error, code, slug, evidence) in expected {
        let report = error.liaise_report();
        assert_eq!(report.code, format!("HSHM{code:04}"));
        assert_eq!((error.slug(), error.domain()), (*slug, "honest_shamir"));
        assert_eq!(error.message(), error.to_string(), "the feature changes no text");
        assert!(error.help().is_some());
        assert_eq!(error.evidence().len(), evidence.len());
        for (name, value) in *evidence {
            assert_eq!(report.evidence_value(name), Some(*value));
        }
    }
}

#[test]
fn every_shamir_error_has_its_code() {
    check(&[
        (ShamirError::InvalidThreshold { required: 6, total: 5 }, 1, "invalid-threshold", &[("required", "6"), ("total", "5")]),
        (ShamirError::EmptySecret, 2, "empty-secret", &[]),
        (ShamirError::EmptyShare, 3, "empty-share", &[]),
        (ShamirError::ZeroIndex, 4, "zero-index", &[]),
        (ShamirError::DuplicateIndex(7), 5, "duplicate-index", &[("index", "7")]),
        (ShamirError::TooFewShares { required: 3, provided: 2 }, 6, "too-few-shares", &[("required", "3"), ("provided", "2")]),
        (ShamirError::LengthMismatch { expected: 3, found: 2 }, 7, "length-mismatch", &[("expected", "3"), ("found", "2")]),
        (ShamirError::Randomness, 8, "randomness", &[]),
    ]);
}

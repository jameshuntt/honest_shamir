//! The contracts this crate keeps, declared: each line `contract_tests!` is one test per law.
use honest_shamir::{reconstruct, split_with, ShamirError, Share, Threshold};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use test_spec_contract::contract_tests;
use test_spec_contract::error_system::ErrorSystem;
use test_spec_contract::round_trip::RoundTrip;
use test_spec_contract::total_function::TotalFunction;

struct Errors;

impl ErrorSystem for Errors {
    type Error = ShamirError;
    const VARIANTS: Option<usize> = Some(8);

    fn samples() -> Vec<ShamirError> {
        vec![
            ShamirError::InvalidThreshold {
                required: 3,
                total: 2,
            },
            ShamirError::EmptySecret,
            ShamirError::EmptyShare,
            ShamirError::ZeroIndex,
            ShamirError::DuplicateIndex(4),
            ShamirError::TooFewShares {
                required: 3,
                provided: 2,
            },
            ShamirError::LengthMismatch {
                expected: 32,
                found: 31,
            },
            ShamirError::Randomness,
        ]
    }
    fn about() -> Vec<(ShamirError, Vec<&'static str>)> {
        vec![
            (
                ShamirError::InvalidThreshold {
                    required: 3,
                    total: 2,
                },
                vec!["3-of-2"],
            ),
            (ShamirError::DuplicateIndex(4), vec!["index 4"]),
            (
                ShamirError::TooFewShares {
                    required: 3,
                    provided: 2,
                },
                vec!["2 provided", "3 required"],
            ),
            (
                ShamirError::LengthMismatch {
                    expected: 32,
                    found: 31,
                },
                vec!["32", "31"],
            ),
        ]
    }
}

contract_tests!(error_system: errors = Errors);

/// Three shares, two of them needed, as bytes: each share its index and its bytes.
struct Shares;

impl RoundTrip for Shares {
    type Value = Vec<u8>;
    type Repr = Vec<u8>;

    fn values() -> Vec<Vec<u8>> {
        vec![vec![], vec![0], vec![0xff; 33], (0..=255).collect()]
    }
    fn encode(value: &Vec<u8>) -> Result<Vec<u8>, String> {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let threshold = Threshold::new(2, 3).map_err(|error| error.to_string())?;
        let shares = split_with(value, threshold, &mut rng).map_err(|error| error.to_string())?;
        // the last two: the reader takes the first of what it is given
        let two = &shares[1..];
        Ok(two
            .iter()
            .flat_map(|s| [&[s.index()][..], s.bytes()].concat())
            .collect())
    }
    fn decode(repr: &Vec<u8>) -> Result<Vec<u8>, String> {
        let shares = repr
            .chunks(repr.len().div_ceil(2).max(1))
            .map(|share| Share::new(share[0], share[1..].to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let threshold = Threshold::new(2, 3).map_err(|error| error.to_string())?;
        reconstruct(&shares, threshold).map_err(|error| error.to_string())
    }
    fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {
        a == b
    }
}

contract_tests!(round_trip_bytes: shares = Shares);

struct Policy;

impl TotalFunction for Policy {
    const ARGS: &'static [&'static str] = &["required", "total"];

    fn call(args: &[u64]) -> Result<String, String> {
        let threshold =
            Threshold::new(args[0] as u8, args[1] as u8).map_err(|error| error.to_string())?;
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let shares = split_with(b"x", threshold, &mut rng).map_err(|error| error.to_string())?;
        let back = reconstruct(&shares, threshold).map_err(|error| error.to_string())?;
        Ok(format!("{threshold} {} {}", shares.len(), back == b"x"))
    }
    fn model(args: &[u64]) -> Option<Result<String, ()>> {
        let (required, total) = (args[0] % 256, args[1] % 256);
        Some(if required < 2 || required > total {
            Err(())
        } else {
            Ok(format!("{required}-of-{total} {total} true"))
        })
    }
}

contract_tests!(total_function: policy = Policy);

//! Codes for [`liaise`] (feature `liaise`): `HSHM0001` and so on. A code keeps its number and its
//! meaning. The message is the text that `Display` gives with or without the feature.

use alloc::string::{String, ToString};
use alloc::{vec, vec::Vec};

use liaise::{ErrorRegistry, Liaise, LiaiseEvidence};

use crate::ShamirError;

impl ErrorRegistry for ShamirError {
    const PREFIX: &'static str = "HSHM";
    const ALL_CODES: &'static [u16] = &[1, 2, 3, 4, 5, 6, 7, 8];
}
// The check for a number used twice runs when this is compiled.
const _: () = <ShamirError as ErrorRegistry>::VALIDATE;

impl Liaise for ShamirError {
    fn code_id(&self) -> u16 {
        match self {
            Self::InvalidThreshold { .. } => 1,
            Self::EmptySecret => 2,
            Self::EmptyShare => 3,
            Self::ZeroIndex => 4,
            Self::DuplicateIndex(_) => 5,
            Self::TooFewShares { .. } => 6,
            Self::LengthMismatch { .. } => 7,
            Self::Randomness => 8,
        }
    }
    fn domain(&self) -> &'static str {
        "honest_shamir"
    }
    fn slug(&self) -> &'static str {
        match self {
            Self::InvalidThreshold { .. } => "invalid-threshold",
            Self::EmptySecret => "empty-secret",
            Self::EmptyShare => "empty-share",
            Self::ZeroIndex => "zero-index",
            Self::DuplicateIndex(_) => "duplicate-index",
            Self::TooFewShares { .. } => "too-few-shares",
            Self::LengthMismatch { .. } => "length-mismatch",
            Self::Randomness => "randomness",
        }
    }
    fn message(&self) -> String {
        self.to_string()
    }
    fn help(&self) -> Option<&'static str> {
        Some(match self {
            Self::InvalidThreshold { .. } => "require at least 2 shares and at most as many as are made",
            Self::EmptySecret => "split a secret of at least one byte",
            Self::EmptyShare => "check that the share arrived complete",
            Self::ZeroIndex => "use the index the share was made with, 1 to 255",
            Self::DuplicateIndex(_) => "give shares of different holders",
            Self::TooFewShares { .. } => "collect more shares; the threshold says how many are needed",
            Self::LengthMismatch { .. } => "use shares of one split; they all have the length of the secret",
            Self::Randomness => "try again when the generator works; no share was made or changed",
        })
    }
    fn evidence(&self) -> Vec<LiaiseEvidence> {
        match self {
            Self::InvalidThreshold { required, total } => vec![LiaiseEvidence::new("required", required.to_string()), LiaiseEvidence::new("total", total.to_string())],
            Self::DuplicateIndex(index) => vec![LiaiseEvidence::new("index", index.to_string())],
            Self::TooFewShares { required, provided } => vec![LiaiseEvidence::new("required", required.to_string()), LiaiseEvidence::new("provided", provided.to_string())],
            Self::LengthMismatch { expected, found } => vec![LiaiseEvidence::new("expected", expected.to_string()), LiaiseEvidence::new("found", found.to_string())],
            Self::EmptySecret | Self::EmptyShare | Self::ZeroIndex | Self::Randomness => Vec::new(),
        }
    }
}

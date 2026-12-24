//! What a failing generator and a wrong set of shares leave behind.

mod freed;

use freed::{freed_with_the_mark, MARK};
use honest_shamir::rand_core::{SeedableRng, TryCryptoRng, TryRngCore};
use honest_shamir::{reconstruct, refresh_with, split_with, ShamirError, Share, Threshold};
use rand_chacha::ChaCha20Rng;

fn t(k: u8, n: u8) -> Threshold {
    Threshold::new(k, n).unwrap()
}

/// Gives zeros for `left` calls and fails after them.
struct FailsAfter(usize);
impl TryRngCore for FailsAfter {
    type Error = core::fmt::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("the scheme asks for bytes")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("the scheme asks for bytes")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0 = self.0.checked_sub(1).ok_or(core::fmt::Error)?;
        dst.fill(self.0 as u8);
        Ok(())
    }
}
impl TryCryptoRng for FailsAfter {}

#[test]
fn a_generator_that_fails_halfway_leaves_every_share_as_it_was() {
    let secret = b"eight by";
    let before = split_with(secret, t(3, 5), &mut ChaCha20Rng::seed_from_u64(1)).unwrap();
    for calls in 0..secret.len() {
        let mut shares = before.clone();
        let refused = refresh_with(&mut shares, t(3, 5), &mut FailsAfter(calls));
        assert_eq!(refused, Err(ShamirError::Randomness));
        assert_eq!(shares, before, "failed after {calls} bytes");
        // An old copy and a share that went through the failed refresh still belong together.
        let mixed = [before[0].clone(), shares[1].clone(), shares[4].clone()];
        assert_eq!(reconstruct(&mixed, t(3, 5)).unwrap(), secret);
    }
}

#[test]
fn a_refresh_that_could_not_be_combined_afterwards_is_refused() {
    let shares = split_with(b"secret", t(3, 5), &mut ChaCha20Rng::seed_from_u64(2)).unwrap();
    for n in 0..=5 {
        let mut some = shares[..n].to_vec();
        let result = refresh_with(&mut some, t(3, 5), &mut ChaCha20Rng::seed_from_u64(3));
        if n < 3 {
            assert_eq!(result, Err(ShamirError::TooFewShares { required: 3, provided: n }));
            assert_eq!(some, shares[..n]);
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(reconstruct(&some[n - 3..], t(3, 5)).unwrap(), b"secret");
        }
    }
    let share = |index, bytes: &[u8]| Share::new(index, bytes.to_vec()).unwrap();
    let mut twice = [share(1, b"a"), share(2, b"b"), share(1, b"c")];
    let rng = &mut ChaCha20Rng::seed_from_u64(4);
    assert_eq!(refresh_with(&mut twice, t(2, 3), rng), Err(ShamirError::DuplicateIndex(1)));
    let mut uneven = [share(1, b"a"), share(2, b"bc")];
    let refused = refresh_with(&mut uneven, t(2, 3), rng);
    assert_eq!(refused, Err(ShamirError::LengthMismatch { expected: 1, found: 2 }));
}

#[test]
fn every_threshold_of_small_share_counts_and_the_limits_are_accepted_or_refused_as_written() {
    for k in 0..=255u8 {
        for n in 0..=255u8 {
            assert_eq!(Threshold::new(k, n).is_ok(), k >= 2 && k <= n, "{k}-of-{n}");
        }
    }
    let secret = [0x00, 0xff, 0x53];
    for n in 2..=7u8 {
        for k in 2..=n {
            let shares = split_with(&secret, t(k, n), &mut ChaCha20Rng::seed_from_u64(5)).unwrap();
            for set in 0u32..1 << n {
                let chosen: Vec<Share> =
                    (0..usize::from(n)).filter(|i| set >> i & 1 == 1).map(|i| shares[i].clone()).collect();
                let rebuilt = reconstruct(&chosen, t(k, n));
                if chosen.len() < usize::from(k) {
                    let refused = ShamirError::TooFewShares { required: k, provided: chosen.len() };
                    assert_eq!(rebuilt, Err(refused));
                } else {
                    assert_eq!(rebuilt.unwrap(), secret, "{k}-of-{n}, set {set:b}");
                }
            }
        }
    }
    for (k, n) in [(2, 255), (254, 255), (255, 255)] {
        let mut shares = split_with(&secret, t(k, n), &mut ChaCha20Rng::seed_from_u64(6)).unwrap();
        assert_eq!(shares.last().unwrap().index(), 255);
        refresh_with(&mut shares, t(k, n), &mut ChaCha20Rng::seed_from_u64(7)).unwrap();
        shares.reverse();
        assert_eq!(reconstruct(&shares, t(k, n)).unwrap(), secret);
    }
}

#[test]
fn shares_of_two_splits_and_a_lower_threshold_rebuild_something_else_as_the_readme_says() {
    let one = split_with(b"secret", t(3, 5), &mut ChaCha20Rng::seed_from_u64(8)).unwrap();
    let two = split_with(b"secret", t(3, 5), &mut ChaCha20Rng::seed_from_u64(9)).unwrap();
    let mixed = [one[0].clone(), one[1].clone(), two[2].clone()];
    assert_ne!(reconstruct(&mixed, t(3, 5)).unwrap(), b"secret");
    assert_ne!(reconstruct(&one, t(2, 5)).unwrap(), b"secret");
}

#[test]
fn nothing_of_the_shares_or_the_secret_is_left_in_freed_memory() {
    let secret: Vec<u8> = MARK.iter().chain(&[1, 2, 3, 4]).copied().collect();
    // Random bytes of zero make every share equal to the secret, so each copy can be found.
    let given_up = freed_with_the_mark(|| {
        struct Zeros(usize);
        impl TryRngCore for Zeros {
            type Error = core::fmt::Error;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(0)
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(0)
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                self.0 = self.0.checked_sub(1).ok_or(core::fmt::Error)?;
                dst.fill(0);
                Ok(())
            }
        }
        impl TryCryptoRng for Zeros {}
        assert_eq!(split_with(&secret, t(2, 3), &mut Zeros(10)), Err(ShamirError::Randomness));
        let mut shares = split_with(&secret, t(2, 3), &mut Zeros(12)).unwrap();
        assert_eq!(shares[2].bytes(), secret);
        assert_eq!(refresh_with(&mut shares, t(2, 3), &mut Zeros(10)), Err(ShamirError::Randomness));
        refresh_with(&mut shares, t(2, 3), &mut Zeros(12)).unwrap();
        drop(shares.pop().unwrap().clone());
        // A share that is refused is zeroized as well.
        assert_eq!(Share::new(0, secret.clone()), Err(ShamirError::ZeroIndex));
    });
    assert_eq!(given_up, 0);
}

#[test]
fn shares_that_differ_twice_in_the_same_way_are_not_equal() {
    let share = |bytes: &[u8]| Share::new(1, bytes.to_vec()).unwrap();
    // The two differences are equal, so they would cancel if they were added up.
    assert_ne!(share(&[0, 0]), share(&[1, 1]));
    assert_ne!(share(&[5, 9, 5]), share(&[6, 9, 6]));
    assert_eq!(share(&[5, 9, 5]), share(&[5, 9, 5]));
}

#[test]
fn a_share_is_empty_only_after_it_was_zeroized() {
    use zeroize::Zeroize;
    let mut share = Share::new(3, vec![7; 4]).unwrap();
    assert!(!share.is_empty());
    share.zeroize();
    assert!(share.is_empty() && share.bytes().is_empty());
    assert_eq!(share.index(), 3);
}

#[cfg(feature = "os-rng")]
#[test]
fn a_refresh_from_the_operating_system_changes_every_share() {
    let mut shares = honest_shamir::split(&[0; 32], t(2, 3)).unwrap();
    let before = shares.clone();
    honest_shamir::refresh(&mut shares, t(2, 3)).unwrap();
    assert!(shares.iter().zip(&before).all(|(a, b)| a != b));
}

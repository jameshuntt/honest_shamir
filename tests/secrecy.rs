//! "Any k of them rebuild it and any k - 1 say nothing about it", counted over every coefficient.
//!
//! With a generator that hands out each possible coefficient once, what fewer than k shares show is the
//! same for every secret. The sample of `shamir.rs` looks at random shares; this counts.

use honest_shamir::rand_core::{CryptoRng, RngCore};
use honest_shamir::{reconstruct, split_with, Share, Threshold};

/// Hands out the bytes it was given, then zeros.
struct Fixed(Vec<u8>, usize);

impl RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for d in dst {
            *d = self.0.get(self.1).copied().unwrap_or(0);
            self.1 += 1;
        }
    }
}
impl CryptoRng for Fixed {}

/// k = 2: for every secret byte and every share, the 256 coefficients give the 256 share values, each once. So one
/// share alone has the same distribution whatever the secret is.
#[test]
fn one_share_of_two_takes_every_value_once_for_every_secret() {
    let t = Threshold::new(2, 5).unwrap();
    for secret in 0..=255u8 {
        let mut seen = [[0u16; 256]; 5];
        for coefficient in 0..=255u8 {
            let shares = split_with(&[secret], t, &mut Fixed(vec![coefficient], 0)).unwrap();
            for (i, s) in shares.iter().enumerate() {
                seen[i][usize::from(s.bytes()[0])] += 1;
            }
            // and any two rebuild it
            assert_eq!(reconstruct(&[shares[4].clone(), shares[1].clone()], t).unwrap(), [secret]);
        }
        for (i, counts) in seen.iter().enumerate() {
            assert!(counts.iter().all(|c| *c == 1), "secret {secret:#04x}, share {}: some value comes up {} times", i + 1, counts.iter().max().unwrap());
        }
    }
}

/// k = 3: for a secret byte, the 65,536 pairs of coefficients give, for every two shares, the 65,536 pairs of
/// values, each once. Four secrets (0, 1, 0x53, 0xff), three pairs of shares each (the first two, the last two, the
/// first and the last of five).
#[test]
fn two_shares_of_three_take_every_pair_once_for_every_secret() {
    let t = Threshold::new(3, 5).unwrap();
    for secret in [0x00u8, 0x01, 0x53, 0xff] {
        let pairs = [(0usize, 1usize), (3, 4), (0, 4)];
        let mut seen = vec![vec![0u8; 65_536]; pairs.len()];
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let shares = split_with(&[secret], t, &mut Fixed(vec![a, b], 0)).unwrap();
                for (p, (i, j)) in pairs.iter().enumerate() {
                    let at = usize::from(shares[*i].bytes()[0]) << 8 | usize::from(shares[*j].bytes()[0]);
                    seen[p][at] += 1;
                }
                if a == b {
                    // any three rebuild it, in any order
                    assert_eq!(reconstruct(&[shares[2].clone(), shares[4].clone(), shares[0].clone()], t).unwrap(), [secret]);
                }
            }
        }
        for (p, counts) in seen.iter().enumerate() {
            assert!(counts.iter().all(|c| *c == 1), "secret {secret:#04x}, shares {:?}: some pair of values does not come up exactly once", pairs[p]);
        }
    }
}

/// Every byte of a longer secret has its own coefficients: the generator is asked for (k − 1) bytes per byte of the
/// secret, in order, and two equal bytes of the secret do not give equal bytes of a share.
#[test]
fn every_byte_of_the_secret_gets_coefficients_of_its_own() {
    let t = Threshold::new(3, 4).unwrap();
    let secret = [0x41u8; 6];
    let stream: Vec<u8> = (1..=12).collect();
    let shares = split_with(&secret, t, &mut Fixed(stream.clone(), 0)).unwrap();
    for (position, pair) in stream.chunks(2).enumerate() {
        let alone = split_with(&[0x41], t, &mut Fixed(pair.to_vec(), 0)).unwrap();
        for (whole, one) in shares.iter().zip(&alone) {
            assert_eq!(whole.bytes()[position], one.bytes()[0], "byte {position} of share {}", whole.index());
        }
    }
    let first: &Share = &shares[0];
    assert!(first.bytes().windows(2).any(|w| w[0] != w[1]), "equal bytes of the secret gave equal bytes of the share");
}

/// The limits: 255 shares, a threshold of 255, every share used.
#[test]
fn two_hundred_and_fifty_five_of_two_hundred_and_fifty_five() {
    let t = Threshold::new(255, 255).unwrap();
    let stream: Vec<u8> = (0..254 * 3).map(|i| (i * 7 + 3) as u8).collect();
    let secret = [0x00u8, 0xff, 0x80];
    let shares = split_with(&secret, t, &mut Fixed(stream, 0)).unwrap();
    assert_eq!(shares.len(), 255);
    let indexes: std::collections::BTreeSet<u8> = shares.iter().map(Share::index).collect();
    assert_eq!(indexes.len(), 255);
    assert!(!indexes.contains(&0));
    let mut reversed = shares.clone();
    reversed.reverse();
    assert_eq!(reconstruct(&reversed, t).unwrap(), secret);
    // one share fewer is refused, never a wrong secret
    assert!(reconstruct(&shares[..254], t).is_err());
}

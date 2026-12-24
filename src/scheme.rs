use alloc::vec;
use alloc::vec::Vec;

use honest::poly::{lagrange_at_zero, PolyError};
use honest::{evaluate, Gf256};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use crate::{ShamirError, Share, Threshold};

/// Split `secret` into `threshold.total()` shares using `rng` for the
/// polynomial coefficients.
///
/// Every byte gets its own polynomial: the byte as the constant term,
/// `required − 1` random coefficients above it. The coefficients live in a
/// zeroizing buffer and are scrubbed when the split finishes. A generator
/// that fails to produce bytes aborts the split with
/// [`ShamirError::Randomness`]; no partial shares are returned, and the ones
/// that were begun are zeroized.
///
/// Standard: none; `docs/STANDARDS.md`, S4.
///
/// Test: `standards.rs::s4_known_answers`, `standards.rs::a_second_implementation_agrees`.
pub fn split_with<R: TryCryptoRng + ?Sized>(
    secret: &[u8],
    threshold: Threshold,
    rng: &mut R,
) -> Result<Vec<Share>, ShamirError> {
    // S4 step 1
    if secret.is_empty() {
        return Err(ShamirError::EmptySecret);
    }
    let required = usize::from(threshold.required());
    let total = usize::from(threshold.total());

    // Shares from the start, not plain buffers: a `Share` is zeroized when the split is given up.
    let mut shares: Vec<Share> = (0..total).map(|i| Share::from_parts(x_of(i).0, vec![0u8; secret.len()])).collect();
    let mut coeffs: Zeroizing<Vec<Gf256>> = Zeroizing::new(vec![Gf256::ZERO; required]);
    let mut random: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; required - 1]);

    // S4 step 2: for p = 0 to L − 1
    for (position, &byte) in secret.iter().enumerate() {
        // 2.1: k − 1 random bytes in one call
        rng.try_fill_bytes(&mut random).map_err(|_| ShamirError::Randomness)?;
        // 2.2: f_p, with the byte of the secret as its constant term
        coeffs[0] = Gf256(byte);
        for (coefficient, &r) in coeffs[1..].iter_mut().zip(random.iter()) {
            *coefficient = Gf256(r);
        }
        // 2.3: byte p of share i is f_p(i)
        for share in shares.iter_mut() {
            let x = Gf256(share.index());
            share.bytes_mut()[position] = evaluate(&coeffs, x).0;
        }
    }

    Ok(shares)
}

/// [`split_with`] using the operating system's generator.
///
/// Standard: none; `docs/STANDARDS.md`, S4.
///
/// Test: `shamir.rs::the_os_generator_round_trips`.
#[cfg(feature = "os-rng")]
pub fn split(secret: &[u8], threshold: Threshold) -> Result<Vec<Share>, ShamirError> {
    split_with(secret, threshold, &mut rand_core::OsRng)
}

/// Rebuild the secret from the first `threshold.required()` of `shares`.
///
/// Those shares must carry distinct non-zero indexes and equal lengths.
/// Extra shares beyond the threshold are ignored. Nothing checks that the
/// shares are genuine: a wrong or tampered share produces a wrong secret,
/// so verify the result (a digest kept beside the shares, an AEAD tag on
/// what the secret unlocks) before trusting it.
///
/// Standard: none; `docs/STANDARDS.md`, S5.
///
/// Test: `standards.rs::s5_the_checks_in_their_order`,
/// `standards.rs::a_second_implementation_agrees`.
pub fn reconstruct(shares: &[Share], threshold: Threshold) -> Result<Vec<u8>, ShamirError> {
    // S5 step 1: at least k shares, of which the first k are used
    check_count(shares, threshold)?;
    let required = usize::from(threshold.required());
    let selected = &shares[..required];
    validate_set(selected)?; // step 2

    // Step 3: b_i = Π x_j • (x_i ⊕ x_j)⁻¹ over j ≠ i
    let xs: Vec<Gf256> = selected.iter().map(|s| Gf256(s.index())).collect();
    let mut basis = vec![Gf256::ZERO; required];
    lagrange_at_zero(&xs, &mut basis).map_err(basis_error)?;

    // Step 4: s_p = b_1•y_(1,p) ⊕ .. ⊕ b_k•y_(k,p)
    let len = selected[0].len();
    let mut secret = vec![0u8; len];
    for (position, out) in secret.iter_mut().enumerate() {
        let acc = selected
            .iter()
            .zip(&basis)
            .fold(Gf256::ZERO, |acc, (share, &b)| acc.add(b.mul(Gf256(share.bytes()[position]))));
        *out = acc.0;
    }
    Ok(secret)
}

/// Re-randomize `shares` in place so that they still rebuild the same
/// secret but no longer combine with the shares they replace.
///
/// A random polynomial with a zero constant term is added to every byte's
/// polynomial, which leaves the secret alone and changes every share. All
/// shares that are meant to keep working must be refreshed together: any
/// share left out stops combining with the refreshed ones. `threshold` is
/// the policy the shares were split with; a higher or lower `required` is not
/// noticed, and shares refreshed with a higher one need that many to rebuild
/// the secret.
///
/// Fewer shares than `threshold.required()` are refused with
/// [`ShamirError::TooFewShares`]: they would combine with no other share
/// afterwards, and the secret could not be rebuilt from them. After any error,
/// also of the generator, the shares are as they were.
///
/// Standard: none; `docs/STANDARDS.md`, S6.
///
/// Test: `standards.rs::a_second_implementation_agrees`,
/// `failures.rs::a_generator_that_fails_halfway_leaves_every_share_as_it_was`.
pub fn refresh_with<R: TryCryptoRng + ?Sized>(
    shares: &mut [Share],
    threshold: Threshold,
    rng: &mut R,
) -> Result<(), ShamirError> {
    // S6 step 1
    check_count(shares, threshold)?;
    validate_set(shares)?;
    let required = usize::from(threshold.required());
    let len = shares[0].len();
    // Worked on beside the shares and put in their place at the end, so that a generator that
    // fails halfway leaves the shares alone. Whichever copy is given up is zeroized.
    let mut fresh: Vec<Share> = shares.to_vec();

    let mut coeffs: Zeroizing<Vec<Gf256>> = Zeroizing::new(vec![Gf256::ZERO; required]);
    let mut random: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; required - 1]);

    // S6 step 2: for p = 0 to L − 1
    for position in 0..len {
        // 2.1: k − 1 random bytes in one call
        rng.try_fill_bytes(&mut random).map_err(|_| ShamirError::Randomness)?;
        for (coefficient, &r) in coeffs[1..].iter_mut().zip(random.iter()) {
            *coefficient = Gf256(r);
        }
        // 2.2 and 2.3: d_p has no constant term (coeffs[0] stays 0), and share i becomes itself ⊕ d_p(i)
        for share in fresh.iter_mut() {
            let x = Gf256(share.index());
            let delta = evaluate(&coeffs, x);
            let byte = &mut share.bytes_mut()[position];
            *byte = Gf256(*byte).add(delta).0;
        }
    }
    shares.swap_with_slice(&mut fresh);
    Ok(())
}

/// [`refresh_with`] using the operating system's generator.
///
/// Standard: none; `docs/STANDARDS.md`, S6.
///
/// Test: `failures.rs::a_refresh_from_the_operating_system_changes_every_share`.
#[cfg(feature = "os-rng")]
pub fn refresh(shares: &mut [Share], threshold: Threshold) -> Result<(), ShamirError> {
    refresh_with(shares, threshold, &mut rand_core::OsRng)
}

fn x_of(share_position: usize) -> Gf256 {
    // share positions are 0-based, x coordinates start at 1
    Gf256((share_position + 1) as u8)
}

fn check_count(shares: &[Share], threshold: Threshold) -> Result<(), ShamirError> {
    let required = threshold.required();
    if shares.len() < usize::from(required) {
        return Err(ShamirError::TooFewShares { required, provided: shares.len() });
    }
    Ok(())
}

/// S5 step 2. `shares` is not empty: `check_count` comes first, and a threshold is at least 2.
fn validate_set(shares: &[Share]) -> Result<(), ShamirError> {
    let expected = shares[0].len();
    if expected == 0 {
        return Err(ShamirError::EmptyShare);
    }
    let mut seen = [false; 256];
    for share in shares {
        let x = share.index();
        if x == 0 {
            return Err(ShamirError::ZeroIndex);
        }
        if seen[usize::from(x)] {
            return Err(ShamirError::DuplicateIndex(x));
        }
        seen[usize::from(x)] = true;
        if share.len() != expected {
            return Err(ShamirError::LengthMismatch { expected, found: share.len() });
        }
    }
    Ok(())
}

// `validate_set` runs first, so these cannot happen; map them anyway rather than panic.
fn basis_error(e: PolyError) -> ShamirError {
    match e {
        PolyError::Empty => ShamirError::TooFewShares { required: 2, provided: 0 },
        PolyError::DuplicatePoint => ShamirError::DuplicateIndex(0),
        PolyError::LengthMismatch => ShamirError::LengthMismatch { expected: 0, found: 0 },
    }
}

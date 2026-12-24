//! The specification in `docs/STANDARDS.md`, section by section, and a second implementation
//! written from that text. It shares no code with the package: its products are long divisions
//! of polynomials, and it rebuilds by solving the linear equations and not by a formula.

use honest_shamir::{reconstruct, refresh_with, split_with, Share, ShamirError, Threshold};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};

/// Gives the bytes it was made with, in their order, and notes how many were asked for at once.
struct Script {
    bytes: Vec<u8>,
    calls: Vec<usize>,
}

impl Script {
    fn new(bytes: &[u8]) -> Self {
        Self { bytes: bytes.to_vec(), calls: Vec::new() }
    }
}

impl RngCore for Script {
    fn next_u32(&mut self) -> u32 {
        unreachable!("the scheme draws bytes")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("the scheme draws bytes")
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.calls.push(dst.len());
        let rest = self.bytes.split_off(dst.len());
        dst.copy_from_slice(&self.bytes);
        self.bytes = rest;
    }
}
impl CryptoRng for Script {}

fn policy(k: u8, n: u8) -> Threshold {
    Threshold::new(k, n).unwrap()
}

#[test]
fn s2_and_s3_the_policy_and_the_share() {
    let t = policy(3, 7);
    assert_eq!((t.required(), t.total()), (3, 7));
    assert_eq!(Threshold::new(2, 255).unwrap().total(), 255);
    for (k, n) in [(0, 0), (0, 5), (1, 5), (6, 5), (255, 254)] {
        assert_eq!(Threshold::new(k, n), Err(ShamirError::InvalidThreshold { required: k, total: n }));
    }
    for index in [1, 2, 255] {
        let share = Share::new(index, vec![7, 0, 9]).unwrap();
        assert_eq!((share.index(), share.bytes(), share.len(), share.is_empty()), (index, &[7, 0, 9][..], 3, false));
        assert_eq!(share.into_bytes(), [7, 0, 9]);
    }
    assert_eq!(Share::new(0, vec![7]), Err(ShamirError::ZeroIndex));
    assert_eq!(Share::new(1, vec![]), Err(ShamirError::EmptyShare));
}

#[test]
fn s4_known_answers() {
    let bytes = |shares: &[Share]| -> Vec<Vec<u8>> { shares.iter().map(|s| s.bytes().to_vec()).collect() };

    // f(x) = 53 + 02 x + 02 x^2, as in vectors.rs
    let shares = split_with(&[0x53], policy(3, 3), &mut Script::new(&[2, 2])).unwrap();
    assert_eq!(bytes(&shares), [[0x53], [0x5f], [0x5f]]);

    // f_0(x) = 2a + 05 x + 01 x^2 and f_1(x) = 00 + 80 x + 03 x^2. By hand at x = 2:
    // 2a + 0a + 04 = 24, and 1b + 03*04 = 1b + 0c = 17, because 80*02 = 1b.
    let mut script = Script::new(&[0x05, 0x01, 0x80, 0x03]);
    let shares = split_with(&[0x2a, 0x00], policy(3, 5), &mut script).unwrap();
    assert_eq!(bytes(&shares), [[0x2e, 0x83], [0x24, 0x17], [0x20, 0x94], [0x2e, 0x06], [0x2a, 0x85]]);
    assert_eq!(shares.iter().map(Share::index).collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
    assert_eq!(script.calls, [2, 2], "step 2.1: k - 1 bytes in one call for each byte of the secret");
    assert_eq!(reconstruct(&shares[2..], policy(3, 5)).unwrap(), [0x2a, 0x00]);

    // step 1
    assert_eq!(split_with(&[], policy(2, 2), &mut Script::new(&[])).unwrap_err(), ShamirError::EmptySecret);
}

#[test]
fn s5_the_checks_in_their_order() {
    let share = |index, len| Share::new(index, vec![1; len]).unwrap();
    let t = policy(3, 5);
    let refused = |shares: &[Share]| reconstruct(shares, t).unwrap_err();
    // step 1 comes before every other fault
    assert_eq!(refused(&[]), ShamirError::TooFewShares { required: 3, provided: 0 });
    assert_eq!(refused(&[share(1, 1), share(1, 2)]), ShamirError::TooFewShares { required: 3, provided: 2 });
    // step 2: the first share with a fault decides, and of one share the index before the length
    assert_eq!(refused(&[share(1, 1), share(1, 2), share(2, 3)]), ShamirError::DuplicateIndex(1));
    assert_eq!(refused(&[share(1, 1), share(2, 2), share(1, 1)]), ShamirError::LengthMismatch { expected: 1, found: 2 });
    // a share that is not among the first k is not looked at
    let mut shares = split_with(b"ok", t, &mut ChaCha20Rng::seed_from_u64(1)).unwrap();
    shares.truncate(3);
    shares.push(share(1, 9));
    assert_eq!(reconstruct(&shares, t).unwrap(), b"ok");
    // S6 step 1 looks at all of them
    let before = shares.clone();
    let refused = refresh_with(&mut shares, t, &mut ChaCha20Rng::seed_from_u64(1)).unwrap_err();
    assert_eq!(refused, ShamirError::DuplicateIndex(1));
    assert!(shares == before);
}

/// S1: the product of FIPS 197, as a product of polynomials and the remainder by 0x11b.
fn times(a: u8, b: u8) -> u8 {
    let mut product: u16 = (0..8).filter(|i| b >> i & 1 == 1).fold(0, |sum, i| sum ^ u16::from(a) << i);
    for i in (8..15).rev() {
        if product >> i & 1 == 1 {
            product ^= 0x11b << (i - 8);
        }
    }
    product as u8
}

/// S4 step 2.2: the terms one after the other.
fn value(constant: u8, random: &[u8], x: u8) -> u8 {
    let mut power = 1;
    let mut sum = constant;
    for &r in random {
        power = times(power, x);
        sum ^= times(r, power);
    }
    sum
}

/// The polynomial of degree below k through k points, by elimination in the matrix of the powers
/// of the x coordinates. Returns its constant term.
fn solve(points: &[(u8, u8)]) -> u8 {
    let k = points.len();
    let mut rows: Vec<Vec<u8>> = points
        .iter()
        .map(|&(x, y)| {
            let mut row = vec![1u8];
            for i in 1..k {
                row.push(times(row[i - 1], x));
            }
            row.push(y);
            row
        })
        .collect();
    for column in 0..k {
        let pivot = (column..k).find(|&r| rows[r][column] != 0).expect("the x coordinates differ");
        rows.swap(column, pivot);
        let inverse = (1..=255u8).find(|&i| times(i, rows[column][column]) == 1).unwrap();
        for cell in rows[column].iter_mut() {
            *cell = times(*cell, inverse);
        }
        let leading = rows[column].clone();
        for (r, row) in rows.iter_mut().enumerate() {
            let factor = row[column];
            if r != column {
                for (cell, &above) in row.iter_mut().zip(&leading) {
                    *cell ^= times(factor, above);
                }
            }
        }
    }
    rows[0][k]
}

#[test]
fn a_second_implementation_agrees() {
    for (seed, (k, n, len)) in [(2, 2, 1), (2, 3, 32), (3, 5, 16), (5, 9, 7), (16, 40, 3), (2, 255, 2), (24, 24, 2)].into_iter().enumerate() {
        let t = policy(k, n);
        let mut stream = ChaCha20Rng::seed_from_u64(seed as u64);
        let mut draw = |count: usize| {
            let mut bytes = vec![0; count];
            stream.fill_bytes(&mut bytes);
            bytes
        };
        let secret = draw(len);
        let coefficients = usize::from(k) - 1;
        let random = draw(coefficients * len);

        // S4
        let mut shares = split_with(&secret, t, &mut Script::new(&random)).unwrap();
        assert_eq!(shares.len(), usize::from(n));
        for (share, i) in shares.iter().zip(1..=255) {
            let expected: Vec<u8> = secret.iter().zip(random.chunks(coefficients)).map(|(&s, r)| value(s, r, i)).collect();
            assert_eq!((share.index(), share.bytes()), (i, &expected[..]), "{t}, share {i}");
        }

        // S5, from the last k shares, the last one first
        let some: Vec<Share> = shares.iter().rev().take(usize::from(k)).cloned().collect();
        let solved = |some: &[Share]| -> Vec<u8> {
            (0..len).map(|p| solve(&some.iter().map(|s| (s.index(), s.bytes()[p])).collect::<Vec<_>>())).collect()
        };
        assert_eq!(solved(&some), secret, "{t}");
        assert_eq!(reconstruct(&some, t).unwrap(), secret, "{t}");

        // S6
        let before = shares.clone();
        let random = draw(coefficients * len);
        refresh_with(&mut shares, t, &mut Script::new(&random)).unwrap();
        for (new, old) in shares.iter().zip(&before) {
            let expected: Vec<u8> = old.bytes().iter().zip(random.chunks(coefficients)).map(|(&b, r)| b ^ value(0, r, old.index())).collect();
            assert_eq!((new.index(), new.bytes()), (old.index(), &expected[..]), "{t}, refreshed");
        }

        // Shares that are not of one split: the wrong result is the same wrong result.
        let mut mixed = some;
        mixed[0] = shares.last().unwrap().clone();
        assert_eq!(reconstruct(&mixed, t).unwrap(), solved(&mixed), "{t}, mixed");
    }
}

# honest_shamir

Shamir secret sharing over GF(2^8), on the [`honest`](https://crates.io/crates/honest)
field. Plain bytes in, plain bytes out.

A secret of any length is split into `n` shares so that any `k` of them
rebuild it and any `k − 1` reveal nothing. Each byte of the secret is the
constant term of its own random polynomial of degree `k − 1`; share `i`
holds every polynomial evaluated at `x = i`. Shares are the length of the
secret and `n` is at most 255.

```rust
use honest_shamir::{split, reconstruct, refresh, Threshold};

let threshold = Threshold::new(3, 5).unwrap();
let mut shares = split(b"the key to the archive", threshold).unwrap();

// any three shares rebuild the secret; order does not matter
let some = [shares[4].clone(), shares[0].clone(), shares[2].clone()];
assert_eq!(reconstruct(&some, threshold).unwrap(), b"the key to the archive");

// fewer than three is refused
assert!(reconstruct(&shares[..2], threshold).is_err());

// re-randomize: same secret, new shares, the old ones no longer combine with them
refresh(&mut shares, threshold).unwrap();
assert_eq!(reconstruct(&shares[1..4], threshold).unwrap(), b"the key to the archive");
```

`split` and `refresh` use the operating system's generator (feature
`os-rng`, on by default). `split_with` and `refresh_with` take any
`rand_core::TryCryptoRng`, for hosts that bring their own randomness or
for reproducible fixtures.

## What is checked, and what is not

- A `Threshold` needs `2 <= k <= n`. A 1-of-`n` split would hand the secret
  itself to every holder, so it is refused.
- Share sets are checked for distinct, non-zero indexes and equal lengths.
- `refresh` needs at least `k` shares, because fewer could never be combined
  again. When it is refused, or the generator fails, the shares are unchanged.
- Shares are **not** authenticated. A wrong or tampered share rebuilds a
  wrong secret without complaint. Keep a digest beside the shares, or let
  the AEAD tag on whatever the secret unlocks be the check.
- The bytes of a `Share` are zeroized on drop and never printed by `Debug`;
  the coefficient buffers used during a split are zeroized too. The secret
  you pass in and the `Vec<u8>` you get back are yours to scrub. The
  `classified_shamir` crate does that part with `classified` containers.

The arithmetic does not branch on secret values: `honest::Gf256` multiplies
by masks and shifts, and the Lagrange basis depends only on the share
indexes, which are public.

Refusals are `ShamirError`s that name the numbers:

```rust
use honest_shamir::{reconstruct, split, ShamirError, Threshold};

let threshold = Threshold::new(3, 5).unwrap();
let shares = split(b"the key to the archive", threshold).unwrap();

let refused = reconstruct(&shares[..2], threshold).unwrap_err();
assert_eq!(refused, ShamirError::TooFewShares { required: 3, provided: 2 });
assert_eq!(refused.to_string(), "too few shares: 2 provided, 3 required");

let twice = [shares[0].clone(), shares[0].clone(), shares[1].clone()];
assert_eq!(reconstruct(&twice, threshold).unwrap_err().to_string(), "two shares carry index 1");
```

Two mistakes are **not** noticed and rebuild a wrong secret: shares of two
different splits in one set, and a threshold lower than the one of the split.

With the feature `liaise` (off by default, needs Rust 1.85) `ShamirError` implements
[`liaise::Liaise`](https://crates.io/crates/liaise): a stable code such as
`HSHM0001`, the facts as separate values, and a help text.

## Specification

No RFC or NIST publication specifies Shamir's scheme for byte strings.
[docs/STANDARDS.md](docs/STANDARDS.md) specifies this one exactly: the field
(FIPS 197, section 4), what a share is, the order of the random bytes, the order
of the checks, and known answers. A test holds a second implementation, written
from that text, against the package. Packages that use another polynomial for
the field make shares that do not combine with these, and nothing notices it.

## API

| item | does |
|---|---|
| `Threshold::new(k, n)` | the policy; `required()` and `total()` read it back |
| `split(secret, t)` / `split_with(secret, t, rng)` | `n` shares |
| `reconstruct(shares, t)` | the secret from the first `k` shares |
| `refresh(shares, t)` / `refresh_with(shares, t, rng)` | new shares for the same secret |
| `Share::new(index, bytes)` | a share received from elsewhere; `index()`, `bytes()`, `into_bytes()` |

`no_std` with `alloc` when the `std` feature is off.

## Releasing

Bump `version` in Cargo.toml, add a dated `## <version> (YYYY-MM-DD)` entry to CHANGELOG.md, and push to
`main`. CI (.github/workflows/ci.yml) runs the tests and clippy, then publishes that version to crates.io.

## License

MIT OR Apache-2.0.

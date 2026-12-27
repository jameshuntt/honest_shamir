<!-- readme 1: written by `crate-package-standard readme generate --write`; change what it is made from, not this file -->
# honest_shamir

Shamir secret sharing over GF(2^8).

| | |
| --- | --- |
| Kind | library |
| Version | 0.1.2 |
| Minimum Rust | 1.70 |
| `no_std` | yes, needs `alloc` |
| Unsafe code | forbidden: `#![forbid(unsafe_code)]` |
| Dependencies | `honest`, `rand_core`, `zeroize` |
| Categories | cryptography, no-std |
| Documentation | <https://docs.rs/honest_shamir> |

## Use

```toml
[dependencies]
honest_shamir = "0.1.2"
```

## Example

`examples/threshold.rs`:

```rust
//! A secret split 3-of-5: three shares give it back, two are refused.
//!
//! `cargo run --example threshold`

use honest_shamir::{reconstruct, split, ShamirError, Threshold};

fn main() -> Result<(), ShamirError> {
    let threshold = Threshold::new(3, 5)?;
    let shares = split(b"the key to the archive", threshold)?;
    println!(
        "{} shares of {} bytes",
        shares.len(),
        shares[0].bytes().len()
    );

    // Any three, in any order.
    let some = [shares[4].clone(), shares[0].clone(), shares[2].clone()];
    let secret = reconstruct(&some, threshold)?;
    println!("rebuilt: {}", String::from_utf8_lossy(&secret));

    if let Err(refused) = reconstruct(&shares[..2], threshold) {
        println!("refused: {refused}");
    }
    if let Err(refused) = Threshold::new(1, 5) {
        println!("refused: {refused}");
    }
    Ok(())
}
```

`cargo run --example threshold` prints:

```text
5 shares of 22 bytes
rebuilt: the key to the archive
refused: too few shares: 2 provided, 3 required
refused: invalid threshold 1-of-5: need 2 <= required <= total
```

## Features

| Feature | Turns on |
| --- | --- |
| `liaise` | the dependency `liaise` |
| `os-rng` (default) | `rand_core/os_rng` |
| `std` (default) |  |

## Public items

| Kind | Names |
| --- | --- |
| Structs | `Share`, `Threshold` |
| Enums | `ShamirError` |
| Functions | `reconstruct`, `refresh` (feature `os-rng`), `refresh_with`, `split` (feature `os-rng`), `split_with` |
| From other crates | `rand_core` |

## Errors

| Type | Variants |
| --- | --- |
| `ShamirError` | `InvalidThreshold`, `EmptySecret`, `EmptyShare`, `ZeroIndex`, `DuplicateIndex`, `TooFewShares`, `LengthMismatch`, `Randomness` |

## Diagnostic codes

| Code | Message or slug |
| --- | --- |
| `HSHM0001` |  |
| `HSHM0002` |  |
| `HSHM0003` |  |
| `HSHM0004` |  |
| `HSHM0005` |  |
| `HSHM0006` |  |
| `HSHM0007` |  |
| `HSHM0008` |  |

## Guarantees

| Guarantee | Held by |
| --- | --- |
| Any three of five shares give the secret back. | `tests/shamir.rs::every_three_of_five_rebuilds_the_secret` |
| Fewer shares than the threshold are refused. | `tests/shamir.rs::fewer_shares_than_the_threshold_is_refused` |
| Refreshed shares give the secret and do not combine with the old ones. | `tests/shamir.rs::refreshed_shares_rebuild_the_secret_but_do_not_mix_with_old_ones` |

## Limitations

- Shares are not authenticated: a wrong share gives a wrong secret, and nothing says so.
- The secret passed in and the bytes given back are the caller's to clear; `classified_shamir` does it.
- The feature `liaise` needs Rust 1.85, more than the package without it.

## More examples

- `cargo run --example split --features os-rng`

## Documents

- [CHANGELOG.md](CHANGELOG.md)
- [GUIDE.md](GUIDE.md): Guide to honest_shamir

## License

MIT OR Apache-2.0: [LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)

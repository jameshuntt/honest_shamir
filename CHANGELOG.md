# Changelog

## 0.1.2 (2026-12-27)

- `refresh` and `refresh_with` leave the shares as they were when the generator fails halfway. Part
  of each share was refreshed before, and copies of the old shares no longer combined with them.
- `refresh` of fewer shares than the threshold requires is refused with `TooFewShares`. It returned
  `Ok` and left shares from which the secret could not be rebuilt.
- `TooFewShares` for an empty refresh names the threshold's own number; it said 2 for every
  threshold.
- A split that is given up because the generator failed zeroizes the shares it had begun.
- `docs/STANDARDS.md` specifies the scheme exactly, with known answers; every public function and every
  step in the source names its section, and a second implementation in the tests agrees.
- Feature `liaise`: the codes `HSHM0001` and up, with their facts and a help text, for `ShamirError`. Off by
  default; it needs Rust 1.85.
- `#![no_std]` in every build, with `extern crate std` under the feature `std`. Nothing a caller
  sees changes.

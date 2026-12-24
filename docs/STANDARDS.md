# The scheme of `honest_shamir`, exactly

No RFC and no NIST publication specifies Shamir's scheme for byte strings. The idea is
A. Shamir, *How to Share a Secret*, Communications of the ACM 22 (11), 1979. What follows is
the specification of this package: another program that follows it makes the same shares
from the same random bytes and rebuilds the same secrets. The comments in the source name
its sections and steps.

## S1. The field

Bytes are elements of GF(2^8) as FIPS 197 (edition of 9 May 2023) defines them: §4.1 for the
sum ⊕, §4.2 for the product • modulo m(x) = x^8 + x^4 + x^3 + x + 1, §4.4 for the inverse.
The package `honest` computes them.

Some other packages use the polynomial x^8 + x^4 + x^3 + x^2 + 1 (`0x11d`). Their shares and
these do not combine, and nothing notices the mix.

## S2. The policy

A policy is two numbers, k (`required`) and n (`total`), with 2 ≤ k ≤ n ≤ 255. Everything else
is refused with `InvalidThreshold`. The upper limit is the number of elements other than 0.

## S3. A share

A share is an index and a string of bytes. The index is a number from 1 to 255, the x
coordinate. The string has as many bytes as the secret, at least one. Byte p of the string
belongs to byte p of the secret.

An index of 0 is refused with `ZeroIndex`: the value at 0 is the secret. An empty string is
refused with `EmptyShare`.

The package defines no serialized form. The index, the string, k and n are handed over
separately. A share carries no version, no name of its split and no check sum.

## S4. Split

Input: a secret of L ≥ 1 bytes s_0 .. s_(L−1), a policy k, n, a random generator.
Output: n shares with the indexes 1, 2, .., n in this order.

1. An empty secret is refused with `EmptySecret`.
2. For p = 0 to L − 1:
   1. Draw k − 1 bytes r_1 .. r_(k−1) from the generator, in one call. A generator that fails ends
      the split with `Randomness`, and no share is returned.
   2. f_p(x) = s_p ⊕ r_1•x ⊕ r_2•x^2 ⊕ .. ⊕ r_(k−1)•x^(k−1).
   3. Byte p of the share with the index i is f_p(i), for i = 1 to n.

Every value of r is allowed, 0 too: the coefficients must be uniform for k − 1 shares to say
nothing about the secret.

## S5. Rebuild

Input: a list of shares, a policy. Output: L bytes.

1. Fewer than k shares are refused with `TooFewShares`. The first k are used, the others are not
   looked at.
2. The k shares are checked in their order; the first fault is returned: the first share is empty
   (`EmptyShare`), an index is 0 (`ZeroIndex`), an index was there before (`DuplicateIndex`), a
   length is not the length of the first (`LengthMismatch`).
3. For their indexes x_1 .. x_k: b_i = Π x_j • (x_i ⊕ x_j)^(−1), the product over every j other
   than i.
4. For p = 0 to L − 1: s_p = b_1•y_(1,p) ⊕ .. ⊕ b_k•y_(k,p), with y_(i,p) byte p of share i.

Nothing notices a changed share, shares of two splits in one list, or a k lower than the one
of the split. The result is another string then.

## S6. Refresh

Input: at least k shares of one split, the policy, a random generator. The shares change in place.

1. The checks of S5, steps 1 and 2, over all the shares given.
2. For p = 0 to L − 1:
   1. Draw k − 1 bytes r_1 .. r_(k−1), as in S4.
   2. d_p(x) = r_1•x ⊕ .. ⊕ r_(k−1)•x^(k−1). It is 0 at x = 0.
   3. Byte p of the share with the index i becomes itself ⊕ d_p(i).

After a refusal, also one of the generator, every share is as it was.

## Known answers

Worked by hand in `tests/vectors.rs` and `tests/standards.rs`:

| k, n | secret | random bytes in the order drawn | shares 1, 2, .. |
|---|---|---|---|
| 2, 3 | `53` | `02` | `51`, `57`, `55` |
| 3, 3 | `53` | `02 02` | `53`, `5f`, `5f` |
| 3, 5 | `2a 00` | `05 01`, `80 03` | `2e 83`, `24 17`, `20 94`, `2e 06`, `2a 85` |

## Functions

`tests/documented.rs` reads the source and this file. It fails when a public function has no line
`Standard:`, names no test, names a test that does not exist, or is missing here.

| function | follows | test |
|---|---|---|
| `Threshold::new` | S2 | `failures.rs::every_threshold_of_small_share_counts_and_the_limits_are_accepted_or_refused_as_written` |
| `Threshold::required`, `Threshold::total` | S2 | `standards.rs::s2_and_s3_the_policy_and_the_share` |
| `Share::new` | S3 | `standards.rs::s2_and_s3_the_policy_and_the_share` |
| `Share::index`, `Share::bytes`, `Share::len`, `Share::into_bytes` | S3 | `standards.rs::s2_and_s3_the_policy_and_the_share` |
| `Share::is_empty` | S3 | `failures.rs::a_share_is_empty_only_after_it_was_zeroized` |
| `split_with` | S4 | `standards.rs::s4_known_answers`, `standards.rs::a_second_implementation_agrees` |
| `split` | S4 with the generator of the operating system | `shamir.rs::the_os_generator_round_trips` |
| `reconstruct` | S5 | `standards.rs::s5_the_checks_in_their_order`, `standards.rs::a_second_implementation_agrees` |
| `refresh_with` | S6 | `standards.rs::a_second_implementation_agrees`, `failures.rs::a_generator_that_fails_halfway_leaves_every_share_as_it_was` |
| `refresh` | S6 with the generator of the operating system | `failures.rs::a_refresh_from_the_operating_system_changes_every_share` |

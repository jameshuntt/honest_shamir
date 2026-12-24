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

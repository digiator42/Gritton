//! Admin password hashing: round-trip and malformed-input rejection.
//!
//! Relocated from the `#[cfg(test)]` module in `src/gritadmin/auth/creds.rs`;
//! these only use the public `pub` hash/verify functions. The known-vector
//! test for the `pbkdf2` crate itself stays inline (it exercises the
//! dependency's own imports, not Gritton code).

#![cfg(feature = "admin")]

use gritton::gritadmin::auth::creds::{hash_admin_password_with_rounds, verify_password_hash};

#[test]
fn hash_round_trips_and_rejects_wrong_password() {
    let encoded = hash_admin_password_with_rounds("correct horse", 1_000);
    assert!(verify_password_hash("correct horse", &encoded));
    assert!(!verify_password_hash("wrong horse", &encoded));
}

#[test]
fn malformed_hashes_are_rejected() {
    assert!(!verify_password_hash("x", ""));
    assert!(!verify_password_hash("x", "sha256$1$00$00"));
    assert!(!verify_password_hash("x", "pbkdf2-sha256$0$00$00"));
    assert!(!verify_password_hash("x", "pbkdf2-sha256$1000$nothex$00"));
}

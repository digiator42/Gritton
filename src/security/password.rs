//! Password hashing.
//!
//! PBKDF2-HMAC-SHA256 in the self-describing format
//! `pbkdf2-sha256$<rounds>$<salt_hex>$<hash_hex>` — the same format the
//! admin panel's `GRITTON_ADMIN_PASSWORD_HASH` uses, so hashes are
//! interchangeable between the two. Store only the encoded hash; verify
//! with [`verify_password`] (constant-time). Never store or compare
//! plaintext passwords.

use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use subtle::ConstantTimeEq;

const HASH_SCHEME: &str = "pbkdf2-sha256";
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;

/// OWASP-recommended iteration count for PBKDF2-HMAC-SHA256.
pub const DEFAULT_PBKDF2_ROUNDS: u32 = 210_000;

pub struct ParsedHash {
    pub rounds: u32,
    pub salt: Vec<u8>,
    pub expected: Vec<u8>,
}

/// Hash a password for storage. A fresh random salt is generated per call,
/// so hashing the same password twice yields different encodings.
pub fn hash_password(password: &str) -> String {
    hash_password_with_rounds(password, DEFAULT_PBKDF2_ROUNDS)
}

/// [`hash_password`] with an explicit iteration count (useful in tests).
pub fn hash_password_with_rounds(password: &str, rounds: u32) -> String {
    let salt = *uuid::Uuid::new_v4().as_bytes();
    let mut derived = [0u8; HASH_LEN];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, rounds, &mut derived);
    format!(
        "{HASH_SCHEME}${rounds}${}${}",
        hex::encode(salt),
        hex::encode(derived)
    )
}

/// Parses an encoded hash, rejecting anything that is not exactly
/// `pbkdf2-sha256$<rounds>$<16-byte salt hex>$<32-byte hash hex>`.
pub fn parse_hash(encoded: &str) -> Option<ParsedHash> {
    let mut parts = encoded.split('$');
    let (scheme, rounds, salt, hash, extra) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next(),
    );
    if extra.is_some() || scheme != HASH_SCHEME {
        return None;
    }
    let rounds: u32 = rounds.parse().ok()?;
    if rounds == 0 {
        return None;
    }
    let salt = hex::decode(salt).ok()?;
    let expected = hex::decode(hash).ok()?;
    if salt.len() != SALT_LEN || expected.len() != HASH_LEN {
        return None;
    }
    Some(ParsedHash {
        rounds,
        salt,
        expected,
    })
}

/// Constant-time verification of a submitted password against an encoded hash.
pub fn verify_password(password: &str, encoded: &str) -> bool {
    let Some(parsed) = parse_hash(encoded) else {
        return false;
    };
    let mut derived = [0u8; HASH_LEN];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        &parsed.salt,
        parsed.rounds,
        &mut derived,
    );
    bool::from(derived.ct_eq(parsed.expected.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_known_vector() {
        let mut buf = [0u8; 20];
        pbkdf2_hmac::<Sha256>(b"password", b"salt", 600_000, &mut buf);
        assert_eq!(hex::encode(buf), "669cfe52482116fda1aa2cbe409b2f56c8e45637");
    }

    #[test]
    fn hash_roundtrip_and_rejects() {
        let encoded = hash_password_with_rounds("correct horse", 1_000);
        assert!(verify_password("correct horse", &encoded));
        assert!(!verify_password("wrong horse", &encoded));
        assert!(!verify_password("correct horse", "not-a-hash"));
        assert!(!verify_password("correct horse", ""));
        // Fresh salt per hash: same password, different encodings.
        assert_ne!(encoded, hash_password_with_rounds("correct horse", 1_000));
    }
}

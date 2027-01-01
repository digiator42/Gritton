use std::sync::OnceLock;

use colored::Colorize;

/// OWASP-recommended iteration count for PBKDF2-HMAC-SHA256.
pub use crate::security::password::DEFAULT_PBKDF2_ROUNDS;

pub struct AdminCredentials {
    pub username: String,
    /// Plain-text password. Populated only outside production.
    pub password: String,
    /// `pbkdf2-sha256$<rounds>$<salt_hex>$<hash_hex>` — required in production.
    pub password_hash: Option<String>,
}

/// True when `APP_ENV=production`.
pub fn is_production() -> bool {
    crate::core::env::get_env("APP_ENV", "development") == "production"
}

/// Hash a password into the value expected by `GRITTON_ADMIN_PASSWORD_HASH`.
///
/// Use this in a scratch binary, or generate the same format with Python:
/// `hashlib.pbkdf2_hmac("sha256", password, salt, 210000)`.
pub fn hash_admin_password(password: &str) -> String {
    crate::security::password::hash_password(password)
}

/// [`hash_admin_password`] with an explicit iteration count (useful in tests).
pub fn hash_admin_password_with_rounds(password: &str, rounds: u32) -> String {
    crate::security::password::hash_password_with_rounds(password, rounds)
}

fn parse_hash(encoded: &str) -> Option<crate::security::password::ParsedHash> {
    crate::security::password::parse_hash(encoded)
}

/// Constant-time verification of a submitted password against an encoded hash.
pub fn verify_password_hash(password: &str, encoded: &str) -> bool {
    crate::security::password::verify_password(password, encoded)
}

/// Single entry point for the login handler.
///
/// - **Development** — the plain-text password from `GRITTON_ADMIN_PASSWORD`
///   (or the generated one-time password) is accepted. A configured hash is
///   also accepted, so production behaviour can be tested locally.
/// - **Production** — only `GRITTON_ADMIN_PASSWORD_HASH` is consulted; the
///   plain-text env password is deliberately ignored.
pub fn verify_admin_credentials(username: &str, password: &str) -> bool {
    let admin = get_admin_credentials();
    if username != admin.username {
        return false;
    }

    if is_production() {
        return admin
            .password_hash
            .as_deref()
            .map_or(false, |hash| verify_password_hash(password, hash));
    }

    if password == admin.password {
        return true;
    }
    admin
        .password_hash
        .as_deref()
        .map_or(false, |hash| verify_password_hash(password, hash))
}

pub fn get_admin_credentials() -> &'static AdminCredentials {
    static CREDENTIALS: OnceLock<AdminCredentials> = OnceLock::new();

    CREDENTIALS.get_or_init(|| {
        let env_user = crate::core::env::get_env("GRITTON_ADMIN_USER", "");
        let env_pass = crate::core::env::get_env("GRITTON_ADMIN_PASSWORD", "");
        let env_hash = crate::core::env::get_env("GRITTON_ADMIN_PASSWORD_HASH", "");
        let hash = if env_hash.trim().is_empty() {
            None
        } else {
            Some(env_hash.trim().to_string())
        };
        let had_user_and_pass = !env_user.is_empty() && !env_pass.is_empty();
        let username = if env_user.is_empty() {
            "admin".to_string()
        } else {
            env_user
        };

        if is_production() {
            if hash.is_none() {
                eprintln!(
                    "{}",
                    "🚨 GRITTON: APP_ENV=production but GRITTON_ADMIN_PASSWORD_HASH is unset. All admin logins will be denied. Set it to a pbkdf2-sha256 hash."
                        .red()
                        .bold()
                );
            } else if let Some(ref value) = hash {
                if parse_hash(value).is_none() {
                    eprintln!(
                        "{}",
                        "🚨 GRITTON: GRITTON_ADMIN_PASSWORD_HASH is malformed (expected pbkdf2-sha256$<rounds>$<salt>$<hash>). All admin logins will be denied."
                            .red()
                            .bold()
                    );
                }
            }

            // The plain-text password is intentionally discarded in production.
            return AdminCredentials {
                username,
                password: String::new(),
                password_hash: hash,
            };
        }

        // Development: keep the one-call plaintext convenience.
        if had_user_and_pass {
            return AdminCredentials {
                username,
                password: env_pass,
                password_hash: hash,
            };
        }

        let gen_pass = uuid::Uuid::new_v4().to_string()[..12].to_string();

        println!("\n{}", "=========================================================".yellow().bold());
        println!(" 🔐 {}", "GRITTON ONE-TIME ADMIN CREDENTIALS GENERATED".yellow().bold());
        println!(" 👤 {}", format!("Username: {}", username).cyan().bold());
        println!(" 🔑 {}", format!("Password: {}", gen_pass).green().bold());
        println!(" ⚠️  {}", "To persist across restarts, set GRITTON_ADMIN_USER and GRITTON_ADMIN_PASSWORD in .env".dimmed());
        println!(" 🔑 {}", "In production set GRITTON_ADMIN_PASSWORD_HASH instead (plain passwords are ignored).".dimmed());
        println!("{}\n", "=========================================================".yellow().bold());

        AdminCredentials {
            username,
            password: gen_pass,
            password_hash: hash,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;

    #[test]
    fn pbkdf2_matches_known_vector() {
        let mut buf = [0u8; 20];
        pbkdf2_hmac::<Sha256>(b"password", b"salt", 600_000, &mut buf);
        assert_eq!(hex::encode(buf), "669cfe52482116fda1aa2cbe409b2f56c8e45637");
    }
}

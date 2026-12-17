//! Argon2id password hashing.
//!
//! The cost parameters come from `[auth]`, so raising them is a configuration
//! change and not a code change. Hashes are stored as PHC strings
//! (`$argon2id$v=19$m=19456,t=2,p=1$...`), which carry their own parameters:
//! verification therefore keeps working after the configured cost is raised.

use std::sync::LazyLock;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::auth::AuthError;

/// Argon2id cost parameters, copied from [`crate::config::AuthConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordConfig {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub iterations: u32,
}

impl PasswordConfig {
    /// Build the parameters and refuse values Argon2 would reject.
    fn argon2(&self) -> Result<Argon2<'static>, AuthError> {
        let params = Params::new(self.memory_kib, self.iterations, 1, None)
            .map_err(|err| AuthError::Config(format!("invalid Argon2 parameters: {err}")))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Common weak base words (compared after lower-casing, removing
/// punctuation and stripping trailing digits).
const WEAK_WORDS: &[&str] = &[
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "abc123",
    "abc12345",
    "admin",
    "administrator",
    "asdfgh",
    "asdfghjk",
    "baseball",
    "changeme",
    "default",
    "dragon",
    "football",
    "iloveyou",
    "letmein",
    "monkey",
    "passwd",
    "password",
    "passw0rd",
    "qwerty",
    "qwertyuiop",
    "secret",
    "sentinel",
    "welcome",
    "zxcvbnm",
];

/// Explain why `password` is obviously weak, or `None` when it is not.
///
/// This is intentionally conservative: it rejects only empty/whitespace-only
/// passwords, common dictionary words with trivial decorations (including
/// simple leet substitutions such as `P@ssw0rd`), single-character repeats,
/// short repeated patterns and pure ascending/descending sequences. The caller
/// applies the configured minimum length separately.
#[must_use]
pub fn weak_password_reason(password: &str) -> Option<&'static str> {
    let lower = password.trim().to_lowercase();
    if lower.is_empty() {
        return Some("it is empty or whitespace-only");
    }
    let alnum: String = lower
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    let leet = leet_normalize(&lower);
    let leet_alnum: String = leet
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    for candidate in [
        lower.as_str(),
        alnum.as_str(),
        leet.as_str(),
        leet_alnum.as_str(),
    ] {
        let stripped = candidate.trim_end_matches(|ch: char| ch.is_ascii_digit());
        if WEAK_WORDS.contains(&candidate) || WEAK_WORDS.contains(&stripped) {
            return Some("it is a common weak password");
        }
    }

    for candidate in [lower.as_str(), alnum.as_str()] {
        if candidate.is_empty() {
            continue;
        }
        let chars: Vec<char> = candidate.chars().collect();
        if chars.len() >= 2 && chars.windows(2).all(|pair| pair[0] == pair[1]) {
            return Some("it repeats a single character");
        }
        if is_repeated_pattern(&chars) {
            return Some("it is a repeated pattern");
        }
        if is_pure_sequence(&chars) {
            return Some("it is a sequential character run");
        }
    }
    None
}

/// Map common leet substitutions to letters so `P@ssw0rd` is compared as
/// `password`. Only the weak-word check uses this form; it is not a general
/// password canonicalisation and does not affect stored hashes.
fn leet_normalize(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '@' => 'a',
            '$' => 's',
            other => other,
        })
        .collect()
}

fn is_repeated_pattern(chars: &[char]) -> bool {
    let len = chars.len();
    if len < 4 {
        return false;
    }
    for period in 1..=len / 2 {
        if !len.is_multiple_of(period) {
            continue;
        }
        if chars
            .iter()
            .enumerate()
            .all(|(index, ch)| *ch == chars[index % period])
        {
            return true;
        }
    }
    false
}

fn is_pure_sequence(chars: &[char]) -> bool {
    if chars.len() < 4 {
        return false;
    }
    let all_digits = chars.iter().all(char::is_ascii_digit);
    let all_letters = chars.iter().all(char::is_ascii_alphabetic);
    if !all_digits && !all_letters {
        return false;
    }
    let asc = chars
        .windows(2)
        .all(|pair| pair[1].to_ascii_lowercase() as u32 == pair[0].to_ascii_lowercase() as u32 + 1);
    let desc = chars
        .windows(2)
        .all(|pair| pair[1].to_ascii_lowercase() as u32 + 1 == pair[0].to_ascii_lowercase() as u32);
    asc || desc
}

/// Generate a random temporary password for `sentinel user reset`.
///
/// It is at least 16 characters and at least `min_length` when that is larger;
/// the result uses lowercase hex so every character is unambiguous.
#[must_use]
pub fn generate_temporary_password(min_length: u32) -> String {
    use argon2::password_hash::rand_core::{OsRng, RngCore};

    let length = usize::try_from(min_length.max(16)).unwrap_or(usize::MAX);
    let mut bytes = vec![0u8; length.div_ceil(2)];
    OsRng.fill_bytes(&mut bytes);
    let mut password = hex::encode(bytes);
    password.truncate(length);
    password
}

/// Hash `password` with a fresh random salt.
pub fn hash_password(config: PasswordConfig, password: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = config.argon2()?.hash_password(password.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

/// A fixed-cost Argon2id hash verified for unknown usernames so a missing
/// account takes the same time as a wrong password.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    hash_password(
        PasswordConfig {
            memory_kib: 19_456,
            iterations: 2,
        },
        "sentinel-unknown-user-dummy-password",
    )
    .expect("fixed Argon2id parameters are valid")
});

/// Burn one Argon2id verification for a username that does not exist.
///
/// The result is discarded; only the constant cost matters.
pub fn verify_dummy_password(password: &str) {
    let _ = verify_password(&DUMMY_HASH, password);
}

/// Verify `password` against a stored PHC string.
///
/// A well-formed hash whose password does not match returns `Ok(false)`; a
/// malformed hash returns an error because that is a data problem, not a
/// wrong password.
pub fn verify_password(stored: &str, password: &str) -> Result<bool, AuthError> {
    use argon2::password_hash::Error as HashError;

    let parsed = PasswordHash::new(stored)?;
    // The hash carries the parameters it was created with; no configuration
    // needed here.
    let argon2 = Argon2::default();
    match argon2.verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(HashError::Password) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> PasswordConfig {
        // Minimum memory and one pass keep the unit tests fast; the production
        // values are covered by `argon2id_uses_configured_cost`.
        PasswordConfig {
            memory_kib: 8,
            iterations: 1,
        }
    }

    #[test]
    fn a_password_round_trips() {
        let hash = hash_password(cheap(), "correct horse battery staple").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "correct horse battery staple").unwrap());
        assert!(!verify_password(&hash, "wrong").unwrap());
    }

    #[test]
    fn salts_are_unique() {
        let first = hash_password(cheap(), "same").unwrap();
        let second = hash_password(cheap(), "same").unwrap();
        assert_ne!(first, second, "each hash must use a fresh salt");
    }

    #[test]
    fn a_malformed_hash_is_an_error_not_a_mismatch() {
        assert!(verify_password("not-a-phc-string", "x").is_err());
    }

    #[test]
    fn weak_passwords_are_classified_and_normal_passphrases_pass() {
        for weak in [
            "password",
            "PASSWORD",
            "password1!",
            "Passw0rd",
            "P@ssw0rd",
            "p@ssw0rd!",
            "p4ssw0rd",
            "12345678",
            "12345678!",
            "87654321!",
            "qwertyuiop",
            "sentinel",
            "Sentinel2026",
            "aaaaaaaa",
            "aaaaaaaa!",
            "11111111",
            "abababab",
            "abcdefgh",
            "        ",
            "",
        ] {
            assert!(
                weak_password_reason(weak).is_some(),
                "{weak:?} must be rejected as weak"
            );
        }
        // A single character is not a "repeated single character"; the
        // configured minimum length (not this helper) handles short input.
        assert_eq!(weak_password_reason("x"), None);
        for strong in [
            "correct horse battery staple",
            "Tz9#vK2mQp7!long",
            "correct-horse-battery-staple",
        ] {
            assert_eq!(weak_password_reason(strong), None, "{strong:?}");
        }
    }

    #[test]
    fn argon2id_uses_the_configured_cost() {
        let config = PasswordConfig {
            memory_kib: 64,
            iterations: 2,
        };
        let hash = hash_password(config, "pw").unwrap();
        assert!(
            hash.contains("m=64,t=2,p=1"),
            "configured cost must appear in the PHC string: {hash}"
        );
    }
}

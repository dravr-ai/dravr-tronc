// ABOUTME: The .p8 key Apple issues for Sign in with Apple and APNs, proven to sign ES256 at load
// ABOUTME: Debug and every error name the key by length and fingerprint, never by its text
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! Apple's `.p8` signing key, shared by every Apple service a dravr server
//! authenticates to with a JWT it signs itself: the Sign in with Apple client
//! secret and the APNs provider token.
//!
//! Apple hands out a key as a PKCS#8 PEM file (`AuthKey_<key id>.p8`) holding
//! a P-256 private key, plus the 10-character key id and the team id the JWT
//! names. [`AppleP8Key::from_pem`] reads the three, and refuses a key that
//! does not sign an ES256 token at load: a key that only fails at Apple fails
//! after the athlete has already signed in there, or after a push has been
//! promised.
//!
//! The key's text never leaves this type. `Debug` and [`AppleKeyError`] name
//! it by length and by [`AppleP8Key::fingerprint`], the first 8 hex characters
//! of its SHA-256, which tells two deployed keys apart in a log line.
//!
//! ```rust,ignore
//! use dravr_tronc::apple::AppleP8Key;
//!
//! let key = AppleP8Key::from_pem("TEAM123456", "KEY1234567", &env::var("APNS_PRIVATE_KEY")?)?;
//! let jwt = key.sign(&json!({ "iss": key.team_id(), "iat": now }))?;
//! ```

use std::error::Error;
use std::fmt;

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Serialize;
use serde_json::json;
use sha2::Sha256;

/// Why a `.p8` key could not be loaded, or a JWT could not be signed with it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppleKeyError {
    /// The team id is absent or blank.
    MissingTeamId,
    /// The key id is absent or blank.
    MissingKeyId,
    /// The PEM is absent or blank.
    MissingKey,
    /// The PEM is not a P-256 private key that signs an ES256 token. Named by
    /// its length and fingerprint, never by its text.
    NotAnEs256Key {
        /// The key id the PEM was given with.
        key_id: String,
        /// The PEM's length in bytes, for spotting a truncated one.
        key_length: usize,
        /// The first 8 hex characters of the PEM's SHA-256.
        key_fingerprint: String,
    },
    /// Signing failed for a key that signed at load: the claims did not
    /// serialize.
    Signing(String),
}

impl fmt::Display for AppleKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTeamId => f.write_str("Apple team id is empty"),
            Self::MissingKeyId => f.write_str("Apple key id is empty"),
            Self::MissingKey => f.write_str("Apple .p8 key is empty"),
            Self::NotAnEs256Key {
                key_id,
                key_length,
                key_fingerprint,
            } => write!(
                f,
                "Apple key {key_id} is not an ES256 private key that signs \
                 (length {key_length}, fingerprint {key_fingerprint})"
            ),
            Self::Signing(reason) => write!(f, "Apple JWT could not be signed: {reason}"),
        }
    }
}

impl Error for AppleKeyError {}

/// A `.p8` key Apple issued, with the team and key ids a JWT signed by it
/// names, proven at load to sign ES256.
///
/// Cheap to clone. Its `Debug` prints the ids, the key's length and its
/// fingerprint, never the key.
#[derive(Clone)]
pub struct AppleP8Key {
    team_id: String,
    key_id: String,
    signing_key: EncodingKey,
    key_length: usize,
    fingerprint: String,
}

impl AppleP8Key {
    /// The key `pem` holds, issued to team `team_id` under key id `key_id`.
    ///
    /// The ids are trimmed. The PEM is trimmed, and a PEM written on one line
    /// with `\n` escapes, as a secret manager or an environment variable may
    /// hold it, reads as the PEM it spells.
    ///
    /// # Errors
    ///
    /// [`AppleKeyError::MissingTeamId`], [`AppleKeyError::MissingKeyId`] or
    /// [`AppleKeyError::MissingKey`] for a blank value, and
    /// [`AppleKeyError::NotAnEs256Key`] when the PEM is not a P-256 private
    /// key that signs an ES256 token.
    pub fn from_pem(team_id: &str, key_id: &str, pem: &str) -> Result<Self, AppleKeyError> {
        let team_id = team_id.trim();
        if team_id.is_empty() {
            return Err(AppleKeyError::MissingTeamId);
        }
        let key_id = key_id.trim();
        if key_id.is_empty() {
            return Err(AppleKeyError::MissingKeyId);
        }
        let pem = pem.replace("\\n", "\n").trim().to_owned();
        if pem.is_empty() {
            return Err(AppleKeyError::MissingKey);
        }

        let fingerprint = fingerprint(&pem);
        let refused = || AppleKeyError::NotAnEs256Key {
            key_id: key_id.to_owned(),
            key_length: pem.len(),
            key_fingerprint: fingerprint.clone(),
        };
        let signing_key = EncodingKey::from_ec_pem(pem.as_bytes()).map_err(|_| refused())?;
        let key = Self {
            team_id: team_id.to_owned(),
            key_id: key_id.to_owned(),
            signing_key,
            key_length: pem.len(),
            fingerprint: fingerprint.clone(),
        };
        // EncodingKey::from_ec_pem accepts any EC PEM; only a signature proves
        // the curve is P-256 and the key is whole.
        key.sign(&json!({})).map_err(|_| refused())?;
        Ok(key)
    }

    /// The Apple Developer team id, the `iss` of every JWT this key signs.
    #[must_use]
    pub fn team_id(&self) -> &str {
        &self.team_id
    }

    /// The key id, the `kid` of every JWT this key signs.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The length of the key's PEM in bytes, for spotting a truncated one in
    /// a log line.
    #[must_use]
    pub const fn key_length(&self) -> usize {
        self.key_length
    }

    /// The first 8 hex characters of the SHA-256 of the key's PEM: enough to
    /// tell two deployed keys apart in a log line without logging either.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// `claims` signed as an ES256 JWT whose header names this key's id.
    ///
    /// The claims are the caller's: APNs wants `iss` and `iat`, a Sign in
    /// with Apple client secret also `exp`, `aud` and `sub`.
    ///
    /// # Errors
    ///
    /// [`AppleKeyError::Signing`] when the claims do not serialize.
    pub fn sign<C: Serialize>(&self, claims: &C) -> Result<String, AppleKeyError> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        jsonwebtoken::encode(&header, claims, &self.signing_key)
            .map_err(|e| AppleKeyError::Signing(e.to_string()))
    }
}

impl fmt::Debug for AppleP8Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleP8Key")
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("key_length", &self.key_length)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// The first 8 hex characters of the SHA-256 of `pem`.
fn fingerprint(pem: &str) -> String {
    use sha2::Digest;

    let digest = Sha256::digest(pem.as_bytes());
    format!(
        "{:08x}",
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::process::Command;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::{decode_header, Algorithm};
    use serde_json::Value;

    use super::*;

    /// A fresh P-256 key as the PKCS#8 PEM Apple's `.p8` file holds,
    /// generated by the `openssl` CLI as the testkit's issuer does.
    pub(crate) fn generated_p8() -> String {
        let out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ])
            .output()
            .expect("openssl runs"); // Safe: test assertion
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("PEM is text") // Safe: test assertion
    }

    fn claims_of(jwt: &str) -> Value {
        use base64::Engine;

        let payload = jwt.split('.').nth(1).expect("three parts"); // Safe: test assertion
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")) // Safe: test assertion
            .expect("JSON claims") // Safe: test assertion
    }

    #[test]
    fn a_pkcs8_p8_loads_and_signs_es256_naming_its_key_id() {
        let pem = generated_p8();
        assert!(
            pem.starts_with("-----BEGIN PRIVATE KEY-----"),
            "{}",
            &pem[..30]
        ); // secret-scan-ok: PEM armour of a key generated per test run
        let key = AppleP8Key::from_pem(" TEAM123456 ", " KEY1234567 ", &pem).expect("loads");
        assert_eq!(key.team_id(), "TEAM123456");
        assert_eq!(key.key_id(), "KEY1234567");

        let jwt = key
            .sign(&json!({ "iss": "TEAM123456", "iat": 1_800_000_000 }))
            .unwrap();
        let header = decode_header(&jwt).unwrap();
        assert_eq!(header.alg, Algorithm::ES256);
        assert_eq!(header.kid.as_deref(), Some("KEY1234567"));
        assert_eq!(
            claims_of(&jwt),
            json!({ "iss": "TEAM123456", "iat": 1_800_000_000 })
        );
    }

    #[test]
    fn a_key_held_on_one_line_with_escaped_newlines_reads_as_its_pem() {
        let pem = generated_p8();
        let one_line = pem.replace('\n', "\\n");
        assert!(!one_line.contains('\n'));
        let key = AppleP8Key::from_pem("T", "K", &one_line).expect("loads");
        let multi = AppleP8Key::from_pem("T", "K", &pem).expect("loads");
        assert_eq!(key.fingerprint(), multi.fingerprint());
    }

    #[test]
    fn a_blank_value_is_named_and_a_key_that_does_not_sign_is_refused() {
        let pem = generated_p8();
        assert_eq!(
            AppleP8Key::from_pem(" ", "K", &pem).unwrap_err(),
            AppleKeyError::MissingTeamId
        );
        assert_eq!(
            AppleP8Key::from_pem("T", "", &pem).unwrap_err(),
            AppleKeyError::MissingKeyId
        );
        assert_eq!(
            AppleP8Key::from_pem("T", "K", "  ").unwrap_err(),
            AppleKeyError::MissingKey
        );
        let armour_only = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"; // secret-scan-ok: PEM armour with no key material
        for bad in ["not a pem", armour_only] {
            let err = AppleP8Key::from_pem("T", "KEY1", bad).unwrap_err();
            let AppleKeyError::NotAnEs256Key {
                key_id,
                key_length,
                key_fingerprint,
            } = &err
            else {
                panic!("{err:?}");
            };
            assert_eq!(key_id, "KEY1");
            assert_eq!(*key_length, bad.trim().len());
            assert_eq!(key_fingerprint, &fingerprint(bad.trim()));
            assert!(!err.to_string().contains(bad.trim()), "{err}");
        }
    }

    #[test]
    fn a_p384_key_is_refused_because_apple_signs_only_on_p256() {
        let out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let pem = String::from_utf8(out.stdout).unwrap();
        assert!(matches!(
            AppleP8Key::from_pem("T", "K", &pem),
            Err(AppleKeyError::NotAnEs256Key { .. })
        ));
    }

    #[test]
    fn debug_names_the_key_by_its_fingerprint_and_never_prints_it() {
        let pem = generated_p8();
        let key = AppleP8Key::from_pem("TEAM123456", "KEY1234567", &pem).unwrap();
        let printed = format!("{key:?}");
        let key_lines = pem.lines().filter(|l| !l.starts_with("-----"));
        for line in key_lines {
            assert!(!printed.contains(line), "{printed}");
        }
        assert!(printed.contains(key.fingerprint()), "{printed}");
        assert!(printed.contains("KEY1234567"), "{printed}");
        assert_eq!(key.fingerprint().len(), 8);
        assert_eq!(key.key_length(), pem.trim().len());
    }

    #[test]
    fn the_fingerprint_is_the_first_eight_hex_of_the_sha256() {
        // The platform's secret_fingerprint names keys this way in its logs,
        // so a fingerprint from either reads the same.
        assert_eq!(fingerprint("abc"), "ba7816bf");
    }
}

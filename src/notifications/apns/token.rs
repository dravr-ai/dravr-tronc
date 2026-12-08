// ABOUTME: The APNs provider token: an ES256 JWT {iss: team, iat} cached and re-signed inside Apple's bounds
// ABOUTME: Re-signed after 50 minutes, and on ExpiredProviderToken only once and never within 20 minutes
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! Apple's bounds ("Establishing a token-based connection to APNs"): APNs
//! rejects a token whose `iat` is more than an hour old
//! (`403 ExpiredProviderToken`), and answers `429 TooManyProviderTokenUpdates`
//! to a connection that changes its token more than once every 20 minutes.
//! So a token is re-signed after [`REFRESH_AFTER`], well inside the hour, and
//! a rejected token is replaced only when it is at least
//! [`MIN_RESIGN_INTERVAL`] old: a younger one was refused because this host's
//! clock is wrong, which a new token would not fix.

use std::fmt;
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::apple::{AppleKeyError, AppleP8Key};
use crate::dates::Timestamp;

/// Age at which a cached token is replaced before use.
pub(super) const REFRESH_AFTER: Duration = Duration::from_mins(50);

/// The least age at which a token may be replaced: APNs refuses a new token
/// more often than once every 20 minutes on a connection.
pub(super) const MIN_RESIGN_INTERVAL: Duration = Duration::from_mins(20);

/// The claims of a provider token.
#[derive(Serialize)]
struct Claims<'key> {
    iss: &'key str,
    iat: i64,
}

/// A signed token and when it was signed.
#[derive(Clone)]
struct Signed {
    jwt: String,
    signed_at: Instant,
}

/// What became of a request to replace a token APNs rejected as expired.
///
/// Its `Debug` names the variant only: the token is a live credential.
#[derive(PartialEq, Eq)]
pub(super) enum Renewal {
    /// Use this token: freshly signed, or already replaced by another send.
    Renewed(String),
    /// The rejected token is younger than [`MIN_RESIGN_INTERVAL`]: the clock
    /// is wrong, and a new token would only draw `TooManyProviderTokenUpdates`.
    TooYoung,
}

impl fmt::Debug for Renewal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Renewed(_) => f.write_str("Renewed(..)"),
            Self::TooYoung => f.write_str("TooYoung"),
        }
    }
}

/// The provider token one client sends, shared by every send through it.
pub(super) struct ProviderTokens {
    key: AppleP8Key,
    current: RwLock<Option<Signed>>,
}

impl ProviderTokens {
    pub(super) const fn new(key: AppleP8Key) -> Self {
        Self {
            key,
            current: RwLock::new(None),
        }
    }

    /// The token to send at `now`: the cached one while it is younger than
    /// [`REFRESH_AFTER`], else a new one. Concurrent callers past the bound
    /// sign once between them.
    pub(super) fn current(&self, now: Instant) -> Result<String, AppleKeyError> {
        let fresh =
            |signed: &Signed| now.saturating_duration_since(signed.signed_at) < REFRESH_AFTER;
        if let Some(signed) = self
            .current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|s| fresh(s))
        {
            return Ok(signed.jwt.clone());
        }
        let mut slot = self.current.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(signed) = slot.as_ref().filter(|s| fresh(s)) {
            return Ok(signed.jwt.clone());
        }
        let signed = self.sign(now)?;
        let jwt = signed.jwt.clone();
        *slot = Some(signed);
        Ok(jwt)
    }

    /// Replace `rejected`, which APNs answered `ExpiredProviderToken` to.
    ///
    /// When another send already replaced it, its replacement is returned and
    /// nothing is signed, so a burst of rejections signs one token.
    pub(super) fn renew(&self, rejected: &str, now: Instant) -> Result<Renewal, AppleKeyError> {
        let mut slot = self.current.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(signed) = slot.as_ref() {
            if signed.jwt != rejected {
                return Ok(Renewal::Renewed(signed.jwt.clone()));
            }
            if now.saturating_duration_since(signed.signed_at) < MIN_RESIGN_INTERVAL {
                return Ok(Renewal::TooYoung);
            }
        }
        let signed = self.sign(now)?;
        let jwt = signed.jwt.clone();
        *slot = Some(signed);
        Ok(Renewal::Renewed(jwt))
    }

    /// The id of the key the tokens are signed with, for a log line.
    pub(super) fn key_id(&self) -> &str {
        self.key.key_id()
    }

    fn sign(&self, now: Instant) -> Result<Signed, AppleKeyError> {
        let jwt = self.key.sign(&Claims {
            iss: self.key.team_id(),
            iat: Timestamp::now().epoch_seconds(),
        })?;
        Ok(Signed {
            jwt,
            signed_at: now,
        })
    }

    /// When the cached token was signed, for a test of the bounds.
    #[cfg(test)]
    pub(super) fn signed_at(&self) -> Option<Instant> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|signed| signed.signed_at)
    }

    /// Pretend the cached token was signed at `at`, for a test of the bounds.
    #[cfg(test)]
    pub(super) fn backdate(&self, at: Instant) {
        if let Some(signed) = self
            .current
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            signed.signed_at = at;
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::{decode_header, Algorithm};
    use serde_json::Value;

    use super::*;
    use crate::apple::tests::generated_p8;

    fn tokens() -> ProviderTokens {
        ProviderTokens::new(
            AppleP8Key::from_pem("TEAM123456", "KEY1234567", &generated_p8()).unwrap(),
        )
    }

    fn minutes(n: u64) -> Duration {
        Duration::from_secs(n * 60)
    }

    #[test]
    fn the_token_names_the_key_and_the_team_and_is_issued_now() {
        use base64::Engine;

        let jwt = tokens().current(Instant::now()).unwrap();
        let header = decode_header(&jwt).unwrap();
        assert_eq!(header.alg, Algorithm::ES256);
        assert_eq!(header.kid.as_deref(), Some("KEY1234567"));
        let claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["iss"], "TEAM123456");
        let iat = claims["iat"].as_i64().unwrap();
        assert!((Timestamp::now().epoch_seconds() - iat).abs() <= 5, "{iat}");
        assert_eq!(claims.as_object().unwrap().len(), 2, "{claims}");
    }

    #[test]
    fn the_token_is_reused_for_fifty_minutes_then_re_signed() {
        let tokens = tokens();
        let t0 = Instant::now();
        let first = tokens.current(t0).unwrap();
        assert_eq!(tokens.current(t0 + minutes(49)).unwrap(), first);
        // Re-signed past the bound: signed_at moves even when the iat second
        // (and so an RFC 6979 signature) happens to repeat.
        let _ = tokens.current(t0 + minutes(50)).unwrap();
        let after = tokens.current.read().unwrap().as_ref().unwrap().signed_at;
        assert_eq!(after, t0 + minutes(50));
    }

    #[test]
    fn a_rejected_token_younger_than_twenty_minutes_is_not_replaced() {
        let tokens = tokens();
        let t0 = Instant::now();
        let jwt = tokens.current(t0).unwrap();
        assert_eq!(
            tokens.renew(&jwt, t0 + minutes(19)).unwrap(),
            Renewal::TooYoung
        );
        let renewed = tokens.renew(&jwt, t0 + minutes(20)).unwrap();
        assert!(matches!(renewed, Renewal::Renewed(_)), "{renewed:?}");
        let signed_at = tokens.current.read().unwrap().as_ref().unwrap().signed_at;
        assert_eq!(signed_at, t0 + minutes(20));
    }

    #[test]
    fn a_token_already_replaced_by_another_send_is_handed_back_unsigned() {
        let tokens = tokens();
        let t0 = Instant::now();
        let stale = "a-token-another-send-already-replaced";
        let current = tokens.current(t0).unwrap();
        assert_eq!(
            tokens.renew(stale, t0 + minutes(30)).unwrap(),
            Renewal::Renewed(current)
        );
        let signed_at = tokens.current.read().unwrap().as_ref().unwrap().signed_at;
        assert_eq!(signed_at, t0, "nothing was signed");
    }
}

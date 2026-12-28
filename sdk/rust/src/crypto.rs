// SPDX-License-Identifier: MIT
use super::{Client, Error::Invalid, OfflineGrant, OfflineOptions, Result, Validation};
use aws_lc_rs::{hmac, signature};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::de::DeserializeOwned;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

const V2: &str = "rira_val_v2";
const V1: &str = "rira_val_v1";
const OFFLINE: &str = "rira_lic_v1";
const SPKI: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub(crate) fn public_key(input: &str) -> Result<[u8; 32]> {
    let body = input
        .strip_prefix("-----BEGIN PUBLIC KEY-----")
        .and_then(|pem| pem.strip_suffix("-----END PUBLIC KEY-----"))
        .unwrap_or(input);
    let encoded = body
        .split_whitespace()
        .collect::<String>()
        .replace('+', "-")
        .replace('/', "_");
    let bytes = decode(encoded.trim_end_matches('='))?;
    let raw = if bytes.len() == 44 {
        bytes
            .strip_prefix(SPKI)
            .ok_or(Invalid("Invalid Ed25519 SPKI"))?
    } else {
        &bytes
    };
    raw.try_into()
        .map_err(|_| Invalid("Invalid Ed25519 public key"))
}

fn decode(input: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| Invalid("Invalid base64url encoding"))
}

fn parse_date(date: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(date, &Rfc3339).map_err(|_| Invalid("Invalid token timestamp"))
}

impl Client {
    fn verify<'a, T: DeserializeOwned>(
        &self,
        token: &'a str,
        allowed: &[&str],
    ) -> Result<(&'a str, T)> {
        let key = self.key.as_ref().ok_or(Invalid("publicKey is required"))?;
        let mut parts = token.trim().split('.');
        let (Some(prefix), Some(payload), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Invalid("Invalid token format"));
        };
        if !allowed.contains(&prefix) {
            return Err(Invalid("Unexpected token prefix"));
        }
        let bytes = decode(payload)?;
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(&bytes, &decode(sig)?)
            .map_err(|_| Invalid("Invalid Ed25519 signature"))?;
        Ok((prefix, serde_json::from_slice(&bytes)?))
    }

    fn check_scope(
        &self,
        workspace: &str,
        product: &str,
        slug: &str,
        allow_missing_product: bool,
    ) -> Result<()> {
        if !self.config.workspace_id.is_empty() && workspace != self.config.workspace_id {
            return Err(Invalid("workspaceId mismatch"));
        }
        let expected = self.config.product_id.as_str();
        if !expected.is_empty()
            && product != expected
            && slug != expected
            && !(allow_missing_product && product.is_empty() && slug.is_empty())
        {
            return Err(Invalid("productId mismatch"));
        }
        Ok(())
    }

    /// Verify the signed payload, configured scope and time window. Check valid before granting access.
    pub fn verify_validation_token(&self, token: &str) -> Result<Validation> {
        let allowed: &[&str] = if self.config.allow_legacy_v1 {
            &[V2, V1]
        } else {
            &[V2]
        };
        let (prefix, claims) = self.verify::<Validation>(token, allowed)?;
        if claims.version.as_deref().unwrap_or(V1) != prefix
            || claims.license_key.as_deref().unwrap_or("").is_empty()
        {
            return Err(Invalid("Invalid signed validation claims"));
        }
        self.check_scope(
            claims.workspace_id.as_deref().unwrap_or(""),
            claims.product_id.as_deref().unwrap_or(""),
            claims.product_slug.as_deref().unwrap_or(""),
            prefix == V1
                || (!claims.valid && claims.reason.as_deref() == Some("license_not_found")),
        )?;
        let now = (self.config.now)();
        let issued = parse_date(&claims.issued_at)?;
        let expires = match claims.token_expires_at.as_deref() {
            Some(date) => parse_date(date)?,
            None if prefix == V1 => issued + Duration::minutes(5),
            None => return Err(Invalid("Missing tokenExpiresAt")),
        };
        let skew = Duration::seconds(30);
        if issued > now + skew || expires < issued || now > expires + skew {
            return Err(Invalid("Validation token outside validity window"));
        }
        Ok(claims)
    }

    /// Only the signed token inside a JSON .lic bundle is trusted.
    pub fn verify_offline_token(
        &self,
        input: &str,
        options: OfflineOptions<'_>,
    ) -> Result<OfflineGrant> {
        #[derive(serde::Deserialize)]
        struct Bundle {
            token: String,
        }
        let bundle;
        let token = if input.trim_start().starts_with('{') {
            bundle = serde_json::from_str::<Bundle>(input)?;
            bundle.token.as_str()
        } else {
            input
        };
        let (_, grant) = self.verify::<OfflineGrant>(token, &[OFFLINE])?;
        if grant.version != OFFLINE || !matches!(grant.status.as_str(), "ACTIVE" | "TRIAL") {
            return Err(Invalid("Invalid or inactive offline grant"));
        }
        self.check_scope(
            &grant.workspace_id,
            &grant.product_id,
            grant.product_slug.as_deref().unwrap_or(""),
            false,
        )?;
        let key = options.license_key.trim();
        if !key.is_empty() && !grant.license_key.eq_ignore_ascii_case(key) {
            return Err(Invalid("licenseKey mismatch"));
        }
        let bound = grant.device_fingerprint.as_deref().unwrap_or("");
        if bound != options.device_fingerprint.trim()
            && !(bound.is_empty() && options.allow_unbound_device)
        {
            return Err(Invalid("deviceFingerprint mismatch"));
        }
        let now = (self.config.now)();
        if options.check_clock.is_some_and(|check| !check(now)) {
            return Err(Invalid("Clock rollback detected"));
        }
        if grant
            .expires_at
            .as_deref()
            .map(parse_date)
            .transpose()?
            .is_some_and(|expiry| expiry <= now)
        {
            return Err(Invalid("Expired offline grant"));
        }
        Ok(grant)
    }
}

/// Verify X-Rira-Signature on the original HTTP body, before parsing JSON.
pub fn verify_webhook_signature(secret: &str, timestamp: &str, body: &[u8], header: &str) -> bool {
    let Some(tag) = header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let mut expected = [0; 32];
    if secret.is_empty()
        || timestamp.is_empty()
        || hex::decode_to_slice(tag, &mut expected).is_err()
    {
        return false;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(
        &key,
        &[timestamp.as_bytes(), b".", body].concat(),
        &expected,
    )
    .is_ok()
}

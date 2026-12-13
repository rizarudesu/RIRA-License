// SPDX-License-Identifier: MIT
use serde::Deserialize;
use std::{collections::HashMap, time::Duration};
use time::OffsetDateTime;

pub struct Config {
    pub base_url: String,
    /// Product UUID or a slug on single-workspace Community servers.
    pub product_id: String,
    pub workspace_id: String,
    /// A pinned key enables automatic signed online validation.
    pub public_key: String,
    pub allow_legacy_v1: bool,
    pub timeout: Duration,
    pub now: fn() -> OffsetDateTime,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            product_id: String::new(),
            workspace_id: String::new(),
            public_key: String::new(),
            allow_legacy_v1: false,
            timeout: Duration::from_secs(10),
            now: OffsetDateTime::now_utc,
        }
    }
}

/// The fingerprint is required for activate/deactivate. Empty strings omit optional fields.
#[derive(Default, Clone, Copy)]
pub struct LicenseRequest<'a> {
    pub license_key: &'a str,
    pub device_fingerprint: &'a str,
    pub device_name: &'a str,
    pub activation_token: &'a str,
    /// Only sent during validation. Some(false) prevents automatic binding.
    pub auto_activate: Option<bool>,
    /// Leave empty for a fresh random nonce during signed validation.
    pub nonce: &'a str,
}

#[derive(Default)]
pub struct OfflineOptions<'a> {
    pub license_key: &'a str,
    pub device_fingerprint: &'a str,
    pub allow_unbound_device: bool,
    /// Return false to reject a clock rollback.
    pub check_clock: Option<&'a dyn Fn(OffsetDateTime) -> bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyInfo {
    pub algorithm: String,
    pub key_id: String,
    pub workspace_id: Option<String>,
    pub public_key: String,
    pub public_key_pem: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceActivation {
    pub bound: bool,
    pub activations_used: i32,
    pub activations_max: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Validation {
    pub version: Option<String>,
    pub valid: bool,
    pub license_key: Option<String>,
    pub workspace_id: Option<String>,
    pub product_id: Option<String>,
    pub product_slug: Option<String>,
    pub status: Option<String>,
    pub license_type: Option<String>,
    pub device_activation: DeviceActivation,
    pub device_fingerprint: Option<String>,
    pub entitlements: Vec<String>,
    pub expires_at: Option<String>,
    pub reason: Option<String>,
    pub nonce: Option<String>,
    pub issued_at: String,
    pub token_expires_at: Option<String>,
    pub key_id: String,
    pub token: Option<String>,
    pub activation_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineGrant {
    pub version: String,
    pub grant_id: String,
    pub key_id: String,
    pub workspace_id: String,
    pub product_id: String,
    pub product_slug: Option<String>,
    pub product_name: Option<String>,
    pub license_id: String,
    pub license_key: String,
    pub license_type: String,
    pub status: String,
    pub device_fingerprint: Option<String>,
    pub activations_max: i32,
    pub entitlements: Vec<String>,
    pub customer_name: Option<String>,
    pub customer_email: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub issued_at: String,
    pub expires_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct License {
    pub id: String,
    pub product_id: String,
    pub license_key: String,
    pub license_type: String,
    pub status: String,
    pub activations_max: i32,
    pub activations_used: i32,
    pub entitlements: Vec<String>,
    pub expires_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Activation {
    pub id: String,
    pub license_id: String,
    pub device_fingerprint: String,
    pub device_name: String,
    pub last_validated_at: String,
    pub created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivateResult {
    pub activated: bool,
    pub activation: Activation,
    pub license: License,
    pub activation_token: Option<String>,
}

#[derive(Deserialize)]
pub struct DeactivateResult {
    pub deactivated: bool,
    pub license: License,
}

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("HTTP {status}: {message}")]
    Api {
        status: u16,
        message: String,
        code: Option<String>,
        fields: HashMap<String, String>,
    },
    #[error(transparent)]
    Transport(#[from] ureq::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

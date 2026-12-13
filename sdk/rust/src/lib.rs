// SPDX-License-Identifier: MIT
//! Blocking RiraLicense client. Supply a pinned public key for signed validation.
mod crypto;
mod types;
pub use crypto::verify_webhook_signature;
pub use types::*;

use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::HashMap;

pub type Result<T> = std::result::Result<T, Error>;

pub struct Client {
    config: Config,
    http: ureq::Agent,
    key: Option<[u8; 32]>,
    tokens: HashMap<(String, String), String>,
}

impl Client {
    pub fn new(mut config: Config) -> Result<Self> {
        config.base_url = config.base_url.trim().trim_end_matches('/').to_owned();
        config.product_id = config.product_id.trim().to_owned();
        config.workspace_id = config.workspace_id.trim().to_owned();
        let input = config.public_key.trim();
        let key = (!input.is_empty())
            .then(|| crypto::public_key(input))
            .transpose()?;
        let http = ureq::Agent::config_builder()
            .timeout_global(Some(config.timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            config,
            http,
            key,
            tokens: HashMap::new(),
        })
    }

    fn url(&self, action: &str) -> Result<String> {
        if self.config.base_url.is_empty() {
            return Err(Error::Invalid("baseUrl is required"));
        }
        Ok(format!("{}/api/v1/{action}", self.config.base_url))
    }

    pub fn get_public_key(&self) -> Result<PublicKeyInfo> {
        let mut request = self.http.get(self.url("public-key")?);
        if !self.config.workspace_id.is_empty() {
            request = request.query("workspaceId", &self.config.workspace_id);
        } else if !self.config.product_id.is_empty() {
            request = request.query("productId", &self.config.product_id);
        }
        response(request.call()?)
    }

    fn post<T: DeserializeOwned>(&self, action: &str, body: Value) -> Result<T> {
        response(self.http.post(self.url(action)?).send_json(body)?)
    }

    fn body(&self, req: LicenseRequest<'_>, action: &str) -> Result<Value> {
        if self.config.product_id.is_empty() || req.license_key.trim().is_empty() {
            return Err(Error::Invalid("productId and licenseKey are required"));
        }
        let id = binding(req);
        let mut body = json!({"productId": self.config.product_id, "licenseKey": id.0});
        if !id.1.is_empty() {
            body["deviceFingerprint"] = json!(id.1);
        } else if action != "validate" {
            return Err(Error::Invalid("deviceFingerprint is required"));
        }
        if action != "deactivate" && !req.device_name.trim().is_empty() {
            body["deviceName"] = json!(req.device_name.trim());
        }
        if !req.activation_token.trim().is_empty() {
            body["activationToken"] = json!(req.activation_token.trim());
        } else if let Some(proof) = self.tokens.get(&id) {
            body["activationToken"] = json!(proof);
        }
        Ok(body)
    }

    fn remember(&mut self, req: LicenseRequest<'_>, token: Option<&str>) {
        if let Some(proof) =
            token.filter(|t| !t.is_empty() && !req.device_fingerprint.trim().is_empty())
        {
            self.tokens.insert(binding(req), proof.to_owned());
        }
    }

    pub fn activate(&mut self, req: LicenseRequest<'_>) -> Result<ActivateResult> {
        let result: ActivateResult = self.post("activate", self.body(req, "activate")?)?;
        if result.activated {
            self.remember(req, result.activation_token.as_deref());
        }
        Ok(result)
    }

    pub fn deactivate(&mut self, req: LicenseRequest<'_>) -> Result<DeactivateResult> {
        let result: DeactivateResult = self.post("deactivate", self.body(req, "deactivate")?)?;
        if result.deactivated {
            self.tokens.remove(&binding(req));
        }
        Ok(result)
    }

    pub fn validate(&mut self, req: LicenseRequest<'_>) -> Result<Validation> {
        let mut body = self.body(req, "validate")?;
        if let Some(auto) = req.auto_activate {
            body["autoActivate"] = json!(auto);
        }
        let mut nonce = req.nonce.trim().to_owned();
        if self.key.is_some() && nonce.is_empty() {
            let mut bytes = [0; 16];
            aws_lc_rs::rand::fill(&mut bytes)
                .map_err(|_| Error::Invalid("Nonce generation failed"))?;
            nonce = hex::encode(bytes);
        }
        if !nonce.is_empty() {
            body["nonce"] = json!(nonce);
        }
        let envelope: Value = self.post("validate", body)?;
        let result: Validation = if self.key.is_some() {
            let token = envelope["token"]
                .as_str()
                .ok_or(Error::Invalid("Missing signed token"))?;
            let mut claims = self.verify_validation_token(token)?;
            if envelope["valid"].as_bool() != Some(claims.valid) {
                return Err(Error::Invalid("valid mismatch"));
            }
            if !claims
                .license_key
                .as_deref()
                .unwrap_or("")
                .eq_ignore_ascii_case(req.license_key.trim())
            {
                return Err(Error::Invalid("licenseKey mismatch"));
            }
            let fp = req.device_fingerprint.trim();
            if !fp.is_empty() && claims.device_fingerprint.as_deref() != Some(fp) {
                return Err(Error::Invalid("deviceFingerprint mismatch"));
            }
            if (claims.version.as_deref() == Some("rira_val_v2") || claims.nonce.is_some())
                && claims.nonce.as_deref() != Some(&nonce)
            {
                return Err(Error::Invalid("nonce mismatch"));
            }
            claims.token = Some(token.to_owned());
            claims.activation_token = envelope["activationToken"].as_str().map(str::to_owned);
            claims
        } else {
            serde_json::from_value(envelope)?
        };
        if result.valid {
            self.remember(req, result.activation_token.as_deref());
        }
        Ok(result)
    }
}

fn binding(req: LicenseRequest<'_>) -> (String, String) {
    (
        req.license_key.trim().to_uppercase(),
        req.device_fingerprint.trim().to_owned(),
    )
}

fn response<T: DeserializeOwned>(mut response: ureq::http::Response<ureq::Body>) -> Result<T> {
    let status = response.status();
    let bytes = response.body_mut().read_to_vec()?;
    if !status.is_success() {
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        return Err(Error::Api {
            status: status.as_u16(),
            message: body["error"]
                .as_str()
                .unwrap_or("Request failed")
                .to_owned(),
            code: body["code"].as_str().map(str::to_owned),
            fields: serde_json::from_value(body["fields"].clone()).unwrap_or_default(),
        });
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn has_entitlement(entitlements: &[String], flag: &str) -> bool {
    entitlements.iter().any(|value| value == flag)
}

// SPDX-License-Identifier: MIT
use riralicense::*;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;
use time::OffsetDateTime;

fn vector(key: &str) -> String {
    let data: Value = serde_json::from_str(include_str!("../../testdata/tokens.json")).unwrap();
    data[key].as_str().unwrap().to_owned()
}

fn config() -> Config {
    Config {
        product_id: "studio".into(),
        workspace_id: "22222222-2222-4222-8222-222222222222".into(),
        public_key: vector("pem"),
        now: || OffsetDateTime::from_unix_timestamp(1795946460).unwrap(),
        ..Config::default()
    }
}

fn device() -> OfflineOptions<'static> {
    OfflineOptions {
        device_fingerprint: "device-01",
        license_key: " rira-test-1234-5678 ",
        ..OfflineOptions::default()
    }
}

#[test]
fn go_signatures_and_claims() -> Result<()> {
    for format in ["raw", "pem", "spki"] {
        let client = Client::new(Config {
            public_key: vector(format),
            ..config()
        })?;
        let input = json!({"token": vector("offline"), "payload":{"entitlements":["admin"]}});
        let grant = client.verify_offline_token(&input.to_string(), device())?;
        assert_eq!(grant.customer_name.as_deref(), Some("Zoë 王"));
        assert!(has_entitlement(&grant.entitlements, "pro_export"));
        assert!(!has_entitlement(&grant.entitlements, "admin"));
        assert!(client.verify_validation_token(&vector("validation"))?.valid);
        assert!(client.verify_validation_token(&vector("legacy")).is_err());
    }
    let legacy = Client::new(Config {
        allow_legacy_v1: true,
        ..config()
    })?;
    assert!(legacy.verify_validation_token(&vector("legacy"))?.valid);
    Ok(())
}

#[test]
fn rejects_bad_grants_and_tokens() -> Result<()> {
    let client = Client::new(config())?;
    assert!(client
        .verify_offline_token(&vector("offline"), OfflineOptions::default())
        .is_err());
    assert!(client
        .verify_offline_token(&vector("unbound"), device())
        .is_err());
    client.verify_offline_token(
        &vector("unbound"),
        OfflineOptions {
            allow_unbound_device: true,
            ..device()
        },
    )?;
    assert!(client
        .verify_offline_token(
            &vector("offline"),
            OfflineOptions {
                check_clock: Some(&|_| false),
                ..device()
            }
        )
        .is_err());
    let tampered = vector("offline").replacen(".ey", ".fy", 1);
    assert!(matches!(
        client.verify_offline_token(&tampered, device()),
        Err(Error::Invalid("Invalid Ed25519 signature"))
    ));
    for bad_config in [
        Config {
            workspace_id: "wrong".into(),
            ..config()
        },
        Config {
            product_id: "wrong".into(),
            ..config()
        },
        Config {
            now: || OffsetDateTime::from_unix_timestamp(1900000000).unwrap(),
            ..config()
        },
    ] {
        let bad = Client::new(bad_config)?;
        assert!(bad.verify_validation_token(&vector("validation")).is_err());
        assert!(bad
            .verify_offline_token(&vector("offline"), device())
            .is_err());
    }
    Ok(())
}

#[test]
fn webhook_matches_raw_body() {
    let check = |body: &[u8]| {
        verify_webhook_signature(
            &vector("webhookSecret"),
            &vector("webhookTimestamp"),
            body,
            &vector("webhookSignature"),
        )
    };
    assert!(check(vector("webhookBody").as_bytes()));
    assert!(!check(b"{}"));
}

#[test]
fn online_lifecycle() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}/", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let license = json!({"id":"L","productId":"studio","licenseKey":"RIRA-TEST-1234-5678","licenseType":"PERPETUAL","status":"ACTIVE","activationsMax":3,"activationsUsed":1,"entitlements":[]});
        let activation = json!({"id":"A","licenseId":"L","deviceFingerprint":"device-01","deviceName":"","lastValidatedAt":"now","createdAt":"now"});
        let signed = json!({"valid":true,"token":vector("validation"),"entitlements":["admin"]});
        let mut requests = Vec::new();
        for (code, payload) in [
            (
                200,
                json!({"algorithm":"Ed25519","keyId":"K","publicKey":vector("raw"),"publicKeyPem":vector("pem")}),
            ),
            (
                200,
                json!({"activated":true,"license":license,"activation":activation,"activationToken":"proof"}),
            ),
            (200, signed.clone()),
            (200, json!({"deactivated":true,"license":license})),
            (200, signed),
            (409, json!({"error":"No slots","code":"LIMIT"})),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut len = 0;
            for header in reader.by_ref().lines() {
                let header = header.unwrap().to_lowercase();
                if header.is_empty() {
                    break;
                }
                if let Some(size) = header.strip_prefix("content-length:") {
                    len = size.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            requests.push((
                line,
                serde_json::from_slice::<Value>(&body).unwrap_or_default(),
            ));
            let data = payload.to_string();
            write!(stream,"HTTP/1.1 {code} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",data.len()).unwrap();
        }
        requests
    });
    let mut client = Client::new(Config {
        base_url,
        ..config()
    })?;
    let req = LicenseRequest {
        license_key: device().license_key,
        device_fingerprint: "device-01",
        ..Default::default()
    };
    assert_eq!(client.get_public_key()?.public_key, vector("raw"));
    client.activate(req)?;
    let checked = client.validate(LicenseRequest {
        nonce: &"01".repeat(16),
        auto_activate: Some(false),
        ..req
    })?;
    assert_eq!(checked.entitlements, ["pro_export"]);
    client.deactivate(req)?;
    assert!(matches!(
        client.validate(req),
        Err(Error::Invalid("nonce mismatch"))
    ));
    assert!(matches!(
        client.activate(req),
        Err(Error::Api { status: 409, .. })
    ));
    let requests = server.join().unwrap();
    assert!(requests[0]
        .0
        .contains(&format!("public-key?workspaceId={}", config().workspace_id)));
    assert!(requests[1].0.starts_with("POST /api/v1/activate "));
    assert_eq!(requests[2].1["licenseKey"], "RIRA-TEST-1234-5678");
    assert_eq!(requests[2].1["autoActivate"], false);
    assert_eq!(requests[2].1["activationToken"], "proof");
    assert_eq!(requests[3].1["activationToken"], "proof");
    assert!(requests[4].1.get("activationToken").is_none());
    assert_eq!(requests[4].1["nonce"].as_str().unwrap().len(), 32);
    Ok(())
}

// SPDX-License-Identifier: MIT
use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

fn input(s: &str) -> RileStr {
    RileStr {
        data: s.as_ptr(),
        len: s.len(),
    }
}

#[test]
fn rejects_invalid_arguments() {
    let url = input("https://example.org");
    let id = input("id");
    let key = input("O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=");
    let null = RileStr {
        data: ptr::null(),
        len: 1,
    };
    let invalid = RileStr {
        data: [0xff].as_ptr(),
        len: 1,
    };
    unsafe {
        for bad in [null, invalid, input(""), input(" "), input("a\0b")] {
            assert!(rile_new(url, id, id, bad).is_null());
            assert!(rile_new(url, bad, id, key).is_null());
            assert!(rile_new(url, id, bad, key).is_null());
        }
        assert!(rile_new(input("http://example.org"), id, id, key).is_null());
        assert!(rile_new(url, id, id, id).is_null());
        let handle = rile_new(url, id, id, key);
        assert!(!handle.is_null());
        assert_eq!(
            rile_check(ptr::null_mut(), id, id, id, id),
            INVALID_ARGUMENT
        );
        assert_eq!(rile_check(handle, id, id, input(""), id), INVALID_ARGUMENT);
        assert_eq!(rile_check(handle, id, id, id, null), INVALID_ARGUMENT);
        let mut written = 5;
        assert_eq!(
            rile_activate(
                handle,
                id,
                id,
                ptr::null_mut(),
                TOKEN_CAPACITY,
                &mut written
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(written, 0);
        assert_eq!(
            rile_activate(handle, id, id, ptr::null_mut(), 0, ptr::null_mut()),
            INVALID_ARGUMENT
        );
        rile_free(handle);
        rile_free(ptr::null_mut());
    }
}

#[test]
fn activation_and_signed_checks() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let signer = Ed25519KeyPair::generate().unwrap();
    // Inject a loopback SDK client directly; production construction requires HTTPS.
    let mut client = RileClient(
        Client::new(Config {
            base_url: format!("http://{}", server.local_addr().unwrap()),
            workspace_id: "workspace".into(),
            product_id: "product".into(),
            public_key: B64.encode(signer.public_key().as_ref()),
            ..Default::default()
        })
        .unwrap(),
    );
    let worker = thread::spawn(move || {
        for case in [
            "activate",
            "allowed",
            "missing",
            "invalid",
            "unbound",
            "replay",
            "unsigned",
            "info",
            "perpetual",
            "deactivate",
        ] {
            let (mut socket, _) = server.accept().unwrap();
            let mut reader = BufReader::new(&socket);
            let mut route = String::new();
            reader.read_line(&mut route).unwrap();
            let mut size = 0;
            for line in reader.by_ref().lines() {
                let line = line.unwrap().to_ascii_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(n) = line.strip_prefix("content-length:") {
                    size = n.trim().parse().unwrap();
                }
            }
            let mut buf = vec![0; size];
            reader.read_exact(&mut buf).unwrap();
            let req: Value = serde_json::from_slice(&buf).unwrap();
            assert_eq!(req["licenseKey"], "KEY");
            assert_eq!(req["deviceFingerprint"], "device");
            let payload = if case == "activate" {
                assert!(route.starts_with("POST /api/v1/activate "));
                json!({"activated":true,"activationToken":"proof",
                    "activation":{"id":"A","licenseId":"L","deviceFingerprint":"device","deviceName":"","lastValidatedAt":"now","createdAt":"now"},
                    "license":{"id":"L","productId":"product","licenseKey":"KEY","licenseType":"PERPETUAL","status":"ACTIVE","activationsMax":1,"activationsUsed":1,"entitlements":[]}})
            } else if case == "deactivate" {
                assert!(route.starts_with("POST /api/v1/deactivate "));
                assert_eq!(req["activationToken"], "proof");
                json!({"deactivated":true,"license":{"id":"L","productId":"product","licenseKey":"KEY","licenseType":"PERPETUAL","status":"ACTIVE","activationsMax":1,"activationsUsed":0,"entitlements":[]}})
            } else {
                assert!(route.starts_with("POST /api/v1/validate "));
                assert_eq!(req["activationToken"],"proof");
                assert_eq!(req["autoActivate"],false);
                let nonce = req["nonce"].as_str().unwrap();
                assert_eq!(nonce.len(),32);
                let now = OffsetDateTime::now_utc();
                let valid = case != "invalid";
                let claims = json!({"version":"rira_val_v2","valid":valid,"licenseKey":"KEY",
                    "workspaceId":"workspace","productId":"product","deviceFingerprint":"device",
                    "nonce":if case == "replay" {"old"} else {nonce},"keyId":"test",
                    "deviceActivation":{"bound":case != "unbound","activationsUsed":1,"activationsMax":1},
                    "expiresAt":if case == "info" {Some("2099-01-01T00:00:00Z")} else {None},
                    "issuedAt":now.format(&Rfc3339).unwrap(),
                    "tokenExpiresAt":(now + Duration::minutes(1)).format(&Rfc3339).unwrap(),
                    "entitlements":["export"]}).to_string();
                let signature = signer.sign(claims.as_bytes());
                let token = format!("rira_val_v2.{}.{}",B64.encode(claims.as_bytes()), B64.encode(signature.as_ref()));
                let mut envelope = json!({"valid":valid,"entitlements":["admin","export"]});
                if case != "unsigned" { envelope["token"] = json!(token); }
                envelope
            }.to_string();
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).unwrap();
        }
    });
    let mut buf = [0xa5; TOKEN_CAPACITY];
    let mut written = 1;
    let key = input("KEY");
    let fp = input("device");
    unsafe {
        assert_eq!(
            rile_activate(
                &mut client,
                key,
                fp,
                buf.as_mut_ptr(),
                buf.len() - 1,
                &mut written
            ),
            BUFFER_TOO_SMALL
        );
        assert_eq!(written, 0);
        assert_eq!(
            rile_activate(
                &mut client,
                key,
                fp,
                buf.as_mut_ptr(),
                buf.len(),
                &mut written
            ),
            OK
        );
        assert_eq!(&buf[..written], b"proof");
        assert_eq!(buf[written], 0xa5);
        let token = RileStr {
            data: buf.as_ptr(),
            len: written,
        };
        for (flag, status) in [
            ("export", OK),
            ("admin", NO_ENTITLEMENT),
            ("export", DENIED),
            ("export", UNBOUND),
            ("export", INVALID_RESPONSE),
            ("export", INVALID_RESPONSE),
        ] {
            assert_eq!(rile_check(&mut client, key, fp, token, input(flag)), status);
        }
        let mut info = RileLicenseInfo {
            activations_used: 0,
            activations_max: 0,
            expires_at: [0; 64],
        };
        assert_eq!(rile_info(&mut client, key, fp, token, &mut info), OK);
        assert_eq!((info.activations_used, info.activations_max), (1, 1));
        assert_eq!(&info.expires_at[..21], b"2099-01-01T00:00:00Z\0");
        assert_eq!(rile_info(&mut client, key, fp, token, &mut info), OK);
        assert_eq!(info.expires_at, [0; 64]);
        assert_eq!(
            rile_info(&mut client, key, fp, input(""), &mut info),
            INVALID_ARGUMENT
        );
        assert_eq!(info.activations_max, 0);
        assert_eq!(
            rile_deactivate(&mut client, key, fp, input("")),
            INVALID_ARGUMENT
        );
        assert_eq!(rile_deactivate(&mut client, key, fp, token), OK);
    }
    worker.join().unwrap();
}

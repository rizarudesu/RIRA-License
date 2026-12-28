// SPDX-License-Identifier: MIT
//! Static C ABI for the blocking Rust SDK. See include/rile.h for ownership rules.
//!
//! Build from sdk/rust-ffi with Rust 1.88+:
//! ```sh
//! cargo test --locked
//! cargo build --locked --release  # target/release/librile.a
//! # Android: install the NDK, set ANDROID_NDK_HOME to its version directory.
//! cargo install cargo-ndk --locked
//! rustup target add aarch64-linux-android x86_64-linux-android
//! cargo ndk -t arm64-v8a -t x86_64 --platform 23 build --release --locked
//! ```
//! Link target/<Rust target>/release/librile.a into the matching JNI shared
//! library and add include/ to the C++ include path. Use a worker thread and
//! Android's INTERNET permission. Save the one-time proof securely; do not log
//! it or overwrite it on failure. Enforce premium operations on the server.
#![deny(unsafe_op_in_unsafe_fn)]

use riralicense::{has_entitlement, Client, Config, LicenseRequest};
use std::{
    ffi::c_int,
    panic::{self, AssertUnwindSafe},
    ptr, slice, str,
};

// Keep panics inside Rust. No failed operation grants access or returns a proof.
fn catch_unwind<T>(operation: impl FnOnce() -> T) -> std::thread::Result<T> {
    panic::catch_unwind(AssertUnwindSafe(operation))
}

const TOKEN_CAPACITY: usize = 256;
const OK: c_int = 0;
const ERROR: c_int = 1;
const INVALID_ARGUMENT: c_int = 2;
const BUFFER_TOO_SMALL: c_int = 3;
const TRANSPORT: c_int = 4;
const API: c_int = 5;
const INVALID_RESPONSE: c_int = 6;
const DENIED: c_int = 7;
const UNBOUND: c_int = 8;
const NO_ENTITLEMENT: c_int = 9;
const CONFLICT: c_int = 10;
const FORBIDDEN: c_int = 11;
const NO_TOKEN: c_int = 12;

fn sdk_error(error: riralicense::Error) -> c_int {
    use riralicense::Error::*;
    match error {
        Transport(_) => TRANSPORT,
        Api { status: 409, .. } => CONFLICT,
        Api { status: 403, .. } => FORBIDDEN,
        Api { .. } => API,
        Invalid(_) | Json(_) => INVALID_RESPONSE,
    }
}

fn status(f: impl FnOnce() -> Result<(), c_int>) -> c_int {
    match catch_unwind(f) {
        Ok(Ok(())) => OK,
        Ok(Err(code)) => code,
        Err(_) => ERROR,
    }
}

#[repr(C)]
pub struct RileLicenseInfo {
    activations_used: i32,
    activations_max: i32,
    expires_at: [u8; 64],
}

pub struct RileClient(Client);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RileStr {
    data: *const u8,
    len: usize,
}

impl RileStr {
    // Caller guarantees readable storage for the duration of this borrow.
    unsafe fn text(&self) -> Option<&str> {
        if self.data.is_null() || self.len == 0 || self.len > isize::MAX as usize {
            return None;
        }
        let bytes = unsafe { slice::from_raw_parts(self.data, self.len) };
        let text = str::from_utf8(bytes).ok()?;
        (!text.trim().is_empty() && !text.contains('\0')).then_some(text)
    }
}

/// # Safety
/// All input slices must be readable and immutable until the call returns.
#[no_mangle]
pub unsafe extern "C" fn rile_new(
    url: RileStr,
    workspace: RileStr,
    product: RileStr,
    public_key: RileStr,
) -> *mut RileClient {
    catch_unwind(|| {
        let url = unsafe { url.text()? };
        let uri = url.parse::<http::Uri>().ok()?;
        if uri.scheme_str() != Some("https")
            || uri.host()?.is_empty()
            || uri.authority()?.as_str().contains('@')
            || uri.query().is_some()
            || url.contains('#')
        {
            return None;
        }
        let client = Client::new(Config {
            base_url: url.into(),
            workspace_id: unsafe { workspace.text()? }.into(),
            product_id: unsafe { product.text()? }.into(),
            public_key: unsafe { public_key.text()? }.into(),
            ..Config::default()
        })
        .ok()?;
        Some(Box::into_raw(Box::new(RileClient(client))))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// # Safety
/// Pass NULL or a live handle from rile_new, exclusively, exactly once.
#[no_mangle]
pub unsafe extern "C" fn rile_free(client: *mut RileClient) {
    if !client.is_null() {
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(client) }));
    }
}

/// # Safety
/// Exclusively borrow a live handle. Inputs must be readable and immutable;
/// out (capacity bytes) and written must be writable, aligned and disjoint.
#[no_mangle]
pub unsafe extern "C" fn rile_activate(
    client: *mut RileClient,
    license: RileStr,
    fingerprint: RileStr,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    status(|| {
        if written.is_null() {
            return Err(INVALID_ARGUMENT);
        }
        unsafe { written.write(0) };
        // The server issues a proof only once, so don't activate on a short buffer.
        if capacity < TOKEN_CAPACITY {
            return Err(BUFFER_TOO_SMALL);
        }
        if out.is_null() {
            return Err(INVALID_ARGUMENT);
        }
        let client = unsafe { client.as_mut().ok_or(INVALID_ARGUMENT)? };
        let result = client
            .0
            .activate(LicenseRequest {
                license_key: unsafe { license.text().ok_or(INVALID_ARGUMENT)? },
                device_fingerprint: unsafe { fingerprint.text().ok_or(INVALID_ARGUMENT)? },
                ..Default::default()
            })
            .map_err(sdk_error)?;
        let token = result.activation_token.ok_or(NO_TOKEN)?;
        if !result.activated
            || token.trim().is_empty()
            || token.contains('\0')
            || token.len() > TOKEN_CAPACITY
        {
            return Err(INVALID_RESPONSE);
        }
        unsafe {
            ptr::copy_nonoverlapping(token.as_ptr(), out, token.len());
            written.write(token.len());
        }
        Ok(())
    })
}

/// # Safety
/// Exclusively borrow a live handle and keep all inputs readable and immutable.
#[no_mangle]
pub unsafe extern "C" fn rile_check(
    client: *mut RileClient,
    license: RileStr,
    fingerprint: RileStr,
    token: RileStr,
    entitlement: RileStr,
) -> c_int {
    status(|| {
        let flag = unsafe { entitlement.text() }.ok_or(INVALID_ARGUMENT)?;
        let claims = unsafe { validate(client, license, fingerprint, token) }?;
        if !has_entitlement(&claims.entitlements, flag) {
            return Err(NO_ENTITLEMENT);
        }
        Ok(())
    })
}

unsafe fn request<'a>(
    license: &'a RileStr,
    fingerprint: &'a RileStr,
    token: &'a RileStr,
) -> Result<LicenseRequest<'a>, c_int> {
    Ok(LicenseRequest {
        license_key: unsafe { license.text() }.ok_or(INVALID_ARGUMENT)?,
        device_fingerprint: unsafe { fingerprint.text() }.ok_or(INVALID_ARGUMENT)?,
        activation_token: unsafe { token.text() }.ok_or(INVALID_ARGUMENT)?,
        auto_activate: Some(false),
        ..Default::default()
    })
}

unsafe fn validate(
    client: *mut RileClient,
    license: RileStr,
    fingerprint: RileStr,
    token: RileStr,
) -> Result<riralicense::Validation, c_int> {
    let client = unsafe { client.as_mut() }.ok_or(INVALID_ARGUMENT)?;
    let req = unsafe { request(&license, &fingerprint, &token) }?;
    let claims = client.0.validate(req).map_err(sdk_error)?;
    if !claims.valid {
        return Err(DENIED);
    }
    if !claims.device_activation.bound {
        return Err(UNBOUND);
    }
    Ok(claims)
}

/// # Safety
/// Exclusively borrow a live handle. Inputs must stay readable and immutable.
/// `out` must be writable, aligned and disjoint from all inputs.
#[no_mangle]
pub unsafe extern "C" fn rile_info(
    client: *mut RileClient,
    license: RileStr,
    fingerprint: RileStr,
    token: RileStr,
    out: *mut RileLicenseInfo,
) -> c_int {
    status(|| {
        if out.is_null() {
            return Err(INVALID_ARGUMENT);
        }
        unsafe { out.write_bytes(0, 1) };
        let claims = unsafe { validate(client, license, fingerprint, token) }?;
        let mut info = RileLicenseInfo {
            activations_used: claims.device_activation.activations_used,
            activations_max: claims.device_activation.activations_max,
            expires_at: [0; 64],
        };
        let expiry = claims.expires_at.as_deref().unwrap_or("").as_bytes();
        if expiry.len() >= info.expires_at.len() || expiry.contains(&0) {
            return Err(INVALID_RESPONSE);
        }
        info.expires_at[..expiry.len()].copy_from_slice(expiry);
        unsafe { out.write(info) };
        Ok(())
    })
}

/// # Safety
/// Exclusively borrow a live handle and keep all inputs readable and immutable.
#[no_mangle]
pub unsafe extern "C" fn rile_deactivate(
    client: *mut RileClient,
    license: RileStr,
    fingerprint: RileStr,
    token: RileStr,
) -> c_int {
    status(|| {
        let client = unsafe { client.as_mut() }.ok_or(INVALID_ARGUMENT)?;
        let req = unsafe { request(&license, &fingerprint, &token) }?;
        if !client.0.deactivate(req).map_err(sdk_error)?.deactivated {
            return Err(DENIED);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;

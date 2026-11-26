//! Hex arguments from JavaScript, decoded into the bytes the core APIs take.

use alloc::{format, vec::Vec};

use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

use crate::primitives::bytes::zeroize_bytes;

/// Hex bytes of any length.
pub(crate) fn bytes_hex(value: &str, name: &str) -> Result<Vec<u8>, JsValue> {
    hex::decode(value).map_err(|error| JsValue::from_str(&format!("invalid {name}: {error}")))
}

/// Exactly `N` hex bytes. They are decoded in place, never through a heap
/// copy, and a partly decoded value is cleared before an error is returned.
pub(crate) fn fixed<const N: usize>(value: &str, name: &str) -> Result<[u8; N], JsValue> {
    let mut out = [0u8; N];
    match hex::decode_to_slice(value, &mut out) {
        Ok(()) => Ok(out),
        Err(error) => {
            zeroize_bytes(&mut out);
            Err(JsValue::from_str(&match error {
                hex::FromHexError::InvalidStringLength => format!("{name} must be {N} bytes"),
                other => format!("invalid {name}: {other}"),
            }))
        }
    }
}

pub(crate) fn fixed32(value: &str, name: &str) -> Result<[u8; 32], JsValue> {
    fixed(value, name)
}

/// A 32-byte secret (a private key or signing entropy), cleared when dropped.
pub(crate) fn secret32(value: &str, name: &str) -> Result<Zeroizing<[u8; 32]>, JsValue> {
    fixed(value, name).map(Zeroizing::new)
}

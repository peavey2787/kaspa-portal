// ═══════════════════════════════════════════════════════════════════════
// ECIES — Elliptic Curve Integrated Encryption Scheme
// ═══════════════════════════════════════════════════════════════════════
//
// Encrypt with a secp256k1 public key, decrypt with the corresponding
// private key.  Uses:
//   - ECDH (k256 scalar * point) for shared secret
//   - BLAKE2B-256 key derivation over the shared x-coordinate, bound to the
//     ephemeral public key and the recipient's x-only key
//   - AES-256-GCM for authenticated encryption
//
// Wire format:
//   [ephemeral_pubkey: 33 bytes compressed]
//   [nonce: 12 bytes]
//   [ciphertext + auth_tag: N + 16 bytes]
//
// Total overhead: 33 + 12 + 16 = 61 bytes over plaintext.

use alloc::vec::Vec;

use crate::primitives::{bytes::zeroize_bytes, hash::Blake2b256};
use aes_gcm::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    Aes256Gcm,
};
use k256::{
    elliptic_curve::sec1::{FromSec1Point, ToSec1Point},
    AffinePoint, ProjectivePoint, Scalar, Sec1Point, SecretKey,
};
use zeroize::Zeroize;

const KDF_DOMAIN: &[u8] = b"KaspaPortal-ECIES-v2";
const EPHEMERAL_LEN: usize = 33;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = EPHEMERAL_LEN + NONCE_LEN;

/// Encrypt plaintext for a recipient identified by their 32-byte x-only pubkey.
/// Returns the ciphertext in wire format (33 + 12 + N + 16 bytes).
///
/// `rng_bytes` must be 44 bytes of random data:
///   - bytes [0..32]:  ephemeral private key scalar
///   - bytes [32..44]: AES-GCM nonce
///
/// The caller provides randomness so this function stays no_std-friendly
/// (the ESP32 RNG is accessed at the caller level).
pub fn encrypt(
    recipient_xonly: &[u8; 32],
    plaintext: &[u8],
    rng_bytes: &[u8; 44],
) -> Result<Vec<u8>, &'static str> {
    // The recipient's x-only key is lifted with even Y; ECDH's x-coordinate is
    // the same for either Y, so any key with this x decrypts.
    let recipient = lift_x(recipient_xonly).ok_or("invalid recipient pubkey")?;
    let (scalar_bytes, nonce_bytes) = rng_bytes.split_at(32);
    let eph_sk = SecretKey::from_slice(scalar_bytes).map_err(|_| "bad ephemeral key")?;
    let mut eph_scalar: Scalar = *eph_sk.to_nonzero_scalar();
    let eph_pub = (ProjectivePoint::GENERATOR * eph_scalar)
        .to_affine()
        .to_sec1_point(true);
    let mut key = derive_key(
        &shared_x(recipient, &eph_scalar),
        eph_pub.as_bytes(),
        recipient_xonly,
    );
    eph_scalar.zeroize();
    let sealed = seal(&key, eph_pub.as_bytes(), nonce_bytes, plaintext);
    zeroize_bytes(&mut key);
    sealed
}

/// Decrypt ciphertext that was encrypted with `encrypt()`.
///
/// `private_key` is the 32-byte secret scalar corresponding to the
/// x-only pubkey used as `recipient_xonly` during encryption.
pub fn decrypt(private_key: &[u8; 32], ciphertext_wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    if ciphertext_wire.len() < HEADER_LEN + TAG_LEN {
        return Err("ciphertext too short");
    }
    let (eph_pub_bytes, rest) = ciphertext_wire.split_at(EPHEMERAL_LEN);
    let (nonce_bytes, encrypted) = rest.split_at(NONCE_LEN);
    let eph_encoded = Sec1Point::from_bytes(eph_pub_bytes).map_err(|_| "bad ephemeral pubkey")?;
    let eph_point: AffinePoint = Option::from(AffinePoint::from_sec1_point(&eph_encoded))
        .ok_or("invalid ephemeral point")?;

    let sk = SecretKey::from_slice(private_key).map_err(|_| "bad private key")?;
    let mut priv_scalar: Scalar = *sk.to_nonzero_scalar();
    let recipient_xonly = xonly(&(ProjectivePoint::GENERATOR * priv_scalar).to_affine());
    let mut key = derive_key(
        &shared_x(eph_point, &priv_scalar),
        eph_pub_bytes,
        &recipient_xonly,
    );
    priv_scalar.zeroize();
    let opened = open(&key, nonce_bytes, encrypted);
    zeroize_bytes(&mut key);
    opened
}

/// The ECDH shared x-coordinate `x(scalar · point)`; the encoded point that
/// held it is cleared before returning.
fn shared_x(point: AffinePoint, scalar: &Scalar) -> SharedX {
    let mut encoded = (ProjectivePoint::from(point) * *scalar)
        .to_affine()
        .to_sec1_point(true);
    let mut x = [0u8; 32];
    x.copy_from_slice(&encoded.as_bytes()[1..33]);
    encoded.zeroize();
    SharedX(x)
}

/// A shared ECDH x-coordinate, cleared when dropped.
struct SharedX([u8; 32]);

impl Drop for SharedX {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// `BLAKE2b-256(domain ‖ ephemeral_pub ‖ recipient_xonly ‖ shared_x)`: the
/// key commits to both public keys, so it is specific to this exchange.
fn derive_key(shared: &SharedX, eph_pub: &[u8], recipient_xonly: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(KDF_DOMAIN);
    hasher.update(eph_pub);
    hasher.update(recipient_xonly);
    hasher.update(&shared.0);
    hasher.finalize()
}

fn seal(
    key: &[u8; 32],
    eph_pub: &[u8],
    nonce_bytes: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let capacity = HEADER_LEN
        .checked_add(plaintext.len())
        .and_then(|length| length.checked_add(TAG_LEN))
        .ok_or("allocation failed")?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity)
        .map_err(|_| "allocation failed")?;
    out.extend_from_slice(eph_pub);
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(plaintext);
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let tag = cipher
        .encrypt_in_place_detached(
            GenericArray::from_slice(nonce_bytes),
            b"",
            &mut out[HEADER_LEN..],
        )
        .map_err(|_| "encryption failed")?;
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

fn open(key: &[u8; 32], nonce_bytes: &[u8], encrypted: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (ciphertext, tag) = encrypted.split_at(encrypted.len() - TAG_LEN);
    let mut buf = Vec::new();
    buf.try_reserve_exact(ciphertext.len())
        .map_err(|_| "allocation failed")?;
    buf.extend_from_slice(ciphertext);
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    cipher
        .decrypt_in_place_detached(
            GenericArray::from_slice(nonce_bytes),
            b"",
            &mut buf,
            GenericArray::from_slice(tag),
        )
        .map_err(|_| "decryption failed")?;
    Ok(buf)
}

fn xonly(point: &AffinePoint) -> [u8; 32] {
    let mut x = [0u8; 32];
    x.copy_from_slice(&point.to_sec1_point(true).as_bytes()[1..33]);
    x
}

/// Reconstruct AffinePoint from x-only 32 bytes (even Y assumed).
fn lift_x(x_bytes: &[u8; 32]) -> Option<AffinePoint> {
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02;
    compressed[1..33].copy_from_slice(x_bytes);
    let encoded = Sec1Point::from_bytes(compressed).ok()?;
    Option::from(AffinePoint::from_sec1_point(&encoded))
}

#[cfg(test)]
#[path = "unit_tests/ecies.rs"]
mod unit_tests;

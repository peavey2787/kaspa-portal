// Kaspa Portal — BIP32 key derivation
// License: GPL-3.0
//
// bip32.rs — Parse kpub, derive receive/change addresses.
// Pure Rust using k256 crate (no C, no ring).
// Hardened account-level BIP32 derivation and watch-only wallet model.

//! BIP-32 hierarchical key derivation and the watch-only wallet descriptor model.
#[cfg(not(feature = "std"))]
use crate::alloc_prelude::*;

use crate::wallet::derivation::bip32::{derive_child_pub, ExtendedPubKey, HARDENED_BIT};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::PublicKey;
use serde::{Deserialize, Serialize};

// ─── Data types ───

/// How a wallet's addresses commit to their keys. Chosen once, when the
/// wallet is created or imported, and shared by every receive and change
/// address so a spend never moves coins between formats.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AddressFormat {
    /// BIP44 P2PK (`kaspa:q…`): the address is the public key.
    #[default]
    Standard,
    /// KIP-22 P2SH (`kaspa:p…`): the chain sees a script hash until the
    /// first spend from an address reveals its key.
    HiddenKey,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct WalletData {
    /// The account key, or empty for a hidden-key wallet watched by an
    /// exported address batch.
    pub kpub: String,
    #[serde(default)]
    pub format: AddressFormat,
    /// The signer's account fingerprint (hex) for a batch-watched wallet, so a
    /// later batch from another account is refused.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_id: String,
    pub receive_addresses: Vec<String>,
    pub change_addresses: Vec<String>,
    /// Hidden-key wallets only: the x-only key (hex) behind each receive
    /// address, at the same index.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receive_keys: Vec<String>,
    /// Hidden-key wallets only: the x-only key (hex) behind each change
    /// address, at the same index.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub change_keys: Vec<String>,
    #[serde(default)]
    pub next_receive_index: usize,
    #[serde(default)]
    pub next_change_index: usize,
}

impl WalletData {
    /// The network prefix shared by every address this wallet derives.
    pub fn address_prefix(&self) -> Result<&str, String> {
        let first = self
            .receive_addresses
            .first()
            .ok_or_else(|| "Wallet has no receive address".to_string())?;
        crate::primitives::address::address_prefix(first)
    }
}

// ─── Extended public key ───

use crate::wallet::key::account::{
    encode_account_key_text, validate_account_key_payload, ACCOUNT_KEY_PAYLOAD_LEN,
    ACCOUNT_KEY_TEXT_LEN,
};

/// Decode `kpub1:` text, a Base58Check `kpub`, or an account-level BIP32
/// `xpub` to the canonical account-key payload.
pub fn decode_kpub_text(kpub_text: &str) -> Result<[u8; ACCOUNT_KEY_PAYLOAD_LEN], String> {
    let mut payload = [0u8; ACCOUNT_KEY_PAYLOAD_LEN];
    crate::wallet::key::xpub::decode_kpub_or_xpub(kpub_text.as_bytes(), &mut payload)
        .map(|_| payload)
        .map_err(|_| {
            "Account key must be canonical kpub1 text or an account-level BIP32 xpub".to_string()
        })
}

pub(super) fn canonical_kpub_text(
    payload: &[u8; ACCOUNT_KEY_PAYLOAD_LEN],
) -> Result<String, String> {
    let mut encoded = [0u8; ACCOUNT_KEY_TEXT_LEN];
    let length = encode_account_key_text(payload, &mut encoded)
        .ok_or_else(|| "Account-key payload is not canonical".to_string())?;
    core::str::from_utf8(&encoded[..length])
        .map(str::to_string)
        .map_err(|_| "Canonical account-key text is not UTF-8".to_string())
}

pub struct ExtPubKey {
    pub key: PublicKey,
    pub chain_code: [u8; 32],
    pub depth: u8,
}

impl ExtPubKey {
    /// Parse the canonical `kpub1:` account-key text format.
    pub fn from_kpub(kpub_text: &str) -> Result<Self, String> {
        let payload = decode_kpub_text(kpub_text)?;
        Self::from_raw_payload(&payload)
    }

    /// Parse the 78-byte account-key payload used by the binary QR envelope.
    pub fn from_raw_payload(payload: &[u8]) -> Result<Self, String> {
        if !validate_account_key_payload(payload) {
            return Err(format!(
                "Raw account-key payload is not canonical ({} bytes)",
                payload.len()
            ));
        }

        let depth = payload[4];
        let chain_code: [u8; 32] = payload[13..45].try_into().map_err(|_| "Bad chain code")?;
        let key_bytes = &payload[45..78];

        let key =
            PublicKey::from_sec1_bytes(key_bytes).map_err(|e| format!("Invalid pubkey: {}", e))?;

        Ok(Self {
            key,
            chain_code,
            depth,
        })
    }

    /// Derive a non-hardened child key from the compressed parent key and child index.
    pub fn derive_child(&self, index: u32) -> Result<Self, String> {
        if index & HARDENED_BIT != 0 {
            return Err("Cannot derive hardened child from public key".into());
        }
        let mut pubkey = [0u8; 33];
        pubkey.copy_from_slice(self.key.to_sec1_point(true).as_bytes());
        let parent = ExtendedPubKey {
            pubkey,
            chain_code: self.chain_code,
            depth: self.depth,
        };
        let child = derive_child_pub(&parent, index)
            .map_err(|_| format!("Child {index} has no valid public key"))?;
        let key = PublicKey::from_sec1_bytes(&child.pubkey)
            .map_err(|e| format!("Invalid child key: {}", e))?;
        Ok(Self {
            key,
            chain_code: child.chain_code,
            depth: child.depth,
        })
    }

    /// Get the x-only (Schnorr) public key bytes (32 bytes)
    pub fn x_only_bytes(&self) -> [u8; 32] {
        let point = self.key.to_sec1_point(true);
        let compressed = point.as_bytes(); // 33 bytes: [prefix][x]
        let mut x = [0u8; 32];
        x.copy_from_slice(&compressed[1..33]);
        x
    }
}

/// The x-only keys of `count` children of `chain_key`, starting at `start`.
pub(super) fn child_keys(
    chain_key: &ExtPubKey,
    start: u32,
    count: u32,
) -> Result<Vec<[u8; 32]>, String> {
    let end = start
        .checked_add(count)
        .filter(|end| *end <= HARDENED_BIT)
        .ok_or_else(|| "Address index exceeds the BIP32 range".to_string())?;
    (start..end)
        .map(|index| chain_key.derive_child(index).map(|key| key.x_only_bytes()))
        .collect()
}

/// The next index of a chain that already holds `held` addresses.
pub(super) fn next_index(held: usize) -> Result<u32, String> {
    u32::try_from(held).map_err(|_| "Address index exceeds the BIP32 range".to_string())
}

// ─── Import kpub ───

/// Addresses derived per chain when a wallet is imported.
pub(super) const IMPORT_DEPTH: u32 = 20;

/// Import kpub and derive addresses using the given prefix ("kaspa" or "kaspatest")
pub fn import_kpub(kpub_str: &str, prefix: &str) -> Result<WalletData, String> {
    let payload = decode_kpub_text(kpub_str)?;
    let xpub = ExtPubKey::from_raw_payload(&payload)?;
    // Both chains start at the same depth, so a wallet that has accumulated
    // change shows its full balance on first load.
    let mut wallet = WalletData {
        kpub: canonical_kpub_text(&payload)?,
        ..WalletData::default()
    };
    append_standard(&xpub, &mut wallet, IMPORT_DEPTH, IMPORT_DEPTH, prefix)?;
    Ok(wallet)
}

/// Import the 78-byte payload from the binary QR envelope and store its
/// canonical `kpub1:` text representation.
pub fn import_kpub_raw(raw_payload: &[u8], prefix: &str) -> Result<WalletData, String> {
    import_kpub(&kpub_text_from_raw(raw_payload)?, prefix)
}

/// The canonical `kpub1:` text of a 78-byte account-key payload.
pub(super) fn kpub_text_from_raw(raw_payload: &[u8]) -> Result<String, String> {
    let payload: &[u8; ACCOUNT_KEY_PAYLOAD_LEN] = raw_payload.try_into().map_err(|_| {
        format!(
            "Raw account-key payload must be {} bytes, got {}",
            ACCOUNT_KEY_PAYLOAD_LEN,
            raw_payload.len()
        )
    })?;
    // Validate the payload before storing its canonical text form.
    let _ = ExtPubKey::from_raw_payload(payload)?;
    let mut encoded = [0u8; ACCOUNT_KEY_TEXT_LEN];
    let encoded_len = encode_account_key_text(payload, &mut encoded)
        .ok_or_else(|| "Raw account-key payload is not canonical".to_string())?;
    core::str::from_utf8(&encoded[..encoded_len])
        .map(str::to_string)
        .map_err(|_| "Canonical account-key text is not UTF-8".to_string())
}

/// Derive additional receive and/or change addresses beyond what the
/// wallet currently holds. Called when all existing addresses are used
/// and the gap limit needs expanding.
///
/// `extra_receive`: number of new receive addresses to append.
/// `extra_change`: number of new change addresses to append.
///
/// Returns an updated WalletData with the new addresses appended in the
/// wallet's own format. A hidden-key wallet watched by an address batch has
/// no account key to derive from: it needs a new batch from its signer.
pub fn extend_addresses(
    wallet: &WalletData,
    extra_receive: u32,
    extra_change: u32,
    prefix: &str,
) -> Result<WalletData, String> {
    if wallet.kpub.is_empty() {
        return Err(
            "This wallet is watched by an address batch; export a new batch from the signer"
                .to_string(),
        );
    }
    let xpub = ExtPubKey::from_kpub(&wallet.kpub)?;
    let mut extended = wallet.clone();
    match wallet.format {
        AddressFormat::Standard => {
            append_standard(&xpub, &mut extended, extra_receive, extra_change, prefix)?;
        }
        AddressFormat::HiddenKey => super::hidden_key::append_derived(
            &xpub,
            &mut extended,
            extra_receive,
            extra_change,
            prefix,
        )?,
    }
    Ok(extended)
}

/// Append P2PK addresses to both chains, continuing after those held.
fn append_standard(
    xpub: &ExtPubKey,
    wallet: &mut WalletData,
    extra_receive: u32,
    extra_change: u32,
    prefix: &str,
) -> Result<(), String> {
    for (chain, addresses, extra) in [
        (0, &mut wallet.receive_addresses, extra_receive),
        (1, &mut wallet.change_addresses, extra_change),
    ] {
        let keys = child_keys(
            &xpub.derive_child(chain)?,
            next_index(addresses.len())?,
            extra,
        )?;
        addresses.extend(
            keys.iter()
                .map(|key| crate::primitives::address::encode_p2pk_address(key, prefix)),
        );
    }
    Ok(())
}

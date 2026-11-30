//! Hidden-key (KIP-22) watch-only wallets. Each address is P2SH over
//! `<P> OP_CHECKSIG`, so the watcher holds the x-only key behind every address
//! to recognize its coins and build their redeem scripts. The keys come either
//! from the KIP-22 account kpub, which reveals every key in the account, or
//! from a batch the signer exports, which reveals only the keys it lists.

#[cfg(not(feature = "std"))]
use crate::alloc_prelude::*;
use k256::PublicKey;
use serde::{Deserialize, Serialize};

use super::derivation::{
    canonical_kpub_text, child_keys, decode_kpub_text, kpub_text_from_raw, next_index,
    AddressFormat, ExtPubKey, WalletData, IMPORT_DEPTH,
};
use crate::wallet::derivation::kip22;

/// The most bytes an account fingerprint may carry.
const MAX_ACCOUNT_ID_BYTES: usize = 32;

/// Receive and change keys a signer exported for a hidden-key wallet. Each
/// chain's keys continue that chain at `*_start`; a chain with no keys may
/// give any start.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiddenKeyBatch {
    /// The signer's account fingerprint (hex).
    pub account_id: String,
    pub receive_start: u32,
    /// x-only keys (hex) at `receive_start`, `receive_start + 1`, …
    pub receive_keys: Vec<String>,
    pub change_start: u32,
    /// x-only keys (hex) at `change_start`, `change_start + 1`, …
    pub change_keys: Vec<String>,
}

/// Import the KIP-22 account kpub at m/22'/111111'/0'. It reveals every key in
/// the account, so a signer exports it only behind an explicit warning.
pub fn import_hidden_key_kpub(kpub_text: &str, prefix: &str) -> Result<WalletData, String> {
    let payload = decode_kpub_text(kpub_text)?;
    let xpub = ExtPubKey::from_raw_payload(&payload)?;
    let mut wallet = empty_wallet(canonical_kpub_text(&payload)?, String::new());
    append_derived(&xpub, &mut wallet, IMPORT_DEPTH, IMPORT_DEPTH, prefix)?;
    Ok(wallet)
}

/// Import the 78-byte payload of a KIP-22 account kpub.
pub fn import_hidden_key_kpub_raw(raw_payload: &[u8], prefix: &str) -> Result<WalletData, String> {
    import_hidden_key_kpub(&kpub_text_from_raw(raw_payload)?, prefix)
}

/// Start a wallet from the signer's first address batch; both chains start at 0.
pub fn import_hidden_key_batch(batch: &HiddenKeyBatch, prefix: &str) -> Result<WalletData, String> {
    if batch.receive_keys.is_empty() {
        return Err("An address batch needs at least one receive key".to_string());
    }
    let mut wallet = empty_wallet(String::new(), canonical_account_id(&batch.account_id)?);
    append_batch(&mut wallet, batch, prefix)?;
    Ok(wallet)
}

/// Append a later batch from the same signer account, continuing each chain.
pub fn append_hidden_key_batch(
    wallet: &WalletData,
    batch: &HiddenKeyBatch,
    prefix: &str,
) -> Result<WalletData, String> {
    if wallet.format != AddressFormat::HiddenKey || !wallet.kpub.is_empty() {
        return Err(
            "Only a hidden-key wallet watched by address batches takes a batch".to_string(),
        );
    }
    if canonical_account_id(&batch.account_id)? != wallet.account_id {
        return Err("This address batch is from a different signer account".to_string());
    }
    let mut extended = wallet.clone();
    append_batch(&mut extended, batch, prefix)?;
    Ok(extended)
}

/// Append KIP-22 addresses derived from the account key to both chains.
pub(super) fn append_derived(
    xpub: &ExtPubKey,
    wallet: &mut WalletData,
    extra_receive: u32,
    extra_change: u32,
    prefix: &str,
) -> Result<(), String> {
    let receive = xpub.derive_child(kip22::Chain::Receive.index())?;
    let keys = child_keys(
        &receive,
        next_index(wallet.receive_keys.len())?,
        extra_receive,
    )?;
    push_keys(
        &mut wallet.receive_addresses,
        &mut wallet.receive_keys,
        &keys,
        prefix,
    );
    let change = xpub.derive_child(kip22::Chain::Change.index())?;
    let keys = child_keys(&change, next_index(wallet.change_keys.len())?, extra_change)?;
    push_keys(
        &mut wallet.change_addresses,
        &mut wallet.change_keys,
        &keys,
        prefix,
    );
    Ok(())
}

fn empty_wallet(kpub: String, account_id: String) -> WalletData {
    WalletData {
        kpub,
        format: AddressFormat::HiddenKey,
        account_id,
        ..WalletData::default()
    }
}

fn append_batch(
    wallet: &mut WalletData,
    batch: &HiddenKeyBatch,
    prefix: &str,
) -> Result<(), String> {
    let receive = batch_keys(
        &batch.receive_keys,
        batch.receive_start,
        &wallet.receive_keys,
    )?;
    let change = batch_keys(&batch.change_keys, batch.change_start, &wallet.change_keys)?;
    push_keys(
        &mut wallet.receive_addresses,
        &mut wallet.receive_keys,
        &receive,
        prefix,
    );
    push_keys(
        &mut wallet.change_addresses,
        &mut wallet.change_keys,
        &change,
        prefix,
    );
    Ok(())
}

/// Decode a chain's batch keys, which must continue exactly where `held` ends.
fn batch_keys(keys: &[String], start: u32, held: &[String]) -> Result<Vec<[u8; 32]>, String> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    if next_index(held.len())? != start {
        return Err(format!(
            "Address batch starts at index {start}, but the wallet holds {} addresses on that chain",
            held.len()
        ));
    }
    keys.iter().map(|key| decode_xonly(key)).collect()
}

fn push_keys(addresses: &mut Vec<String>, held: &mut Vec<String>, keys: &[[u8; 32]], prefix: &str) {
    for key in keys {
        addresses.push(kip22::address(key, prefix));
        held.push(hex::encode(key));
    }
}

/// A 32-byte x-only key that names a point on secp256k1.
pub(super) fn decode_xonly(text: &str) -> Result<[u8; 32], String> {
    let key: [u8; 32] = hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("Address key {text} is not 32 bytes of hex"))?;
    let mut compressed = [0x02; 33];
    compressed[1..].copy_from_slice(&key);
    PublicKey::from_sec1_bytes(&compressed)
        .map(|_| key)
        .map_err(|_| format!("Address key {text} is not a secp256k1 point"))
}

fn canonical_account_id(text: &str) -> Result<String, String> {
    hex::decode(text)
        .ok()
        .filter(|bytes| (1..=MAX_ACCOUNT_ID_BYTES).contains(&bytes.len()))
        .map(hex::encode)
        .ok_or_else(|| "Account fingerprint must be 1 to 32 bytes of hex".to_string())
}

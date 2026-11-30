//! The one place a wallet's coins become transaction inputs. Every planner
//! that spends from a wallet goes through here, so a hidden-key (KIP-22)
//! wallet's coins are spent through its redeem script wherever they are used,
//! and every coin at a hidden-key address is spent together.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    chain::utxo::UtxoEntry,
    transaction::{builder::model::PlannedInput, mass::SignedInputShape},
    wallet::account::{AddressFormat, OwnedAddress, WalletData},
};

/// The inputs spending `utxos` from `wallet`. A standard wallet spends each
/// coin as P2PK; a hidden-key wallet refuses a coin at an address it does not
/// hold, since it has no redeem script for it.
pub fn wallet_inputs(
    wallet: &WalletData,
    utxos: Vec<UtxoEntry>,
) -> Result<Vec<PlannedInput>, String> {
    if wallet.format == AddressFormat::Standard {
        return Ok(utxos.into_iter().map(PlannedInput::p2pk).collect());
    }
    let owned = wallet.owned_scripts()?;
    utxos
        .into_iter()
        .map(|utxo| {
            let address = owned.get(&utxo.script_public_key).copied();
            hidden_key_input(utxo, address)
        })
        .collect()
}

/// Refuse a coin a hidden-key wallet holds no redeem script for, before a
/// planner prices a selection that could never be signed.
pub fn refuse_foreign_coins(wallet: &WalletData, utxos: &[UtxoEntry]) -> Result<(), String> {
    if wallet.format == AddressFormat::Standard {
        return Ok(());
    }
    let owned = wallet.owned_scripts()?;
    utxos
        .iter()
        .find(|utxo| !owned.contains_key(&utxo.script_public_key))
        .map_or(Ok(()), |utxo| Err(foreign_coin(utxo)))
}

fn foreign_coin(utxo: &UtxoEntry) -> String {
    format!(
        "UTXO {}:{} is not at an address of this wallet",
        utxo.tx_id, utxo.index
    )
}

fn hidden_key_input(
    utxo: UtxoEntry,
    address: Option<OwnedAddress>,
) -> Result<PlannedInput, String> {
    match address {
        Some(OwnedAddress {
            branch,
            index,
            hidden_key: Some(key),
        }) => Ok(PlannedInput::hidden_key(utxo, &key, branch, index)),
        _ => Err(foreign_coin(&utxo)),
    }
}

/// The signed shape of every input spending this wallet's coins.
#[must_use]
pub fn wallet_input_shape(wallet: &WalletData) -> SignedInputShape {
    match wallet.format {
        AddressFormat::Standard => SignedInputShape::P2PK,
        AddressFormat::HiddenKey => SignedInputShape::HIDDEN_KEY,
    }
}

/// Whether spending one coin at an address must spend all of them: the first
/// spend from a hidden-key address reveals its key for every coin left there.
#[must_use]
pub fn spends_whole_addresses(wallet: &WalletData) -> bool {
    wallet.format == AddressFormat::HiddenKey
}

/// `selected` plus every coin in `pool` at an address `selected` already
/// spends from, for a wallet that spends whole addresses.
pub fn with_address_siblings(
    wallet: &WalletData,
    mut selected: Vec<UtxoEntry>,
    pool: &[UtxoEntry],
) -> Vec<UtxoEntry> {
    if !spends_whole_addresses(wallet) {
        return selected;
    }
    let scripts = selected
        .iter()
        .map(|utxo| utxo.script_public_key.clone())
        .collect::<BTreeSet<_>>();
    let mut outpoints = selected
        .iter()
        .map(|utxo| (utxo.tx_id.clone(), utxo.index))
        .collect::<BTreeSet<_>>();
    for utxo in pool {
        if scripts.contains(&utxo.script_public_key)
            && outpoints.insert((utxo.tx_id.clone(), utxo.index))
        {
            selected.push(utxo.clone());
        }
    }
    selected
}

/// `utxos` ordered for a largest-first send, with the length of each prefix
/// that ends on a whole spending unit: one coin in a standard wallet, one
/// address in a wallet that spends whole addresses.
pub fn spending_units(
    wallet: &WalletData,
    mut utxos: Vec<UtxoEntry>,
) -> (Vec<UtxoEntry>, Vec<usize>) {
    crate::transaction::builder::selection::sort_largest_first(&mut utxos);
    if !spends_whole_addresses(wallet) {
        let boundaries = (1..=utxos.len()).collect();
        return (utxos, boundaries);
    }
    let mut groups: Vec<Vec<UtxoEntry>> = Vec::new();
    let mut group_of = BTreeMap::new();
    for utxo in utxos {
        let next = groups.len();
        let group = *group_of
            .entry(utxo.script_public_key.clone())
            .or_insert(next);
        if group == next {
            groups.push(Vec::new());
        }
        groups[group].push(utxo);
    }
    groups.sort_by_key(|group| {
        core::cmp::Reverse(
            group
                .iter()
                .fold(0u128, |sum, utxo| sum + u128::from(utxo.amount)),
        )
    });
    let mut ordered = Vec::new();
    let mut boundaries = Vec::with_capacity(groups.len());
    for group in groups {
        ordered.extend(group);
        boundaries.push(ordered.len());
    }
    (ordered, boundaries)
}

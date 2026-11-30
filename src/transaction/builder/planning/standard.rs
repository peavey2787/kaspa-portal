use crate::{
    chain::utxo::UtxoEntry,
    transaction::builder::{
        model::{PlannedOutput, UnsignedTransactionPlan},
        selection::checked_total,
    },
    wallet::account::{AddressFormat, WalletData},
};

use super::{amounts::checked_sum, calculate_change, wallet_coins::wallet_inputs};

pub fn plan_payment(
    wallet: &WalletData,
    selected: Vec<UtxoEntry>,
    mut recipients: Vec<PlannedOutput>,
    fee: u64,
) -> Result<UnsignedTransactionPlan, String> {
    let selected_total = checked_total(&selected)?;
    let spend_total = checked_sum(recipients.iter().map(|output| output.amount))?;
    let change = calculate_change(selected_total, spend_total, fee)?;

    if change > 0 {
        recipients.push(next_change_output(wallet, change)?);
    }

    Ok(UnsignedTransactionPlan::new(
        wallet_inputs(wallet, selected)?,
        recipients,
    ))
}

/// Merge `selected` into one output. A standard wallet merges into its first
/// receive address; a hidden-key wallet merges into its next change address,
/// since a receive address may already have revealed its key.
pub fn plan_consolidation(
    wallet: &WalletData,
    selected: Vec<UtxoEntry>,
    fee: u64,
) -> Result<UnsignedTransactionPlan, String> {
    let total = checked_total(&selected)?;
    let amount = total
        .checked_sub(fee)
        .ok_or_else(|| "Balance too low to cover fee".to_string())?;
    if amount == 0 {
        return Err("Balance too low to cover fee".into());
    }
    let output = match wallet.format {
        AddressFormat::Standard => first_receive_output(wallet, amount)?,
        AddressFormat::HiddenKey => next_change_output(wallet, amount)?,
    };
    Ok(UnsignedTransactionPlan::new(
        wallet_inputs(wallet, selected)?,
        vec![output],
    ))
}

/// `amount` to the wallet's next change address, hinted for the signer.
fn next_change_output(wallet: &WalletData, amount: u64) -> Result<PlannedOutput, String> {
    let address = wallet
        .change_addresses
        .get(wallet.next_change_index)
        .ok_or_else(|| "No more change addresses. Extend the wallet's addresses.".to_string())?;
    let script = crate::primitives::address::address_to_script_pubkey(address)?;
    let index = u32::try_from(wallet.next_change_index)
        .map_err(|_| "Change derivation index exceeds u32".to_string())?;
    Ok(PlannedOutput::new(amount, script).with_derivation(1, index))
}

fn first_receive_output(wallet: &WalletData, amount: u64) -> Result<PlannedOutput, String> {
    let address = wallet
        .receive_addresses
        .first()
        .ok_or_else(|| "Wallet has no receive address".to_string())?;
    let script = crate::primitives::address::address_to_script_pubkey(address)?;
    Ok(PlannedOutput::new(amount, script).with_derivation(0, 0))
}

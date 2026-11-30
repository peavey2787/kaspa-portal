use super::fee::DepositFeePolicy;
use crate::chain::utxo::UtxoEntry;
use crate::transaction::builder::planning::wallet_coins::with_address_siblings;
use crate::wallet::account::WalletData;

pub(super) struct SelectionResult {
    pub(super) selected: Vec<UtxoEntry>,
    pub(super) total: u64,
    pub(super) fee: u64,
    pub(super) target: u64,
    pub(super) used_manual_selection: bool,
}

/// Choose the deposit's funding coins, manually by index or largest-first,
/// then add the other coins at any hidden-key address the choice spends from.
pub(super) fn select(
    wallet: &WalletData,
    utxos: &[UtxoEntry],
    send_amount: u64,
    requested_fee: u64,
    utxo_indices_csv: &str,
    fee_policy: DepositFeePolicy,
) -> Result<SelectionResult, String> {
    let manual_indices = parse_manual_indices(utxo_indices_csv);
    let used_manual_selection = !manual_indices.is_empty();
    let chosen = if used_manual_selection {
        select_manual(utxos, &manual_indices)?
    } else {
        select_automatic(utxos, send_amount, requested_fee, fee_policy)?
    };
    let selected = with_address_siblings(wallet, chosen, utxos);
    let total = selected
        .iter()
        .try_fold(0u64, |total, utxo| checked_total(total, utxo.amount))?;
    // With no coins there is no input to price, so the request's own fee stands.
    let fee = if selected.is_empty() {
        requested_fee
    } else {
        requested_fee.max(fee_policy.calculate(selected.len() as u64)?)
    };
    Ok(SelectionResult {
        selected,
        total,
        fee,
        target: checked_target(send_amount, fee)?,
        used_manual_selection,
    })
}

fn parse_manual_indices(csv: &str) -> Vec<usize> {
    csv.split(',')
        .filter_map(|value| value.trim().parse().ok())
        .collect()
}

fn checked_target(send_amount: u64, fee: u64) -> Result<u64, String> {
    send_amount
        .checked_add(fee)
        .ok_or_else(|| "Send amount plus fee exceeds supported monetary range".to_string())
}

fn checked_total(total: u64, amount: u64) -> Result<u64, String> {
    total
        .checked_add(amount)
        .ok_or_else(|| "Selected UTXO total exceeds supported monetary range".to_string())
}

fn select_manual(utxos: &[UtxoEntry], indices: &[usize]) -> Result<Vec<UtxoEntry>, String> {
    indices
        .iter()
        .map(|&index| {
            utxos
                .get(index)
                .cloned()
                .ok_or_else(|| format!("UTXO index {} out of range (have {})", index, utxos.len()))
        })
        .collect()
}

/// The shortest largest-first prefix that covers the amount plus the fee its
/// own input count needs, or every coin when none does.
fn select_automatic(
    utxos: &[UtxoEntry],
    send_amount: u64,
    requested_fee: u64,
    fee_policy: DepositFeePolicy,
) -> Result<Vec<UtxoEntry>, String> {
    let mut selected = Vec::new();
    let mut total = 0u64;
    for utxo in utxos {
        total = checked_total(total, utxo.amount)?;
        selected.push(utxo.clone());
        let fee = requested_fee.max(fee_policy.calculate(selected.len() as u64)?);
        if total >= checked_target(send_amount, fee)? {
            break;
        }
    }
    Ok(selected)
}

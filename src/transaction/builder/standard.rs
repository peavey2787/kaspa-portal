use crate::{
    chain::utxo::UtxoEntry,
    network::client::NetworkClient,
    primitives::numeric::ceil_to_u64,
    transaction::builder::{
        model::{PlannedOutput, UnsignedTransactionPlan},
        planning::{amounts, wallet_coins::with_address_siblings},
        selection::select_explicit,
    },
    transaction::{interchange::pskt::pskb, mass::SignedInputShape},
    wallet::account::WalletData,
};

/// The feerate (sompi per gram) a send is priced at when the node gives no
/// estimate, and the rate an offline PSKB is priced at.
const DEFAULT_PLANNER_FEE_RATE: u64 = 110;
/// The highest node-reported feerate a plan is priced at. The node is
/// untrusted: an inflated estimate would otherwise spend the wallet as fee,
/// so a plan above this ceiling is refused rather than built.
pub(super) const MAXIMUM_PLANNER_FEE_RATE: u64 = 100 * DEFAULT_PLANNER_FEE_RATE;
const MINIMUM_PLANNER_FEE: u64 = 300_000;
/// The most UTXOs an automatic send spends.
const AUTOMATIC_SEND_INPUTS: usize = 8;

#[path = "standard/priced.rs"]
mod priced;
pub(super) use priced::{
    create_consolidation_from_utxos, create_send_from_utxos, create_send_selected_from_utxos,
    SendPricing,
};

pub async fn create_send(
    wallet: &WalletData,
    destination: &str,
    amount: u64,
    fee: u64,
    client: &NetworkClient,
) -> Result<String, String> {
    create_send_limited(
        wallet,
        destination,
        amount,
        fee,
        AUTOMATIC_SEND_INPUTS,
        client,
    )
    .await
}

pub async fn create_send_with_payload(
    wallet: &WalletData,
    destination: &str,
    amount: u64,
    requested_fee: u64,
    payload: &[u8],
    client: &NetworkClient,
) -> Result<String, String> {
    if payload.len() > crate::transaction::model::MAX_PAYLOAD_SIZE {
        return Err(format!(
            "transaction payload exceeds the {}-byte consensus limit",
            crate::transaction::model::MAX_PAYLOAD_SIZE
        ));
    }
    let prepared = prepare_send(wallet, destination, amount, requested_fee)?;
    let utxos = wallet_utxos(wallet, client).await?;
    let pricing = SendPricing {
        payload,
        fee_rate: planner_fee_rate(client).await?,
    };
    create_send_from_utxos(wallet, &prepared, pricing, utxos, AUTOMATIC_SEND_INPUTS)
}

pub async fn create_send_limited(
    wallet: &WalletData,
    destination: &str,
    amount: u64,
    fee: u64,
    max_inputs: usize,
    client: &NetworkClient,
) -> Result<String, String> {
    let prepared = prepare_send(wallet, destination, amount, fee)?;
    let utxos = wallet_utxos(wallet, client).await?;
    let pricing = SendPricing {
        payload: &[],
        fee_rate: planner_fee_rate(client).await?,
    };
    create_send_from_utxos(wallet, &prepared, pricing, utxos, max_inputs)
}

pub async fn create_send_selected(
    wallet: &WalletData,
    destination: &str,
    amount: u64,
    fee: u64,
    indices: &[usize],
    client: &NetworkClient,
) -> Result<String, String> {
    let prepared = prepare_send(wallet, destination, amount, fee)?;
    let utxos = wallet_utxos(wallet, client).await?;
    let selected = with_address_siblings(wallet, select_explicit(utxos.clone(), indices)?, &utxos);
    let pricing = SendPricing {
        payload: &[],
        fee_rate: planner_fee_rate(client).await?,
    };
    create_send_selected_from_utxos(wallet, &prepared, pricing, selected)
}

pub async fn create_consolidation(
    wallet: &WalletData,
    fee: u64,
    client: &NetworkClient,
) -> Result<String, String> {
    let utxos = wallet_utxos(wallet, client).await?;
    create_consolidation_from_utxos(wallet, fee, utxos, planner_fee_rate(client).await?)
}

/// Build a send from caller-chosen UTXOs without a node, priced at the
/// default planner feerate. A hidden-key wallet's caller passes every coin at
/// each address it spends from, since only it knows the wallet's coins.
pub fn create_pskb_with_utxos(
    wallet: &WalletData,
    destination: &str,
    amount: u64,
    requested_fee: u64,
    selected: Vec<UtxoEntry>,
) -> Result<String, String> {
    let prepared = prepare_send(wallet, destination, amount, requested_fee)?;
    let pricing = SendPricing {
        payload: &[],
        fee_rate: DEFAULT_PLANNER_FEE_RATE,
    };
    create_send_selected_from_utxos(wallet, &prepared, pricing, selected)
}

/// Every UTXO on the wallet's receive and change addresses.
async fn wallet_utxos(
    wallet: &WalletData,
    client: &NetworkClient,
) -> Result<Vec<UtxoEntry>, String> {
    let addresses = wallet
        .receive_addresses
        .iter()
        .chain(wallet.change_addresses.iter())
        .cloned()
        .collect::<Vec<_>>();
    crate::network::queries::utxos::fetch_for_addresses(client, &addresses).await
}

/// The node's normal-priority feerate, or the default when it gives none.
async fn planner_fee_rate(client: &NetworkClient) -> Result<u64, String> {
    let reported = crate::network::queries::fees::get(client)
        .await
        .ok()
        .and_then(|estimate| ceil_to_u64(estimate.normal_sompi_per_gram));
    bounded_planner_fee_rate(reported)
}

/// The rate a plan is priced at: the node's, unless it gave none (the
/// default) or one above [`MAXIMUM_PLANNER_FEE_RATE`] (refused).
pub(super) fn bounded_planner_fee_rate(reported: Option<u64>) -> Result<u64, String> {
    match reported {
        None => Ok(DEFAULT_PLANNER_FEE_RATE),
        Some(rate) if rate <= MAXIMUM_PLANNER_FEE_RATE => Ok(rate),
        Some(rate) => Err(format!(
            "the node's feerate of {rate} sompi/gram exceeds the {MAXIMUM_PLANNER_FEE_RATE} sompi/gram ceiling"
        )),
    }
}

#[derive(Clone, Debug)]
pub(super) struct PreparedSend {
    output: PlannedOutput,
    fee: u64,
}

impl PreparedSend {
    /// The least fee this send pays, whatever its mass.
    fn minimum_fee(&self) -> u64 {
        MINIMUM_PLANNER_FEE.max(self.fee)
    }
}

/// Validate a single-recipient send; the destination must be on the
/// wallet's own network.
pub(super) fn prepare_send(
    wallet: &WalletData,
    destination: &str,
    amount: u64,
    fee: u64,
) -> Result<PreparedSend, String> {
    validate_recipient_amount(amount)?;
    amounts::checked_required(amount, fee)?;
    let output = PlannedOutput::new(
        amount,
        crate::primitives::address::address_to_script_pubkey_on(
            destination,
            wallet.address_prefix()?,
        )?,
    );
    Ok(PreparedSend { output, fee })
}

fn encode_plan(plan: &UnsignedTransactionPlan) -> Result<String, String> {
    pskb::encode_plan(plan)
}

pub(super) fn validate_recipient_amount(amount: u64) -> Result<(), String> {
    if amount == 0 {
        return Err("amount must be > 0".into());
    }
    if amounts::is_dust(amount) {
        return Err(format!("amount too small ({} sompi)", amount));
    }
    Ok(())
}

/// The parts of a send its fee estimate prices: the payment, the requested
/// floor, the payload, the output scripts and how each input is signed.
#[derive(Clone, Copy, Debug)]
pub(super) struct SendShape<'a> {
    pub(super) amount: u64,
    pub(super) requested_fee: u64,
    pub(super) payload_len: usize,
    pub(super) output_script_lengths: &'a [usize],
    pub(super) input_shape: SignedInputShape,
}

/// The rate and shape a transaction's mass fee is priced at.
#[derive(Clone, Copy, Debug)]
pub(super) struct MassPricing {
    pub(super) input_shape: SignedInputShape,
    pub(super) payload_len: usize,
    pub(super) fee_rate: u64,
    pub(super) minimum_fee: u64,
}

/// Estimate the fee a single-recipient send from `selected` needs at
/// `fee_rate`, accounting for the storage mass of its change (or the whole
/// remainder, once that change is storage-dust).
pub(super) fn storage_mass_fee(
    selected: &[UtxoEntry],
    selected_total: u64,
    shape: SendShape<'_>,
    fee_rate: u64,
) -> Result<u64, String> {
    let SendShape {
        amount,
        requested_fee,
        payload_len,
        output_script_lengths,
        input_shape,
    } = shape;
    // Each pass lowers the change (raising its storage mass) until the fee
    // stops rising or the change turns into storage-dust; near that boundary
    // the steps shrink, so allow a generous (cheap, arithmetic-only) bound.
    const MAX_FEE_PASSES: usize = 256;

    let inputs = selected
        .iter()
        .map(|utxo| (utxo.amount, 1u64))
        .collect::<Vec<_>>();
    let minimum_fee = MINIMUM_PLANNER_FEE.max(requested_fee);
    // Preserve the planner's fail-closed monetary-range contract before any
    // selected-value short-circuit. An amount at (or too near) u64::MAX cannot
    // be paired with even the minimum fee without overflowing the supported
    // monetary range.
    let _ = amounts::checked_required(amount, minimum_fee)?;
    let available_fee = selected_total
        .checked_sub(amount)
        .ok_or_else(|| "Selected value is below payment amount".to_string())?;
    let mut fee = minimum_fee;
    let pricing = MassPricing {
        input_shape,
        payload_len,
        fee_rate,
        minimum_fee,
    };

    for _ in 0..MAX_FEE_PASSES {
        if fee > available_fee {
            return Ok(fee);
        }

        let change = available_fee - fee;
        if amounts::is_dust(change) {
            let required_no_change = required_mass_fee(
                &inputs,
                &[(amount, 1u64)],
                output_script_lengths
                    .get(..1)
                    .ok_or_else(|| "missing output script length for fee estimate".to_string())?,
                pricing,
            )?;

            // Omitting dust change means the complete input-minus-payment remainder
            // becomes the transaction fee. Return that actual fee when it satisfies
            // mass policy; otherwise return the larger requirement so the caller can
            // select additional inputs.
            return Ok(if available_fee >= required_no_change {
                available_fee
            } else {
                required_no_change
            });
        }

        let script_lengths = output_script_lengths
            .get(..2)
            .ok_or_else(|| "missing output script length for fee estimate".to_string())?;
        let required_fee = required_mass_fee(
            &inputs,
            &[(amount, 1u64), (change, 1u64)],
            script_lengths,
            pricing,
        )?;
        if required_fee <= fee {
            return Ok(fee);
        }
        fee = required_fee;
    }

    Err("payload-aware storage-mass fee calculation did not converge".into())
}

/// The fee `inputs` paying `outputs` need: the larger of their compute and
/// KIP-9 storage mass at the feerate, and never below the minimum fee.
pub(super) fn required_mass_fee(
    inputs: &[(u64, u64)],
    outputs: &[(u64, u64)],
    output_script_lengths: &[usize],
    pricing: MassPricing,
) -> Result<u64, String> {
    if output_script_lengths.len() != outputs.len() {
        return Err("missing output script length for fee estimate".into());
    }
    let effective_fee_rate = pricing
        .fee_rate
        .max(crate::transaction::mass::MIN_STANDARD_FEE_RATE_SOMPI_PER_GRAM);
    let (non_contextual_fee, _, _) =
        crate::transaction::mass::estimate_non_contextual_fee_for_shape(
            pricing.input_shape,
            inputs.len(),
            output_script_lengths,
            pricing.payload_len,
            effective_fee_rate,
        )?;
    let storage_mass = amounts::storage_mass_estimate(inputs, outputs)?;
    let storage_fee = storage_mass
        .checked_mul(effective_fee_rate)
        .ok_or_else(|| "Estimated storage fee exceeds supported range".to_string())?;
    Ok(non_contextual_fee.max(storage_fee).max(pricing.minimum_fee))
}

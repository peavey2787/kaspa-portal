use super::{
    fee::DepositFeePolicy,
    model::{CovenantBuildRequest, CovenantEncoding, CovenantFundingPolicy, KIP9_MIN_CHANGE_SOMPI},
    selection,
};
use crate::{
    contract::covenant::identity,
    network::{self, client::NetworkClient},
    primitives::address,
    transaction::{
        builder::planning::wallet_coins::{wallet_input_shape, wallet_inputs},
        interchange::pskt,
    },
    wallet::account::WalletData,
};

const MIN_GENESIS_SOMPI: u64 = 10_000_000;

pub(super) struct PreparedRequest {
    covenant_script: Vec<u8>,
    change_script: Vec<u8>,
    payload: Option<Vec<u8>>,
}

pub(crate) struct CovenantPlanInput<'a> {
    pub(crate) wallet: &'a WalletData,
    pub(crate) send_amount: u64,
    pub(crate) fee: u64,
    pub(crate) funding_policy: CovenantFundingPolicy,
    pub(crate) utxo_indices_csv: &'a str,
    pub(crate) encoding: CovenantEncoding<'a>,
    pub(crate) covenant_script: &'a [u8],
    pub(crate) change_script: &'a [u8],
    pub(crate) payload: Option<&'a [u8]>,
}

struct SelectedPlan {
    selected: Vec<crate::chain::utxo::UtxoEntry>,
    adjusted_send: u64,
    fee: u64,
}

pub async fn build(
    client: &NetworkClient,
    request: CovenantBuildRequest<'_>,
) -> Result<String, String> {
    build_with_binding(client, request)
        .await
        .map(|(wire, _)| wire)
}

/// Build a covenant PSKB and return the genesis covenant ID when the selected
/// encoding carries a bound genesis. This keeps the UI from recomputing the ID
/// from a potentially different UTXO selection.
pub async fn build_with_binding(
    client: &NetworkClient,
    request: CovenantBuildRequest<'_>,
) -> Result<(String, Option<[u8; 32]>), String> {
    let prepared = prepare_request(&request)?;
    let addresses = request
        .wallet
        .receive_addresses
        .iter()
        .chain(request.wallet.change_addresses.iter())
        .cloned()
        .collect::<Vec<_>>();
    let utxos = network::queries::utxos::fetch_for_addresses(client, &addresses).await?;
    encode_from_utxos_with_binding(
        CovenantPlanInput {
            wallet: request.wallet,
            send_amount: request.send_amount,
            fee: request.fee,
            funding_policy: request.funding_policy,
            utxo_indices_csv: request.utxo_indices_csv,
            encoding: request.encoding,
            covenant_script: &prepared.covenant_script,
            change_script: &prepared.change_script,
            payload: prepared.payload.as_deref(),
        },
        utxos,
    )
}

pub(super) fn prepare_request(
    request: &CovenantBuildRequest<'_>,
) -> Result<PreparedRequest, String> {
    let prefix = request.wallet.address_prefix()?;
    let covenant_script = address::address_to_script_pubkey_on(request.covenant_address, prefix)?;
    let change_script = address::address_to_script_pubkey_on(request.change_address, prefix)?;
    let payload = match request.encoding {
        CovenantEncoding::Payload { payload_hex, .. } => {
            Some(hex::decode(payload_hex).map_err(|error| format!("Bad payload hex: {error}"))?)
        }
        CovenantEncoding::BoundGenesis => None,
    };
    Ok(PreparedRequest {
        covenant_script,
        change_script,
        payload,
    })
}

#[cfg(test)]
pub(crate) fn encode_from_utxos(
    input: CovenantPlanInput<'_>,
    utxos: Vec<crate::chain::utxo::UtxoEntry>,
) -> Result<String, String> {
    encode_from_utxos_with_binding(input, utxos).map(|(wire, _)| wire)
}

fn encode_from_utxos_with_binding(
    input: CovenantPlanInput<'_>,
    mut utxos: Vec<crate::chain::utxo::UtxoEntry>,
) -> Result<(String, Option<[u8; 32]>), String> {
    crate::transaction::builder::selection::sort_for_display(&mut utxos);
    let plan = select_plan(&input, &utxos)?;
    let binding = genesis_binding(&input, &plan)?;
    let outputs = planned_outputs(&input, &plan, binding)?;
    let wire = encode_plan(&input, &plan, &outputs, binding)?;
    Ok((wire, binding.map(|(_, covenant_id)| covenant_id)))
}

fn select_plan(
    input: &CovenantPlanInput<'_>,
    utxos: &[crate::chain::utxo::UtxoEntry],
) -> Result<SelectedPlan, String> {
    let fee_policy = DepositFeePolicy::new(
        input.payload.map_or(0, |payload| payload.len() as u64),
        input.encoding.tag_genesis(),
        wallet_input_shape(input.wallet),
    );
    let selection::SelectionResult {
        selected,
        total,
        fee,
        target,
        used_manual_selection,
    } = selection::select(
        input.wallet,
        utxos,
        input.send_amount,
        input.fee,
        input.utxo_indices_csv,
        fee_policy,
    )?;
    let adjusted_send = adjusted_send(input, total, fee, target, used_manual_selection)?;
    Ok(SelectedPlan {
        selected,
        adjusted_send,
        fee,
    })
}

fn adjusted_send(
    input: &CovenantPlanInput<'_>,
    total: u64,
    fee: u64,
    target: u64,
    used_manual_selection: bool,
) -> Result<u64, String> {
    let may_adjust = used_manual_selection && input.funding_policy != CovenantFundingPolicy::Exact;
    let selected = selected_send_amount(input.send_amount, total, fee, target, may_adjust)?;
    let adjusted = apply_send_policies(input, selected, total, fee, used_manual_selection)?;
    validate_genesis_minimum(input, adjusted)?;
    Ok(adjusted)
}

/// Only a manual selection under a policy that allows it may deposit less
/// than was asked for.
fn selected_send_amount(
    requested: u64,
    total: u64,
    fee: u64,
    target: u64,
    may_adjust: bool,
) -> Result<u64, String> {
    if total >= target {
        return Ok(requested);
    }
    if total <= fee || !may_adjust {
        return Err(format!("Insufficient funds: {total} < {target}"));
    }
    let adjusted = total
        .checked_sub(fee)
        .ok_or("Covenant send adjustment underflow".to_string())?;
    Ok(adjusted)
}

fn apply_send_policies(
    input: &CovenantPlanInput<'_>,
    selected: u64,
    total: u64,
    fee: u64,
    used_manual_selection: bool,
) -> Result<u64, String> {
    let adjusted = apply_genesis_send_policy(input, selected, total, fee)?;
    apply_change_fold(
        input.funding_policy,
        adjusted,
        total,
        fee,
        used_manual_selection,
    )
}

fn apply_genesis_send_policy(
    input: &CovenantPlanInput<'_>,
    selected: u64,
    total: u64,
    fee: u64,
) -> Result<u64, String> {
    if !input.encoding.uses_tagged_genesis_policy() || input.send_amount != 0 || total <= fee {
        return Ok(selected);
    }
    total
        .checked_sub(fee)
        .ok_or("Covenant genesis adjustment underflow".to_string())
}

pub(super) fn apply_change_fold(
    policy: CovenantFundingPolicy,
    selected: u64,
    total: u64,
    fee: u64,
    used_manual_selection: bool,
) -> Result<u64, String> {
    if policy != CovenantFundingPolicy::FoldSubKip9Change || !used_manual_selection {
        return Ok(selected);
    }
    let change = total
        .checked_sub(selected)
        .and_then(|remaining| remaining.checked_sub(fee))
        .ok_or_else(|| "Covenant change arithmetic underflow".to_string())?;
    if change == 0 || change >= KIP9_MIN_CHANGE_SOMPI {
        return Ok(selected);
    }
    total
        .checked_sub(fee)
        .ok_or_else(|| "Covenant dust-fold arithmetic underflow".to_string())
}

fn validate_genesis_minimum(input: &CovenantPlanInput<'_>, adjusted: u64) -> Result<(), String> {
    if !input.encoding.uses_tagged_genesis_policy() || adjusted >= MIN_GENESIS_SOMPI {
        return Ok(());
    }
    Err(format!(
        "Genesis funding {} sompi ({:.4} KAS) is too small for a covenant thread. \
         Fund at least 0.1 KAS so the tagged output clears the storage-mass floor.",
        adjusted,
        adjusted as f64 / 1e8
    ))
}

fn genesis_binding(
    input: &CovenantPlanInput<'_>,
    plan: &SelectedPlan,
) -> Result<Option<(u16, [u8; 32])>, String> {
    input
        .encoding
        .tag_genesis()
        .then(|| {
            compute_genesis_binding(
                input.encoding,
                &plan.selected,
                plan.adjusted_send,
                input.covenant_script,
            )
        })
        .transpose()
}

fn planned_outputs(
    input: &CovenantPlanInput<'_>,
    plan: &SelectedPlan,
    binding: Option<(u16, [u8; 32])>,
) -> Result<Vec<pskt::pskb::PskbOutput>, String> {
    let total = crate::transaction::builder::selection::checked_total(&plan.selected)?;
    let change = total
        .checked_sub(plan.adjusted_send)
        .and_then(|remaining| remaining.checked_sub(plan.fee))
        .ok_or("Covenant output arithmetic underflow".to_string())?;
    let mut outputs = vec![pskt::pskb::PskbOutput {
        amount: plan.adjusted_send,
        script: input.covenant_script.to_vec(),
        covenant: binding,
        derivation_hint: None,
        bip32_derivations: None,
    }];
    if change > 0 {
        outputs.push(pskt::pskb::PskbOutput {
            amount: change,
            script: input.change_script.to_vec(),
            covenant: None,
            derivation_hint: None,
            bip32_derivations: None,
        });
    }
    Ok(outputs)
}

fn encode_plan(
    input: &CovenantPlanInput<'_>,
    plan: &SelectedPlan,
    outputs: &[pskt::pskb::PskbOutput],
    binding: Option<(u16, [u8; 32])>,
) -> Result<String, String> {
    let inputs = wallet_inputs(input.wallet, plan.selected.clone())?;
    match input.encoding {
        CovenantEncoding::Payload { .. } => {
            let payload = input
                .payload
                .ok_or("Covenant payload encoding requires payload bytes".to_string())?;
            pskt::pskb::encode_covenant_with_payload(&inputs, outputs, payload)
        }
        CovenantEncoding::BoundGenesis => {
            binding.ok_or("Bound genesis encoding requires a covenant binding".to_string())?;
            pskt::pskb::encode_covenant(&inputs, outputs)
        }
    }
}

fn compute_genesis_binding(
    encoding: CovenantEncoding<'_>,
    selected: &[crate::chain::utxo::UtxoEntry],
    adjusted_send: u64,
    covenant_script: &[u8],
) -> Result<(u16, [u8; 32]), String> {
    let funding = selected.first().ok_or("No UTXOs selected".to_string())?;
    let funding_txid = hex::decode(&funding.tx_id).map_err(|error| match encoding {
        CovenantEncoding::Payload { .. } => format!("Bad funding txid: {error}"),
        CovenantEncoding::BoundGenesis => format!("Bad txid: {error}"),
    })?;
    if funding_txid.len() != 32 {
        return Err(match encoding {
            CovenantEncoding::Payload { .. } => "funding txid not 32 bytes".to_string(),
            CovenantEncoding::BoundGenesis => "txid not 32 bytes".to_string(),
        });
    }

    let mut transaction_id = [0u8; 32];
    transaction_id.copy_from_slice(&funding_txid);
    let covenant_id = identity::covenant_id(
        identity::GenesisOutpoint {
            transaction_id,
            index: funding.index,
        },
        &[identity::AuthorizedOutput {
            index: 0,
            value: adjusted_send,
            spk_version: 0,
            spk_script: covenant_script,
        }],
    );

    Ok((0u16, covenant_id))
}

#![deny(warnings)]

mod funded_support;

use std::time::Duration;

use kaspa_portal::primitives::address::{address_to_script_pubkey, KaspaNetwork};
use kaspa_portal::{
    contract::script::p2sh::script_to_address,
    primitives::NetworkId,
    transaction::{
        builder::{
            planning::wallet_coins::wallet_inputs, CovenantBuildRequest, CovenantEncoding,
            CovenantFundingPolicy, MultisigConsolidationRequest, PskbGlobalPlan, PskbInputPlan,
            PskbOutputPlan, PskbPlan,
        },
        consensus::ConsensusTransaction,
        interchange::{
            kspt::{
                is_fully_signed, sign_transaction_account_multi_addr_with_entropy,
                sign_transaction_multisig_with_entropy, wire::Limits,
            },
            pskt::pipeline::sign_pskt,
        },
        model::{SigHashType, Transaction},
    },
    wallet::{
        key::xpub::{
            derive_and_serialize_kip22_kpub, import_xprv_with_metadata, serialize_account_kpub,
            ImportedAccountXprv, KPUB_MAX_LEN,
        },
        multisig::{build_redeem_script, MultisigDescriptor},
    },
    KaspaPortal,
};

use funded_support::{
    covenant_endpoint, covenant_network, covenant_network_name, deterministic_multisig_kpub,
    standard_endpoint, standard_network, standard_network_name, FUNDED_XPRV_ENV,
    MIN_FUNDED_BALANCE_SOMPI, MULTISIG_PRIORITY_FEE_SOMPI, PRIORITY_FEE_SOMPI, SPEND_AMOUNT_SOMPI,
};

fn funded_wallet(
    portal: &KaspaPortal,
) -> (
    ImportedAccountXprv,
    kaspa_portal::wallet::account::derivation::WalletData,
) {
    let xprv = std::env::var(FUNDED_XPRV_ENV).unwrap_or_else(|_| {
        panic!(
            "{FUNDED_XPRV_ENV} is required for funded E2E; provide the dedicated test account XPRV with at least 10 KAS on the selected funded network"
        )
    });
    let imported = import_xprv_with_metadata(xprv.as_bytes()).expect("import funded account XPRV");
    let mut encoded = [0u8; KPUB_MAX_LEN];
    let len = serialize_account_kpub(&imported.key, imported.parent_fingerprint, &mut encoded)
        .expect("serialize funded account kpub");
    let kpub = std::str::from_utf8(&encoded[..len]).expect("funded kpub UTF-8");
    let wallet = portal
        .wallet()
        .import_kpub(kpub)
        .expect("import funded wallet");
    (imported, wallet)
}

/// Sign every wallet input of `wire` with `sign` and merge the result.
fn sign_and_merge_with(
    wire: &str,
    network_name: &str,
    sign: impl FnOnce(&mut Transaction) -> usize,
) -> String {
    let network = KaspaNetwork::from_name(network_name).expect("known network");
    sign_pskt(wire, network, Limits::grammar(), |transaction| {
        assert!(
            sign(transaction) > 0,
            "funded transaction had no signable inputs"
        );
        assert!(
            is_fully_signed(transaction),
            "funded transaction is not fully signed"
        );
        Ok(())
    })
    .expect("merge signed KSPT into PSKB")
}

fn sign_and_merge(wire: &str, imported: &ImportedAccountXprv, network_name: &str) -> String {
    sign_and_merge_with(wire, network_name, |transaction| {
        sign_transaction_account_multi_addr_with_entropy(
            transaction,
            &imported.key,
            SigHashType::All,
            &[0x7au8; 32],
        )
        .expect("sign funded wallet inputs")
    })
}

fn fee_with_headroom(recommended_fee_sompi: u64) -> u64 {
    recommended_fee_sompi
        .saturating_add(recommended_fee_sompi / 10)
        .saturating_add(10_000)
}

fn next_adaptive_fee(current_fee: u64, recommended_fee_sompi: u64) -> u64 {
    fee_with_headroom(recommended_fee_sompi).max(current_fee.saturating_add(10_000))
}

async fn plan_signed_send_with_adaptive_fee(
    portal: &KaspaPortal,
    wallet: &kaspa_portal::wallet::account::derivation::WalletData,
    imported: &ImportedAccountXprv,
    destination: &str,
    amount: u64,
    payload: Option<&[u8]>,
    network_name: &str,
) -> (
    String,
    kaspa_portal::transaction::mass::TransactionAnalysis,
    u64,
) {
    let tx = portal.transaction();
    let mut fee = PRIORITY_FEE_SOMPI;
    for _ in 0..6 {
        let wire = match payload {
            Some(payload) => tx
                .plan_send_with_payload(wallet, destination, amount, fee, payload)
                .await
                .expect("plan funded send with payload"),
            None => tx
                .plan_send(wallet, destination, amount, fee)
                .await
                .expect("plan funded send"),
        };
        let signed_wire = sign_and_merge(&wire, imported, network_name);
        let analysis = tx
            .analyze(&signed_wire)
            .await
            .expect("analyze signed funded transaction");
        assert!(
            analysis.mass_valid(),
            "signed funded transaction exceeds mass limits"
        );
        if analysis.fee_sufficient() {
            return (signed_wire, analysis, fee);
        }
        fee = next_adaptive_fee(fee, analysis.recommended_fee_sompi);
    }
    panic!("could not converge on a sufficient live-network transaction fee after 6 attempts");
}

fn sign_multisig_and_merge(wire: &str, network_name: &str) -> String {
    sign_and_merge_with(wire, network_name, |transaction| {
        sign_transaction_multisig_with_entropy(
            transaction,
            &[([0x71u8; 64], true)],
            SigHashType::All,
            None,
            &[0x7bu8; 32],
        )
        .expect("sign deterministic 1-of-2 multisig fixture")
    })
}

async fn plan_multisig_spend_with_adaptive_fee(
    portal: &KaspaPortal,
    descriptor: &str,
    sources_json: &str,
    destination: &str,
    source_amount: u64,
    network_name: &str,
) -> (ConsensusTransaction, u64) {
    let tx = portal.transaction();
    let mut fee = MULTISIG_PRIORITY_FEE_SOMPI;
    for _ in 0..6 {
        let amount = source_amount
            .checked_sub(fee)
            .expect("multisig fixture amount exceeds adaptive fee");
        let wire = tx
            .plan_multisig_consolidation(MultisigConsolidationRequest {
                descriptor_text: descriptor,
                sources_json,
                destination_address: destination,
                amount,
                fee,
                cosigner: 0,
                change_index_hint: 0,
            })
            .await
            .expect("live plan_multisig_consolidation");
        let signed_wire = sign_multisig_and_merge(&wire, network_name);
        let analysis = tx
            .analyze(&signed_wire)
            .await
            .expect("analyze signed multisig transaction");
        assert!(
            analysis.mass_valid(),
            "signed multisig transaction exceeds mass limits"
        );
        if analysis.fee_sufficient() {
            return (
                tx.finalize(&signed_wire)
                    .expect("finalize fee-sufficient multisig transaction"),
                fee,
            );
        }
        fee = next_adaptive_fee(fee, analysis.recommended_fee_sompi);
    }
    panic!("could not converge on a sufficient multisig fee after 6 attempts");
}

async fn wait_for_output(portal: &KaspaPortal, address: &str, txid: &str) {
    for _ in 0..90 {
        let entries = portal
            .chain()
            .expect("chain")
            .utxos(address)
            .await
            .expect("poll funded-network UTXOs");
        if entries.iter().any(|entry| entry.tx_id == txid) {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("broadcast transaction {txid} did not appear at {address} within 90 seconds");
}

/// The node parsed the request and refused it on its merits: a malformed
/// request would fail to deserialize instead.
fn assert_node_refused(message: &str) {
    assert!(message.contains("RPC error:"), "{message}");
    assert!(
        !message.to_ascii_lowercase().contains("serializ"),
        "{message}"
    );
}

async fn broadcast_consensus(
    portal: &KaspaPortal,
    transaction: &ConsensusTransaction,
    destination: &str,
) -> String {
    let txid = portal
        .transaction()
        .broadcast(transaction)
        .await
        .expect("broadcast funded transaction");
    assert_eq!(txid.len(), 64, "node returned unexpected transaction id");
    wait_for_output(portal, destination, &txid).await;
    txid
}

fn multisig_fixture(network: NetworkId) -> (String, String) {
    let first = deterministic_multisig_kpub(0x71);
    let second = deterministic_multisig_kpub(0x72);
    let descriptor_text = format!("multi_hd45(1,{first},{second})");
    let descriptor = MultisigDescriptor::parse(&descriptor_text).expect("multisig descriptor");
    let keys = descriptor
        .public_keys_at(0, 0, 0)
        .expect("multisig receive keys");
    let redeem =
        build_redeem_script(descriptor.threshold(), &keys).expect("multisig redeem script");
    let address = script_to_address(&redeem, network.address_prefix()).expect("multisig address");
    (descriptor_text, address)
}

async fn assert_funded_balance(
    portal: &KaspaPortal,
    wallet: &kaspa_portal::wallet::account::derivation::WalletData,
) {
    let initial_balance = portal
        .wallet()
        .balance(wallet)
        .await
        .expect("funded wallet balance");
    assert!(
        initial_balance.total_sompi >= MIN_FUNDED_BALANCE_SOMPI,
        "funded E2E wallet has {} sompi; at least {} sompi (10 KAS) is required",
        initial_balance.total_sompi,
        MIN_FUNDED_BALANCE_SOMPI
    );
}

/// A hidden-key (KIP-22) wallet watched by its account kpub must spend through
/// the standard planner and get its change back at a hidden-key address the
/// chain also accepts a spend from, and its outputs must reveal no key.
#[tokio::test]
#[ignore = "Funded standard-network E2E: requires KASPA_PORTAL_E2E_XPRV with funds on the configured standard network"]
async fn rust_funded_hidden_key_spend() {
    const KIP22_SEED: [u8; 64] = [0x73; 64];
    let network = standard_network();
    let network_name = standard_network_name();
    let portal = KaspaPortal::builder()
        .network(network)
        .endpoint(standard_endpoint())
        .timeout_ms(15_000)
        .max_retries(3)
        .connect()
        .await
        .expect("connect funded E2E portal to public standard network");
    let (imported, wallet) = funded_wallet(&portal);
    assert_funded_balance(&portal, &wallet).await;

    let mut encoded = [0u8; KPUB_MAX_LEN];
    let len = derive_and_serialize_kip22_kpub(&KIP22_SEED, &mut encoded).expect("KIP-22 kpub");
    let hidden = portal
        .wallet()
        .import_hidden_key_kpub(std::str::from_utf8(&encoded[..len]).expect("KIP-22 kpub text"))
        .expect("hidden-key wallet");
    let address = hidden.receive_addresses[0].clone();

    let (funding_wire, _, _) = plan_signed_send_with_adaptive_fee(
        &portal,
        &wallet,
        &imported,
        &address,
        SPEND_AMOUNT_SOMPI,
        None,
        &network_name,
    )
    .await;
    let tx = portal.transaction();
    let funding = tx.finalize(&funding_wire).expect("finalize KIP-22 funding");
    let funding_txid = broadcast_consensus(&portal, &funding, &address).await;
    let coin = output_of(&portal, &address, &funding_txid).await;
    let xonly = hex::decode(&hidden.receive_keys[0]).expect("hidden key hex");
    assert!(!coin
        .script_public_key
        .windows(32)
        .any(|part| part == xonly.as_slice()));

    // Pay half away: the change returns to the wallet's hidden-key change address.
    let change_address = hidden.change_addresses[0].clone();
    let destination = wallet.receive_addresses[1].as_str();
    let payment_txid = spend_kip22(
        &portal,
        &network_name,
        &KIP22_SEED,
        &change_address,
        |fee| {
            tx.plan_from_utxos(
                &hidden,
                destination,
                coin.amount / 2,
                fee,
                vec![coin.clone()],
            )
            .expect("hidden-key payment")
        },
    )
    .await;

    // Sweep the change back: the change must be spendable too.
    let change = output_of(&portal, &change_address, &payment_txid).await;
    let change_input = wallet_inputs(&hidden, vec![change.clone()])
        .expect("hidden-key change input")
        .remove(0);
    let destination_script = address_to_script_pubkey(destination).expect("destination script");
    spend_kip22(&portal, &network_name, &KIP22_SEED, destination, |fee| {
        tx.pskb()
            .encode(&PskbPlan {
                global: PskbGlobalPlan::standard(),
                inputs: vec![PskbInputPlan::wallet(&change_input)],
                outputs: vec![PskbOutputPlan::plain(
                    change.amount - fee,
                    &destination_script,
                )],
            })
            .expect("hidden-key sweep")
    })
    .await;
}

/// The output of `txid` at `address`.
async fn output_of(
    portal: &KaspaPortal,
    address: &str,
    txid: &str,
) -> kaspa_portal::chain::utxo::UtxoEntry {
    portal
        .chain()
        .expect("chain")
        .utxos(address)
        .await
        .expect("hidden-key UTXOs")
        .into_iter()
        .find(|entry| entry.tx_id == txid)
        .expect("hidden-key output")
}

/// Sign and broadcast the wire `plan` builds, raising the fee until it suffices.
async fn spend_kip22(
    portal: &KaspaPortal,
    network_name: &str,
    seed: &[u8; 64],
    watched_address: &str,
    plan: impl Fn(u64) -> String,
) -> String {
    let tx = portal.transaction();
    let mut fee = MULTISIG_PRIORITY_FEE_SOMPI;
    for _ in 0..6 {
        let signed = sign_and_merge_with(&plan(fee), network_name, |transaction| {
            sign_transaction_multisig_with_entropy(
                transaction,
                &[(*seed, true)],
                SigHashType::All,
                None,
                &[0x7cu8; 32],
            )
            .expect("sign KIP-22 spend")
        });
        let analysis = tx.analyze(&signed).await.expect("analyze KIP-22 spend");
        assert!(analysis.mass_valid(), "KIP-22 spend exceeds mass limits");
        if analysis.fee_sufficient() {
            let finalized = tx.finalize(&signed).expect("finalize KIP-22 spend");
            return broadcast_consensus(portal, &finalized, watched_address).await;
        }
        fee = next_adaptive_fee(fee, analysis.recommended_fee_sompi);
    }
    panic!("could not converge on a sufficient KIP-22 fee after 6 attempts");
}

#[tokio::test]
#[ignore = "Funded standard-network E2E: requires KASPA_PORTAL_E2E_XPRV with funds on the configured standard network"]
async fn rust_funded_standard_network_transactions() {
    let network = standard_network();
    let network_name = standard_network_name();
    let portal = KaspaPortal::builder()
        .network(network)
        .endpoint(standard_endpoint())
        .timeout_ms(15_000)
        .max_retries(3)
        .connect()
        .await
        .expect("connect funded E2E portal to public standard network");
    let (imported, wallet) = funded_wallet(&portal);
    assert_funded_balance(&portal, &wallet).await;

    let tx = portal.transaction();
    let address_prefix = network.address_prefix();
    let destination = wallet.receive_addresses[1].as_str();

    let payload = format!("kaspa-portal-e2e-{network_name}");
    let (signed_payload_wire, analysis, payload_fee) = plan_signed_send_with_adaptive_fee(
        &portal,
        &wallet,
        &imported,
        destination,
        SPEND_AMOUNT_SOMPI,
        Some(payload.as_bytes()),
        &network_name,
    )
    .await;
    assert!(
        analysis.fee_sufficient(),
        "adaptive payload fee must be sufficient"
    );
    eprintln!(
        "funded {network_name} payload fee paid: {} sompi (recommended {} sompi)",
        analysis.fee_sompi, analysis.recommended_fee_sompi
    );

    let ordinary = tx
        .plan_send(&wallet, destination, SPEND_AMOUNT_SOMPI, payload_fee)
        .await
        .expect("live plan_send");
    assert!(tx.review(&ordinary, address_prefix).is_ok());

    let utxos = portal.wallet().utxos(&wallet).await.expect("funded UTXOs");
    assert!(!utxos.is_empty(), "funded wallet returned no UTXOs");
    let selected = tx
        .plan_selected_send(&wallet, destination, 20_000_000, payload_fee, &[0])
        .await
        .expect("live plan_selected_send");
    assert!(tx.review(&selected, address_prefix).is_ok());

    let signed_payload = tx
        .finalize(&signed_payload_wire)
        .expect("finalize analyzed payload transaction");
    let payload_txid = broadcast_consensus(&portal, &signed_payload, destination).await;
    assert_eq!(payload_txid.len(), 64);
    let replacement = tx
        .broadcast_replacement(&signed_payload)
        .await
        .expect_err("a confirmed transaction has nothing in the mempool to replace")
        .to_string();
    eprintln!("funded {network_name} replacement of a confirmed transaction: {replacement}");
    assert_node_refused(&replacement);

    let post_send_utxos = portal
        .wallet()
        .utxos(&wallet)
        .await
        .expect("post-send UTXOs");
    assert!(
        post_send_utxos.len() >= 2,
        "funded E2E requires at least two wallet UTXOs after the bootstrap self-payment"
    );
    let consolidation = tx
        .plan_consolidation(&wallet, payload_fee)
        .await
        .expect("live plan_consolidation");
    assert!(tx.review(&consolidation, address_prefix).is_ok());

    let (descriptor, multisig_address) = multisig_fixture(network);
    let (signed_multisig_funding, funding_analysis, _) = plan_signed_send_with_adaptive_fee(
        &portal,
        &wallet,
        &imported,
        &multisig_address,
        SPEND_AMOUNT_SOMPI,
        None,
        &network_name,
    )
    .await;
    eprintln!(
        "funded {network_name} multisig-funding fee paid: {} sompi (recommended {} sompi)",
        funding_analysis.fee_sompi, funding_analysis.recommended_fee_sompi
    );
    let multisig_funding_tx = tx
        .finalize(&signed_multisig_funding)
        .expect("finalize fee-sufficient multisig funding transaction");
    let multisig_txid = broadcast_consensus(&portal, &multisig_funding_tx, &multisig_address).await;
    let multisig_utxos = portal
        .chain()
        .expect("chain")
        .utxos(&multisig_address)
        .await
        .expect("live multisig UTXOs");
    let source = multisig_utxos
        .iter()
        .find(|entry| entry.tx_id == multisig_txid)
        .expect("new multisig UTXO");
    let sources_json = serde_json::to_string(&vec![serde_json::json!({
        "address": multisig_address,
        "tx_id": source.tx_id,
        "index": source.index
    })])
    .expect("multisig source JSON");
    let (multisig_spend, multisig_fee) = plan_multisig_spend_with_adaptive_fee(
        &portal,
        &descriptor,
        &sources_json,
        &wallet.receive_addresses[2],
        source.amount,
        &network_name,
    )
    .await;
    eprintln!("funded {network_name} multisig-spend fee: {multisig_fee} sompi");
    let recovered_txid =
        broadcast_consensus(&portal, &multisig_spend, &wallet.receive_addresses[2]).await;
    assert_eq!(recovered_txid.len(), 64);
    portal
        .disconnect()
        .expect("disconnect standard funded portal");
}

#[tokio::test]
#[ignore = "Funded covenant-network E2E: requires KASPA_PORTAL_E2E_XPRV with funds on the configured covenant network"]
async fn rust_funded_covenant_network_transactions() {
    let network = covenant_network();
    let portal = KaspaPortal::builder()
        .network(network)
        .endpoint(covenant_endpoint())
        .timeout_ms(15_000)
        .max_retries(3)
        .connect()
        .await
        .expect("connect funded E2E portal to public covenant network");
    let (_, wallet) = funded_wallet(&portal);
    assert_funded_balance(&portal, &wallet).await;

    let tx = portal.transaction();
    let address_prefix = network.address_prefix();
    let covenant_script = portal
        .contract()
        .covenant()
        .dms(&[0x11; 32], &[0x22; 32], 144);
    let covenant_address = portal
        .contract()
        .script()
        .p2sh_address(&covenant_script, address_prefix)
        .expect("covenant address");
    let change_address = wallet.change_addresses[0].as_str();
    let covenant_wire = tx
        .plan_covenant(CovenantBuildRequest {
            wallet: &wallet,
            covenant_address: &covenant_address,
            send_amount: 50_000_000,
            fee: PRIORITY_FEE_SOMPI,
            change_address,
            utxo_indices_csv: "",
            funding_policy: CovenantFundingPolicy::AdjustToSelection,
            encoding: CovenantEncoding::Payload {
                payload_hex: "706f7274616c2d653265",
                tag_genesis: false,
            },
        })
        .await
        .expect("live plan_covenant");
    assert!(tx.review(&covenant_wire, address_prefix).is_ok());

    let (bound_wire, binding) = tx
        .plan_covenant_with_binding(CovenantBuildRequest {
            wallet: &wallet,
            covenant_address: &covenant_address,
            send_amount: 50_000_000,
            fee: PRIORITY_FEE_SOMPI,
            change_address,
            utxo_indices_csv: "",
            funding_policy: CovenantFundingPolicy::AdjustToSelection,
            encoding: CovenantEncoding::Payload {
                payload_hex: "706f7274616c2d626f756e64",
                tag_genesis: true,
            },
        })
        .await
        .expect("live plan_covenant_with_binding");
    assert!(
        binding.is_some(),
        "tagged genesis must return a covenant binding"
    );
    assert!(tx.review(&bound_wire, address_prefix).is_ok());
    assert_eq!(covenant_network_name(), network.canonical_name());
    portal
        .disconnect()
        .expect("disconnect covenant funded portal");
}

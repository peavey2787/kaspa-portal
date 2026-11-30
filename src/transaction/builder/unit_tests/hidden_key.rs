//! A hidden-key (KIP-22) wallet spends through the same planners as a
//! standard wallet: its coins become redeem-script inputs, its change goes to
//! its own hidden-key change address, and every coin at an address it spends
//! from goes with it.

use super::decode_pskb_wire;
use crate::{
    chain::utxo::UtxoEntry,
    primitives::address::{address_to_script_pubkey, encode_p2pk_address, KaspaNetwork},
    transaction::{
        builder::{
            planning::wallet_coins::{spending_units, wallet_input_shape, wallet_inputs},
            standard::{
                create_consolidation_from_utxos, create_pskb_with_utxos, create_send_from_utxos,
                prepare_send, SendPricing,
            },
        },
        interchange::{
            kspt::{is_fully_signed, sign_transaction_multisig_with_entropy, wire::Limits},
            pskt::pipeline::{sign_pskt, verify_for_broadcast, VerifiedTransaction},
        },
        mass::{analyze_verified, SignedInputShape},
        model::SigHashType,
    },
    wallet::{
        account::{
            derivation::{extend_addresses, import_kpub},
            hidden_key::import_hidden_key_kpub,
            WalletData,
        },
        derivation::kip22::{self, Chain, OWNERSHIP_SCAN_DEPTH},
        key::xpub::{derive_and_serialize_kip22_kpub, KPUB_MAX_LEN},
    },
};

const SEED: [u8; 64] = [0x52; 64];
/// The planners' default feerate, which `create_pskb_with_utxos` prices at.
const FEE_RATE: u64 = 110;

fn kip22_kpub() -> String {
    let mut out = [0u8; KPUB_MAX_LEN];
    let len = derive_and_serialize_kip22_kpub(&SEED, &mut out).unwrap();
    core::str::from_utf8(&out[..len]).unwrap().to_string()
}

fn hidden_wallet() -> WalletData {
    import_hidden_key_kpub(&kip22_kpub(), "kaspa").unwrap()
}

fn key_at(chain: Chain, index: u32) -> [u8; 32] {
    let account = kip22::derive_account_key(&SEED, 0).unwrap();
    kip22::derive_address_key(&account, chain, index)
        .unwrap()
        .public_key_x_only()
        .unwrap()
}

fn coin_at(address: &str, tx_byte: u8, amount: u64) -> UtxoEntry {
    UtxoEntry {
        tx_id: format!("{tx_byte:02x}").repeat(32),
        index: 0,
        amount,
        script_public_key: address_to_script_pubkey(address).unwrap(),
        block_daa_score: 1,
        covenant_id: None,
    }
}

fn destination() -> String {
    encode_p2pk_address(&[0x33; 32], "kaspa")
}

fn sign_with(seed: [u8; 64], wire: &str) -> Result<String, String> {
    sign_pskt(
        wire,
        KaspaNetwork::Mainnet,
        Limits::grammar(),
        |transaction| {
            sign_transaction_multisig_with_entropy(
                transaction,
                &[(seed, true)],
                SigHashType::All,
                None,
                &[0x7a; 32],
            )
            .map_err(|error| format!("{error:?}"))?;
            if is_fully_signed(transaction) {
                Ok(())
            } else {
                Err("not fully signed".to_string())
            }
        },
    )
}

fn signed(wire: &str) -> VerifiedTransaction {
    verify_for_broadcast(&sign_with(SEED, wire).unwrap(), Limits::grammar()).unwrap()
}

fn paid_outputs(verified: &VerifiedTransaction) -> Vec<(u64, Vec<u8>)> {
    verified
        .outputs()
        .iter()
        .map(|output| (output.amount(), output.script_public_key().to_vec()))
        .collect()
}

fn assert_pays_its_own_mass(verified: &VerifiedTransaction) {
    let analysis = analyze_verified(verified, FEE_RATE).unwrap();
    assert!(analysis.mass_valid());
    assert!(analysis.fee_sufficient(), "{analysis:?}");
}

#[test]
fn a_hidden_key_send_finalizes_through_the_redeem_script_with_hidden_key_change() {
    let wallet = hidden_wallet();
    let coin = coin_at(&wallet.receive_addresses[3], 0x11, 100_000_000);
    let wire = create_pskb_with_utxos(&wallet, &destination(), 30_000_000, 0, vec![coin]).unwrap();

    let document = decode_pskb_wire(&wire);
    let input = &document[0]["inputs"][0];
    assert_eq!(input["sequence"], u64::MAX.to_string());
    assert_eq!(input["minTime"], "0");
    assert_eq!(input["minimumSignatures"], 1);
    assert_eq!(input["proprietaries"]["kassignerDerivation"]["branch"], 0);
    assert_eq!(input["proprietaries"]["kassignerDerivation"]["index"], "3");
    assert_eq!(
        input["redeemScript"],
        hex::encode(kip22::redeem_script(&key_at(Chain::Receive, 3)))
    );
    assert_eq!(
        document[0]["outputs"][1]["proprietaries"]["kassignerDerivation"]["index"],
        "0"
    );

    let verified = signed(&wire);
    let script = verified.inputs()[0]
        .witness()
        .materialize_signature_script()
        .unwrap();
    assert_eq!(
        script.len(),
        usize::try_from(SignedInputShape::HIDDEN_KEY.signature_script_len).unwrap()
    );
    assert_eq!(script[0], 65);
    assert_eq!(
        &script[67..],
        &kip22::redeem_script(&key_at(Chain::Receive, 3))
    );

    let outputs = paid_outputs(&verified);
    assert_eq!(
        outputs[0],
        (
            30_000_000,
            address_to_script_pubkey(&destination()).unwrap()
        )
    );
    assert_eq!(
        outputs[1].1,
        address_to_script_pubkey(&wallet.change_addresses[0]).unwrap()
    );
    assert_pays_its_own_mass(&verified);
}

#[test]
fn a_seed_without_the_hidden_key_cannot_sign() {
    let wallet = hidden_wallet();
    let coin = coin_at(&wallet.receive_addresses[0], 0x12, 100_000_000);
    let wire = create_pskb_with_utxos(&wallet, &destination(), 30_000_000, 0, vec![coin]).unwrap();
    assert!(sign_with([0x44; 64], &wire).is_err());
}

#[test]
fn a_hint_reaches_a_key_past_the_signers_scan_depth() {
    let wallet = extend_addresses(&hidden_wallet(), 10, 0, "kaspa").unwrap();
    let far = usize::try_from(OWNERSHIP_SCAN_DEPTH + 5).unwrap();
    let coin = coin_at(&wallet.receive_addresses[far], 0x13, 100_000_000);
    let wire = create_pskb_with_utxos(&wallet, &destination(), 30_000_000, 0, vec![coin]).unwrap();
    assert_pays_its_own_mass(&signed(&wire));
}

#[test]
fn a_coin_at_an_address_the_wallet_does_not_hold_is_refused() {
    let wallet = hidden_wallet();
    let own = coin_at(&wallet.receive_addresses[0], 0x15, 100_000_000);
    let foreign = coin_at(&destination(), 0x14, 100_000_000);
    let coins = vec![own, foreign];
    let expected = format!(
        "UTXO {}:0 is not at an address of this wallet",
        "14".repeat(32)
    );
    crate::test_support::assert_err_text(
        &create_pskb_with_utxos(&wallet, &destination(), 30_000_000, 0, coins.clone()),
        &expected,
    );
    let prepared = prepare_send(&wallet, &destination(), 30_000_000, 0).unwrap();
    let pricing = SendPricing {
        payload: &[],
        fee_rate: FEE_RATE,
    };
    crate::test_support::assert_err_text(
        &create_send_from_utxos(&wallet, &prepared, pricing, coins.clone(), 8),
        &expected,
    );
    crate::test_support::assert_err_text(
        &create_consolidation_from_utxos(&wallet, 0, coins.clone(), FEE_RATE),
        &expected,
    );
    crate::test_support::assert_err_text(&wallet_inputs(&wallet, coins), &expected);
}

#[test]
fn automatic_selection_spends_every_coin_at_an_address_together() {
    let wallet = hidden_wallet();
    let pricing = SendPricing {
        payload: &[],
        fee_rate: FEE_RATE,
    };
    let prepared = prepare_send(&wallet, &destination(), 20_000_000, 0).unwrap();
    let busy = &wallet.receive_addresses[0];
    let coins = vec![
        coin_at(busy, 0x21, 60_000_000),
        coin_at(&wallet.receive_addresses[1], 0x22, 30_000_000),
        coin_at(busy, 0x23, 1_000_000),
    ];
    // An input limit of one would split the busy address, so it is spent whole.
    for max_inputs in [1, 2, 8] {
        let wire =
            create_send_from_utxos(&wallet, &prepared, pricing, coins.clone(), max_inputs).unwrap();
        let verified = signed(&wire);
        let busy_script = address_to_script_pubkey(busy).unwrap();
        assert_eq!(verified.inputs().len(), 2);
        let document = decode_pskb_wire(&wire);
        for input in document[0]["inputs"].as_array().unwrap() {
            assert_eq!(
                input["utxoEntry"]["scriptPublicKey"],
                format!("0000{}", hex::encode(&busy_script))
            );
        }
        assert_pays_its_own_mass(&verified);
    }
}

#[test]
fn a_hidden_key_consolidation_merges_into_the_next_change_address() {
    let wallet = hidden_wallet();
    let coins = vec![
        coin_at(&wallet.receive_addresses[0], 0x31, 40_000_000),
        coin_at(&wallet.receive_addresses[2], 0x32, 50_000_000),
    ];
    let wire = create_consolidation_from_utxos(&wallet, 0, coins, FEE_RATE).unwrap();
    let verified = signed(&wire);
    let outputs = paid_outputs(&verified);
    assert_eq!(outputs.len(), 1);
    assert_eq!(
        outputs[0].1,
        address_to_script_pubkey(&wallet.change_addresses[0]).unwrap()
    );
    assert_pays_its_own_mass(&verified);
}

#[test]
fn spending_units_are_single_coins_or_whole_addresses() {
    let hidden = hidden_wallet();
    let first = &hidden.receive_addresses[0];
    let second = &hidden.receive_addresses[1];
    let coins = vec![
        coin_at(first, 0x41, 10),
        coin_at(second, 0x42, 25),
        coin_at(first, 0x43, 20),
    ];
    let (ordered, boundaries) = spending_units(&hidden, coins.clone());
    let amounts = ordered.iter().map(|coin| coin.amount).collect::<Vec<_>>();
    assert_eq!(amounts, vec![20, 10, 25]);
    assert_eq!(boundaries, vec![2, 3]);

    let standard = import_kpub(&kip22_kpub(), "kaspa").unwrap();
    let (ordered, boundaries) = spending_units(&standard, coins);
    let amounts = ordered.iter().map(|coin| coin.amount).collect::<Vec<_>>();
    assert_eq!(amounts, vec![25, 20, 10]);
    assert_eq!(boundaries, vec![1, 2, 3]);
}

#[test]
fn wallet_inputs_follow_the_wallet_format() {
    let hidden = hidden_wallet();
    let coin = coin_at(&hidden.change_addresses[4], 0x51, 1_000);
    let input = wallet_inputs(&hidden, vec![coin.clone()])
        .unwrap()
        .remove(0);
    assert_eq!(input.sequence, u64::MAX);
    assert_eq!(input.derivation_hint, Some((1, 4)));
    assert_eq!(
        input.redeem_script.as_deref(),
        Some(&kip22::redeem_script(&key_at(Chain::Change, 4))[..])
    );
    assert_eq!(wallet_input_shape(&hidden), SignedInputShape::HIDDEN_KEY);

    let standard = import_kpub(&kip22_kpub(), "kaspa").unwrap();
    let input = wallet_inputs(&standard, vec![coin]).unwrap().remove(0);
    assert_eq!(input.derivation_hint, None);
    assert_eq!(input.redeem_script, None);
    assert_eq!(wallet_input_shape(&standard), SignedInputShape::P2PK);
}

#[test]
fn a_global_thread_topup_spends_hidden_key_coins_through_their_redeem_scripts() {
    use crate::transaction::builder::pskb::{
        plan_global_thread_topup, CovenantExecution, GlobalThreadPolicy, GlobalThreadTopupRequest,
    };

    let wallet = hidden_wallet();
    let coins = vec![coin_at(&wallet.change_addresses[2], 0x61, 20_000_000)];
    let inputs = wallet_inputs(&wallet, coins).unwrap();
    let thread = UtxoEntry {
        script_public_key: vec![0xaa, 0xbb],
        ..coin_at(&destination(), 0x60, 50_000_000)
    };
    let planned = plan_global_thread_topup(GlobalThreadTopupRequest {
        thread_utxo: thread,
        wallet_inputs: &inputs,
        covenant_script_public_key: &[0xaa, 0xbb],
        redeem_script: &[0x51, 0xac],
        covenant_id: &[0x66; 32],
        fee: 1_000_000,
        policy: &GlobalThreadPolicy::spending_limit_topup(11),
    })
    .unwrap();
    let wallet_input = &planned.plan.inputs[1];
    assert_eq!(wallet_input.sequence, u64::MAX);
    assert_eq!(wallet_input.min_time, Some(0));
    assert_eq!(
        wallet_input.redeem_script.as_deref(),
        Some(&kip22::redeem_script(&key_at(Chain::Change, 2))[..])
    );
    assert_eq!(
        wallet_input.covenant_execution,
        Some(CovenantExecution {
            supplied_mask: 0,
            supplied_true_mask: 0,
        })
    );
    assert_eq!(
        wallet_input.proprietaries["kassignerDerivation"]["branch"],
        1
    );
    assert_eq!(
        wallet_input.proprietaries["kassignerDerivation"]["index"],
        "2"
    );
}

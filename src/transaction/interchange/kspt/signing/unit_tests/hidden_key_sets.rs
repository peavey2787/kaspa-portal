//! A signer that holds account keys rather than seeds still spends hidden-key
//! (KIP-22) coins: per-input signing and anti-klepto finalization alike.

use alloc::vec::Vec;

use super::super::{
    finalize_account_set_signatures, initial_signature_counts,
    sign_multisig_account_sets_input_with_entropy, AccountSets,
};
use super::{set_p2sh, sign_transaction_multisig_with_entropy, transaction};
use crate::{
    crypto::schnorr::{schnorr_verify, SchnorrSignature},
    transaction::{
        interchange::kspt::PsktError,
        model::{CovenantExecution, Derivation, SigHashType, Transaction},
        sighash::calculate_sighash,
        signing::anti_klepto::protocol::SESSION_ID_LEN,
    },
    wallet::derivation::{
        bip32,
        kip22::{self, Chain},
    },
};

const SEED: [u8; 64] = [0x29; 64];
/// Past the depth a signer scans, so only the input's hint reaches the key.
const INDEX: u32 = bip32::SIGN_MATCH_DEPTH as u32 + 5;

struct HiddenKeyInput {
    tx: Transaction,
    xonly: [u8; 32],
    account: [u8; 65],
    hidden_key: [u8; 65],
}

fn hidden_key_input() -> HiddenKeyInput {
    let hidden_account = kip22::derive_account_key(&SEED, 0).expect("kip22 account");
    let key = kip22::derive_address_key(&hidden_account, Chain::Change, INDEX).expect("kip22 key");
    let xonly = key.public_key_x_only().expect("kip22 xonly");
    let mut tx = transaction();
    set_p2sh(&mut tx, &kip22::redeem_script(&xonly));
    tx.inputs[0].covenant_execution = Some(CovenantExecution {
        supplied_mask: 0,
        supplied_true_mask: 0,
    });
    tx.inputs[0].derivation_hint = Some(Derivation {
        branch: 1,
        index: INDEX,
    });
    HiddenKeyInput {
        tx,
        xonly,
        account: bip32::derive_account_key(&SEED).expect("account").to_raw(),
        hidden_key: hidden_account.to_raw(),
    }
}

fn assert_signed_by(tx: &Transaction, xonly: &[u8; 32]) {
    let message = calculate_sighash(tx, 0, SigHashType::All);
    let signature = SchnorrSignature {
        bytes: tx.inputs[0].sigs[0].signature,
    };
    assert_eq!(schnorr_verify(xonly, &message, &signature), Ok(()));
}

#[test]
fn account_sets_sign_a_hidden_key_input_only_with_its_hidden_key_account() {
    let input = hidden_key_input();
    let accounts = [(input.account, true)];
    let hidden_key = [(input.hidden_key, true)];

    let mut without = hidden_key_input().tx;
    assert_eq!(
        sign_multisig_account_sets_input_with_entropy(
            &mut without,
            0,
            AccountSets::accounts(&accounts),
            SigHashType::All,
            Some(0),
            &[0x51; 32],
        ),
        Ok(0),
    );
    assert!(without.inputs[0].sigs.is_empty());

    let mut signed = input.tx;
    assert_eq!(
        sign_multisig_account_sets_input_with_entropy(
            &mut signed,
            0,
            AccountSets {
                accounts: &accounts,
                multisig: &[],
                hidden_key: &hidden_key,
            },
            SigHashType::All,
            Some(0),
            &[0x51; 32],
        ),
        Ok(1),
    );
    assert_signed_by(&signed, &input.xonly);
}

/// A hidden-key input carrying its provisional anti-klepto signature, and the
/// signature counts it started from.
fn provisional_input() -> (HiddenKeyInput, Vec<u8>) {
    let mut input = hidden_key_input();
    let initial = initial_signature_counts(&input.tx);
    assert_eq!(
        sign_transaction_multisig_with_entropy(
            &mut input.tx,
            &[(SEED, true)],
            SigHashType::All,
            Some(0),
            &[0x52; 32],
        ),
        Ok(1),
    );
    (input, initial.to_vec())
}

fn finalize(
    input: &mut HiddenKeyInput,
    initial: &[u8],
    with_hidden_key: bool,
) -> Result<usize, PsktError> {
    let accounts = [(input.account, true)];
    let hidden_key = [(input.hidden_key, true)];
    let sets = AccountSets {
        accounts: &accounts,
        multisig: &[],
        hidden_key: if with_hidden_key { &hidden_key } else { &[] },
    };
    finalize_account_set_signatures(
        &mut input.tx,
        sets,
        initial,
        &[0x12; SESSION_ID_LEN],
        &[0x34; 32],
    )
}

#[test]
fn account_set_finalization_resolves_a_hidden_key_signature_by_its_hint() {
    let (mut unresolved, initial) = provisional_input();
    assert_eq!(
        finalize(&mut unresolved, &initial, false),
        Err(PsktError::DerivationFailed)
    );

    let (mut unhinted, initial) = provisional_input();
    unhinted.tx.inputs[0].derivation_hint = None;
    assert_eq!(
        finalize(&mut unhinted, &initial, true),
        Err(PsktError::DerivationFailed),
        "a key past the scanned depth needs its hint",
    );

    let (mut finalized, initial) = provisional_input();
    assert_eq!(finalize(&mut finalized, &initial, true), Ok(1));
    assert_signed_by(&finalized.tx, &finalized.xonly);
}

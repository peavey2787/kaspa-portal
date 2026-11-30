use crate::{
    primitives::bytes::zeroize_bytes, transaction::signing::anti_klepto::protocol::SESSION_ID_LEN,
};

use crate::{
    crypto::{anti_klepto as crypto, schnorr::SchnorrSignature},
    transaction::{
        interchange::kspt::PsktError,
        model::{SigHashType, Transaction},
        sighash,
    },
    wallet::derivation::bip32,
};

use super::super::{
    context::{AccountSets, SigningContext, SigningKeyMaterial},
    stealth::stealth_spend_key,
};

pub fn initial_signature_counts(tx: &Transaction) -> alloc::vec::Vec<u8> {
    tx.inputs().iter().map(|input| input.sigs.count()).collect()
}

pub fn finalize_raw_key_signatures(
    tx: &mut Transaction,
    private_key: &[u8; 32],
    initial_counts: &[u8],
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
) -> Result<usize, PsktError> {
    let public_key = bip32::compressed_pubkey_from_raw_key(private_key)
        .map_err(|_| PsktError::DerivationFailed)?;
    finalize_matching(
        tx,
        initial_counts,
        session_id,
        host_secret,
        |_, _, sig_pubkey| {
            if sig_pubkey == &public_key {
                Some(SigningKeyMaterial {
                    private_key: *private_key,
                    compressed_public_key: public_key,
                })
            } else {
                None
            }
        },
    )
}

pub fn finalize_account_signatures(
    tx: &mut Transaction,
    account_key: &bip32::ExtendedPrivKey,
    initial_counts: &[u8],
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
) -> Result<usize, PsktError> {
    let mut no_checkpoint = || {};
    finalize_account_signatures_with_checkpoint(
        tx,
        account_key,
        initial_counts,
        session_id,
        host_secret,
        &mut no_checkpoint,
    )
}

pub fn finalize_account_signatures_with_checkpoint(
    tx: &mut Transaction,
    account_key: &bip32::ExtendedPrivKey,
    initial_counts: &[u8],
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
    checkpoint: &mut (impl FnMut() + ?Sized),
) -> Result<usize, PsktError> {
    let raw = [(account_key.to_raw(), true)];
    finalize_account_set_signatures_with_checkpoint(
        tx,
        AccountSets::accounts(&raw),
        initial_counts,
        session_id,
        host_secret,
        checkpoint,
    )
}

pub fn finalize_account_set_signatures(
    tx: &mut Transaction,
    sets: AccountSets<'_>,
    initial_counts: &[u8],
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
) -> Result<usize, PsktError> {
    let mut no_checkpoint = || {};
    finalize_account_set_signatures_with_checkpoint(
        tx,
        sets,
        initial_counts,
        session_id,
        host_secret,
        &mut no_checkpoint,
    )
}

/// Finalize every provisional signature with the key a source holds behind
/// it: an account or address key, a hidden-key (KIP-22) key the input's
/// derivation hint names or a scan finds, or a stealth spend key.
pub fn finalize_account_set_signatures_with_checkpoint(
    tx: &mut Transaction,
    sets: AccountSets<'_>,
    initial_counts: &[u8],
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
    checkpoint: &mut (impl FnMut() + ?Sized),
) -> Result<usize, PsktError> {
    let mut context = SigningContext::from_account_sets(sets);
    checkpoint();
    finalize_matching(
        tx,
        initial_counts,
        session_id,
        host_secret,
        |tx, input_index, sig_pubkey| {
            checkpoint();
            let mut target = [0u8; 32];
            target.copy_from_slice(&sig_pubkey[1..33]);
            if let Some(material) = context.matching_material_with_checkpoint(&target, checkpoint) {
                return Some(material);
            }
            let hint = tx.inputs[input_index].derivation_hint;
            if let Some(material) = context.any_kip22_material(&target, hint) {
                return Some(material);
            }
            if let Some(tweak) = tx.stealth_tweak {
                for seed_index in 0..context.seed_count() {
                    checkpoint();
                    if let Some(material) = stealth_material(&context, seed_index, &tweak, &target)
                    {
                        checkpoint();
                        return Some(material);
                    }
                    checkpoint();
                }
            }
            None
        },
    )
}

fn finalize_matching<F>(
    tx: &mut Transaction,
    initial_counts: &[u8],
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
    mut resolve: F,
) -> Result<usize, PsktError>
where
    F: FnMut(&Transaction, usize, &[u8; 33]) -> Option<SigningKeyMaterial>,
{
    let counts = initial_counts
        .get(..tx.num_inputs)
        .ok_or(PsktError::InvalidSignatureState)?;
    let mut changed = 0usize;
    for (input_index, &initial_count) in counts.iter().enumerate() {
        changed += finalize_input_signatures(
            tx,
            input_index,
            initial_count,
            session_id,
            host_secret,
            &mut resolve,
        )?;
    }
    if changed == 0 {
        Err(PsktError::NoInputs)
    } else {
        Ok(changed)
    }
}

fn finalize_input_signatures<F>(
    tx: &mut Transaction,
    input_index: usize,
    initial_count: u8,
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
    resolve: &mut F,
) -> Result<usize, PsktError>
where
    F: FnMut(&Transaction, usize, &[u8; 33]) -> Option<SigningKeyMaterial>,
{
    let start = usize::from(initial_count);
    let end = tx.inputs[input_index].sigs.len();
    if start > end {
        return Err(PsktError::InvalidSignatureState);
    }
    for slot in start..end {
        finalize_signature_slot(tx, input_index, slot, session_id, host_secret, resolve)?;
    }
    Ok(end - start)
}

fn finalize_signature_slot<F>(
    tx: &mut Transaction,
    input_index: usize,
    slot: usize,
    session_id: &[u8; SESSION_ID_LEN],
    host_secret: &[u8; 32],
    resolve: &mut F,
) -> Result<(), PsktError>
where
    F: FnMut(&Transaction, usize, &[u8; 33]) -> Option<SigningKeyMaterial>,
{
    let sig = tx.inputs[input_index].sigs[slot];
    if sig.pubkey_compressed[0] == 0 {
        return Err(PsktError::InvalidSignatureState);
    }
    let Some(mut material) = resolve(tx, input_index, &sig.pubkey_compressed) else {
        return Err(PsktError::DerivationFailed);
    };
    if material.compressed_public_key != sig.pubkey_compressed {
        zeroize_bytes(&mut material.private_key);
        return Err(PsktError::DerivationFailed);
    }
    let result = finalize_with_material(
        tx,
        input_index,
        slot,
        sig.sighash_type,
        sig.signature,
        FinalizationMaterial {
            session_id,
            host_secret,
            private_key: &material.private_key,
        },
    );
    zeroize_bytes(&mut material.private_key);
    result
}

struct FinalizationMaterial<'a> {
    session_id: &'a [u8; SESSION_ID_LEN],
    host_secret: &'a [u8; 32],
    private_key: &'a [u8; 32],
}

fn finalize_with_material(
    tx: &mut Transaction,
    input_index: usize,
    slot: usize,
    sighash_byte: u8,
    provisional_bytes: [u8; 64],
    material: FinalizationMaterial<'_>,
) -> Result<(), PsktError> {
    let sighash_type = SigHashType::from_byte(sighash_byte).ok_or(PsktError::InvalidSigHashType)?;
    let message = sighash::calculate_sighash(tx, input_index, sighash_type);
    let provisional = SchnorrSignature {
        bytes: provisional_bytes,
    };
    let final_signature = crypto::tweak_provisional_signature(
        material.private_key,
        &message,
        &provisional,
        material.session_id,
        material.host_secret,
        u32::try_from(input_index).map_err(|_| PsktError::TooManyInputs)?,
        u8::try_from(slot).map_err(|_| PsktError::TooManySignatures)?,
    )
    .map_err(finalization_error)?;
    tx.inputs[input_index].sigs[slot].signature = final_signature.bytes;
    Ok(())
}

fn finalization_error(error: crypto::AntiKleptoError) -> PsktError {
    match error {
        crypto::AntiKleptoError::ReusableProvisionalNonce => PsktError::ReusableNonce,
        _ => PsktError::SigningFailed,
    }
}

fn stealth_material(
    context: &SigningContext,
    seed_index: usize,
    tweak: &[u8; 32],
    target_xonly: &[u8; 32],
) -> Option<SigningKeyMaterial> {
    let mut account = context.account_material(seed_index)?;
    let material = stealth_spend_key(&account.private_key, tweak, target_xonly);
    zeroize_bytes(&mut account.private_key);
    material.ok().flatten()
}

use super::*;
use crate::primitives::address::KaspaNetwork;

#[test]
fn transaction_model_constructors_totals_and_reset_are_covered() {
    let mut tx = Transaction::try_new().expect("transaction storage");
    assert!(tx.inputs.iter().all(|input| input.sig_op_count == 1));
    assert!(tx.is_native());

    tx.num_inputs = 2;
    tx.inputs[0].utxo_entry.amount = 80;
    tx.inputs[1].utxo_entry.amount = 70;
    tx.num_outputs = 2;
    tx.outputs[0].value = 40;
    tx.outputs[1].value = 50;
    assert_eq!(tx.inputs().len(), 2);
    assert_eq!(tx.outputs().len(), 2);
    assert_eq!(tx.total_input_value(), Ok(150));
    assert_eq!(tx.total_output_value(), Ok(90));
    assert_eq!(tx.fee(), Ok(60));

    tx.outputs[1].value = 200;
    assert_eq!(tx.fee(), Err(TransactionAmountError::OutputsExceedInputs));
    tx.subnetwork_id = [1; 20];
    assert!(!tx.is_native());

    tx.clear();
    assert_eq!(tx.num_inputs, 0);
    assert_eq!(tx.num_outputs, 0);
    assert!(tx.is_native());
    assert!(tx.inputs.iter().all(|input| input.sig_op_count == 1));
}

#[test]
fn monetary_totals_reject_overflow_and_outputs_exceeding_inputs_at_exact_boundaries() {
    let mut input_overflow = Transaction::try_new().expect("transaction storage");
    input_overflow.num_inputs = 2;
    input_overflow.num_outputs = 1;
    input_overflow.inputs[0].utxo_entry.amount = MAX_SOMPI;
    input_overflow.inputs[1].utxo_entry.amount = 1;
    input_overflow.outputs[0].value = MAX_SOMPI;
    assert_eq!(
        input_overflow.checked_amounts(),
        Err(TransactionAmountError::InputTotalOverflow)
    );

    let mut output_overflow = Transaction::try_new().expect("transaction storage");
    output_overflow.num_inputs = 1;
    output_overflow.num_outputs = 2;
    output_overflow.inputs[0].utxo_entry.amount = MAX_SOMPI;
    output_overflow.outputs[0].value = MAX_SOMPI;
    output_overflow.outputs[1].value = 1;
    assert_eq!(
        output_overflow.checked_amounts(),
        Err(TransactionAmountError::OutputTotalOverflow)
    );

    let mut outputs_exceed_inputs = Transaction::try_new().expect("transaction storage");
    outputs_exceed_inputs.num_inputs = 1;
    outputs_exceed_inputs.num_outputs = 1;
    outputs_exceed_inputs.inputs[0].utxo_entry.amount = 41;
    outputs_exceed_inputs.outputs[0].value = 42;
    assert_eq!(
        outputs_exceed_inputs.checked_amounts(),
        Err(TransactionAmountError::OutputsExceedInputs)
    );

    let mut exact_max = Transaction::try_new().expect("transaction storage");
    exact_max.num_inputs = 2;
    exact_max.num_outputs = 2;
    exact_max.inputs[0].utxo_entry.amount = MAX_SOMPI - 1;
    exact_max.inputs[1].utxo_entry.amount = 1;
    exact_max.outputs[0].value = MAX_SOMPI - 1;
    exact_max.outputs[1].value = 1;
    assert_eq!(
        exact_max.checked_amounts(),
        Ok(TransactionAmounts {
            input_total: MAX_SOMPI,
            output_total: MAX_SOMPI,
            fee: 0,
        })
    );
    assert_eq!(exact_max.total_input_value(), Ok(MAX_SOMPI));
    assert_eq!(exact_max.total_output_value(), Ok(MAX_SOMPI));
    assert_eq!(exact_max.fee(), Ok(0));
}

#[test]
fn a_single_amount_above_the_supply_or_a_u64_wrap_is_refused() {
    assert_eq!(MAX_SOMPI, 2_900_000_000_000_000_000);
    assert_eq!(MAX_SOMPI / SOMPI_PER_KAS, 29_000_000_000);

    let mut one_input = Transaction::try_new().expect("transaction storage");
    one_input.num_inputs = 1;
    one_input.num_outputs = 1;
    one_input.inputs[0].utxo_entry.amount = MAX_SOMPI + 1;
    assert_eq!(
        one_input.checked_amounts(),
        Err(TransactionAmountError::InputTotalOverflow)
    );

    one_input.inputs[0].utxo_entry.amount = MAX_SOMPI;
    one_input.outputs[0].value = MAX_SOMPI + 1;
    assert_eq!(
        one_input.checked_amounts(),
        Err(TransactionAmountError::OutputTotalOverflow)
    );

    one_input.outputs[0].value = 0;
    one_input.num_inputs = 2;
    one_input.inputs[1].utxo_entry.amount = u64::MAX;
    assert_eq!(
        one_input.checked_amounts(),
        Err(TransactionAmountError::InputTotalOverflow)
    );
}

#[test]
fn redeem_storage_covers_empty_inline_pool_and_capacity_errors() {
    let mut tx = Transaction::try_new().expect("transaction storage");

    tx.store_redeem(0, &[]).expect("empty redeem");
    assert!(tx.redeem_bytes(0).is_empty());

    let inline = [0x51; MAX_SCRIPT_SIZE];
    tx.store_redeem(0, &inline).expect("inline redeem");
    assert_eq!(tx.redeem_bytes(0), inline.as_slice());
    assert_eq!(tx.inputs[0].redeem_pool_offset, None);

    let pooled = [0x52; MAX_SCRIPT_SIZE + 1];
    tx.store_redeem(1, &pooled).expect("pooled redeem");
    assert_eq!(tx.redeem_bytes(1), pooled.as_slice());
    assert_eq!(tx.inputs[1].redeem_pool_offset, Some(0));

    let oversized = [0x53; MAX_REDEEM_SIZE + 1];
    assert_eq!(
        tx.store_redeem(2, &oversized),
        Err(super::TransactionStorageError::RedeemScriptTooLarge)
    );

    tx.redeem_pool_used = REDEEM_POOL_SIZE;
    assert_eq!(
        tx.store_redeem(2, &pooled),
        Err(super::TransactionStorageError::RedeemPoolFull)
    );
}

#[test]
fn signature_slots_expose_only_added_signatures_up_to_capacity() {
    let mut slots = SignatureSlots::<IncomingPartialSig>::default();
    assert!(slots.is_empty());
    assert_eq!(slots.count(), 0);
    let capacity = u8::try_from(MAX_SIGS_PER_INPUT).expect("capacity fits a count byte");
    for marker in 1..=capacity {
        assert!(!slots.is_full());
        assert!(slots.push(IncomingPartialSig {
            pubkey: [marker; 33],
            signature: [marker; 64],
        }));
        assert_eq!(slots.count(), marker);
    }
    assert!(slots.is_full());
    assert!(!slots.push(IncomingPartialSig::EMPTY));
    assert_eq!(slots.len(), MAX_SIGS_PER_INPUT);
    assert_eq!(slots.last().map(|slot| slot.pubkey), Some([capacity; 33]));

    slots[0].signature[0] = 0xee;
    assert_eq!(slots[0].signature[0], 0xee);

    slots.replace_with(IncomingPartialSig {
        pubkey: [0x09; 33],
        signature: [0x09; 64],
    });
    assert_eq!(slots.count(), 1);
    assert_eq!(slots[0].pubkey, [0x09; 33]);

    slots.clear();
    assert!(slots.is_empty());
    assert!(slots.push(IncomingPartialSig::EMPTY));
    assert_eq!(slots.count(), 1);
}

#[test]
fn model_value_objects_and_sighash_variants_are_covered() {
    let script = ScriptPublicKey::new();
    assert_eq!(script.version, 0);
    assert!(script.script_bytes().is_empty());

    let input_sig = InputSig::EMPTY;
    assert_eq!(input_sig.signature, [0; 64]);
    assert_eq!(input_sig.pubkey_compressed, [0; 33]);

    let incoming = IncomingPartialSig::EMPTY;
    assert_eq!(incoming.pubkey, [0; 33]);
    assert_eq!(incoming.signature, [0; 64]);

    let cases = [
        (0x01, SigHashType::All, false, false, false),
        (0x02, SigHashType::None, false, true, false),
        (0x04, SigHashType::Single, false, false, true),
        (0x81, SigHashType::AllAnyOneCanPay, true, false, false),
        (0x82, SigHashType::NoneAnyOneCanPay, true, true, false),
        (0x84, SigHashType::SingleAnyOneCanPay, true, false, true),
    ];
    for (byte, expected, anyone, none, single) in cases {
        let parsed = SigHashType::from_byte(byte).expect("known sighash");
        assert_eq!(parsed, expected);
        assert_eq!(parsed.to_byte(), byte);
        assert_eq!(parsed.is_anyone_can_pay(), anyone);
        assert_eq!(parsed.is_sighash_none(), none);
        assert_eq!(parsed.is_sighash_single(), single);
    }
    for invalid in [0, 0x03, 0x80, 0xff] {
        assert_eq!(SigHashType::from_byte(invalid), None);
    }
}

#[test]
fn multisig_labels_slots_and_store_capacity_are_covered() {
    let mut config = MultisigConfig::new();
    assert!(config.slot_empty(0));
    assert!(!config.slot_empty(MAX_MULTISIG_KEYS));
    config.cosigner_pubkeys[0][0] = 2;
    assert!(!config.slot_empty(0));

    config.m = 2;
    config.n = 3;
    let mut label = [0u8; 6];
    let length = config.label(&mut label);
    assert_eq!(&label[..length], b"2-of-3");
    let mut short = [0u8; 3];
    assert_eq!(config.label(&mut short), 3);
    assert_eq!(&short, b"2-o");
    config.family = MultisigFamily::Hd45 {
        cosigner_index: 1,
        chain: 1,
    };
    let mut hd45_label = [0u8; 16];
    let length = config.label(&mut hd45_label);
    assert_eq!(&hd45_label[..length], b"2-of-3 45' S1/C1");

    let mut store = MultisigStore::new();
    assert_eq!(store.find_free(), Some(0));
    store.configs[0] = Some(config.clone());
    assert_eq!(store.find_free(), Some(1));
    assert_eq!(store.wallets().count(), 1);
    store.configs[1] = Some(config);
    assert_eq!(store.find_free(), None);
    assert_eq!(store.wallets().count(), 2);
}

fn store_of(config: &MultisigConfig) -> MultisigStore {
    let mut store = MultisigStore::new();
    store.configs[1] = Some(config.clone());
    store
}

#[test]
fn script_detection_and_kas_formatting_cover_boundaries() {
    let mut p2pk = [0u8; 34];
    p2pk[0] = OP_DATA_32;
    p2pk[33] = OP_CHECKSIG;
    assert_eq!(detect_script_type(&p2pk, p2pk.len()), ScriptType::P2PK);

    let mut p2sh = [0u8; 35];
    p2sh[0] = OP_BLAKE2B;
    p2sh[1] = OP_DATA_32;
    p2sh[34] = OP_EQUAL;
    assert_eq!(detect_script_type(&p2sh, p2sh.len()), ScriptType::P2SH);

    let mut multisig = [0u8; 69];
    multisig[0] = OP_1;
    multisig[1] = OP_DATA_32;
    multisig[34] = OP_DATA_32;
    multisig[67] = OP_2;
    multisig[68] = OP_CHECKMULTISIG;
    assert_eq!(
        detect_script_type(&multisig, multisig.len()),
        ScriptType::Multisig
    );
    let parsed = parse_multisig_script(&multisig, multisig.len()).expect("multisig");
    assert_eq!((parsed.m, parsed.n), (1, 2));
    multisig[34] = 0;
    assert_eq!(
        detect_script_type(&multisig, multisig.len()),
        ScriptType::Unknown
    );
    assert!(parse_multisig_script(&multisig, multisig.len()).is_none());

    let mut buffer = [0u8; 32];
    let length = Transaction::format_kas(123_456_789, &mut buffer);
    assert_eq!(&buffer[..length], b"1.23456789");
    let length = Transaction::format_kas(100_000_000, &mut buffer);
    assert_eq!(&buffer[..length], b"1.00");
    let length = Transaction::format_kas(1, &mut buffer);
    assert_eq!(&buffer[..length], b"0.00000001");
    let mut tiny = [0u8; 2];
    assert_eq!(Transaction::format_kas(12_300_000_000, &mut tiny), 2);
    assert_eq!(&tiny, b"12");
}

#[test]
fn script_detection_rejects_each_structural_short_circuit() {
    let mut p2pk_wrong_prefix = [0u8; 34];
    p2pk_wrong_prefix[33] = OP_CHECKSIG;
    assert_eq!(
        detect_script_type(&p2pk_wrong_prefix, p2pk_wrong_prefix.len()),
        ScriptType::Unknown
    );

    let mut p2pk_wrong_suffix = [0u8; 34];
    p2pk_wrong_suffix[0] = OP_DATA_32;
    assert_eq!(
        detect_script_type(&p2pk_wrong_suffix, p2pk_wrong_suffix.len()),
        ScriptType::Unknown
    );

    let mut p2sh_wrong_push = [0u8; 35];
    p2sh_wrong_push[0] = OP_BLAKE2B;
    p2sh_wrong_push[34] = OP_EQUAL;
    assert_eq!(
        detect_script_type(&p2sh_wrong_push, p2sh_wrong_push.len()),
        ScriptType::Unknown
    );

    let mut p2sh_wrong_equal = [0u8; 35];
    p2sh_wrong_equal[0] = OP_BLAKE2B;
    p2sh_wrong_equal[1] = OP_DATA_32;
    assert_eq!(
        detect_script_type(&p2sh_wrong_equal, p2sh_wrong_equal.len()),
        ScriptType::Unknown
    );

    let mut multisig_bad_m = [0u8; 69];
    multisig_bad_m[0] = 0;
    multisig_bad_m[67] = OP_2;
    multisig_bad_m[68] = OP_CHECKMULTISIG;
    assert_eq!(
        detect_script_type(&multisig_bad_m, multisig_bad_m.len()),
        ScriptType::Unknown
    );

    let mut multisig_bad_n = multisig_bad_m;
    multisig_bad_n[0] = OP_1;
    multisig_bad_n[67] = 0;
    assert_eq!(
        detect_script_type(&multisig_bad_n, multisig_bad_n.len()),
        ScriptType::Unknown
    );

    let mut multisig_m_gt_n = multisig_bad_m;
    multisig_m_gt_n[0] = OP_3;
    multisig_m_gt_n[67] = OP_2;
    assert_eq!(
        detect_script_type(&multisig_m_gt_n, multisig_m_gt_n.len()),
        ScriptType::Unknown
    );

    let mut multisig_wrong_len = [0u8; 70];
    multisig_wrong_len[0] = OP_1;
    multisig_wrong_len[68] = OP_2;
    multisig_wrong_len[69] = OP_CHECKMULTISIG;
    assert_eq!(
        detect_script_type(&multisig_wrong_len, multisig_wrong_len.len()),
        ScriptType::Unknown
    );
}

#[test]
fn multisig_builder_rejects_each_invalid_threshold_shape_before_derivation() {
    for (m, n) in [
        (0u8, 1u8),
        (1, 0),
        (2, 1),
        (1, u8::try_from(MAX_MULTISIG_KEYS + 1).unwrap()),
    ] {
        let mut config = MultisigConfig::new();
        config.m = m;
        config.n = n;
        assert_eq!(
            config.build_script(),
            0,
            "unexpected valid shape {m}-of-{n}"
        );
    }
}

#[test]
fn v106_hd45_script_hash_vector_is_exact() {
    const KPUBS: [&[u8]; 5] = [
        b"kpub1:038f332e03405ab68380000000f0453f0894cc8c84ebf6e6208e0c7916e9ddbd14919f9bbb92b0690b4e353392020327c7136972883eab5a7722ec3d4302f888804ecce61658ae962a2c56bb7571",
        b"kpub1:038f332e03a7457270800000002908be01d75735944f29befbdbcd173ab00df2d44c6d5ab51a839413fda90cbf035b986b584de244f5d6a1939192f676a9f2992a63b0f43cdc452dcb40d9dd7081",
        b"kpub1:038f332e037a262d628000000037234957045cdffdb77c3fdcb25649de3326bd8eb6459276a96ba0b14b99cf05034cf53938d64f4a3d4554e18e9ec0d113b251be5b974386807e95a58530e837e1",
        b"kpub1:038f332e03206bbc9880000000d67b1d630674ca46e41e4bc5f6fc953a832efc679d85f80f7c01e494d993684402c0b5ff5ef462947cef268431e0ea913e6b5f51c5d8a572b10ba25ebbbca11440",
        b"kpub1:038f332e03d18681ae80000000524d81044c2fad73c8d8e07cf3ec0d21b1b0bfb9163b78b900f4b9ba60f7658a036c8c95588515593aa406c778888410de0a7df460483529d10ae241adf6e2a19f",
    ];
    const EXPECTED_HASH: [u8; 32] = [
        0x18, 0x8b, 0x12, 0x59, 0xe1, 0xb6, 0xd3, 0xdb, 0xcf, 0xca, 0x06, 0x31, 0x05, 0xa2, 0xa0,
        0xc1, 0x27, 0xf7, 0x1b, 0x1e, 0x88, 0x5a, 0xed, 0xd0, 0xfa, 0xcc, 0x90, 0xea, 0x78, 0xa3,
        0xfd, 0x55,
    ];

    let mut ordered = KPUBS;
    ordered.sort_unstable();
    let mut config = MultisigConfig::new();
    config.family = MultisigFamily::Hd45 {
        cosigner_index: 1,
        chain: 0,
    };
    config.m = 2;
    config.n = 5;
    config.addr_index = 0;
    for (slot, encoded) in ordered.iter().enumerate() {
        let parts = crate::wallet::key::xpub::parse_kpub_parts(encoded).expect("canonical v1 kpub");
        assert!(config.set_cosigner(slot, &parts));
    }
    assert!(config.build_script() > 0);
    assert_eq!(
        crate::primitives::hash::blake2b_256(&config.script[..config.script_len]),
        EXPECTED_HASH,
    );
    let mut address = [0u8; crate::primitives::address::MAX_ADDR_LEN];
    let length = config.address(KaspaNetwork::Mainnet, &mut address);
    assert_eq!(
        core::str::from_utf8(&address[..length]).unwrap(),
        crate::primitives::address::encode_p2sh_address(&EXPECTED_HASH, "kaspa")
    );
    assert_eq!(
        MultisigConfig::new().address(KaspaNetwork::Mainnet, &mut address),
        0
    );

    let mut text = [0u8; MultisigConfig::DESCRIPTOR_MAX_LEN];
    let length = config.write_descriptor(&mut text).expect("45' descriptor");
    // A full 45' key set is the longest descriptor: the bound is exact.
    assert_eq!(
        usize::from(config.n),
        crate::transaction::model::MAX_MULTISIG_KEYS
    );
    assert_eq!(length, MultisigConfig::DESCRIPTOR_MAX_LEN);
    let descriptor = core::str::from_utf8(&text[..length]).unwrap();
    assert!(descriptor.starts_with("multi_hd45(2,kpub1"));
    let parsed = crate::wallet::multisig::MultisigDescriptor::parse(descriptor).expect("parses");
    assert!(parsed.is_hd45());
    assert_eq!((parsed.threshold(), parsed.participant_count()), (2, 5));
    assert_eq!(config.write_descriptor(&mut text[..length - 1]), None);
    let grammar = crate::wallet::multisig::grammar::parse_multisig_descriptor::<
        { crate::transaction::model::MAX_MULTISIG_KEYS },
    >(&text[..length])
    .expect("grammar");
    let mut restored = MultisigConfig::from_descriptor(&grammar);
    assert_eq!(restored.family, MultisigFamily::HD45_UNRESOLVED);
    restored.family = config.family;
    restored.addr_index = config.addr_index;
    assert!(restored.build_script() > 0);
    assert_eq!(
        &restored.script[..restored.script_len],
        &config.script[..config.script_len]
    );

    let mut legacy = config.clone();
    legacy.family = MultisigFamily::Legacy44;
    let length = legacy
        .write_descriptor(&mut text)
        .expect("legacy descriptor");
    let descriptor = core::str::from_utf8(&text[..length]).unwrap();
    assert!(descriptor.starts_with("multi_hd(2,"));
    assert_eq!(length, "multi_hd(2".len() + 5 * (1 + 130) + 1);
    let parsed = crate::wallet::multisig::MultisigDescriptor::parse(descriptor).expect("parses");
    assert!(parsed.is_hd() && !parsed.is_hd45());
    assert_eq!(config.cosigner_parts(0).pubkey, config.cosigner_pubkeys[0]);
}

#[test]
fn descriptor_backed_hd45_change_verification_rejects_only_forged_claims() {
    const KPUBS: [&[u8]; 2] = [
        b"kpub1:038f332e03405ab68380000000f0453f0894cc8c84ebf6e6208e0c7916e9ddbd14919f9bbb92b0690b4e353392020327c7136972883eab5a7722ec3d4302f888804ecce61658ae962a2c56bb7571",
        b"kpub1:038f332e03a7457270800000002908be01d75735944f29befbdbcd173ab00df2d44c6d5ab51a839413fda90cbf035b986b584de244f5d6a1939192f676a9f2992a63b0f43cdc452dcb40d9dd7081",
    ];
    let mut trusted = MultisigConfig::new();
    trusted.family = MultisigFamily::HD45_UNRESOLVED;
    trusted.m = 2;
    trusted.n = 2;
    for (slot, encoded) in KPUBS.iter().enumerate() {
        let parts = crate::wallet::key::xpub::parse_kpub_parts(encoded).expect("canonical v1 kpub");
        assert!(trusted.set_cosigner(slot, &parts));
    }
    trusted.sort_cosigners();

    let script_public_key = |config: &MultisigConfig, cosigner: u32, chain: u32, index: u32| {
        let mut derived = config.clone();
        derived.family = MultisigFamily::Hd45 {
            cosigner_index: u8::try_from(cosigner).expect("test cosigner"),
            chain: u8::try_from(chain).expect("test chain"),
        };
        derived.addr_index = index;
        assert!(derived.build_script() > 0);
        let hash = crate::primitives::hash::blake2b_256(&derived.script[..derived.script_len]);
        let mut spk = ScriptPublicKey::new();
        spk.script_len = 35;
        spk.script[0] = OP_BLAKE2B;
        spk.script[1] = OP_DATA_32;
        spk.script[2..34].copy_from_slice(&hash);
        spk.script[34] = OP_EQUAL;
        spk
    };

    let mut tx = Transaction::try_new().expect("transaction storage");
    tx.num_inputs = 1;
    tx.inputs[0].ms45_hint = Some(Ms45Derivation {
        cosigner: 0,
        chain: 0,
        index: 7,
    });
    tx.inputs[0].utxo_entry.script_public_key = script_public_key(&trusted, 0, 0, 7);
    tx.num_outputs = 1;
    tx.outputs[0].ms45_hint = Some(Ms45Derivation {
        cosigner: 0,
        chain: 1,
        index: 3,
    });
    tx.outputs[0].script_public_key = script_public_key(&trusted, 0, 1, 3);
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);

    tx.outputs[0].script_public_key.script[2] ^= 1;
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), Some(0));

    tx.outputs[0].ms45_hint = None;
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);

    // No eligible descriptor means there is no trusted basis for calling a
    // change claim forged. Exercise empty-store, legacy, malformed-input, and
    // descriptor-miss paths independently.
    assert_eq!(find_forged_change(&tx, &MultisigStore::new()), None);
    let mut legacy = trusted.clone();
    legacy.family = MultisigFamily::Legacy44;
    assert_eq!(find_forged_change(&tx, &store_of(&legacy)), None);
    tx.outputs[0].ms45_hint = Some(Ms45Derivation {
        cosigner: 0,
        chain: 1,
        index: 3,
    });
    let valid_input = tx.inputs[0].utxo_entry.script_public_key.clone();
    tx.inputs[0].utxo_entry.script_public_key = ScriptPublicKey::new();
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);
    tx.inputs[0].utxo_entry.script_public_key = valid_input.clone();
    tx.inputs[0].utxo_entry.script_public_key.script[2] ^= 1;
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);
    tx.inputs[0].utxo_entry.script_public_key = valid_input.clone();

    // Once the descriptor is trusted, malformed/non-P2SH output claims are
    // unverifiable (not forged), and an output identical to an input is not
    // treated as change. Cover each P2SH structural guard separately.
    let valid_output = script_public_key(&trusted, 0, 1, 3);
    tx.outputs[0].script_public_key = ScriptPublicKey::new();
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);
    for slot in [0usize, 1, 34] {
        let mut malformed = valid_output.clone();
        malformed.script[slot] ^= 1;
        tx.outputs[0].script_public_key = malformed;
        assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);
    }
    tx.outputs[0].script_public_key = valid_input;
    tx.outputs[0].ms45_hint = tx.inputs[0].ms45_hint;
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);

    // Exercise empty traversal boundaries independently: without a trusted
    // input there can be no forged-change claim, and with a trusted input but
    // zero outputs there is nothing to inspect.
    tx.num_inputs = 0;
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);
    tx.num_inputs = 1;
    tx.inputs[0].utxo_entry.script_public_key = script_public_key(&trusted, 0, 0, 7);
    tx.inputs[0].ms45_hint = Some(Ms45Derivation {
        cosigner: 0,
        chain: 0,
        index: 7,
    });
    tx.num_outputs = 0;
    assert_eq!(find_forged_change(&tx, &store_of(&trusted)), None);
}

#[test]
fn multisig_rejects_duplicate_cosigner_identity() {
    let parts = crate::wallet::key::xpub::parse_kpub_parts(b"kpub1:038f332e03405ab68380000000f0453f0894cc8c84ebf6e6208e0c7916e9ddbd14919f9bbb92b0690b4e353392020327c7136972883eab5a7722ec3d4302f888804ecce61658ae962a2c56bb7571").expect("canonical v1 kpub");
    let mut config = MultisigConfig::new();
    config.n = 3;
    assert!(config.set_cosigner(0, &parts));
    assert!(!config.set_cosigner(1, &parts));
    assert!(config.slot_empty(1));
    assert!(config.set_cosigner(0, &parts));
}

#[test]
fn transaction_limits_bound_inputs_payload_and_root_size() {
    let device = TransactionLimits {
        max_inputs: 32,
        max_payload_bytes: 768,
    };
    let mut tx = Transaction::try_new_with(device).expect("bounded transaction allocation");
    assert!(tx.ensure_input_slots(32).is_ok());
    assert_eq!(
        tx.ensure_input_slots(33),
        Err(TransactionStorageError::TooManyInputs)
    );
    assert!(tx.set_payload(&[7u8; 768]).is_ok());
    assert_eq!(tx.payload, [7u8; 768]);
    assert_eq!(
        tx.set_payload(&[7u8; 769]),
        Err(TransactionStorageError::PayloadTooLarge)
    );
    assert_eq!(
        tx.payload.len(),
        768,
        "a rejected payload leaves the old one"
    );
    tx.clear();
    assert!(tx.payload.is_empty());

    let format = Transaction::try_new().expect("format-limit transaction");
    assert_eq!(format.limits, TransactionLimits::FORMAT);
    assert_eq!(TransactionLimits::default(), TransactionLimits::FORMAT);
    assert!(core::mem::size_of::<Transaction>() <= 512);
}

#[test]
fn hd45_wallet_identity_and_cosigner_resolution_cover_match_miss_and_static() {
    const FIRST: &[u8] = b"kpub1:038f332e03405ab68380000000f0453f0894cc8c84ebf6e6208e0c7916e9ddbd14919f9bbb92b0690b4e353392020327c7136972883eab5a7722ec3d4302f888804ecce61658ae962a2c56bb7571";
    const SECOND: &[u8] = b"kpub1:038f332e03a7457270800000002908be01d75735944f29befbdbcd173ab00df2d44c6d5ab51a839413fda90cbf035b986b584de244f5d6a1939192f676a9f2992a63b0f43cdc452dcb40d9dd7081";
    let first = crate::wallet::key::xpub::parse_kpub_parts(FIRST).expect("first kpub");
    let second = crate::wallet::key::xpub::parse_kpub_parts(SECOND).expect("second kpub");

    let mut config = MultisigConfig::new();
    config.family = MultisigFamily::HD45_UNRESOLVED;
    config.m = 1;
    config.n = 2;
    assert!(config.set_cosigner(0, &first));
    assert!(config.set_cosigner(1, &second));
    let identical = config.clone();
    assert!(config.same_wallet_as(&identical));

    let mut different = identical.clone();
    different.cosigner_chain_codes[1][0] ^= 1;
    assert!(!config.same_wallet_as(&different));

    assert!(config.resolve_cosigner_index(&second));
    assert_eq!(
        config.family,
        MultisigFamily::Hd45 {
            cosigner_index: 1,
            chain: 0
        }
    );
    let mut missing = second;
    missing.parent_fp[0] ^= 1;
    assert!(!config.resolve_cosigner_index(&missing));

    let mut static_multisig = MultisigConfig::new();
    static_multisig.n = 1;
    assert!(static_multisig.resolve_cosigner_index(&missing));
    assert_eq!(static_multisig.family, MultisigFamily::Legacy44);
}

#[test]
fn signature_slots_truncate_keeps_only_the_leading_signatures() {
    let mut slots = SignatureSlots::<InputSig>::default();
    for marker in 1..=3u8 {
        assert!(slots.push(InputSig {
            pubkey_pos: marker,
            ..InputSig::EMPTY
        }));
    }
    slots.truncate(5);
    assert_eq!(slots.count(), 3);
    slots.truncate(1);
    assert_eq!(slots.count(), 1);
    assert_eq!(slots[0].pubkey_pos, 1);
    assert!(slots.push(InputSig {
        pubkey_pos: 9,
        ..InputSig::EMPTY
    }));
    assert_eq!(
        slots.iter().map(|sig| sig.pubkey_pos).collect::<Vec<_>>(),
        [1, 9]
    );
    slots.truncate(0);
    assert!(slots.is_empty());
}

fn reviewed_transaction() -> Transaction {
    let mut tx = Transaction::try_new().expect("transaction storage");
    tx.network = KaspaNetwork::Testnet;
    tx.num_inputs = 1;
    tx.inputs[0].previous_outpoint.transaction_id = [0x11; 32];
    tx.inputs[0].utxo_entry.amount = 5_000;
    tx.num_outputs = 2;
    tx.outputs[0].value = 3_000;
    tx.outputs[1].value = 1_500;
    tx.outputs[1].derivation_hint = Some(Derivation {
        branch: 1,
        index: 4,
    });
    tx
}

#[test]
fn review_digest_ignores_signatures_but_binds_every_reviewed_fact() {
    let mut tx = reviewed_transaction();
    let approved = tx.review_digest();
    assert!(tx.inputs[0].sigs.push(InputSig {
        signature: [0x42; 64],
        ..InputSig::EMPTY
    }));
    assert_eq!(
        tx.review_digest(),
        approved,
        "a signature is not a reviewed fact"
    );

    let changes: [fn(&mut Transaction); 8] = [
        |tx| tx.outputs[0].value += 1,
        |tx| tx.inputs[0].utxo_entry.amount += 1,
        |tx| tx.inputs[0].previous_outpoint.index = 1,
        |tx| {
            tx.outputs[1].derivation_hint = Some(Derivation {
                branch: 0,
                index: 4,
            })
        },
        |tx| tx.outputs[1].derivation_hint = None,
        |tx| tx.network = KaspaNetwork::Mainnet,
        |tx| tx.stealth_tweak = Some([0; 32]),
        |tx| tx.num_outputs = 1,
    ];
    for change in changes {
        let mut changed = reviewed_transaction();
        change(&mut changed);
        assert_ne!(changed.review_digest(), approved);
    }

    let mut with_payload = reviewed_transaction();
    with_payload.set_payload(&[0]).expect("payload fits");
    assert_ne!(
        with_payload.review_digest(),
        approved,
        "an empty and a one-byte payload differ"
    );
}

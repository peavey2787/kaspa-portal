use crate::{
    chain::utxo::UtxoEntry, transaction::mass::SignedInputShape,
    wallet::account::derivation::WalletData,
};

use super::{fee::DepositFeePolicy, selection::select};

fn standard_wallet() -> &'static WalletData {
    static WALLET: std::sync::OnceLock<WalletData> = std::sync::OnceLock::new();
    WALLET.get_or_init(WalletData::default)
}

fn utxo(byte: u8, amount: u64) -> UtxoEntry {
    UtxoEntry {
        tx_id: format!("{byte:02x}").repeat(32),
        index: u32::from(byte),
        amount,
        script_public_key: vec![0x20; 34],
        block_daa_score: 0,
        covenant_id: None,
    }
}

#[test]
fn covenant_selection_handles_automatic_and_manual_fee_recalculation() {
    let policy = DepositFeePolicy::new(0, false, SignedInputShape::P2PK);
    // One input cannot cover the send plus its calculated mass fee, while two can.
    let values = vec![utxo(1, 300_000), utxo(2, 300_000), utxo(3, 300_000)];
    let automatic =
        select(standard_wallet(), &values, 100_000, 1, "", policy).expect("automatic selection");
    assert!(!automatic.used_manual_selection);
    assert_eq!(automatic.selected.len(), 2);
    assert_eq!(automatic.total, 600_000);
    assert!(automatic.fee >= 100_000);
    assert_eq!(automatic.target, 100_000 + automatic.fee);

    let manual =
        select(standard_wallet(), &values, 50_000, 1, "2, 0", policy).expect("manual selection");
    assert!(manual.used_manual_selection);
    assert_eq!(manual.selected.len(), 2);
    assert_eq!(manual.total, 600_000);
    assert!(manual.fee >= 100_000);
    assert_eq!(manual.target, 50_000 + manual.fee);
}

#[test]
fn covenant_selection_rejects_ranges_and_checked_arithmetic_overflow() {
    let policy = DepositFeePolicy::new(32, true, SignedInputShape::P2PK);
    let values = vec![utxo(1, u64::MAX), utxo(2, 1)];

    assert!(matches!(
        select(standard_wallet(), &values, 1, 1, "9", policy),
        Err(error) if error.contains("out of range")
    ));
    assert!(matches!(
        select(standard_wallet(), &values, u64::MAX, 1, "", policy),
        Err(error) if error.contains("monetary range")
    ));
    assert!(matches!(
        select(standard_wallet(), &values, 0, 0, "0,1", policy),
        Err(error) if error.contains("Selected UTXO total")
    ));
}

#[test]
fn deposit_fee_policy_accounts_for_payload_and_tagged_genesis_mass() {
    let plain = DepositFeePolicy::new(0, false, SignedInputShape::P2PK)
        .calculate(1)
        .expect("fee calculation");
    let payload = DepositFeePolicy::new(512, false, SignedInputShape::P2PK)
        .calculate(1)
        .expect("fee calculation");
    let tagged = DepositFeePolicy::new(0, true, SignedInputShape::P2PK)
        .calculate(1)
        .expect("fee calculation");
    let more_inputs = DepositFeePolicy::new(0, false, SignedInputShape::P2PK)
        .calculate(3)
        .expect("fee calculation");
    assert!(payload > plain);
    assert!(tagged >= plain);
    assert!(more_inputs > plain);
}

fn decode_covenant_wire(wire: &str) -> serde_json::Value {
    let envelope = hex::decode(wire).expect("outer wire hex");
    assert_eq!(&envelope[..4], b"PSKB");
    let json_hex = core::str::from_utf8(&envelope[4..]).expect("json hex");
    serde_json::from_slice(&hex::decode(json_hex).expect("json bytes")).expect("json")
}

#[test]
fn covenant_planning_covers_manual_adjustment_payload_and_genesis_policy() {
    use super::{
        builder::{encode_from_utxos, CovenantPlanInput},
        model::CovenantEncoding,
    };

    let covenant_script = [0x51, 0xac];
    let change_script = [0x20, 0x01, 0xac];
    let calculated_fee = DepositFeePolicy::new(2, false, SignedInputShape::P2PK)
        .calculate(1)
        .expect("fee calculation");
    let manual = encode_from_utxos(
        CovenantPlanInput {
            wallet: standard_wallet(),
            send_amount: 200_000,
            fee: 1,
            funding_policy: super::model::CovenantFundingPolicy::AdjustToSelection,
            utxo_indices_csv: "0",
            encoding: CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false,
            },
            covenant_script: &covenant_script,
            change_script: &change_script,
            payload: Some(&[0xaa, 0xbb]),
        },
        vec![utxo(1, calculated_fee + 50_000)],
    )
    .expect("manual selection adjusts to available amount");
    let document = decode_covenant_wire(&manual);
    assert_eq!(document[0]["outputs"][0]["amount"], "50000");
    assert_eq!(document[0]["global"]["txPayload"], "aabb");

    let tagged = encode_from_utxos(
        CovenantPlanInput {
            wallet: standard_wallet(),
            send_amount: 0,
            fee: 1,
            funding_policy: super::model::CovenantFundingPolicy::AdjustToSelection,
            utxo_indices_csv: "",
            encoding: CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: true,
            },
            covenant_script: &covenant_script,
            change_script: &change_script,
            payload: Some(&[]),
        },
        vec![utxo(2, 20_000_000)],
    )
    .expect("tagged genesis sweep");
    let document = decode_covenant_wire(&tagged);
    let amount = document[0]["outputs"][0]["amount"]
        .as_str()
        .expect("exact covenant amount must be a decimal string")
        .parse::<u64>()
        .expect("valid u64 covenant amount");
    assert!(amount >= 10_000_000);
    assert!(document[0]["outputs"][0]["covenantBinding"].is_object());
}

#[test]
fn covenant_planning_rejects_insufficient_small_and_invalid_genesis_funding() {
    use super::{
        builder::{encode_from_utxos, CovenantPlanInput},
        model::CovenantEncoding,
    };
    let script = [0x51];
    let base = |encoding, send_amount, csv| CovenantPlanInput {
        wallet: standard_wallet(),
        send_amount,
        fee: 1,
        funding_policy: super::model::CovenantFundingPolicy::AdjustToSelection,
        utxo_indices_csv: csv,
        encoding,
        covenant_script: &script,
        change_script: &script,
        payload: None,
    };

    assert!(encode_from_utxos(
        base(
            CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false
            },
            1_000_000,
            ""
        ),
        vec![utxo(1, 100_000)],
    )
    .unwrap_err()
    .contains("Insufficient funds"));

    assert!(encode_from_utxos(
        base(
            CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: true
            },
            1,
            ""
        ),
        vec![utxo(1, 500_000)],
    )
    .unwrap_err()
    .contains("too small"));

    assert!(encode_from_utxos(
        base(
            CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false
            },
            1,
            "0"
        ),
        vec![utxo(1, 500_000)],
    )
    .unwrap_err()
    .contains("requires payload bytes"));

    let mut bad = utxo(1, 20_000_000);
    bad.tx_id = "00".into();
    assert!(encode_from_utxos(
        base(CovenantEncoding::BoundGenesis, 10_000_000, ""),
        vec![bad],
    )
    .unwrap_err()
    .contains("txid not 32 bytes"));

    crate::test_support::assert_err_text(
        &encode_from_utxos(
            base(CovenantEncoding::BoundGenesis, 10_000_000, ""),
            Vec::new(),
        ),
        "Insufficient funds: 0 < 10000001",
    );
}

#[test]
fn covenant_request_preparation_covers_payload_bound_and_invalid_hex_paths() {
    use super::{
        builder::prepare_request,
        model::{CovenantBuildRequest, CovenantEncoding},
    };

    let covenant_address = crate::primitives::address::encode_p2pk_address(&[0x61; 32], "kaspa");
    let change_address = crate::primitives::address::encode_p2pk_address(&[0x62; 32], "kaspa");
    let wallet = WalletData {
        receive_addresses: vec![change_address.clone()],
        ..WalletData::default()
    };
    fn request<'a>(
        wallet: &'a WalletData,
        covenant_address: &'a str,
        change_address: &'a str,
        encoding: CovenantEncoding<'a>,
    ) -> CovenantBuildRequest<'a> {
        CovenantBuildRequest {
            wallet,
            covenant_address,
            send_amount: 20_000_000,
            fee: 1_000,
            change_address,
            funding_policy: super::model::CovenantFundingPolicy::AdjustToSelection,
            utxo_indices_csv: "",
            encoding,
        }
    }

    let payload = request(
        &wallet,
        &covenant_address,
        &change_address,
        CovenantEncoding::Payload {
            payload_hex: "aabb",
            tag_genesis: false,
        },
    );
    assert!(prepare_request(&payload).is_ok());

    let bound = request(
        &wallet,
        &covenant_address,
        &change_address,
        CovenantEncoding::BoundGenesis,
    );
    assert!(prepare_request(&bound).is_ok());

    let invalid = request(
        &wallet,
        &covenant_address,
        &change_address,
        CovenantEncoding::Payload {
            payload_hex: "not-hex",
            tag_genesis: false,
        },
    );
    assert!(matches!(
        prepare_request(&invalid),
        Err(error) if error.contains("Bad payload hex")
    ));

    let testnet_address = crate::primitives::address::encode_p2pk_address(&[0x55; 32], "kaspatest");
    let wrong_network = "Address is on the 'kaspatest' network, but this transaction is on 'kaspa'";
    for (covenant, change) in [
        (&testnet_address, &change_address),
        (&covenant_address, &testnet_address),
    ] {
        let cross_network = request(&wallet, covenant, change, CovenantEncoding::BoundGenesis);
        assert_eq!(
            prepare_request(&cross_network).err().as_deref(),
            Some(wrong_network)
        );
    }
}

#[test]
fn covenant_builder_boundary_rejects_invalid_addresses_before_network_io() {
    use super::{
        builder::build,
        model::{CovenantBuildRequest, CovenantEncoding},
    };
    use crate::test_support::{fail_network_client, ready};

    let wallet = WalletData::default();
    let request = CovenantBuildRequest {
        wallet: &wallet,
        covenant_address: "not-an-address",
        send_amount: 20_000_000,
        fee: 300_000,
        change_address: "not-an-address",
        funding_policy: super::model::CovenantFundingPolicy::AdjustToSelection,
        utxo_indices_csv: "",
        encoding: CovenantEncoding::BoundGenesis,
    };
    let client = fail_network_client();
    crate::test_support::assert_err_text(
        &ready(build(&client, request)),
        "Wallet has no receive address",
    );
}

#[test]
fn deposit_fee_policy_is_byte_mass_exact_across_payload_tag_and_input_boundaries() {
    assert_eq!(
        DepositFeePolicy::new(0, false, SignedInputShape::P2PK)
            .calculate(0)
            .expect("fee calculation"),
        100_000
    );
    assert_eq!(
        DepositFeePolicy::new(0, false, SignedInputShape::P2PK)
            .calculate(1)
            .expect("fee calculation"),
        222_985
    );
    assert_eq!(
        DepositFeePolicy::new(512, false, SignedInputShape::P2PK)
            .calculate(1)
            .expect("fee calculation"),
        281_865
    );
    assert_eq!(
        DepositFeePolicy::new(0, true, SignedInputShape::P2PK)
            .calculate(1)
            .expect("fee calculation"),
        226_665
    );
    assert_eq!(
        DepositFeePolicy::new(0, false, SignedInputShape::P2PK)
            .calculate(3)
            .expect("fee calculation"),
        479_435
    );
    assert_eq!(
        DepositFeePolicy::new(32, true, SignedInputShape::P2PK)
            .calculate(2)
            .expect("fee calculation"),
        358_570
    );
}

#[test]
fn deposit_fee_policy_reports_overflow_instead_of_panicking() {
    assert!(matches!(
        DepositFeePolicy::new(u64::MAX, false, SignedInputShape::P2PK).calculate(1),
        Err(error) if error.contains("overflow")
    ));
    assert!(matches!(
        DepositFeePolicy::new(0, false, SignedInputShape::P2PK).calculate(u64::MAX),
        Err(error) if error.contains("overflow")
    ));
}

#[test]
fn covenant_adjustment_and_change_boundaries_are_amount_exact() {
    use super::{
        builder::{encode_from_utxos, CovenantPlanInput},
        model::CovenantEncoding,
    };

    let covenant_script = [0x51, 0xac];
    let change_script = [0x20, 0x01, 0xac];
    let input = |send_amount, fee, csv, encoding, payload| CovenantPlanInput {
        wallet: standard_wallet(),
        send_amount,
        fee,
        funding_policy: super::model::CovenantFundingPolicy::AdjustToSelection,
        utxo_indices_csv: csv,
        encoding,
        covenant_script: &covenant_script,
        change_script: &change_script,
        payload,
    };

    let manual = encode_from_utxos(
        input(
            10_000_000,
            300_000,
            "0",
            CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false,
            },
            Some(&[]),
        ),
        vec![utxo(0x71, 10_200_000)],
    )
    .expect("manual shortfall adjusts send");
    let manual_doc = decode_covenant_wire(&manual);
    assert_eq!(manual_doc[0]["outputs"].as_array().unwrap().len(), 1);
    assert_eq!(manual_doc[0]["outputs"][0]["amount"], "9900000");

    assert!(encode_from_utxos(
        input(
            1_000_000,
            300_000,
            "0",
            CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false
            },
            Some(&[]),
        ),
        vec![utxo(0x72, 300_000)],
    )
    .unwrap_err()
    .contains("Insufficient funds"));

    assert!(encode_from_utxos(
        input(
            10_000_000,
            300_000,
            "",
            CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false
            },
            Some(&[]),
        ),
        vec![utxo(0x73, 10_200_000)],
    )
    .unwrap_err()
    .contains("Insufficient funds"));

    let change = encode_from_utxos(
        input(
            10_000_000,
            300_000,
            "",
            CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false,
            },
            Some(&[]),
        ),
        vec![utxo(0x74, 12_000_000)],
    )
    .expect("plain covenant change");
    let change_doc = decode_covenant_wire(&change);
    assert_eq!(change_doc[0]["outputs"].as_array().unwrap().len(), 2);
    assert_eq!(change_doc[0]["outputs"][0]["amount"], "10000000");
    assert_eq!(change_doc[0]["outputs"][1]["amount"], "1700000");
}

#[test]
fn exact_funding_refuses_a_short_manual_selection_and_deposits_the_amount_asked_for() {
    use super::{
        builder::{encode_from_utxos, CovenantPlanInput},
        model::{CovenantEncoding, CovenantFundingPolicy},
    };

    let covenant_script = [0x51, 0xac];
    let change_script = [0x20, 0x01, 0xac];
    let build = |amount| {
        encode_from_utxos(
            CovenantPlanInput {
                wallet: standard_wallet(),
                send_amount: 10_000_000,
                fee: 300_000,
                funding_policy: CovenantFundingPolicy::Exact,
                utxo_indices_csv: "0",
                encoding: CovenantEncoding::Payload {
                    payload_hex: "",
                    tag_genesis: false,
                },
                covenant_script: &covenant_script,
                change_script: &change_script,
                payload: Some(&[]),
            },
            vec![utxo(0x77, amount)],
        )
    };

    // The same coin that `AdjustToSelection` deposits as 9,900,000 sompi.
    assert_eq!(
        build(10_200_000).unwrap_err(),
        "Insufficient funds: 10200000 < 10300000"
    );
    assert_eq!(
        build(10_299_999).unwrap_err(),
        "Insufficient funds: 10299999 < 10300000"
    );

    let covered = decode_covenant_wire(&build(10_300_000).expect("exactly covered"));
    assert_eq!(covered[0]["outputs"].as_array().unwrap().len(), 1);
    assert_eq!(covered[0]["outputs"][0]["amount"], "10000000");

    let with_change = decode_covenant_wire(&build(10_350_000).expect("covered with change"));
    assert_eq!(with_change[0]["outputs"][0]["amount"], "10000000");
    assert_eq!(with_change[0]["outputs"][1]["amount"], "50000");
}

#[test]
fn tagged_genesis_policy_observes_zero_send_and_exact_floor_boundaries() {
    use super::{
        builder::{encode_from_utxos, CovenantPlanInput},
        model::CovenantEncoding,
    };

    let covenant_script = [0x51, 0xac];
    let change_script = [0x20, 0x01, 0xac];
    let tagged_fee = DepositFeePolicy::new(0, true, SignedInputShape::P2PK)
        .calculate(1)
        .expect("fee calculation");
    let make = |send_amount, tag_genesis, total| {
        encode_from_utxos(
            CovenantPlanInput {
                wallet: standard_wallet(),
                send_amount,
                fee: 1,
                funding_policy: super::model::CovenantFundingPolicy::AdjustToSelection,
                utxo_indices_csv: "",
                encoding: CovenantEncoding::Payload {
                    payload_hex: "",
                    tag_genesis,
                },
                covenant_script: &covenant_script,
                change_script: &change_script,
                payload: Some(&[]),
            },
            vec![utxo(0x75, total)],
        )
    };

    let exact = make(0, true, tagged_fee + 10_000_000).expect("exact tagged floor");
    let exact_doc = decode_covenant_wire(&exact);
    assert_eq!(exact_doc[0]["outputs"].as_array().unwrap().len(), 1);
    assert_eq!(exact_doc[0]["outputs"][0]["amount"], "10000000");

    assert!(make(0, true, tagged_fee + 9_999_999)
        .unwrap_err()
        .contains("too small"));

    let plain_fee = DepositFeePolicy::new(0, false, SignedInputShape::P2PK)
        .calculate(1)
        .expect("fee calculation");
    let zero_plain = make(0, false, plain_fee + 10_000_000).expect("plain zero send");
    let zero_doc = decode_covenant_wire(&zero_plain);
    assert_eq!(zero_doc[0]["outputs"][0]["amount"], "0");
    assert_eq!(zero_doc[0]["outputs"][1]["amount"], "10000000");

    let tagged_nonzero = make(10_000_000, true, tagged_fee + 12_000_000)
        .expect("tagged nonzero send remains explicit");
    let tagged_doc = decode_covenant_wire(&tagged_nonzero);
    assert_eq!(tagged_doc[0]["outputs"][0]["amount"], "10000000");
    assert_eq!(tagged_doc[0]["outputs"][1]["amount"], "2000000");
}

#[test]
fn covenant_funding_policy_folds_only_opted_in_manual_sub_kip9_change() {
    use super::{
        builder::{encode_from_utxos, CovenantPlanInput},
        model::{CovenantEncoding, CovenantFundingPolicy},
    };

    let covenant_script = [0x51, 0xac];
    let change_script = [0x20, 0x01, 0xac];
    let fee = DepositFeePolicy::new(0, false, SignedInputShape::P2PK)
        .calculate(1)
        .expect("fee calculation");
    let total = fee + 15_000_000;
    let build = |policy| {
        encode_from_utxos(
            CovenantPlanInput {
                wallet: standard_wallet(),
                send_amount: 10_000_000,
                fee: 1,
                funding_policy: policy,
                utxo_indices_csv: "0",
                encoding: CovenantEncoding::Payload {
                    payload_hex: "",
                    tag_genesis: false,
                },
                covenant_script: &covenant_script,
                change_script: &change_script,
                payload: Some(&[]),
            },
            vec![utxo(0x76, total)],
        )
    };

    let preserved =
        decode_covenant_wire(&build(CovenantFundingPolicy::AdjustToSelection).expect("preserved"));
    assert_eq!(preserved[0]["outputs"].as_array().unwrap().len(), 2);
    assert_eq!(preserved[0]["outputs"][1]["amount"], "5000000");

    let folded =
        decode_covenant_wire(&build(CovenantFundingPolicy::FoldSubKip9Change).expect("folded"));
    assert_eq!(folded[0]["outputs"].as_array().unwrap().len(), 1);
    assert_eq!(folded[0]["outputs"][0]["amount"], "15000000");
}

#[test]
fn covenant_fee_shape_preserves_p2sh_accounting_and_overflow_checks() {
    use crate::transaction::mass::CovenantFeeShape;

    let plain = CovenantFeeShape {
        wallet_inputs: 1,
        wallet_input: SignedInputShape::P2PK,
        redeem_bytes: 0,
        payload_bytes: 0,
        binding_bytes: 0,
    }
    .calculate()
    .expect("plain fee");
    let p2sh = CovenantFeeShape {
        wallet_inputs: 1,
        wallet_input: SignedInputShape::P2PK,
        redeem_bytes: 64,
        payload_bytes: 0,
        binding_bytes: 0,
    }
    .calculate()
    .expect("p2sh fee");
    assert!(p2sh > plain);

    assert!(matches!(
        CovenantFeeShape {
            wallet_inputs: 0,
            wallet_input: SignedInputShape::P2PK,
            redeem_bytes: u64::MAX,
            payload_bytes: 0,
            binding_bytes: 0,
        }
        .calculate(),
        Err(error) if error.contains("P2SH input-byte estimate overflow")
    ));

    assert!(matches!(
        CovenantFeeShape {
            wallet_inputs: u64::MAX,
            wallet_input: SignedInputShape::P2PK,
            redeem_bytes: 1,
            payload_bytes: 0,
            binding_bytes: 0,
        }
        .calculate(),
        Err(error) if error.contains("input-count overflow")
    ));
    assert!(matches!(
        CovenantFeeShape {
            wallet_inputs: 20_000_000_000_000_000,
            wallet_input: SignedInputShape::P2PK,
            redeem_bytes: 0,
            payload_bytes: 0,
            binding_bytes: 0,
        }
        .calculate(),
        Err(error) if error.contains("signature-operation mass overflow")
    ));
    assert!(matches!(
        CovenantFeeShape {
            wallet_inputs: 0,
            wallet_input: SignedInputShape::P2PK,
            redeem_bytes: 0,
            payload_bytes: 0,
            binding_bytes: u64::MAX,
        }
        .calculate(),
        Err(error) if error.contains("output-byte estimate overflow")
    ));
    assert!(matches!(
        CovenantFeeShape {
            wallet_inputs: 0,
            wallet_input: SignedInputShape::P2PK,
            redeem_bytes: 0,
            payload_bytes: u64::MAX,
            binding_bytes: 0,
        }
        .calculate(),
        Err(error) if error.contains("transaction-byte estimate overflow")
    ));
}

#[test]
fn change_fold_short_circuit_terms_are_independent() {
    assert_eq!(
        super::builder::apply_change_fold(
            super::model::CovenantFundingPolicy::AdjustToSelection,
            100,
            101,
            0,
            true
        ),
        Ok(100),
    );
    assert_eq!(
        super::builder::apply_change_fold(
            super::model::CovenantFundingPolicy::FoldSubKip9Change,
            100,
            101,
            0,
            false
        ),
        Ok(100),
    );
    assert_eq!(
        super::builder::apply_change_fold(
            super::model::CovenantFundingPolicy::FoldSubKip9Change,
            100,
            101,
            0,
            true
        ),
        Ok(101),
    );

    let selected = 100_000_000;
    let fee = 10_000;
    let total = selected + fee + super::model::KIP9_MIN_CHANGE_SOMPI;
    assert_eq!(
        super::builder::apply_change_fold(
            super::model::CovenantFundingPolicy::FoldSubKip9Change,
            selected,
            total,
            fee,
            true,
        ),
        Ok(selected),
        "change at the KIP-9 minimum is preserved rather than folded",
    );
}

#[test]
fn a_hidden_key_deposit_spends_whole_addresses_through_their_redeem_scripts() {
    use super::{
        builder::{encode_from_utxos, CovenantPlanInput},
        model::{CovenantEncoding, CovenantFundingPolicy},
    };
    use crate::{
        primitives::address::address_to_script_pubkey,
        wallet::{
            account::hidden_key::import_hidden_key_kpub,
            derivation::kip22,
            key::xpub::{derive_and_serialize_kip22_kpub, KPUB_MAX_LEN},
        },
    };

    let seed = [0x52; 64];
    let mut kpub = [0u8; KPUB_MAX_LEN];
    let len = derive_and_serialize_kip22_kpub(&seed, &mut kpub).unwrap();
    let wallet =
        import_hidden_key_kpub(core::str::from_utf8(&kpub[..len]).unwrap(), "kaspa").unwrap();
    let at = |address: &str, byte, amount| UtxoEntry {
        script_public_key: address_to_script_pubkey(address).unwrap(),
        ..utxo(byte, amount)
    };
    let busy = &wallet.receive_addresses[0];
    let utxos = vec![
        at(busy, 1, 30_000_000),
        at(&wallet.receive_addresses[1], 2, 5_000_000),
        at(busy, 3, 1_000_000),
    ];
    let covenant_script = [0x51, 0xac];
    let change_script = address_to_script_pubkey(&wallet.change_addresses[0]).unwrap();
    let wire = encode_from_utxos(
        CovenantPlanInput {
            wallet: &wallet,
            send_amount: 10_000_000,
            fee: 1,
            funding_policy: CovenantFundingPolicy::AdjustToSelection,
            utxo_indices_csv: "",
            encoding: CovenantEncoding::Payload {
                payload_hex: "",
                tag_genesis: false,
            },
            covenant_script: &covenant_script,
            change_script: &change_script,
            payload: Some(&[]),
        },
        utxos,
    )
    .expect("hidden-key deposit");
    let document = decode_covenant_wire(&wire);
    let inputs = document[0]["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 2);
    let account = kip22::derive_account_key(&seed, 0).unwrap();
    let key = kip22::derive_address_key(&account, kip22::Chain::Receive, 0)
        .unwrap()
        .public_key_x_only()
        .unwrap();
    for input in inputs {
        assert_eq!(
            input["redeemScript"],
            hex::encode(kip22::redeem_script(&key))
        );
        assert_eq!(input["sequence"], u64::MAX.to_string());
    }

    let fee = |shape| DepositFeePolicy::new(0, false, shape).calculate(2).unwrap();
    // Two 35-byte redeem-script pushes at the minimum rate, with the 15% markup.
    assert_eq!(
        fee(SignedInputShape::HIDDEN_KEY) - fee(SignedInputShape::P2PK),
        2 * 35 * crate::transaction::mass::MIN_STANDARD_FEE_RATE_SOMPI_PER_GRAM * 115 / 100
    );
}

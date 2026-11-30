use core::ops::Range;

use crate::wallet::{
    account::{
        derivation::{extend_addresses, import_kpub},
        hidden_key::{
            append_hidden_key_batch, import_hidden_key_batch, import_hidden_key_kpub,
            import_hidden_key_kpub_raw,
        },
        AddressFormat, HiddenKeyBatch, OwnedAddress, WalletData,
    },
    derivation::kip22::{self, Chain},
    key::xpub::{
        derive_and_serialize_kip22_kpub, derive_kip22_raw_kpub_payload, KPUB_MAX_LEN,
        XPUB_PAYLOAD_LEN,
    },
};

const SEED: [u8; 64] = [0x31; 64];

fn key_at(chain: Chain, index: u32) -> [u8; 32] {
    let account = kip22::derive_account_key(&SEED, 0).unwrap();
    kip22::derive_address_key(&account, chain, index)
        .unwrap()
        .public_key_x_only()
        .unwrap()
}

fn hex_keys(chain: Chain, indices: Range<u32>) -> Vec<String> {
    indices
        .map(|index| hex::encode(key_at(chain, index)))
        .collect()
}

fn kip22_kpub() -> String {
    let mut out = [0u8; KPUB_MAX_LEN];
    let len = derive_and_serialize_kip22_kpub(&SEED, &mut out).unwrap();
    core::str::from_utf8(&out[..len]).unwrap().to_string()
}

fn batch(receive: Range<u32>, change: Range<u32>) -> HiddenKeyBatch {
    HiddenKeyBatch {
        account_id: "ABCD01".to_string(),
        receive_start: receive.start,
        receive_keys: hex_keys(Chain::Receive, receive),
        change_start: change.start,
        change_keys: hex_keys(Chain::Change, change),
    }
}

fn assert_chain_matches(addresses: &[String], keys: &[String], chain: Chain, prefix: &str) {
    assert_eq!(addresses.len(), keys.len());
    for (index, (address, key)) in (0u32..).zip(addresses.iter().zip(keys)) {
        let expected = key_at(chain, index);
        assert_eq!(address, &kip22::address(&expected, prefix));
        assert_eq!(key, &hex::encode(expected));
    }
}

#[test]
fn a_kip22_kpub_watches_the_addresses_the_signer_derives() {
    let wallet = import_hidden_key_kpub(&kip22_kpub(), "kaspatest").unwrap();
    assert_eq!(wallet.format, AddressFormat::HiddenKey);
    assert!(wallet.account_id.is_empty());
    assert_eq!(wallet.receive_addresses.len(), 20);
    assert_eq!(wallet.change_addresses.len(), 20);
    assert_chain_matches(
        &wallet.receive_addresses,
        &wallet.receive_keys,
        Chain::Receive,
        "kaspatest",
    );
    assert_chain_matches(
        &wallet.change_addresses,
        &wallet.change_keys,
        Chain::Change,
        "kaspatest",
    );

    let extended = extend_addresses(&wallet, 2, 1, "kaspatest").unwrap();
    assert_eq!(extended.receive_addresses.len(), 22);
    assert_eq!(extended.change_addresses.len(), 21);
    assert_chain_matches(
        &extended.receive_addresses,
        &extended.receive_keys,
        Chain::Receive,
        "kaspatest",
    );
    assert_chain_matches(
        &extended.change_addresses,
        &extended.change_keys,
        Chain::Change,
        "kaspatest",
    );

    let mut payload = [0u8; XPUB_PAYLOAD_LEN];
    derive_kip22_raw_kpub_payload(&SEED, &mut payload).unwrap();
    let raw = import_hidden_key_kpub_raw(&payload, "kaspatest").unwrap();
    assert_eq!(raw.receive_addresses, wallet.receive_addresses);
    assert_eq!(raw.kpub, wallet.kpub);
}

#[test]
fn the_same_kpub_read_as_standard_watches_different_addresses() {
    let hidden = import_hidden_key_kpub(&kip22_kpub(), "kaspa").unwrap();
    let standard = import_kpub(&kip22_kpub(), "kaspa").unwrap();
    assert_eq!(standard.format, AddressFormat::Standard);
    assert!(standard.receive_keys.is_empty());
    assert_ne!(standard.receive_addresses[0], hidden.receive_addresses[0]);
}

#[test]
fn address_batches_start_and_continue_each_chain() {
    let wallet = import_hidden_key_batch(&batch(0..3, 0..2), "kaspa").unwrap();
    assert_eq!(wallet.format, AddressFormat::HiddenKey);
    assert!(wallet.kpub.is_empty());
    assert_eq!(wallet.account_id, "abcd01");
    assert_chain_matches(
        &wallet.receive_addresses,
        &wallet.receive_keys,
        Chain::Receive,
        "kaspa",
    );
    crate::test_support::assert_err_text(
        &extend_addresses(&wallet, 1, 1, "kaspa"),
        "This wallet is watched by an address batch; export a new batch from the signer",
    );

    let extended = append_hidden_key_batch(&wallet, &batch(3..5, 2..3), "kaspa").unwrap();
    assert_eq!(extended.receive_addresses.len(), 5);
    assert_eq!(extended.change_addresses.len(), 3);
    assert_chain_matches(
        &extended.receive_addresses,
        &extended.receive_keys,
        Chain::Receive,
        "kaspa",
    );
    assert_chain_matches(
        &extended.change_addresses,
        &extended.change_keys,
        Chain::Change,
        "kaspa",
    );

    // A chain the batch leaves empty may name any start.
    let receive_only = HiddenKeyBatch {
        change_start: 99,
        ..batch(3..4, 0..0)
    };
    let appended = append_hidden_key_batch(&wallet, &receive_only, "kaspa").unwrap();
    assert_eq!(appended.receive_addresses.len(), 4);
    assert_eq!(appended.change_addresses.len(), 2);
}

#[test]
fn a_batch_that_skips_repeats_or_switches_accounts_is_refused() {
    let wallet = import_hidden_key_batch(&batch(0..3, 0..2), "kaspa").unwrap();
    crate::test_support::assert_err_text(
        &append_hidden_key_batch(&wallet, &batch(4..5, 2..3), "kaspa"),
        "Address batch starts at index 4, but the wallet holds 3 addresses on that chain",
    );
    crate::test_support::assert_err_text(
        &append_hidden_key_batch(&wallet, &batch(3..4, 1..2), "kaspa"),
        "Address batch starts at index 1, but the wallet holds 2 addresses on that chain",
    );
    let other_account = HiddenKeyBatch {
        account_id: "abcd02".to_string(),
        ..batch(3..4, 2..3)
    };
    crate::test_support::assert_err_text(
        &append_hidden_key_batch(&wallet, &other_account, "kaspa"),
        "This address batch is from a different signer account",
    );

    let kpub_wallet = import_hidden_key_kpub(&kip22_kpub(), "kaspa").unwrap();
    let standard = import_kpub(&kip22_kpub(), "kaspa").unwrap();
    for target in [&kpub_wallet, &standard, &WalletData::default()] {
        crate::test_support::assert_err_text(
            &append_hidden_key_batch(target, &batch(3..4, 2..3), "kaspa"),
            "Only a hidden-key wallet watched by address batches takes a batch",
        );
    }
}

#[test]
fn a_batch_needs_receive_keys_real_points_and_a_bounded_fingerprint() {
    crate::test_support::assert_err_text(
        &import_hidden_key_batch(&batch(0..0, 0..2), "kaspa"),
        "An address batch needs at least one receive key",
    );
    let with_key = |key: &str| HiddenKeyBatch {
        receive_keys: vec![key.to_string()],
        ..batch(0..1, 0..0)
    };
    crate::test_support::assert_err_text(
        &import_hidden_key_batch(&with_key("zz"), "kaspa"),
        "Address key zz is not 32 bytes of hex",
    );
    let short = "11".repeat(31);
    crate::test_support::assert_err_text(
        &import_hidden_key_batch(&with_key(&short), "kaspa"),
        &format!("Address key {short} is not 32 bytes of hex"),
    );
    let off_curve = "ff".repeat(32);
    crate::test_support::assert_err_text(
        &import_hidden_key_batch(&with_key(&off_curve), "kaspa"),
        &format!("Address key {off_curve} is not a secp256k1 point"),
    );
    for account_id in [String::new(), "zz".to_string(), "00".repeat(33)] {
        let bad = HiddenKeyBatch {
            account_id,
            ..batch(0..1, 0..0)
        };
        crate::test_support::assert_err_text(
            &import_hidden_key_batch(&bad, "kaspa"),
            "Account fingerprint must be 1 to 32 bytes of hex",
        );
    }
    let max_id = HiddenKeyBatch {
        account_id: "00".repeat(32),
        ..batch(0..1, 0..0)
    };
    assert!(import_hidden_key_batch(&max_id, "kaspa").is_ok());

    let unknown_field = r#"{"account_id":"ab","receive_start":0,"receive_keys":[],
        "change_start":0,"change_keys":[],"kpub":"x"}"#;
    assert!(serde_json::from_str::<HiddenKeyBatch>(unknown_field).is_err());
}

#[test]
fn owned_scripts_name_each_address_and_its_hidden_key() {
    let wallet = import_hidden_key_batch(&batch(0..2, 0..1), "kaspa").unwrap();
    let owned = wallet.owned_scripts().unwrap();
    assert_eq!(owned.len(), 3);
    for (branch, chain, index) in [
        (0, Chain::Receive, 0),
        (0, Chain::Receive, 1),
        (1, Chain::Change, 0),
    ] {
        let key = key_at(chain, index);
        let script =
            crate::primitives::address::p2sh_script(&kip22::redeem_script_hash(&key)).to_vec();
        assert_eq!(
            owned[&script],
            OwnedAddress {
                branch,
                index,
                hidden_key: Some(key),
            }
        );
    }

    let standard = import_kpub(&kip22_kpub(), "kaspa").unwrap();
    let owned = standard.owned_scripts().unwrap();
    assert_eq!(owned.len(), 40);
    assert!(owned.values().all(|address| address.hidden_key.is_none()));
}

#[test]
fn a_hidden_key_that_does_not_produce_its_address_is_refused() {
    let wallet = import_hidden_key_batch(&batch(0..2, 0..1), "kaspa").unwrap();

    let mut swapped = wallet.clone();
    swapped.receive_keys.swap(0, 1);
    crate::test_support::assert_err_text(
        &swapped.owned_scripts(),
        "Hidden-key wallet key 0 does not match its address",
    );

    let mut missing = wallet.clone();
    missing.change_keys.clear();
    crate::test_support::assert_err_text(
        &missing.owned_scripts(),
        "Hidden-key wallet has no key for address 0",
    );

    let mut corrupt = wallet;
    corrupt.receive_keys[1] = "ff".repeat(32);
    crate::test_support::assert_err_text(
        &corrupt.owned_scripts(),
        &format!("Address key {} is not a secp256k1 point", "ff".repeat(32)),
    );
}

#[test]
fn wallet_json_states_its_format_and_omits_absent_hidden_keys() {
    let standard = import_kpub(&kip22_kpub(), "kaspa").unwrap();
    let json = serde_json::to_value(&standard).unwrap();
    assert_eq!(json["format"], "standard");
    assert!(json.get("account_id").is_none());
    assert!(json.get("receive_keys").is_none());
    assert!(json.get("change_keys").is_none());

    let mut without_format = json;
    without_format.as_object_mut().unwrap().remove("format");
    let read: WalletData = serde_json::from_value(without_format).unwrap();
    assert_eq!(read.format, AddressFormat::Standard);

    let hidden = import_hidden_key_batch(&batch(0..1, 0..1), "kaspa").unwrap();
    let json = serde_json::to_value(&hidden).unwrap();
    assert_eq!(json["format"], "hidden_key");
    assert_eq!(json["account_id"], "abcd01");
    let read: WalletData = serde_json::from_value(json).unwrap();
    assert_eq!(read.receive_keys, hidden.receive_keys);
    assert_eq!(read.format, AddressFormat::HiddenKey);
}

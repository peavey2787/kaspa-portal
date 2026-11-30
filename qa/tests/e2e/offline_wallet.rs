use kaspa_portal::{
    wallet::{
        account::{AddressFormat, HiddenKeyBatch},
        derivation::kip22,
    },
    KaspaPortal,
};

use crate::support::standard_network;

use crate::support::{deterministic_kpub, deterministic_raw_kpub};

#[test]
#[ignore = "Pass 2 E2E: run through qa/scripts/run-e2e-rust"]
fn rust_offline_wallet() {
    let network = standard_network();
    let portal = KaspaPortal::builder()
        .network(network)
        .build()
        .expect("offline portal");
    let wallet_api = portal.wallet();

    let kpub = deterministic_kpub(7);
    let wallet = wallet_api.import_kpub(&kpub).expect("text kpub import");
    assert_eq!(wallet.receive_addresses.len(), 20);
    assert_eq!(wallet.change_addresses.len(), 20);
    let expected_prefix = format!("{}:", network.address_prefix());
    assert!(wallet
        .receive_addresses
        .iter()
        .all(|value| value.starts_with(&expected_prefix)));

    let raw = deterministic_raw_kpub(7);
    let raw_wallet = wallet_api.import_kpub_raw(&raw).expect("raw kpub import");
    assert_eq!(raw_wallet.kpub, wallet.kpub);
    assert_eq!(raw_wallet.receive_addresses, wallet.receive_addresses);

    let hidden = wallet_api
        .import_hidden_key_kpub(&kpub)
        .expect("hidden-key kpub import");
    assert_eq!(hidden.format, AddressFormat::HiddenKey);
    assert_eq!(hidden.receive_keys.len(), 20);
    let first_key: [u8; 32] = hex::decode(&hidden.receive_keys[0])
        .expect("hex key")
        .try_into()
        .expect("32-byte key");
    assert_eq!(
        hidden.receive_addresses[0],
        kip22::address(&first_key, network.address_prefix())
    );
    let raw_hidden = wallet_api
        .import_hidden_key_kpub_raw(&raw)
        .expect("raw hidden-key kpub import");
    assert_eq!(raw_hidden.receive_addresses, hidden.receive_addresses);

    let batch = HiddenKeyBatch {
        account_id: "0102".to_string(),
        receive_start: 0,
        receive_keys: hidden.receive_keys[..2].to_vec(),
        change_start: 0,
        change_keys: hidden.change_keys[..1].to_vec(),
    };
    let watched = wallet_api
        .import_hidden_key_batch(&batch)
        .expect("hidden-key batch import");
    assert!(watched.kpub.is_empty());
    assert_eq!(watched.receive_addresses, hidden.receive_addresses[..2]);
    let next = HiddenKeyBatch {
        receive_start: 2,
        receive_keys: hidden.receive_keys[2..3].to_vec(),
        change_start: 1,
        change_keys: Vec::new(),
        ..batch
    };
    let appended = wallet_api
        .append_hidden_key_batch(&watched, &next)
        .expect("hidden-key batch append");
    assert_eq!(appended.receive_addresses, hidden.receive_addresses[..3]);
    assert_eq!(appended.change_addresses, hidden.change_addresses[..1]);

    let extended = wallet_api
        .extend_addresses(&wallet, 3, 2)
        .expect("extend address ranges");
    assert_eq!(extended.receive_addresses.len(), 23);
    assert_eq!(extended.change_addresses.len(), 22);
    assert_eq!(
        &extended.receive_addresses[..20],
        wallet.receive_addresses.as_slice()
    );

    let words12 = wallet_api.mnemonic_12_from_entropy(&[0x11; 16]);
    let words24 = wallet_api.mnemonic_24_from_entropy(&[0x22; 32]);
    assert_eq!(words12.indices.len(), 12);
    assert_eq!(words24.indices.len(), 24);
    assert_eq!(wallet_api.prefix(), network.address_prefix());
}

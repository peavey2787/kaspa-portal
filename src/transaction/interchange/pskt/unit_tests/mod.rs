// Kaspa Portal — organized PSKT subsystem
// License: GPL-3.0

use serde_json::Value;

use super::wire::{decode_root, inject_tx_payload};
use super::*;

mod exact_json;
mod review;
mod review_boundaries;

/// Fill the PSKT fields the canonical grammar requires but review fixtures omit.
pub(super) fn canonical_test_pskt(mut value: Value) -> Value {
    fn normalize_one(pskt: &mut Value) {
        let input_count = pskt
            .get("inputs")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let output_count = pskt
            .get("outputs")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if let Some(global) = pskt.get_mut("global").and_then(Value::as_object_mut) {
            global.entry("version").or_insert(Value::from(0u8));
            global.entry("txVersion").or_insert(Value::from(0u8));
            global
                .entry("inputCount")
                .or_insert(Value::from(input_count));
            global
                .entry("outputCount")
                .or_insert(Value::from(output_count));
        }
        if let Some(inputs) = pskt.get_mut("inputs").and_then(Value::as_array_mut) {
            for input in inputs {
                if let Some(obj) = input.as_object_mut() {
                    obj.entry("sighashType").or_insert(Value::from(1u8));
                    if !obj.get("proprietaries").is_some_and(Value::is_object) {
                        obj.insert(
                            "proprietaries".into(),
                            Value::Object(serde_json::Map::new()),
                        );
                    }
                }
            }
        }
        if let Some(outputs) = pskt.get_mut("outputs").and_then(Value::as_array_mut) {
            for output in outputs {
                if let Some(obj) = output.as_object_mut() {
                    if !obj.get("proprietaries").is_some_and(Value::is_object) {
                        obj.insert(
                            "proprietaries".into(),
                            Value::Object(serde_json::Map::new()),
                        );
                    }
                }
            }
        }
    }
    match &mut value {
        Value::Array(items) => items.iter_mut().for_each(normalize_one),
        Value::Object(_) => normalize_one(&mut value),
        _ => {}
    }
    value
}

/// The deterministic test signers' keys, and signing of input 0.
mod signing {
    use serde_json::Value;

    use crate::transaction::interchange::pskt::pipeline::test_support::{
        pskb, sign_first_input, xonly,
    };

    pub(super) fn test_xonly(seed: u8) -> [u8; 32] {
        xonly(seed)
    }

    pub(super) fn test_compressed_key(seed: u8) -> String {
        format!("02{}", hex::encode(xonly(seed)))
    }

    /// Sign input 0 of a single-entry PSKB document with each seed; returns
    /// the unsigned wire, the signed wire, and the signature hex strings.
    pub(super) fn sign_first_input_document(
        document: Value,
        seeds: &[u8],
    ) -> (String, String, Vec<String>) {
        let mut entry = super::canonical_test_pskt(document)[0].clone();
        entry["inputs"][0]["partialSigs"] = serde_json::json!({});
        let unsigned = pskb(&entry);
        let signed = sign_first_input(entry, seeds);
        let signatures = signed["inputs"][0]["partialSigs"]
            .as_object()
            .map(|partials| {
                partials
                    .values()
                    .filter_map(|entry| entry["schnorr"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        (unsigned, pskb(&signed), signatures)
    }
}

#[test]
fn detects_supported_wire_magics() {
    assert_eq!(detect_format_hex("50534b42"), PsktFormat::Pskb);
    assert_eq!(detect_format_hex("50534b54"), PsktFormat::PsktSingle);
    assert_eq!(detect_format_hex("4b535054"), PsktFormat::Unknown);
}

#[test]
fn payload_mutation_preserves_pskb_envelope() {
    let wire = pskb_wire(serde_json::json!([{
        "global": {},
        "inputs": [],
        "outputs": []
    }]));

    let result = inject_tx_payload(&wire, &[1, 2, 3]).unwrap();
    assert_eq!(detect_format_hex(&result), PsktFormat::Pskb);

    let (_, root) = decode_root(&result).unwrap();
    assert_eq!(
        root[0]["global"]["txPayload"],
        Value::String("010203".into())
    );
}

#[test]
fn payload_mutation_changes_only_first_pskb_entry() {
    let wire = pskb_wire(serde_json::json!([
        {"global": {}, "inputs": [], "outputs": []},
        {"global": {"sentinel": true}, "inputs": [], "outputs": []}
    ]));

    let result = inject_tx_payload(&wire, &[0xaa]).unwrap();
    let (_, root) = decode_root(&result).unwrap();

    assert_eq!(root[0]["global"]["txPayload"], Value::String("aa".into()));
    assert_eq!(root[1]["global"]["sentinel"], Value::Bool(true));
    assert!(root[1]["global"].get("txPayload").is_none());
}

#[test]
fn transaction_lane_mutation_sets_all_lane_fields() {
    let wire = pskb_wire(serde_json::json!([{
        "global": {},
        "inputs": [],
        "outputs": []
    }]));
    let subnetwork_id = "11".repeat(20);

    let result = set_tx_lane(&wire, &subnetwork_id, 42, 7, &[0xde, 0xad]).unwrap();
    let (_, root) = decode_root(&result).unwrap();
    let global = &root[0]["global"];

    assert_eq!(global["subnetworkId"], Value::String(subnetwork_id));
    assert_eq!(global["gas"], Value::String("42".into()));
    assert_eq!(global["txVersion"], Value::from(7));
    assert_eq!(global["txPayload"], Value::String("dead".into()));
}

#[test]
fn append_output_adds_a_plain_output_and_counts_it() {
    let wire = pskb_wire(serde_json::json!([{
        "global": {"outputCount": 0},
        "inputs": [],
        "outputs": []
    }]));
    let result = append_output(&wire, u64::MAX, &[0x51]).unwrap();
    let (_, root) = decode_root(&result).unwrap();
    assert_eq!(root[0]["global"]["outputCount"], Value::from(1));
    let output = &root[0]["outputs"][0];
    assert_eq!(output["amount"], Value::String(u64::MAX.to_string()));
    assert_eq!(output["scriptPublicKey"], Value::String("000051".into()));
    assert!(append_output("4b535054", 1, &[0x51])
        .unwrap_err()
        .contains("not a PSKB"));
}

#[test]
fn transaction_lane_mutation_preserves_u64_gas_exactness() {
    let wire = pskb_wire(serde_json::json!([{
        "global": {},
        "inputs": [],
        "outputs": []
    }]));

    let result = set_tx_lane(&wire, &"00".repeat(20), u64::MAX, 1, &[]).unwrap();
    let (_, root) = decode_root(&result).unwrap();

    assert_eq!(
        root[0]["global"]["gas"],
        Value::String(u64::MAX.to_string())
    );
}

#[test]
fn transaction_lane_and_payload_mutation_reject_invalid_envelopes_and_subnetworks() {
    assert!(inject_tx_payload("4b535054", &[1])
        .unwrap_err()
        .contains("not a PSKB"));
    assert!(set_tx_lane("4b535054", &"11".repeat(20), 0, 0, &[])
        .unwrap_err()
        .contains("not a PSKB"));

    let wire = pskb_wire(serde_json::json!([{
        "global": {},
        "inputs": [],
        "outputs": []
    }]));
    assert!(set_tx_lane(&wire, "zz", 0, 0, &[])
        .unwrap_err()
        .contains("lowercase hexadecimal"));
    assert!(set_tx_lane(&wire, &"11".repeat(19), 0, 0, &[])
        .unwrap_err()
        .contains("must be 20 bytes"));

    let missing_global = pskb_wire(serde_json::json!([{
        "inputs": [],
        "outputs": []
    }]));
    assert!(inject_tx_payload(&missing_global, &[1])
        .unwrap_err()
        .contains("missing global"));
    assert!(set_tx_lane(&missing_global, &"11".repeat(20), 0, 0, &[])
        .unwrap_err()
        .contains("missing global"));
}

#[test]
fn transaction_lane_rejects_uppercase_subnetworks_and_oversized_payloads() {
    let wire = pskb_wire(serde_json::json!([{"global": {}, "inputs": [], "outputs": []}]));
    assert_eq!(
        set_tx_lane(&wire, &"AA".repeat(20), 0, 0, &[]).unwrap_err(),
        "set_tx_lane: subnetwork_id must be even-length lowercase hexadecimal"
    );
    let oversized = vec![0u8; crate::transaction::model::MAX_PAYLOAD_SIZE + 1];
    assert!(set_tx_lane(&wire, &"00".repeat(20), 0, 0, &oversized)
        .unwrap_err()
        .contains("consensus limit"));
}

fn pskb_wire(document: Value) -> String {
    let json = serde_json::to_vec(&document).unwrap();
    let mut wire = b"PSKB".to_vec();
    wire.extend_from_slice(hex::encode(json).as_bytes());
    hex::encode(wire)
}

mod wire;

#[test]
fn every_pskb_payload_entry_point_admits_exactly_the_consensus_ceiling() {
    use crate::transaction::model::MAX_PAYLOAD_SIZE;

    let wire = pskb_wire(serde_json::json!([{"global": {}, "inputs": [], "outputs": []}]));
    let max = vec![0x5a; MAX_PAYLOAD_SIZE];
    let over = vec![0x5a; MAX_PAYLOAD_SIZE + 1];
    assert!(set_payload(&wire, &max).is_ok());
    assert!(set_payload(&wire, &over)
        .unwrap_err()
        .contains("consensus limit"));
    assert!(set_tx_lane(&wire, &"00".repeat(20), 0, 0, &max).is_ok());
    assert!(set_tx_lane(&wire, &"00".repeat(20), 0, 0, &over)
        .unwrap_err()
        .contains("consensus limit"));

    let input = crate::transaction::builder::model::PlannedInput::p2pk(
        crate::primitives::utxo::UtxoEntry {
            tx_id: "22".repeat(32),
            index: 0,
            amount: 1_000_000,
            script_public_key: [&[0x20][..], &[0x11; 32], &[0xac]].concat(),
            block_daa_score: 0,
            covenant_id: None,
        },
    );
    let output = pskb::PskbOutput {
        amount: 1_000,
        script: vec![0x51],
        covenant: None,
        derivation_hint: None,
        bip32_derivations: None,
    };
    let encode = |payload: &[u8]| {
        pskb::encode_covenant_with_payload(
            core::slice::from_ref(&input),
            core::slice::from_ref(&output),
            payload,
        )
    };
    assert!(encode(&max).is_ok());
    assert!(encode(&over).unwrap_err().contains("consensus limit"));
}

#[test]
fn review_reads_the_declared_transaction_version_of_a_single_pskt() {
    use crate::transaction::interchange::pskt::pipeline::test_support::unsigned_document;

    let summary =
        |documents: Vec<Value>| parse_summary(&pskb_wire(Value::Array(documents)), "kaspa");
    let zero = unsigned_document(None, 0x11);
    let mut one = zero.clone();
    one["global"]["txVersion"] = serde_json::json!(1);
    assert_eq!(summary(vec![zero.clone()]).expect("v0").tx_version, 0);
    assert_eq!(summary(vec![one]).expect("v1").tx_version, 1);
    assert!(summary(vec![zero.clone(), zero])
        .err()
        .expect("two entries")
        .contains("exactly 1"));
}

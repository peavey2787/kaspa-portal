//! The claim ledger refuses contradictions atomically, forgets only its
//! oldest claims, and round-trips through exactly one encoding.

use super::*;

const KEY: [u8; 32] = [0x5A; 32];

/// A transaction spending `(txid byte, index, amount)` outpoints.
fn spending(claims: &[(u8, u32, u64)]) -> Transaction {
    let mut tx = Transaction::try_new().unwrap();
    tx.ensure_input_slots(claims.len()).unwrap();
    for (input, &(txid, index, amount)) in tx.inputs.iter_mut().zip(claims) {
        input.previous_outpoint = Outpoint {
            transaction_id: [txid; 32],
            index,
        };
        input.utxo_entry.amount = amount;
    }
    tx.num_inputs = claims.len();
    tx
}

#[test]
fn the_two_session_fee_attack_is_refused_whichever_input_is_understated() {
    let mut ledger = InputClaimLedger::new();
    // Session 1: input A honest, input B understated.
    ledger
        .admit(&KEY, &spending(&[(0xA0, 0, 5_000), (0xB0, 1, 10)]))
        .unwrap();
    // Session 2: input A understated, input B honest.
    assert_eq!(
        ledger.admit(&KEY, &spending(&[(0xA0, 0, 10), (0xB0, 1, 9_000)])),
        Err(ClaimConflict { input_index: 0 })
    );
    assert_eq!(
        ledger.admit(&KEY, &spending(&[(0xB0, 1, 9_000)])),
        Err(ClaimConflict { input_index: 0 })
    );
}

#[test]
fn a_refused_session_records_nothing_and_repeated_claims_take_no_new_slots() {
    let mut ledger = InputClaimLedger::new();
    let honest = spending(&[(0x01, 0, 100), (0x02, 7, 200)]);
    assert_eq!(ledger.admit(&KEY, &honest), Ok(2));
    assert_eq!(ledger.admit(&KEY, &honest), Ok(0));
    assert_eq!(ledger.len(), 2);

    let before = ledger.clone();
    assert_eq!(
        ledger.admit(&KEY, &spending(&[(0x03, 0, 1), (0x02, 7, 201)])),
        Err(ClaimConflict { input_index: 1 })
    );
    assert_eq!(
        ledger, before,
        "the new outpoint of a refused session must not be kept"
    );
}

#[test]
fn outpoints_differ_by_transaction_and_index_and_tags_depend_on_the_wallet_key() {
    let mut ledger = InputClaimLedger::new();
    ledger.admit(&KEY, &spending(&[(0x01, 0, 100)])).unwrap();
    ledger
        .admit(&KEY, &spending(&[(0x01, 1, 999), (0x02, 0, 999)]))
        .unwrap();
    // Another wallet's key sees none of this wallet's claims.
    ledger
        .admit(&[0x11; 32], &spending(&[(0x01, 0, 1)]))
        .unwrap();
    assert_eq!(ledger.len(), 4);
}

#[test]
fn the_oldest_claim_is_forgotten_once_the_ring_is_full() {
    let mut ledger = InputClaimLedger::new();
    for index in 0..=u32::try_from(CAPACITY).unwrap() {
        ledger
            .admit(&KEY, &spending(&[(0x01, index, 100)]))
            .unwrap();
    }
    assert_eq!(ledger.len(), CAPACITY);
    // Outpoint index 0 was overwritten, so a new amount for it is accepted;
    // index 1 is still remembered and still guarded.
    ledger.admit(&KEY, &spending(&[(0x01, 0, 1)])).unwrap();
    assert!(ledger.admit(&KEY, &spending(&[(0x01, 2, 1)])).is_err());
}

#[test]
fn encoding_round_trips_empty_partial_and_wrapped_ledgers() {
    for claims in [0, 3, CAPACITY + 5] {
        let mut ledger = InputClaimLedger::new();
        for index in 0..u32::try_from(claims).unwrap() {
            ledger.admit(&KEY, &spending(&[(0x07, index, 1)])).unwrap();
        }
        assert_eq!(ledger.is_empty(), claims == 0);
        let mut bytes = [0u8; ENCODED_LEN];
        ledger.encode(&mut bytes);
        let mut decoded = InputClaimLedger::new();
        decoded.decode_from(&bytes).unwrap();
        assert_eq!(decoded, ledger);
    }
}

#[test]
fn a_full_ledger_fills_its_encoding_to_the_last_byte() {
    let mut ledger = InputClaimLedger::new();
    for index in 0..u32::try_from(CAPACITY).unwrap() {
        ledger.admit(&KEY, &spending(&[(0x07, index, 1)])).unwrap();
    }
    let mut bytes = [0u8; ENCODED_LEN];
    ledger.encode(&mut bytes);
    // Persisted ledgers are sized from ENCODED_LEN, so it must not leave slack.
    assert_ne!(bytes[ENCODED_LEN - ENTRY_LEN..], [0u8; ENTRY_LEN]);
}

#[test]
fn decoding_refuses_every_encoding_encode_cannot_write() {
    let mut ledger = InputClaimLedger::new();
    ledger.admit(&KEY, &spending(&[(0x01, 0, 100)])).unwrap();
    let mut valid = [0u8; ENCODED_LEN];
    ledger.encode(&mut valid);

    let corrupt = |edit: &dyn Fn(&mut [u8; ENCODED_LEN])| {
        let mut bytes = valid;
        edit(&mut bytes);
        let mut target = ledger.clone();
        let result = target.decode_from(&bytes);
        assert_eq!(
            target, ledger,
            "a refused decode must leave the ledger as it was"
        );
        result
    };
    assert_eq!(
        corrupt(&|b| b[2] = 0),
        Err(MalformedLedger),
        "next behind len"
    );
    assert_eq!(
        corrupt(&|b| b[0] = 2),
        Err(MalformedLedger),
        "len ahead of next"
    );
    assert_eq!(
        corrupt(&|b| b[HEADER_LEN + ENTRY_LEN] = 1),
        Err(MalformedLedger),
        "data in an unused slot"
    );
    assert_eq!(
        corrupt(&|b| b[..2].copy_from_slice(&(SLOTS + 1).to_le_bytes())),
        Err(MalformedLedger),
        "len beyond capacity"
    );
    assert_eq!(
        corrupt(&|b| {
            b[..2].copy_from_slice(&SLOTS.to_le_bytes());
            b[2..4].copy_from_slice(&SLOTS.to_le_bytes());
        }),
        Err(MalformedLedger),
        "full ring with next out of range"
    );
}

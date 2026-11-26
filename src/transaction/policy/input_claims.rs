//! Signer-side memory of the input amounts a host has claimed.
//!
//! Kaspa's sighash commits to the amount of the input being signed but not to
//! the amounts of the transaction's other inputs. A host that understates a
//! different input in each of two signing sessions can therefore show the user
//! a small fee twice, then combine the two sessions' valid signatures into one
//! transaction that pays far more. Each signature is valid only under its own
//! input's true amount, so a signer that refuses any claim contradicting one it
//! already accepted leaves the host only consistent claims, and so only true
//! amounts, behind every signature it can use.
//!
//! Outpoints and amounts are kept as tags keyed by a wallet secret, so the
//! stored ledger says nothing about the wallet's history to anyone without
//! that secret. The ledger is a bounded first-in-first-out ring: a claim is
//! forgotten once [`CAPACITY`] newer claims have been recorded.

use crate::{
    transaction::model::{Outpoint, Transaction},
    wallet::derivation::hmac::hmac_sha256,
};

const SLOTS: u16 = 128;
/// Claims remembered before the oldest is forgotten.
pub const CAPACITY: usize = SLOTS as usize;
const OUTPOINT_TAG_LEN: usize = 16;
const AMOUNT_TAG_LEN: usize = 8;
const ENTRY_LEN: usize = OUTPOINT_TAG_LEN + AMOUNT_TAG_LEN;
const HEADER_LEN: usize = 4;
/// Length of [`InputClaimLedger::encode`]'s output.
pub const ENCODED_LEN: usize = HEADER_LEN + CAPACITY * ENTRY_LEN;

const OUTPOINT_DOMAIN: &[u8] = b"KaspaPortal/input-claims/outpoint/v1";
const AMOUNT_DOMAIN: &[u8] = b"KaspaPortal/input-claims/amount/v1";

/// An input whose claimed amount contradicts an earlier accepted claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClaimConflict {
    pub input_index: usize,
}

/// An encoded ledger that no [`InputClaimLedger::encode`] could have written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MalformedLedger;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Entry {
    outpoint: [u8; OUTPOINT_TAG_LEN],
    amount: [u8; AMOUNT_TAG_LEN],
}

impl Entry {
    const EMPTY: Self = Self {
        outpoint: [0; OUTPOINT_TAG_LEN],
        amount: [0; AMOUNT_TAG_LEN],
    };

    fn claim(key: &[u8; 32], outpoint: &Outpoint, amount: u64) -> Self {
        let index = outpoint.index.to_le_bytes();
        let outpoint_digest =
            hmac_sha256(key, &[OUTPOINT_DOMAIN, &outpoint.transaction_id, &index]);
        let amount_digest = hmac_sha256(
            key,
            &[
                AMOUNT_DOMAIN,
                &outpoint.transaction_id,
                &index,
                &amount.to_le_bytes(),
            ],
        );
        let mut entry = Self::EMPTY;
        entry
            .outpoint
            .copy_from_slice(&outpoint_digest[..OUTPOINT_TAG_LEN]);
        entry
            .amount
            .copy_from_slice(&amount_digest[..AMOUNT_TAG_LEN]);
        entry
    }
}

/// The claims a signer has accepted, newest last.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputClaimLedger {
    entries: [Entry; CAPACITY],
    len: u16,
    next: u16,
}

impl Default for InputClaimLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl InputClaimLedger {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [Entry::EMPTY; CAPACITY],
            len: 0,
            next: 0,
        }
    }

    /// Accept every input's claimed amount, or none of them, and return how
    /// many claims were newly recorded.
    ///
    /// An input whose outpoint was claimed before at a different amount is a
    /// conflict and leaves the ledger unchanged. Otherwise each outpoint not
    /// yet remembered is recorded under `wallet_key`, a secret of the signing
    /// wallet that the host never learns.
    pub fn admit(
        &mut self,
        wallet_key: &[u8; 32],
        tx: &Transaction,
    ) -> Result<usize, ClaimConflict> {
        let claims = tx.inputs().iter().map(|input| {
            Entry::claim(
                wallet_key,
                &input.previous_outpoint,
                input.utxo_entry.amount,
            )
        });
        for (input_index, claim) in claims.clone().enumerate() {
            if self.contradicts(&claim) {
                return Err(ClaimConflict { input_index });
            }
        }
        let mut recorded = 0;
        for claim in claims {
            if !self.remembers(&claim) {
                self.record(claim);
                recorded += 1;
            }
        }
        Ok(recorded)
    }

    fn stored(&self) -> &[Entry] {
        &self.entries[..usize::from(self.len)]
    }

    fn contradicts(&self, claim: &Entry) -> bool {
        self.stored()
            .iter()
            .any(|entry| entry.outpoint == claim.outpoint && entry.amount != claim.amount)
    }

    fn remembers(&self, claim: &Entry) -> bool {
        self.stored().contains(claim)
    }

    fn record(&mut self, claim: Entry) {
        self.entries[usize::from(self.next)] = claim;
        self.next = (self.next + 1) % SLOTS;
        self.len = (self.len + 1).min(SLOTS);
    }

    /// Number of claims remembered.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `len ‖ next` as little-endian `u16`s, then every slot in order.
    pub fn encode(&self, out: &mut [u8; ENCODED_LEN]) {
        let (header, body) = out.split_at_mut(HEADER_LEN);
        header[..2].copy_from_slice(&self.len.to_le_bytes());
        header[2..].copy_from_slice(&self.next.to_le_bytes());
        for (slot, entry) in body.chunks_exact_mut(ENTRY_LEN).zip(&self.entries) {
            slot[..OUTPOINT_TAG_LEN].copy_from_slice(&entry.outpoint);
            slot[OUTPOINT_TAG_LEN..].copy_from_slice(&entry.amount);
        }
    }

    /// Replace this ledger with an encoded one, which must be exactly what
    /// [`Self::encode`] writes: slots past `len` empty, and `next` the slot
    /// after the newest claim. On error the ledger is left unchanged.
    pub fn decode_from(&mut self, bytes: &[u8; ENCODED_LEN]) -> Result<(), MalformedLedger> {
        let (header, body) = bytes.split_at(HEADER_LEN);
        let len = u16::from_le_bytes([header[0], header[1]]);
        let next = u16::from_le_bytes([header[2], header[3]]);
        let shape_ok = if len < SLOTS {
            next == len
        } else {
            len == SLOTS && next < SLOTS
        };
        if !shape_ok
            || body[usize::from(len) * ENTRY_LEN..]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(MalformedLedger);
        }
        for (entry, slot) in self.entries.iter_mut().zip(body.chunks_exact(ENTRY_LEN)) {
            entry.outpoint.copy_from_slice(&slot[..OUTPOINT_TAG_LEN]);
            entry.amount.copy_from_slice(&slot[OUTPOINT_TAG_LEN..]);
        }
        self.len = len;
        self.next = next;
        Ok(())
    }
}

#[cfg(test)]
#[path = "unit_tests/input_claims.rs"]
mod unit_tests;

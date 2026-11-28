// Kaspa protocol implementation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

mod formatting;
mod review_digest;

use super::{
    constants::{
        SubnetworkId, TransactionLimits, DEFAULT_INPUT_CAPACITY, MAX_OUTPUTS, MAX_REDEEM_SIZE,
        MAX_SCRIPT_SIZE, MAX_SOMPI, REDEEM_POOL_SIZE, SUBNETWORK_ID_NATIVE,
    },
    input::TransactionInput,
    output::TransactionOutput,
};
use crate::primitives::address::KaspaNetwork;
use alloc::{boxed::Box, vec::Vec};
use zeroize::Zeroize;
/// Aggregate monetary totals for a transaction after checked arithmetic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionAmounts {
    pub input_total: u64,
    pub output_total: u64,
    pub fee: u64,
}
/// Monetary-shape failures that must reject a transaction before review/signing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionAmountError {
    InputTotalOverflow,
    OutputTotalOverflow,
    OutputsExceedInputs,
}

/// Fallible-storage failures while constructing or expanding a transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionStorageError {
    AllocationFailed,
    TooManyInputs,
    PayloadTooLarge,
    RedeemScriptTooLarge,
    RedeemPoolFull,
    InternalStorageInvariant,
}
/// A complete Kaspa transaction with inputs, outputs, and metadata.
#[derive(Debug)]
pub struct Transaction {
    pub version: u16,
    pub inputs: Vec<TransactionInput>,
    pub num_inputs: usize,
    pub outputs: Box<[TransactionOutput; MAX_OUTPUTS]>,
    pub num_outputs: usize,
    /// Network bound by mandatory KSPT v1 metadata for address review.
    /// `Unknown` is valid only for a newly constructed, not-yet-serialized model.
    pub network: KaspaNetwork,
    pub locktime: u64,
    pub subnetwork_id: SubnetworkId,
    pub gas: u64,
    /// Application payload, at most `limits.max_payload_bytes` long. Set it
    /// through [`Transaction::set_payload`], which allocates fallibly.
    pub payload: Vec<u8>,
    /// Stealth address tweak: when present, the signing key is
    /// account_privkey + stealth_tweak (scalar addition mod n).
    /// Set by Companion when spending a stealth UTXO. Clear it with
    /// [`Transaction::clear_stealth_tweak`] so the scalar is wiped.
    pub stealth_tweak: Option<[u8; 32]>,
    /// Shared pool for redeem scripts > MAX_SCRIPT_SIZE bytes.
    /// Inputs with `redeem_pool_offset == Some(offset)` store their redeem
    /// data here at `offset..offset + redeem_script_len`.
    pub redeem_pool: Box<[u8; REDEEM_POOL_SIZE]>,
    /// Next free byte in redeem_pool.
    pub redeem_pool_used: usize,
    /// Resource ceilings fixed at construction.
    pub limits: TransactionLimits,
}
/// Sum of sompi amounts, refused with `error` once it would pass [`MAX_SOMPI`].
fn supply_bounded_total(
    mut amounts: impl Iterator<Item = u64>,
    error: TransactionAmountError,
) -> Result<u64, TransactionAmountError> {
    amounts.try_fold(0u64, |total, amount| {
        total
            .checked_add(amount)
            .filter(|sum| *sum <= MAX_SOMPI)
            .ok_or(error)
    })
}

fn try_boxed_array<T, F, const N: usize>(
    mut make: F,
) -> Result<Box<[T; N]>, TransactionStorageError>
where
    F: FnMut() -> T,
{
    let mut values = Vec::new();
    values
        .try_reserve_exact(N)
        .map_err(|_| TransactionStorageError::AllocationFailed)?;
    for _ in 0..N {
        values.push(make());
    }
    let boxed: Box<[T]> = values.into_boxed_slice();
    boxed
        .try_into()
        .map_err(|_| TransactionStorageError::InternalStorageInvariant)
}
impl Transaction {
    /// Create an empty transaction with the KSPT v1 format limits.
    pub fn try_new() -> Result<Self, TransactionStorageError> {
        Self::try_new_with(TransactionLimits::FORMAT)
    }

    /// Create an empty transaction bounded by `limits`. The input vector
    /// starts with capacity for ordinary eight-input transactions and grows
    /// only up to `limits.max_inputs`. All storage is allocated fallibly so
    /// firmware callers can reject memory pressure rather than panic.
    pub fn try_new_with(limits: TransactionLimits) -> Result<Self, TransactionStorageError> {
        let initial_inputs = DEFAULT_INPUT_CAPACITY.min(limits.max_inputs);
        let mut inputs = Vec::new();
        inputs
            .try_reserve_exact(initial_inputs)
            .map_err(|_| TransactionStorageError::AllocationFailed)?;
        inputs.resize_with(initial_inputs, TransactionInput::empty);
        Ok(Self {
            version: 0,
            inputs,
            num_inputs: 0,
            outputs: try_boxed_array(TransactionOutput::empty)?,
            num_outputs: 0,
            network: KaspaNetwork::Unknown,
            locktime: 0,
            subnetwork_id: SUBNETWORK_ID_NATIVE,
            gas: 0,
            payload: Vec::new(),
            stealth_tweak: None,
            redeem_pool: try_boxed_array(|| 0u8)?,
            redeem_pool_used: 0,
            limits,
        })
    }

    /// Reset the transaction while retaining allocated input capacity.
    pub fn clear(&mut self) {
        for input in &mut self.inputs {
            *input = TransactionInput::empty();
        }
        for output in self.outputs.iter_mut() {
            *output = TransactionOutput::empty();
        }
        self.prepare_for_parse();
    }

    /// Wipe the stealth scalar before forgetting it.
    pub fn clear_stealth_tweak(&mut self) {
        if let Some(tweak) = self.stealth_tweak.as_mut() {
            tweak.zeroize();
        }
        self.stealth_tweak = None;
    }

    /// Ensure storage exists for every declared input. This grows only the
    /// backing vector; `num_inputs` remains controlled by the parser/builder.
    pub fn ensure_input_slots(&mut self, count: usize) -> Result<(), TransactionStorageError> {
        if count > self.limits.max_inputs {
            return Err(TransactionStorageError::TooManyInputs);
        }
        if count > self.inputs.len() {
            self.inputs
                .try_reserve(count - self.inputs.len())
                .map_err(|_| TransactionStorageError::AllocationFailed)?;
            self.inputs.resize_with(count, TransactionInput::empty);
        }
        Ok(())
    }

    /// Replace the application payload, rejecting anything past
    /// `limits.max_payload_bytes` and allocation failure.
    pub fn set_payload(&mut self, payload: &[u8]) -> Result<(), TransactionStorageError> {
        if payload.len() > self.limits.max_payload_bytes {
            return Err(TransactionStorageError::PayloadTooLarge);
        }
        self.payload.fill(0);
        self.payload.clear();
        self.payload
            .try_reserve_exact(payload.len())
            .map_err(|_| TransactionStorageError::AllocationFailed)?;
        self.payload.extend_from_slice(payload);
        Ok(())
    }

    /// Get the redeem script bytes for input `idx`.
    /// Returns the inline buffer if the script fits, or the pool slice
    /// if `redeem_pool_offset` is set.
    pub fn redeem_bytes(&self, idx: usize) -> &[u8] {
        let inp = &self.inputs[idx];
        match inp.redeem_pool_offset {
            Some(offset) => {
                let off = usize::from(offset);
                &self.redeem_pool[off..off + inp.redeem_script_len]
            }
            None => &inp.redeem_script[..inp.redeem_script_len],
        }
    }

    /// Store a redeem script for input `idx`. Scripts <= MAX_SCRIPT_SIZE
    /// go inline; larger ones go into the shared pool.
    /// Returns a specific storage error if the script cannot be retained safely.
    pub fn store_redeem(&mut self, idx: usize, data: &[u8]) -> Result<(), TransactionStorageError> {
        let len = data.len();
        if len <= MAX_SCRIPT_SIZE {
            self.inputs[idx].redeem_script[..len].copy_from_slice(data);
            self.inputs[idx].redeem_script_len = len;
            self.inputs[idx].redeem_pool_offset = None;
        } else {
            if len > MAX_REDEEM_SIZE {
                return Err(TransactionStorageError::RedeemScriptTooLarge);
            }
            let off = self.redeem_pool_used;
            if off + len > REDEEM_POOL_SIZE {
                return Err(TransactionStorageError::RedeemPoolFull);
            }
            let offset = u16::try_from(off).map_err(|_| TransactionStorageError::RedeemPoolFull)?;
            self.redeem_pool[off..off + len].copy_from_slice(data);
            self.inputs[idx].redeem_pool_offset = Some(offset);
            self.inputs[idx].redeem_script_len = len;
            self.redeem_pool_used = off + len;
        }
        Ok(())
    }

    /// Get the transaction inputs slice.
    pub fn inputs(&self) -> &[TransactionInput] {
        &self.inputs[..self.num_inputs]
    }

    /// Get the transaction outputs slice.
    pub fn outputs(&self) -> &[TransactionOutput] {
        &self.outputs[..self.num_outputs]
    }

    /// Returns true if the transaction subnetwork is native (not a registry tx).
    pub fn is_native(&self) -> bool {
        self.subnetwork_id == SUBNETWORK_ID_NATIVE
    }

    /// Calculate aggregate transaction amounts with checked arithmetic.
    ///
    /// A transaction is invalid if either aggregate exceeds [`MAX_SOMPI`], as
    /// consensus rules, or if outputs exceed inputs. Callers must propagate the
    /// error rather than displaying or signing a fabricated/saturated fee.
    pub fn checked_amounts(&self) -> Result<TransactionAmounts, TransactionAmountError> {
        let input_total = supply_bounded_total(
            self.inputs().iter().map(|input| input.utxo_entry.amount),
            TransactionAmountError::InputTotalOverflow,
        )?;
        let output_total = supply_bounded_total(
            self.outputs().iter().map(|output| output.value),
            TransactionAmountError::OutputTotalOverflow,
        )?;
        let fee = input_total
            .checked_sub(output_total)
            .ok_or(TransactionAmountError::OutputsExceedInputs)?;
        Ok(TransactionAmounts {
            input_total,
            output_total,
            fee,
        })
    }

    /// Calculate total sompi across inputs without overflow.
    pub fn total_input_value(&self) -> Result<u64, TransactionAmountError> {
        self.checked_amounts().map(|amounts| amounts.input_total)
    }

    /// Calculate total sompi across outputs without overflow.
    pub fn total_output_value(&self) -> Result<u64, TransactionAmountError> {
        self.checked_amounts().map(|amounts| amounts.output_total)
    }

    /// Implicit fee = inputs - outputs, rejecting an invalid monetary shape.
    pub fn fee(&self) -> Result<u64, TransactionAmountError> {
        self.checked_amounts().map(|amounts| amounts.fee)
    }
}

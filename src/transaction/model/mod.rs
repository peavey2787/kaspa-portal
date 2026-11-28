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

//! Kaspa transaction data model.
//!
//! Protocol limits, script analysis, signatures, inputs, outputs, transaction
//! behavior, and multisig configuration live in single-purpose modules.

mod annotations;
mod constants;
mod input;
mod multisig;
mod output;
mod parse_reset;
mod script;
mod sighash_type;
mod signatures;
mod transaction;

pub use crate::primitives::opcode::{
    OP_1, OP_2, OP_3, OP_4, OP_5, OP_BLAKE2B, OP_CHECKMULTISIG, OP_CHECKSIG, OP_DATA_32, OP_EQUAL,
};
pub use annotations::{Covenant, CovenantExecution, Derivation, Ms45Derivation};
pub use constants::{
    Hash256, SubnetworkId, TransactionLimits, DEFAULT_INPUT_CAPACITY, MAX_INPUTS,
    MAX_MULTISIG_KEYS, MAX_MULTISIG_WALLETS, MAX_OUTPUTS, MAX_PAYLOAD_SIZE, MAX_REDEEM_SIZE,
    MAX_SCRIPT_SIZE, MAX_SIGS_PER_INPUT, MAX_SOMPI, REDEEM_POOL_SIZE, SOMPI_PER_KAS,
    SUBNETWORK_ID_NATIVE,
};
pub use input::{Outpoint, TransactionInput};
pub use multisig::{
    find_forged_change, trusted_multisig_output_chain, MultisigConfig, MultisigFamily,
    MultisigStore,
};
pub use output::TransactionOutput;
pub use script::{
    detect_script_type, parse_multisig_script, MultisigInfo, ScriptPublicKey, ScriptType, UtxoEntry,
};
pub use sighash_type::SigHashType;
pub use signatures::{EmptySlot, IncomingPartialSig, InputSig, SignatureSlots};
pub use transaction::{
    Transaction, TransactionAmountError, TransactionAmounts, TransactionStorageError,
};

#[cfg(test)]
#[path = "unit_tests/mod.rs"]
mod unit_tests;

#[cfg(not(feature = "std"))]
use crate::alloc_prelude::*;
use crate::primitives::utxo::UtxoEntry;

use super::{PlannedInput, PlannedOutput};

/// Canonical unsigned transaction plan shared by KSPT and PSKB encoders.
#[derive(Clone, Debug)]
pub struct UnsignedTransactionPlan {
    pub tx_version: u16,
    pub inputs: Vec<PlannedInput>,
    pub outputs: Vec<PlannedOutput>,
    pub payload: Vec<u8>,
}

impl UnsignedTransactionPlan {
    /// A version-0 plan without a payload.
    #[must_use]
    pub fn new(inputs: Vec<PlannedInput>, outputs: Vec<PlannedOutput>) -> Self {
        Self {
            tx_version: 0,
            inputs,
            outputs,
            payload: Vec::new(),
        }
    }

    #[must_use]
    pub fn multisig(
        inputs: Vec<UtxoEntry>,
        outputs: Vec<PlannedOutput>,
        redeem_script: &[u8],
        sig_op_count: u8,
    ) -> Self {
        Self::new(
            inputs
                .into_iter()
                .map(|utxo| PlannedInput::p2sh_multisig(utxo, redeem_script, sig_op_count))
                .collect(),
            outputs,
        )
    }
}

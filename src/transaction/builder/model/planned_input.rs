#[cfg(not(feature = "std"))]
use crate::alloc_prelude::*;
use crate::primitives::utxo::UtxoEntry;
use crate::transaction::model::CovenantExecution;
use crate::wallet::derivation::kip22;
use serde_json::Value;

/// A transaction input after coin selection and policy resolution.
#[derive(Clone, Debug)]
pub struct PlannedInput {
    pub utxo: UtxoEntry,
    pub sequence: u64,
    pub sig_op_count: u8,
    pub redeem_script: Option<Vec<u8>>,
    pub bip32_derivations: Option<Value>,
    pub min_time: Option<u64>,
    pub minimum_signatures: Option<u8>,
    /// Selector assignment for a script spent through the covenant path.
    pub covenant_execution: Option<CovenantExecution>,
    /// Public derivation hint `(branch, index)` naming the signing key.
    pub derivation_hint: Option<(u8, u32)>,
}

impl PlannedInput {
    #[must_use]
    pub fn p2pk(utxo: UtxoEntry) -> Self {
        Self {
            utxo,
            sequence: 0,
            sig_op_count: 1,
            redeem_script: None,
            bip32_derivations: None,
            min_time: None,
            minimum_signatures: None,
            covenant_execution: None,
            derivation_hint: None,
        }
    }

    /// A coin at a hidden-key (KIP-22) address: the redeem script is the
    /// branchless `<P> OP_CHECKSIG` covenant, and the hint names the key the
    /// signer derives and checks against `xonly`.
    #[must_use]
    pub fn hidden_key(utxo: UtxoEntry, xonly: &[u8; 32], branch: u8, index: u32) -> Self {
        Self {
            utxo,
            sequence: u64::MAX,
            sig_op_count: 1,
            redeem_script: Some(kip22::redeem_script(xonly).to_vec()),
            bip32_derivations: None,
            min_time: Some(0),
            minimum_signatures: Some(1),
            covenant_execution: Some(CovenantExecution {
                supplied_mask: 0,
                supplied_true_mask: 0,
            }),
            derivation_hint: Some((branch, index)),
        }
    }

    #[must_use]
    pub fn p2sh_multisig(utxo: UtxoEntry, redeem_script: &[u8], sig_op_count: u8) -> Self {
        Self {
            redeem_script: Some(redeem_script.to_vec()),
            sig_op_count,
            ..Self::p2pk(utxo)
        }
    }

    #[must_use]
    pub fn with_bip32_derivations(mut self, derivations: Value) -> Self {
        self.bip32_derivations = Some(derivations);
        self
    }
}

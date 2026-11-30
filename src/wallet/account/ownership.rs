//! Which of a wallet's addresses a script pays, so a planner can spend the
//! coin in the wallet's own format without trusting the coin's origin.

#[cfg(not(feature = "std"))]
use crate::alloc_prelude::*;
use alloc::collections::BTreeMap;

use super::derivation::{AddressFormat, WalletData};
use super::hidden_key::decode_xonly;
use crate::{primitives::address::address_to_script_pubkey, wallet::derivation::kip22};

/// A wallet address: its chain (0 receive, 1 change), its index, and for a
/// hidden-key address the key its redeem script reveals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedAddress {
    pub branch: u8,
    pub index: u32,
    pub hidden_key: Option<[u8; 32]>,
}

impl WalletData {
    /// Every script this wallet's addresses pay. A hidden-key wallet whose
    /// stored key does not produce its address is refused, so a corrupted
    /// wallet never plans a spend its signer cannot complete.
    pub fn owned_scripts(&self) -> Result<BTreeMap<Vec<u8>, OwnedAddress>, String> {
        let mut scripts = BTreeMap::new();
        for (branch, addresses, keys) in [
            (0u8, &self.receive_addresses, &self.receive_keys),
            (1u8, &self.change_addresses, &self.change_keys),
        ] {
            for (position, address) in addresses.iter().enumerate() {
                let index = u32::try_from(position)
                    .map_err(|_| "Address index exceeds the BIP32 range".to_string())?;
                let script = address_to_script_pubkey(address)?;
                let hidden_key = self.hidden_key_at(keys, position, &script)?;
                scripts.insert(
                    script,
                    OwnedAddress {
                        branch,
                        index,
                        hidden_key,
                    },
                );
            }
        }
        Ok(scripts)
    }

    fn hidden_key_at(
        &self,
        keys: &[String],
        position: usize,
        script: &[u8],
    ) -> Result<Option<[u8; 32]>, String> {
        if self.format == AddressFormat::Standard {
            return Ok(None);
        }
        let key = keys
            .get(position)
            .ok_or_else(|| format!("Hidden-key wallet has no key for address {position}"))?;
        let key = decode_xonly(key)?;
        let expected = crate::primitives::address::p2sh_script(&kip22::redeem_script_hash(&key));
        if expected.as_slice() != script {
            return Err(format!(
                "Hidden-key wallet key {position} does not match its address"
            ));
        }
        Ok(Some(key))
    }
}

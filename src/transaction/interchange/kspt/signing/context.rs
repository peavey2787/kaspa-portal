use alloc::{boxed::Box, vec::Vec};

use crate::transaction::model::Derivation;
use crate::wallet::derivation::{bip32, kip22};

const MAX_SEED_SLOTS: usize = 8;

/// The account keys a signer holds, one entry per wallet source, each a raw
/// 65-byte account key and whether it is present.
///
/// `accounts` holds each source's BIP44 account. A recovery phrase also
/// reaches its BIP45 multisig account (`multisig`) and its KIP-22 hidden-key
/// account (`hidden_key`); a source with no key of a kind, such as an
/// imported account XPrv, leaves that entry absent or the list short.
#[derive(Clone, Copy, Default)]
pub struct AccountSets<'a> {
    pub accounts: &'a [([u8; 65], bool)],
    pub multisig: &'a [([u8; 65], bool)],
    pub hidden_key: &'a [([u8; 65], bool)],
}

impl<'a> AccountSets<'a> {
    /// Sources that hold only their BIP44 account.
    #[must_use]
    pub const fn accounts(accounts: &'a [([u8; 65], bool)]) -> Self {
        Self {
            accounts,
            multisig: &[],
            hidden_key: &[],
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct SigningKeyMaterial {
    pub(super) private_key: [u8; 32],
    pub(super) compressed_public_key: [u8; 33],
}

pub(super) struct SigningContext {
    num_seeds: usize,
    account_keys: [Option<bip32::ExtendedPrivKey>; MAX_SEED_SLOTS],
    account_xonly: [Option<[u8; 32]>; MAX_SEED_SLOTS],
    account_compressed: [Option<[u8; 33]>; MAX_SEED_SLOTS],
    address_tables: [Option<Box<[bip32::AddrPubkeyTable]>>; MAX_SEED_SLOTS],
    ms45_account_keys: [Option<bip32::ExtendedPrivKey>; MAX_SEED_SLOTS],
    kip22_account_keys: Vec<Option<bip32::ExtendedPrivKey>>,
}

impl SigningContext {
    fn empty(num_seeds: usize) -> Self {
        Self {
            num_seeds: num_seeds.min(MAX_SEED_SLOTS),
            account_keys: [None, None, None, None, None, None, None, None],
            account_xonly: [None, None, None, None, None, None, None, None],
            account_compressed: [None, None, None, None, None, None, None, None],
            address_tables: [None, None, None, None, None, None, None, None],
            ms45_account_keys: [None, None, None, None, None, None, None, None],
            kip22_account_keys: (0..num_seeds.min(MAX_SEED_SLOTS)).map(|_| None).collect(),
        }
    }

    fn install_account(&mut self, index: usize, account: bip32::ExtendedPrivKey) {
        if index >= self.num_seeds {
            return;
        }
        if let Ok(compressed) = account.public_key_compressed() {
            let mut xonly = [0u8; 32];
            xonly.copy_from_slice(&compressed[1..]);
            self.account_xonly[index] = Some(xonly);
            self.account_compressed[index] = Some(compressed);
            self.account_keys[index] = Some(account);
        }
    }

    pub(super) fn from_seeds(seeds: &[([u8; 64], bool)]) -> Self {
        let mut context = Self::empty(seeds.len());
        for (index, (seed, present)) in seeds.iter().take(MAX_SEED_SLOTS).enumerate() {
            if !*present {
                continue;
            }
            if let Ok(account) = bip32::derive_account_key(seed) {
                context.install_account(index, account);
            }
            if let Ok(account) = bip32::derive_multisig_account_key(seed, 0) {
                context.ms45_account_keys[index] = Some(account);
            }
            if let Ok(account) = kip22::derive_account_key(seed, 0) {
                context.kip22_account_keys[index] = Some(account);
            }
        }
        context
    }

    pub(super) fn from_account_raw(accounts: &[([u8; 65], bool)]) -> Self {
        let mut context = Self::empty(accounts.len());
        for (index, (raw, present)) in accounts.iter().take(MAX_SEED_SLOTS).enumerate() {
            if *present {
                context.install_account(index, bip32::ExtendedPrivKey::from_raw(raw));
            }
        }
        context
    }

    pub(super) fn from_account_sets(sets: AccountSets<'_>) -> Self {
        let mut context = Self::from_account_raw(sets.accounts);
        let num_seeds = context.num_seeds;
        install_present(&mut context.ms45_account_keys, sets.multisig, num_seeds);
        install_present(&mut context.kip22_account_keys, sets.hidden_key, num_seeds);
        context
    }

    pub(super) const fn seed_count(&self) -> usize {
        self.num_seeds
    }

    pub(super) fn account_xonly(&self, seed_index: usize) -> Option<[u8; 32]> {
        self.account_xonly.get(seed_index).copied().flatten()
    }

    pub(super) fn ms45_material(
        &self,
        seed_index: usize,
        hint: &crate::transaction::model::Ms45Derivation,
    ) -> Option<SigningKeyMaterial> {
        if hint.chain > 1 {
            return None;
        }
        let account = self.ms45_account_keys.get(seed_index)?.as_ref()?;
        let child =
            bip32::derive_multisig_address_key(account, hint.cosigner, hint.chain, hint.index)
                .ok()?;
        Some(SigningKeyMaterial {
            private_key: *child.private_key_bytes(),
            compressed_public_key: child.public_key_compressed().ok()?,
        })
    }

    pub(super) fn account_material(&self, seed_index: usize) -> Option<SigningKeyMaterial> {
        let account = self.account_keys.get(seed_index)?.as_ref()?;
        Some(SigningKeyMaterial {
            private_key: *account.private_key_bytes(),
            compressed_public_key: self.account_compressed.get(seed_index).copied().flatten()?,
        })
    }

    /// Derive a child key using the wider on-demand address scan.
    pub(super) fn direct_address_material(
        &self,
        seed_index: usize,
        target_xonly: &[u8; 32],
    ) -> Option<SigningKeyMaterial> {
        Self::scanned_material(self.account_keys.get(seed_index)?.as_ref()?, target_xonly)
    }

    /// Find the KIP-22 key in account 0 behind a redeem script's public key.
    /// A hint names the exact chain and index, so a wallet past the scan depth
    /// still signs; the hinted key must still produce `target_xonly`.
    pub(super) fn kip22_material(
        &self,
        seed_index: usize,
        target_xonly: &[u8; 32],
        hint: Option<Derivation>,
    ) -> Option<SigningKeyMaterial> {
        let account = self.kip22_account_keys.get(seed_index)?.as_ref()?;
        match hint {
            Some(hint) => Self::hinted_kip22_material(account, hint, target_xonly),
            None => Self::scanned_material(account, target_xonly),
        }
    }

    /// The KIP-22 key of any source behind `target_xonly`.
    pub(super) fn any_kip22_material(
        &self,
        target_xonly: &[u8; 32],
        hint: Option<Derivation>,
    ) -> Option<SigningKeyMaterial> {
        (0..self.num_seeds)
            .find_map(|seed_index| self.kip22_material(seed_index, target_xonly, hint))
    }

    fn hinted_kip22_material(
        account: &bip32::ExtendedPrivKey,
        hint: Derivation,
        target_xonly: &[u8; 32],
    ) -> Option<SigningKeyMaterial> {
        let chain = kip22::Chain::from_branch(hint.branch)?;
        let key = kip22::derive_address_key(account, chain, hint.index).ok()?;
        if &key.public_key_x_only().ok()? != target_xonly {
            return None;
        }
        Some(SigningKeyMaterial {
            private_key: *key.private_key_bytes(),
            compressed_public_key: key.public_key_compressed().ok()?,
        })
    }

    fn scanned_material(
        account: &bip32::ExtendedPrivKey,
        target_xonly: &[u8; 32],
    ) -> Option<SigningKeyMaterial> {
        let (address_index, is_change) =
            bip32::find_address_index_for_pubkey(account, target_xonly)?;
        let key = if is_change {
            bip32::derive_change_key(account, u32::from(address_index)).ok()?
        } else {
            bip32::derive_address_key(account, u32::from(address_index)).ok()?
        };
        Some(SigningKeyMaterial {
            private_key: *key.private_key_bytes(),
            compressed_public_key: key.public_key_compressed().ok()?,
        })
    }

    /// Derive a child key using the lazily built fixed-size multisig cache.
    pub(super) fn cached_address_material(
        &mut self,
        seed_index: usize,
        target_xonly: &[u8; 32],
    ) -> Option<SigningKeyMaterial> {
        let mut no_checkpoint = || {};
        self.cached_address_material_with_checkpoint(seed_index, target_xonly, &mut no_checkpoint)
    }

    pub(super) fn cached_address_material_with_checkpoint(
        &mut self,
        seed_index: usize,
        target_xonly: &[u8; 32],
        checkpoint: &mut (impl FnMut() + ?Sized),
    ) -> Option<SigningKeyMaterial> {
        self.ensure_address_table_with_checkpoint(seed_index, checkpoint)?;
        let table = self.address_tables[seed_index].as_ref()?.first()?;
        let (address_index, is_change) = table.find_by_pubkey(target_xonly)?;
        checkpoint();
        let material = self.derived_address_material(seed_index, address_index, is_change);
        checkpoint();
        material
    }

    fn ensure_address_table_with_checkpoint(
        &mut self,
        seed_index: usize,
        checkpoint: &mut (impl FnMut() + ?Sized),
    ) -> Option<()> {
        if seed_index >= self.num_seeds {
            return None;
        }
        if self.address_tables[seed_index].is_none() {
            let account = self.account_keys[seed_index].as_ref()?;
            let mut tables = Vec::new();
            tables.try_reserve_exact(1).ok()?;
            tables.push(bip32::AddrPubkeyTable::build_with_checkpoint(
                account, checkpoint,
            ));
            self.address_tables[seed_index] = Some(tables.into_boxed_slice());
        }
        Some(())
    }

    fn derived_address_material(
        &self,
        seed_index: usize,
        address_index: u16,
        is_change: bool,
    ) -> Option<SigningKeyMaterial> {
        let account = self.account_keys[seed_index].as_ref()?;
        let key = if is_change {
            bip32::derive_change_key(account, u32::from(address_index)).ok()?
        } else {
            bip32::derive_address_key(account, u32::from(address_index)).ok()?
        };
        Some(SigningKeyMaterial {
            private_key: *key.private_key_bytes(),
            compressed_public_key: key.public_key_compressed().ok()?,
        })
    }
    #[cfg(test)]
    pub(super) fn matching_material(
        &mut self,
        target_xonly: &[u8; 32],
    ) -> Option<SigningKeyMaterial> {
        let mut no_checkpoint = || {};
        self.matching_material_with_checkpoint(target_xonly, &mut no_checkpoint)
    }

    pub(super) fn matching_material_with_checkpoint(
        &mut self,
        target_xonly: &[u8; 32],
        checkpoint: &mut (impl FnMut() + ?Sized),
    ) -> Option<SigningKeyMaterial> {
        for seed_index in 0..self.seed_count() {
            checkpoint();
            if self.account_xonly(seed_index) == Some(*target_xonly) {
                return self.account_material(seed_index);
            }
            if let Some(material) =
                self.cached_address_material_with_checkpoint(seed_index, target_xonly, checkpoint)
            {
                return Some(material);
            }
        }
        None
    }
}

/// Install each present raw account key of `raw` for a source the context holds.
fn install_present(
    slots: &mut [Option<bip32::ExtendedPrivKey>],
    raw: &[([u8; 65], bool)],
    num_seeds: usize,
) {
    for (slot, (key, present)) in slots.iter_mut().zip(raw).take(num_seeds) {
        if *present {
            *slot = Some(bip32::ExtendedPrivKey::from_raw(key));
        }
    }
}

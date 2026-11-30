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

// Stable Kaspa extended-key facade.

pub(crate) mod base58;
mod constants;
mod fingerprint;
mod kpub;
mod xprv;

pub use constants::{KPUB_MAX_LEN, KPUB_TEXT_PREFIX, XPRV_MAX_LEN, XPUB_PAYLOAD_LEN};
pub use kpub::{
    decode_kpub_or_xpub, decode_kpub_text, derive_account_raw_kpub_payload,
    derive_and_serialize_kip22_kpub, derive_and_serialize_kpub, derive_and_serialize_multisig_kpub,
    derive_kip22_raw_kpub_payload, derive_multisig_account_parts, encode_kpub_text, import_kpub,
    import_kpub_qr, import_kpub_raw, kpub_text_to_raw, normalize_kpub_text, parse_kpub_parts,
    serialize_account_kpub, serialize_kpub, serialize_kpub_parts, KpubParts,
};
pub use xprv::{
    derive_and_serialize_xprv, import_xprv, import_xprv_with_metadata, serialize_account_key_xprv,
    serialize_imported_xprv, ImportedAccountXprv,
};

#[cfg(test)]
use base58::base58check_decode;
#[cfg(test)]
use base58::{base58_encode, base58check_encode, sha256d};

#[cfg(test)]
#[path = "unit_tests/mod.rs"]
pub mod unit_tests;

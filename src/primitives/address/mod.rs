//! Canonical Kaspa address encoding, decoding, validation, and script conversion.
//! This low-level module is shared by network, wallet, transaction, and contract code.
#[cfg(not(feature = "std"))]
use crate::alloc_prelude::*;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const CHECKSUM_LEN: usize = 8;
const GEN: [u64; 5] = [
    0x98f2_bc8e61,
    0x79b7_6d99e2,
    0xf33e_5fb3c4,
    0xae2e_abe2a8,
    0x1e4f_43e470,
];

pub const MAX_ADDR_LEN: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AddressType {
    P2pk = 0x00,
    P2pkEcdsa = 0x01,
    P2sh = 0x08,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KaspaNetwork {
    Unknown = 0,
    Mainnet = 1,
    Testnet = 2,
    Devnet = 3,
    Simnet = 4,
}

impl KaspaNetwork {
    pub const fn hrp(self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::Mainnet => Some("kaspa"),
            Self::Testnet => Some("kaspatest"),
            Self::Devnet => Some("kaspadev"),
            Self::Simnet => Some("kaspasim"),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "NETWORK UNKNOWN",
            Self::Mainnet => "MAINNET",
            Self::Testnet => "TESTNET",
            Self::Devnet => "DEVNET",
            Self::Simnet => "SIMNET",
        }
    }

    /// The network whose address prefix is `hrp` (`kaspa`, `kaspatest`, ...).
    pub fn from_hrp(hrp: &str) -> Option<Self> {
        [Self::Mainnet, Self::Testnet, Self::Devnet, Self::Simnet]
            .into_iter()
            .find(|network| network.hrp() == Some(hrp))
    }

    /// The network a name or prefix denotes. Numbered testnets must use the
    /// canonical `testnet-N` spelling with `N` in `1..=127`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mainnet" => Some(Self::Mainnet),
            "testnet" | "kaspatest" => Some(Self::Testnet),
            "devnet" | "kaspadev" => Some(Self::Devnet),
            "simnet" | "kaspasim" => Some(Self::Simnet),
            value => crate::primitives::NetworkId::parse(value)
                .ok()
                .filter(|network| {
                    network.testnet_suffix().is_some() && network.canonical_name() == value
                })
                .map(|_| Self::Testnet),
        }
    }

    pub const fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Mainnet),
            2 => Some(Self::Testnet),
            3 => Some(Self::Devnet),
            4 => Some(Self::Simnet),
            _ => None,
        }
    }
}

pub fn encode_p2pk_address(pubkey: &[u8; 32], prefix: &str) -> String {
    encode_address_text(pubkey, AddressType::P2pk as u8, prefix)
}

pub fn encode_p2sh_address(script_hash: &[u8; 32], prefix: &str) -> String {
    encode_address_text(script_hash, AddressType::P2sh as u8, prefix)
}

#[must_use]
pub fn script_hash(redeem_script: &[u8]) -> [u8; 32] {
    crate::primitives::hash::blake2b_256(redeem_script)
}

pub fn script_to_p2sh_address(redeem_script: &[u8], prefix: &str) -> String {
    encode_p2sh_address(&script_hash(redeem_script), prefix)
}

pub fn encode_address_for_network(
    pubkey: &[u8],
    addr_type: AddressType,
    network: KaspaNetwork,
    out: &mut [u8; MAX_ADDR_LEN],
) -> usize {
    let Some(prefix) = network.hrp() else {
        return 0;
    };
    if payload_length_for_version(addr_type as u8) != Some(pubkey.len()) {
        return 0;
    }
    // The longest address (testnet, 33-byte ECDSA key) is 73 characters.
    let text = encode_address_bytes(pubkey, addr_type as u8, prefix);
    out[..text.len()].copy_from_slice(text.as_bytes());
    text.len()
}

/// [`encode_address_for_network`] as text borrowed from `out`; empty when the
/// network has no prefix or the payload does not fit the address type.
pub fn encode_address_str_for_network<'a>(
    pubkey: &[u8],
    addr_type: AddressType,
    network: KaspaNetwork,
    out: &'a mut [u8; MAX_ADDR_LEN],
) -> &'a str {
    let len = encode_address_for_network(pubkey, addr_type, network, out);
    core::str::from_utf8(&out[..len]).unwrap_or_default()
}

pub fn decode_address(addr: &str) -> Result<(u8, [u8; 32]), String> {
    let decoded = decode_address_bytes(addr)?;
    if !matches!(decoded.version, 0x00 | 0x08) {
        return Err(format!(
            "Unsupported address version: {:#x}",
            decoded.version
        ));
    }
    if decoded.payload.len() != 32 {
        return Err(format!(
            "Address payload length {} is not supported by this decoder",
            decoded.payload.len()
        ));
    }
    let mut payload = [0u8; 32];
    payload.copy_from_slice(&decoded.payload);
    Ok((decoded.version, payload))
}

pub fn validate_kaspa_address(addr: &[u8]) -> bool {
    core::str::from_utf8(addr)
        .ok()
        .and_then(|text| decode_address_bytes(text).ok())
        .is_some()
}

/// The network prefix (`kaspa`, `kaspatest`, ...) an address names.
pub fn address_prefix(addr: &str) -> Result<&str, String> {
    split_address(addr).map(|(prefix, _)| prefix)
}

/// The locking script for `addr`, which must belong to the network whose
/// prefix is `expected`; a cross-network address is rejected, not converted.
pub fn address_to_script_pubkey_on(addr: &str, expected: &str) -> Result<Vec<u8>, String> {
    let prefix = address_prefix(addr)?;
    if prefix != expected {
        return Err(format!(
            "Address is on the '{prefix}' network, but this transaction is on '{expected}'"
        ));
    }
    address_to_script_pubkey(addr)
}

pub fn address_to_script_pubkey(addr: &str) -> Result<Vec<u8>, String> {
    let decoded = decode_address_bytes(addr)?;
    // The decoder has already bound the payload length to the version.
    let unsupported = || format!("Unsupported script version: {:#x}", decoded.version);
    let payload = decoded.payload.as_slice();
    match decoded.version {
        0x00 => <&[u8; 32]>::try_from(payload)
            .map(|key| p2pk_script(key).to_vec())
            .map_err(|_| unsupported()),
        0x08 => <&[u8; 32]>::try_from(payload)
            .map(|hash| p2sh_script(hash).to_vec())
            .map_err(|_| unsupported()),
        0x01 => <[u8; 33]>::try_from(payload)
            .ok()
            .filter(is_compressed_public_key)
            .map(|key| p2pk_ecdsa_script(&key).to_vec())
            .ok_or_else(|| "ECDSA address does not name a valid public key".to_string()),
        _ => Err(unsupported()),
    }
}

/// Whether `key` is a compressed secp256k1 point; paying any other 33 bytes
/// would lock the funds forever.
fn is_compressed_public_key(key: &[u8; 33]) -> bool {
    matches!(key[0], 0x02 | 0x03) && k256::PublicKey::from_sec1_bytes(key).is_ok()
}

/// The standard pay-to-public-key lock: `OP_DATA_32 <x-only key> OP_CHECKSIG`.
#[must_use]
pub fn p2pk_script(xonly: &[u8; 32]) -> [u8; 34] {
    use crate::primitives::opcode::{OP_CHECKSIG, OP_DATA_32};
    let mut script = [0u8; 34];
    script[0] = OP_DATA_32;
    script[1..33].copy_from_slice(xonly);
    script[33] = OP_CHECKSIG;
    script
}

/// The standard pay-to-script-hash lock: `OP_BLAKE2B OP_DATA_32 <hash> OP_EQUAL`.
#[must_use]
pub fn p2sh_script(script_hash: &[u8; 32]) -> [u8; 35] {
    use crate::primitives::opcode::{OP_BLAKE2B, OP_DATA_32, OP_EQUAL};
    let mut script = [0u8; 35];
    script[0] = OP_BLAKE2B;
    script[1] = OP_DATA_32;
    script[2..34].copy_from_slice(script_hash);
    script[34] = OP_EQUAL;
    script
}

/// The ECDSA pay-to-public-key lock: `OP_DATA_33 <compressed key> OP_CHECKSIG_ECDSA`.
#[must_use]
pub fn p2pk_ecdsa_script(key: &[u8; 33]) -> [u8; 35] {
    use crate::primitives::opcode::{OP_CHECKSIG_ECDSA, OP_DATA_33};
    let mut script = [0u8; 35];
    script[0] = OP_DATA_33;
    script[1..34].copy_from_slice(key);
    script[34] = OP_CHECKSIG_ECDSA;
    script
}

/// The compressed key locked by `OP_DATA_33 <key> OP_CHECKSIG_ECDSA`.
#[must_use]
pub fn p2pk_ecdsa_key(script: &[u8]) -> Option<[u8; 33]> {
    use crate::primitives::opcode::{OP_CHECKSIG_ECDSA, OP_DATA_33};
    match script {
        [OP_DATA_33, key @ .., OP_CHECKSIG_ECDSA] => key.try_into().ok(),
        _ => None,
    }
}

/// The x-only key locked by a pay-to-pubkey script `<32-byte key> OP_CHECKSIG`.
#[must_use]
pub fn p2pk_xonly(script: &[u8]) -> Option<[u8; 32]> {
    use crate::primitives::opcode::{OP_CHECKSIG, OP_DATA_32};
    match script {
        [OP_DATA_32, key @ .., OP_CHECKSIG] => key.try_into().ok(),
        _ => None,
    }
}

/// The redeem-script hash locked by `OP_BLAKE2B <32-byte hash> OP_EQUAL`.
#[must_use]
pub fn p2sh_hash(script: &[u8]) -> Option<[u8; 32]> {
    use crate::primitives::opcode::{OP_BLAKE2B, OP_DATA_32, OP_EQUAL};
    match script {
        [OP_BLAKE2B, OP_DATA_32, hash @ .., OP_EQUAL] => hash.try_into().ok(),
        _ => None,
    }
}

/// The address a standard Schnorr P2PK, ECDSA P2PK or P2SH locking script
/// pays, under `prefix`.
#[must_use]
pub fn script_address(script: &[u8], prefix: &str) -> Option<String> {
    if let Some(key) = p2pk_xonly(script) {
        return Some(encode_p2pk_address(&key, prefix));
    }
    if let Some(key) = p2pk_ecdsa_key(script) {
        return Some(encode_address_bytes(
            &key,
            AddressType::P2pkEcdsa as u8,
            prefix,
        ));
    }
    p2sh_hash(script).map(|hash| encode_p2sh_address(&hash, prefix))
}

struct DecodedAddress {
    version: u8,
    payload: Vec<u8>,
}

fn decode_address_bytes(addr: &str) -> Result<DecodedAddress, String> {
    let (prefix, data_part) = split_address(addr)?;
    let values = decode_chars(data_part)?;
    if values.len() <= CHECKSUM_LEN {
        return Err("Address too short".into());
    }
    verify_checksum(prefix, &values)?;
    let payload_values = &values[..values.len() - CHECKSUM_LEN];
    let decoded = convert_bits(payload_values, 5, 8, false)?;
    let Some((&version, payload)) = decoded.split_first() else {
        return Err("Address payload is empty".into());
    };
    let expected = payload_length_for_version(version)
        .ok_or_else(|| format!("Unknown version: {version:#x}"))?;
    if payload.len() != expected {
        return Err(format!(
            "Invalid payload length {} for address version {version:#x}",
            payload.len()
        ));
    }
    Ok(DecodedAddress {
        version,
        payload: payload.to_vec(),
    })
}

/// The payload length of each defined address version: Schnorr P2PK and
/// P2SH carry 32 bytes, ECDSA P2PK 33. Other versions are not addresses.
fn payload_length_for_version(version: u8) -> Option<usize> {
    match version {
        0x00 | 0x08 => Some(32),
        0x01 => Some(33),
        _ => None,
    }
}

fn encode_address_text(payload: &[u8; 32], version: u8, prefix: &str) -> String {
    encode_address_bytes(payload, version, prefix)
}

fn encode_address_bytes(payload: &[u8], version: u8, prefix: &str) -> String {
    let mut bytes = Vec::with_capacity(payload.len() + 1);
    bytes.push(version);
    bytes.extend_from_slice(payload);
    let data = convert_bits(&bytes, 8, 5, true).expect("8-to-5 conversion cannot fail");
    let checksum = create_checksum(prefix, &data);

    let mut result = String::with_capacity(prefix.len() + 1 + data.len() + CHECKSUM_LEN);
    result.push_str(prefix);
    result.push(':');
    for value in data {
        result.push(CHARSET[value as usize] as char);
    }
    for index in 0..CHECKSUM_LEN {
        let shift = 5 * (CHECKSUM_LEN - 1 - index);
        result.push(CHARSET[((checksum >> shift) & 0x1f) as usize] as char);
    }
    result
}

fn split_address(addr: &str) -> Result<(&str, &str), String> {
    // Checked first, so no work or allocation scales with untrusted input.
    if addr.len() > MAX_ADDR_LEN {
        return Err("Address too long".into());
    }
    let Some((prefix, data)) = addr.split_once(':') else {
        return Err("Unknown address prefix".into());
    };
    if !matches!(prefix, "kaspa" | "kaspatest" | "kaspasim" | "kaspadev") {
        return Err("Unknown address prefix".into());
    }
    if data.len() < 9 {
        return Err("Address too short".into());
    }
    Ok((prefix, data))
}

fn decode_chars(data: &str) -> Result<Vec<u8>, String> {
    data.bytes().map(decode_char).collect()
}

fn decode_char(byte: u8) -> Result<u8, String> {
    CHARSET
        .iter()
        .position(|&candidate| candidate == byte)
        .and_then(|index| u8::try_from(index).ok())
        .ok_or_else(|| format!("Invalid character: '{}'", byte as char))
}

fn verify_checksum(prefix: &str, values: &[u8]) -> Result<(), String> {
    let mut stream = Vec::with_capacity(prefix.len() + 1 + values.len());
    stream.extend(prefix.bytes().map(|byte| byte & 0x1f));
    stream.push(0);
    stream.extend_from_slice(values);
    if polymod(stream.into_iter()) == 1 {
        Ok(())
    } else {
        Err("Checksum mismatch".into())
    }
}

fn create_checksum(prefix: &str, payload: &[u8]) -> u64 {
    let values = prefix
        .bytes()
        .map(|byte| byte & 0x1f)
        .chain([0])
        .chain(payload.iter().copied())
        .chain([0; CHECKSUM_LEN]);
    polymod(values) ^ 1
}

pub(crate) fn polymod(values: impl Iterator<Item = u8>) -> u64 {
    let mut checksum = 1u64;
    for value in values {
        let top = checksum >> 35;
        checksum = ((checksum & 0x0007_ffff_ffff) << 5) + u64::from(value);
        for (index, generator) in GEN.iter().enumerate() {
            if (top >> index) & 1 == 1 {
                checksum ^= generator;
            }
        }
    }
    checksum
}

fn convert_bits(data: &[u8], from: u8, to: u8, pad: bool) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    let max_value = (1u32 << to) - 1;

    for &value in data {
        if (u32::from(value) >> from) != 0 {
            return Err("Invalid address data value".into());
        }
        // Only the low `bits` (< from + to) bits are live; older bits shift
        // out of the `u32` harmlessly.
        accumulator = (accumulator << from) + u32::from(value);
        bits += from;
        while bits >= to {
            bits -= to;
            output.push(low_bits(accumulator >> bits, max_value));
        }
    }

    if pad {
        if bits > 0 {
            output.push(low_bits(accumulator << (to - bits), max_value));
        }
    } else if bits >= from || ((accumulator << (to - bits)) & max_value) != 0 {
        return Err("Invalid address padding".into());
    }

    Ok(output)
}

/// `value` masked to `max_value`; `to` is at most 8 bits, so the mask leaves
/// only the low byte.
fn low_bits(value: u32, max_value: u32) -> u8 {
    (value & max_value).to_le_bytes()[0]
}

#[cfg(test)]
#[path = "unit_tests/address_tests.rs"]
mod unit_tests;

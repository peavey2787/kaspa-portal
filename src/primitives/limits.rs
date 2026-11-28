//! Consensus-wide ceilings and units shared by every domain.

/// Sompi in one KAS.
pub const SOMPI_PER_KAS: u64 = 100_000_000;

/// Kaspa's total supply, 29 billion KAS, in sompi. Consensus rejects any
/// amount, and any input or output total, above it.
pub const MAX_SOMPI: u64 = 2_900_000_000_000_000_000;

/// Largest serialized transaction a Toccata block can hold: the 1,000,000
/// gram per-block transient mass limit at 4 grams per serialized byte
/// (rusty-kaspa `new_transient_mass_limit` / `TRANSIENT_BYTE_TO_MASS_FACTOR`).
pub const MAX_SERIALIZED_TRANSACTION_BYTES: usize = 250_000;

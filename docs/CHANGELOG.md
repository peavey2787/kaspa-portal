# Changelog

## Unreleased

`schnorr_sign_with_aux_rand`, and so every BIP340 signature the crate makes,
now verifies the signature under the signer's own public key before
returning it, as BIP340 recommends, and returns `SigningFailed` instead of a
signature that does not verify. RustCrypto checks this only in debug builds.
Nonces were already derived from the key, message and auxiliary randomness,
so a weak random source could never leak a key; this closes the remaining
path, a fault or bit flip while the signature is computed.

Removed (breaking): the Oracle Model B scripts, `ContractApi::oracle()` and
`OracleApi`, and the browser `oracleHeartbeatScript`,
`oracleHeartbeatSigScript` and `oracleConsumerSigScript` bindings. Model B
needed the RISC Zero routes removed earlier, so nothing could spend these
scripts, and KasKold, their only consumer, has dropped the feature. The
signed Oracle v1 covenant is unchanged.

`Transaction::checked_amounts` refuses an input or output total above
`MAX_SOMPI`, Kaspa's 29 billion KAS supply, with `InputTotalOverflow` or
`OutputTotalOverflow`. Before, it refused only a total past `u64::MAX`, so a
signer could show and sign amounts that consensus rejects. KSPT, PSKT and PSKB
parsing and serialization go through it. New constants
`primitives::limits::MAX_SOMPI` and `SOMPI_PER_KAS`, also exported from
`transaction::model`; `SOMPI_PER_KAS` replaces the literal sompi-per-KAS
divisor in amount formatting and balances.

Audit remediation. The first two items need signer support; KasKold adopts
both.

- `policy::input_claims::InputClaimLedger` lets a signer refuse a fee it never
  showed. Kaspa's sighash commits only to the amount of the input being
  signed, so a host could understate a different input in each of two
  sessions and combine the signatures into one transaction.
  - The ledger remembers the amount each signed transaction claimed for each
    outpoint and refuses, atomically, any later claim that contradicts one.
  - It stores 16-byte outpoint tags and 8-byte amount tags, HMAC-SHA256 under
    a wallet secret, never outpoints or amounts.
  - It holds the newest 128 claims; an outpoint evicted from the ring can be
    claimed afresh. `encode`/`decode_from` give one fixed 3,076-byte encoding
    for a signer to journal.
- `crypto::session_signing_entropy` binds every provisional anti-klepto nonce
  (transaction, covenant and private-swap adaptor) to the full 32-byte host
  commitment. Before, a repeated device RNG output reused a nonce under two
  different host commitments, which reveals the key.
- Standard sends refuse a node feerate above 11,000 sompi/gram (100 times the
  default) rather than pricing a plan at it. The node is untrusted, and an
  inflated estimate would spend the wallet as fee.
- The embedded password-KDF profile is v3: Argon2id 6 MiB with six passes,
  up from three. The memory-time product stays at or above OWASP's
  smallest-memory configuration. Ciphertext under the old v1 profile no
  longer opens; readers accept only v2 (host, 64 MiB) and v3.
  `meets_v1_minimum` is gone.
- KSSN envelopes:
  - The signature count is checked against `MAX_INPUTS`.
  - The declared records are taken from the envelope before anything is
    allocated for them.
  - Trailing bytes are refused before any record is read.
  - An envelope that signs one input twice is refused.
- More secrets are cleared after use:
  - BIP32 child derivation, BIP85, covenant keys, xprv/kpub encoding and the
    BIP39 seed;
  - ECDH shared points in ECIES;
  - browser hex arguments, now decoded in place by one `hex_args` module.

  `derivation::hmac::zeroize_buf` is gone; use `primitives::bytes::zeroize_bytes`.
- ECIES derives its key from the ephemeral key, the recipient key and the
  shared secret under the `KaspaPortal-ECIES-v2` domain, so a ciphertext is
  bound to one exchange. Ciphertext from earlier releases does not decrypt.
- Script numbers are read as consensus reads them. A negative operand, or one
  that is not pushed minimally, is refused instead of being read as another
  value.
- The UTXO decoder refuses option tags other than 0 and 1, and trailing bytes
  after an entry or a reply.
- Address API:
  - `encode_address`, `encode_p2pk` and `encode_address_str` are gone. Use
    `encode_p2pk_address`, `encode_address_for_network` or
    `encode_address_str_for_network`.
  - ECDSA pay-to-public-key scripts are built and read by `p2pk_ecdsa_script`
    and `p2pk_ecdsa_key`. They refuse a key that is not a compressed secp256k1
    point, which would lock the funds forever.
  - `script_address` names ECDSA P2PK outputs.
- `decoder_progress` always returns JSON. Before the first frame it is
  `{"total":0,"count":0,"bits":[]}`.
- `docs/SECURITY.md` names the supported line (1.4.x) and how to report a
  vulnerability privately.

- `ed25519-dalek` moves to 3.0, which takes `curve25519-dalek` 5.1.0 and fixes
  RUSTSEC-2026-0620: the AVX-512 backend of 1.1.0 through 5.0.0 could compute a
  wrong scalar multiplication on x86_64. The VRF API and its outputs are
  unchanged. The duplicate `curve25519-dalek` 4 and its `pkcs8` chain leave
  every lockfile.
- `.gitattributes` checks every text file out as LF whatever `core.autocrlf`
  says, so a Windows clone builds the same bytes as Linux; only `.cmd` scripts
  keep CRLF.
- The QA fault server reports an `accept` error and keeps listening. It used
  to exit, which made every later connection in the browser fault test fail
  after one reset connection. Each failed recovery assertion now names its
  pair and the server's stderr.
- Every lockfile takes `url` 2.5.9, which fixes RUSTSEC-2026-0592: `Url::origin()`
  overflowed the stack on nested `blob:` URLs. The ci workflow moves to
  `actions/checkout@v6`, `setup-python@v6` and `setup-node@v5`, which run on
  Node.js 24. GitHub had warned that the older versions run on the deprecated
  Node.js 20.
- Both run-all scripts check the formatting of the `qa/` workspace, as CI
  does. Before, a misformatted QA test passed locally and failed CI.
- A covenant deposit can be held to the exact amount asked for.
  `CovenantDustPolicy` is now `CovenantFundingPolicy`, and `Preserve` is now
  `AdjustToSelection`. The new `Exact` refuses hand-picked UTXOs that fall
  short of the amount plus fee; previously the covenant was funded with
  whatever they held, less the fee.
  - A shipment-escrow script dispatches on its exact input amount and locks any
    other value forever, so a quietly smaller deposit was unrecoverable.
  - The browser `planCovenant` cannot tell which family it funds, so it always
    uses `Exact`.
- `quinn-udp` moves to 0.5.16 for RUSTSEC-2026-0538, in which a receive loop
  can spin after a truncated datagram. The dependency gate accepts
  RUSTSEC-2026-0543 (chrono unmaintained): chrono is locked only as an
  optional dependency of `serde_with` under `ark-serialize`, and no build
  compiles it.

The transaction model holds no flag that can disagree with its data.

- Each flag-plus-payload pair in the model is now one `Option` or enum, so a
  set flag can no longer sit beside unset data, or the reverse.
  - `TransactionInput` carries:
    - `derivation_hint: Option<Derivation>`;
    - `ms45_hint: Option<Ms45Derivation>`, which replaces `Ms45Hint`;
    - `covenant_execution: Option<CovenantExecution>`;
    - `redeem_pool_offset: Option<u16>`.
  - Outputs carry `covenant: Option<Covenant>`.
  - `Transaction` carries `stealth_tweak: Option<[u8; 32]>`.
- `sigs` and `incoming_partial_sigs` are `SignatureSlots`. It holds only the
  signatures that were added, and exposes `len`, `count`, `push`,
  `replace_with`, `truncate` and `clear`. `sig_count`,
  `incoming_partial_sigs_count` and the per-slot `present` flag are gone, so a
  count can no longer overstate the slots or leave a hole. `truncate` takes
  back the signatures a signer added and wipes their storage.
- `MultisigConfig::family` is a `MultisigFamily` (`Legacy44`, or `Hd45` with
  its cosigner index and chain). It replaces `v45`, `cosigner_index` and
  `chain`.
- `MultisigStore::configs` holds `Option<MultisigConfig>`. An empty slot is
  `None`, and `active` is removed. `MultisigStore::wallets` iterates the
  stored wallets. `find_forged_change` and `trusted_multisig_output_chain`
  take the store.
- `TransactionAnalysis` exposes `mass_valid()` and `fee_sufficient()` as
  methods, derived from the fields they summarise.
- A beacon verification is read through `is_valid()`, `output()`, `curby()`
  and `kaspa_evidence_finalized()`, so an invalid result never offers an
  output.

A signer can tell whether the transaction it signs is the one its owner
reviewed.

- `Transaction::review_digest()` commits to every fact a review shows or a
  signature covers: the network, the version, and each input with the coin it
  spends, its redeem script and its hints. It also commits to each output with
  its covenant and hints, the locktime, subnetwork, gas, payload and stealth
  tweak. Signatures are left out, so the digest stays fixed while signers add
  them. A signer that keeps the digest its owner approved can refuse a
  transaction that changed since.

Narrowing integer conversions are checked.

- `clippy::cast_possible_truncation`, `undocumented_unsafe_blocks`,
  `struct_excessive_bools` and `fn_params_excessive_bools` are denied in
  every crate.
  - A count or length that could exceed its wire field is refused with that
    format's own error rather than truncated.
  - Float conversions go through `primitives::numeric`, which states its
    saturation rule.
- Release builds keep overflow checks.
- `self_test::address::run_address_tests` returns `(u32, u32)` like every
  other power-on self-test. Its mnemonic-to-address check now compares the
  exact address instead of the prefix and length. Its checksum check decodes
  through the address decoder and rejects a corrupted checksum, instead of
  using its own copy of the bech32 alphabet.
- Tests push each mass in `TransactionAnalysis` over its limit in turn, so each
  of `compute_mass_valid()`, `transient_mass_valid()` and
  `storage_mass_valid()` is pinned to its own dimension.
- The CI mutation gate needs outcomes from all 16 shards and rejects an
  outcome file listed twice. Before, a shard that crashed or failed to upload
  its outcomes dropped its mutants from the gate without failing it.
- Every standard send and consolidation now pays the node's normal feerate
  (default 110 sompi/gram) on its complete mass. Before, `create_send`,
  `create_send_limited`, `create_send_selected` and `create_consolidation`
  paid the caller's fee as given, so a 0.2 KAS payment paid 300,000 sompi on
  about 50,000 grams of KIP-9 storage mass (6 sompi/gram), below the standard
  minimum, and was never mined.
  - Automatic, limited and payload sends share one planner. It keeps the
    cheapest largest-first selection within the input limit, and the caller's
    fee is now a floor.
  - Selected sends, offline PSKBs (`create_pskb_with_utxos`, priced at 110
    sompi/gram) and consolidations price the exact plan they spend.
  - `transaction::builder::selection::{select_automatic,
    select_automatic_with_limit}` are removed. Nothing selects by a fixed
    amount any more.
- `TransactionAnalysis` judges the fee by the mass a node ranks the
  transaction by: the normalized maximum of compute, transient and storage
  mass. Before, `recommended_fee_sompi`, `fee_rate_sompi_per_gram` and
  `fee_sufficient()` used compute and transient mass only, so they called that
  300,000-sompi payment sufficient. `fee_mass` and `minimum_fee_sompi` keep
  the node's relay minimum, which leaves storage mass out.
- A send stuck in the mempool can be replaced. The node rejects a plain
  resubmission that spends the same input, and keeps an RPC-submitted
  transaction indefinitely.
  - `broadcast::submit_replacement`, `TransactionApi::broadcast_replacement`
    and the browser `broadcastReplacement(wireHex)` submit a transaction
    through `SubmitTransactionReplacement` (wRPC operation 146). The node
    takes the replacement only when it pays a higher feerate than every
    transaction it replaces, and returns the new transaction id.
  - Like a submission, a replacement is never retried automatically.

- The password KDF v1 profile (`PasswordKdfParams::current`) drops from 8 MiB to 6 MiB of Argon2id memory; t=3 and p=1 are unchanged. On an M5Stack CoreS3 the 8 MiB of PSRAM is also the heap, so an 8 MiB workspace could never be allocated once the app held any memory, and every password-protected operation failed. v1 ciphertext written before this change no longer opens. The v2 host profile stays at 64 MiB.
- Typed covenant claims (whitelist, commit-reveal, oracle v1, private swap) pass PSKT summary before they hold a signature: the route is proved, the witness waits, and more than one signature is still refused.
- `crowdfund_redeem_script` uses one guard per input and `CROWDFUND_MAX_TX_INPUTS` drops from 16 to 8, so the refund path resolves and the script fits `MAX_REDEEM_SIZE`. This changes every crowdfund address. `contract::zk::CROWDFUND_MAX_CONTRIBUTORS` is removed; use `contract::crowdfund::CROWDFUND_MAX_CONTRIBUTORS`.

Hidden-key (KIP-22) wallets keep each public key off the chain until that
address is spent.

- `wallet::derivation::kip22` derives P2SH addresses over `<P> OP_CHECKSIG` at
  `m/22'/111111'/account'/change/index`. A testnet-10 spend confirmed the path
  against consensus. KIP-22 is still a draft and publishes no test vectors.
- `WalletData` states its `format`: `Standard` or `HiddenKey`. A hidden-key
  wallet holds the key behind each address, so the watch-only side can build
  every redeem script without a private key.
- A hidden-key wallet is watched in one of two ways:
  - `WalletApi::import_hidden_key_kpub` (`_raw`) watches from the KIP-22
    account kpub. It reveals every key in the account.
  - `import_hidden_key_batch` and `append_hidden_key_batch` watch from
    `HiddenKeyBatch` lists of the keys a signer exports, which reveal only
    those keys.
  - `wallet::key::xpub::derive_and_serialize_kip22_kpub` and
    `derive_kip22_raw_kpub_payload` export the account kpub.
- Every wallet planner spends hidden-key coins through
  `transaction::builder::planning::wallet_coins`. That covers sends,
  consolidation, `plan_from_utxos`, covenant deposits and the global-thread
  top-up.
  - Change returns to a hidden-key change address.
  - Mass is priced at the 101-byte signature script.
  - Every coin at an address is spent together.
  - A coin the wallet does not hold is refused.
- Each input carries a `kassignerDerivation` hint. The signer checks the key
  it derives against the redeem script, so it reaches keys past its
  20-address scan, and `kip22::is_owned_script_at` checks a change hint the
  same way.
- A signer that holds account keys rather than seeds reaches its hidden-key
  keys too. Per-input signing and anti-klepto finalization take an
  `AccountSets`: each source's BIP44 account, BIP45 multisig account and
  KIP-22 account. Finalization finds a hidden-key key through the input's
  hint, as signing does.
- Breaking:
  - `sign_multisig_account_sets_input_with_entropy`,
    `finalize_account_set_signatures` and its `_with_checkpoint` form take an
    `AccountSets` instead of account-key slices.
  - `GlobalThreadTopupRequest.wallet_utxos` becomes `wallet_inputs`, and the
    browser top-up request takes a `wallet`.
  - `UnsignedTransactionPlan::standard` becomes `new` over planned inputs.
  - The PSKB `encode_covenant*` encoders take `PlannedInput`s.
  - `CovenantFeeShape.p2pk_inputs` becomes `wallet_inputs` plus a
    `wallet_input: SignedInputShape`, which is now public.

Covenant spends follow the path they name.

- The covenant tracer follows computed branches that reach a key by name,
  so a shipment or vault path yields exactly the witness for the party it
  names. `merkle_claim_truth` gives the selector bits a Merkle proof implies.
- The PSKB encoder writes `minimumSignatures` only when a path needs a
  signature. Keyless timeouts no longer claim one.
- The `global.covenantBranch` hint is gone from the schema and the standard
  parser. `covenantExecution` is the only way to select a path. The finalizer
  still refuses a document that carries the old field. `signed_kspt_network`
  had no caller and is removed.

One implementation per primitive.

- Dependencies carry no known advisory. `k256` 0.14 brings `crypto-bigint`
  0.7, which removes the secret-dependent branches in scalar arithmetic
  reported as RUSTSEC-2026-0387. arkworks 0.6 moves the crowdfund circuit
  to the gr1cs API and drops `tracing-subscriber` 0.2 (RUSTSEC-2025-0055).
  `qa/scripts/check_dependencies.py` runs `cargo audit --deny warnings`
  over every committed lockfile in run-all and CI. The only accepted
  advisory is the compile-time `derivative` proc-macro.

- Every shareable covenant family has a template recognizer beside its
  builder: `dms_script_fields`, `timelocked_savings_script_fields`,
  `piggy_bank_script_fields`, `escrow_script_fields`,
  `global_allowance_script_fields`, `payjoin_script_fields` and
  `oracle_v1_script_fields`. Each reads its terms out of a redeem script and
  returns them only when rebuilding from those terms reproduces the script
  byte for byte, so an imported script's displayed terms are its real terms.
  `global_spending_limit_script_fields` does the same for the global
  spending limit. `oracle_v1_attestation_binding` is now a view over `oracle_v1_script_fields`
  instead of a separate byte-offset parser.

- `ThreadWithdrawFee::maximum_withdraw` fixes its answer bit by bit in a
  bounded 64-step search instead of an open `while` loop.
- `element_integer` drops any trailing zero sign byte (value-preserving).
- Tests pin the KRC-20 envelope payload rule, `Elements::is_complete`, the
  storage-mass limit boundary and the Private Swap destination length bounds.

- Fuzz harness bodies live in the `kaspa-portal-fuzz` library. A stable
  smoke test drives every harness with seeds and deterministic mutations in
  run-all and CI; KSPT, PSKT/PSKB and QR frames must round-trip and a QR
  session must reassemble in any frame order. New `qr_session` target; a
  nightly `fuzz` workflow runs each libFuzzer target for five minutes.

- KSPT decoding is canonical: a script length below 255 written in the
  three-byte long form is refused (`WireError::NonCanonicalEncoding`,
  `PsktError::NonCanonicalEncoding`). Signature records keep the order they
  were added, because anti-klepto proofs bind each signature to its slot. The
  `kspt` fuzz oracle requires every accepted envelope to re-encode to exactly
  its input bytes.

- wRPC response decoders share one strict success envelope: the `1` payload
  marker, the length-prefixed body and nothing after it. A short reply to
  `GetUtxosByAddresses` is an error instead of an empty UTXO set, and a short
  fee reply is an error instead of a 1 sompi/gram guess (callers already
  choose their own fallback rate); `FeeEstimate::conservative_fallback` is
  removed. UTXO outpoints must be exactly 37 bytes, and an entry whose script
  version is not 0 is refused rather than relabelled as version 0.

- Base58 and Base58Check encoding return `Result`: input over 128 bytes and
  an output buffer too small for the whole text are refused instead of
  truncated, and a full 128-byte value now encodes (175 characters) rather
  than failing. The power-on self-test pins Base58Check(`00`) = `1Wh4bh`.

- The animated-QR decoder ends its session on every rejected frame (mixed
  session, conflicting duplicate, digest mismatch), so the next transfer
  starts clean without a `reset_decoder` call; text that is not a frame
  leaves a transfer in progress untouched.

- Anti-klepto finalization refuses a provisional signature made with BIP340's
  deterministic (zero-aux) nonce: `tweak_provisional_signature` returns
  `AntiKleptoError::ReusableProvisionalNonce` and the KSPT `finalize_*`
  functions `PsktError::ReusableNonce`. Finalizing one nonce under two host
  secrets reveals the key, so provisional signatures must come from an
  `_with_entropy` signer fed fresh entropy per session.

- A differential test pins the PSKT host pipeline and the Vault parser to
  the same u64 grammar on every numeric field: canonical decimal strings and
  JSON numbers up to 2^53 - 1 pass both; fractions, exponents, negatives,
  leading zeros and larger numbers pass neither.

- Browser API: `planMultisigConsolidation`, `planCovenant`,
  `planCovenantWithBinding`, `planGlobalThreadWithdrawal` and
  `planGlobalThreadTopup` take one camelCase request-JSON object instead of
  seven to nine positional arguments (see `docs/PUBLIC_API.md`); a covenant
  `encoding` is `{kind: "payload", payloadHex, tagGenesis}` or
  `{kind: "boundGenesis"}`, and unknown keys are refused. The wasm builds and
  the E2E wasm crate are now linted with clippy `-D warnings` in run-all and
  CI rather than only compiled.

- E2E covenant workflows default to testnet-10 (covenants are live there
  since Toccata). The funding helpers check the wallet balance first and
  only prompt when it holds less than 10 KAS.

- `primitives::script::{read_element, elements}` is the only script-push
  reader; the covenant branch resolver, execution tracer, script-integer
  walker, key scanner and stealth scanner use it.
- Template recognizers live beside their builders and rebuild to compare:
  `covenant::private_swap_script_fields`, `commit_reveal::commit_reveal_script_fields`,
  `merkle::merkle_whitelist_script_fields` (Oracle-v1 already did). The PSKT
  pipeline's hand-written template parsers and the signer's own Private Swap
  parser are removed.
- `contract::krc20::krc20_operation` decodes a Kasplex reveal envelope.
- `MultisigConfig::{address, cosigner_parts, write_descriptor, from_descriptor}`.
- `primitives::address::{p2pk_script, p2sh_script}` build the standard locks
  and `{p2pk_xonly, p2sh_hash}` recognize them (moved from
  `contract::script`); `script_address` maps a standard lock to its address.
- `transaction::mass::ThreadWithdrawFee` prices a covenant-thread withdrawal at its
  KIP-9 storage mass and refuses remainders the storage-mass limit rejects.
- `transaction::interchange::pskt::append_output` appends a plain output to a
  PSKB wire and keeps `global.outputCount` exact; `pskb::plain_output_value` is
  the canonical output JSON it uses.
- `contract::shipping_escrow::ship_escrow_terms` reads a shipment-escrow redeem
  script back into its terms; `ShippingEscrowTranches` is the one place the
  pickup/delivery split is computed, with checked arithmetic throughout.
- `MultisigConfig::DESCRIPTOR_MAX_LEN` is the exact longest descriptor
  `write_descriptor` emits, so callers size its buffer from the owner.
- The browser funded fixture shares the Rust E2E funded support module and
  prices the multisig consolidation with the multisig fee, not the
  single-key broadcast fee.
- `contract::covenant::spend_path::{spend_path, is_single_path}` read which
  path a two-branch covenant spend took from its signature script.
- `contract::commit_reveal::read_commit_reveal_reveal` reads a reveal spend's
  preimage and opened script; `CommitRevealReveal::matches` checks the commitment.
- `transaction::interchange::pskt::pskb::encode_pskt_document` wraps a PSKT JSON
  document in the canonical PSKB wire; `ThreadWithdrawFee::maximum_withdraw`
  finds the largest withdrawal that still prices.
- `primitives::hash::{blake2b_256, Blake2b256}` is Portal's only BLAKE2b
  (unkeyed and keyed). The hand-written keyed compression in
  `transaction::sighash`, `sighash::{blake2b_hash, KaspaBlake2b}` and the
  `blake2` dependency are removed.
- `primitives::multisig_script` is the only `OP_CHECKMULTISIG` redeem codec;
  the transaction model, PSKT pipeline and `wallet::multisig::build_redeem_script`
  use it.
- `primitives::opcode` is the only opcode table (`contract::script::opcode`
  re-exports it; the model's duplicate constants are gone).
- `primitives::bytes::decode_hex` joins `decode_lower_hex`; the PSKT and
  descriptor parsers use them instead of their own loops.

Toccata-sized payloads and covenant genesis proofs.

- `contract::covenant::identity` is the one KIP-20 covenant-ID hash
  (known-answer tested against rusty-kaspa) and proves what a covenant was
  created as: `verify_genesis` recomputes the ID from the genesis outpoint and
  authorized outputs, `verify_redeem_script` proves an output locks a published
  redeem script, and `ConsensusTransaction::covenant_genesis` extracts and
  verifies the group from the genesis transaction. Exposed as
  `CovenantApi::{id, verify_genesis, verify_redeem_script}` and wasm
  `verifyCovenantGenesis`. `VaultApi::covenant_id` and
  `vault::compute_covenant_id` are removed (use `CovenantApi::id`).
- `MAX_PAYLOAD_SIZE` is now 250,000 bytes (`MAX_SERIALIZED_TRANSACTION_BYTES`):
  the 1,000,000-gram Toccata transient block limit at 4 grams per byte. The
  former 65,535-byte ceiling came from the KSPT `u16` payload length; mass
  analysis still decides whether the whole transaction fits.
- KSPT v1's global payload length is a little-endian `u32` (was `u16`); the
  global section is 47 bytes. Signer and Companion builds must pin the same
  Portal revision. The indexer's default `max_payload_bytes` follows
  `MAX_PAYLOAD_SIZE`.

Finalization runs only through the verify-once PSKT pipeline.

- `TransactionApi::finalize`, `analyze` and `analyze_with_fee_rate` verify
  every signature and build witnesses from the authorized typed plan; the
  unverified finalizer that chose branches from `covenantBranch`,
  `escrowBranch` and `shipBranch` metadata is removed.
- Covenant witnesses follow `contract::covenant::execution::trace_witness`,
  which models stack effects: IF/NOTIF conditions the script computes (the
  global-thread continuation check) are not witness selectors, and any path
  needing other witness data, unmodelled opcodes or non-canonical signature
  checks is refused rather than guessed.
- Removed: `pskt::relay_pskb_as_kspt_hex_for_network`,
  `pskt::merge_signed_kspt_into_pskb` and `consensus::decode_signed_kspt`.
  Use `pskt::pipeline::{encode_pskt, merge_signed_kspt, sign_pskt,
  verify_complete_kspt}` and `VerifiedTransaction::to_consensus`.
- Removed proprietary routes no producer emits (`commitPreimage`, oracle-MB,
  ZK/RISC0/Groth16/bridge claims, rollup and deposit-holding transitions);
  those fields are rejected as having no typed verified witness plan.
- PSKB plans carry an explicit per-input `CovenantExecution`;
  `PskbGlobalPlan::covenant_branch`/`with_branch` are removed and
  `SweepInputPolicy::covenant` takes the execution instead of branch metadata.
- `pskt::parse_summary` reports cryptographically verified signature counts
  and completion (from the pipeline) instead of counting signature entries,
  and includes output change-derivation hints. Review, mutation and the PSKB
  envelope share the pipeline's strict JSON grammar, lowercase outer hex and
  resource ceiling; multisig and key-position parsing exist once.

## 1.4.0

Hardened signer core merged from KasKold, so the hardware signer can depend on
Portal instead of carrying its own copy.

- Transaction model: runtime `TransactionLimits` (inputs, payload bytes) with
  `Transaction::try_new_with`; payload is a fallibly allocated `Vec`; input
  storage grows only as wire records are consumed and never past the limit.
- KSPT signature status is cryptographic: `is_fully_signed` and
  `signature_status` verify every BIP340 signature over the exact SIGHASH_ALL
  digest instead of counting occupied slots.
- KSPT enforces SIGHASH_ALL for every signature slot, honours the
  transaction's device limits while decoding, and rejects hardened
  derivation indexes.
- KSPT trailers are canonical: fixed kind order, strictly increasing
  positions, network binding first. New input-derivation (`A`) and
  covenant-execution (`E`) trailers.
- Covenant signing binds candidate keys to the supplied execution branch
  selectors (`contract::covenant::branch`) instead of scanning every pushed key.
- Watchdog-friendly `*_with_checkpoint` variants of address lookup, account
  signing and anti-klepto finalization for constrained hardware.
- Password KDF v1 profile strengthened to Argon2id 8 MiB / t=3 / p=1, with a
  `DeviceBoundBackup` purpose; known answers come from the reference C
  implementation. The Argon2 frame keeps a single-pointer ABI to avoid an
  Xtensa LLVM stack-realignment bug (LLVM #208946).
- ECIES allocates fallibly and never panics on malformed points; Schnorr
  verification is split into out-of-line stages to bound embedded stack use.
- BIP39 seed stretching has a precomputed loop bound and zeroizes on drop.
- Covenant `KeyPresent` binding requires the key as an actual pushed script
  value, and `FixedCheckSigFromStack` requires the whole script to equal the
  fixed grammar; previously a matching byte window anywhere in the script
  was accepted.
- Private Swap claim validation allocates fallibly and treats an unsigned
  input's zero sighash byte as the SIGHASH_ALL protocol default.
- Totality tests feed every externally reachable parser truncated input and
  noise of every length up to 600 bytes, including the anti-klepto,
  covenant-sign and Private Swap wire protocols.
- `wallet::derivation::hmac` and `wallet::mnemonic::wordlist` are public so
  embedded signers reuse them instead of keeping copies.
- New `self-test` feature: `kaspa_portal::self_test` exposes the power-on
  known-answer runners (BIP39, BIP32, BIP85, xpub, address, Schnorr, sighash,
  KSPT)
  that hardware signers run at boot. They return `(passed, total)`, never
  panic (allocation failure counts as a failed check), and the unit tests
  assert each one passes. CI builds the feature on the bare-metal target.
- The `no_std` core no longer enables `k256/alloc`, which pulled `spki` and
  `pkcs8` into embedded dependency graphs that never use them.
- The library is an `rlib` only. Listing `cdylib` made every dependent,
  including `no_std` firmware, build a C dynamic library that needs an
  allocator and panic handler. The browser QA bundle now comes from the
  `qa/e2e/wasm` wrapper crate, which exports the same JavaScript API.
- `transaction::interchange::qr::security` (multi-frame session binding) is
  part of the `no_std` core, and `kspt::KSPT_VERSION` / `kspt::KSSN_VERSION`
  are exported so signers and hosts share one version byte.
- `crypto::adaptor::extract_adaptor_secret` recovers the Private Swap secret
  from a completed signature, so hosts share the signer's adaptor math.
- The xpub power-on self-test also checks the original hardware-signer
  account-export vectors (kpub payload, XPrv text and recovered keys), and a
  unit test pins the BIP340 known-answer constant to the published vector 0.
- Account-key import accepts the Base58Check `kpub…` that rusty-kaspa wallets
  export (decode-only, alongside `kpub1:` text and account-level `xpub`).
  Portal now has a single strict Base58 decoder; the old one silently
  truncated oversized input.
- Ported the hardware signer's test suites for bytes, covenant branch
  resolution, QR frames and sessions, anti-klepto wire, PSKT state, account
  keys and BIP32 xpub import.
- Standard PSKT parser/serializer replaced by the hardened implementation with
  a split schema module, u32 offsets, and fallible storage.

## 1.3.0

- New default `std` feature. With `default-features = false` Kaspa Portal is a
  `no_std` + `alloc` signing core (keys, BIP32/BIP39/BIP85 derivation,
  addresses, transaction model, sighash, Schnorr signing, PSKT/KSPT
  interchange, crypto) for embedded and air-gapped signers, so hardware
  wallets share the audited host implementation instead of carrying a copy.
- Every dependency is declared `default-features = false`; operating-system
  dependencies (network, randomness, arkworks, VRF, QR rendering, tokio) are
  optional and enabled by `std`. `wasm` implies `std`. Default builds are
  unchanged.
- CI builds the core for `thumbv7em-none-eabihf` with warnings denied.

## 1.2.1

- Payload sends (`create_send_with_payload`) no longer fail with "payload-aware
  storage-mass fee calculation did not converge". KIP-9 storage mass grows as
  the change output shrinks, so the fee fixed point approaches the
  storage-dust boundary in ever smaller steps; the 16-pass bound gave up just
  short of it for many ordinary wallets (e.g. 0.2 KAS out of a 0.43 KAS UTXO).
- Payload sends now evaluate every largest-first input prefix within the
  input limit and keep the cheapest complete plan, instead of the smallest
  covering one: an extra input that grows the change is far cheaper than a
  tiny change's storage-mass fee (or a storage-dust change burned as fee).

## 1.2.0

- Added `ChainApi::blocks_since` / `KaspaChain.blocksSince`: wRPC `GetBlocks`
  (with transactions) past a low hash, so a consumer can backfill blocks it
  missed while its BlockAdded stream was disconnected. The response decoder is
  bounded, rejects trailing bytes and requires the success payload marker;
  covered by unit tests and the Rust and browser live-network scenarios.

## 1.1.1

### Added

- `network::resolver`: public node discovery through the community wRPC resolvers (TLS `wss://` endpoints only, bounded HTTPS answers). `KaspaPortal::builder().connect()` with no endpoint resolves and connects to the first healthy public node, on native and browser targets.

### Fixed

- PSKB/PSKT encoders now emit the standard PSKT format version `"version": 0` (rusty-kaspa `Version::Zero`). The transaction builder previously omitted it and the interchange encoder wrote `1`, so strict signers such as KasKold 2.0 rejected Portal PSKBs. The parser accepts only version 0.
- The transaction builder's PSKB now uses the standard PSKT shape its interchange encoder already produced: explicit `sighashType` (SIGHASH_ALL) per input, `inputsModifiable`/`outputsModifiable`, `xpubs`, and JSON objects for `proprietaries`/`bip32Derivations` (previously the KasKold 1.x Companion envelope with `*ModifiableFlag` and empty arrays). KasKold 2.0 accepts Portal PSKBs directly.

## 1.1.0

### Added

- Cross-target Kaspa notification subscriptions on `NetworkApi`: `subscribe_block_added`, `subscribe_utxos_changed`, `subscribe_virtual_daa_score_changed`, `next_notification`, and `next_block_added` now work on native and browser/WASM hosts.
- Decoded `Notification` enum (`BlockAdded`, `UtxosChanged`, `VirtualDaaScoreChanged`) in `network::wrpc::notification`.
- Browser transport keeps a dedicated persistent notification WebSocket behind the `Transport` trait (`Transport::subscribe`), so apps no longer need a separate Kaspa RPC client for live events.

## 1.0.1

### Fixed

- Replaced the SDK's 768-byte transaction-payload model ceiling with the KSPT v1 format ceiling of 65,535 bytes and moved transaction payload storage to `Vec<u8>`.
- Widened standard PSKT decoded-JSON/unknown-field bookkeeping so large transaction interchange data is not constrained by 16-bit parser offsets.
- Made native transport futures `Send` while retaining non-`Send` WASM futures.
- Reworked native wRPC around one persistent WebSocket driver per Portal transport, with RPC/notification multiplexing, explicit shutdown, reconnect, and subscription replay.
- Added native first-class BlockAdded subscription and decoded-notification APIs.
- Made `plan_send_with_payload()` account for payload mass/fees before final UTXO selection and revalidate the planned transaction before PSKB encoding.
- Made storage-mass fee solving stable at the dust-change boundary: once change is omitted as dust, the full input-minus-payment remainder is treated as the actual fee instead of oscillating between one-output and two-output estimates.
- Preserved fail-closed monetary-range validation in the payload-aware fee solver so `amount + minimum_fee` overflow (including `u64::MAX` boundary inputs) is rejected instead of being mistaken for an underfunded selection.
- Aligned the indexer's default payload bound with the 65,535-byte KSPT v1 ceiling and added optional Portal-level live BlockAdded ingestion.

### Compatibility

- KSPT remains version 1. No new KSPT wire version is introduced; payloads larger than 65,535 bytes are rejected.
- Browser/WASM request transport remains target-specific and does not acquire native threading requirements.

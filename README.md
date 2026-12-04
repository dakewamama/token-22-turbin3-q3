# SPL Token-2022 Remittance, Confidential Transfers & CPI Guard (`token-22-turbin3-q3`)

End-to-end Anchor + LiteSVM implementation of a regulated Token-2022 remittance asset, a re-issued confidential + seizable asset, and a minimal delegated-CPI program compatible with `CpiGuard`.

---

## Architecture

This Cargo/Anchor workspace contains two on-chain Solana programs:

| Program | Crate | Program ID | Purpose |
|---|---|---|---|
| **`t22`** | `programs/t22` | `6sC5C8VFoTpEZQVn3YK9EUSd5g3Cs6zTT3HCDBGQkyo4` | Standard Remittance Mint (Tasks 1–4), Confidential + Seizure Mint Re-Issue (Tasks 5–6), KYC unfreeze/freeze, manual confidential approval, fee-checked transfers, and seizure paths. |
| **`delegated_cpi`** | `programs/delegated_cpi` | `J8P67rJ3ACBdW8GKVNP3DeyQfrPbSoKgnzaTCR4Sahh3` | Minimal Anchor program receiving SPL Token-2022 `Approve` delegation to its PDA (`["delegate_authority", source]`) and executing `transfer_checked_with_fee` via CPI even when `CpiGuard` is enabled on the user's token account. |

### 1. Standard Remittance Mint (Tasks 1–4)

`t22::create_remittance_mint` stacks four Token-2022 mint extensions:

1. **`TransferFeeConfig`** — epoch-scheduled basis points and maximum fee cap, with dedicated `fee_config_authority` and `withdraw_withheld_authority`.
2. **`MetadataPointer`** — points directly at the mint itself (`metadata_address = Some(mint)`).
3. **`DefaultAccountState`** — initialized to `AccountState::Frozen` so every newly created token account starts frozen by default.
4. **`MintCloseAuthority`** — authorizes closing the mint when supply is zero.

**Sizing & Initialization Ordering Discipline:**
- Exact byte allocation is computed exclusively with `ExtensionType::try_calculate_account_len::<Mint>(&extensions)` (never hardcoded).
- Every extension initialization instruction executes strictly **before** `initialize_mint2`.
- All mint and token account state reads use `StateWithExtensions::<Mint>::unpack` and `StateWithExtensions::<Account>::unpack` (never raw `unpack`).

**Dynamic Epoch Fee Transfers:**
- `t22::remittance_transfer_with_fee` unpacks the mint via `StateWithExtensions::<Mint>::unpack`, reads `TransferFeeConfig`, computes the live fee dynamically via `transfer_fee_config.calculate_epoch_fee(Clock::get()?.epoch, amount)` (never a cached rate), and invokes `transfer_checked_with_fee`.

**Individual KYC Unfreeze:**
- `t22::kyc_unfreeze_account` validates `freeze_authority` and invokes `thaw_account` on a single user's token account without mutating the mint-level `DefaultAccountState`. Any newly created token accounts for other users continue to start in `AccountState::Frozen`.

---

### 2. Confidential + Seizure Mint Re-Issue (Tasks 5–6)

Because SPL Token-2022 mint extensions cannot be added retroactively after `initialize_mint2`, `t22::create_confidential_seizable_mint` re-issues a new mint carrying forward all four remittance extensions plus:

5. **`PermanentDelegate`** — seizure authority over public `Account.amount` balances across all token accounts of the mint.
6. **`ConfidentialTransferMint`** — configured with **manual approval policy** (`auto_approve_new_accounts = false`), plus optional read-only `auditor_elgamal_pubkey`.
7. **`ConfidentialTransferFeeConfig`** — required by SPL Token-2022 whenever `TransferFeeConfig` and `ConfidentialTransferMint` coexist on the same mint so confidential transfers withhold encrypted fees under the fee authority's ElGamal public key.

**Full Confidential Lifecycle (tested end-to-end in `programs/t22/tests/remittance_and_confidential.rs`):**
1. **Permissionless ATA creation + KYC thaw:** Any third party creates the holder's ATA (which starts `Frozen`); `freeze_authority` thaws the individual ATA via `kyc_unfreeze_account`.
2. **Owner-only `ConfigureAccount` + Issuer `ApproveAccount`:** Only the account owner can reallocate the ATA for `[ConfidentialTransferAccount, ConfidentialTransferFeeAmount]`, derive `ElGamalKeypair` + `AeKey`, generate `PubkeyValidityProofData`, and run `configure_account`. Because `auto_approve_new_accounts == false`, deposits/transfers remain blocked until the issuer signs `approve_confidential_account` (`ApproveAccount`).
3. **`DepositConfidentialTokens`:** Moves public `Account.amount` into confidential `pending_balance_lo`/`hi` (no ZK proof required because the deposited amount is public).
4. **`ApplyPendingBalance`:** Owner decrypts pending + available balances off-chain, re-encrypts the sum under `AeKey`, and transitions pending balance into `available_balance` / `decryptable_available_balance`.
5. **Confidential Transfer (ZK proofs):** Sender generates and verifies split ZK proofs via the ZK ElGamal Proof program (`VerifyCiphertextCommitmentEquality`, `VerifyBatchedGroupedCiphertext3HandlesValidity`, `VerifyPercentageWithCap`, `VerifyBatchedGroupedCiphertext2HandlesValidity`, and `VerifyBatchedRangeProofU256`), executes `transfer_with_fee`, and closes all proof context state accounts to reclaim rent.
6. **`ApplyPendingBalance` → `WithdrawConfidentialTokens`:** Recipient applies pending balance into `decryptable_available_balance` first, then generates equality + U64 range proofs and executes `withdraw` back into public `Account.amount`.

---

### 3. Extension Challenge: Delegated CPI + CPI Guard

`programs/delegated_cpi` implements two instructions:
- **`delegated_transfer_with_fee`**: Uses a per-account PDA signer (`seeds = [b"delegate_authority", source.key().as_ref()]`) approved via a top-level SPL Token-2022 `Approve` instruction, computes the live epoch fee via `calculate_epoch_fee(clock.epoch, amount)`, and invokes `transfer_checked_with_fee` via `CpiContext::new_with_signer`.
- **`owner_cpi_transfer_with_fee`**: Attempts a direct owner-signed CPI to `transfer_checked_with_fee`.

When the user enables `CpiGuard` (`enable_cpi_guard`) on their token account:
- Token-2022 blocks any CPI transfer where `*authority_info.key == source_account.base.owner && cpi_guard.lock_cpi && in_cpi()` (`TokenError::CpiGuardTransferBlocked`), so `owner_cpi_transfer_with_fee` fails.
- `delegated_transfer_with_fee` signs with the **delegate PDA** (`delegate_pda != source_account.base.owner`), so it bypasses the owner-CPI lock and continues executing unmodified—including across scheduled epoch fee changes—strictly bounded by the user's approved `delegated_amount`.

---

## Security & Compliance Finding

### What Happens When a Sanctioned User Deposits Into the Confidential System Before `PermanentDelegate` Acts?

Stacking `PermanentDelegate` alongside `ConfidentialTransferMint` creates a critical **enforcement gap** for regulated issuers. If a sanctioned user deposits their tokens into the confidential system (`DepositConfidentialTokens`) before the `PermanentDelegate` executes seizure, **the `PermanentDelegate` can no longer seize those funds**.

This behavior is demonstrated directly in `security_finding_permanent_delegate_vs_confidential_deposit_and_freeze_mitigation` (`programs/t22/tests/remittance_and_confidential.rs`) and arises from four architectural properties of SPL Token-2022:

1. **Dual-Balance Isolation (`Account.amount` vs. `ConfidentialTransferAccount`):**
   - SPL Token-2022 maintains two completely separate balance ledgers on a confidential-enabled token account:
     - Public plaintext balance in `Account.amount` (base 165-byte struct).
     - Encrypted confidential balances in the `ConfidentialTransferAccount` TLV extension (`pending_balance_lo`, `pending_balance_hi`, `available_balance`, and `decryptable_available_balance`).
   - `DepositConfidentialTokens` debits `Account.amount` down to `0` and credits the encrypted `pending_balance`. Standard `Transfer` / `TransferCheckedWithFee` / `Burn` instructions—the only instructions `PermanentDelegate` can invoke—operate strictly on `Account.amount`. Once `Account.amount == 0`, any `PermanentDelegate` seizure immediately fails with `TokenError::InsufficientFunds`.

2. **Authority Check Asymmetry:**
   - In SPL Token-2022's core processor (`processor.rs`), `process_transfer` and `process_burn` explicitly fetch `get_permanent_delegate(&mint)` and accept `permanent_delegate` as a valid signing authority alongside `base.owner` and `base.delegate`.
   - In contrast, the confidential transfer processor (`extension/confidential_transfer/processor.rs`) calls `Processor::validate_owner(..., &source_account.base.owner, ...)` for `Deposit`, `ApplyPendingBalance`, `Transfer`, and `Withdraw`—and **never checks `PermanentDelegate`**. Even if a `PermanentDelegate` attempts to invoke confidential `Withdraw` or `Transfer`, Token-2022 rejects it with `TokenError::OwnerMismatch`.

3. **Zero-Knowledge Proof & ElGamal Key Requirements:**
   - Even if the authority check were hypothetically relaxed, moving or withdrawing confidential balances requires valid zero-knowledge proofs (`VerifyCiphertextCommitmentEquality` and `VerifyBatchedRangeProofU64`/`U128`/`U256`) attesting that the remaining encrypted balance matches a Pedersen commitment and is non-negative.
   - Generating those proofs requires the **holder's secret ElGamal keypair** (derived from the holder's wallet signature) and plaintext balance knowledge. The issuer / `PermanentDelegate` does not possess the holder's ElGamal secret key and therefore cannot construct valid spending or withdrawal proofs on the holder's behalf.

4. **Auditor Key Read-Only Limits:**
   - Configuring `auditor_elgamal_pubkey` on `ConfidentialTransferMint` adds a third ElGamal decryption handle to each confidential transfer ciphertext, allowing a compliance officer to **decrypt transfer amounts** for monitoring and reporting.
   - However, the auditor key is strictly **read-only**: it cannot decrypt an arbitrary account's resting `available_balance` unless all historical transfers are tracked, cannot satisfy `validate_owner`, and cannot produce ZK spending/withdrawal proofs to seize or claw back tokens.

### Compliance Mitigations

Because `PermanentDelegate` cannot forcibly withdraw or claw back already-shielded balances, regulated issuers combining `PermanentDelegate` with `ConfidentialTransferMint` must enforce defense-in-depth controls:

- **Manual Account Approval (`auto_approve_new_accounts = false`):** Gate entry into the confidential system behind issuer-signed `ApproveAccount`. High-risk or unvetted accounts can hold public tokens (fully seizable by `PermanentDelegate`) while being denied approval to shield balances into `ConfidentialTransferAccount`.
- **`FreezeAccount` (`freeze_authority`):** As proven in our test suite, calling `freeze_account` on a sanctioned token account immediately blocks `Deposit`, `ApplyPendingBalance`, `Transfer`, and `Withdraw`. While freezing does not recover the confidential balance to the issuer, it **permanently traps** the sanctioned funds on-chain so the user can neither transfer nor withdraw them.
- **Default-Frozen Onboarding (`DefaultAccountState::Frozen`) + KYC Thaw:** Ensures no new account can receive, shield, or move funds prior to off-chain KYC/sanctions screening.
- **Account-Level Controls & Operational Policy:** Use `DisableConfidentialCredits` (owner-controlled) or issuer-side approval revocation / tiered account limits (keeping confidentially-approved accounts strictly KYC-verified and monitored via the auditor key, while freezing immediately upon sanctions alerts before deposits or withdrawals can execute).

---

## Setup & Running Tests

### Prerequisites

- Rust toolchain (`rustup`, stable >= 1.89)
- Solana / Agave CLI (`cargo-build-sbf`)
- Anchor CLI (workspace uses `anchor-lang = "1.2.0"`, `anchor-spl = "1.2.0"`, and `litesvm = "0.16.0"`)

### Build On-Chain Programs

Build both SBF binaries into `target/deploy/`:

```bash
cargo build-sbf --manifest-path programs/t22/Cargo.toml --sbf-out-dir target/deploy
cargo build-sbf --manifest-path programs/delegated_cpi/Cargo.toml --sbf-out-dir target/deploy
```

### Run All Unit & Integration Tests

```bash
cargo test --workspace
```

Or via Anchor:

```bash
anchor test
```

### Test Coverage Map

| Test Suite | Tests | Coverage |
|---|---|---|
| `programs/t22/tests/remittance_and_confidential.rs` | 5 | Tasks 1–2 (4-extension mint, exact sizing, init ordering), Task 3 (`transfer_checked_with_fee`, dynamic epoch fee transitions, fee cap, harvest/withdraw), Task 4 (individual KYC thaw without mutating mint `DefaultAccountState`), Tasks 5–6 (7-extension confidential+seizable mint, permissionless ATA, manual approval, full deposit/apply/transfer/apply/withdraw lifecycle, auditor decryption), Security Finding (`PermanentDelegate` seizure before/after deposit + `FreezeAccount` mitigation). |
| `programs/delegated_cpi/tests/delegated_cpi_guard.rs` | 1 | Extension Challenge: top-level `Approve` to program PDA, enabling `CpiGuard`, proving delegated `transfer_checked_with_fee` CPI executes unmodified (including dynamic epoch fee changes) while direct owner-signed CPI is blocked (`CpiGuardTransferBlocked`). |
| `programs/t22/tests/test_initialize.rs` | 8 | Baseline declarative vs. manual mint sizing, TLV ordering, extension allowlist & forged-owner security checks. |
| `programs/t22/tests/authority.rs` | 5 | Baseline `CpiGuard` approve/disable behaviors and `PermanentDelegate` seizure without consent. |
| `programs/t22/tests/confidential.rs` | 7 | Baseline confidential configure, 3-proof lifecycle, tampered proof rejection, confidential transfer fees, and harvest controls. |

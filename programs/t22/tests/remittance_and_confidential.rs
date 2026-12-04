//! End-to-end integration tests for the Token-2022 Remittance & Confidential
//! Transfer assignment (Tasks 1–6 + Security & Compliance Finding).
//!
//! Every mint and token account read uses `StateWithExtensions::<MintState>::unpack`
//! and `StateWithExtensions::<TokenAccountState>::unpack` exclusively.

use anchor_lang::{
    prelude::Pubkey,
    solana_program::{instruction::Instruction, system_program},
    InstructionData, ToAccountMetas,
};
use ataif::{
    address::get_associated_token_address_with_program_id,
    instruction::create_associated_token_account,
};
use litesvm::LiteSVM;
use proofext::instruction::ProofLocation;
use proofgen::{
    transfer_with_fee::transfer_with_fee_split_proof_data, withdraw::withdraw_proof_data,
};
use solana_clock::Clock;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::num::NonZeroI8;
use t22::{accounts, instruction, ID};
use t22new::{
    extension::{
        confidential_transfer::{
            instruction as ct_ix, ConfidentialTransferAccount, ConfidentialTransferMint,
        },
        confidential_transfer_fee::{ConfidentialTransferFeeAmount, ConfidentialTransferFeeConfig},
        default_account_state::{
            instruction::initialize_default_account_state, DefaultAccountState,
        },
        metadata_pointer::MetadataPointer,
        mint_close_authority::MintCloseAuthority,
        permanent_delegate::PermanentDelegate,
        transfer_fee::{
            instruction::{
                harvest_withheld_tokens_to_mint, set_transfer_fee, transfer_checked_with_fee,
                withdraw_withheld_tokens_from_mint,
            },
            TransferFeeAmount, TransferFeeConfig,
        },
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    instruction::{initialize_mint2, mint_to, reallocate},
    state::{Account as TokenAccountState, AccountState, Mint as MintState},
};
use zk::{
    encryption::{
        auth_encryption::{AeCiphertext, AeKey},
        derivation::derive_confidential_keys,
        elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
    },
    zk_elgamal_proof_program::pubkey_validity::build_pubkey_validity_proof_data,
};
use zkif::{
    instruction::{close_context_state, ContextStateInfo, ProofInstruction},
    proof_data::ZkProofData,
    state::ProofContextState,
};

const TOKEN_2022_PROGRAM_ID: Pubkey = anchor_spl::token_interface::spl_token_2022::ID;
const ZK_PROGRAM_ID: Pubkey = zkif::ID;
const DECIMALS: u8 = 6;
const FEE_BASIS_POINTS: u16 = 250; // 2.5%
const MAXIMUM_FEE: u64 = 5_000;

fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/t22.so");
    assert!(
        path.exists(),
        "program binary not found at {}. Run cargo build-sbf first.",
        path.display()
    );
    svm.add_program_from_file(ID, path).unwrap();
    (svm, payer)
}

fn send(svm: &mut LiteSVM, payer: &Keypair, ixs: &[Instruction], extra: &[&Keypair]) {
    svm.expire_blockhash();
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let bh = svm.latest_blockhash();
    let mut tx = Transaction::new_unsigned(Message::new(ixs, Some(&payer.pubkey())));
    tx.try_sign(&signers, bh).unwrap();
    if let Err(e) = svm.send_transaction(tx) {
        panic!("transaction failed: {:?}\nlogs:\n{:#?}", e.err, e.meta.logs);
    }
}

fn send_expecting_failure(
    svm: &mut LiteSVM,
    payer: &Keypair,
    ixs: &[Instruction],
    extra: &[&Keypair],
) -> String {
    svm.expire_blockhash();
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let bh = svm.latest_blockhash();
    let mut tx = Transaction::new_unsigned(Message::new(ixs, Some(&payer.pubkey())));
    tx.try_sign(&signers, bh).unwrap();
    match svm.send_transaction(tx) {
        Ok(_) => panic!("expected transaction to fail, but it succeeded"),
        Err(e) => format!("{:?}\n{}", e.err, e.meta.logs.join("\n")),
    }
}

/// Unpack a mint exclusively via `StateWithExtensions::<MintState>::unpack`.
fn unpack_mint_info(
    svm: &LiteSVM,
    mint: &Pubkey,
) -> (MintState, Vec<ExtensionType>, usize, Vec<u8>) {
    let acct = svm.get_account(mint).expect("mint account exists");
    let state = StateWithExtensions::<MintState>::unpack(&acct.data).unwrap();
    let extensions = state.get_extension_types().unwrap();
    (state.base, extensions, acct.data.len(), acct.data)
}

/// Unpack a token account exclusively via `StateWithExtensions::<TokenAccountState>::unpack`.
fn unpack_token_account(
    svm: &LiteSVM,
    account: &Pubkey,
) -> (TokenAccountState, Vec<ExtensionType>, Vec<u8>) {
    let acct = svm.get_account(account).expect("token account exists");
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    let extensions = state.get_extension_types().unwrap();
    (state.base, extensions, acct.data)
}

/// Permissionless ATA creation by any funder (not necessarily the wallet owner).
fn create_ata_permissionless(
    svm: &mut LiteSVM,
    funder: &Keypair,
    wallet_owner: &Pubkey,
    mint: &Pubkey,
) -> Pubkey {
    let ata = get_associated_token_address_with_program_id(
        wallet_owner,
        mint,
        &TOKEN_2022_PROGRAM_ID,
    );
    let ix = create_associated_token_account(
        &funder.pubkey(),
        wallet_owner,
        mint,
        &TOKEN_2022_PROGRAM_ID,
    );
    send(svm, funder, &[ix], &[]);
    ata
}

fn kyc_unfreeze_ix(token_account: &Pubkey, mint: &Pubkey, freeze_authority: &Pubkey) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: accounts::KycUnfreezeAccount {
            token_account: *token_account,
            mint: *mint,
            freeze_authority: *freeze_authority,
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::KycUnfreezeAccount {}.data(),
    }
}

fn remittance_transfer_ix(
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
    amount: u64,
) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: accounts::RemittanceTransferWithFee {
            source: *source,
            mint: *mint,
            destination: *destination,
            authority: *authority,
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::RemittanceTransferWithFee { amount }.data(),
    }
}

fn approve_confidential_ix(
    token_account: &Pubkey,
    mint: &Pubkey,
    confidential_authority: &Pubkey,
) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: accounts::ApproveConfidentialAccount {
            token_account: *token_account,
            mint: *mint,
            confidential_authority: *confidential_authority,
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::ApproveConfidentialAccount {}.data(),
    }
}

fn read_ct(svm: &LiteSVM, account: &Pubkey) -> ConfidentialTransferAccount {
    let acct = svm.get_account(account).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    *state
        .get_extension::<ConfidentialTransferAccount>()
        .unwrap()
}

fn available_balance(ct: &ConfidentialTransferAccount, elgamal: &ElGamalKeypair) -> u64 {
    let ciphertext: ElGamalCiphertext = ct.available_balance.try_into().unwrap();
    elgamal.secret().decrypt_u32(&ciphertext).unwrap()
}

fn pending_balance(ct: &ConfidentialTransferAccount, elgamal: &ElGamalKeypair) -> u64 {
    let lo: ElGamalCiphertext = ct.pending_balance_lo.try_into().unwrap();
    let hi: ElGamalCiphertext = ct.pending_balance_hi.try_into().unwrap();
    let lo = elgamal.secret().decrypt_u32(&lo).unwrap();
    let hi = elgamal.secret().decrypt_u32(&hi).unwrap();
    lo + (hi << 16)
}

fn withheld_confidential_fee(
    svm: &LiteSVM,
    account: &Pubkey,
    fee_authority: &ElGamalKeypair,
) -> u64 {
    let acct = svm.get_account(account).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    let ext = state
        .get_extension::<ConfidentialTransferFeeAmount>()
        .unwrap();
    let ciphertext: ElGamalCiphertext = ext.withheld_amount.try_into().unwrap();
    fee_authority.secret().decrypt_u32(&ciphertext).unwrap()
}

fn apply_pending(
    svm: &mut LiteSVM,
    payer: &Keypair,
    account: &Pubkey,
    elgamal: &ElGamalKeypair,
    aes: &AeKey,
    owner: &Keypair,
) {
    let ct = read_ct(svm, account);
    let counter: u64 = ct.pending_balance_credit_counter.into();
    let new_available = available_balance(&ct, elgamal) + pending_balance(&ct, elgamal);
    let ciphertext: [u8; 36] = aes.encrypt(new_available).to_bytes();

    let ix = Instruction {
        program_id: ID,
        accounts: accounts::ApplyPendingBalance {
            token_account: *account,
            authority: owner.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::ApplyPendingBalance {
            expected_pending_balance_credit_counter: counter,
            new_decryptable_available_balance: ciphertext,
        }
        .data(),
    };
    send(svm, payer, &[ix], &[owner]);
}

fn stage_proof<T, U>(
    svm: &mut LiteSVM,
    payer: &Keypair,
    instruction_kind: ProofInstruction,
    proof: &T,
) -> Pubkey
where
    T: bytemuck::Pod + ZkProofData<U>,
    U: bytemuck::Pod,
{
    let context_len = std::mem::size_of::<ProofContextState<U>>();
    let context = Keypair::new();
    let lamports = svm.minimum_balance_for_rent_exemption(context_len);
    send(
        svm,
        payer,
        &[solana_system_interface::instruction::create_account(
            &payer.pubkey(),
            &context.pubkey(),
            lamports,
            context_len as u64,
            &ZK_PROGRAM_ID,
        )],
        &[&context],
    );
    let ix = instruction_kind.encode_verify_proof(
        Some(ContextStateInfo {
            context_state_account: &context.pubkey(),
            context_state_authority: &payer.pubkey(),
        }),
        proof,
    );
    send(
        svm,
        payer,
        &[ComputeBudgetInstruction::set_compute_unit_limit(400_000), ix],
        &[],
    );
    context.pubkey()
}

fn close_contexts(svm: &mut LiteSVM, payer: &Keypair, contexts: &[Pubkey]) {
    let ixs: Vec<Instruction> = contexts
        .iter()
        .map(|c| {
            close_context_state(
                ContextStateInfo {
                    context_state_account: c,
                    context_state_authority: &payer.pubkey(),
                },
                &payer.pubkey(),
            )
        })
        .collect();
    send(svm, payer, &ixs, &[]);
    for c in contexts {
        assert!(svm
            .get_account(c)
            .map(|a| a.data.is_empty())
            .unwrap_or(true));
    }
}

// =============================================================================
// Tasks 1–2: Standard Remittance Mint Creation, Exact Size & Extension Ordering
// =============================================================================

#[test]
fn task1_2_remittance_mint_stacks_four_extensions_with_exact_size_and_ordering() {
    let (mut svm, payer) = setup();
    let mint = Keypair::new();
    let freeze_authority = Keypair::new();
    let close_authority = Keypair::new();
    let fee_config_authority = Keypair::new();
    let withdraw_withheld_authority = Keypair::new();

    let ix = Instruction {
        program_id: ID,
        accounts: accounts::CreateRemittanceMint {
            payer: payer.pubkey(),
            mint: mint.pubkey(),
            freeze_authority: freeze_authority.pubkey(),
            close_authority: close_authority.pubkey(),
            fee_config_authority: fee_config_authority.pubkey(),
            withdraw_withheld_authority: withdraw_withheld_authority.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: instruction::CreateRemittanceMint {
            decimals: DECIMALS,
            basis_points: FEE_BASIS_POINTS,
            maximum_fee: MAXIMUM_FEE,
        }
        .data(),
    };
    send(&mut svm, &payer, &[ix], &[&mint]);

    // Verify exact byte size computed via ExtensionType::try_calculate_account_len::<Mint>.
    let expected_len = ExtensionType::try_calculate_account_len::<MintState>(&[
        ExtensionType::TransferFeeConfig,
        ExtensionType::MetadataPointer,
        ExtensionType::DefaultAccountState,
        ExtensionType::MintCloseAuthority,
    ])
    .unwrap();

    let (base, extensions, actual_len, raw_data) = unpack_mint_info(&svm, &mint.pubkey());
    assert_eq!(actual_len, expected_len);
    assert_eq!(base.decimals, DECIMALS);
    assert_eq!(Option::<Pubkey>::from(base.mint_authority), Some(payer.pubkey()));
    assert_eq!(
        Option::<Pubkey>::from(base.freeze_authority),
        Some(freeze_authority.pubkey())
    );

    assert_eq!(
        extensions,
        vec![
            ExtensionType::TransferFeeConfig,
            ExtensionType::MetadataPointer,
            ExtensionType::DefaultAccountState,
            ExtensionType::MintCloseAuthority,
        ]
    );

    // Unpack every extension exclusively via StateWithExtensions::<MintState>::unpack.
    let state = StateWithExtensions::<MintState>::unpack(&raw_data).unwrap();

    let fee_cfg = state.get_extension::<TransferFeeConfig>().unwrap();
    assert_eq!(
        Option::<Pubkey>::from(fee_cfg.transfer_fee_config_authority),
        Some(fee_config_authority.pubkey())
    );
    assert_eq!(
        Option::<Pubkey>::from(fee_cfg.withdraw_withheld_authority),
        Some(withdraw_withheld_authority.pubkey())
    );
    assert_eq!(
        u16::from(fee_cfg.older_transfer_fee.transfer_fee_basis_points),
        FEE_BASIS_POINTS
    );
    assert_eq!(u64::from(fee_cfg.older_transfer_fee.maximum_fee), MAXIMUM_FEE);

    // MetadataPointer points at the mint itself.
    let meta_ptr = state.get_extension::<MetadataPointer>().unwrap();
    assert_eq!(
        Option::<Pubkey>::from(meta_ptr.metadata_address),
        Some(mint.pubkey())
    );

    // DefaultAccountState is Frozen.
    let default_state = state.get_extension::<DefaultAccountState>().unwrap();
    assert_eq!(
        AccountState::try_from(default_state.state).unwrap(),
        AccountState::Frozen
    );

    // MintCloseAuthority matches close_authority.
    let close_ext = state.get_extension::<MintCloseAuthority>().unwrap();
    assert_eq!(
        Option::<Pubkey>::from(close_ext.close_authority),
        Some(close_authority.pubkey())
    );

    // Negative check: initializing a mint extension AFTER initialize_mint2 is rejected.
    let bad_mint = Keypair::new();
    let bad_space = ExtensionType::try_calculate_account_len::<MintState>(&[
        ExtensionType::DefaultAccountState,
    ])
    .unwrap();
    let bad_lamports = svm.minimum_balance_for_rent_exemption(bad_space);
    let wrong_order_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[
            solana_system_interface::instruction::create_account(
                &payer.pubkey(),
                &bad_mint.pubkey(),
                bad_lamports,
                bad_space as u64,
                &TOKEN_2022_PROGRAM_ID,
            ),
            // Wrong order: initialize_mint2 BEFORE extension init!
            initialize_mint2(
                &TOKEN_2022_PROGRAM_ID,
                &bad_mint.pubkey(),
                &payer.pubkey(),
                Some(&freeze_authority.pubkey()),
                DECIMALS,
            )
            .unwrap(),
            initialize_default_account_state(
                &TOKEN_2022_PROGRAM_ID,
                &bad_mint.pubkey(),
                &AccountState::Frozen,
            )
            .unwrap(),
        ],
        &[&bad_mint],
    );
    assert!(
        wrong_order_logs.contains("InvalidAccountData")
            || wrong_order_logs.contains("InvalidState")
            || wrong_order_logs.contains("Custom"),
        "expected wrong-order extension init to fail, got:\n{wrong_order_logs}"
    );
}

// =============================================================================
// Task 3: Transfers Exclusively via transfer_checked_with_fee + Dynamic Epoch Fee
// =============================================================================

#[test]
fn task3_remittance_transfers_use_transfer_checked_with_fee_and_dynamic_epoch_fee() {
    let (mut svm, payer) = setup();
    let mint = Keypair::new();
    let freeze_authority = Keypair::new();
    let fee_config_authority = Keypair::new();
    let withdraw_withheld_authority = Keypair::new();

    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::CreateRemittanceMint {
                payer: payer.pubkey(),
                mint: mint.pubkey(),
                freeze_authority: freeze_authority.pubkey(),
                close_authority: payer.pubkey(),
                fee_config_authority: fee_config_authority.pubkey(),
                withdraw_withheld_authority: withdraw_withheld_authority.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: instruction::CreateRemittanceMint {
                decimals: DECIMALS,
                basis_points: FEE_BASIS_POINTS, // 250 bps (2.5%)
                maximum_fee: MAXIMUM_FEE,       // 5_000 cap
            }
            .data(),
        }],
        &[&mint],
    );

    let alice = Keypair::new();
    let bob = Keypair::new();
    let treasury = Keypair::new();

    // Create ATAs and KYC-unfreeze them.
    let alice_ata = create_ata_permissionless(&mut svm, &payer, &alice.pubkey(), &mint.pubkey());
    let bob_ata = create_ata_permissionless(&mut svm, &payer, &bob.pubkey(), &mint.pubkey());
    let treasury_ata =
        create_ata_permissionless(&mut svm, &payer, &treasury.pubkey(), &mint.pubkey());

    for ata in [&alice_ata, &bob_ata, &treasury_ata] {
        send(
            &mut svm,
            &payer,
            &[kyc_unfreeze_ix(ata, &mint.pubkey(), &freeze_authority.pubkey())],
            &[&freeze_authority],
        );
    }

    // Mint 1_000_000 to Alice.
    send(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &alice_ata,
            &payer.pubkey(),
            &[],
            1_000_000,
        )
        .unwrap()],
        &[],
    );

    // Transfer 1: 10_000 at epoch 0 -> expected dynamic fee = 250.
    let amount_1 = 10_000u64;
    let clock_0 = svm.get_sysvar::<Clock>();
    let (_, _, _, mint_raw) = unpack_mint_info(&svm, &mint.pubkey());
    let fee_cfg = StateWithExtensions::<MintState>::unpack(&mint_raw)
        .unwrap()
        .get_extension::<TransferFeeConfig>()
        .unwrap()
        .clone();
    let expected_fee_1 = fee_cfg.calculate_epoch_fee(clock_0.epoch, amount_1).unwrap();
    assert_eq!(expected_fee_1, 250);

    send(
        &mut svm,
        &payer,
        &[remittance_transfer_ix(
            &alice_ata,
            &mint.pubkey(),
            &bob_ata,
            &alice.pubkey(),
            amount_1,
        )],
        &[&alice],
    );

    let (alice_base, _, _) = unpack_token_account(&svm, &alice_ata);
    let (bob_base, _, bob_raw) = unpack_token_account(&svm, &bob_ata);
    let bob_withheld_1: u64 = StateWithExtensions::<TokenAccountState>::unpack(&bob_raw)
        .unwrap()
        .get_extension::<TransferFeeAmount>()
        .unwrap()
        .withheld_amount
        .into();
    assert_eq!(alice_base.amount, 990_000);
    assert_eq!(bob_base.amount, amount_1 - expected_fee_1);
    assert_eq!(bob_withheld_1, 250);

    // Transfer 2: 500_000 -> 2.5% = 12_500, capped at MAXIMUM_FEE (5_000).
    let amount_2 = 500_000u64;
    let expected_fee_2 = fee_cfg.calculate_epoch_fee(clock_0.epoch, amount_2).unwrap();
    assert_eq!(expected_fee_2, MAXIMUM_FEE);

    send(
        &mut svm,
        &payer,
        &[remittance_transfer_ix(
            &alice_ata,
            &mint.pubkey(),
            &bob_ata,
            &alice.pubkey(),
            amount_2,
        )],
        &[&alice],
    );

    let (bob_base, _, bob_raw) = unpack_token_account(&svm, &bob_ata);
    let bob_withheld_2: u64 = StateWithExtensions::<TokenAccountState>::unpack(&bob_raw)
        .unwrap()
        .get_extension::<TransferFeeAmount>()
        .unwrap()
        .withheld_amount
        .into();
    assert_eq!(
        bob_base.amount,
        (amount_1 - expected_fee_1) + (amount_2 - expected_fee_2)
    );
    assert_eq!(bob_withheld_2, 250 + MAXIMUM_FEE);

    // Schedule a fee rate change: 500 bps (5%), max 10_000. Takes effect at epoch + 2.
    send(
        &mut svm,
        &payer,
        &[set_transfer_fee(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &fee_config_authority.pubkey(),
            &[],
            500,
            10_000,
        )
        .unwrap()],
        &[&fee_config_authority],
    );

    // At epoch + 1, the older fee (250 bps) is still active.
    let mut clock_1 = svm.get_sysvar::<Clock>();
    clock_1.epoch += 1;
    svm.set_sysvar(&clock_1);

    let (_, _, _, mint_raw) = unpack_mint_info(&svm, &mint.pubkey());
    let fee_cfg_updated = *StateWithExtensions::<MintState>::unpack(&mint_raw)
        .unwrap()
        .get_extension::<TransferFeeConfig>()
        .unwrap();
    assert_eq!(
        fee_cfg_updated.calculate_epoch_fee(clock_1.epoch, 10_000).unwrap(),
        250
    );

    // Advance to epoch + 2: newer fee (500 bps = 500 on 10_000) is now active!
    let mut clock_2 = svm.get_sysvar::<Clock>();
    clock_2.epoch += 1;
    svm.set_sysvar(&clock_2);
    assert_eq!(
        fee_cfg_updated.calculate_epoch_fee(clock_2.epoch, 10_000).unwrap(),
        500
    );

    // A stale/cached fee (250) passed directly to transfer_checked_with_fee MUST FAIL.
    let stale_fee_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[transfer_checked_with_fee(
            &TOKEN_2022_PROGRAM_ID,
            &alice_ata,
            &mint.pubkey(),
            &bob_ata,
            &alice.pubkey(),
            &[],
            10_000,
            DECIMALS,
            250, // stale cached rate!
        )
        .unwrap()],
        &[&alice],
    );
    assert!(
        stale_fee_logs.contains("FeeMismatch")
            || stale_fee_logs.contains("Calculated fee does not match expected fee")
            || stale_fee_logs.contains("Custom(32)"),
        "expected FeeMismatch for cached rate, got:\n{stale_fee_logs}"
    );

    // Our program computes fee dynamically via calculate_epoch_fee(clock.epoch, amount) -> SUCCEEDS!
    send(
        &mut svm,
        &payer,
        &[remittance_transfer_ix(
            &alice_ata,
            &mint.pubkey(),
            &bob_ata,
            &alice.pubkey(),
            10_000,
        )],
        &[&alice],
    );

    let (_, _, bob_raw) = unpack_token_account(&svm, &bob_ata);
    let total_withheld: u64 = StateWithExtensions::<TokenAccountState>::unpack(&bob_raw)
        .unwrap()
        .get_extension::<TransferFeeAmount>()
        .unwrap()
        .withheld_amount
        .into();
    assert_eq!(total_withheld, 250 + 5_000 + 500);

    // Harvest withheld fees from Bob's ATA to the mint and withdraw to treasury.
    send(
        &mut svm,
        &payer,
        &[
            harvest_withheld_tokens_to_mint(&TOKEN_2022_PROGRAM_ID, &mint.pubkey(), &[&bob_ata])
                .unwrap(),
            withdraw_withheld_tokens_from_mint(
                &TOKEN_2022_PROGRAM_ID,
                &mint.pubkey(),
                &treasury_ata,
                &withdraw_withheld_authority.pubkey(),
                &[],
            )
            .unwrap(),
        ],
        &[&withdraw_withheld_authority],
    );

    let (treasury_base, _, _) = unpack_token_account(&svm, &treasury_ata);
    assert_eq!(treasury_base.amount, 5_750);
}

// =============================================================================
// Task 4: Individual KYC Unfreeze Without Altering Mint DefaultAccountState
// =============================================================================

#[test]
fn task4_individual_kyc_unfreeze_thaws_user_without_altering_mint_default_state() {
    let (mut svm, payer) = setup();
    let mint = Keypair::new();
    let freeze_authority = Keypair::new();
    let random_funder = Keypair::new();
    svm.airdrop(&random_funder.pubkey(), 10_000_000_000).unwrap();

    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::CreateRemittanceMint {
                payer: payer.pubkey(),
                mint: mint.pubkey(),
                freeze_authority: freeze_authority.pubkey(),
                close_authority: payer.pubkey(),
                fee_config_authority: payer.pubkey(),
                withdraw_withheld_authority: payer.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: instruction::CreateRemittanceMint {
                decimals: DECIMALS,
                basis_points: FEE_BASIS_POINTS,
                maximum_fee: MAXIMUM_FEE,
            }
            .data(),
        }],
        &[&mint],
    );

    let alice = Keypair::new();
    let charlie = Keypair::new();

    // Anyone (random_funder) can permissionlessly create ATAs for Alice and Charlie.
    let alice_ata =
        create_ata_permissionless(&mut svm, &random_funder, &alice.pubkey(), &mint.pubkey());
    let charlie_ata =
        create_ata_permissionless(&mut svm, &random_funder, &charlie.pubkey(), &mint.pubkey());

    // Both start Frozen via DefaultAccountState::Frozen.
    let (alice_base, _, _) = unpack_token_account(&svm, &alice_ata);
    let (charlie_base, _, _) = unpack_token_account(&svm, &charlie_ata);
    assert_eq!(alice_base.state, AccountState::Frozen);
    assert_eq!(charlie_base.state, AccountState::Frozen);

    // Frozen account cannot receive minted tokens.
    let frozen_mint_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &alice_ata,
            &payer.pubkey(),
            &[],
            1_000,
        )
        .unwrap()],
        &[],
    );
    assert!(
        frozen_mint_logs.contains("AccountFrozen") || frozen_mint_logs.contains("Account is frozen"),
        "expected frozen account error, got:\n{frozen_mint_logs}"
    );

    // Non-freeze-authority cannot thaw Alice's account.
    let imposter = Keypair::new();
    let bad_thaw_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[kyc_unfreeze_ix(&alice_ata, &mint.pubkey(), &imposter.pubkey())],
        &[&imposter],
    );
    assert!(
        bad_thaw_logs.contains("InvalidFreezeAuthority"),
        "expected InvalidFreezeAuthority, got:\n{bad_thaw_logs}"
    );

    // KYC unfreeze Alice ONLY using thaw_account signed by freeze_authority.
    send(
        &mut svm,
        &payer,
        &[kyc_unfreeze_ix(
            &alice_ata,
            &mint.pubkey(),
            &freeze_authority.pubkey(),
        )],
        &[&freeze_authority],
    );

    // Alice is now Initialized and can receive tokens; Charlie remains Frozen.
    let (alice_base, _, _) = unpack_token_account(&svm, &alice_ata);
    let (charlie_base, _, _) = unpack_token_account(&svm, &charlie_ata);
    assert_eq!(alice_base.state, AccountState::Initialized);
    assert_eq!(charlie_base.state, AccountState::Frozen);

    send(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &alice_ata,
            &payer.pubkey(),
            &[],
            50_000,
        )
        .unwrap()],
        &[],
    );
    let (alice_base, _, _) = unpack_token_account(&svm, &alice_ata);
    assert_eq!(alice_base.amount, 50_000);

    // Mint-level DefaultAccountState MUST remain Frozen!
    let (_, _, _, mint_raw) = unpack_mint_info(&svm, &mint.pubkey());
    let mint_default_state = StateWithExtensions::<MintState>::unpack(&mint_raw)
        .unwrap()
        .get_extension::<DefaultAccountState>()
        .unwrap()
        .state;
    assert_eq!(
        AccountState::try_from(mint_default_state).unwrap(),
        AccountState::Frozen
    );

    // A brand new account created AFTER Alice's thaw MUST still start Frozen.
    let dave = Keypair::new();
    let dave_ata =
        create_ata_permissionless(&mut svm, &random_funder, &dave.pubkey(), &mint.pubkey());
    let (dave_base, _, _) = unpack_token_account(&svm, &dave_ata);
    assert_eq!(dave_base.state, AccountState::Frozen);
}

// =============================================================================
// Tasks 5–6: Confidential + Seizure Mint Re-Issue & Full Confidential Lifecycle
// =============================================================================

#[test]
fn task5_6_confidential_seizable_mint_full_lifecycle_end_to_end() {
    let (mut svm, payer) = setup();
    let mint = Keypair::new();
    let freeze_authority = Keypair::new();
    let close_authority = Keypair::new();
    let permanent_delegate = Keypair::new();
    let confidential_authority = Keypair::new();
    let fee_authority_signer = Keypair::new();
    let auditor_signer = Keypair::new();

    let (fee_authority_elgamal, _) = derive_confidential_keys(&fee_authority_signer, b"").unwrap();
    let fee_authority_elgamal_pk: [u8; 32] = fee_authority_elgamal.pubkey().into();
    let (auditor_elgamal, _) = derive_confidential_keys(&auditor_signer, b"").unwrap();
    let auditor_elgamal_pk: [u8; 32] = auditor_elgamal.pubkey().into();

    // Re-issue mint with 4 remittance extensions + PermanentDelegate +
    // ConfidentialTransferMint (auto_approve_new_accounts = false) + ConfidentialTransferFeeConfig.
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::CreateConfidentialSeizableMint {
                payer: payer.pubkey(),
                mint: mint.pubkey(),
                freeze_authority: freeze_authority.pubkey(),
                close_authority: close_authority.pubkey(),
                permanent_delegate: permanent_delegate.pubkey(),
                confidential_authority: confidential_authority.pubkey(),
                fee_config_authority: payer.pubkey(),
                withdraw_withheld_authority: fee_authority_signer.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: instruction::CreateConfidentialSeizableMint {
                decimals: DECIMALS,
                basis_points: FEE_BASIS_POINTS,
                maximum_fee: MAXIMUM_FEE,
                withdraw_withheld_authority_elgamal_pubkey: fee_authority_elgamal_pk,
                auditor_elgamal_pubkey: Some(auditor_elgamal_pk),
            }
            .data(),
        }],
        &[&mint],
    );

    // Verify exact byte size and every extension via StateWithExtensions::<MintState>::unpack.
    let expected_len = ExtensionType::try_calculate_account_len::<MintState>(&[
        ExtensionType::TransferFeeConfig,
        ExtensionType::MetadataPointer,
        ExtensionType::DefaultAccountState,
        ExtensionType::MintCloseAuthority,
        ExtensionType::PermanentDelegate,
        ExtensionType::ConfidentialTransferMint,
        ExtensionType::ConfidentialTransferFeeConfig,
    ])
    .unwrap();
    let (_, extensions, actual_len, mint_raw) = unpack_mint_info(&svm, &mint.pubkey());
    assert_eq!(actual_len, expected_len);
    assert!(extensions.contains(&ExtensionType::TransferFeeConfig));
    assert!(extensions.contains(&ExtensionType::MetadataPointer));
    assert!(extensions.contains(&ExtensionType::DefaultAccountState));
    assert!(extensions.contains(&ExtensionType::MintCloseAuthority));
    assert!(extensions.contains(&ExtensionType::PermanentDelegate));
    assert!(extensions.contains(&ExtensionType::ConfidentialTransferMint));
    assert!(extensions.contains(&ExtensionType::ConfidentialTransferFeeConfig));

    let mint_state = StateWithExtensions::<MintState>::unpack(&mint_raw).unwrap();
    let perm_ext = mint_state.get_extension::<PermanentDelegate>().unwrap();
    assert_eq!(
        Option::<Pubkey>::from(perm_ext.delegate),
        Some(permanent_delegate.pubkey())
    );
    let ct_mint = mint_state
        .get_extension::<ConfidentialTransferMint>()
        .unwrap();
    assert!(
        !bool::from(ct_mint.auto_approve_new_accounts),
        "approve_policy must be manual (auto_approve_new_accounts = false)"
    );
    assert_eq!(
        Option::<Pubkey>::from(ct_mint.authority),
        Some(confidential_authority.pubkey())
    );
    let ct_fee_cfg = mint_state
        .get_extension::<ConfidentialTransferFeeConfig>()
        .unwrap();
    assert_eq!(
        ct_fee_cfg.withdraw_withheld_authority_elgamal_pubkey.0,
        fee_authority_elgamal_pk
    );

    // -------------------------------------------------------------------------
    // Step (a): Permissionless ATA creation by anyone + freeze_authority thaw
    // -------------------------------------------------------------------------
    let anyone = Keypair::new();
    svm.airdrop(&anyone.pubkey(), 10_000_000_000).unwrap();
    let alice = Keypair::new();
    let bob = Keypair::new();
    svm.airdrop(&alice.pubkey(), 10_000_000_000).unwrap();
    svm.airdrop(&bob.pubkey(), 10_000_000_000).unwrap();

    let alice_ata = create_ata_permissionless(&mut svm, &anyone, &alice.pubkey(), &mint.pubkey());
    let bob_ata = create_ata_permissionless(&mut svm, &anyone, &bob.pubkey(), &mint.pubkey());

    assert_eq!(unpack_token_account(&svm, &alice_ata).0.state, AccountState::Frozen);
    assert_eq!(unpack_token_account(&svm, &bob_ata).0.state, AccountState::Frozen);

    for ata in [&alice_ata, &bob_ata] {
        send(
            &mut svm,
            &payer,
            &[kyc_unfreeze_ix(ata, &mint.pubkey(), &freeze_authority.pubkey())],
            &[&freeze_authority],
        );
    }
    assert_eq!(unpack_token_account(&svm, &alice_ata).0.state, AccountState::Initialized);
    assert_eq!(unpack_token_account(&svm, &bob_ata).0.state, AccountState::Initialized);

    // -------------------------------------------------------------------------
    // Step (b): Owner-only ConfigureAccount (reallocate + ElGamal + AeKey +
    //           PubkeyValidityProofData) followed by issuer ApproveAccount
    // -------------------------------------------------------------------------
    let (alice_elgamal, alice_aes) = derive_confidential_keys(&alice, b"").unwrap();
    let (bob_elgamal, bob_aes) = derive_confidential_keys(&bob, b"").unwrap();

    // Non-owner cannot reallocate/configure Alice's ATA.
    let bad_proof = build_pubkey_validity_proof_data(&bob_elgamal).unwrap();
    let mut bad_cfg_ixs = vec![reallocate(
        &TOKEN_2022_PROGRAM_ID,
        &alice_ata,
        &bob.pubkey(),
        &bob.pubkey(),
        &[],
        &[
            ExtensionType::ConfidentialTransferAccount,
            ExtensionType::ConfidentialTransferFeeAmount,
        ],
    )
    .unwrap()];
    bad_cfg_ixs.extend(
        ct_ix::configure_account(
            &TOKEN_2022_PROGRAM_ID,
            &alice_ata,
            &mint.pubkey(),
            &bob_aes.encrypt(0).into(),
            65_536,
            &bob.pubkey(),
            &[],
            ProofLocation::InstructionOffset(NonZeroI8::new(1).unwrap(), &bad_proof),
        )
        .unwrap(),
    );
    let non_owner_logs = send_expecting_failure(&mut svm, &payer, &bad_cfg_ixs, &[&bob]);
    assert!(
        non_owner_logs.contains("OwnerMismatch") || non_owner_logs.contains("owner does not match"),
        "expected OwnerMismatch for non-owner ConfigureAccount, got:\n{non_owner_logs}"
    );

    // Owner-only reallocate + ConfigureAccount for Alice and Bob.
    for (owner, ata, elgamal, aes) in [
        (&alice, &alice_ata, &alice_elgamal, &alice_aes),
        (&bob, &bob_ata, &bob_elgamal, &bob_aes),
    ] {
        let proof = build_pubkey_validity_proof_data(elgamal).unwrap();
        let mut ixs = vec![reallocate(
            &TOKEN_2022_PROGRAM_ID,
            ata,
            &payer.pubkey(),
            &owner.pubkey(),
            &[],
            &[
                ExtensionType::ConfidentialTransferAccount,
                ExtensionType::ConfidentialTransferFeeAmount,
            ],
        )
        .unwrap()];
        ixs.extend(
            ct_ix::configure_account(
                &TOKEN_2022_PROGRAM_ID,
                ata,
                &mint.pubkey(),
                &aes.encrypt(0).into(),
                65_536,
                &owner.pubkey(),
                &[],
                ProofLocation::InstructionOffset(NonZeroI8::new(1).unwrap(), &proof),
            )
            .unwrap(),
        );
        send(&mut svm, &payer, &ixs, &[owner]);
    }

    // Manual approval policy: accounts are configured but NOT yet approved!
    assert!(!bool::from(read_ct(&svm, &alice_ata).approved));
    assert!(!bool::from(read_ct(&svm, &bob_ata).approved));

    // Mint public tokens to Alice and prove Deposit fails BEFORE issuer ApproveAccount.
    send(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &alice_ata,
            &payer.pubkey(),
            &[],
            100_000,
        )
        .unwrap()],
        &[],
    );

    let unapproved_deposit_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::DepositConfidential {
                token_account: alice_ata,
                mint: mint.pubkey(),
                authority: alice.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: instruction::DepositConfidential {
                amount: 80_000,
                decimals: DECIMALS,
            }
            .data(),
        }],
        &[&alice],
    );
    assert!(
        unapproved_deposit_logs.contains("ConfidentialTransferAccountNotApproved")
            || unapproved_deposit_logs.contains("not approved"),
        "expected unapproved account error before ApproveAccount, got:\n{unapproved_deposit_logs}"
    );

    // Issuer approves both Alice and Bob via ApproveAccount.
    for ata in [&alice_ata, &bob_ata] {
        send(
            &mut svm,
            &payer,
            &[approve_confidential_ix(
                ata,
                &mint.pubkey(),
                &confidential_authority.pubkey(),
            )],
            &[&confidential_authority],
        );
    }
    assert!(bool::from(read_ct(&svm, &alice_ata).approved));
    assert!(bool::from(read_ct(&svm, &bob_ata).approved));

    // -------------------------------------------------------------------------
    // Step (c): DepositConfidentialTokens (public Account.amount -> pending_balance)
    // -------------------------------------------------------------------------
    let deposit_amount = 80_000u64;
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::DepositConfidential {
                token_account: alice_ata,
                mint: mint.pubkey(),
                authority: alice.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: instruction::DepositConfidential {
                amount: deposit_amount,
                decimals: DECIMALS,
            }
            .data(),
        }],
        &[&alice],
    );

    let (alice_base, _, _) = unpack_token_account(&svm, &alice_ata);
    let alice_ct = read_ct(&svm, &alice_ata);
    assert_eq!(alice_base.amount, 20_000);
    assert_eq!(pending_balance(&alice_ct, &alice_elgamal), deposit_amount);
    assert_eq!(available_balance(&alice_ct, &alice_elgamal), 0);

    // -------------------------------------------------------------------------
    // Step (d): ApplyPendingBalance (pending -> decryptable_available_balance)
    // -------------------------------------------------------------------------
    apply_pending(&mut svm, &payer, &alice_ata, &alice_elgamal, &alice_aes, &alice);

    let alice_ct = read_ct(&svm, &alice_ata);
    assert_eq!(pending_balance(&alice_ct, &alice_elgamal), 0);
    assert_eq!(available_balance(&alice_ct, &alice_elgamal), deposit_amount);
    let alice_decryptable: AeCiphertext = alice_ct.decryptable_available_balance.try_into().unwrap();
    assert_eq!(alice_aes.decrypt(&alice_decryptable), Some(deposit_amount));

    // -------------------------------------------------------------------------
    // Step (e): Confidential Transfer with valid equality, ciphertext validity,
    //           fee percentage-with-cap, fee ciphertext validity & range proofs
    // -------------------------------------------------------------------------
    let transfer_amount = 25_000u64;
    let alice_current_avail: ElGamalCiphertext = alice_ct.available_balance.try_into().unwrap();
    let bob_pubkey: ElGamalPubkey = read_ct(&svm, &bob_ata).elgamal_pubkey.try_into().unwrap();

    let proofs = transfer_with_fee_split_proof_data(
        &alice_current_avail,
        &alice_decryptable,
        transfer_amount,
        &alice_elgamal,
        &alice_aes,
        &bob_pubkey,
        Some(auditor_elgamal.pubkey()),
        fee_authority_elgamal.pubkey(),
        FEE_BASIS_POINTS,
        MAXIMUM_FEE,
    )
    .unwrap();

    let eq_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &proofs.equality_proof_data,
    );
    let val_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedGroupedCiphertext3HandlesValidity,
        &proofs
            .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
            .proof_data,
    );
    let pct_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyPercentageWithCap,
        &proofs.percentage_with_cap_proof_data,
    );
    let fee_val_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedGroupedCiphertext2HandlesValidity,
        &proofs.fee_ciphertext_validity_proof_data,
    );
    let range_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedRangeProofU256,
        &proofs.range_proof_data,
    );

    let new_alice_decryptable = alice_aes.encrypt(deposit_amount - transfer_amount);
    let transfer_ixs = ct_ix::transfer_with_fee(
        &TOKEN_2022_PROGRAM_ID,
        &alice_ata,
        &mint.pubkey(),
        &bob_ata,
        &new_alice_decryptable.into(),
        &proofs
            .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
            .ciphertext_lo,
        &proofs
            .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
            .ciphertext_hi,
        &alice.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&eq_ctx),
        ProofLocation::ContextStateAccount(&val_ctx),
        ProofLocation::ContextStateAccount(&pct_ctx),
        ProofLocation::ContextStateAccount(&fee_val_ctx),
        ProofLocation::ContextStateAccount(&range_ctx),
    )
    .unwrap();
    send(&mut svm, &payer, &transfer_ixs, &[&alice]);
    close_contexts(&mut svm, &payer, &[eq_ctx, val_ctx, pct_ctx, fee_val_ctx, range_ctx]);

    // Verify transfer accounting + encrypted fee + auditor read-only visibility.
    let expected_fee = (transfer_amount * u64::from(FEE_BASIS_POINTS)) / 10_000; // 625
    let net_received = transfer_amount - expected_fee; // 24_375

    assert_eq!(
        available_balance(&read_ct(&svm, &alice_ata), &alice_elgamal),
        deposit_amount - transfer_amount
    );
    let bob_ct = read_ct(&svm, &bob_ata);
    assert_eq!(pending_balance(&bob_ct, &bob_elgamal), net_received);
    assert_eq!(available_balance(&bob_ct, &bob_elgamal), 0);
    assert_eq!(
        withheld_confidential_fee(&svm, &bob_ata, &fee_authority_elgamal),
        expected_fee
    );

    // Auditor can decrypt the gross transfer amount (read-only compliance visibility).
    let auditor_lo: ElGamalCiphertext = proofs
        .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
        .ciphertext_lo
        .try_into()
        .unwrap();
    let auditor_hi: ElGamalCiphertext = proofs
        .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
        .ciphertext_hi
        .try_into()
        .unwrap();
    let audited_amount = auditor_elgamal.secret().decrypt_u32(&auditor_lo).unwrap()
        + (auditor_elgamal.secret().decrypt_u32(&auditor_hi).unwrap() << 16);
    assert_eq!(audited_amount, transfer_amount);

    // -------------------------------------------------------------------------
    // Step (f): ApplyPendingBalance BEFORE WithdrawConfidentialTokens, then Withdraw
    // -------------------------------------------------------------------------
    // First confirm that trying to withdraw from pending (while available == 0)
    // is rejected: pending balance must be applied before withdrawal.
    let bob_zero_avail_ct: ElGamalCiphertext = bob_ct.available_balance.try_into().unwrap();
    assert!(
        withdraw_proof_data(&bob_zero_avail_ct, 0, 10_000, &bob_elgamal).is_err(),
        "cannot generate valid withdraw proof for 10_000 when available balance is still 0"
    );

    apply_pending(&mut svm, &payer, &bob_ata, &bob_elgamal, &bob_aes, &bob);

    let bob_ct = read_ct(&svm, &bob_ata);
    let bob_avail = available_balance(&bob_ct, &bob_elgamal);
    assert_eq!(pending_balance(&bob_ct, &bob_elgamal), 0);
    assert_eq!(bob_avail, net_received);

    let withdraw_amount = 10_000u64;
    let bob_current_avail: ElGamalCiphertext = bob_ct.available_balance.try_into().unwrap();
    let wproofs =
        withdraw_proof_data(&bob_current_avail, bob_avail, withdraw_amount, &bob_elgamal).unwrap();

    let weq_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &wproofs.equality_proof_data,
    );
    let wrange_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedRangeProofU64,
        &wproofs.range_proof_data,
    );

    let new_bob_decryptable = bob_aes.encrypt(bob_avail - withdraw_amount);
    let withdraw_ixs = ct_ix::withdraw(
        &TOKEN_2022_PROGRAM_ID,
        &bob_ata,
        &mint.pubkey(),
        withdraw_amount,
        DECIMALS,
        &new_bob_decryptable.into(),
        &bob.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&weq_ctx),
        ProofLocation::ContextStateAccount(&wrange_ctx),
    )
    .unwrap();
    send(&mut svm, &payer, &withdraw_ixs, &[&bob]);
    close_contexts(&mut svm, &payer, &[weq_ctx, wrange_ctx]);

    // Verify Bob's public balance increased by withdraw_amount and confidential balance decreased.
    let (bob_base, _, _) = unpack_token_account(&svm, &bob_ata);
    assert_eq!(bob_base.amount, withdraw_amount);
    assert_eq!(
        available_balance(&read_ct(&svm, &bob_ata), &bob_elgamal),
        net_received - withdraw_amount
    );
}

// =============================================================================
// Security & Compliance Finding: PermanentDelegate vs Confidential Deposit
// =============================================================================

#[test]
fn security_finding_permanent_delegate_vs_confidential_deposit_and_freeze_mitigation() {
    let (mut svm, payer) = setup();
    let mint = Keypair::new();
    let freeze_authority = Keypair::new();
    let permanent_delegate = Keypair::new();
    let confidential_authority = Keypair::new();
    let fee_authority_signer = Keypair::new();
    let (fee_authority_elgamal, _) = derive_confidential_keys(&fee_authority_signer, b"").unwrap();
    let fee_authority_elgamal_pk: [u8; 32] = fee_authority_elgamal.pubkey().into();

    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::CreateConfidentialSeizableMint {
                payer: payer.pubkey(),
                mint: mint.pubkey(),
                freeze_authority: freeze_authority.pubkey(),
                close_authority: payer.pubkey(),
                permanent_delegate: permanent_delegate.pubkey(),
                confidential_authority: confidential_authority.pubkey(),
                fee_config_authority: payer.pubkey(),
                withdraw_withheld_authority: fee_authority_signer.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: instruction::CreateConfidentialSeizableMint {
                decimals: DECIMALS,
                basis_points: FEE_BASIS_POINTS,
                maximum_fee: MAXIMUM_FEE,
                withdraw_withheld_authority_elgamal_pubkey: fee_authority_elgamal_pk,
                auditor_elgamal_pubkey: None,
            }
            .data(),
        }],
        &[&mint],
    );

    let mallory = Keypair::new();
    let seizure_treasury = Keypair::new();
    svm.airdrop(&mallory.pubkey(), 10_000_000_000).unwrap();

    let mallory_ata = create_ata_permissionless(&mut svm, &payer, &mallory.pubkey(), &mint.pubkey());
    let treasury_ata =
        create_ata_permissionless(&mut svm, &payer, &seizure_treasury.pubkey(), &mint.pubkey());

    for ata in [&mallory_ata, &treasury_ata] {
        send(
            &mut svm,
            &payer,
            &[kyc_unfreeze_ix(ata, &mint.pubkey(), &freeze_authority.pubkey())],
            &[&freeze_authority],
        );
    }

    // Configure & approve Mallory for confidential transfers.
    let (mallory_elgamal, mallory_aes) = derive_confidential_keys(&mallory, b"").unwrap();
    let proof = build_pubkey_validity_proof_data(&mallory_elgamal).unwrap();
    let mut cfg_ixs = vec![reallocate(
        &TOKEN_2022_PROGRAM_ID,
        &mallory_ata,
        &payer.pubkey(),
        &mallory.pubkey(),
        &[],
        &[
            ExtensionType::ConfidentialTransferAccount,
            ExtensionType::ConfidentialTransferFeeAmount,
        ],
    )
    .unwrap()];
    cfg_ixs.extend(
        ct_ix::configure_account(
            &TOKEN_2022_PROGRAM_ID,
            &mallory_ata,
            &mint.pubkey(),
            &mallory_aes.encrypt(0).into(),
            65_536,
            &mallory.pubkey(),
            &[],
            ProofLocation::InstructionOffset(NonZeroI8::new(1).unwrap(), &proof),
        )
        .unwrap(),
    );
    send(&mut svm, &payer, &cfg_ixs, &[&mallory]);
    send(
        &mut svm,
        &payer,
        &[approve_confidential_ix(
            &mallory_ata,
            &mint.pubkey(),
            &confidential_authority.pubkey(),
        )],
        &[&confidential_authority],
    );

    // Mint 50_000 public tokens to Mallory.
    send(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &mallory_ata,
            &payer.pubkey(),
            &[],
            50_000,
        )
        .unwrap()],
        &[],
    );

    // 1. BEFORE confidential deposit: PermanentDelegate can seize public Account.amount.
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::PermanentDelegateSeize {
                source: mallory_ata,
                mint: mint.pubkey(),
                destination: treasury_ata,
                permanent_delegate: permanent_delegate.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: instruction::PermanentDelegateSeizeWithFee { amount: 10_000 }.data(),
        }],
        &[&permanent_delegate],
    );
    assert_eq!(unpack_token_account(&svm, &mallory_ata).0.amount, 40_000);
    assert_eq!(unpack_token_account(&svm, &treasury_ata).0.amount, 9_750);

    // 2. Sanctioned user deposits remaining 40_000 into confidential balance.
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::DepositConfidential {
                token_account: mallory_ata,
                mint: mint.pubkey(),
                authority: mallory.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: instruction::DepositConfidential {
                amount: 40_000,
                decimals: DECIMALS,
            }
            .data(),
        }],
        &[&mallory],
    );
    apply_pending(
        &mut svm,
        &payer,
        &mallory_ata,
        &mallory_elgamal,
        &mallory_aes,
        &mallory,
    );
    assert_eq!(unpack_token_account(&svm, &mallory_ata).0.amount, 0);
    assert_eq!(
        available_balance(&read_ct(&svm, &mallory_ata), &mallory_elgamal),
        40_000
    );

    // 3. PermanentDelegate seizure now FAILS: public Account.amount is 0 (dual-balance isolation).
    let seize_fail_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::PermanentDelegateSeize {
                source: mallory_ata,
                mint: mint.pubkey(),
                destination: treasury_ata,
                permanent_delegate: permanent_delegate.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: instruction::PermanentDelegateSeizeWithFee { amount: 1_000 }.data(),
        }],
        &[&permanent_delegate],
    );
    assert!(
        seize_fail_logs.contains("InsufficientFunds")
            || seize_fail_logs.contains("insufficient funds"),
        "expected InsufficientFunds on public seizure after confidential deposit, got:\n{seize_fail_logs}"
    );

    // 4. Authority check asymmetry: even if proofs existed, PermanentDelegate cannot sign
    //    WithdrawConfidentialTokens (confidential processor validates base.owner only).
    let mallory_ct = read_ct(&svm, &mallory_ata);
    let mallory_avail_ct: ElGamalCiphertext = mallory_ct.available_balance.try_into().unwrap();
    let wproofs = withdraw_proof_data(&mallory_avail_ct, 40_000, 5_000, &mallory_elgamal).unwrap();
    let weq_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &wproofs.equality_proof_data,
    );
    let wrange_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedRangeProofU64,
        &wproofs.range_proof_data,
    );
    let pd_withdraw_ixs = ct_ix::withdraw(
        &TOKEN_2022_PROGRAM_ID,
        &mallory_ata,
        &mint.pubkey(),
        5_000,
        DECIMALS,
        &mallory_aes.encrypt(35_000).into(),
        &permanent_delegate.pubkey(), // permanent delegate tries to act as withdraw authority
        &[],
        ProofLocation::ContextStateAccount(&weq_ctx),
        ProofLocation::ContextStateAccount(&wrange_ctx),
    )
    .unwrap();
    let pd_withdraw_logs =
        send_expecting_failure(&mut svm, &payer, &pd_withdraw_ixs, &[&permanent_delegate]);
    assert!(
        pd_withdraw_logs.contains("OwnerMismatch")
            || pd_withdraw_logs.contains("owner does not match"),
        "expected OwnerMismatch when PermanentDelegate calls confidential withdraw, got:\n{pd_withdraw_logs}"
    );

    // 5. Compliance mitigation: freeze_authority freezes Mallory's ATA, blocking withdrawal!
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::FreezeSanctionedAccount {
                token_account: mallory_ata,
                mint: mint.pubkey(),
                freeze_authority: freeze_authority.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: instruction::FreezeSanctionedAccount {}.data(),
        }],
        &[&freeze_authority],
    );
    assert_eq!(
        unpack_token_account(&svm, &mallory_ata).0.state,
        AccountState::Frozen
    );

    // Now even Mallory (the true owner with valid ZK proofs) CANNOT withdraw!
    let frozen_withdraw_ixs = ct_ix::withdraw(
        &TOKEN_2022_PROGRAM_ID,
        &mallory_ata,
        &mint.pubkey(),
        5_000,
        DECIMALS,
        &mallory_aes.encrypt(35_000).into(),
        &mallory.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&weq_ctx),
        ProofLocation::ContextStateAccount(&wrange_ctx),
    )
    .unwrap();
    let frozen_withdraw_logs =
        send_expecting_failure(&mut svm, &payer, &frozen_withdraw_ixs, &[&mallory]);
    assert!(
        frozen_withdraw_logs.contains("AccountFrozen")
            || frozen_withdraw_logs.contains("Account is frozen"),
        "expected AccountFrozen when sanctioned frozen user attempts withdraw, got:\n{frozen_withdraw_logs}"
    );
    close_contexts(&mut svm, &payer, &[weq_ctx, wrange_ctx]);
}

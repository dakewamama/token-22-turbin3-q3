//! Integration tests for Extension Challenge: Delegated CPI + CPI Guard.
//!
//! Demonstrates:
//! 1. A minimal on-chain Anchor program (`delegated_cpi`) receives delegated
//!    authority via a top-level SPL Token-2022 `Approve` instruction and
//!    executes `transfer_checked_with_fee` via CPI on the user's behalf.
//! 2. After the user enables `CpiGuard` (`enable_cpi_guard`) on their token
//!    account:
//!    - The delegated CPI transfer path STILL executes unmodified (including
//!      across dynamic epoch fee changes).
//!    - Direct owner-signed CPI transfers are BLOCKED (`CpiGuardTransferBlocked`).

use anchor_lang::{
    prelude::Pubkey,
    solana_program::{instruction::Instruction, system_program},
    InstructionData, ToAccountMetas,
};
use ataif::{
    address::get_associated_token_address_with_program_id,
    instruction::create_associated_token_account,
};
use delegated_cpi::{accounts as dcpi_accounts, instruction as dcpi_ix, DELEGATE_AUTHORITY_SEED};
use litesvm::LiteSVM;
use solana_clock::Clock;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use t22::{accounts as t22_accounts, instruction as t22_ix};
use t22new::{
    extension::{
        cpi_guard::{instruction::enable_cpi_guard, CpiGuard},
        transfer_fee::{instruction::set_transfer_fee, TransferFeeAmount, TransferFeeConfig},
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    instruction::{approve, mint_to, reallocate},
    state::{Account as TokenAccountState, Mint as MintState},
};

const TOKEN_2022_PROGRAM_ID: Pubkey = anchor_spl::token_interface::spl_token_2022::ID;
const DECIMALS: u8 = 6;
const FEE_BASIS_POINTS: u16 = 250; // 2.5%
const MAXIMUM_FEE: u64 = 5_000;

fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();

    let deploy_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy");
    let t22_path = deploy_dir.join("t22.so");
    let dcpi_path = deploy_dir.join("delegated_cpi.so");
    assert!(t22_path.exists(), "missing {}", t22_path.display());
    assert!(dcpi_path.exists(), "missing {}", dcpi_path.display());

    svm.add_program_from_file(t22::ID, t22_path).unwrap();
    svm.add_program_from_file(delegated_cpi::ID, dcpi_path)
        .unwrap();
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

fn read_token_account(svm: &LiteSVM, addr: &Pubkey) -> (TokenAccountState, u64, Option<bool>) {
    let acct = svm.get_account(addr).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    let withheld: u64 = state
        .get_extension::<TransferFeeAmount>()
        .map(|ext| ext.withheld_amount.into())
        .unwrap_or(0);
    let cpi_guard = state
        .get_extension::<CpiGuard>()
        .ok()
        .map(|g| bool::from(g.lock_cpi));
    (state.base, withheld, cpi_guard)
}

#[test]
fn delegated_cpi_transfer_with_fee_works_after_cpi_guard_while_owner_cpi_blocked() {
    let (mut svm, payer) = setup();
    let mint = Keypair::new();
    let freeze_authority = Keypair::new();
    let fee_config_authority = Keypair::new();

    // 1. Create the 4-extension remittance mint (TransferFeeConfig, MetadataPointer,
    //    DefaultAccountState::Frozen, MintCloseAuthority).
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: t22::ID,
            accounts: t22_accounts::CreateRemittanceMint {
                payer: payer.pubkey(),
                mint: mint.pubkey(),
                freeze_authority: freeze_authority.pubkey(),
                close_authority: payer.pubkey(),
                fee_config_authority: fee_config_authority.pubkey(),
                withdraw_withheld_authority: payer.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: t22_ix::CreateRemittanceMint {
                decimals: DECIMALS,
                basis_points: FEE_BASIS_POINTS,
                maximum_fee: MAXIMUM_FEE,
            }
            .data(),
        }],
        &[&mint],
    );

    // 2. Create ATAs for Alice and Bob, KYC-unfreeze both, and fund Alice.
    let alice = Keypair::new();
    let bob = Keypair::new();
    let alice_ata = get_associated_token_address_with_program_id(
        &alice.pubkey(),
        &mint.pubkey(),
        &TOKEN_2022_PROGRAM_ID,
    );
    let bob_ata = get_associated_token_address_with_program_id(
        &bob.pubkey(),
        &mint.pubkey(),
        &TOKEN_2022_PROGRAM_ID,
    );
    send(
        &mut svm,
        &payer,
        &[
            create_associated_token_account(
                &payer.pubkey(),
                &alice.pubkey(),
                &mint.pubkey(),
                &TOKEN_2022_PROGRAM_ID,
            ),
            create_associated_token_account(
                &payer.pubkey(),
                &bob.pubkey(),
                &mint.pubkey(),
                &TOKEN_2022_PROGRAM_ID,
            ),
            Instruction {
                program_id: t22::ID,
                accounts: t22_accounts::KycUnfreezeAccount {
                    token_account: alice_ata,
                    mint: mint.pubkey(),
                    freeze_authority: freeze_authority.pubkey(),
                    token_program: TOKEN_2022_PROGRAM_ID,
                }
                .to_account_metas(None),
                data: t22_ix::KycUnfreezeAccount {}.data(),
            },
            Instruction {
                program_id: t22::ID,
                accounts: t22_accounts::KycUnfreezeAccount {
                    token_account: bob_ata,
                    mint: mint.pubkey(),
                    freeze_authority: freeze_authority.pubkey(),
                    token_program: TOKEN_2022_PROGRAM_ID,
                }
                .to_account_metas(None),
                data: t22_ix::KycUnfreezeAccount {}.data(),
            },
            mint_to(
                &TOKEN_2022_PROGRAM_ID,
                &mint.pubkey(),
                &alice_ata,
                &payer.pubkey(),
                &[],
                100_000,
            )
            .unwrap(),
        ],
        &[&freeze_authority],
    );

    // 3. Reallocate Alice's ATA to hold the CpiGuard extension (disabled initially).
    send(
        &mut svm,
        &payer,
        &[reallocate(
            &TOKEN_2022_PROGRAM_ID,
            &alice_ata,
            &payer.pubkey(),
            &alice.pubkey(),
            &[],
            &[ExtensionType::CpiGuard],
        )
        .unwrap()],
        &[&alice],
    );

    // 4. Baseline BEFORE enabling CpiGuard: direct owner-signed CPI succeeds.
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: delegated_cpi::ID,
            accounts: dcpi_accounts::OwnerCpiTransferWithFee {
                source: alice_ata,
                mint: mint.pubkey(),
                destination: bob_ata,
                owner: alice.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: dcpi_ix::OwnerCpiTransferWithFee { amount: 10_000 }.data(),
        }],
        &[&alice],
    );
    let (alice_base, _, _) = read_token_account(&svm, &alice_ata);
    let (bob_base, bob_withheld, _) = read_token_account(&svm, &bob_ata);
    assert_eq!(alice_base.amount, 90_000);
    assert_eq!(bob_base.amount, 9_750);
    assert_eq!(bob_withheld, 250);

    // 5. Alice delegates 50_000 allowance to delegated_cpi's PDA via top-level Approve.
    let (delegate_pda, _bump) = Pubkey::find_program_address(
        &[DELEGATE_AUTHORITY_SEED, alice_ata.as_ref()],
        &delegated_cpi::ID,
    );
    send(
        &mut svm,
        &payer,
        &[approve(
            &TOKEN_2022_PROGRAM_ID,
            &alice_ata,
            &delegate_pda,
            &alice.pubkey(),
            &[],
            50_000,
        )
        .unwrap()],
        &[&alice],
    );

    // 6. Alice enables CpiGuard on her token account.
    send(
        &mut svm,
        &payer,
        &[enable_cpi_guard(&TOKEN_2022_PROGRAM_ID, &alice_ata, &alice.pubkey(), &[]).unwrap()],
        &[&alice],
    );
    let (alice_base, _, cpi_guard_active) = read_token_account(&svm, &alice_ata);
    assert_eq!(cpi_guard_active, Some(true));
    assert_eq!(Option::<Pubkey>::from(alice_base.delegate), Some(delegate_pda));
    assert_eq!(alice_base.delegated_amount, 50_000);

    // 7. Confirm direct owner-signed CPI transfer is NOW BLOCKED by CpiGuard!
    let blocked_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: delegated_cpi::ID,
            accounts: dcpi_accounts::OwnerCpiTransferWithFee {
                source: alice_ata,
                mint: mint.pubkey(),
                destination: bob_ata,
                owner: alice.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: dcpi_ix::OwnerCpiTransferWithFee { amount: 5_000 }.data(),
        }],
        &[&alice],
    );
    assert!(
        blocked_logs.contains("CpiGuardTransferBlocked")
            || blocked_logs.contains("CPI Guard")
            || blocked_logs.contains("Custom(42)"),
        "expected CpiGuardTransferBlocked for owner-signed CPI, got:\n{blocked_logs}"
    );

    // 8. Confirm delegated CPI transfer_checked_with_fee STILL EXECUTES UNMODIFIED
    //    with CpiGuard active — note Alice does NOT even sign this transaction!
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: delegated_cpi::ID,
            accounts: dcpi_accounts::DelegatedTransferWithFee {
                source: alice_ata,
                mint: mint.pubkey(),
                destination: bob_ata,
                delegate_authority: delegate_pda,
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: dcpi_ix::DelegatedTransferWithFee { amount: 20_000 }.data(),
        }],
        &[],
    );

    let (alice_base, _, cpi_guard_still_on) = read_token_account(&svm, &alice_ata);
    let (bob_base, bob_withheld, _) = read_token_account(&svm, &bob_ata);
    assert_eq!(cpi_guard_still_on, Some(true));
    assert_eq!(alice_base.amount, 70_000);
    assert_eq!(alice_base.delegated_amount, 30_000);
    assert_eq!(bob_base.amount, 9_750 + 19_500);
    assert_eq!(bob_withheld, 250 + 500);

    // 9. Verify dynamic epoch fee calculation inside delegated CPI when fee rate updates.
    send(
        &mut svm,
        &payer,
        &[set_transfer_fee(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &fee_config_authority.pubkey(),
            &[],
            500, // 5%
            10_000,
        )
        .unwrap()],
        &[&fee_config_authority],
    );
    let mut clock = svm.get_sysvar::<Clock>();
    clock.epoch += 2;
    svm.set_sysvar(&clock);

    // Verify mint reports 500 fee for 10_000 in the new epoch via StateWithExtensions.
    let mint_acct = svm.get_account(&mint.pubkey()).unwrap();
    let mint_state = StateWithExtensions::<MintState>::unpack(&mint_acct.data).unwrap();
    let dynamic_fee = mint_state
        .get_extension::<TransferFeeConfig>()
        .unwrap()
        .calculate_epoch_fee(clock.epoch, 10_000)
        .unwrap();
    assert_eq!(dynamic_fee, 500);

    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: delegated_cpi::ID,
            accounts: dcpi_accounts::DelegatedTransferWithFee {
                source: alice_ata,
                mint: mint.pubkey(),
                destination: bob_ata,
                delegate_authority: delegate_pda,
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: dcpi_ix::DelegatedTransferWithFee { amount: 10_000 }.data(),
        }],
        &[],
    );

    let (alice_base, _, _) = read_token_account(&svm, &alice_ata);
    let (bob_base, bob_withheld, _) = read_token_account(&svm, &bob_ata);
    assert_eq!(alice_base.amount, 60_000);
    assert_eq!(alice_base.delegated_amount, 20_000);
    assert_eq!(bob_base.amount, 9_750 + 19_500 + 9_500);
    assert_eq!(bob_withheld, 250 + 500 + 500);

    // 10. Allowance enforcement: exceeding the remaining 20_000 delegated amount fails.
    let over_limit_logs = send_expecting_failure(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: delegated_cpi::ID,
            accounts: dcpi_accounts::DelegatedTransferWithFee {
                source: alice_ata,
                mint: mint.pubkey(),
                destination: bob_ata,
                delegate_authority: delegate_pda,
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: dcpi_ix::DelegatedTransferWithFee { amount: 25_000 }.data(),
        }],
        &[],
    );
    assert!(
        over_limit_logs.contains("InsufficientDelegatedAmount"),
        "expected InsufficientDelegatedAmount, got:\n{over_limit_logs}"
    );
}

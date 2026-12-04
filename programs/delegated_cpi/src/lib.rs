use anchor_lang::prelude::*;
use anchor_spl::token_interface::{
    spl_token_2022, transfer_checked_with_fee, TokenInterface, TransferCheckedWithFee,
};
use spl_token_2022::{
    extension::{
        transfer_fee::TransferFeeConfig, BaseStateWithExtensions, StateWithExtensions,
    },
    state::{Account as TokenAccountState, Mint as MintState},
};

declare_id!("J8P67rJ3ACBdW8GKVNP3DeyQfrPbSoKgnzaTCR4Sahh3");

pub const DELEGATE_AUTHORITY_SEED: &[u8] = b"delegate_authority";

#[program]
pub mod delegated_cpi {
    use super::*;

    /// Executes `transfer_checked_with_fee` via CPI on behalf of a user whose
    /// token account delegated authority to this program's `delegate_authority`
    /// PDA via a top-level SPL Token-2022 `Approve` instruction.
    ///
    /// Because the CPI authority is the delegated PDA (and NOT the token
    /// account's owner), this path continues to execute unmodified even after
    /// the user enables `CpiGuard` (`enable_cpi_guard`) on their token account.
    pub fn delegated_transfer_with_fee(
        ctx: Context<DelegatedTransferWithFee>,
        amount: u64,
    ) -> Result<()> {
        let (decimals, expected_fee) = {
            let mint_info = ctx.accounts.mint.to_account_info();
            let mint_data = mint_info.try_borrow_data()?;
            let mint_state = StateWithExtensions::<MintState>::unpack(&mint_data)?;

            let source_info = ctx.accounts.source.to_account_info();
            let source_data = source_info.try_borrow_data()?;
            let source_state = StateWithExtensions::<TokenAccountState>::unpack(&source_data)?;

            require_keys_eq!(
                source_state.base.mint,
                ctx.accounts.mint.key(),
                DelegatedCpiError::MintMismatch
            );
            require!(
                Option::<Pubkey>::from(source_state.base.delegate)
                    == Some(ctx.accounts.delegate_authority.key()),
                DelegatedCpiError::NotDelegatedToProgram
            );
            require!(
                source_state.base.delegated_amount >= amount,
                DelegatedCpiError::InsufficientDelegatedAmount
            );

            let dest_info = ctx.accounts.destination.to_account_info();
            let dest_data = dest_info.try_borrow_data()?;
            let dest_state = StateWithExtensions::<TokenAccountState>::unpack(&dest_data)?;
            require_keys_eq!(
                dest_state.base.mint,
                ctx.accounts.mint.key(),
                DelegatedCpiError::MintMismatch
            );

            let fee_config = mint_state.get_extension::<TransferFeeConfig>()?;
            let fee = fee_config
                .calculate_epoch_fee(Clock::get()?.epoch, amount)
                .ok_or(DelegatedCpiError::FeeCalculationOverflow)?;
            (mint_state.base.decimals, fee)
        };

        let source_key = ctx.accounts.source.key();
        let signer_seeds: &[&[&[u8]]] = &[&[
            DELEGATE_AUTHORITY_SEED,
            source_key.as_ref(),
            &[ctx.bumps.delegate_authority],
        ]];

        transfer_checked_with_fee(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.key(),
                TransferCheckedWithFee {
                    token_program_id: ctx.accounts.token_program.to_account_info(),
                    source: ctx.accounts.source.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    destination: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.delegate_authority.to_account_info(),
                },
                signer_seeds,
            ),
            amount,
            decimals,
            expected_fee,
        )?;

        msg!(
            "delegated CPI transfer_checked_with_fee succeeded: amount={}, fee={}",
            amount,
            expected_fee
        );
        Ok(())
    }

    /// Direct owner-signed CPI transfer using `transfer_checked_with_fee`.
    ///
    /// Succeeds when `CpiGuard` is disabled on the source account, and is
    /// rejected by Token-2022 (`CpiGuardTransferBlocked`) once the owner calls
    /// `enable_cpi_guard`.
    pub fn owner_cpi_transfer_with_fee(
        ctx: Context<OwnerCpiTransferWithFee>,
        amount: u64,
    ) -> Result<()> {
        let (decimals, expected_fee) = {
            let mint_info = ctx.accounts.mint.to_account_info();
            let mint_data = mint_info.try_borrow_data()?;
            let mint_state = StateWithExtensions::<MintState>::unpack(&mint_data)?;

            let source_info = ctx.accounts.source.to_account_info();
            let source_data = source_info.try_borrow_data()?;
            let source_state = StateWithExtensions::<TokenAccountState>::unpack(&source_data)?;
            require_keys_eq!(
                source_state.base.mint,
                ctx.accounts.mint.key(),
                DelegatedCpiError::MintMismatch
            );

            let dest_info = ctx.accounts.destination.to_account_info();
            let dest_data = dest_info.try_borrow_data()?;
            let dest_state = StateWithExtensions::<TokenAccountState>::unpack(&dest_data)?;
            require_keys_eq!(
                dest_state.base.mint,
                ctx.accounts.mint.key(),
                DelegatedCpiError::MintMismatch
            );

            let fee_config = mint_state.get_extension::<TransferFeeConfig>()?;
            let fee = fee_config
                .calculate_epoch_fee(Clock::get()?.epoch, amount)
                .ok_or(DelegatedCpiError::FeeCalculationOverflow)?;
            (mint_state.base.decimals, fee)
        };

        transfer_checked_with_fee(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                TransferCheckedWithFee {
                    token_program_id: ctx.accounts.token_program.to_account_info(),
                    source: ctx.accounts.source.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    destination: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.owner.to_account_info(),
                },
            ),
            amount,
            decimals,
            expected_fee,
        )?;

        msg!(
            "owner-signed CPI transfer_checked_with_fee succeeded: amount={}, fee={}",
            amount,
            expected_fee
        );
        Ok(())
    }
}

#[derive(Accounts)]
pub struct DelegatedTransferWithFee<'info> {
    /// CHECK: validated via StateWithExtensions::<TokenAccountState>::unpack and Token-2022.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,

    /// CHECK: validated via StateWithExtensions::<MintState>::unpack and Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: validated via StateWithExtensions::<TokenAccountState>::unpack and Token-2022.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,

    /// CHECK: PDA delegate authority derived per source token account; signs the Token-2022 CPI.
    #[account(
        seeds = [DELEGATE_AUTHORITY_SEED, source.key().as_ref()],
        bump
    )]
    pub delegate_authority: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,
}

#[derive(Accounts)]
pub struct OwnerCpiTransferWithFee<'info> {
    /// CHECK: validated via StateWithExtensions::<TokenAccountState>::unpack and Token-2022.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,

    /// CHECK: validated via StateWithExtensions::<MintState>::unpack and Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: validated via StateWithExtensions::<TokenAccountState>::unpack and Token-2022.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,

    pub owner: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

#[error_code]
pub enum DelegatedCpiError {
    #[msg("token account mint does not match the provided mint")]
    MintMismatch,
    #[msg("token account is not delegated to this program's delegate PDA")]
    NotDelegatedToProgram,
    #[msg("requested transfer amount exceeds the remaining delegated allowance")]
    InsufficientDelegatedAmount,
    #[msg("transfer fee calculation overflowed")]
    FeeCalculationOverflow,
}

use anchor_lang::{prelude::*, solana_program::program::invoke, system_program};
use anchor_spl::token_interface::{
    initialize_mint2, mint_close_authority_initialize, spl_token_2022, thaw_account,
    transfer_checked_with_fee, transfer_fee_initialize, InitializeMint2,
    MintCloseAuthorityInitialize, ThawAccount, Token2022, TransferCheckedWithFee,
    TransferFeeInitialize,
};
use spl_token_2022::{
    extension::{
        confidential_transfer::{
            instruction as confidential_ix, ConfidentialTransferAccount, DecryptableBalance,
        },
        confidential_transfer_fee::instruction as confidential_fee_ix,
        default_account_state::instruction::initialize_default_account_state,
        metadata_pointer::instruction as metadata_pointer_ix,
        permanent_delegate::get_permanent_delegate,
        transfer_fee::TransferFeeConfig,
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    instruction::{initialize_permanent_delegate, reallocate},
    state::{Account as TokenAccountState, AccountState, Mint as MintState},
};
use spl_token_confidential_transfer_proof_extraction::instruction::ProofLocation::ContextStateAccount;

use crate::{MintError, PermanentDelegateSeize, AE_CIPHERTEXT_LEN};

const BASE_MINT_EXTENSIONS: [ExtensionType; 4] = [
    ExtensionType::TransferFeeConfig,
    ExtensionType::MetadataPointer,
    ExtensionType::DefaultAccountState,
    ExtensionType::MintCloseAuthority,
];

pub(crate) struct ConfidentialIssuance {
    pub permanent_delegate: Pubkey,
    pub withdraw_withheld_elgamal_pubkey: [u8; 32],
}

pub(crate) fn issue_mint(
    accounts: &IssueMint,
    decimals: u8,
    basis_points: u16,
    maximum_fee: u64,
    confidential: Option<ConfidentialIssuance>,
) -> Result<()> {
    let mut extensions = BASE_MINT_EXTENSIONS.to_vec();
    if confidential.is_some() {
        extensions.extend([
            ExtensionType::PermanentDelegate,
            ExtensionType::ConfidentialTransferMint,
            // Token-2022 requires this when regular fees and confidentiality coexist.
            ExtensionType::ConfidentialTransferFeeConfig,
        ]);
    }
    let space = ExtensionType::try_calculate_account_len::<MintState>(&extensions)?;
    let issuer = accounts.payer.key();
    let mint = accounts.mint.key();
    let token_program = accounts.token_program.key();
    let mint_info = accounts.mint.to_account_info();
    let token_info = accounts.token_program.to_account_info();

    system_program::create_account(
        CpiContext::new(
            accounts.system_program.key(),
            system_program::CreateAccount {
                from: accounts.payer.to_account_info(),
                to: mint_info.clone(),
            },
        ),
        Rent::get()?.minimum_balance(space),
        space as u64,
        &token_program,
    )?;

    let mint_infos = [mint_info.clone(), token_info.clone()];
    transfer_fee_initialize(
        CpiContext::new(
            token_program,
            TransferFeeInitialize {
                token_program_id: token_info.clone(),
                mint: mint_info.clone(),
            },
        ),
        Some(&issuer),
        Some(&issuer),
        basis_points,
        maximum_fee,
    )?;
    invoke(
        &metadata_pointer_ix::initialize(&token_program, &mint, Some(issuer), Some(mint))?,
        &mint_infos,
    )?;
    invoke(
        &initialize_default_account_state(&token_program, &mint, &AccountState::Frozen)?,
        &mint_infos,
    )?;
    mint_close_authority_initialize(
        CpiContext::new(
            token_program,
            MintCloseAuthorityInitialize {
                token_program_id: token_info,
                mint: mint_info.clone(),
            },
        ),
        Some(&issuer),
    )?;

    if let Some(config) = confidential {
        require_keys_neq!(
            config.permanent_delegate,
            Pubkey::default(),
            MintError::InvalidPermanentDelegate
        );
        invoke(
            &initialize_permanent_delegate(&token_program, &mint, &config.permanent_delegate)?,
            &mint_infos,
        )?;
        invoke(
            &confidential_ix::initialize_mint(&token_program, &mint, Some(issuer), false, None)?,
            &mint_infos,
        )?;
        invoke(
            &confidential_fee_ix::initialize_confidential_transfer_fee_config(
                &token_program,
                &mint,
                Some(issuer),
                &config.withdraw_withheld_elgamal_pubkey.into(),
            )?,
            &mint_infos,
        )?;
    }

    initialize_mint2(
        CpiContext::new(token_program, InitializeMint2 { mint: mint_info }),
        decimals,
        &issuer,
        Some(&issuer),
    )
}

pub(crate) fn transfer_with_fee(accounts: &TransferWithFee, amount: u64) -> Result<()> {
    let (decimals, fee) = {
        let data = accounts.mint.try_borrow_data()?;
        let mint = StateWithExtensions::<MintState>::unpack(&data)?;
        let config = mint.get_extension::<TransferFeeConfig>()?;
        (mint.base.decimals, current_fee(config, amount)?)
    };
    transfer_checked_with_fee(
        CpiContext::new(
            accounts.token_program.key(),
            TransferCheckedWithFee {
                token_program_id: accounts.token_program.to_account_info(),
                source: accounts.source.to_account_info(),
                mint: accounts.mint.to_account_info(),
                destination: accounts.destination.to_account_info(),
                authority: accounts.authority.to_account_info(),
            },
        ),
        amount,
        decimals,
        fee,
    )
}

pub(crate) fn seize_public_balance(
    accounts: &PermanentDelegateSeize,
    amount: u64,
    decimals: u8,
) -> Result<()> {
    let fee = {
        let data = accounts.mint.try_borrow_data()?;
        let mint = StateWithExtensions::<MintState>::unpack(&data)?;
        require!(
            get_permanent_delegate(&mint) == Some(accounts.permanent_delegate.key()),
            MintError::InvalidPermanentDelegate
        );
        if mint
            .get_extension_types()?
            .contains(&ExtensionType::TransferFeeConfig)
        {
            current_fee(mint.get_extension::<TransferFeeConfig>()?, amount)?
        } else {
            0
        }
    };
    transfer_checked_with_fee(
        CpiContext::new(
            accounts.token_program.key(),
            TransferCheckedWithFee {
                token_program_id: accounts.token_program.to_account_info(),
                source: accounts.source.to_account_info(),
                mint: accounts.mint.to_account_info(),
                destination: accounts.destination.to_account_info(),
                authority: accounts.permanent_delegate.to_account_info(),
            },
        ),
        amount,
        decimals,
        fee,
    )
}

fn current_fee(config: &TransferFeeConfig, amount: u64) -> Result<u64> {
    let current_epoch = Clock::get()?.epoch;
    config
        .calculate_epoch_fee(current_epoch, amount)
        .ok_or_else(|| error!(MintError::TransferFeeCalculationFailed))
}

pub(crate) fn thaw_after_kyc(accounts: &ManageTokenAccount) -> Result<()> {
    thaw_account(CpiContext::new(
        accounts.token_program.key(),
        ThawAccount {
            account: accounts.token_account.to_account_info(),
            mint: accounts.mint.to_account_info(),
            authority: accounts.authority.to_account_info(),
        },
    ))
}

pub(crate) fn configure_confidential_account(
    accounts: &ConfigureConfidentialAccount,
    decryptable_zero_balance: [u8; AE_CIPHERTEXT_LEN],
    maximum_pending_balance_credit_counter: u64,
) -> Result<()> {
    let token_program = accounts.token_program.key();
    let token_account = accounts.token_account.key();
    let owner = accounts.owner.key();
    let mut extensions = vec![ExtensionType::ConfidentialTransferAccount];
    {
        let data = accounts.mint.try_borrow_data()?;
        let mint = StateWithExtensions::<MintState>::unpack(&data)?;
        if mint
            .get_extension_types()?
            .contains(&ExtensionType::ConfidentialTransferFeeConfig)
        {
            extensions.push(ExtensionType::ConfidentialTransferFeeAmount);
        }
    }

    invoke(
        &reallocate(
            &token_program,
            &token_account,
            &accounts.payer.key(),
            &owner,
            &[],
            &extensions,
        )?,
        &[
            accounts.token_account.to_account_info(),
            accounts.payer.to_account_info(),
            accounts.system_program.to_account_info(),
            accounts.owner.to_account_info(),
            accounts.token_program.to_account_info(),
        ],
    )?;

    let ix = confidential_ix::inner_configure_account(
        &token_program,
        &token_account,
        &accounts.mint.key(),
        &DecryptableBalance::from(decryptable_zero_balance),
        maximum_pending_balance_credit_counter,
        &owner,
        &[],
        ContextStateAccount(&accounts.pubkey_validity_proof.key()),
    )?;
    invoke(
        &ix,
        &[
            accounts.token_account.to_account_info(),
            accounts.mint.to_account_info(),
            accounts.pubkey_validity_proof.to_account_info(),
            accounts.owner.to_account_info(),
            accounts.token_program.to_account_info(),
        ],
    )?;
    Ok(())
}

pub(crate) fn approve_confidential_account(accounts: &ManageTokenAccount) -> Result<()> {
    let ix = confidential_ix::approve_account(
        &accounts.token_program.key(),
        &accounts.token_account.key(),
        &accounts.mint.key(),
        &accounts.authority.key(),
        &[],
    )?;
    invoke(
        &ix,
        &[
            accounts.token_account.to_account_info(),
            accounts.mint.to_account_info(),
            accounts.authority.to_account_info(),
            accounts.token_program.to_account_info(),
        ],
    )?;
    Ok(())
}

pub(crate) fn pending_credit_counter(account: &UncheckedAccount) -> Result<u64> {
    let data = account.try_borrow_data()?;
    let state = StateWithExtensions::<TokenAccountState>::unpack(&data)?;
    let confidential = state.get_extension::<ConfidentialTransferAccount>()?;
    Ok(confidential.pending_balance_credit_counter.into())
}

pub(crate) fn confidential_transfer_with_fee(
    accounts: &ConfidentialTransferWithFee,
    new_decryptable_available_balance: [u8; AE_CIPHERTEXT_LEN],
    auditor_ciphertext_lo: [u8; 64],
    auditor_ciphertext_hi: [u8; 64],
) -> Result<()> {
    let ix = confidential_ix::inner_transfer_with_fee(
        &accounts.token_program.key(),
        &accounts.source.key(),
        &accounts.mint.key(),
        &accounts.destination.key(),
        &DecryptableBalance::from(new_decryptable_available_balance),
        &auditor_ciphertext_lo.into(),
        &auditor_ciphertext_hi.into(),
        &accounts.owner.key(),
        &[],
        ContextStateAccount(&accounts.equality_proof.key()),
        ContextStateAccount(&accounts.transfer_amount_validity_proof.key()),
        ContextStateAccount(&accounts.fee_percentage_proof.key()),
        ContextStateAccount(&accounts.fee_validity_proof.key()),
        ContextStateAccount(&accounts.range_proof.key()),
    )?;
    invoke(
        &ix,
        &[
            accounts.source.to_account_info(),
            accounts.mint.to_account_info(),
            accounts.destination.to_account_info(),
            accounts.equality_proof.to_account_info(),
            accounts.transfer_amount_validity_proof.to_account_info(),
            accounts.fee_percentage_proof.to_account_info(),
            accounts.fee_validity_proof.to_account_info(),
            accounts.range_proof.to_account_info(),
            accounts.owner.to_account_info(),
            accounts.token_program.to_account_info(),
        ],
    )?;
    Ok(())
}

pub(crate) fn withdraw_confidential(
    accounts: &WithdrawConfidential,
    amount: u64,
    new_decryptable_available_balance: [u8; AE_CIPHERTEXT_LEN],
) -> Result<()> {
    require_eq!(
        pending_credit_counter(&accounts.token_account)?,
        0,
        MintError::PendingBalanceNotApplied
    );
    let decimals = {
        let data = accounts.mint.try_borrow_data()?;
        StateWithExtensions::<MintState>::unpack(&data)?
            .base
            .decimals
    };
    let ix = confidential_ix::inner_withdraw(
        &accounts.token_program.key(),
        &accounts.token_account.key(),
        &accounts.mint.key(),
        amount,
        decimals,
        &DecryptableBalance::from(new_decryptable_available_balance),
        &accounts.owner.key(),
        &[],
        ContextStateAccount(&accounts.equality_proof.key()),
        ContextStateAccount(&accounts.range_proof.key()),
    )?;
    invoke(
        &ix,
        &[
            accounts.token_account.to_account_info(),
            accounts.mint.to_account_info(),
            accounts.equality_proof.to_account_info(),
            accounts.range_proof.to_account_info(),
            accounts.owner.to_account_info(),
            accounts.token_program.to_account_info(),
        ],
    )?;
    Ok(())
}

#[derive(Accounts)]
pub struct IssueMint<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    /// CHECK: A new signer account, allocated and initialized atomically in issue_mint.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token2022>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct TransferWithFee<'info> {
    /// CHECK: Token-2022 validates the account, mint, and spending authority.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,
    /// CHECK: Unpacked with StateWithExtensions for live decimals and fees.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
    /// CHECK: Token-2022 validates the account and its mint.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct ManageTokenAccount<'info> {
    /// CHECK: Token-2022 validates the account and its mint.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,
    /// CHECK: Token-2022 checks the freeze or confidential transfer authority.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct ConfigureConfidentialAccount<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    /// CHECK: Token-2022 checks the mint and requires this token account's owner.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,
    /// CHECK: Unpacked with StateWithExtensions and validated by Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
    pub owner: Signer<'info>,
    /// CHECK: Token-2022 verifies the proof program owner and proof context type.
    pub pubkey_validity_proof: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token2022>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ConfidentialTransferWithFee<'info> {
    /// CHECK: Token-2022 checks the source, mint, and owner signature.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,
    /// CHECK: Token-2022 validates the confidential mint and its current fee.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
    /// CHECK: Token-2022 checks the destination and its mint.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,
    pub owner: Signer<'info>,
    /// CHECK: Token-2022 verifies the equality proof context.
    pub equality_proof: UncheckedAccount<'info>,
    /// CHECK: Token-2022 verifies the transfer ciphertext proof context.
    pub transfer_amount_validity_proof: UncheckedAccount<'info>,
    /// CHECK: Token-2022 verifies the capped percentage proof context.
    pub fee_percentage_proof: UncheckedAccount<'info>,
    /// CHECK: Token-2022 verifies the fee ciphertext proof context.
    pub fee_validity_proof: UncheckedAccount<'info>,
    /// CHECK: Token-2022 verifies the range proof context.
    pub range_proof: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct WithdrawConfidential<'info> {
    /// CHECK: Token-2022 checks the account, its mint, and its owner.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,
    /// CHECK: Unpacked with StateWithExtensions and validated by Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
    pub owner: Signer<'info>,
    /// CHECK: Token-2022 verifies the equality proof context.
    pub equality_proof: UncheckedAccount<'info>,
    /// CHECK: Token-2022 verifies the range proof context.
    pub range_proof: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token2022>,
}

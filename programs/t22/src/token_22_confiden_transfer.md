# Confidential Transfer Fees

Collect Token-2022 transfer fees on confidential transfers without revealing the fee or transfer amount.

The transfer fee extension lets a mint charge a fee on every transfer. The fee is withheld on the recipient's account, harvested to the mint, and later withdrawn by the fee authority.

That flow assumes the transfer amount is public: the program computes the fee from the cleartext amount. When transfers are confidential, the amount is encrypted, so the fee has to be handled confidentially too. The ConfidentialTransferFeeConfig extension provides this. It is used alongside the regular transfer fee extension on mints that also enable confidential transfers.
W
## what it does

On a confidential transfer, the fee is computed and withheld as an encrypted amount. Withheld fees accumulate confidentially on the accounts that received transfers, then follow the same harvest-then-withdraw lifecycle as ordinary transfer fees, except every fee amount stays encrypted along the way.

Like the other confidential extensions, it must be initialized at mint creation and cannot be added later.

## State

   #### Mint (ConfidentialTransferFeeConfig):
    A withdraw-withheld-authority ElGamal public key. Withheld fees are encrypted under this key, so whoever holds the corresponding secret key can decrypt withheld fee amounts. Combined with the public fee parameters, this can reveal information about transfer amounts, so treat the key accordingly.

A `harvest_to_mint_enabled` flag controlling whether accounts may harvest their withheld fees to the mint.
        The encrypted total of fees that have been harvested to the mint and are awaiting withdrawal.
   ### Token account (ConfidentialTransferFeeAmount): 
   the encrypted fee withheld on that account, waiting to be harvested to the mint.

# Lifecycle

The flow mirrors the non-confidential transfer fee flow:

Withhold on transfer: each confidential transfer encrypts the fee and adds it to the destination account's withheld balance.

Harvest to mint: `HarvestWithheldTokensToMint` is a permissionless instruction that moves the encrypted withheld fees from accounts into the mint. It succeeds even for frozen accounts. The mint authority can turn this on or off for the mint with EnableHarvestToMint and DisableHarvestToMint.

Withdraw from the mint: the `withdraw-withheld` authority moves the harvested fees out of the mint with `WithdrawWithheldTokensFromMint`.

Withdraw directly from accounts: the authority can also pull withheld fees straight from accounts with `WithdrawWithheldTokensFromAccounts`, skipping the harvest step.

Withdrawals require zero-knowledge proofs, supplied in the same transaction or pre-verified into proof context state accounts, just like confidential transfers.

    Front-running note: withdrawing withheld fees from accounts depends on the encrypted withheld amount at the time the proof is generated. If new transfers add to an account's withheld fees between proof generation and execution, the withdraw can fail. Harvesting to the mint first, then withdrawing from the mint, avoids this race.

## Frozen-by-default issuance

`create_stacked_mint` creates a Token-2022 mint with transfer fees, a metadata pointer to the mint, a frozen default account state, and a mint close authority. `reissue_confidential_mint` creates a new mint address with the same four extensions plus `PermanentDelegate`, `ConfidentialTransferMint`, and `ConfidentialTransferFeeConfig`. Token-2022 requires the confidential fee extension when the mint combines confidentiality and transfer fees. Pass the original decimals and fee settings when re-issuing them. Existing supply and token accounts stay with the original mint.

The issuing payer starts as the mint, freeze, close, metadata pointer, fee and confidential approval authority. Re-issuance takes a separate permanent delegate address and an ElGamal public key for withheld confidential fees. Confidential approval is manual, and the mint starts with no transfer auditor key.

1. Any payer can create the holder's Token-2022 ATA. It starts frozen. After off-chain KYC, the freeze authority signs `thaw_after_kyc` for this account. Future accounts still start frozen.
2. The holder generates a public-key validity proof off-chain and stages it with the ZK ElGamal Proof Program. The holder signs `configure_confidential_account` with their encrypted zero balance. The instruction reallocates the ATA as needed and configures the extension atomically. The confidential mint authority then signs `approve_confidential_account` to enable confidential activity.
3. The holder calls `deposit_confidential` to move public tokens into their pending balance, then calls `apply_pending_balance` with the current pending credit counter and the freshly encrypted available balance.
4. The sender reads the active epoch fee, generates the transfer proofs off-chain, and stages five proof contexts: balance equality, transfer ciphertext validity, capped fee percentage, fee ciphertext validity, and range. The sender signs `confidential_transfer_with_fee`. The receiver gets the net amount in pending and the fee remains encrypted under the withheld-fee key.
5. The receiver applies pending credits, reads the resulting available balance, and stages the withdrawal equality and range proofs. The receiver signs `withdraw_confidential` to credit their public balance. If new pending credits arrive before withdrawal, apply them and regenerate the proofs from the updated state. Close the proof contexts after use to reclaim rent.

## Where seizure stops

`permanent_delegate_seize` can move a holder's **public balance** without the holder's signature. Token-2022 requires the source and destination to be thawed for the transfer. The delegate has no authority over **encrypted pending or available balances**. Freezing can block confidential transfers and withdrawals, but it cannot move the encrypted funds to the issuer. An optional auditor key would reveal confidential transfer amounts to its holder and would still confer no seizure authority. Account addresses and amounts deposited or withdrawn are public. [Solana's issuer guide](https://solana.com/developers/docs/tokenization/compliance/privacy-and-transfer-controls)

Build and run the local LiteSVM tests from the repository root.

```sh
NO_DNA=1 cargo build-sbf
cargo test --locked
```

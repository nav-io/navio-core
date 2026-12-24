## Wallet

- New legacy wallets can no longer be created on chains that require BLSCT
  transactions (mainnet, testnet, signet and blsctregtest). A new transparent
  wallet is of no use there, because those chains reject transparent
  transactions other than a coinbase. `createwallet` with `blsct=false` and
  `descriptors=false`, and `navio-wallet create -legacy`, now return an error
  and leave no files behind. Omit `blsct=false` or `-legacy` to create a BLSCT
  wallet instead. Existing legacy wallets can still be loaded, backed up and
  restored, and `navio-wallet createfromdump` still recreates one from a dump.
  `regtest` is unaffected.
- On the same chains, a wallet file with neither keys nor wallet flags, which an
  interrupted wallet creation can leave behind, is now refused by `loadwallet`
  and `restorewallet`. It used to be silently turned into a new legacy wallet.
  If such a file is one of the node's startup wallets, the node does not start:
  remove or replace the file, or drop its `wallet=` setting. Restore the wallet
  from its mnemonic or seed, or from a backup.

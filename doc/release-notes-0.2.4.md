# Navio Core 0.2.4

Navio Core 0.2.4 is a maintenance release of 0.2.3 that adds wallet support
for watching external BLSCT destinations, as used by adaptor-signature
atomic swaps (for example in BasicSwap). It changes only the wallet: there
is no consensus or network change, and nodes that do not need the new RPCs
do not have to upgrade.

## Wallet

- New RPC `importblsctdestination view_key spend_pubkey ( label rescan
  start_height )`. It watches the destination
  `DoublePublicKey(view_key*G1, spend_pubkey)`, one that no wallet owns,
  such as a swap output locked to the sum of both parties' spend shares with
  a view key both parties know. Outputs paid to it are detected in the mempool
  and in blocks as watch-only, with their amount and gamma recovered, and are
  counted in the watch-only balance only. They are never selected as inputs.
  The one-time key that spends one can be derived with `deriveblsctonetimekey`.
  - With `rescan=true` and no `start_height`, the rescan starts at genesis.
    Pass the height at which the destination was created to keep it short.
  - Importing a destination that is already watched only updates its label,
    and rescans only if `start_height` is given.
  - The view key is stored unencrypted, like the wallet's own view key.
- New RPC `removeblsctdestination address` stops watching a destination.
  Every watched destination costs a scalar multiplication per BLSCT output
  the wallet checks, so remove destinations that are no longer needed.
- `listblsctunspent` reports `address`, `label`, `ephemeralKey` and `gamma`
  for outputs of watched destinations. It also takes a new `include_unsafe`
  query option (default `false`) that lists unconfirmed outputs of
  transactions this wallet did not create, such as a payment to a watched
  destination still in the mempool.
- The watch-only balance of transaction-storage wallets now includes the
  amounts of outputs paid to scripts imported with `importblsctscript`
  (such as HTLCs) whose amount is recovered through the imported nonce.

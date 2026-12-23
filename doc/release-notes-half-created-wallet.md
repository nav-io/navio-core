## Wallet

- A wallet file with wallet flags but no keys, which an interrupted wallet
  creation can leave behind (for example of `createwallet` with `blsct=false`),
  no longer crashes `naviod`. `loadwallet` and `restorewallet` now return an
  error, on every chain, and write no keys or flags to the file. If such a file
  is one of the node's startup wallets, the node does not start: remove or
  replace the file, or drop its `wallet=` setting. Blank wallets and wallets
  with private keys disabled are unaffected.

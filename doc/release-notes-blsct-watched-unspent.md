## Wallet

- `listunspent` now reports `address` and `label` for coins of destinations
  added with `importblsctdestination`, under their import label, and filtering
  by such an address returns them.
- `listunspent` reports `solvable: true` for the wallet's own BLSCT coins in
  every wallet. It reported `false` for coins listed from a stored transaction:
  all of them in wallets storing full transactions (`storage_output=false`), and
  in wallets storing outputs those such as the change of their own sends.
  Watch-only BLSCT coins stay not solvable.
- `listreceivedbyaddress` and `listreceivedbylabel` no longer crash the node on
  a wallet without BLSCT keys that watches a script which confidential outputs
  pay.

## Wallet

- On BLSCT wallets storing outputs (`storage_output=true`), `listtransactions`,
  `listsinceblock`, `gettransaction`, `listreceivedbyaddress` and
  `getreceivedbyaddress` now leave out the change of a send made by another copy
  of the same wallet when it is mined in one block transaction with a send of
  this wallet.
- A payment to a change address is now listed by `listtransactions`,
  `listsinceblock` and `gettransaction` when the wallet still stores its range
  proof, as it does for staked coins. It was hidden before.

## Wallet

- In an output-storage wallet (`storage_output=true`), `-walletnotify` replaces
  `%s`, in the notification for a stored output, with the txid of the
  transaction carrying it, or with the full output id if that is unknown. It
  used to pass a shortened `COutPoint(...)`, whose parentheses made a command
  with an unquoted `%s` a shell syntax error. When the staker merges a send of
  the wallet with others, the notification for its change carries the txid of
  the block transaction, which `gettransaction` refuses unless that transaction
  also pays the wallet.

- `gettransaction` with a `txid` of all zeros is an unknown transaction id. It
  used to match the outputs that record no transaction.

- `gettransaction` on an output-storage wallet no longer answers with a
  top-level `txid` that it refuses when asked for it, such as the block
  transaction holding the change of a send the staker merged into it. It then
  returns the hash that was given.

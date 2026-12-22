## Updated RPCs

- In an output-storage wallet (`storage_output=true`), some entries are
  received outputs that the wallet holds without the transaction that created
  them (`"output_storage": true`): payments from others and staking rewards.
  These entries used to carry the output id under `txid`, a copy of their
  `outid` and not a transaction id. They now report the transaction that
  carries the output:
  - while unconfirmed, the mempool transaction;
  - once confirmed, the block transaction.

  The two can differ when the staker merges the send into a block transaction,
  so the `txid` of an unconfirmed entry can change when it confirms. `outid`
  still names the output. This applies to `listtransactions`, `listsinceblock`
  and `listpendingtransactions`.

  Rows written by older versions get their `txid` from their block on the
  first load. An entry still omits `txid` when its row records none, for
  example a confirmed row whose block is pruned. `gettxfromoutputhash` (or
  `getoutputinfo` with `-outindex`) finds the transaction from the `outid`.

- `listreceivedbyaddress` lists only transaction ids under `txids`. It used to
  mix in the output ids of such outputs. A new `outputs` array lists the output
  ids received with the address. The two arrays may repeat entries and are not
  aligned with each other.

- `gettransaction` accepts the `txid` of such an entry as well as its `outid`.
  Looked up by `txid`, it reports what that transaction paid to this wallet:
  - It leaves out outputs the listings do not show as received, such as the
    change of a send of ours that the staker merged into a block transaction.
  - A transaction that only carries such outputs is "Invalid or non-wallet
    transaction id", as before.

  Its top-level `txid` is the transaction the matched outputs share, also when
  looked up by `outid`. It falls back to the hash it was given only when their
  rows record none.

- `listunspent` on an output-storage wallet lists the change of the wallet's
  own sends once. It used to list it twice, once without an `address`, so the
  listed amounts summed to more than the balance. Every BLSCT coin is now listed
  with its address and recovered amount.

- `listunspent` on an output-storage wallet no longer lists the outputs of a
  transaction that is neither confirmed nor in the mempool (for instance a
  send that expired from the mempool or was never relayed), even with
  `include_unsafe`. They were listed as unsafe 0-confirmation coins although
  no balance counts them; the full-transaction path never listed such coins.

## GUI

- The amount available to send no longer counts the change of the wallet's
  own unconfirmed or confirmed sends twice on an output-storage wallet.

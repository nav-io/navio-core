## Updated RPCs

- `getblsctrecoverydata` and `getblsctrecoverydatawithnonce` accept, on an
  output-storage wallet (`storage_output=true`), the `txid` of a transaction the
  wallet does not hold but whose outputs it has stored, such as the `txid` the
  listing RPCs show for a received output. They list every stored output that
  records that transaction, own change included, which `gettransaction` does not
  count. A stored output does not keep its index in the transaction, so its
  `vout` is 0, also when looked up by output id. Such a `txid` refuses a `vout`
  argument: pass the output's id to get one output.

- `getblsctrecoverydatawithnonce`, given an output id, reports the transaction
  carrying the output under `txid`. It used to repeat the output id, which it
  still does for a stored output whose transaction is not known. The reported
  `txid` can be one `gettransaction` refuses, such as the block transaction
  holding the change of a send the staker merged into it; the output id still
  works there.

- `getblsctrecoverydatawithnonce`, given an unknown 64-character id, now fails
  with "Transaction or outpoint not found in wallet" (error code -8) instead of
  "Transaction decode failed" (error code -22).

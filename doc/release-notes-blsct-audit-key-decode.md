## Updated RPCs

- On an audit-key (watch-only) BLSCT wallet, `decodeblsctrawtransaction` now
  decodes a transaction paying that wallet, leaving `spending_key` out of its
  outputs. It used to fail with a generic error (-1) carrying an internal
  message.
- On such a wallet, `createblsctbalanceproof` and `deriveblsctspendingkey` now
  fail with `RPC_WALLET_ERROR` (-4) and a message saying it has no private spend
  key, instead of that same generic error.

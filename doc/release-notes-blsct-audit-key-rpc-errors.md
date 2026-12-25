## Updated RPCs

- On an audit-key (watch-only) BLSCT wallet, `createtoken`, `createnft`,
  `minttoken`, `mintnft`, `consolidate`, `signblsctoutput`, `aggregatesend`,
  `replycandidate`, `broadcastorder`, `replyquote`, `acceptquotewallet`,
  `stakelock`, `delegatestake`, `stakeunlock`, `redelegatestake` and
  `compounddelegations` now fail with `RPC_WALLET_ERROR` (-4) and a message
  saying it has no private spend key, before doing anything else. They used to
  fail with other errors such as "Not enough funds available" or "Private keys
  are disabled", `consolidate` returned an empty list, `compounddelegations`
  could return null, and the staking calls could add address book entries first.
- `listblsctunspent` now reports `spendable` and `signable` as false for every
  output of such a wallet. `createblsctrawtransaction` and
  `fundblsctrawtransaction` still accept these outputs for cold signing, so a
  client building an unsigned transaction must not filter them on `spendable`.
- `aggregatesend`, `sendtoaddress`, `sendtoblsctaddress` and the token and NFT
  sends no longer crash the node when called on a non-BLSCT wallet without BLSCT
  keys. A non-BLSCT wallet is refused with `RPC_WALLET_ERROR` (-4).
- On a locked wallet, `createtoken`, `createnft`, `minttoken`, `mintnft`,
  `aggregatesend`, `broadcastorder`, `replyquote`, `deriveblsctspendingkey` and
  `getblsctseed` now fail with `RPC_WALLET_UNLOCK_NEEDED` (-13). They used to
  fail with internal errors, report insufficient funds or blame the address, and
  `replyquote` discarded the pending request.
- On a locked wallet, `stakelock`, `delegatestake`, `stakeunlock`,
  `redelegatestake` and `compounddelegations` now ask to unlock before writing
  address book entries. `compounddelegations` fails with
  `RPC_WALLET_UNLOCK_NEEDED` (-13) even when there is nothing to compound, where
  it used to return null.

## Wallet

- BLSCT wallets now keep a privacy score for each of their coins, in bits:

      privacy_bits(coin) = log2(foreign inputs + 1) + min(privacy_bits(own inputs))

  where the foreign inputs are the inputs of the transaction that created the
  coin that are not coins of this wallet, and the own inputs are those that
  are. A coin received from someone else (including a coinbase or staking
  reward) scores 0: its sender knows it. The change of an ordinary send
  scores the lowest of the coins it spends. A coin served as a cover
  candidate that comes back out of another wallet's aggregate adds
  log2(foreign inputs + 1) to the score it had, so serving covers raises
  scores. Every coin of ours that a transaction spending one of our coins
  creates takes the same score, including a payment to us that another
  wallet's aggregate merged with our served cover.
- The score is computed from the transaction as it was relayed: the send
  this wallet committed, the aggregate it joined, or the transaction as it
  reached the node's mempool. That is what an observer of the network saw.
  A later form of the transaction never raises a score: a block transaction
  the staker merged our send into keeps the score the send gave (mempool
  watchers had already seen the send alone), and another relayed form can
  only lower it. A coin whose transaction this wallet first sees in a block
  (a rescan of a new wallet, a node that was offline or runs `-blocksonly`,
  or a transaction that never reached the node's mempool) counts only its
  own inputs, and only for change and a served cover coming back; any other
  coin of ours in it, such as a payment from a send the staker merged into
  the same block transaction, scores 0, and so does change from spending
  such a payment in the same block transaction. It is stored with the coin,
  for both output-storage and full-transaction wallets; the storage format
  is backward compatible.
- The score is meant never to overstate the ambiguity, with two known
  exceptions. A coin's score is not recomputed when the score of a coin it
  descends from drops later (a lower-scoring relayed form of the parent's
  transaction); only a relayed form of the coin's own transaction lowers
  it, and a block sync or a rescan keeps it. And a payer who knows the
  address and amount of one of our coins can copy a served cover's return,
  with the `candidate` memo, if the staker merges the payer's send into the
  block transaction that holds our send spending that coin: the copy is
  then taken for the coin coming back and scores as the coin did, not 0.
- The score measures ambiguity towards an outside observer only. The
  parties to an aggregate know more: the wallet that merged a served cover
  knows which input was the cover, and a cover's server knows which outputs
  return its coin. A score does not hide a coin from them.
- `listblsctunspent` and `listunspent` (for BLSCT coins) report it as
  `privacy_bits`, a number with three decimals, or `null` when it is unknown.
  Coins synced before this version, and coins whose transaction spends such
  a coin, are unknown until `rescanblockchain` is run. A rescan sees every
  transaction in a block, so it fills them in from our own inputs only: a
  coin that was mixed with other wallets' inputs while it was relayed gets a
  lower score than it would have got live, often 0.

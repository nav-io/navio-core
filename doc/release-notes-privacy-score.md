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
- BLSCT sends now prefer funding a payment from coins of similar scores, as
  the change scores the lowest coin spent: coins are grouped by whole bits
  (`floor(privacy_bits)`, unknown scores lowest), and if one group can fund
  the send alone the lowest such group is used, spending the least private
  coins first and keeping well-mixed ones. "Alone" means more than the
  amount plus 1 NAV, a margin for the fee; a token send applies the same
  margin in token units, where it only makes the preference a little more
  cautious. A group counts only if it can fund the send within the
  transaction input limit, and an unconfirmed coin whose chain of mempool
  transactions is already at the ancestor or descendant count limit
  (`-limitancestorcount`, `-limitdescendantcount`) does not count towards
  it: the change of repeated sends stays in its group, and would otherwise
  chain until the mempool refused the next send. Otherwise coins are
  selected as before (largest first), and a send that the chosen group
  cannot build is rebuilt with that plain selection, so the preference does
  not make a send fail that the plain selection would fund. A send can
  still be refused at broadcast for a reason the selection does not check,
  such as the mempool's chain size limits, as a plain send can. It can
  spend many small coins of a low group
  (staking rewards, say) where one large coin would do, with the fee and
  size that come with them. Staking, token creation, minting and
  consolidation select coins as before.
- A token send picks its token coins and the native coins paying its fee
  separately, each from its own lowest group, so the token change can score
  0 even when a better-mixed native coin could have paid the fee. The fee
  coins are gathered in wallet order only until they reach 1 NAV, so the
  preference sees few of them (usually one) and barely applies there.
- `sendtoblsctaddress`, `sendtokentoblsctaddress`, `sendnfttoblsctaddress`,
  `aggregatesend` and, on BLSCT networks, `sendtoaddress` (which forwards
  it to `sendtoblsctaddress`) take a new `min_privacy` argument (bits, up to three
  decimals): only coins with `privacy_bits` at least that are spent, coins
  of unknown score are not, and a send they cannot fund fails with
  "Insufficient funds with privacy_bits >= X". For a token send the floor
  applies to the coins paying the fee too. Serving cover candidates
  (`replycandidate`, `-servecandidates`) is unaffected.

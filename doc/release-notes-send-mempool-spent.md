## Wallet RPC

- When building a BLSCT transaction, the wallet now leaves out coins that a
  mempool transaction already spends, even if it has not processed that
  transaction yet (an aggregate that used a coin the wallet had served as a
  cover candidate, say). Before, the send failed with
  `Transaction broadcast failed: insufficient fee, rejecting replacement`, or,
  when it paid a higher fee rate, could replace the other transaction. This
  covers the send, token, NFT, mint, stake and unstake RPCs, `aggregatesend`
  and `consolidate`.

  When the other coins cannot fund the call, it fails as it would for lack of
  funds (or of staked coins, or of the minimum stake), and `consolidate` returns
  fewer ids, possibly none. A stake operation that succeeds without a staked
  commitment left out this way writes a line to the wallet log.

  A conflict is still possible with a transaction accepted while the send is on
  its way out, or already mined in a block the wallet has not processed.

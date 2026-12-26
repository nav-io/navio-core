Mempool
-------

- When a block on a BLSCT chain is disconnected, the transactions it confirmed
  now go back to the mempool one by one. Before, the node put back the single
  combined transaction the block held, and if the mempool refused it, every
  transaction in it was dropped, along with the unconfirmed transactions that
  spent their outputs. This happened when one transaction in the block spent
  another's output, when the combined transaction was over the standard size
  limit, and when the new chain had confirmed only some of them.
- The node knows what a block's combined transaction was built from when those
  transactions were still held in its mempool as the block arrived, and only for
  recent blocks (bounded by `MAX_REORG_COMPONENT_LISTS` = 100 blocks and
  `MAX_REORG_COMPONENT_BYTES` = 20 MB of serialized transactions, roughly 50–60
  MB in memory). It forgets on restart. When it did not know every transaction,
  it puts the combined transaction back, as before.

Wallet
------

- Until the transactions confirm again, a wallet with `storage_output=false` can
  list the block's combined transaction next to the returned ones, and after a
  restart its change may show as pending.
- A wallet restored from its seed that stores outputs only (the default) keeps
  only the combined transaction as its record of a returned send, so
  `gettransaction` does not find the send by its own txid. Its change shows as
  pending until it confirms. If the next block confirms everything the combined
  transaction held, the combined one stays the only record afterwards too.
- Until the transactions confirm again, received totals with `minconf=0` can
  count a returned receive twice.
- A swap in a `storage_output=false` wallet can show the swap's whole fee as its
  own after a reorg, and can keep showing it if a block with other transactions
  confirms it.
- `abandontransaction` on a block's combined transaction no longer stops the
  node when an unconfirmed transaction spends one of its outputs.

Wallet
------

- A `replyquote` that fails, for instance because the wallet holds too little of
  the token it would pay, now leaves the request pending, so it can be retried
  by hand until it expires or, when the list of pending requests is full, a
  newer request takes its place. Before, the failure discarded it and a retry
  reported "no pending request with that uuid". `listpendingquoterequests` no
  longer lists expired requests.

- `navio-p2pmsg` still answers each request only once. A request whose reply
  failed stays pending and the daemon passes over it; answer it with
  `replyquote`. While the wallet is locked or not loaded, it tries none.

- A request with an invalid reply key is ignored.

- A broadcast that is refused without a reason, from `acceptquotewallet`,
  `aggregatesend` or an ordinary send, now says why, such as "Transaction
  already in block chain".

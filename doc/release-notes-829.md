Wallet
------

- BLSCT wallets answer balance and listing RPCs much faster on large
  wallets. `getwalletinfo`, `getbalances`, `listblsctunspent`,
  `liststakingrewards`, `listaddressgroupings`, `listreceivedbyaddress` and
  `listsinceblock` no longer re-derive the ownership keys of every output on
  every call, and use the amounts already stored for outputs instead of
  recovering them again. `listtransactions` builds only the entries in the
  requested `count`/`skip` window. (#829)

- Loading a BLSCT wallet is faster: stored transactions are no longer
  subgroup-checked point by point, as their ids vouch for them. Loading now
  also derives the ownership keys of the wallet's outputs once, in parallel
  on up to `-par` threads, so the first RPCs after startup are fast too;
  the debug log reports how long that took. (#829)

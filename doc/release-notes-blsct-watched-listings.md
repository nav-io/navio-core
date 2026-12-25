## Wallet

- A BLSCT wallet storing outputs (`storage_output=true`) now includes watch-only
  coins in `listunspent`, as other wallets do. They are not spendable.
- Destinations added with `importblsctdestination` are now reported by
  `listreceivedbyaddress` and `listreceivedbylabel` when watch-only addresses
  are included, under their import label, and are accepted by
  `getreceivedbyaddress` and `getreceivedbylabel`.
- `getreceivedbyaddress` and `getreceivedbylabel` have no watch-only option and
  always count watched destinations, so an existing total can grow:
  `getreceivedbylabel ""` includes those imported without a label.

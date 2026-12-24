## Wallet

- `getreceivedbyaddress`, `getreceivedbylabel`, `listreceivedbyaddress` and
  `listreceivedbylabel` now report NAV only. They counted received token and NFT
  outputs as NAV, so receiving 7 units of a token was reported as 7.00000000
  NAV. Token and NFT outputs no longer count towards amounts or confirmations,
  and `listreceivedbyaddress` no longer lists them under `txids` or `outputs`.
  An address or label that received only tokens or NFTs no longer gets a row
  from `listreceivedbyaddress` or `listreceivedbylabel` unless `include_empty`
  is set.

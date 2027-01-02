## Updated RPCs

- A BLSCT address that encodes the identity (the point at infinity) for its view
  or spend key is no longer a valid address. `validateaddress` reports it as
  invalid, and `setlabel` and the other RPCs taking an address refuse it. RPCs
  that reported "BLSCT address has null keys" now report "Invalid BLSCT
  address", and the staking RPCs report "Invalid reward_address" for such a
  `reward_address`.
- `getblocktemplate` refuses a `coinbasedest` or `coinbasefeedest` that is not a
  valid address with "invalid coinbase destination" or "invalid coinbase fee
  destination". Such a request already failed with another error when it would
  have paid to that address; a `coinbasefeedest` with a zero share was accepted.
- `getblsctrecoverydatawithnonce` and `deriveblsctonetimekey` refuse the
  identity as the nonce or ephemeral public key.

## Wallet

- A label stored for such an address is no longer loaded, so it is not listed
  and not shown on any transaction. The wallet still loads, and the record stays
  in the wallet file.

## libblsct

- `decode_address` fails for such an address.
- `encode_address` fails for such a key, and for bytes which are not two valid
  points.
- `derive_sub_address` and `gen_dpk_with_keys_acct_addr` return `nullptr` for an
  identity spending public key.

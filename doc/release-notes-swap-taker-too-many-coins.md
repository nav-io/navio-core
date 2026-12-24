Swaps paid with many coins
--------------------------

The maker of a swap quote pays the fee of the whole swap, with room for only a
few coins on the taker's side. `acceptquotewallet` used to build a swap that
paid with more coins anyway, and the network refused it with
`blsct-fee-below-min`.

It now refuses before sending anything, and says what to do. If your coins are
too many, combine them first and accept the same quote again while it has not
expired (see `order_expiry` in `listquotes`).

- For NAV, use `consolidate`. It costs a fee paid from the same coins, so a
  payment of nearly your whole balance may no longer be possible afterwards.
- For a token, send at least the amount the swap pays to your own address, in
  one `sendtokentoblsctaddress`. A smaller send may spend only one coin and
  combine nothing. The send needs NAV for its fee.

If the quote itself pays too little fee, choose another one.

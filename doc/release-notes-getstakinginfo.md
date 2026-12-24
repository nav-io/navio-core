## New RPCs

- `getstakinginfo` reports the state of proof of stake on confidential (BLSCT)
  networks, and needs no wallet: whether the next block must be proof of stake,
  the number of staked commitments, the target and difficulty of the next
  proof-of-stake block, the minimum stake, and the targeted and measured block
  spacing. Staked amounts are confidential, so it cannot report the total amount
  staked, and the number of commitments is not a measure of staking weight.

## Tests

- blsctregtest accepts `-blsctlastpowheight=<n>` to move the last proof-of-work
  height.

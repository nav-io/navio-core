Consensus
---------

- Proof-of-stake blocks can be required to commit to their proof's `phi`
  (the set-membership image point of `posProof`) in the coinbase, so that the
  block hash binds the full proof. The rule has an activation height,
  `nPoSPhiCommitmentHeight`. **On mainnet it activates at height 132300,
  expected around 2027-01-15** (block spacing drifts, so the date is
  approximate). It is not yet set on testnet or signet. On
  `blsctregtest` it is active from genesis, and `-posphicommitheight=<n>`
  (debug option, `blsctregtest` only) moves it. (#853)

- From the activation height, the coinbase of a proof-of-stake block must
  carry exactly one zero-value output, with no BLSCT data, whose
  `scriptPubKey` is the 38-byte script `OP_RETURN 0x24 "phic" H`, where
  `H = SHA256d(0x18 "NAVIO_POS_PHI_COMMITMENT" || phi)` over the compact-size
  length-prefixed tag and the 48-byte compressed `phi`. The output is not
  signed and does not change the coinbase balance. Older nodes see it as an
  ordinary unspendable output. (#853)

Stakers
-------

- Upgrade `naviod` and `navio-staker` before mainnet height 132300
  (around 2027-01-15). From that height, upgraded nodes reject blocks without
  the commitment with `bad-cb-pos-phi-commitment-missing`, so a staker still
  running an older release stops producing accepted blocks. Upgraded nodes'
  blocks remain valid to older nodes. (#853)

- `getblocktemplate` reports a new field, `pops_phi_commitment`. While it is
  true, the request must include the `phicommit` rule (for example
  `{"rules": ["phicommit"]}`), and the template's `rules` contain
  `!phicommit`. A staker that does not send the rule gets an error from
  `getblocktemplate` instead of a template. `navio-staker` sends it and adds
  the commitment. Third-party stakers that build blocks from
  `getblocktemplate` must append the output described above, then recompute
  `eta_fiat_shamir` over the changed transactions before building the proof.
  See the `getblocktemplate` help for the exact steps. (#853)

- A node that connected blocks above the activation height before it
  enforced the rule does not check them again. Restart it with
  `-reindex-chainstate` to reconnect them under the rule. (#853)

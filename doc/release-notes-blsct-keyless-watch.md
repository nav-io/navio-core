## Wallet

- A BLSCT wallet without a view key (created blank, or with private keys
  disabled) watching a destination added with `importblsctdestination` could
  stop the node, and several of its read RPCs failed. Both are fixed.

P2P and network changes
-----------------------

- A peer that sends a block or compact block whose proof of stake does not
  decode is now disconnected, and its address discouraged, as for an invalid
  block. Before, the message was only logged. This does not apply to a proof
  that fails on its number of rounds. Manual and `noban` peers are kept, and
  other messages that fail to decode are handled as before.

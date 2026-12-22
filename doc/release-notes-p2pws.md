P2P and network changes
-----------------------

- `naviod` now also accepts WebSocket P2P connections on its regular P2P port,
  so browser-based clients can connect without a separate listener. The node
  tells WebSocket clients apart from v1 and v2 peers by their first bytes
  (`GET ` for the HTTP upgrade request). This is on by default and can be
  turned off with the new `-p2pws=0` option. The P2P port is advertised with
  `NODE_P2P_WS` and `wsendpoint` when a P2P listener is not loopback-only and
  neither `-p2pwsexternal` nor a non-loopback `-p2pwsbind` names another
  endpoint. Addresses that `-whitelist` grants permissions are not offered
  WebSocket on the P2P port, since a WebSocket peer never gets address-based
  permissions. `-p2pwsbind` keeps working as before, and `-p2pwsexternal` no
  longer requires it. See `doc/p2p-encrypted-messaging.md`.

- Outbound v2 (BIP324) connections never open with a key encoding that starts
  with `GET `, so a responder accepting WebSocket on its P2P port can never
  mistake them for a WebSocket client.

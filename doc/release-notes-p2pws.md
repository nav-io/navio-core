P2P and network changes
-----------------------

- `naviod` now also accepts WebSocket P2P connections on its regular P2P port
  (onion binds included), so browser-based clients can connect without a
  separate listener. The node tells WebSocket clients apart from v1 and v2
  peers by their first bytes (`GET ` for the HTTP upgrade request). This is on
  by default and can be turned off with the new `-p2pws=0` option. The P2P
  port is advertised with `NODE_P2P_WS` and `wsendpoint` when a P2P listener
  that accepts WebSocket is not loopback-only and neither `-p2pwsexternal` nor
  a non-loopback `-p2pwsbind` names another endpoint; the port announced to a
  peer is the one of the address the node advertises to it, so `-externalip`
  with a port and NAT-PMP mappings carry over. `-p2pwsbind` keeps working as
  before, and `-p2pwsexternal` no longer requires it. See
  `doc/p2p-encrypted-messaging.md`.

- A WebSocket peer never holds permissions. WebSocket is therefore not
  offered on the P2P port on a `-whitebind` that grants any permissions, nor
  to addresses that `-whitelist` grants permissions; those connections are
  always plain P2P, and such a `-whitebind` port is never advertised as a
  WebSocket endpoint. Use `-p2pwsbind` for WebSocket clients there. With
  `-p2pwsexternal` naming a proxy in front of the P2P port, a `-whitelist`
  entry covering loopback logs a startup warning.

- Browsers apply no same-origin policy to WebSocket, so any web page could
  otherwise open a P2P session to a node on the visitor's own machine or LAN.
  On the P2P port, upgrade requests that carry an `Origin` header (which
  browsers always send) are therefore refused from loopback and private
  addresses (everything that is not publicly routable: RFC 1918, link-local,
  unique-local IPv6, CGNAT and so on), from CJDNS addresses, and from this
  machine's own addresses, public ones included (a page dialling the
  machine's public IPv6 address connects from it). A browser on another LAN
  device with its own public IPv6 address cannot be told apart from a public
  peer. Most clients that are not browsers send no `Origin` and are
  unaffected. The new `-p2pwsallowlocalorigin` option accepts them anyway,
  e.g. for a reverse proxy on the same machine or LAN that forwards browsers
  to the P2P port, for browsers reaching an onion bind through Tor, or for a
  non-browser client on a local address that sends `Origin`. It does not
  affect `-p2pwsbind`, which is opt-in already.

- On the P2P port a refused or malformed upgrade request is closed without a
  reply, rather than with `400 Bad Request`, so a plain HTTP probe gets no
  HTTP answer. A complete, valid upgrade request is still answered with
  `101 Switching Protocols`.
  `-p2pwsbind` listeners still answer `400`.

- Several WebSocket pings that arrive in one read are answered with a single
  pong (for the last of them, as RFC 6455 allows) and one write, so a ping
  flood no longer costs a `send()` per ping. This applies to `-p2pwsbind`
  listeners too.

- Outbound v2 (BIP324) connections never open with a key encoding that starts
  with `GET `, so a responder accepting WebSocket on its P2P port can never
  mistake them for a WebSocket client.

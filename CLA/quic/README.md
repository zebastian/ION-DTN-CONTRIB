# QUIC Convergence Layer Adapter (quiccla)

A Bundle Protocol v7 convergence layer adapter that carries bundles over
QUIC, implementing the **QUICCL** protocol of
[draft-caini-dtn-quiccl](https://datatracker.ietf.org/doc/draft-caini-dtn-quiccl/)
(QUICCLv1). Built on [ngtcp2](https://github.com/ngtcp2/ngtcp2) with the
**GnuTLS** crypto backend: ngtcp2 0.12, which Ubuntu 24.04 carries, or 1.x,
the calls that 1.0 renamed being chosen by `NGTCP2_VERSION_NUM`. Both pass
the tests: 0.12.1, and ngtcp2's main branch of 2026-12-05 (1.26.90).

QUICCL sessions are **peer-symmetric**: once established, either peer may send
bundles over the connection regardless of which peer opened it.

`quiccla` is the convergence-layer daemon. It binds a UDP socket, accepts
connections (demultiplexed by connection ID) and injects the bundles they
carry into ION; it also opens connections for the egress plans that cite
`quic` outducts and drains those outducts, transmitting over the session to
that node, and drains the `quic` outducts that no plan cites, which a shaper
or tunnel CLA hands its bundles on to, sending each bundle to the node its
plan named. An established session to a node is reused for both directions,
whether `quiccla` accepted it or opened it.

## Protocol

- **ALPN** `quicclav1`, default **UDP port 4560**. TLS 1.3 is mandatory and is
  part of the QUIC handshake (no separate contact header).
- **Stream 0** carries all signalling: `SESS_INIT`, `KEEPALIVE`, `SESS_TERM`,
  `MSG_REJECT` (raw big-endian fields, no CBOR).
- **MSG_REJECT** (draft 4.11, Table 8): a message out of place is rejected as
  "Unexpected" (0x03) and one of an unknown type as "Unknown" (0x01), on the
  stream it came on (on stream 0 if that is one of this node's data streams,
  whose transfers it cannot be put between). On stream 0 a misplaced
  `SESS_INIT`, `XFER_ACK` or `XFER_REFUSE` is passed over and the session
  goes on; anything else - an unknown type, whose length is unknown too, or
  signalling on a data stream - leaves nothing after it readable, so the
  connection is closed once the peer has the rejection. A rejection received
  is logged and never answered; it ends the session only when it names
  `SESS_INIT`, `XFER_SEGMENT` or `XFER_ACK`, without which the two ends no
  longer agree about the session.
- **Reliable service (default):** bundles are sent as `XFER_SEGMENT` messages
  on the client-initiated data streams. Each bundle is segmented to the peer's
  negotiated Segment MRU, carries a per-direction Transfer ID and START/END
  flags, and is acknowledged with a cumulative `XFER_ACK`. A bundle counts as
  sent only once the peer acknowledges its END segment; if the session fails
  first - an outage longer than the idle timeout, say - the bundle goes back to
  ION, which forwards it again on a new session. Bundles are mapped
  to one of four priority streams (4 = expedited, 8 = normal, 12 = bulk,
  16 = no priority) by the bundle's ECOS ordinal.
- **Transmission window:** the sender does not wait for one bundle's
  `XFER_ACK` before it sends the next. Up to 64 transfers may await
  acknowledgement on a session at once, sent one after another on one data
  stream through a transmission ring of 256 KiB (`-W` changes both); a
  bundle for another priority stream waits until the window drains. A
  sender frames a bundle into the ring as QUIC acknowledges what it held,
  so a bundle may be larger than the ring, and an `XFER_ACK` of a transfer
  settles every transfer before it. A session that settles
  nothing for twice the idle timeout is ended, and its bundles go back to
  ION. An `XFER_REFUSE` hands the refused bundle back to ION, to be offered
  again, unless its reason is "Completed": the peer has the bundle already,
  so it counts as sent. Each refusal is logged with its reason. The peer's
  answers on this node's data streams are read apart from the peer's own
  transfers on its streams: QUIC orders each stream but not the streams
  between them, so in one buffer an answer could split a segment.
- **Reception in fixed memory:** a session gathers the transfer it is
  receiving into an acquisition window (256 KiB, `-M`) and hands it to ION
  a window at a time, so a bundle may be larger than any buffer the session
  has. The window is taken as the session is set up, as this node sends its
  `SESS_INIT`; a node that can't have it turns the session down with
  `SESS_TERM` "Resource exhaustion". `SESS_INIT` advertises the real
  Transfer MRU: by default what ION will accept, the node's inbound ZCO
  budget, logged at start-up. A transfer past it is refused with
  `XFER_REFUSE` "No Resources" at its START segment, before any of it is
  acquired, and its other segments are passed over. A session receives one
  transfer at a time: a peer that keeps its transfers on one stream at a
  time, as `quiccla` does, never notices, while a transfer begun on another
  stream while one is under way is refused "No Resources" too.
- **Delivery thread:** the I/O thread never waits for ION. A full window
  goes to a delivery thread, which hands it to ION's acquisition and waits,
  if need be, for reception space; meanwhile the stream's octets wait in a
  backlog of twice the window, the credit the peer has on the stream, and
  the credit is given back only as they are parsed into the window. ION's
  congestion so reaches the peer as QUIC back-pressure on that stream
  alone, while the session's signalling, its other streams and every other
  session go on. A transfer's END is acknowledged once ION has the bundle.
- **Signalling in fixed memory:** stream 0's send ring (2 KiB) and receive
  buffer (4 KiB) come with the connection. A peer that draws `MSG_REJECT`s
  or keepalives faster than it acknowledges them has the excess dropped,
  logged once, while room is kept for the `SESS_INIT` and `SESS_TERM`; a
  signalling message longer than 4 KiB closes the connection.
- **Unreliable service in fixed memory:** a datagram bundle is reassembled
  in a 64 KiB buffer taken with the session and handed to the delivery
  thread; one declared larger, or one that comes while ION still takes the
  last, is dropped and logged once. A sender queues a bundle's datagrams 64
  at a time.
- **Pacing:** packets leave at the congestion controller's rate (ngtcp2's
  pacing: BBR sets a rate of its own; CUBIC and Reno set none, so it is the
  window per round trip times 1.25), at most one send quantum (64 KiB for
  CUBIC) at a time, rather than a congestion window's worth in one burst.
  Not before the first RTT sample, though: until then ngtcp2 before 0.14
  would pace on its 333 ms initial RTT and hold the handshake back (see
  "Latency").
- **Unreliable service (`quiccla -u`):** bundles are segmented and sent as QUIC
  DATAGRAM frames (RFC 9221), without acknowledgement; a lost segment leaves
  the transfer incomplete (dropped), as befits a best-effort service.
- **Empty transfers:** a transfer that declares no data is no bundle, and
  handed to BP it would abort the daemon in an assertion. It is refused with
  `XFER_REFUSE` "Not Acceptable" at its START segment, the rest of its
  segments are passed over, and the session goes on; over the unreliable
  service, which has no refusal, it is dropped. Either is logged
  (`got an empty transfer`).
- **Session limit:** at most `-L` sessions (default 64) are open at once. A
  peer that connects past it is told `SESS_TERM` "Busy" in place of a
  `SESS_INIT`, which says come back later; past 8 more its handshake is not
  even begun, and no session is opened to a peer. At most 4 sessions from
  one address may be negotiating at once, so that one address cannot hold
  every slot with handshakes it never completes.
- **Keepalive / termination:** an idle session emits `KEEPALIVE` at the
  negotiated interval; shutdown performs a `SESS_TERM` exchange. With `-I`, a
  session that has carried no transfer for that long is ended with
  `SESS_TERM` "Idle timeout" (keepalives would otherwise hold it up for as
  long as both nodes run). Once both `SESS_TERM`s are out the connection is
  closed with a `CONNECTION_CLOSE` as soon as the peer has ours, and so is a
  connection that failed (one whose bundles went unacknowledged, say), unless
  QUIC has closed it already: the peer need not wait out its idle timeout.
- **Session counts:** as a session ends, once its last bundles are reported,
  a memo gives what it carried: bundles sent (and the `XFER_SEGMENT` octets
  that carried them), handed back to BP and received, refusals and
  `MSG_REJECT`s each way, and keepalives each way.
- **Outages:** dials to a node back off as RFC 9174 4.1 has TCPCLv4 do: each
  failed dial doubles the wait before the next, randomized and at most 60 s,
  and only an established session resets it. A bundle that finds no session
  goes back to ION, and its outduct's sender waits before taking the next
  one: 1 s after the first failure, a second longer after each further one,
  at most 5 s. It logs the first failure of an outage only. A session the
  peer opens carries bundles as soon as it is up. Stopping `quiccla` cuts
  short both the wait for a handshake and that pause, since `bpStop` kills a
  convergence layer that hasn't ended 5 s after it was asked to.
- **The node at the far end:** a session `quiccla` opens is for the node its
  egress plan routes to that address (for an outduct no plan cites, the
  bundle's proximate node; see "Configuration"). If the peer's `SESS_INIT` names another
  node, or none, `quiccla` logs the address and both nodes, ends the
  session with `SESS_TERM` ("Init failure"), and counts the dial as failed, so
  the backoff above spaces out the next one. The draft (4.4.3) would let such
  a session be established, but only as one to the node it names, which the
  plan can't use: every bundle would dial a session of its own.
- **Node IDs:** a node is named by its node ID, in whatever scheme, as
  RFC 9174 4.6 has it and the draft follows; sessions, dials and their
  backoff are keyed on it, not on an `ipn` node number, so a peer named
  `dtn://peer-b/` is as routable as one named `ipn:2.0`, by a `dtn` plan (see
  "Configuration"). Two spellings of the same `ipn` node ID (`ipn:5`,
  `ipn:5.0`, `ipn:0.5.0`) name the same node; anything else is compared
  literally. A node ID longer than 127 octets is taken as none.
- **Who the peer is:** the node ID in `SESS_INIT` is the peer's own claim,
  and a session carries bundles to a node only once the peer's certificate
  vouches for it, or the operator trusts the claim (`-E`; see
  [Node ID authentication](#node-id-authentication)). A session the peer
  opened is otherwise inbound only: it delivers the peer's bundles, but
  this node routes none over it.

## Conformance to draft-caini-dtn-quiccl

| Area | Status |
|------|--------|
| ALPN `quicclav1`, port 4560, TLS 1.3 | implemented |
| SESS_INIT exchange + parameter negotiation | implemented |
| KEEPALIVE, SESS_TERM | implemented |
| Session limit, SESS_TERM "Busy" | implemented (`-L`, plus a per-address cap on sessions in negotiation) |
| MSG_REJECT (Table 8 codes, sent and received) | implemented |
| Reliable XFER_SEGMENT / XFER_ACK / XFER_REFUSE | implemented (REFUSE sent for an empty transfer, one past the Transfer MRU, or one begun on a second stream) |
| Transfer MRU (SESS_INIT) | advertised and enforced (`-M`; default the node's inbound ZCO budget) |
| Four-stream priority mapping (4/8/12/16) | implemented (by ECOS ordinal) |
| Unreliable service (QUIC DATAGRAM) | implemented (`-u`) |
| Notified service (datagram + per-segment ACK) | **not implemented** |
| Cross-bundle pipelining (multiple transfers in flight) | implemented (window of 64 transfers / 256 KiB per session by default, `-W`; on one stream at a time) |
| Session / transfer extension items | accepted and skipped (none emitted) |
| Peer node ID (4.4.1) | any EID scheme; sessions are keyed on the node ID, not on an `ipn` node number, and `ipn` and `dtn` plans alike route to it |
| Own node ID (4.4.1) | `ipn:N.0`, or any node ID `-N` gives |
| Peer node ID other than the one dialled (4.4.3) | session ended with `SESS_TERM` "Init failure" (the draft permits either) |
| Node ID that is no URI (4.4.1, "SHALL be a URI") | session ended with `SESS_TERM` "Init failure" |
| Node ID authentication (not in the draft) | RFC 9174 4.4.1 / 4.4.4.3 applied as local policy: certificate NODE-ID, `-E require` (default), `prefer`, `none`; client certificates requested |
| Certificate profile, key usage and EKU (not in the draft) | RFC 9174 4.4.2 / 4.4.4.1 applied as local policy: a certificate restricted to other purposes is refused, `-B` applies the 4.4.5 policy |
| Revocation (not in the draft) | RFC 9174 4.4.4.1 path validation against revocation lists, `-R` (RFC 5280 6.3); OCSP **not implemented** |

## TLS

`quiccla` requires a certificate (`-c`) and key (`-k`). It presents them when
it accepts a connection, and when a peer it connects to asks for them. It
verifies its peers against the system trust store or a CA file (`-C`): the
peer it connects to must present a certificate valid for the address it
dialled, and a peer that connects to it is asked for one, which must verify
if presented. `-n` disables verification (e.g. self-signed certificates), and
with it node ID authentication, the certificate profile and revocation.

### Node ID authentication

The draft leaves security to QUIC's TLS (Appendix A) and says nothing of
what a certificate has to do with the node ID a peer names in `SESS_INIT`.
Taken at its word, that name decides which node's bundles a session
carries, so any peer able to complete a handshake could name itself as some
other node and collect that node's traffic: the "BP Node Impersonation"
threat of RFC 9174 7.9, which the draft's security considerations leave out.
`quiccla` closes it as RFC 9174 does for TCPCLv4, whose certificate rules
the draft otherwise inherits:

- A certificate vouches for a node through a **NODE-ID**: a subjectAltName
  `otherName` of type id-on-bundleEID (OID 1.3.6.1.5.5.7.8.11) whose value
  is that node ID (RFC 9174 4.4.1), e.g. with OpenSSL
  `-addext "subjectAltName=DNS:host,otherName:1.3.6.1.5.5.7.8.11;IA5:ipn:2.0"`.
  Only the end-entity certificate counts, and only once it has verified.
- After the handshake, the node ID a peer names is checked against its
  certificate's NODE-IDs (4.4.4.3). If the certificate names other nodes
  only, the session is ended with `SESS_TERM` "Init failure", whatever the
  policy. If it names none, `-E` decides: **`require`** (the default, as
  RFC 9174 4.4.5 recommends) ends the session; **`prefer`** keeps it,
  unauthenticated; **`none`** does not check, and trusts the claim. A client
  that presents no certificate counts as one naming no node.
- A session this node opened carries bundles for the node its plan dialled,
  and the peer must name that node (see "The node at the far end" above). A
  session the peer opened carries bundles to the node the peer names only
  when its certificate authenticated that node, or under `-E none`;
  otherwise it is **inbound only**: it delivers the peer's bundles, but this
  node routes none over it, and dials the peer's own induct to reach it.
- `-n`, which verifies no certificate, implies `-E none`, as before this
  check existed; `-n -E prefer` keeps accepted sessions inbound only.
- Each session that comes up is logged with its peer and what was
  established, e.g. `session with 127.0.0.1:4561, node ipn:2.0 (node ID
  authenticated, bidirectional)`, and each one refused with the reason.

The parsing is TCPCLv4's: `quiccla` is built with CLA/tcpv4's
dependency-free units for node IDs (`tcpv4nodeid.c`) and for reading a
NODE-ID out of a certificate (`tcpv4x509.c`), taken from `CLA/tcpv4/src`
rather than copied; their unit tests and fuzz targets are tcpv4's.

### Certificate profile

A NODE-ID is only as good as the certificate that carries it, and a
certificate authenticates its holder only for what it was issued to do:
RFC 5280 4.2.1.12 forbids using one for a purpose its Extended Key Usage
leaves out, and chain validation alone does not check that. Without the
check, a mail certificate from a shared CA would authenticate a QUICCL peer,
NODE-ID and all. So `quiccla` applies the certificate profile of RFC 9174
4.4.2 to the peer's end-entity certificate, as 4.4.4.1 has it done, while
the handshake verifies it:

- RFC 9174 4.4.2 asks for less than one might assume: a certificate
  **SHOULD** carry `id-kp-bundleSecurity` (`1.3.6.1.5.5.7.3.35`), **MAY**
  carry `id-kp-clientAuth` and `id-kp-serverAuth`, and need carry no EKU
  at all. So it is usable when its EKU names the TLS purpose of the peer's
  role (`id-kp-serverAuth` from the server, the passive entity;
  `id-kp-clientAuth` from the client), `id-kp-bundleSecurity` or
  `anyExtendedKeyUsage`, or when it carries no EKU, which is logged as a
  deviation from 4.4.2. One whose EKU names none of those fails the
  handshake: it was issued for something else.
- `-B` sets the policy 4.4.5 recommends, that a certificate carrying an EKU
  name `id-kp-bundleSecurity` in it: `require` refuses one that does not,
  `prefer` (the default, since requiring it would refuse certificates in
  service) accepts it and says so, `none` asks only what RFC 5280 asks. A
  deployment issuing its own certificates should use `require`.
- A key usage that withholds `digitalSignature` is refused: every TLS 1.3
  cipher suite authenticates the peer by a signature (4.4.4.1, RFC 5280
  4.2.1.3). GnuTLS declines such a certificate itself, before this check;
  the check is the backstop.

Every `quiccla` both accepts sessions and opens them, so its own certificate
wants both TLS purposes; with OpenSSL 1.1.1+:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout node.key -out node.pem -days 365 -nodes -subj "/CN=host" \
    -addext "subjectAltName=DNS:host,otherName:1.3.6.1.5.5.7.8.11;IA5:ipn:2.0" \
    -addext "extendedKeyUsage=serverAuth,clientAuth,1.3.6.1.5.5.7.3.35" \
    -addext "keyUsage=digitalSignature"
```

### Revocation

RFC 9174 4.4.4.1 has the certification path validation of RFC 5280
performed, and whether the issuer has withdrawn a certificate is part of it
(RFC 5280 6.3). `-R <crlfile>` loads revocation lists (PEM) and turns the
check on; a revoked peer fails the handshake, logged as `peer's certificate
has been revoked by its issuer`. RFC 9174 names OCSP for this, which
`quiccla` does not do: a list is a file, which a disconnected node can be
given in advance, where an OCSP responder may be out of its reach. A `-R`
file that does not load **stops the daemon**, rather than leave the node
believing it checks revocation when it does not, and `-R` with `-n` is
refused for the same reason. So is a list that does not verify against the
trust anchors: one that no trusted CA signed would withdraw nothing they
issued. GnuTLS checks each list as it loads it, and takes one past its next
update, or one whose issuer may not sign lists, as not verifying either.

GnuTLS is the only ngtcp2 crypto backend currently packaged on common distros.
The TLS code is isolated behind `quictls.h`, so an OpenSSL or wolfSSL backend
can be added as a sibling `quictls_*.c` without touching the engine.

## Configuration

Duct name is `host[:port]` (default port 4560, UDP), an IPv6 address in
brackets: `[::1]:4560` (`::1` alone is taken whole, with the default port).
The daemon opens its connections from its induct's socket, so an induct on
an IPv4 address reaches IPv4 peers, and one on an IPv6 address IPv6 peers;
it sends no TLS server name for a peer named by its address (RFC 6066 3
leaves addresses out of it). Declare a `quic` induct
(its command starts the daemon) and a `quic` outduct per reachable peer; the
daemon drains the outducts, so their command is empty:

```
a protocol quic
a induct  quic '0.0.0.0:4560' 'quiccla -c server.pem -k server.key -C ca.pem'
a outduct quic 'peer.example:4560' ''
```

A peer is named by the neighbour of the egress plan that cites its outduct,
in whatever scheme: that node ID is what the peer's `SESS_INIT` is matched
against and what its certificate has to authenticate. An `ipn` plan
(`ipnadmin`'s `a plan 2 quic/peer.example:4560`) names `ipn:2.0`. ION routes
the `dtn` scheme by a plan whose neighbour is the node's ID, `dtn://name/`,
through the scheme's forwarder `dtn2fw`, so a node that reaches `dtn` nodes
declares that scheme and makes such plans with `bpadmin` or `dtn2admin`; a
peer that names itself `dtn://peer-b/` (and whose certificate's NODE-ID is
that) is then as reachable as one named `ipn:2.0`:

```
a scheme dtn 'dtn2fw' 'dtn2adminep'
a outduct quic 'peer.example:4560' ''
a plan dtn://peer-b/
a planduct dtn://peer-b/ quic peer.example:4560
```

or, in `dtn2admin`, `a plan peer-b x quic/peer.example:4560`. ION's wild-card
plans, whose neighbour ends in `~`, stand for many nodes and name none, so
`quiccla` serves no outduct only such a plan cites.

`quiccla` names its own node `ipn:N.0` in `SESS_INIT`, N being ION's node
number, unless `-N` gives another node ID, in any scheme: a node that its
peers route to by `dtn` plans runs `quiccla -N dtn://peer-b/ ...`, and its
certificate names `dtn://peer-b/` as its NODE-ID. ION has no `dtn` node ID
of a node's own to take one from (its `dtn` admin endpoint is named after
the host). `-N` takes a node ID, not an endpoint: `dtn://peer-b/in` and
`dtn://peer-b` are refused. At start-up `quiccla` checks its node ID against
the NODE-IDs of its own certificate (`-c`), as its peers will, and warns in
`ion.log` when the certificate names other nodes, which peers that check node
IDs refuse, or none, which peers under `-E require` refuse. It runs on
regardless, since peers under `-E none` still take it at its word.

The daemon drains the `quic` outducts that no plan cites as well. A shaper
or tunnel CLA hands its bundles on to such a duct (`quotaclo <target>`,
`zclo -T <target>`) and insists that no plan cite it, or bpclm could pass
bundles to it directly. Such a duct names an address but no node, so each
of its bundles goes to its *proximate node*: the neighbour of the plan that
enqueued it, which ION records with the bundle and the shaper or tunnel
leaves as it is. That node ID comes from the local configuration, as a
plan's does, and is matched against the peer's `SESS_INIT` in the same way.
ION can look a bundle up only by its ID, which an anonymous bundle (source
`dtn:none`) lacks; zclo's carriers are such bundles, and one goes to the
node it is destined for, the peer's zcl endpoint. If that is not the node
at the duct's address, its `SESS_INIT` doesn't match and the session is not
used:

```
a protocol quic
a induct  quic '0.0.0.0:4560' 'quiccla -c node.pem -k node.key -C ca.pem'
a outduct quic 'peer.example:4560' ''           # in no plan
a protocol quota 26
a outduct quota 20 'quotaclo quic/peer.example:4560'
a plan 20 quota/20                  # bundles for node 20 go to the shaper
```

Flags (on the `quiccla` induct command): `-c`/`-k` cert/key, `-C` CA file,
`-R` CRL file, `-n` no-verify, `-E require|prefer|none` node ID
authentication (default `require`; `-n` implies `none`), `-N` this node's
node ID (default `ipn:N.0`),
`-B require|prefer|none` certificate profile policy (default `prefer`),
`-A` ALPN, `-t` idle timeout (s), `-I` idle-session timeout (s, default 0:
never), `-L` session limit (default 64), `-u` unreliable (datagram)
service, `-r`/`-w` UDP socket receive/send buffer sizes in bytes
(`SO_RCVBUF`/`SO_SNDBUF`; 0 = OS default), `-W count[:bytes]` transmission
window (default `64:262144`), `-M mru[:window]` the largest bundle accepted
(default ION's reception budget, `0` no limit) and the acquisition window
(default 262144), `-G reno|cubic|bbr` congestion control (default `cubic`),
`-a packets` acknowledge after that many packets that ask for it (default 2).

`-W` bounds how many transfers, and how many octets of their frames, may
await acknowledgement on one session at once. A session carries about one
window per round trip, so the default 256 KiB holds a 50 ms link to about
30 Mbit/s; for a fast link, size the octets to its bandwidth-delay product
(1 Gbit/s at 50 ms is about 6 MiB). QUIC flow control bounds the window
from the receiving end: a node gives each data stream of a peer twice its
own `-M` acquisition window as credit, and the connection four times its
`-W` octets (counting them as no less than 256 KiB), so give the receiver
an `-M` window of half the sender's `-W` octets. The memory this takes, per
session:

- ION working memory: the `-W` octets of the transmission ring, and the
  `-M` acquisition window, its backlog of twice the window, 72 KiB for
  datagram reassembly and two of ION's acquisition areas, taken as the
  session is set up, plus 32 bytes per transfer slot: about 1.1 MiB at the
  defaults.
- Heap, in ngtcp2: whatever arrives out of order, at most the connection's
  credit, four times the `-W` octets, held only until the gap is filled.

`-W 1024:8388608`, for instance, takes up to 8 MiB of working memory per
session, so check it against `wmSize` and the number of peers: `quiccla`
warns at start-up when the sessions `-L` admits could take more than
`wmSize`, and when ION acquires less of a bundle into its heap than the
`-M` window (`m heapmax` in bpadmin), so that every larger bundle is
spooled through a file.

`-G` chooses every session's congestion control among ngtcp2's: `cubic`
(the default), `reno` or `bbr`. With ngtcp2 0.x `bbr` is BBR v2; ngtcp2 1.0
dropped v1 and kept the v2 line, under the name BBR. Loss-based CUBIC and
Reno read every lost packet as congestion, so the random loss of a radio
link holds them far below its rate, while BBR paces at the bandwidth it
measures. A link that fades, losing everything for a while at a time as rain
or scintillation make it, is another matter: over `misc/linkbench`'s links,
ngtcp2 0.12's `bbr` kept less of a long link's rate than `cubic` did (GEO
with scintillation 71% against 77%, lunar 25% against 40%; GEO with rain
fades 70% either way), and more only of an optical downlink that fades for
milliseconds at a time (20% against 10%); hence `cubic` stays the default.
The congestion control governs what a node sends, so a link that needs `bbr`
both ways needs it at both ends.

A session acknowledges after every second packet that asks for it, as RFC
9000 13.2.2 advises, or once the max_ack_delay it advertises (25 ms) has
passed; a packet that arrives out of order is acknowledged at once. `-a
packets` raises the count, which RFC 9000 leaves to what a receiver knows of
the network: a link whose return direction is much narrower than its data
direction, such as a spacecraft's uplink, then carries fewer
acknowledgements. It governs what a node acknowledges, so the end that
receives the bundles needs it. Over `misc/linkbench`'s links `-a 8` left the
return direction a quarter to a third of what it carried, half on a 2 Mbit/s
link, where max_ack_delay passes first, and no link kept less of its rate.

On Linux the datapath uses UDP GSO (segmentation offload) on transmit and GRO
on receive when the kernel supports them, coalescing many QUIC packets into a
single `sendmsg`/`recvmsg` to cut per-packet syscall overhead; it falls back to
one datagram per packet otherwise.

## Layout

```
src/quiccla.h          constants, config, duct/arg parsing
src/quicmsg.{c,h}      QUICCL wire-message codec (dependency-free)
src/quictls.{h}        TLS backend interface
src/quictls_gnutls.c   GnuTLS backend
src/quicsession.{c,h}  ngtcp2 engine: accepts and opens connections, one I/O
                       thread, session state machine, streams, datagrams
src/quiccla.c          daemon (accepts + opens sessions, drains outducts)
../tcpv4/src/tcpv4nodeid.c, ../tcpv4/src/tcpv4x509.c
                       node IDs, and NODE-IDs in certificates (shared with
                       the TCPCLv4 CLA, built here too)
doc/*.pod              man page sources
tests/loopback-quic/         single-node reliable loopback (.optional)
tests/loopback-quic-dgram/   single-node unreliable loopback (.optional)
tests/interop-unibo-bp/      ION <-> Unibo-BP cross-project interop (.optional)
tests/wrongnode-quic/        two nodes: a plan whose address reaches another
                             node (.optional)
tests/protocol-quic/         error paths against a synthetic peer (.optional)
tests/deliver-quic/          two nodes: ION's reception full (.optional)
tests/quicpeer.c             that peer: a scripted QUICCL client (not
                             installed)
tests/bpsendreliable.c       sends one bundle ION re-forwards on failure
tests/nodeid-quic/           two nodes: node ID authentication, each -E
                             policy (.optional)
tests/dtnnode-quic/          two nodes: a node named dtn://node2/ (-N),
                             reached by dtn plans (.optional)
tests/certprofile-quic/      certificate profile, key usage, -B (.optional)
tests/revocation-quic/       path validation against a CRL, -R (.optional)
tests/unplanned-quic/        an outduct no plan cites, behind quotaclo and
                             zclo (.optional)
tests/latency-quic/          latency guard: warm, loaded, delayed, new
                             session (.optional)
tests/fuzz/                  libFuzzer target for the codec, and its corpus
bench/bench-quic             throughput benchmark
bench/bench-quic-latency     round-trip latency: idle, new session, under
                             load, over a delayed link
bench/bench-quic-impaired    throughput over a delayed, lossy link, per
                             congestion controller (-G)
```

## Testing

- `make check` — codec round-trip unit tests for every message type, unit
  tests of the command-line and duct name parsing and of the node ID an EID
  names (`tests/quiccla_test.c`), and a replay of the fuzz corpus in
  `tests/fuzz`.
- `make fuzz` — fuzzes the codec with libFuzzer, AddressSanitizer and UBSan
  for `FUZZ_TIME` seconds (default 60, `FUZZ_JOBS` workers), starting from
  the checked-in corpus. Every decoder runs over each input; whatever one
  accepts must lie inside the input, pointers it hands back included, and
  encode back to exactly the octets it consumed. A failing input is left in
  `fuzz-artifacts/` and fails the target.
- `tests/loopback-quic` — reliable service: single- and multi-segment
  transfers, a 3 MB bundle (larger than any buffer), multiple streamed
  bundles, priority-to-stream routing (a high-ordinal bundle must use
  stream 4), and graceful SESS_TERM; then, if the loopback interface has
  `::1`, a bundle over the duct `[::1]:port`.
- `tests/loopback-quic-dgram` — unreliable service over multiple datagrams.
- `tests/interop-unibo-bp` — live cross-project interop against a Unibo-BP
  node (picoquic/OpenSSL). Two phases, each using a single QUIC connection to
  prove the session is bidirectional: phase 1 with ION as the active peer
  (ION opens the connection), phase 2 with Unibo-BP as the active peer; each
  phase carries a bundle both ways over that one connection. SKIPs unless the
  `unibo-bp*` tools are on `PATH` (or `UNIBO_BP_BIN_DIR`).
- `tests/deliver-quic` — two nodes: node 3 has 1 MB of inbound heap and
  file space and node 1 sends it a 3 MB bundle, so node 3's acquisition
  waits for space that never frees. A bundle node 3 then sends node 1 must
  arrive within 10 s, and node 3 must still stop.
- `tests/wrongnode-quic` — two nodes: node 1's plan routes node 2 to an
  address where node 3 answers, while node 1 sends a bundle a second for 28 s.
  Each session node 1 opens must be ended at once, its log must name the
  address and both nodes, the dials must back off (at most six in 28 s, where
  the sender's own pause would allow eight), and no session may be left
  established when node 1 stops.
- `tests/protocol-quic` — drives the error paths with `tests/quicpeer`, a
  scripted QUICCL peer built with the daemon (not installed): it dials
  `quiccla`, claims to be node 2 and sends the messages its command line
  names, well-formed or not, printing every message it receives. Phases:
  an empty transfer is refused as "Not Acceptable" and the daemon and the
  session survive it; over the unreliable service it is dropped; a bundle
  refused as "Not Acceptable" is offered again and one refused as
  "Completed" is not (sent with `tests/bpsendreliable`, as ION re-forwards
  only a bundle sent from an endpoint); `MSG_REJECT` both ways, with the
  connection closed after an unknown type on stream 0 or signalling on a
  data stream; `-I` ending an idle session with "Idle timeout", and a
  `CONNECTION_CLOSE` after both `SESS_TERM`s and on a failed connection;
  `-L 1` refusing a second session with "Busy", and five peers from one
  address getting four sessions in negotiation. Phases 1, 3 and 4 also
  check each session's counts as it ends. Phase 7 has the peer acknowledge
  a bundle while one of its own segments is half sent. Phase 8 sends a
  1 MiB bundle through a 64 KiB acquisition window, a transfer past the
  `-M` Transfer MRU (refused "No Resources"), and dials a node that has no
  memory for the window (`SESS_TERM` "Resource exhaustion"). Phase 9 floods
  stream 0 with 3000 messages that each draw a `MSG_REJECT`. Phase 10
  sends an unreliable bundle past the 64 KiB reassembly buffer, and phase
  11 starts `quiccla` with `m heapmax 1000` and `-L 100` to see it warn.
  Phase 12 puts two node ID rules to the test that a `quiccla` peer never
  does: a peer that presents no certificate to a `quiccla` checking its
  peers gets through the handshake, to be refused at `SESS_INIT` under the
  default `-E require` and held inbound only under `-E prefer`; and bundle
  data on a session the peer opened, sent before its `SESS_INIT` or after
  this node refused the session, ends the connection unacknowledged.
  In phase 13 the peer names itself `dtn://peer-b/`: its session must be
  logged with that node ID, as one bundles may be routed over, and carry
  the bundle of a `dtn` plan for that node, whose outduct names an address
  where nothing answers.
- `tests/nodeid-quic` — two nodes: node 2 opens a session to node 1 and
  sends it a bundle, and node 1, whose plan for node 2 names an address
  where nothing answers, can answer only over that session. With
  certificates naming each node, both bundles get through and each node
  logs the other's node ID as authenticated; with certificates naming no
  node, the default `-E require` refuses the session, `-E prefer` keeps it
  inbound only at node 1 (node 2's bundle gets through, node 1's does not),
  and `-E none` routes on the claim (both get through); a certificate naming
  node 3 is refused, by node 1 when node 2 presents it and by node 2, under
  `-E prefer`, when node 1 does. A node whose certificate names no node, or
  another node, warns as it starts, and so does node 1 named `dtn://node1/`
  by `-N` with a certificate naming `ipn:1.0`, but not with one naming
  `dtn://node1/`.
- `tests/dtnnode-quic` — two nodes: node 2 names itself `dtn://node2/`
  (`-N`, and its certificate's NODE-ID), and node 1 reaches it only by a
  `dtn` plan, under the default `-E require`. A plan made with `bpadmin`,
  and then one made with `dtn2admin`, must carry node 1's bundle for
  `dtn://node2/in`, over a session node 1 logs as one to `dtn://node2/`,
  authenticated; a plan for `dtn://node3/` that names node 2's address must
  find node 2 there, and node 1 must end the session, naming both nodes.
- `tests/certprofile-quic` — one node sending to itself, with certificates
  alike in everything but their key usage extensions: `serverAuth,clientAuth`
  carries a bundle (the missing `id-kp-bundleSecurity` logged), as do no EKU
  (logged) and `id-kp-bundleSecurity` alone; `emailProtection` alone, the
  first one under `-B require`, and a key usage without `digitalSignature`
  bring up no session.
- `tests/revocation-quic` — RFC 9174 4.4.4.1 against a real CA, since a
  self-signed certificate has no issuer to withdraw it: an empty CRL lets a
  bundle through, a CRL naming the node's certificate brings up no session
  and the log says it was revoked, and a `-R` file that is not a CRL stops
  the daemon, saying why, as does a CRL that a CA the node does not trust
  signed.
- `tests/unplanned-quic` — one node sending to itself through a `quic`
  outduct that no plan cites, twice: behind `quotaclo` with no rules, and
  behind `zclo -T`, whose carriers are anonymous bundles. A file and 30
  streamed bundles must arrive, and `quiccla` must have opened a session to
  the duct's address for node `ipn:1.0`. A case whose daemons aren't built
  or installed is skipped.
- `tests/latency-quic` — a guard on how long a bundle takes. It pings
  `bpecho` across the loopback and fails when the median round trip passes
  its limit: 10 ms on a warm session (p90 25 ms), 15 ms beside a 50 Mbit/s
  bulk stream, 50 + 10 ms over a link netem delays 25 ms each way, and 15 ms
  on a session the ping has to open (`quiccla` restarted before each). The
  limits are about ten times what an idle desktop measures (six times on a
  new session; see "Latency" below), headroom for slower or busier
  machines that still fails the 22 ms a new session once waited for
  ngtcp2's pacer. `LATENCY_SCALE` multiplies every limit; a
  phase over its limit is measured again before it fails; under `vgcheck`
  it measures without applying limits. It runs itself in private
  namespaces, so it can neither stop nor be stopped by another node on the
  host.
- `tests/dissect-quic` — captures a loopback session, decrypts it with the
  `SSLKEYLOGFILE` key log, and checks that the `quiccl-wireshark` dissector
  decodes the QUICCL messages. SKIPs without `tshark`, capture privilege, or
  the dissector plugin (see below). It runs `quiccla` with `QUICCLA_GSO=0`,
  so that every packet, `SESS_INIT`'s included, can be decrypted, and checks
  for `SESS_INIT` as well as `XFER_SEGMENT`.
- `tests/acks-quic` — one node sending 50 bundles of 64 KiB to itself through
  netem on the loopback of private namespaces, 10 ms each way at 20 Mbit/s,
  one packet a datagram (`QUICCLA_GSO=0`): with `-a 8` they must take at
  most 85% of the packets they take at the default, both ways together.
  Under `vgcheck` the bundles are sent but the packets are not counted.

## Benchmarking

`bench/bench-quic` sweeps bundle size over the loopback and reports how many
bundles a link moves.

### Latency

`bench/bench-quic-latency` measures how long one bundle takes instead, as
`bench-tcpv4-latency` does for TCPCLv4. It pings across a single-node
loopback, `bping` -> CL -> `bpecho` -> CL -> `bping`, so every sample is a
round trip that crosses the convergence layer twice, and it reports
min/p50/p90/p99/max per mode and scenario: an idle link swept over payload
sizes; a ping that has to open the session (`quiccla` is stopped and started
before each one, since its keepalive holds an idle session open); pings
beside a `bpdriver` bulk stream, at standard and expedited priority; and a
link netem delays. It runs itself in private namespaces, so it cannot meet
another ION node on the host, and netem needs no root there.

A 24-thread x86-64 desktop, 100 pings a row (20 on a new session), round
trip p50 / p99 in ms:

| scenario | quic | TCPCLv3 (`tcpcli`) |
|----------|-----:|-------------------:|
| idle, 64 B | 0.71 / 1.01 | 82.0 / 83.3 |
| idle, 8 KiB | 0.73 / 0.98 | 81.9 / 83.2 |
| new session | 2.52 / 4.32 | - |
| beside 100 Mbit/s of 64 KiB bundles | 0.68 / 1.06 | 3.16 / 5.98 |
| beside ~383 Mbit/s, standard | 0.84 / 1.21 | 1.37 / 2.07 |
| beside ~383 Mbit/s, expedited | 0.78 / 1.19 | 1.51 / 2.13 |
| 5 ms each way | 10.70 / 10.96 | 66.0 / 67.0 |
| 25 ms each way | 50.80 / 50.95 | 166.0 / 167.1 |
| 100 ms each way | 200.87 / 201.68 | 541.1 / 542.3 |
| 25 ms each way, 1% loss | 50.94 / 127.0 | 166.1 / 484.6 |

Reading it:

- On a warm session a round trip takes under a millisecond, size hardly
  matters up to 8 KiB, and a bulk stream beside the pings, up to the ~383
  Mbit/s `bpdriver` reaches here, adds about a tenth of a millisecond to
  the median and two tenths to the 99th percentile, at standard priority as
  at expedited.
- Over a delayed link the round trip is twice the delay plus the same
  0.8 ms, so the CL adds no round trips of its own. With 1% loss a ping
  whose packet is dropped waits for QUIC's loss recovery, about 75 ms here,
  where TCP took tcpcli 300 ms or more.
- Opening a session costs the first bundle about 2 ms more, the QUIC and TLS
  1.3 handshake and `SESS_INIT`, as TCPCLv4 over TLS pays about 3 ms
  (`CLA/tcpv4/README.md`, "Latency"). It used to cost 22 ms: ngtcp2 before
  0.14 (0.12.1 here) paces at the congestion window per smoothed RTT, which
  before the first RTT sample is the 333 ms initial RTT, so the client's
  1200-octet Initial held its next packet, the Finished with `SESS_INIT`
  behind it, until some 27 ms after it, and the server's next flight
  likewise. Built against such an ngtcp2, `quiccla` lets it pace only once
  it has a sample; 0.14 and later pace at the window per millisecond until
  then.
- `tcpcli` loses 40 ms on every crossing of an idle link to Nagle and the
  delayed ACK (see `CLA/tcpv4/README.md`, "Latency").

`tests/latency-quic` (see "Testing") turns these figures into limits.

### Over an impaired link

On the loopback the round trip is nil, which hides what most separates
convergence layers: whether they keep a link busy across the round trip,
and how their congestion control copes with loss. `bench/bench-quic-impaired`
drives `bpdriver` -> `quiccla` -> `bpcounter` at a fixed bundle size,
sweeping one-way delay for each congestion controller (`-G`), with optional
jitter and loss, as `bench-tcpv4-impaired` does for TCPCLv4. The impairment
comes from `misc/linkimpair` behind an NFQUEUE on the duct's UDP port, or,
with `BENCH_IMPAIRER=netem`, from netem, which also takes fractional loss, a
link rate (`BENCH_RATE`) and a queue limit (`BENCH_LIMIT`, above rate times
delay in packets). The script runs itself as root in private user and
network namespaces, so neither needs privilege on the host, and gives the
loopback there a 1500-octet MTU. Build linkimpair first (`make` in
`misc/linkimpair`).

The default run, linkimpair with no loss and no rate limit, 64 KiB bundles,
8 MB a row, Mbit/s:

| one-way delay | 0 | 5 ms | 25 ms | 100 ms |
|---------------|--:|-----:|------:|-------:|
| CUBIC | 405 | 120 | 25.4 | 6.4 |
| BBR | 366 | 115 | 27.3 | 6.8 |

Past a few milliseconds the default `-W 64:262144` sets the pace, not the
congestion controller: 256 KiB a round trip is at most 42 Mbit/s over
50 ms and 10.5 over 200 ms, and each row includes the session's set-up and
the controller's start-up. Size `-W` to the bandwidth-delay product (see
"Configuration").

Congestion control under random loss, which on a radio link is mostly
noise rather than congestion: netem, a 20 Mbit/s link with loss on every
packet in both directions, `-W 1000:16777216`, 64 KiB bundles, Mbit/s:

| loss | 40 ms RTT CUBIC | 40 ms RTT BBR | 600 ms RTT CUBIC | 600 ms RTT BBR |
|-----:|----------------:|--------------:|-----------------:|---------------:|
| 0 | 18.3 | 17.6 | 12.0 | 11.0 |
| 1% | 9.7 | 17.6 | 8.1 | 11.0 |
| 5% | 4.5 | 16.5 | 3.5 | 7.5 |

Each row moved 16 MB (8 MB at 5%) over a fresh session, so the 600 ms rows
include the set-up and the start-up, several round trips to find a 1.5 MB
bandwidth-delay product: they understate what either sustains there. Over
40 ms BBR shrugs the loss off, as TCP's does in `CLA/tcpv4/README.md`
("Congestion control under random loss"), and CUBIC halves at 1%, though
it keeps more than TCP's CUBIC did (9.7 against 4.4 Mbit/s; why was not
looked into).

At 600 ms and 5% both vary from run to run, so those two cells are
medians, of 6 runs for CUBIC (1.7 to 6.8 Mbit/s) and of 12 for BBR. Eleven
of BBR's runs kept 5.9 to 9.3 Mbit/s, twice CUBIC's and three times the
2.4 TCP's BBR kept there; one fell to 0.83 Mbit/s, about one 64 KiB
bundle per round trip, as an earlier run had done. Why it falls was not
looked into. That is ngtcp2 0.12.1, whose `bbr` is BBR v2 as
draft-cardwell-iccrg-bbr-congestion-control-01 has it. ngtcp2's 1.x
releases (1.26 the latest looked at) implement the same draft, and its
main branch has moved on to draft-ietf-ccwg-bbr (BBR v3). `quiccla`
builds against both: rerun this row a dozen times on them and see whether
the fall remains. For a long, lossy link, measure both:

    BENCH_IMPAIRER=netem BENCH_CCS="cubic bbr" BENCH_DELAYS=300 \
        BENCH_LOSS=5 BENCH_RATE=20mbit BENCH_LIMIT=10000 \
        TOTALBYTES=8000000 BENCH_WINDOW=1000:16777216 \
        bench/bench-quic-impaired

## Observing traffic in Wireshark

The [`quiccl-wireshark`](https://gitlab.com/mattiamoffa/quiccl-wireshark)
dissector decodes the QUICCL messages carried on the QUIC streams (and hands
the reassembled bundles to Wireshark's BPv7 dissector), a convenient way to
document a successful (interop) run. It is a compiled Wireshark plugin: build
it against the `wireshark-dev` headers and drop `quiccl.so` into your
version-specific personal plugin dir, e.g.
`~/.local/lib/wireshark/plugins/<major.minor>/epan/` (see Wireshark's *Help >
About > Folders*). It targets recent Wireshark (4.4+); on older releases it
needs a few source tweaks. It needs Wireshark to decrypt the QUIC layer first.

`quiccla` uses GnuTLS, which writes a TLS key log to the file named by the
`SSLKEYLOGFILE` environment variable, so the CLA itself needs no change. To
capture a decryptable session, export the variable before starting ION (so the
spawned `quiccla` inherits it) and capture UDP on the quic port:

```
export SSLKEYLOGFILE=/tmp/quic.keys QUICCLA_GSO=0
# start the node / run a test, then capture, e.g.:
dumpcap -i lo -f 'udp port 4560' -w /tmp/quic.pcap
```

Point Wireshark at the key log (*Edit > Preferences > Protocols > TLS >
(Pre)-Master-Secret log filename*), or use
`tshark -o tls.keylog_file:/tmp/quic.keys -r /tmp/quic.pcap`; the QUIC frames
then decrypt and the dissector labels the SESS_INIT / XFER_SEGMENT / XFER_ACK
messages.

Without `QUICCLA_GSO=0` a capture on the loopback loses packets to the
dissector: `quiccla` hands the kernel trains of packets in one UDP GSO
send, and a capture on `lo` sees each train as one datagram, which
Wireshark takes for a single QUIC packet and cannot decrypt. With the
variable set, every packet goes in a datagram of its own (see
`quiccla(1)`, "ENVIRONMENT"). Turning the interface's UDP segmentation
offload off (`ethtool -K lo tx-udp-segmentation off`, as root) does as
well, and is what a capture on any interface with the offload on needs.

## Verified by inspection

Some behaviours are verified by inspection rather than by the automated
suite, as they are awkward to drive with the standard BP tools:
cumulative `XFER_ACK` transmission on partial transfers and `KEEPALIVE`
emission on a long-idle session. So is the key usage check, which GnuTLS
forestalls (see "Certificate profile").

## License

See the repository root for details.

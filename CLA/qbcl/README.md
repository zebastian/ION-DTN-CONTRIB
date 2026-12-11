# Qubicle CLA (qbcl) for ION-DTN

A convergence layer adapter carrying BPv7 bundles over QUIC, implementing
[draft-ek-dtn-qubicle](https://datatracker.ietf.org/doc/draft-ek-dtn-qubicle/)
("Qubicle", QBCL) as revision -00 describes it.  Built on
[ngtcp2](https://github.com/ngtcp2/ngtcp2) with the GnuTLS crypto backend.

Qubicle is deliberately minimal: QUIC already provides reliable streams,
multiplexing, flow control, congestion control and TLS 1.3, so the convergence
layer adds nothing on top of it.

* Each bundle is written to a QUIC **unidirectional stream of its own**, which
  the sender then closes with FIN.
* The bundle is **framed implicitly by the stream boundaries**: no length
  prefix, no segment headers, no session messages, no application-layer
  acknowledgements.
* A bundle counts as transmitted once QUIC has acknowledged its whole stream.
* Sessions end with a QUIC CONNECTION_CLOSE carrying `QBCL_NO_ERROR` (0x00) or
  `QBCL_PROTOCOL_ERROR` (0x01).
* The ALPN identifier is `qbcl`.

Contrast with `CLA/quic` (draft-caini-dtn-quiccl), which implements a full
session layer over QUIC (contact header, SESS_INIT/SESS_TERM, XFER_SEGMENT /
XFER_ACK framing, segment MRU negotiation, priority streams).  Both can run
side by side on different ports.

## Conformance to draft-ek-dtn-qubicle-00

| Area | Status |
|------|--------|
| ALPN `qbcl`, TLS 1.3, dedicated UDP port (4570 here; the draft names none) | implemented |
| One bundle per unidirectional stream, framed by FIN | implemented |
| Transfer complete once the whole stream is acknowledged | implemented |
| Stream credit (MAX_STREAMS) returned as bundles' streams end | implemented, in steps of an eighth of `-W count` (at least one), which leave the peer at least seven eighths of its streams; the draft sets no rule, and RFC 9000 4.6 leaves it to the receiver (see Stream credit) |
| Packets | bundles share packets: each bundle keeps its own stream, but the STREAM frames of several go in one QUIC packet where one does not fill it (see Packets) |
| Bidirectional streams | none opened, none admitted (`initial_max_streams_bidi` 0) |
| Peer Node ID from the certificate's BundleEID otherName (6.1) | implemented, in any scheme (RFC 9174 4.6): sessions are keyed on node IDs, compared as tcpv4cla compares them (`ipn:5`, `ipn:5.0` and `ipn:0.5.0` are one node, anything else is compared literally); ipn and dtn plans are both routed.  A node ID that is not a URI names no node |
| This node's own Node ID | the one its certificate names, since peers know a node by nothing else: `ipn:N.0` by default, N being ION's node number; `-N` names one in any scheme, `dtn://name/` say, and qbcla does not start if its certificate names another; without `-N`, a certificate naming another node, or none, is logged |
| Authenticating that Node ID (the draft leaves it to TLS) | `-E require` (the default): bundles go to a node only over a session whose certificate verifies; `prefer`: a dialled peer whose certificate does not verify is sent to all the same; `none` (`-n`): the Node ID as the certificate claims it.  A session accepted from a peer whose certificate does not verify only receives |
| Certificate profile (RFC 9174 4.4.2) and revocation | checked as tcpv4cla does: an extended key usage must name the peer's TLS purpose, id-kp-bundleSecurity or anyExtendedKeyUsage, a key usage must allow digitalSignature; `-B` sets whether id-kp-bundleSecurity is required (default `prefer`: its absence is logged); `-R` checks revocation lists.  A certificate that fails does not authenticate its peer |
| Dialled peer that authenticates as another node | closed with `QBCL_NO_ERROR`, the dial counted as failed (with `-n` too) |
| CONNECTION_CLOSE with `QBCL_NO_ERROR` / `QBCL_PROTOCOL_ERROR` | implemented |
| Keepalive with QUIC PING (4.6) | implemented (at half the idle timeout) |
| Unreliable service (QUIC datagrams with BTP-U) | **not implemented** |
| Stream priorities | not used (the draft permits, does not require) |
| Transfer cancellation (STOP_SENDING) | not sent; a peer's reset of a stream fails that transfer |
| Multiple bundles in flight | up to `-W count` per connection (default 16), each on a stream of its own |
| Session limit (the draft has none, and no "busy" close code) | `-L` (default 64) bounds the connections open at once: a session past it is closed with `QBCL_NO_ERROR`, reason phrase `busy`, once its handshake is done; 8 past that, a connection is refused before any handshake with QUIC's CONNECTION_REFUSED (RFC 9000 5.2.2); at most 4 handshakes at once from one address |
| Idle sessions (the draft leaves them to QUIC's idle timeout, which keepalives defeat) | `-I` ends a session that has carried no bundle either way for that long (default 0: never), with `QBCL_NO_ERROR`, reason phrase `idle` |
| A transfer that never completes | a connection whose transfers make no progress for the idle time (`-t`) is closed with `QBCL_NO_ERROR`, its bundles back to ION |

Later revisions of the draft (-03, November 2026) change the wire format: a
stream carries a CBOR sequence of definite-length byte strings, one bundle
in each, and further error codes (`QBCL_TRANSFER_CANCELLED`,
`QBCL_BUNDLE_TOO_LARGE`, `QBCL_STORAGE_EXHAUSTED`, `QBCL_SHUTTING_DOWN`,
`QBCL_UNSUPPORTED_BUNDLE_VERSION`) are defined.  This implementation does
not speak that format yet.

## Building

Needs ngtcp2 and GnuTLS.  It builds against ngtcp2 0.12, which Ubuntu 24.04
carries, and against 1.x (Debian 13, Alpine 3.21): the calls that 1.0
renamed or changed are chosen by `NGTCP2_VERSION_NUM`.  Both pass the
tests: 0.12.1, and ngtcp2's main branch of 2026-12-05 (1.26.90).

```
./install-deps.sh              # libngtcp2-dev libngtcp2-crypto-gnutls-dev libgnutls28-dev
```

From the repository root:

```
./configure --enable-cla-qbcl
make
sudo make install
```

## Configuring a node

`qbcla` is one bidirectional daemon: it is spawned as the induct's task, binds
the UDP socket, accepts connections, and also serves every `qbcl` outduct.  The
outduct command is therefore empty.

```
a protocol qbcl 1400 100
a induct  qbcl 0.0.0.0:4570 'qbcla -c /etc/qbcl/server.pem -k /etc/qbcl/server.key -C /etc/qbcl/ca.pem'
a outduct qbcl peerhost:4570 ''
```

and in `ipnrc`, route the neighbour over that outduct:

```
a plan 2 qbcl/peerhost:4570
```

A node of the dtn scheme, whose certificate names it `dtn://peer/`, is
routed by a dtn plan, which bpadmin makes as

```
a scheme dtn 'dtn2fw' 'dtn2adminep'
a plan dtn://peer/
a planduct dtn://peer/ qbcl peerhost:4570
```

and dtn2admin as `a plan peer x qbcl/peerhost:4570`.  The plan's neighbour
is the node ID the peer's certificate has to name.  ION's wild-card plans,
whose neighbour ends in `~`, stand for many nodes and name none, so their
outducts are not drained for them.  The peer's own qbcla takes
`-N dtn://peer/`, the node it goes by, which its certificate names.

Duct names are `host[:port]`; the port defaults to 4570.  The draft requests no
port from IANA, so 4570 is this implementation's choice - set it explicitly if
you care.  An IPv6 address goes in brackets, `[::1]:4570`, as in a URI; out
of brackets it is taken whole, with no port.  An induct on `0.0.0.0` takes
every IPv4 interface, and one on `[::]` every interface, IPv4 included, and
dials IPv4 peers as well as IPv6 ones.  Every connection goes out of the
induct's one socket, so an induct on an IPv4 address cannot dial an IPv6
peer, nor one on an IPv6 address other than `[::]` an IPv4 peer.

A certificate and key are required, because the node accepts connections, and
the certificate should carry the node's own Node ID (see "Design notes" below);
`-n` skips verification of the peer, which is what a self-signed lab set-up
needs, and so takes each peer's Node ID as its certificate claims it
(`-E none`).  Without it, a peer's certificate must verify, against `-C` or
the system's trust anchors, before bundles are sent to the node it names
(`-E require`, the default; see "Authenticating the node" below).

See `doc/qbcla.pod` (installed as `qbcla(1)`) for all options.

Two of ION's own settings matter, and qbcla warns at start-up when either
falls short.  ION acquires a received bundle into the SDR heap only while
it fits `m heapmax` (bpadmin), 560 bytes by default, and spools a larger one
through a file, one open, write, close and unlink per bundle; set it to at
least the acquisition window (`-M`, 64 KiB by default):

```
m heapmax 65536
```

And every connection takes its reception pool and transmit ring from ION's
working memory (`wmSize` in the ionconfig), about 0.56 MB at the defaults, so
the `-L` connections and the 8 refused past them must fit in it: at the
default `-L 64`, those 72 take some 40 MB.  Lower `-L` or `-W`, or raise
`wmSize`.

## Design notes

**The certificate names the peer.**  Qubicle sends no node identifier on the
wire: there is no contact header, and nothing in the protocol itself says which
node is at the far end.  The peer is therefore identified by the Node ID in its
certificate, carried in the BundleEID otherName of RFC 9174 section 4.4.2 (OID
`1.3.6.1.5.5.7.8.11`), as the draft recommends in section 6.1.

That identity is what makes a connection two-way.  A connection this node
accepted, whose peer authenticated as node N, is used to send the bundles that
the egress plan routes to node N, rather than opening a second connection back
to it; bundles then flow both ways over one connection, on each side's own
unidirectional streams.  A connection this node opened is held to the plan's
claim in turn: a peer that names some other node is not the node the bundles
were routed to, so the session is ended with a CONNECTION_CLOSE and the dial
counts as failed, with `-n` or without; the log names the address and both
nodes.  Without `-n`, a peer whose certificate names no node is refused too.
A peer that offers no
certificate, or one carrying no Node ID, can still deliver bundles to this node
but cannot be sent any over the connection it opened.

**Node IDs in any scheme.**  A node ID is a URI of any scheme (RFC 9174
4.6), and sessions, dials and senders are keyed on node IDs, held in 128
octets and compared as tcpv4cla compares them: `ipn:5`, `ipn:5.0` and
`ipn:0.5.0` are one node, and anything else is compared literally, so a
dtn node ID is `dtn://name/`, as a plan names it, not `dtn://name/in` or
`dtn://name`.  Every plan whose neighbour is one node counts, an ipn plan,
which ipnfw routes by, as well as a dtn plan, which dtn2fw routes by; the
proximate node of a bundle in an outduct no plan cites is a node ID in
the same way, and an anonymous bundle's destination is reduced to its
node's, a dtn EID to `dtn://name/`.  A certificate's node ID is kept as
it spells it, but one that is not a URI, such as one with a NUL in it,
which would shorten it into another node's ID, names no node.  The log
names an ipn node by its number, as before, and any other by its node ID.
The comparison, and the reduction of an EID to its node's node ID, are
the TCPCLv4 CLA's own (`CLA/tcpv4/src/tcpv4nodeid.c`), compiled here
rather than copied, so tcpv4cla, quiccla and qbcla reduce EIDs in one
place.

This node goes by `ipn:N.0`, N being ION's node number, unless `-N` names
another node ID, such as `dtn://node2/` for a node that dtn plans route
to.  Qubicle sends no node ID, so a peer knows this node by its
certificate alone, and the two must agree: under `-N`, qbcla does not
start if its certificate names another node, or none, since it would
then draw another node's bundles, or none of its own.  Without `-N`, it
starts all the same and logs a certificate that names another node than
`ipn:N.0`, or none: a node in another scheme should say which it is with
`-N`.  `-N` takes a node ID, `dtn://node2/` but not `dtn://node2/in`, an
endpoint of it, and an ipn one in any spelling, a service number
ignored.  The start-up message names the node ID.

**Authenticating the node.**  A certificate that names a node proves nothing
unless it verifies: anyone can make one that claims `ipn:2.0`.  So `-E`
sets how far the Node ID must be authenticated before bundles are sent to
it, and the default is the strictest:

- `require` (default): the peer's certificate must verify against the trust
  anchors - `-C`, or the system's without it - and a dialled peer's must
  also name the address dialled, or the handshake fails.
- `prefer`: as `require`, except that a dialled peer whose certificate does
  not verify is sent to all the same, if it names the node the plan routes
  there; the log says so.
- `none`, which `-n` implies: nothing is verified, and the Node ID is taken
  as the certificate claims it.  For a closed lab network only.

Under `require` and `prefer`, a session this node accepted from a peer whose
certificate does not verify only receives: its bundles are delivered, but
none are sent back over it, since any peer can connect, and the bundles for
the node it claims to be go over a session dialled to that node instead.
Such a peer's certificate is checked once the handshake is done, not in
it, and the certificate request names no acceptable CAs, since a GnuTLS
peer sends no certificate whose issuer that list leaves out.  The log names
the peer and says whether it was authenticated.  `-n` goes with no other
policy, and qbcla refuses to start on `-n -E require`.

**The certificate profile and revocation.**  A certificate that verifies
authenticates its peer only for what it was issued to do, so qbcla applies
the certificate profile of RFC 9174 4.4.2, as tcpv4cla and quiccla do.  An
extended key usage, if the certificate has one, must name the TLS purpose
of the peer's role (id-kp-serverAuth from the node dialled, id-kp-clientAuth
from the node dialling), id-kp-bundleSecurity (1.3.6.1.5.5.7.3.35) or
anyExtendedKeyUsage; a key usage, if it has one, must allow
digitalSignature, by which TLS 1.3 authenticates.  A certificate with no
extended key usage is usable, and the deviation from 4.4.2 is logged.
`-B require|prefer|none` sets whether one that has an extended key usage
must name id-kp-bundleSecurity in it, as 4.4.5 recommends; `prefer`, the
default as in tcpv4cla, logs one that does not, since requiring it would
refuse certificates in service.  `-R crlfile` checks peers' certificates
against revocation lists (RFC 5280 6.3): a list is a file, which a
disconnected node can be given in advance, where an OCSP responder may be
out of its reach.  A file that does not load stops qbcla, as does a list
that no trusted CA signed, which would withdraw nothing they issued; `-R`
is refused under `-E none` (and `-n`), which verify nothing.

A certificate that fails any of this is one that does not verify: a
dialled peer's fails the handshake under `-E require`, and goes ahead
unauthenticated under `prefer`, and a session accepted from a peer that
presents one only receives.  The log names the peer's address and the
reason: revoked, not valid for this role, no id-kp-bundleSecurity under
`-B require`.

**Two ION limits constrain the induct command.**  ION starts one of at most
11 words, the duct name it appends included, and refuses a longer one
("More than 11 args in command" in ion.log): `qbcla -c cert -k key -C ca -R
crl` and the duct are 10 already, so `-E prefer` or `-B require` does not
fit beside them.  It also keeps at most 255 characters of the command, so a
long path is cut short.  Keep credentials on short paths and lean on the
defaults.

Certificates for a lab set-up can be issued with the Node ID in place:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout node1.key -out node1.pem -days 30 -nodes -subj "/CN=node1" \
    -addext "subjectAltName=otherName:1.3.6.1.5.5.7.8.11;IA5:ipn:1.0"
```

**Stream credit.**  A QUIC stream limit is a budget for the lifetime of the
connection, not a concurrency limit, and each bundle spends one stream.  The
receiver hands spent streams back (MAX_STREAMS) once their FINs complete
their bundles, which is what lets a connection carry more bundles than the
`-W count` (16 by default) it lets a peer have open at once.  It hands them
back in steps of an eighth of `-W count` (at least one), not one a bundle:
each MAX_STREAMS frame is a packet of its own, which the peer acknowledges,
so a stream at a time cost a packet each way for every bundle, much of a thin
return link, and let the peer send one bundle, alone in a packet, each time.
The peer keeps at least seven eighths of its streams open.

**Transmission window.**  A sender does not wait for one bundle to be
acknowledged before it starts the next: each bundle goes on a stream of its
own as soon as it has a place in the connection's window, so a connection
carries about one window per round trip rather than one bundle.
`-W count[:bytes]` sizes the window: `count` bundles at once (default 16), on
a transmit ring of `bytes` octets (default 262144) that every bundle in
flight passes through.  A bundle is read out of its ZCO into the ring as the
ring has room and stays there until the peer has acknowledged it, since QUIC
retransmits from it; the ring therefore bounds the octets awaiting
acknowledgement, and a bundle larger than the ring streams through it.  ION
is told a bundle was sent once its whole stream is acknowledged, and that it
was not if the stream or the connection ends first.  The window holds
inbound too: `count` bounds the streams a peer may have open to this node at
once, and `bytes` the octets it may have sent and not yet seen handed to ION
(see Bundle size), so a window past the default needs `-W` at both ends.  Size
`bytes` to the link's bandwidth-delay product: 1 Gbit/s at 50 ms is about
6 MiB.

**Stalls.**  QUIC ends a connection on which nothing at all arrives for the
idle time (`-t`, 30 s by default).  A peer can keep a connection alive and
still take no bundle - one whose acquisition waits for ZCO space that never
frees, say, never extends a stream's flow-control credit - and then a bundle
in flight would hold its place in the window for good.  So a connection whose
transfers have made no progress for the idle time (no octet acknowledged, no
stream opened, no bundle settled) is closed with `QBCL_NO_ERROR`, and its
bundles go back to ION.  A connection whose idle time ran out while qbcla
could not run - stopped, or starved of CPU - is ended before anything queued
for it is read: its peer has discarded it and counted what was in flight as
failed, so delivering those bundles now would deliver them twice once ION
forwards them again.

**Outages.**  Dials to a node back off as RFC 9174 4.1 has TCPCLv4 do: each
failed dial doubles the wait before the next, randomized and at most 60 s, and
only a session that carries a bundle resets it.  A session that ends before
it has carried one - refused by its peer once the handshake is done, say -
counts as a failed dial, so that a busy peer is not dialled again for every
bundle.  A bundle that finds no session goes
back to ION, and its outduct's sender waits before taking the next one: 1 s
after the first failure, a second longer after each further one, at most 5 s.
It logs the first failure of an outage only.  A session the peer opens carries
bundles as soon as it is up.

**Outducts no plan cites.**  A shaper or tunnel CLA hands its bundles on
to an outduct that no plan cites (`quotaclo qbcl/peer:4570`,
`zclo -T qbcl/peer:4570`), and insists on it, or bpclm could pass bundles
to the target directly and skip it.  qbcla drains such an outduct too.  It
names an address but no node, so each of its bundles goes to its proximate
node: the neighbour of the plan that enqueued it, which ION records with the
bundle and quotaclo and zclo leave as it is.  ION can look a bundle up only
by its ID, which an anonymous bundle lacks, and zclo's carriers are
anonymous; such a bundle goes to the node it is destined for, which for a
carrier is the peer's.  Either way the node comes from local data, not from
the wire, and is matched against the peer's certificate as a plan's is.  A
bundle that names no node goes back to ION like one no session took.  This
reads ION's Bundle record, so it is built only where the vendored `bpP.h` is
the installed release's own (`BPP_BUNDLE_LAYOUT_EXACT`); elsewhere such
outducts are left alone, as before.

**Idle sessions.**  A session is kept alive with QUIC PING at half the
idle timeout (`-t`), so it stays up for as long as both nodes run, whether
it carries bundles or not.  `-I seconds` ends one that has carried no bundle
either way for that long - none in flight out, none coming in, no sender
holding it - with `QBCL_NO_ERROR` and the reason phrase `idle`, which the
peer logs.  The default, 0, never does.  The next bundle for the node dials
a new session at once: one that carried bundles leaves no backoff behind.

**What a session carried.**  As a session ends, once its last bundles are
reported to ION, one line says what it carried:

```
[i] qbcl: session with node 2 at 10.0.0.2:4570 ended after 61 s: out 120
bundles (7864320 octets), 0 failed, 0 refused; in 37 bundles (2424832
octets), 0 cancelled.
```

(one line in the log).  `out` counts the bundles whose whole stream the peer
acknowledged, and their octets; those that failed because the session ended
first, which went back to ION, part read or whole; and those whose stream
the peer ended early, refusing them.  `in` counts the bundles handed to ION whole, and their
octets, and those given up part way: their stream ended before its FIN, or
the session did.  Octets are bundle lengths.  A session that never came up
carried nothing and is not logged.

**Session limit.**  Every connection holds its windows and ring from the
moment it is set up, so `-L count` (default 64, at most 1024) bounds the
connections open at once, either way, and with them the working memory they
hold.  A dial past it is not made.  A peer that connects past it is refused,
and since the draft has no code for "busy" and a QUIC application close
cannot be sent before the handshake is done, the refusal comes in two steps.
The first 8 past the limit complete their handshake and are then closed with
`QBCL_NO_ERROR` and the reason phrase `busy`, which the peer logs.  Past
those, no handshake is begun: the peer is answered, with no state kept, by an
Initial packet carrying QUIC's CONNECTION_REFUSED (RFC 9000 5.2.2), which is
smaller than the Initial it answers.  The handshake is the phase an
unauthenticated peer drives, so it is rationed per address as well: at most
4 handshakes from one address are under way at once, and a fifth is refused
the same way, lest one address hold every slot.  Refusals before the
handshake are logged at most once a second, since a peer repeats its Initial
while it waits.

**Congestion control and pacing.**  `-G` chooses every session's congestion
controller among ngtcp2's: `cubic` (the default), `reno`, `bbr` or, where
ngtcp2 has them, `cruise`, `hybla` or `openloop:bit/s`.  CUBIC
and Reno read every lost packet as congestion, so the random loss of a radio
link holds them far below its rate; BBR paces at the bandwidth it measures.
A link that fades, losing everything for a while at a time as rain or
scintillation make it, is another matter: over `misc/linkbench`'s links
`bbr` kept less of a long link's rate than `cubic` did (GEO with rain fades
70% against 77%, with scintillation 70% against 79%, lunar 24% against 46%),
and more only of an optical downlink that fades for milliseconds at a time
(21% against 11%); hence `cubic` stays the default.  With ngtcp2 0.12 `bbr`
is BBR v2; 1.0 dropped v1 and kept the v2 line under
the name BBR, so `-G bbr` takes v2 either way.  The controller governs what
a node sends, so a link that needs `bbr` both ways needs it at both ends.
`cruise` is for a link in space that one flow has to itself: Cruise reads
loss as noise or a fade and paces at the highest rate the link has proven
within several seconds, holding it through fades.  Over `misc/linkbench`'s
links with `-a 8:25` it kept 86% of the rate on average, against 68% for
`bbr` and 58% for `cubic`; on the lunar link 78% against 44% and 50%.  On a
shared path it takes whatever rate it can prove, so it suits only a
dedicated link.  `hybla` is Reno with the window growing per round trip as
it would at a 25 ms RTT; it still reads loss as congestion, kept 69%, and
lost 28 to 64% of its packets to the deep queues of four links.
`openloop:bit/s` sends at that rate, IP and UDP headers included, whatever
the path shows, as the deep-space QUIC profile suggests where a schedule
gives the rate; told each link's rate, it kept 87%, and 83% on the lunar
link.  A rate above the link's only fills its queue.  Stock ngtcp2 has
none of the three; the `cruise-cc` branch of github.com/zebastian/ngtcp2
has `cruise`, and its `hybla-openloop` branch all three.
Whatever the controller, packets are paced: each pass of the I/O loop
writes at most ngtcp2's send quantum for a connection and then lets ngtcp2
set when the next packet may leave, so a window's worth does not go out in
one burst.  Not before the first RTT sample, though: ngtcp2 before 0.14
(0.12.1 here) paces at the window per smoothed RTT, which until then is the
333 ms initial RTT, so the client's 1200-octet Initial held its Finished
back some 20 ms and every new session paid it; built against such an
ngtcp2, qbcla lets it pace only once it has a sample, as 0.14 and later
pace at the window per millisecond until then.  A bundle that opens a
session now takes about 2.6 ms on the loopback, where it took 23 ms.
Pacing does not raise what a peer may send ahead, which the receiver's
reception pool bounds (see Bundle size).

**Acknowledgements.**  A session acknowledges after every second packet
that asks for it, as RFC 9000 13.2.2 advises, or once an eighth of the
smoothed RTT, at most the max_ack_delay it advertises (25 ms), has passed;
a packet that arrives out of order is acknowledged at once.  `-a packets`
raises the count, which RFC 9000 leaves to what a receiver knows of the
network: a link whose return direction is much narrower than its data
direction, such as a spacecraft's uplink, then carries fewer
acknowledgements.  It governs what a node acknowledges, so the end that
receives the bundles needs it.  Over `misc/linkbench`'s links `-a 8` left
the return direction a quarter to a third of what it carried, half on a
2 Mbit/s link, where the delay passes first, and no link kept less of its
rate.  On a short path the eighth of the RTT passes before the count fills,
and a paced sender's packets are acknowledged nearly one by one;
`-a packets:ms` waits ms instead, from 1 to 16383, and advertises an ms
above 25 as max_ack_delay, which the peer's probe timeout must allow for.
Over linkbench's leo-s link (2 Mbit/s, 64 kbit/s back, a 10 ms round trip)
`-a 10:1` left every controller 56% of the rate, `-a 10:25` 85 to 89%.  ms
needs an ngtcp2 that lets the ACK delay be set, such as the `cruise-cc`
branch of github.com/zebastian/ngtcp2; stock ngtcp2 does not, and qbcla
refuses ms then.

**Packets.**  Bundles share packets: where one bundle's octets do not fill a
packet - a small bundle, the tail of a large one, or as much as its stream
credit allows - ngtcp2 is told more may follow
(`NGTCP2_WRITE_STREAM_FLAG_MORE`) and fills it from the next bundle's.  The
packets of a pass go out in GSO trains of equal packets, each train ended by a
shorter one.  A short packet at the start of a pass, an ACK or a bundle's tail,
used to set the size of the train, and so of every packet after it in the
pass: a bundle went out a few octets at a time, up to 44 packets of them.  One
node sending 100 64 KiB bundles to another, 20 ms each way at 100 Mbit/s, sent
12254 packets (7.6 MB) to its peer before, and 5054 (7.0 MB) now, where the
QUIC CLA sends 4836.  Sent one packet at a time (`QBCLA_GSO=0`), as a radio
link carries them, through a netem queue of 1250 packets at 0% loss, 1000
such bundles lost 44% of qbcla's packets with `bbr` and got 72 Mbit/s
through; now they lose none and get 86 Mbit/s (the QUIC CLA: 88, tcpv4cla:
90).

One node sending 600 64 KiB bundles to itself with `-W 64:4194304`, over
netem on the loopback of a private network namespace, 25 ms each way and 1%
of packets lost:

| controller | Mbit/s |
|------------|--------|
| `cubic`, before pacing | 14 |
| `cubic` | 13 |
| `reno` | 11 |
| `bbr` | 179 |

Unimpaired, pacing costs nothing measurable (272 Mbit/s before, 278 after).
With the default `-W 16:262144` the ring, not the controller, bounds a 50 ms
round trip, at about 18 Mbit/s whichever is chosen.

**Bundle size.**  No bundle is held whole.  A sender reads a bundle out of
its ZCO into the connection's transmit ring as the peer acknowledges what the
ring held - QUIC may retransmit any octet not yet acknowledged, from the
ring - and a receiver keeps what arrives in the connection's reception pool,
in pages of 1 KiB, until it hands it to ION's acquisition (`bpContinueAcq`),
an acquisition window (64 KiB by default) at a time.  The pool holds
`-W bytes`, and that is the flow-control credit a peer gets, the
connection's and each stream's alike: one bundle may have all of it.  Each
stream used to have one window of credit, and a stream with no more credit
waits a round trip for it, so a bundle moved at most a window a round trip,
whatever the link: one 4 MiB bundle over 300 ms each way at 20 Mbit/s, with
`-W 1000:8388608` at both ends, took 46.6 s.  It takes 6.2 s now (the QUIC
CLA: 6.6 s, tcpv4cla: 7.9 s), and a 64 KiB bundle, 81 octets of header more
than a window, no longer waits a round trip for its last octets.  A
connection holds its ring and its pool, with a page more at either end of
each inbound stream it may have open, from the moment it is set up: by
default 256 KiB and 288 KiB, 0.54 MiB of ION working memory per connection,
where it held 1.25 MiB.  The largest bundle accepted (the MRU) defaults to
the node's reception ZCO budget; a peer that sends more than that on one
stream is closed with `QBCL_PROTOCOL_ERROR`.  `-M mru[:window]` sets both.

**Delivery.**  What inbound streams hold is handed to ION by a delivery
thread, not by the I/O thread that serves every connection: an acquisition
that waits for ZCO reception space (`bpContinueAcq` is given an attendant, so
it waits rather than drop the bundle) holds up delivery, while every
connection goes on receiving into its pool.  Credit comes back only for what
has been delivered, so ION's congestion reaches the peer as QUIC backpressure
once the pool is full.  A stream's octets go to ION once a window of them has
gathered, or its FIN has come; should the peer's credit run out with no
stream holding a window, each hands over what it holds, lest the connection
stall.

## Layout

| File | Contents |
|------|----------|
| `src/qbcla.c` | the daemon: options, plan scan, one sender thread per outduct, reception into ION |
| `src/qbclsession.c` | the QUIC engine: one UDP socket and one I/O thread for every connection |
| `src/qbcltls_gnutls.c` | the GnuTLS backend behind `qbcltls.h`, and the certificate's Node ID |
| `src/qbcludp.c` | UDP GSO/GRO batching (shared design with `CLA/quic`) |
| `src/qbclparse.c` | dependency-free parsing of duct names, node IDs and the DER around them |
| `../tcpv4/src/tcpv4nodeid.c` | node ID comparison and the node ID of an EID, the TCPCLv4 CLA's, compiled here |
| `tests/qbclpeer.c` | a QUIC peer for the tests: holds sessions open, or stops handshakes half way |

## Benchmarking

`bench/bench-qbcl` sweeps a range of bundle sizes and writes `results.csv`
(`size_bytes,sent,received,delivered_pct,seconds,mbps,bundles_per_s`):

```
cd bench && ./bench-qbcl
```

It wants an ION node of its own, so run it where no other ION node is up.

A loopback has no delay and no loss, so it flatters every convergence layer
equally: nothing is ever retransmitted. To measure the link that matters, impair
it with [`misc/linkimpair`](../../misc/linkimpair), an NFQUEUE daemon that holds
packets for a one-way delay and drops a share of them:

```
# 50 ms round trip, 2% packet loss (needs root for iptables + NFQUEUE)
IMPAIR_DELAY_MS=25 IMPAIR_LOSS_PCT=2 ./bench-qbcl
```

Expect the delivered share to stay at 100% however hard the link is impaired -
a bundle is retransmitted until it is acknowledged. What impairment costs
Qubicle is rate, not delivery.

Over a 50 ms round trip (netem on the loopback of a private network
namespace, in place before the session starts), one node sending to itself
with `bpdriver`/`bpcounter`:

| sender | 1 KiB bundles/s | 64 KiB bundles/s (Mbit/s) |
|--------|-----------------|---------------------------|
| stop-and-wait (before `-W`) | 18 | 9 (4.8) |
| `-W 16:262144` (default) | 293 | 36 (19) |
| `-W 64:4194304` | 1063 | 413 (216) |

Unimpaired, the same node carries 431 64 KiB bundles a second.

## Testing

```
./test.sh CLA_QBCL
```

- `make check` - unit tests of the duct name (IPv6 addresses in brackets
  included), node ID and DER parsing, and a replay of the fuzz corpus in
  `tests/fuzz`.
- `make fuzz` - fuzzes the same parsing with libFuzzer, AddressSanitizer and
  UBSan for `FUZZ_TIME` seconds (default 60), starting from the checked-in
  corpus. Whatever the DER unwrapper accepts must lie inside the input, and
  an accepted duct name must leave a host that fits and a port in range. A
  failing input is left in `fuzz-artifacts/` and fails the target.
- `tests/loopback-qbcl` - under `-G bbr`, which the start-up message must
  name, a single ION node that sends to itself over QUIC:
  a one-packet bundle, a 200 KB bundle spanning many packets on one stream,
  a 3 MB bundle sent and acquired a window at a time,
  50 bundles (50 streams, so stream credit must be returned as they close),
  the peer's Node ID read from its certificate, and a graceful
  CONNECTION_CLOSE on shutdown.  It needs `openssl` and the standard bp test
  tools on the PATH.
- `tests/nodeid-qbcl` - two nodes, a test CA, and a rogue node 2 whose
  self-signed certificate claims `ipn:2.0`: under `-E require` the rogue's
  session must deliver to node 1 but carry nothing back, and node 1's own
  dial to it must fail; with both nodes trusting the CA, node 2's session
  must carry node 1's bundle back without a dial; under `-E prefer` node 1
  must send to the rogue unauthenticated, and say so; `-n -E require` must
  be refused.
- `tests/certprofile-qbcl` - one node sending to itself, its certificates
  differing only in their key usage extensions: serverAuth and clientAuth
  must carry a bundle, the missing id-kp-bundleSecurity logged; an
  emailProtection certificate must be refused, saying so; one with no
  extended key usage must carry a bundle, the deviation logged; one with
  id-kp-bundleSecurity alone must carry a bundle without complaint;
  `-B require` must refuse serverAuth and clientAuth; a key that may not
  sign must be refused; and under `-E prefer` the emailProtection
  certificate must authenticate neither end, the dialled session sending
  unauthenticated, saying so, and the accepted one only receiving.
- `tests/revocation-qbcl` - one node sending to itself with a certificate
  a test CA issued: with a CRL that names nothing a bundle must arrive;
  once the CA has revoked the certificate, no session may come up and the
  log must name the revocation; a file that is not a CRL must stop qbcla,
  and so must a CRL that another CA signed; and `-R` with `-n` must be
  refused.
- `tests/verify-qbcl` - the same node with peer verification on (`-C`, no
  `-n`), its induct bound to 0.0.0.0 while the plan names 127.0.0.1: the
  dialled peer's certificate must be checked against 127.0.0.1, the name
  dialled, and the bundle must arrive.
- `tests/dial-qbcl` - node 1 routes node 2 to an address where nothing
  answers: a dial there must wait out the idle timeout by the clock while
  bulk traffic to node 1 keeps the I/O thread busy, and stopping `qbcla`
  in the middle of a dial must end it within 4 s (`bpStop` kills a
  convergence layer that has not ended 5 s after it was asked to).
- `tests/wrongnode-qbcl` - two nodes: node 1's plan routes node 2 to the
  address where node 3 answers, with a certificate naming node 3.  Node 1
  sends a bundle a second for 28 s, once verifying node 3's certificate and
  once with `-n`; each time its dials there must back off (at most six), it
  must log the outage's failed send once, establish no session, name the
  address and both nodes for every dial, and close every session it opened,
  which node 3 must see.
- `tests/deliver-qbcl` - two nodes; node 3 has 1 MB of inbound heap and 1 MB
  of inbound file space, and node 1 sends it a 3 MB bundle, so node 3's
  acquisition waits for space that never frees.  Node 1 must end the session
  once its transfer has not moved for the idle time (`-t 6`), node 3 see
  the close, and node 1 log the bundle as failed as the session ends; a bundle node 3 then sends node 1 must arrive, and node 3 must
  still stop when asked to.
- `tests/window-qbcl` - one node sending to itself through netem on the
  loopback of private namespaces: over a 50 ms round trip, 200 small bundles
  must arrive within 5 s, which a sender with one bundle in flight cannot do
  in less than 10 s; with 2% of the packets lost as well, a 1 MB bundle and
  100 small ones must all arrive, the large one intact.  Under vgcheck, which
  runs the test without the capabilities netem needs, the phases run
  unimpaired and the time limit is not applied.
- `tests/acks-qbcl` - one node sending 50 bundles of 64 KiB to itself through
  netem on the loopback of private namespaces, 10 ms each way at 20 Mbit/s,
  one packet a datagram: with `-a 8` they must take at most 85% of the
  packets they take at the default, both ways together.  Under vgcheck the
  bundles are sent but the packets are not counted.
- `tests/packets-qbcl` - one node sending to itself through netem on the
  loopback of private namespaces, 10 ms each way at 1 Mbit/s: 1000 bundles of
  100 octets, on a window of 128 streams, must arrive in fewer packets, both
  ways together, than there are bundles, which a sender that gives each
  bundle a packet of its own, or a receiver that hands each spent stream back
  in a packet of its own, cannot do.  Under vgcheck, which runs the test
  without the capabilities netem needs, the bundles are sent but the packets
  are not counted.
- `tests/startup-qbcl` - one node with 50 MB of working memory: with
  heapmax at its default and `-L 64`, both start-up warnings must be
  logged; with `m heapmax 65536` and `-L 4`, neither.
- `tests/unplanned-qbcl` - one node in loopback, first with quotaclo and
  then with zclo in front of a qbcl outduct that no plan cites: a file and
  30 streamed bundles must arrive, over a session qbcla dialled for
  `ipn:1.0`, and no bundle may name no node.  A case whose daemons are not
  there is skipped.
- `tests/dtnnode-qbcl` - two nodes, node 2's certificate naming it
  `dtn://node2/`, under the default `-E require`: a dtn plan for it made
  with bpadmin, and then one made with dtn2admin, must carry node 1's
  bundle for `dtn://node2/in` over a session to a peer node 1 logs as
  `dtn://node2/`, authenticated; a plan for `dtn://node3/` naming node 2's
  address must be refused as the wrong node, naming both.  Before, node
  1's bundle stayed queued.  With `-N dtn://node2/`, node 2's start-up
  message must name that node ID and it must find no fault with its
  certificate; without `-N`, it must say that its certificate names
  `dtn://node2/`, not `ipn:2.0`; with `-N dtn://node3/` it must not start,
  naming both, and `-N dtn://node2/in` must be refused.
- `tests/idle-qbcl` - one node and `tests/qbclpeer`: with `-I 3`, a session
  that carries nothing must be closed with `QBCL_NO_ERROR`, reason `idle`;
  a bundle a second for 8 s must all go over the one session the node
  dials, which must end once they stop, and a bundle after that must arrive
  over a new one; the end lines of the session's two ends must mirror each
  other, what one sent the other took in, none failed, refused or
  cancelled.  Without `-I`, a session that carries nothing stays up.
- `tests/ipv6-qbcl` - one node over the IPv6 loopback, where it has `::1`:
  with the induct, outduct and plan all naming `[::1]:4680`, qbcla must come
  up and 20 bundles arrive, the peer named by its certificate; and with the
  induct on `[::]` and the outduct naming `127.0.0.1`, 20 bundles must arrive
  over IPv4 from the IPv6 socket.
- `tests/limit-qbcl` - one node and `tests/qbclpeer`: with `-L 1`, a session
  past the limit must be closed with `QBCL_NO_ERROR`, reason `busy`, while
  the one within it goes on; the node, sending to itself, must be refused by
  its own induct and back off (at most 6 refusals in 8 s, where a dialler
  that took the handshake for an accepted session made thousands); 8
  handshakes past the limit must be begun and the next refused with
  CONNECTION_REFUSED; and with the default limit, of five handshakes from
  one address that never finish, four must be answered and the fifth
  refused.
- `tests/mru-qbcl` - one node with `-M 200000`: a 100 KB bundle must arrive;
  a 500 KB one must be stopped at the MRU by the receiving end, which closes
  the session with `QBCL_PROTOCOL_ERROR`; a bundle after it must arrive over
  a new session.
- `tests/outage-qbcl` - two nodes; node 2's qbcla is stopped dead (SIGSTOP)
  under a session that is up while node 1 sends a bundle a second: node 1
  must end the session and say once that its sends fail; once node 2 is back
  (SIGCONT), a bundle must arrive within the dial backoff, over a new
  session, and 10 more after it; node 2 must have taken in no more bundles
  over the dead session than node 1 counted sent.  No privilege needed, so
  it runs under valgrind too.
- `tests/latency-qbcl` (optional) - `bping` round trips across a loopback,
  with latency-tcpv4's limits on the median: warm (10 ms), beside 50 Mbit/s
  of bulk (15 ms), over netem's 25 ms each way (60 ms), and on a new
  session each time with `-I 1` (15 ms, which fails the 23 ms a new
  session once waited for ngtcp2's pacer).  Measured on a 24-thread
  desktop: 0.8, 0.7, 50.9 and 2.6 ms.  `LATENCY_SCALE` scales the limits; under
  vgcheck it only measures.

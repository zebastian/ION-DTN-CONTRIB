# MQTT Convergence Layer Adapter (mqttcli / mqttclo)

A Bundle Protocol v7 convergence layer adapter pair that carries bundles over
an MQTT broker, enabling direct or store-and-forward delivery through standard
MQTT infrastructure.

- `mqttclo` — output daemon (MQTT publisher)
- `mqttcli` — input daemon (MQTT subscriber)

## Features

- Eclipse Paho MQTT C synchronous client (`libpaho-mqtt3cs`)
- Persistent sessions (`cleansession=0`) for offline queuing / store-and-forward
- Topic scheme: `ion/bundles/<duct_suffix>`
- Optional username/password auth (`-u` / `-p`)
- Optional TLS with server and mutual authentication (`-t` / `-c` / `-C` / `-k` / `-K`)
- see also pod man documentation

## Throughput and the broker's queue

`mqttclo` publishes one bundle at a time at QoS 1 and reports it sent to BP
when the broker's PUBACK arrives. Paho's own thread reads that
acknowledgement and wakes the sender at once. Between two nodes on one host,
through one mosquitto, a round trip takes about 1 ms, and 100-byte bundles
go about 2600 a second each way at once (`tests/mqtt-2node-rate`).
`mqttclo` used to wait in `MQTTClient_waitForCompletion` instead, which
polls in 100 ms steps; that cost every bundle after the first 100 ms and
held a duct to about ten bundles a second.

At that speed mosquitto's default queue limit loses bundles; see the next
section.

## Setting up the broker

`mqttclo` reports a bundle sent once the broker has acknowledged it, and ION
lets go of it then. Until the receiving node's `mqttcli` has taken it, the
broker holds the only copy, so the broker's settings decide whether bundles
survive. Mosquitto's defaults suit telemetry that can afford to lose a
message, not bundles.

The CLA ships a configuration for mosquitto 2.0 that keeps them:
[`doc/broker/dtn.conf`](doc/broker/dtn.conf) and
[`doc/broker/dtn.acl`](doc/broker/dtn.acl), installed to
`$(docdir)/mqtt/` (`/usr/local/share/doc/ion-dtn-contrib/mqtt/` by
default). Copy `dtn.conf` to `/etc/mosquitto/conf.d/`, and `dtn.acl` to
`/etc/mosquitto/` with mode 600 and one block per node; put the CA's
certificate and the broker's certificate and key in
`/etc/mosquitto/certs/`. Each node gets a certificate from that CA whose
CN is the suffix of its induct. The mosquitto.conf of the Debian and
Ubuntu packages already turns persistence on; elsewhere remove the `#`
from the two persistence lines of `dtn.conf`. `tests/mqtt-tls-acl` runs
two nodes through these files, broker restart included. Checked with
mosquitto 2.0.18, two nodes exchanged 5000 bundles each way through them,
all delivered, about 2500 a second, with round trips of 1.1 ms.

Each node gives its daemons the CA and a PEM file holding its certificate
and key; ION keeps at most 255 characters of a duct's command.

```
a induct  mqtt broker.example.org:8883/node1 'mqttcli -c /etc/ion/dtn-ca.crt -k /etc/ion/node1.pem'
a outduct mqtt broker.example.org:8883/node2 'mqttclo -c /etc/ion/dtn-ca.crt -k /etc/ion/node1.pem'
```

### Queue limits

By default mosquitto holds at most 1000 messages for a receiver beyond the
20 in flight (`max_queued_messages`), and drops the rest after it has
acknowledged them to the sender. Those bundles are lost, and the only trace
is one line in the broker's log for the whole episode: `Outgoing messages
are being dropped for client ion-cli-node1.` A receiver falls that far
behind while its node is down, or when bundles come faster than its node
acquires them; between two nodes at full speed the default lost about 600
of 5000.

`max_queued_bytes` drops the same way but counts payload bytes, so it can
be sized: the longest time a node's `mqttcli` may be away while the contact
plan still sends to it, times the contact rate - 1 MB/s for 15 minutes is
900 MB. Better still, keep the contact plan honest about when nodes are
reachable; then ION holds the bundles and the broker only bridges the gap.

`memory_limit` fails the other way: a broker at that limit disconnects the
sender instead of taking its message, `mqttclo` reports the bundle failed,
and ION keeps it. With 8 MB and an absent receiver, every acknowledged
message arrived. The limit covers the whole broker, though: once it is
reached the broker refuses new bundles for every node, and mosquitto may
drop a message it is sending out when it cannot allocate. It is a guard for
the host, to be set above what the queues need.

### Persistence

Without `persistence` - mosquitto's default, though not Debian's - a
restart of the broker loses every queued bundle and every node's session.
With it a clean stop saves everything, but a crash goes back to the last
save: what was queued since is lost, and what was delivered since comes
again. `autosave_interval` (1800 s by default) bounds that window; each save
writes the whole database. `autosave_on_changes` with a small count saves
far more often: saving after every message, queueing 5000 took 35 s instead
of 0.25 s.

### Sessions

`mqttcli` keeps a persistent session under the client ID
`ion-cli-<suffix>`, and the broker queues for a node only once that session
exists. A bundle sent to a node whose `mqttcli` has never connected, or
whose session the broker has lost, goes nowhere, and `mqttclo` still gets a
success acknowledgement: MQTT 3.1.1, which the CLA speaks, has no code for
"no subscribers". So start each node once before others send to it, and
keep persistence on. Leave `persistent_client_expiration` unset, or longer
than any node's absence, since an expired session is the same as none; it
would also clear the empty sessions `mqttclo` leaves behind, one per
restart, as its client ID contains its process ID. A suffix belongs to one
node only: two `mqttcli` with the same suffix take the session from each
other.

### Access control and TLS

Without them anyone who reaches the port can inject bundles into a node or
read its traffic. With `use_identity_as_username` the CN of a node's
certificate is the user the ACL names. With `dtn.acl`, a node receives
only its own topic - a subscription to `ion/bundles/#` gets it nothing more
- and may send to every node. Username and password (`-u`/`-p` with a
`password_file`) work as well, but the password then shows in the bprc and
in the process list.

- Under MQTT 3.1.1 the broker acknowledges a publish the ACL forbids as a
  success and drops it, so a node missing a write rule loses its bundles
  silently.
- `mqttcli` and `mqttclo` check that the broker's certificate comes from
  the CA, not that it names the broker's host. Give the DTN broker a CA of
  its own.
- The ACL decides who may send to a node, not who a bundle says it comes
  from; that is BPSec's job.

### Bundle size and the log

`mqttclo` sends bundles of up to 256 KiB. If `max_packet_size` is set, keep
it above that plus the topic, or the broker disconnects `mqttclo` on every
try. The broker's log is the only place trouble shows: `Outgoing messages
are being dropped` means lost bundles, `disconnected due to out of memory`
refused ones.

## Layout

```
src/mqttcla.h              shared constants, duct parser, config helpers
src/mqttclo.c              output daemon
src/mqttcli.c              input daemon
doc/*.pod                  man page sources (mqttcli, mqttclo)
tests/loopback-mqtt/       basic loopback send/receive (.optional)
tests/mqtt-store-forward/  offline subscriber queuing and redelivery (.optional)
tests/mqtt-2node-rate/     latency and rate both ways between two nodes
                           (.optional)
doc/broker/                mosquitto configuration for bundles (dtn.conf,
                           dtn.acl), installed to $(docdir)/mqtt/
tests/mqtt-tls-acl/        two nodes through a broker with TLS client
                           certificates, an ACL and persistence
                           (.optional)
tests/mqttcla_test.c       unit test of the option and duct name parsers
                           (make check)
```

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

QoS 1 covers the hop from publisher to broker, no further. A broker drops
the QoS 1 messages it holds for a subscriber beyond its queue limit -
mosquitto's `max_queued_messages`, 1000 by default - although it has already
acknowledged them to the publisher, so those bundles are lost to BP. A
subscriber falls that far behind while it is offline (the store-and-forward
case) or when bundles come faster than its node acquires them, as they can
at the start of a burst: between two nodes at full speed, mosquitto's
default dropped several hundred of 5000. For bulk transfer give the broker
room - `max_queued_messages 0` lifts the limit, and `max_queued_bytes` can
bound it by memory instead - or pace the duct with the contact plan's rate.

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
tests/mqtt-tls-acl/        two nodes through a broker with TLS client
                           certificates, an ACL and persistence
                           (.optional)
tests/mqttcla_test.c       unit test of the option and duct name parsers
                           (make check)
```

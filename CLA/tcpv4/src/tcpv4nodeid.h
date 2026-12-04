// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * tcpv4nodeid.h: node ID handling for the TCPCLv4 convergence layer.
 *
 * A TCPCLv4 peer names itself with a node ID in its
 * SESS_INIT (RFC 9174 4.6), and that node ID is what
 * the session engine keys sessions on: it decides
 * which egress plan a session may carry bundles for,
 * and it is what the certificate NODE-ID has to
 * authenticate (4.4.4.3).
 *
 * Node IDs are EIDs, so comparing them is not quite
 * string comparison: two spellings of the same ipn
 * node ID ("ipn:5", "ipn:5.0", "ipn:0.5.0") name the
 * same node.  Everything else compares literally, so
 * the node ID of an EID that is no node ID - a bundle's
 * destination, say - is the node's as its scheme spells
 * it: "dtn://name/" for "dtn://name/in".
 *
 * This unit is deliberately free of any dependency on
 * ION or on the rest of the CLA, so that it can be
 * unit tested on its own.
 */

#ifndef TCPV4NODEID_H
#define TCPV4NODEID_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Parse an ipn node ID into its node part - the allocator and node
 * number of RFC 9758, the service number being no part of a node's
 * identity.  "ipn:5", "ipn:5.0" and "ipn:0.5.0" all yield
 * allocator 0, node 5.  Returns 1 when nodeId is a well-formed ipn
 * node ID, 0 when it is not (a dtn node ID, say, or malformed).
 */
int tcpv4NodeIdIpn(const char *nodeId, uint64_t *allocator, uint64_t *node);

/*
 * Non-zero when the two node IDs name the same node.  Two ipn node
 * IDs are compared numerically, whatever their spelling; anything
 * else is compared literally.  A NULL or empty node ID names no
 * node and so matches nothing, itself included.
 */
int tcpv4NodeIdMatches(const char *a, const char *b);

/* Non-zero when nodeId is present and non-empty. */
int tcpv4NodeIdIsSet(const char *nodeId);

/*
 * The node ID of the node an EID names, into nodeId, which holds size
 * octets: for an ipn EID "ipn:N.0" ("ipn:A.N.0" with an allocator
 * other than the default), its service being no part of the node; for
 * a dtn EID "dtn://name/", the EID up to its node name (RFC 9171
 * 4.2.5.1.1); any other EID as it is, there being no rule to apply.
 * Returns 0, or -1, nodeId left empty, when the EID names no node -
 * none at all, an ipn EID that does not parse, dtn:none, a dtn EID
 * with no node name - or its node ID does not fit.
 */
int tcpv4NodeIdOfEid(const char *eid, char *nodeId, size_t size);

/*
 * Non-zero when the len octets at nodeId, as they came off the wire
 * in a SESS_INIT, can be a node ID at all: a URI (RFC 9174 4.6), so
 * a scheme name and a colon followed by nothing but the printable
 * ASCII that RFC 3986 2 leaves a URI made of.  This is not whether
 * the URI names a node - that is the scheme's business - but it
 * keeps a NUL, which would silently shorten the node ID, and
 * control characters, which would reach the log, out of the
 * session's identity.
 */
int tcpv4NodeIdIsWellFormed(const uint8_t *nodeId, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* TCPV4NODEID_H */

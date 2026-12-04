// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbclparse.h: the parsing the Qubicle convergence layer does on
 * text and octets that come from outside: the duct names
 * ION hands it, the node IDs in its peers' certificates,
 * and the DER those node IDs are wrapped in.
 *
 * This unit is deliberately free of any dependency on
 * ION, on a TLS library, or on the rest of the CLA, so
 * that it can be unit tested and fuzzed on its own.  It
 * compares node IDs with the TCPCLv4 CLA's node ID unit
 * (tcpv4nodeid.c), which is as free of them.
 */

#ifndef QBCLPARSE_H
#define QBCLPARSE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Parse a duct name of the form "host[:port]" into host, a buffer of
 * hostCap octets, and *port.  host is a DNS name, an IPv4 address, or an
 * IPv6 address in brackets ("[::1]:4570"), whose brackets are stripped,
 * so that host is what getaddrinfo() takes.  An IPv6 address out of
 * brackets is taken whole, with no port.  Returns 0 on success, -1 on
 * error.  Leaves *port at the caller's default when no ":port" is present.
 */
int qbclParseDuctName(const char *ductName, char *host, size_t hostCap,
		int *port);

/*
 * Sessions, dials and senders are keyed on node IDs, in any scheme
 * (RFC 9174 4.6), each held in this many octets: room for any EID that
 * ION can name a plan's neighbour by (MAX_EID_LEN, 80) and for any ipn
 * node ID, whose three numbers are 20 digits at most.  A certificate
 * whose node ID is longer names none.  Two node IDs are compared with
 * the TCPCLv4 CLA's tcpv4NodeIdMatches: "ipn:5", "ipn:5.0" and
 * "ipn:0.5.0" name one node, and anything else is compared literally.
 */
#define QBCL_MAX_NODEID_LEN 128

/*
 * The node ID of the node an EID names, into nodeId, which holds size
 * octets: for an ipn EID "ipn:N.0" ("ipn:A.N.0" with an allocator other
 * than the default), its service being no part of the node; for a dtn
 * EID "dtn://name/", the EID up to its node name (RFC 9171 4.2.5.1.1);
 * any other EID as it is, there being no rule to apply.  Returns 0, or
 * -1, nodeId left empty, when the EID names no node - none at all, an
 * ipn EID that does not parse, dtn:none, a dtn EID with no node name -
 * or its node ID does not fit.
 */
int qbclNodeIdOfEid(const char *eid, char *nodeId, size_t size);

/*
 * The node ID of the neighbour an egress plan names, into nodeId, which
 * holds size octets: a plan's neighbour EID is a node ID in whatever
 * scheme, "ipn:2.0" from ipnadmin or bpadmin, "dtn://name/" from
 * dtn2admin or bpadmin, and is reduced as qbclNodeIdOfEid reduces an
 * EID.  Returns -1, nodeId left empty, for a plan whose neighbour is no
 * one node: one of ION's wild cards, which end in '~' and stand for
 * every node whose ID they begin, or an EID that names no node.
 */
int qbclPlanNodeId(const char *neighborEid, char *nodeId, size_t size);

/*
 * Parse -N's node ID, the one this node goes by, into nodeId, which
 * holds size octets.  It has to be a node ID, a URI (RFC 9174 4.6) that
 * names a node and is that node's ID as peers compare node IDs:
 * "dtn://name/", not "dtn://name/in" or "dtn://name"; an ipn EID, whose
 * service is no part of its node, kept as "ipn:N.0"; any other URI as it
 * is.  Returns 0, or -1, nodeId left empty, if it is not one or does not
 * fit.
 */
int qbclParseNodeId(const char *arg, char *nodeId, size_t size);

/*
 * The node ID a certificate's BundleEID otherName (RFC 9174 4.4.2.1)
 * holds, given the raw DER of the otherName's value, into nodeId, which
 * holds size octets.  It is kept as the certificate spells it, so long
 * as it is a URI (RFC 9174 4.6): a NUL, which would shorten it into
 * another node's ID, or a control character, which would reach the
 * log, makes it none.  Returns 0, or -1, nodeId left empty, when der
 * holds no such node ID or it does not fit.
 */
int qbclCertNodeId(const unsigned char *der, size_t derLen, char *nodeId,
		size_t size);

/* The smallest acquisition window -M accepts (octets). */
#define QBCL_MIN_WINDOW 1024

/*
 * Parse the -M argument "mru[:window]": the largest bundle accepted, 0
 * for no limit (UINT64_MAX), and optionally the window, QBCL_MIN_WINDOW
 * to INT32_MAX octets.  *window is left alone when none is given.
 * Returns 0, or -1 on a malformed argument (nothing is stored).
 */
int qbclParseMru(const char *arg, uint64_t *mru, int *window);

/* The bounds of -W count[:bytes]. */
#define QBCL_MAX_TX_WINDOW 1024
#define QBCL_MIN_TX_BYTES  1024
#define QBCL_MAX_TX_BYTES  (1 << 30)

/*
 * Parse the -W argument "count[:bytes]": how many bundles may be in
 * flight on one connection at once, 1 to QBCL_MAX_TX_WINDOW, and
 * optionally the octets of the transmit ring they share,
 * QBCL_MIN_TX_BYTES to QBCL_MAX_TX_BYTES.  *bytes is left alone when
 * none is given.  Returns 0, or -1 on a malformed argument (nothing is
 * stored).
 */
int qbclParseWindow(const char *arg, int *count, int *bytes);

/*
 * Unwrap the IA5String (tag 0x16) that holds the node ID in a
 * BundleEID otherName (RFC 9174 4.4.2.1), given the raw DER of the
 * otherName's value.  On success *out points at the string's octets
 * inside der and the return value is their number; -1 when der is not
 * an IA5String that lies wholly inside derLen octets.
 */
int qbclIa5String(const unsigned char *der, size_t derLen,
		const unsigned char **out);

#ifdef __cplusplus
}
#endif

#endif /* QBCLPARSE_H */

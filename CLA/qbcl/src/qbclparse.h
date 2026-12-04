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
 * that it can be unit tested and fuzzed on its own.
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
 * The node number of an "ipn:<node>[.<service>]" node ID; 0 when the
 * EID names no ipn node (a dtn-scheme peer, say, which cannot be
 * matched to an ipn egress plan) or is malformed.
 */
uint64_t qbclNodeFromEid(const char *eid);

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

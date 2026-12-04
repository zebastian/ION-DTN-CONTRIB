// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quictls.h: TLS backend interface for the QUIC convergence layer.
 *
 * The QUIC transport engine (quicsession.c) is backend-neutral; all
 * dependence on a specific TLS library is confined behind this
 * interface and implemented in one quictls_<backend>.c file.  The
 * ngtcp2 crypto callbacks themselves are already backend-neutral, so
 * only credential and session setup plus randomness live here.
 */

#ifndef QUICTLS_H
#define QUICTLS_H

#include <ngtcp2/ngtcp2_crypto.h>
#include "quiccla.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Per-session credentials (cert / key / trust anchors), shared by all
 * connections of one QuicSession.  Opaque; defined by the backend.
 */
typedef struct QuicTlsCreds QuicTlsCreds;

/* Per-connection TLS session.  Opaque; defined by the backend. */
typedef struct QuicTlsConn QuicTlsConn;

/*
 * Fill buf with len cryptographically strong random bytes.  Returns
 * 0 on success, -1 on failure.
 */
int quicTlsRand(void *buf, size_t len);

/*
 * Allocate credentials from cfg for a client (isServer == 0) or a
 * server (isServer != 0).  A server requires cert + key, and a client
 * presents them when the server asks; both verify their peers against
 * cfg->caFile, or the system trust store when none is given.  Returns
 * NULL on failure.
 */
QuicTlsCreds *quicTlsCredsNew(const QuicClaConfig *cfg, int isServer);
void	      quicTlsCredsFree(QuicTlsCreds *creds);

/*
 * Create a TLS session bound to creds and to connRef (which ngtcp2's
 * crypto layer uses to recover the ngtcp2_conn).  ALPN, SNI and peer
 * verification are taken from cfg.  Returns NULL on failure.
 *
 * peerHost: what the peer's certificate must name when this node
 * opens the connection, NULL when it accepts it.  It must stay valid
 * for the life of the connection.
 *
 * Unless cfg->noVerify, a server asks the client for a certificate
 * too, so that the node ID the client names can be authenticated, and
 * fails the handshake on one that does not verify.  A client that
 * presents none still connects, unauthenticated: QUICCL does not
 * oblige a client to hold a certificate.
 */
QuicTlsConn *quicTlsConnNew(const QuicClaConfig *cfg, QuicTlsCreds *creds,
		ngtcp2_crypto_conn_ref *connRef, int isServer,
		const char *peerHost);
void	     quicTlsConnFree(QuicTlsConn *conn);

/* The native TLS handle to pass to ngtcp2_conn_set_tls_native_handle. */
void *quicTlsNativeHandle(QuicTlsConn *conn);

/*
 * Non-zero once the peer has presented a certificate that verified
 * against the trust anchors: what a NODE-ID needs to mean anything.
 */
int quicTlsPeerAuthenticated(QuicTlsConn *conn);

/*
 * Result of checking a node ID against the NODE-IDs of the peer's
 * certificate, in the three ways RFC 9174 4.4.4 defines.
 */
#define QUIC_NODEID_SUCCESS 1	 /* A NODE-ID is present and matches. */
#define QUIC_NODEID_ABSENT  0	 /* The certificate carries no NODE-ID. */
#define QUIC_NODEID_FAILURE (-1) /* NODE-IDs present, none matches. */
#define QUIC_NODEID_ERROR   (-2) /* No verified peer certificate. */

/*
 * Check nodeId against the NODE-IDs of the peer's end-entity
 * certificate (RFC 9174 4.4.4.3): subjectAltName otherNames of form
 * id-on-bundleEID whose value is a node ID (RFC 9174 4.4.1).  Two ipn
 * node IDs match when they name the same node, however spelled.
 * Returns one of QUIC_NODEID_*.
 */
int quicTlsMatchNodeId(QuicTlsConn *conn, const char *nodeId);

/*
 * Check nodeId against the NODE-IDs of this node's own certificate,
 * the one creds present, as a peer will check it.  Returns one of
 * QUIC_NODEID_*, QUIC_NODEID_ERROR when creds hold no certificate.
 */
int quicTlsCredsMatchNodeId(QuicTlsCreds *creds, const char *nodeId);

#ifdef __cplusplus
}
#endif

#endif /* QUICTLS_H */

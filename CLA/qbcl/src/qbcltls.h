// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbcltls.h: TLS backend interface for the Qubicle convergence
 * layer.
 *
 * The QUIC transport engine (qbclsession.c) is backend-neutral; all
 * dependence on a specific TLS library is confined behind this
 * interface and implemented in one qbcltls_<backend>.c file.  The
 * ngtcp2 crypto callbacks themselves are already backend-neutral, so
 * only credential and session setup plus randomness live here.
 */

#ifndef QBCLTLS_H
#define QBCLTLS_H

#include <ngtcp2/ngtcp2_crypto.h>
#include <stddef.h>
#include "qbcla.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Per-engine credentials (cert / key / trust anchors), shared by all
 * connections of one QbclSession.  Opaque; defined by the backend.
 */
typedef struct QbclTlsCreds QbclTlsCreds;

/* Per-connection TLS session.  Opaque; defined by the backend. */
typedef struct QbclTlsConn QbclTlsConn;

/*
 * Fill buf with len cryptographically strong random bytes.  Returns 0 on
 * success, -1 on failure.
 */
int qbclTlsRand(void *buf, size_t len);

/*
 * Allocate credentials from cfg for a client (isServer == 0) or a server
 * (isServer != 0).  A server requires cert + key; a client verifies
 * against cfg->caFile, or the system trust store when none is given.
 * Returns NULL on failure.
 */
QbclTlsCreds *qbclTlsCredsNew(const QbclConfig *cfg, int isServer);
void	      qbclTlsCredsFree(QbclTlsCreds *creds);

/*
 * Create a TLS session bound to creds and to connRef (which ngtcp2's
 * crypto layer uses to recover the ngtcp2_conn).  ALPN and peer
 * verification are taken from cfg.  peerHost is what the peer's
 * certificate must name when this node opens the connection, and its
 * SNI; NULL when it accepts the connection.  It must stay valid for
 * the life of the connection.  peerAddr is the peer's address, which
 * what is logged of its certificate names.  Returns NULL on failure.
 */
QbclTlsConn *qbclTlsConnNew(const QbclConfig *cfg, QbclTlsCreds *creds,
		ngtcp2_crypto_conn_ref *connRef, int isServer,
		const char *peerHost, const char *peerAddr);
void	     qbclTlsConnFree(QbclTlsConn *conn);

/* The native TLS handle to pass to ngtcp2_conn_set_tls_native_handle. */
void *qbclTlsNativeHandle(QbclTlsConn *conn);

/*
 * Copy the peer's DTN Node ID, taken from the BundleEID otherName of its
 * certificate (RFC 9174, section 4.4.2), into eid, len octets, as the
 * certificate spells it (qbclCertNodeId).  Returns 0 on success, -1 when
 * the peer sent no certificate or it carries no Node ID that fits.
 */
int qbclTlsPeerNodeId(QbclTlsConn *conn, char *eid, size_t len);

/*
 * The same for this node's own certificate, the first in the PEM file
 * certFile: the node ID by which its peers know it.  Returns 0 on
 * success, -1 when the file cannot be read or the certificate carries
 * no Node ID that fits.
 */
int qbclTlsCertNodeId(const char *certFile, char *eid, size_t len);

/*
 * Whether the peer's certificate, as the handshake checked it, verified
 * against the trust anchors and the revocation lists (-R), named the
 * host or address dialled if this node opened the connection, and met
 * the certificate profile of RFC 9174 4.4.2 and -B.  Returns 1 if it
 * did, 0 if it did not, the peer sent none, or nothing is verified
 * (-E none).
 */
int qbclTlsPeerVerified(QbclTlsConn *conn);

#ifdef __cplusplus
}
#endif

#endif /* QBCLTLS_H */

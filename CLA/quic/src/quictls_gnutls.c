// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quictls_gnutls.c: GnuTLS backend for the QUIC convergence
 * layer (see quictls.h).
 */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include "ion.h"
#include "quiccla.h"
#include "quictls.h"
#include "quicudp.h"
#include "tcpv4nodeid.h"
#include "tcpv4x509.h"

struct QuicTlsCreds
{
	gnutls_certificate_credentials_t cred;
};

struct QuicTlsConn
{
	/*
	 * What the session's pointer points to: ngtcp2's crypto layer
	 * reads it as the connection's conn-ref, and the verify
	 * function below as the QuicTlsConn it starts.
	 */
	ngtcp2_crypto_conn_ref ref;
	gnutls_session_t       session;
	int		       isServer;
	const char	      *peerHost;      /* opened to; NULL if accepted. */
	int		       authenticated; /* peer's certificate verified. */
};

int quicTlsRand(void *buf, size_t len)
{
	return gnutls_rnd(GNUTLS_RND_RANDOM, buf, len) == 0 ? 0 : -1;
}

QuicTlsCreds *quicTlsCredsNew(const QuicClaConfig *cfg, int isServer)
{
	QuicTlsCreds *creds = MTAKE(sizeof(QuicTlsCreds));

	if (creds == NULL)
	{
		return NULL;
	}

	if (gnutls_certificate_allocate_credentials(&creds->cred) != 0)
	{
		MRELEASE(creds);
		return NULL;
	}

	/*
	 * Both roles verify their peer: the server checks the
	 * certificate a client presents, since that is what can
	 * authenticate the node ID the client names.
	 */

	if (cfg->caFile[0] != '\0')
	{
		int rc = gnutls_certificate_set_x509_trust_file(creds->cred,
				cfg->caFile, GNUTLS_X509_FMT_PEM);

		if (rc < 1) /* Negative on error, 0 if it held no CA. */
		{
			putErrmsg("quiccla: can't load CA file.",
					rc < 0 ? gnutls_strerror(rc) :
						 cfg->caFile);
			gnutls_certificate_free_credentials(creds->cred);
			MRELEASE(creds);
			return NULL;
		}
	}
	else
	{
		gnutls_certificate_set_x509_system_trust(creds->cred);
	}

	if (cfg->certFile[0] != '\0' && cfg->keyFile[0] != '\0')
	{
		if (gnutls_certificate_set_x509_key_file(creds->cred,
				    cfg->certFile, cfg->keyFile,
				    GNUTLS_X509_FMT_PEM) != 0 &&
				isServer)
		{
			putErrmsg("quiccla: can't load cert/key.", NULL);
			gnutls_certificate_free_credentials(creds->cred);
			MRELEASE(creds);
			return NULL;
		}
	}

	return creds;
}

void quicTlsCredsFree(QuicTlsCreds *creds)
{
	if (creds == NULL)
	{
		return;
	}

	gnutls_certificate_free_credentials(creds->cred);
	MRELEASE(creds);
}

/* The peer's address, for a log. */

static void peerName(QuicTlsConn *conn, char *name, size_t size)
{
	ngtcp2_conn	  *qconn = conn->ref.get_conn(&conn->ref);
	const ngtcp2_path *path = qconn ? ngtcp2_conn_get_path(qconn) : NULL;

	quicUdpAddrName(path ? (const struct sockaddr *) path->remote.addr : NULL,
			path ? (socklen_t) path->remote.addrlen : 0, name, size);
}

/*
 * Verify the peer's certificate as the handshake receives it.  A
 * client need not present one (quictls.h), so a server lets one that
 * presented none through, unauthenticated, for the node ID policy to
 * judge; a certificate that is presented has to verify, and one that
 * does not is logged with the reason and the peer's address.
 */

static int verifyPeer(gnutls_session_t session)
{
	QuicTlsConn   *conn = gnutls_session_get_ptr(session);
	unsigned int   count = 0;
	unsigned int   status = GNUTLS_CERT_INVALID;
	gnutls_datum_t why = { NULL, 0 };
	char	       peer[QUIC_MAX_HOST_LEN + 16];
	char	       memo[512];

	if (gnutls_certificate_get_peers(session, &count) == NULL || count == 0)
	{
		if (conn->isServer)
		{
			return 0;
		}
	}
	else
	{
		oK(gnutls_certificate_verify_peers3(session,
				conn->isServer ? NULL : conn->peerHost, &status));
		if (status == 0)
		{
			conn->authenticated = 1;
			return 0;
		}

		if (gnutls_certificate_verification_status_print(status,
				    GNUTLS_CRT_X509, &why, 0) < 0)
		{
			why.data = NULL;
		}
	}

	peerName(conn, peer, sizeof peer);

	isprintf(memo, sizeof memo,
			"[?] quic: peer's certificate does not verify (%s);",
			why.data ? (char *) why.data : "no certificate");
	writeMemoNote(memo, peer);
	gnutls_free(why.data);
	return GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR;
}

QuicTlsConn *quicTlsConnNew(const QuicClaConfig *cfg, QuicTlsCreds *creds,
		ngtcp2_crypto_conn_ref *connRef, int isServer,
		const char *peerHost)
{
	QuicTlsConn   *conn = MTAKE(sizeof(QuicTlsConn));
	gnutls_datum_t alpn;
	int	       rc;

	if (conn == NULL)
	{
		return NULL;
	}

	memset(conn, 0, sizeof(*conn));
	conn->ref = *connRef;
	conn->isServer = isServer;
	conn->peerHost = peerHost;
	if (gnutls_init(&conn->session,
			    isServer ? GNUTLS_SERVER : GNUTLS_CLIENT) != 0)
	{
		MRELEASE(conn);
		return NULL;
	}

	rc = isServer ? ngtcp2_crypto_gnutls_configure_server_session(conn->session) :
			ngtcp2_crypto_gnutls_configure_client_session(conn->session);
	if (rc != 0)
	{
		gnutls_deinit(conn->session);
		MRELEASE(conn);
		return NULL;
	}

	/*
	 * QUIC requires TLS 1.3 with middlebox-compatibility mode off
	 * (RFC 9001); the default GnuTLS priority leaves compat mode on,
	 * which a strict peer (e.g. picotls) rejects.  Use the QUIC
	 * priority string from the ngtcp2 GnuTLS examples.
	 */

	gnutls_priority_set_direct(conn->session,
			"%DISABLE_TLS13_COMPAT_MODE:NORMAL:-VERS-ALL:"
			"+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:+AES-256-GCM:"
			"+CHACHA20-POLY1305:+AES-128-CCM:-GROUP-ALL:"
			"+GROUP-SECP256R1:+GROUP-X25519:+GROUP-SECP384R1:"
			"+GROUP-SECP521R1",
			NULL);
	gnutls_credentials_set(conn->session, GNUTLS_CRD_CERTIFICATE,
			creds->cred);

	if (!isServer)
	{
		/*
		 * The peer's name, not cfg->host: that is the host
		 * of this node's own induct, e.g. 0.0.0.0.
		 */
		gnutls_server_name_set(conn->session, GNUTLS_NAME_DNS, peerHost,
				strlen(peerHost));
	}

	if (!cfg->noVerify)
	{
		/*
		 * As a server, ask for the client's certificate, without
		 * naming the CAs this node trusts: a list as long as a
		 * system trust store would swell the handshake past
		 * what QUIC lets a server send to an address it has not
		 * validated (RFC 9000 8.1), and a client that is not
		 * told which CAs to pick from presents the one
		 * certificate it has.
		 */

		if (isServer)
		{
			gnutls_certificate_server_set_request(conn->session,
					GNUTLS_CERT_REQUEST);
			gnutls_certificate_send_x509_rdn_sequence(conn->session,
					1);
		}

		gnutls_session_set_verify_function(conn->session, verifyPeer);
	}

	alpn.data = (unsigned char *) (uintptr_t) cfg->alpn;
	alpn.size = strlen(cfg->alpn);
	gnutls_alpn_set_protocols(conn->session, &alpn, 1, 0);

	gnutls_session_set_ptr(conn->session, &conn->ref);
	return conn;
}

void quicTlsConnFree(QuicTlsConn *conn)
{
	if (conn == NULL)
	{
		return;
	}

	gnutls_deinit(conn->session);
	MRELEASE(conn);
}

void *quicTlsNativeHandle(QuicTlsConn *conn)
{
	return conn->session;
}

int quicTlsPeerAuthenticated(QuicTlsConn *conn)
{
	return conn != NULL && conn->authenticated;
}

/*
 * Import the peer's end-entity certificate, the one that identifies
 * it (RFC 9174 4.4.4.3).  Returns 0 on success.
 */

static int peerCert(QuicTlsConn *conn, gnutls_x509_crt_t *crt)
{
	const gnutls_datum_t *certs;
	unsigned int	      count = 0;

	certs = gnutls_certificate_get_peers(conn->session, &count);
	if (certs == NULL || count == 0)
	{
		return -1;
	}

	if (gnutls_x509_crt_init(crt) < 0)
	{
		return -1;
	}

	if (gnutls_x509_crt_import(*crt, &certs[0], GNUTLS_X509_FMT_DER) < 0)
	{
		gnutls_x509_crt_deinit(*crt);
		return -1;
	}

	return 0;
}

/*
 * id-on-bundleEID, the PKIX Other Name Form RFC 9174 8.10 registers
 * for a bundle endpoint ID.
 */
#define QUIC_OID_BUNDLE_EID "1.3.6.1.5.5.7.8.11"

int quicTlsMatchNodeId(QuicTlsConn *conn, const char *nodeId)
{
	gnutls_x509_crt_t crt;
	unsigned int	  seq;
	int		  found = 0;
	int		  matched = 0;

	if (!quicTlsPeerAuthenticated(conn) || !tcpv4NodeIdIsSet(nodeId) ||
			peerCert(conn, &crt) < 0)
	{
		return QUIC_NODEID_ERROR;
	}

	for (seq = 0; !matched; seq++)
	{
		unsigned char value[512];
		char	      oid[128];
		char	      uri[512];
		size_t	      valueLen = sizeof value;
		size_t	      oidLen = sizeof oid;
		unsigned int  type = 0;
		int	      rc;

		rc = gnutls_x509_crt_get_subject_alt_name2(crt, seq, value,
				&valueLen, &type, NULL);
		if (rc == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
		{
			break; /* End of the subjectAltName list. */
		}

		if (rc < 0 || type != GNUTLS_SAN_OTHERNAME)
		{
			/*
			 * Too large to be a node ID, or some other
			 * name form; either way, not a NODE-ID.
			 */

			continue;
		}

		if (gnutls_x509_crt_get_subject_alt_othername_oid(crt, seq, oid,
				    &oidLen) < 0 ||
				strcmp(oid, QUIC_OID_BUNDLE_EID) != 0)
		{
			continue;
		}

		/*
		 * RFC 9174 4.4.1: a value that is not a node ID - some
		 * other endpoint, or malformed - is no NODE-ID.
		 */

		if (tcpv4X509BundleEid(value, valueLen, uri, sizeof uri) < 0 ||
				!tcpv4X509IsNodeId(uri))
		{
			continue;
		}

		found = 1;
		matched = tcpv4NodeIdMatches(uri, nodeId);
	}

	gnutls_x509_crt_deinit(crt);
	if (matched)
	{
		return QUIC_NODEID_SUCCESS;
	}

	return found ? QUIC_NODEID_FAILURE : QUIC_NODEID_ABSENT;
}

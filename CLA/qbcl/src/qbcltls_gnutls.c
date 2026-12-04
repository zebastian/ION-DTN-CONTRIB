// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbcltls_gnutls.c: GnuTLS backend for the Qubicle convergence
 * layer (see qbcltls.h).
 */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include <arpa/inet.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <netinet/in.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "ion.h"
#include "qbcla.h"
#include "qbclparse.h"
#include "qbcltls.h"

struct QbclTlsCreds
{
	gnutls_certificate_credentials_t cred;
};

struct QbclTlsConn
{
	gnutls_session_t session;
};

int qbclTlsRand(void *buf, size_t len)
{
	return gnutls_rnd(GNUTLS_RND_RANDOM, buf, len) == 0 ? 0 : -1;
}

QbclTlsCreds *qbclTlsCredsNew(const QbclConfig *cfg, int isServer)
{
	QbclTlsCreds *creds = MTAKE(sizeof(QbclTlsCreds));

	if (creds == NULL)
	{
		return NULL;
	}

	if (gnutls_certificate_allocate_credentials(&creds->cred) != 0)
	{
		MRELEASE(creds);
		return NULL;
	}

	if (cfg->caFile[0] != '\0')
	{
		gnutls_certificate_set_x509_trust_file(creds->cred, cfg->caFile,
				GNUTLS_X509_FMT_PEM);
	}
	else if (!isServer || cfg->nodeIdPolicy != QBCL_NODEID_NONE)
	{
		/*
		 * Without -C the system's anchors are trusted, for a peer
		 * that dials this node as well: under -E require and prefer
		 * its certificate is checked against them.
		 */

		gnutls_certificate_set_x509_system_trust(creds->cred);
	}

	if (cfg->certFile[0] != '\0' && cfg->keyFile[0] != '\0')
	{
		if (gnutls_certificate_set_x509_key_file(creds->cred,
				    cfg->certFile, cfg->keyFile,
				    GNUTLS_X509_FMT_PEM) != 0 &&
				isServer)
		{
			putErrmsg("qbcla: can't load cert/key.", NULL);
			gnutls_certificate_free_credentials(creds->cred);
			MRELEASE(creds);
			return NULL;
		}
	}

	return creds;
}

void qbclTlsCredsFree(QbclTlsCreds *creds)
{
	if (creds == NULL)
	{
		return;
	}

	gnutls_certificate_free_credentials(creds->cred);
	MRELEASE(creds);
}

/* Whether host is an IPv4 or IPv6 address rather than a name. */

static int isAddress(const char *host)
{
	unsigned char addr[sizeof(struct in6_addr)];

	return inet_pton(AF_INET, host, addr) == 1 ||
			inet_pton(AF_INET6, host, addr) == 1;
}

QbclTlsConn *qbclTlsConnNew(const QbclConfig *cfg, QbclTlsCreds *creds,
		ngtcp2_crypto_conn_ref *connRef, int isServer,
		const char *peerHost)
{
	QbclTlsConn   *conn = MTAKE(sizeof(QbclTlsConn));
	gnutls_datum_t alpn;
	int	       rc;

	if (conn == NULL)
	{
		return NULL;
	}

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

	if (isServer)
	{
		/*
		 * Ask the peer for its certificate: it is what names the
		 * node at the far end (its BundleEID otherName), and
		 * without it an accepted connection cannot be tied to the
		 * node it belongs to.  Requested, not required, so that a
		 * peer with no certificate can still deliver bundles to
		 * this node; it just cannot be sent any.
		 */

		gnutls_certificate_server_set_request(conn->session,
				GNUTLS_CERT_REQUEST);

		/*
		 * Name no acceptable CAs in the request: a GnuTLS peer sends
		 * no certificate whose issuer the list leaves out, and one
		 * that does not verify must still name its node, if only to
		 * be logged.  The list, every anchor's name, would also
		 * swell the handshake.
		 *
		 * Nor is the certificate verified in the handshake, which
		 * one that does not verify would fail: the session it opens
		 * may still deliver bundles.  qbclTlsPeerVerified decides,
		 * once the handshake is done, whether bundles go back over
		 * it.
		 */

		gnutls_certificate_send_x509_rdn_sequence(conn->session, 1);
	}
	else
	{
		/*
		 * The peer's name, not cfg->host: that is the host of this
		 * node's own induct, e.g. 0.0.0.0.  An address is checked
		 * against the certificate all the same, but is not sent as
		 * the server name, which RFC 6066 3 has be a DNS name: a
		 * GnuTLS server fails the handshake on an IPv6 one.
		 */

		if (!isAddress(peerHost))
		{
			gnutls_server_name_set(conn->session, GNUTLS_NAME_DNS,
					peerHost, strlen(peerHost));
		}

		/*
		 * Under -E require a dialled peer's certificate must verify,
		 * for the address dialled, or the handshake fails.  Under
		 * prefer it is checked once the handshake is done, and under
		 * none not at all.
		 */

		if (cfg->nodeIdPolicy == QBCL_NODEID_REQUIRE)
		{
			gnutls_session_set_verify_cert(conn->session, peerHost,
					0);
		}
	}

	alpn.data = (unsigned char *) (uintptr_t) cfg->alpn;
	alpn.size = strlen(cfg->alpn);
	gnutls_alpn_set_protocols(conn->session, &alpn, 1, 0);

	gnutls_session_set_ptr(conn->session, connRef);
	return conn;
}

void qbclTlsConnFree(QbclTlsConn *conn)
{
	if (conn == NULL)
	{
		return;
	}

	gnutls_deinit(conn->session);
	MRELEASE(conn);
}

void *qbclTlsNativeHandle(QbclTlsConn *conn)
{
	return conn->session;
}

int qbclTlsPeerVerified(QbclTlsConn *conn, const char *peerHost)
{
	unsigned int nCerts = 0;
	unsigned int status = 0;
	int	     rc;

	if (gnutls_certificate_get_peers(conn->session, &nCerts) == NULL ||
			nCerts == 0)
	{
		return 0;
	}

	rc = peerHost != NULL ?
			gnutls_certificate_verify_peers3(conn->session,
					peerHost, &status) :
			gnutls_certificate_verify_peers2(conn->session, &status);
	return rc == 0 && status == 0 ? 1 : 0;
}

/*
 * id-on-bundleEID, the otherName form that carries a DTN Node ID in a
 * certificate (RFC 9174, section 4.4.2).
 */
#define QBCL_OID_BUNDLE_EID "1.3.6.1.5.5.7.8.11"

int qbclTlsPeerNodeId(QbclTlsConn *conn, char *eid, size_t len)
{
	const gnutls_datum_t *certs;
	unsigned int	      nCerts = 0;
	gnutls_x509_crt_t     crt;
	unsigned int	      seq;
	int		      result = -1;

	certs = gnutls_certificate_get_peers(conn->session, &nCerts);
	if (certs == NULL || nCerts == 0)
	{
		return -1; /* Peer sent no certificate. */
	}

	if (gnutls_x509_crt_init(&crt) != 0)
	{
		return -1;
	}

	if (gnutls_x509_crt_import(crt, &certs[0], GNUTLS_X509_FMT_DER) != 0)
	{
		gnutls_x509_crt_deinit(crt);
		return -1;
	}

	for (seq = 0; result < 0; seq++)
	{
		unsigned char	     san[512];
		size_t		     sanLen = sizeof(san);
		char		     oid[128];
		size_t		     oidLen = sizeof(oid);
		unsigned int	     critical;
		const unsigned char *id;
		int		     idLen;
		int		     rc;

		rc = gnutls_x509_crt_get_subject_alt_name2(crt, seq, san,
				&sanLen, &critical, NULL);
		if (rc == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
		{
			break; /* No more subject alternative names. */
		}

		if (rc != GNUTLS_SAN_OTHERNAME)
		{
			continue; /* Not an otherName (or too big to hold). */
		}

		if (gnutls_x509_crt_get_subject_alt_othername_oid(crt, seq, oid,
				    &oidLen) < 0 ||
				strcmp(oid, QBCL_OID_BUNDLE_EID) != 0)
		{
			continue;
		}

		/*
		 * GnuTLS hands back the otherName's value as raw DER
		 * for forms it does not itself decode.
		 */

		idLen = qbclIa5String(san, sanLen, &id);
		if (idLen > 0 && (size_t) idLen < len)
		{
			memcpy(eid, id, idLen);
			eid[idLen] = '\0';
			result = 0;
		}
	}

	gnutls_x509_crt_deinit(crt);
	return result;
}

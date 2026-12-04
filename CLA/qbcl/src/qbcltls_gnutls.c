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
	/*
	 * What the session's pointer points to: ngtcp2's crypto layer
	 * reads it as the connection's conn-ref, and the verify
	 * function below as the QbclTlsConn it starts.
	 */
	ngtcp2_crypto_conn_ref ref;
	gnutls_session_t       session;
	int		       isServer;
	int		       mustVerify;    /* fail the handshake if not. */
	int		       ekuPolicy;     /* -B, a QBCL_POL_ value. */
	int		       authenticated; /* peer's certificate verified. */
	const char	      *peerHost;      /* dialled; NULL if accepted. */
	char		       peer[QBCL_MAX_HOST_LEN + 8]; /* for the log. */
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
	else if (!isServer || cfg->nodeIdPolicy != QBCL_POL_NONE)
	{
		/*
		 * Without -C the system's anchors are trusted, for a peer
		 * that dials this node as well: under -E require and prefer
		 * its certificate is checked against them.
		 */

		gnutls_certificate_set_x509_system_trust(creds->cred);
	}

	/*
	 * RFC 9174 4.4.4.1 has the path validation of RFC 5280 done, of
	 * which whether the issuer has withdrawn the certificate is a
	 * part (6.3).  -R gives revocation lists, after the trust
	 * anchors as GnuTLS requires; the check is on only with one.
	 * A list is a file, which a disconnected node can be given in
	 * advance, where an OCSP responder may be out of its reach.  A
	 * file that does not load is fatal: the node would otherwise
	 * run believing it checks revocation when it does not.  So is
	 * a list no trusted CA signed, which would withdraw nothing they
	 * issued: GnuTLS checks a list against the anchors as it is
	 * added, with the flag set before it.
	 */

	if (cfg->crlFile[0] != '\0')
	{
		int rc;

		gnutls_certificate_set_flags(creds->cred,
				GNUTLS_CERTIFICATE_VERIFY_CRLS);
		rc = gnutls_certificate_set_x509_crl_file(creds->cred,
				cfg->crlFile, GNUTLS_X509_FMT_PEM);
		if (rc < 1) /* Negative on error, 0 if it held no list. */
		{
			putErrmsg("qbcla: can't load CRL file.",
					rc < 0 ? gnutls_strerror(rc) :
						 cfg->crlFile);
			gnutls_certificate_free_credentials(creds->cred);
			MRELEASE(creds);
			return NULL;
		}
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

/*
 * Import the peer's end-entity certificate, the one that identifies
 * it.  Returns 0 on success.
 */

static int peerCert(QbclTlsConn *conn, gnutls_x509_crt_t *crt)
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
 * id-kp-bundleSecurity, the PKIX Extended Key Purpose RFC 9174 8.11
 * registers for a certificate meant for bundle security.
 */
#define QBCL_OID_BUNDLE_SECURITY "1.3.6.1.5.5.7.3.35"

/*
 * Apply the certificate profile of RFC 9174 4.4.2 to the peer's
 * end-entity certificate, as 4.4.4.1 has it done, and log what it
 * finds with the peer's address.  4.4.2 asks for less than one might
 * assume: a certificate SHOULD carry id-kp-bundleSecurity, MAY carry
 * id-kp-clientAuth and id-kp-serverAuth, and need carry no EKU at all.
 * So the certificate is usable when its EKU names the TLS purpose the
 * peer's role needs, id-kp-bundleSecurity or anyExtendedKeyUsage, or
 * when it has no EKU; one whose EKU names none of those was issued for
 * something else, and RFC 5280 4.2.1.12 forbids using it here.  That
 * matters beyond the handshake: the Node ID rests on this certificate.
 * Returns 0 when the certificate may authenticate the peer, else -1.
 */

static int checkProfile(QbclTlsConn *conn)
{
	gnutls_x509_crt_t crt;
	const char	 *tlsPurpose;
	unsigned int	  usage = 0;
	unsigned int	  critical;
	unsigned int	  seq;
	int		  restricted = 0;
	int		  usable = 0;
	int		  forBundles = 0;
	int		  rc;

	if (peerCert(conn, &crt) < 0)
	{
		return -1;
	}

	/*
	 * A key usage that withholds digitalSignature says the key is
	 * not for signing (RFC 5280 4.2.1.3), and every TLS 1.3 cipher
	 * suite authenticates the peer by a signature.
	 */

	rc = gnutls_x509_crt_get_key_usage(crt, &usage, &critical);
	if (rc >= 0 && !(usage & GNUTLS_KEY_DIGITAL_SIGNATURE))
	{
		gnutls_x509_crt_deinit(crt);
		writeMemoNote("[?] qbcl: peer's certificate key usage does not"
			      " allow the signature that would authenticate"
			      " it (RFC 9174 4.4.4.1);",
				conn->peer);
		return -1;
	}

	/*
	 * The node that dials is RFC 9174's active entity, the TLS client,
	 * and the node dialled its passive one, the server, so the peer's
	 * TLS purpose is the other role's.
	 */

	tlsPurpose = conn->isServer ? GNUTLS_KP_TLS_WWW_CLIENT :
				      GNUTLS_KP_TLS_WWW_SERVER;
	for (seq = 0;; seq++)
	{
		char   oid[128];
		size_t oidLen = sizeof oid;

		rc = gnutls_x509_crt_get_key_purpose_oid(crt, seq, oid, &oidLen,
				&critical);
		if (rc == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
		{
			break; /* The end of the list, or no EKU at all. */
		}

		restricted = 1;
		if (rc < 0)
		{
			/*
			 * Too long to be a purpose this knows, which is
			 * still a restriction; anything else leaves the
			 * rest of the list unread, so unusable.
			 */

			if (rc == GNUTLS_E_SHORT_MEMORY_BUFFER)
			{
				continue;
			}

			usable = 0;
			break;
		}

		if (strcmp(oid, GNUTLS_KP_ANY) == 0 ||
				strcmp(oid, QBCL_OID_BUNDLE_SECURITY) == 0)
		{
			usable = 1;
			forBundles = 1;
		}
		else if (strcmp(oid, tlsPurpose) == 0)
		{
			usable = 1;
		}
	}

	gnutls_x509_crt_deinit(crt);
	if (!restricted)
	{
		writeMemoNote("[i] qbcl: peer's certificate carries no extended"
			      " key usage (RFC 9174 4.4.2);",
				conn->peer);
		return 0;
	}

	if (!usable)
	{
		writeMemoNote("[?] qbcl: peer's certificate is not valid for"
			      " this role (RFC 9174 4.4.2);",
				conn->peer);
		return -1;
	}

	if (!forBundles && conn->ekuPolicy == QBCL_POL_REQUIRE)
	{
		writeMemoNote("[?] qbcl: peer's certificate carries no"
			      " id-kp-bundleSecurity, which -B require asks"
			      " for;",
				conn->peer);
		return -1;
	}

	if (!forBundles && conn->ekuPolicy == QBCL_POL_PREFER)
	{
		writeMemoNote("[i] qbcl: peer's certificate carries no"
			      " id-kp-bundleSecurity (RFC 9174 4.4.5);",
				conn->peer);
	}

	return 0;
}

/*
 * Verify the peer's certificate as the handshake receives it: its chain
 * against the trust anchors and the revocation lists, a dialled peer's
 * for the address or name dialled, and then its profile (RFC 9174
 * 4.4.2).  A certificate that passes authenticates the peer; one that
 * does not is logged with the reason and the peer's address, a revoked
 * one as such.  Only a dialled peer under -E require fails the
 * handshake for it (mustVerify): otherwise the session goes on with its
 * peer unauthenticated, for the node ID policy to judge once the
 * handshake is done (see qbclTlsPeerVerified).  A peer that dials this
 * node need present no certificate at all.
 */

static int verifyPeer(gnutls_session_t session)
{
	QbclTlsConn   *conn = gnutls_session_get_ptr(session);
	unsigned int   count = 0;
	unsigned int   status = GNUTLS_CERT_INVALID;
	gnutls_datum_t why = { NULL, 0 };
	char	       memo[512];

	conn->authenticated = 0;
	if (gnutls_certificate_get_peers(session, &count) == NULL || count == 0)
	{
		if (conn->isServer)
		{
			return 0;
		}
	}
	else if (gnutls_certificate_verify_peers3(session, conn->peerHost,
				 &status) < 0)
	{
		status = GNUTLS_CERT_INVALID; /* Whatever it left there. */
	}

	if (count > 0 && status == 0)
	{
		if (checkProfile(conn) == 0)
		{
			conn->authenticated = 1;
			return 0;
		}
	}
	else if (status & GNUTLS_CERT_REVOKED)
	{
		writeMemoNote("[?] qbcl: peer's certificate has been revoked"
			      " by its issuer;",
				conn->peer);
	}
	else
	{
		if (count > 0 &&
				gnutls_certificate_verification_status_print(status,
						GNUTLS_CRT_X509, &why, 0) < 0)
		{
			why.data = NULL;
		}

		isprintf(memo, sizeof memo,
				"[?] qbcl: peer's certificate does not verify (%s);",
				why.data ? (char *) why.data : "no certificate");
		writeMemoNote(memo, conn->peer);
		gnutls_free(why.data);
	}

	return conn->mustVerify ? GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR : 0;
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
		const char *peerHost, const char *peerAddr)
{
	QbclTlsConn   *conn = MTAKE(sizeof(QbclTlsConn));
	gnutls_datum_t alpn;
	int	       rc;

	if (conn == NULL)
	{
		return NULL;
	}

	memset(conn, 0, sizeof(*conn));
	conn->ref = *connRef;
	conn->isServer = isServer;
	conn->peerHost = isServer ? NULL : peerHost;
	conn->ekuPolicy = cfg->ekuPolicy;
	conn->mustVerify = !isServer && cfg->nodeIdPolicy == QBCL_POL_REQUIRE;
	istrcpy(conn->peer, peerAddr, sizeof(conn->peer));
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
		 * Nor does a certificate that does not verify fail the
		 * handshake: the session it opens may still deliver
		 * bundles.  verifyPeer records whether it authenticated
		 * the peer, and that decides, once the handshake is done,
		 * whether bundles go back over it.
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
	}

	/*
	 * Under -E require a dialled peer's certificate must verify, for
	 * the address dialled, and meet the profile, or the handshake
	 * fails; under prefer, and for a peer that dials this node, the
	 * session goes on unauthenticated.  Under none nothing is
	 * verified.
	 */

	if (cfg->nodeIdPolicy != QBCL_POL_NONE)
	{
		gnutls_session_set_verify_function(conn->session, verifyPeer);
	}

	alpn.data = (unsigned char *) (uintptr_t) cfg->alpn;
	alpn.size = strlen(cfg->alpn);
	gnutls_alpn_set_protocols(conn->session, &alpn, 1, 0);

	gnutls_session_set_ptr(conn->session, &conn->ref);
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

int qbclTlsPeerVerified(QbclTlsConn *conn)
{
	return conn != NULL && conn->authenticated;
}

/*
 * id-on-bundleEID, the otherName form that carries a DTN Node ID in a
 * certificate (RFC 9174, section 4.4.2).
 */
#define QBCL_OID_BUNDLE_EID "1.3.6.1.5.5.7.8.11"

/*
 * The Node ID the certificate crt names in a BundleEID otherName, the
 * first that is one, into eid.  Returns 0, or -1 if there is none.
 */
static int certNodeId(gnutls_x509_crt_t crt, char *eid, size_t len)
{
	unsigned int seq;
	int	     result = -1;

	for (seq = 0; result < 0; seq++)
	{
		unsigned char san[512];
		size_t	      sanLen = sizeof(san);
		char	      oid[128];
		size_t	      oidLen = sizeof(oid);
		unsigned int  critical;
		int	      rc;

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

		if (qbclCertNodeId(san, sanLen, eid, len) == 0)
		{
			result = 0;
		}
	}

	return result;
}

/*
 * The certificate in data, of the format given, decoded and handed to
 * certNodeId.  For PEM, the first certificate there.
 */
static int dataNodeId(const gnutls_datum_t *data, gnutls_x509_crt_fmt_t format,
		char *eid, size_t len)
{
	gnutls_x509_crt_t crt;
	int		  result;

	if (gnutls_x509_crt_init(&crt) != 0)
	{
		return -1;
	}

	if (gnutls_x509_crt_import(crt, data, format) != 0)
	{
		gnutls_x509_crt_deinit(crt);
		return -1;
	}

	result = certNodeId(crt, eid, len);
	gnutls_x509_crt_deinit(crt);
	return result;
}

int qbclTlsPeerNodeId(QbclTlsConn *conn, char *eid, size_t len)
{
	const gnutls_datum_t *certs;
	unsigned int	      nCerts = 0;

	certs = gnutls_certificate_get_peers(conn->session, &nCerts);
	if (certs == NULL || nCerts == 0)
	{
		return -1; /* Peer sent no certificate. */
	}

	return dataNodeId(&certs[0], GNUTLS_X509_FMT_DER, eid, len);
}

int qbclTlsCertNodeId(const char *certFile, char *eid, size_t len)
{
	gnutls_datum_t data = { NULL, 0 };
	int	       result;

	if (gnutls_load_file(certFile, &data) < 0)
	{
		return -1;
	}

	result = dataNodeId(&data, GNUTLS_X509_FMT_PEM, eid, len);
	gnutls_free(data.data);
	return result;
}

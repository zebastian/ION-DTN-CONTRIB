// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quictls_gnutls.c: GnuTLS backend for the QUIC convergence
 * layer (see quictls.h).
 */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include <arpa/inet.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <netinet/in.h>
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
	int		       ekuPolicy;     /* -B, a QUIC_POL_ value. */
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

	/*
	 * RFC 9174 4.4.4.1 has the path validation of RFC 5280 done, of
	 * which whether the issuer has withdrawn the certificate is a
	 * part (6.3).  -R gives revocation lists, after the trust
	 * anchors as GnuTLS requires; the check is on only with one.
	 * A list is a file, which a disconnected node can be given in
	 * advance, where an OCSP responder may be out of its reach.  A
	 * file that does not load is fatal: the node would otherwise
	 * run believing it checks revocation when it does not.  So is
	 * a list no trusted CA signed, which would withdraw nothing
	 * they issued: GnuTLS checks a list against the anchors as it
	 * is added, and only with the flag set before it.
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
			putErrmsg("quiccla: can't load CRL file.",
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
 * id-kp-bundleSecurity, the PKIX Extended Key Purpose RFC 9174 8.11
 * registers for a certificate meant for bundle security.
 */
#define QUIC_OID_BUNDLE_SECURITY "1.3.6.1.5.5.7.3.35"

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
 * matters beyond the handshake: the NODE-ID rests on this certificate.
 * Returns 0 when the certificate may authenticate the peer, else -1.
 */

static int checkProfile(QuicTlsConn *conn, char *peer)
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
		writeMemoNote("[?] quic: peer's certificate key usage does not"
			      " allow the signature that would authenticate"
			      " it (RFC 9174 4.4.4.1);",
				peer);
		return -1;
	}

	/*
	 * The client is RFC 9174's active entity and the server its
	 * passive one, so the peer's TLS purpose is the other role's.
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
				strcmp(oid, QUIC_OID_BUNDLE_SECURITY) == 0)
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
		writeMemoNote("[i] quic: peer's certificate carries no extended"
			      " key usage (RFC 9174 4.4.2);",
				peer);
		return 0;
	}

	if (!usable)
	{
		writeMemoNote("[?] quic: peer's certificate is not valid for"
			      " this role (RFC 9174 4.4.2);",
				peer);
		return -1;
	}

	if (!forBundles && conn->ekuPolicy == QUIC_POL_REQUIRE)
	{
		writeMemoNote("[?] quic: peer's certificate carries no"
			      " id-kp-bundleSecurity, which -B require asks"
			      " for;",
				peer);
		return -1;
	}

	if (!forBundles && conn->ekuPolicy == QUIC_POL_PREFER)
	{
		writeMemoNote("[i] quic: peer's certificate carries no"
			      " id-kp-bundleSecurity (RFC 9174 4.4.5);",
				peer);
	}

	return 0;
}

/*
 * Verify the peer's certificate as the handshake receives it.  A
 * client need not present one (quictls.h), so a server lets one that
 * presented none through, unauthenticated, for the node ID policy to
 * judge.  A certificate that is presented has to verify, and to meet
 * the profile of RFC 9174 4.4.2; one that does not is logged with the
 * reason and the peer's address, a revoked one as such.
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
	else if (gnutls_certificate_verify_peers3(session,
				 conn->isServer ? NULL : conn->peerHost,
				 &status) < 0)
	{
		status = GNUTLS_CERT_INVALID; /* Whatever it left there. */
	}

	peerName(conn, peer, sizeof peer);
	if (count > 0 && status == 0)
	{
		if (checkProfile(conn, peer) < 0)
		{
			return GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR;
		}

		conn->authenticated = 1;
		return 0;
	}

	if (status & GNUTLS_CERT_REVOKED)
	{
		writeMemoNote("[?] quic: peer's certificate has been revoked"
			      " by its issuer;",
				peer);
		return GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR;
	}

	if (count > 0 &&
			gnutls_certificate_verification_status_print(status,
					GNUTLS_CRT_X509, &why, 0) < 0)
	{
		why.data = NULL;
	}

	isprintf(memo, sizeof memo,
			"[?] quic: peer's certificate does not verify (%s);",
			why.data ? (char *) why.data : "no certificate");
	writeMemoNote(memo, peer);
	gnutls_free(why.data);
	return GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR;
}

/*
 * Whether host is an address rather than a name: an IPv4 one, or an
 * IPv6 one, which has a colon (a name never does) and may have a zone.
 */

static int isAddress(const char *host)
{
	unsigned char addr[sizeof(struct in_addr)];

	return strchr(host, ':') != NULL || inet_pton(AF_INET, host, addr) == 1;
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
	conn->ekuPolicy = cfg->ekuPolicy;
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

	if (!isServer && !isAddress(peerHost))
	{
		/*
		 * The peer's name, not cfg->host: that is the host
		 * of this node's own induct, e.g. 0.0.0.0.  An address
		 * is no name: RFC 6066 3 keeps it out of server_name,
		 * and a GnuTLS server refuses an IPv6 one there.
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
 * id-on-bundleEID, the PKIX Other Name Form RFC 9174 8.10 registers
 * for a bundle endpoint ID.
 */
#define QUIC_OID_BUNDLE_EID "1.3.6.1.5.5.7.8.11"

/*
 * Check nodeId against the NODE-IDs of crt (RFC 9174 4.4.4.3):
 * subjectAltName otherNames of form id-on-bundleEID whose value is a
 * node ID (RFC 9174 4.4.1).  Returns QUIC_NODEID_SUCCESS, _FAILURE or
 * _ABSENT.
 */

static int certMatchNodeId(gnutls_x509_crt_t crt, const char *nodeId)
{
	unsigned int seq;
	int	     found = 0;
	int	     matched = 0;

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

	if (matched)
	{
		return QUIC_NODEID_SUCCESS;
	}

	return found ? QUIC_NODEID_FAILURE : QUIC_NODEID_ABSENT;
}

int quicTlsMatchNodeId(QuicTlsConn *conn, const char *nodeId)
{
	gnutls_x509_crt_t crt;
	int		  rc;

	if (!quicTlsPeerAuthenticated(conn) || !tcpv4NodeIdIsSet(nodeId) ||
			peerCert(conn, &crt) < 0)
	{
		return QUIC_NODEID_ERROR;
	}

	rc = certMatchNodeId(crt, nodeId);
	gnutls_x509_crt_deinit(crt);
	return rc;
}

int quicTlsCredsMatchNodeId(QuicTlsCreds *creds, const char *nodeId)
{
	gnutls_datum_t	  der;
	gnutls_x509_crt_t crt;
	int		  rc;

	/*
	 * The end-entity certificate of the credentials' key pair, the
	 * one the handshake presents.  The datum is the credentials'
	 * own, not to be freed.
	 */

	if (creds == NULL || !tcpv4NodeIdIsSet(nodeId))
	{
		return QUIC_NODEID_ERROR;
	}

	if (gnutls_certificate_get_crt_raw(creds->cred, 0, 0, &der) < 0 ||
			gnutls_x509_crt_init(&crt) < 0)
	{
		return QUIC_NODEID_ERROR;
	}

	if (gnutls_x509_crt_import(crt, &der, GNUTLS_X509_FMT_DER) < 0)
	{
		gnutls_x509_crt_deinit(crt);
		return QUIC_NODEID_ERROR;
	}

	rc = certMatchNodeId(crt, nodeId);
	gnutls_x509_crt_deinit(crt);
	return rc;
}

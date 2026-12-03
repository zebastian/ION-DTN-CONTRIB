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
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "ion.h"
#include "quiccla.h"
#include "quictls.h"

struct QuicTlsCreds
{
	gnutls_certificate_credentials_t cred;
};

struct QuicTlsConn
{
	gnutls_session_t session;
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

	if (cfg->caFile[0] != '\0')
	{
		gnutls_certificate_set_x509_trust_file(creds->cred, cfg->caFile,
				GNUTLS_X509_FMT_PEM);
	}
	else if (!isServer)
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
		if (!cfg->noVerify)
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

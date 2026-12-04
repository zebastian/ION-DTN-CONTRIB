// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbclpeer.c: a QUIC peer for qbcla's tests.
 *
 * A second qbcla can only behave: it completes every handshake it
 * starts and carries bundles over it.  This peer opens connections to a
 * qbcla and then does as little as a test needs: it can hold a session
 * open without ever sending a bundle, or stop a handshake after its first
 * flight, which leaves the connection half open at the qbcla.  It takes
 * the qbcla's certificate on trust, and with -c and -k presents one of
 * its own.  When it is done it prints one line per connection:
 *
 *   CONN i HANDSHAKE HELD           the session was up and still is
 *   CONN i HANDSHAKE CLOSED ...     the session was up, then closed
 *   CONN i CLOSED ...               closed before it was up
 *   CONN i ANSWERED                 (-H) the qbcla answered the first
 *                                   flight and kept the connection
 *   CONN i SILENT                   nothing came back
 *
 * where a close is "peer type=T code=C reason=R" (T is ngtcp2's close
 * type: 1 for a transport error code, 2 for an application one), "idle",
 * or "error E".
 *
 * Usage: qbclpeer [-c cert -k key] [-A alpn] [-b addr] [-N count] [-H]
 *                 [-s secs] host port
 *
 *   -A alpn    ALPN to offer (default qbcl)
 *   -b addr    local address to send from (default: any)
 *   -N count   connections to open at once (default 1, at most 64)
 *   -H         stop each handshake after the first flight
 *   -s secs    how long to keep the connections (default 5)
 *
 * Exits 0 once it has run, 1 if it could not set up a connection.
 */

#include <errno.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <netdb.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <ngtcp2/version.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define PEER_MAX 64
#define PEER_PKT 1500

typedef struct
{
	int			fd;
	struct sockaddr_storage local;
	socklen_t		localLen;
	struct sockaddr_storage remote;
	socklen_t		remoteLen;
	ngtcp2_conn	       *conn;
	ngtcp2_crypto_conn_ref	ref;
	gnutls_session_t	tls;
	int			handshake;
	int			answered;
	int			closed;
	char			how[200];
} Peer;

static gnutls_certificate_credentials_t Cred;
static Peer				Peers[PEER_MAX];
static int				Halt;
static const char		       *Alpn = "qbcl";

static ngtcp2_tstamp now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ngtcp2_tstamp) ts.tv_sec * NGTCP2_SECONDS +
			(ngtcp2_tstamp) ts.tv_nsec;
}

/* ngtcp2 callbacks */

static ngtcp2_conn *getConn(ngtcp2_crypto_conn_ref *ref)
{
	return ((Peer *) ref->user_data)->conn;
}

static void randCb(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx)
{
	(void) ctx;
	(void) gnutls_rnd(GNUTLS_RND_RANDOM, dest, len);
}

static int newCidCb(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token,
		size_t cidlen, void *user)
{
	(void) conn;
	(void) user;
	if (gnutls_rnd(GNUTLS_RND_RANDOM, cid->data, cidlen) != 0 ||
			gnutls_rnd(GNUTLS_RND_RANDOM, token,
					NGTCP2_STATELESS_RESET_TOKENLEN) != 0)
	{
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	cid->datalen = cidlen;
	return 0;
}

static int handshakeCb(ngtcp2_conn *conn, void *user)
{
	(void) conn;
	((Peer *) user)->handshake = 1;
	return 0;
}

static int recvStreamCb(ngtcp2_conn *conn, uint32_t flags, int64_t sid,
		uint64_t offset, const uint8_t *data, size_t len, void *user,
		void *streamUser)
{
	(void) flags;
	(void) offset;
	(void) data;
	(void) user;
	(void) streamUser;
	ngtcp2_conn_extend_max_stream_offset(conn, sid, len);
	ngtcp2_conn_extend_max_offset(conn, len);
	return 0;
}

/* Packet I/O */

static void notePath(Peer *p, ngtcp2_path_storage *ps)
{
	ngtcp2_path_storage_init(ps, (struct sockaddr *) &p->local, p->localLen,
			(struct sockaddr *) &p->remote, p->remoteLen, NULL);
}

static void noteClosed(Peer *p, int rv)
{
	if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING)
	{
#if NGTCP2_VERSION_NUM >= 0x010000
		const ngtcp2_ccerr *ccerr = ngtcp2_conn_get_ccerr(p->conn);
#else
		ngtcp2_connection_close_error	     buf;
		const ngtcp2_connection_close_error *ccerr = &buf;

		ngtcp2_conn_get_connection_close_error(p->conn, &buf);
#endif
		snprintf(p->how, sizeof(p->how),
				"CLOSED peer type=%d code=%llu reason=%.*s",
				(int) ccerr->type,
				(unsigned long long) ccerr->error_code,
				(int) (ccerr->reasonlen < 64 ? ccerr->reasonlen :
							       64),
				ccerr->reason ? (const char *) ccerr->reason :
						"");
	}
	else if (rv == NGTCP2_ERR_IDLE_CLOSE)
	{
		snprintf(p->how, sizeof(p->how), "CLOSED idle");
	}
	else
	{
		snprintf(p->how, sizeof(p->how), "CLOSED error %s",
				ngtcp2_strerror(rv));
	}

	p->closed = 1;
}

static void flushOut(Peer *p)
{
	uint8_t		    pkt[PEER_PKT];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ngtcp2_tstamp	    ts = now();
	ngtcp2_ssize	    nwrite;

	if (p->closed)
	{
		return;
	}

	notePath(p, &ps);
	for (;;)
	{
		nwrite = ngtcp2_conn_write_pkt(p->conn, &ps.path, &pi, pkt,
				sizeof(pkt), ts);
		if (nwrite < 0)
		{
			noteClosed(p, (int) nwrite);
			return;
		}

		if (nwrite == 0)
		{
			break;
		}

		if (send(p->fd, pkt, (size_t) nwrite, 0) < 0 && errno != EAGAIN)
		{
			break;
		}
	}

	ngtcp2_conn_update_pkt_tx_time(p->conn, ts);
}

static void readIn(Peer *p)
{
	uint8_t		    buf[65536];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ssize_t		    n;
	int		    rv;

	memset(&pi, 0, sizeof(pi));
	notePath(p, &ps);
	while (!p->closed)
	{
		n = recv(p->fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n <= 0)
		{
			return; /* Nothing more, or an ICMP error. */
		}

		p->answered = 1;
		rv = ngtcp2_conn_read_pkt(p->conn, &ps.path, &pi, buf,
				(size_t) n, now());
		if (rv != 0)
		{
			noteClosed(p, rv);
		}
	}
}

/* Run every connection until the deadline. */

static void pump(int count, ngtcp2_tstamp deadline)
{
	struct pollfd pfds[PEER_MAX];
	ngtcp2_tstamp t;
	ngtcp2_tstamp soonest;
	int	      i;

	for (;;)
	{
		t = now();
		if (t >= deadline)
		{
			return;
		}

		soonest = deadline;
		for (i = 0; i < count; i++)
		{
			Peer	     *p = &Peers[i];
			ngtcp2_tstamp expiry;

			pfds[i].fd = p->fd;
			pfds[i].events = POLLIN;
			pfds[i].revents = 0;
			if (p->closed || Halt)
			{
				continue;
			}

			flushOut(p);
			expiry = ngtcp2_conn_get_expiry(p->conn);
			if (expiry < soonest)
			{
				soonest = expiry;
			}
		}

		t = now();
		(void) poll(pfds, (nfds_t) count,
				soonest > t ? (int) ((soonest - t) /
							      NGTCP2_MILLISECONDS) +
								1 :
					      0);
		for (i = 0; i < count; i++)
		{
			Peer *p = &Peers[i];

			if (pfds[i].revents & POLLIN)
			{
				readIn(p);
			}

			if (!p->closed && !Halt &&
					ngtcp2_conn_get_expiry(p->conn) <= now())
			{
				int rv = ngtcp2_conn_handle_expiry(p->conn,
						now());

				if (rv != 0)
				{
					noteClosed(p, rv);
				}
			}
		}
	}
}

/* Close a connection that is still up, as a peer that is done would. */

static void closeConn(Peer *p)
{
	uint8_t		    pkt[PEER_PKT];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ngtcp2_ssize	    nwrite;
#if NGTCP2_VERSION_NUM >= 0x010000
	ngtcp2_ccerr ccerr;

	ngtcp2_ccerr_set_application_error(&ccerr, 0, NULL, 0);
#else
	ngtcp2_connection_close_error ccerr;

	ngtcp2_connection_close_error_set_application_error(&ccerr, 0, NULL, 0);
#endif
	if (p->closed || Halt)
	{
		return;
	}

	notePath(p, &ps);
	nwrite = ngtcp2_conn_write_connection_close(p->conn, &ps.path, &pi, pkt,
			sizeof(pkt), &ccerr, now());
	if (nwrite > 0)
	{
		(void) send(p->fd, pkt, (size_t) nwrite, 0);
	}
}

/* Set-up */

static int setupTls(Peer *p)
{
	gnutls_datum_t alpn;

	if (gnutls_init(&p->tls, GNUTLS_CLIENT) != 0 ||
			ngtcp2_crypto_gnutls_configure_client_session(p->tls) != 0)
	{
		return -1;
	}

	gnutls_priority_set_direct(p->tls,
			"%DISABLE_TLS13_COMPAT_MODE:NORMAL:-VERS-ALL:"
			"+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:+AES-256-GCM:"
			"+CHACHA20-POLY1305:-GROUP-ALL:+GROUP-SECP256R1:"
			"+GROUP-X25519",
			NULL);
	gnutls_credentials_set(p->tls, GNUTLS_CRD_CERTIFICATE, Cred);
	gnutls_server_name_set(p->tls, GNUTLS_NAME_DNS, "localhost", 9);
	alpn.data = (unsigned char *) (uintptr_t) Alpn;
	alpn.size = (unsigned int) strlen(Alpn);
	gnutls_alpn_set_protocols(p->tls, &alpn, 1, 0);
	p->ref.get_conn = getConn;
	p->ref.user_data = p;
	gnutls_session_set_ptr(p->tls, &p->ref);
	return 0;
}

static int dial(Peer *p, const char *bindAddr, const struct addrinfo *res,
		int secs)
{
	ngtcp2_cid		dcid;
	ngtcp2_cid		scid;
	ngtcp2_settings		settings;
	ngtcp2_transport_params params;
	ngtcp2_callbacks	cb;
	ngtcp2_path_storage	ps;

	p->fd = socket(res->ai_family, SOCK_DGRAM, 0);
	if (p->fd < 0)
	{
		return -1;
	}

	if (bindAddr != NULL)
	{
		struct addrinfo	 hints;
		struct addrinfo *local;
		int		 rc;

		memset(&hints, 0, sizeof(hints));
		hints.ai_family = res->ai_family;
		hints.ai_socktype = SOCK_DGRAM;
		hints.ai_flags = AI_NUMERICHOST;
		if (getaddrinfo(bindAddr, "0", &hints, &local) != 0)
		{
			return -1;
		}

		rc = bind(p->fd, local->ai_addr, local->ai_addrlen);
		freeaddrinfo(local);
		if (rc < 0)
		{
			return -1;
		}
	}

	if (connect(p->fd, res->ai_addr, res->ai_addrlen) < 0)
	{
		return -1;
	}

	memcpy(&p->remote, res->ai_addr, res->ai_addrlen);
	p->remoteLen = res->ai_addrlen;
	p->localLen = sizeof(p->local);
	(void) getsockname(p->fd, (struct sockaddr *) &p->local, &p->localLen);
	if (setupTls(p) < 0)
	{
		return -1;
	}

	memset(&cb, 0, sizeof(cb));
	cb.client_initial = ngtcp2_crypto_client_initial_cb;
	cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
	cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
	cb.encrypt = ngtcp2_crypto_encrypt_cb;
	cb.decrypt = ngtcp2_crypto_decrypt_cb;
	cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
	cb.update_key = ngtcp2_crypto_update_key_cb;
	cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
	cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
	cb.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
	cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
	cb.handshake_completed = handshakeCb;
	cb.recv_stream_data = recvStreamCb;
	cb.rand = randCb;
	cb.get_new_connection_id = newCidCb;

	dcid.datalen = NGTCP2_MAX_CIDLEN;
	scid.datalen = NGTCP2_MAX_CIDLEN;
	(void) gnutls_rnd(GNUTLS_RND_RANDOM, dcid.data, dcid.datalen);
	(void) gnutls_rnd(GNUTLS_RND_RANDOM, scid.data, scid.datalen);
	ngtcp2_settings_default(&settings);
	settings.initial_ts = now();
	ngtcp2_transport_params_default(&params);
	params.initial_max_streams_uni = 16;
	params.initial_max_stream_data_uni = 1 << 20;
	params.initial_max_data = 16 << 20;
	params.max_idle_timeout = (ngtcp2_tstamp) (secs + 30) * NGTCP2_SECONDS;
	notePath(p, &ps);
	if (ngtcp2_conn_client_new(&p->conn, &dcid, &scid, &ps.path,
			    NGTCP2_PROTO_VER_V1, &cb, &settings, &params, NULL,
			    p) != 0)
	{
		return -1;
	}

	ngtcp2_conn_set_tls_native_handle(p->conn, p->tls);
	ngtcp2_conn_set_keep_alive_timeout(p->conn, NGTCP2_SECONDS);
	return 0;
}

int main(int argc, char *argv[])
{
	const char	*cert = NULL;
	const char	*key = NULL;
	const char	*bindAddr = NULL;
	int		 count = 1;
	int		 secs = 5;
	int		 opt;
	int		 i;
	struct addrinfo	 hints;
	struct addrinfo *res;

	while ((opt = getopt(argc, argv, "c:k:A:b:N:Hs:")) != -1)
	{
		switch (opt)
		{
		case 'c':
			cert = optarg;
			break;

		case 'k':
			key = optarg;
			break;

		case 'A':
			Alpn = optarg;
			break;

		case 'b':
			bindAddr = optarg;
			break;

		case 'N':
			count = atoi(optarg);
			break;

		case 'H':
			Halt = 1;
			break;

		case 's':
			secs = atoi(optarg);
			break;

		default:
			count = 0;
		}
	}

	if (argc - optind != 2 || count < 1 || count > PEER_MAX || secs < 0)
	{
		fprintf(stderr,
				"usage: qbclpeer [-c cert -k key] [-A alpn]"
				" [-b addr] [-N count] [-H] [-s secs]"
				" host port\n");
		return 2;
	}

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (gnutls_certificate_allocate_credentials(&Cred) != 0)
	{
		return 1;
	}

	if (cert != NULL && key != NULL &&
			gnutls_certificate_set_x509_key_file(Cred, cert, key,
					GNUTLS_X509_FMT_PEM) != 0)
	{
		fprintf(stderr, "qbclpeer: can't load %s and %s\n", cert, key);
		return 1;
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(argv[optind], argv[optind + 1], &hints, &res) != 0)
	{
		fprintf(stderr, "qbclpeer: can't resolve %s\n", argv[optind]);
		return 1;
	}

	for (i = 0; i < count; i++)
	{
		if (dial(&Peers[i], bindAddr, res, secs) < 0)
		{
			fprintf(stderr, "qbclpeer: can't set up connection %d\n",
					i);
			freeaddrinfo(res);
			return 1;
		}

		if (Halt)
		{
			/* The first flight, and then nothing more. */

			flushOut(&Peers[i]);
		}
	}

	freeaddrinfo(res);
	pump(count, now() + (ngtcp2_tstamp) secs * NGTCP2_SECONDS);
	for (i = 0; i < count; i++)
	{
		Peer *p = &Peers[i];

		if (!p->closed)
		{
			snprintf(p->how, sizeof(p->how), "%s",
					Halt ? (p->answered ? "ANSWERED" :
							      "SILENT") :
					       (p->handshake ? "HELD" : "SILENT"));
		}

		printf("CONN %d %s%s\n", i,
				p->handshake && !Halt ? "HANDSHAKE " : "",
				p->how);
		closeConn(p);
		ngtcp2_conn_del(p->conn);
		gnutls_deinit(p->tls);
		close(p->fd);
	}

	gnutls_certificate_free_credentials(Cred);
	return 0;
}

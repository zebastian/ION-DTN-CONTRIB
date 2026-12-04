// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quicpeer.c: a scripted QUICCL peer for quiccla's protocol tests.
 *
 * The bp tools and a second quiccla can drive a convergence layer's
 * happy path and no more: they cannot send an empty transfer, refuse
 * one, reject a message or send one of an unknown type.  This peer
 * dials a quiccla, completes the QUIC handshake (taking the
 * certificate on trust) and then runs the steps given on its command
 * line, each sending a QUICCL message of its choosing, well-formed or
 * not, or waiting for one.  It prints every message it receives, one
 * line each, so that a dotest can check both ends.  It answers each
 * received XFER_SEGMENT with an XFER_ACK, or with -r an XFER_REFUSE,
 * and a SESS_TERM with its reply, as a real peer would, unless -Q.
 *
 * Usage: quicpeer [options] host port step...
 *
 *   -n nodeid   node ID in our SESS_INIT (default ipn:2.0)
 *   -K secs     Keepalive Interval offered (default 0, none)
 *   -S octets   Segment MRU offered (default 16777216)
 *   -T octets   Transfer MRU offered (default 16777216)
 *   -r list     refuse the transfers received, the first with the first
 *               XFER_REFUSE reason in the comma-separated list, the
 *               second with the second, and so on; once the list is
 *               used up, acknowledge them; "-" in the list ignores one
 *   -t secs     QUIC idle timeout (default 30)
 *   -Q          leave a SESS_TERM unanswered, so that the steps after it
 *               go to a session the other end has ended but not closed
 *   -c cert -k key   present a client certificate; without them the
 *               peer presents none
 *
 * Steps, one argument each, their fields separated by ':':
 *
 *   init                   send SESS_INIT on stream 0
 *   wait:WHAT:SECS         wait until one more WHAT has been received
 *                          than earlier waits took, at most SECS: WHAT
 *                          is SESS_INIT, XFER_SEGMENT, XFER_END (the
 *                          last segment of a transfer, received whole),
 *                          XFER_ACK, XFER_REFUSE, KEEPALIVE, SESS_TERM,
 *                          MSG_REJECT, UNKNOWN or CLOSED
 *   seg:FLAGS:TXID:LEN:BUNDLELEN   one XFER_SEGMENT on our data stream,
 *                          with LEN octets of data; FLAGS is S, E, SE
 *                          or - (neither)
 *   dg:FLAGS:TXID:SEGID:TOTAL:LEN:BUNDLELEN   one XFER_SEGMENT in a
 *                          QUIC DATAGRAM (the unreliable service)
 *   refuse:REASON:TXID     XFER_REFUSE on the stream we last received
 *                          a transfer on
 *   reject:TYPE:REASON     MSG_REJECT on stream 0
 *   term:REASON            SESS_TERM on stream 0
 *   sig:HEX                raw octets on stream 0
 *   data:HEX               raw octets on our data stream
 *   sleep:MS               run the connection for MS milliseconds
 *   close                  close the connection (CONNECTION_CLOSE)
 *
 * A wait prints "WAIT WHAT ok" or "WAIT WHAT timeout" and the script
 * goes on either way.  After the last step the connection is closed.
 * Exits 0 once the handshake succeeded, 1 otherwise.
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
#include "quicmsg.h"

#define PEER_STREAMS  16
#define PEER_HDR_MAX  8192
#define PEER_OUT_CAP  (1 << 20)
#define PEER_DATA_CAP (16 << 20)
#define PEER_REFUSES  32
#define PEER_PKT      1500

enum
{
	EV_SESS_INIT,
	EV_SEGMENT,
	EV_END,
	EV_ACK,
	EV_REFUSE,
	EV_KEEPALIVE,
	EV_TERM,
	EV_REJECT,
	EV_UNKNOWN,
	EV_CLOSED,
	EV_HANDSHAKE,
	EV_COUNT
};

static const char *EvNames[EV_COUNT] = { "SESS_INIT", "XFER_SEGMENT",
	"XFER_END", "XFER_ACK", "XFER_REFUSE", "KEEPALIVE", "SESS_TERM",
	"MSG_REJECT", "UNKNOWN", "CLOSED", "HANDSHAKE" };

/* One stream: what we send on it, and the parse of what arrives. */
typedef struct
{
	int64_t		sid;
	uint8_t	       *out;
	size_t		outCap;
	size_t		outLen;
	size_t		outOff;
	uint8_t		hdr[PEER_HDR_MAX];
	size_t		hdrLen;
	uint64_t	skip;	  /* data octets of seg still to come. */
	QuicXferSegment seg;	  /* the segment being received. */
	uint64_t	xferLen;  /* octets of the transfer so far. */
	int		refusing; /* seg's transfer was refused. */
	int		dead;	  /* unknown message: ignore the rest. */
} Stream;

static struct
{
	int				 fd;
	struct sockaddr_storage		 local;
	socklen_t			 localLen;
	struct sockaddr_storage		 remote;
	socklen_t			 remoteLen;
	ngtcp2_conn			*conn;
	ngtcp2_crypto_conn_ref		 ref;
	gnutls_session_t		 tls;
	gnutls_certificate_credentials_t cred;
	int				 handshake;
	int				 closed;
	int				 termSent;
	int				 noTermReply; /* -Q */
	Stream				 streams[PEER_STREAMS];
	int				 nStreams;
	int64_t				 dataSid;
	int64_t	      lastRxSid; /* last stream a transfer came on. */
	unsigned long counts[EV_COUNT];
	unsigned long used[EV_COUNT];
	int	      refuses[PEER_REFUSES]; /* -1 ignore, -2 ack. */
	int	      nRefuses;
	int	      nTransfers;
	const char   *nodeId;
	uint16_t      keepalive;
	uint16_t      negKeepalive;
	uint64_t      segMru;
	uint64_t      xferMru;
	int	      idleSec;
	ngtcp2_tstamp lastTx;
} P;

static ngtcp2_tstamp now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ngtcp2_tstamp) ts.tv_sec * NGTCP2_SECONDS +
			(ngtcp2_tstamp) ts.tv_nsec;
}

static void note(int ev)
{
	P.counts[ev]++;
	fflush(stdout);
}

static Stream *streamFor(int64_t sid)
{
	int	i;
	Stream *st;

	for (i = 0; i < P.nStreams; i++)
	{
		if (P.streams[i].sid == sid)
		{
			return &P.streams[i];
		}
	}

	if (P.nStreams == PEER_STREAMS)
	{
		return NULL;
	}

	st = &P.streams[P.nStreams++];
	memset(st, 0, sizeof(*st));
	st->sid = sid;
	st->outCap = (sid == P.dataSid) ? PEER_DATA_CAP : PEER_OUT_CAP;
	st->out = malloc(st->outCap);
	if (st->out == NULL)
	{
		P.nStreams--;
		return NULL;
	}

	return st;
}

/* Queue octets on a stream; they go out with the next flush. */

static void queueOn(int64_t sid, const uint8_t *data, size_t len)
{
	Stream *st = streamFor(sid);

	if (st == NULL || len > st->outCap - st->outLen)
	{
		printf("ERROR no room to send %zu octets on stream %lld\n", len,
				(long long) sid);
		return;
	}

	memcpy(st->out + st->outLen, data, len);
	st->outLen += len;
	P.lastTx = now();
}

static void sendSessTerm(uint8_t reason, int reply)
{
	QuicSessTerm term;
	uint8_t	     buf[16];
	int	     n;

	memset(&term, 0, sizeof(term));
	term.flags = reply ? QMSG_TERM_FLAG_REPLY : 0;
	term.reason = reason;
	n = quicMsgEncodeSessTerm(buf, sizeof(buf), &term);
	if (n > 0)
	{
		queueOn(0, buf, (size_t) n);
		P.termSent = 1;
	}
}

/* The next of -r's reasons, or -2 to acknowledge the transfer. */

static int nextRefusal(void)
{
	int reason = -2;

	if (P.nTransfers < P.nRefuses)
	{
		reason = P.refuses[P.nTransfers];
	}

	P.nTransfers++;
	return reason;
}

/* A whole XFER_SEGMENT has arrived: answer it. */

static void segmentDone(Stream *st)
{
	QuicXferSegment *seg = &st->seg;
	uint8_t		 buf[32];
	int		 n;

	if (seg->flags & QMSG_FLAG_START)
	{
		int reason = nextRefusal();

		st->xferLen = 0;
		st->refusing = (reason != -2);
		if (reason >= 0)
		{
			QuicXferRefuse ref;

			ref.reason = (uint8_t) reason;
			ref.transferId = seg->transferId;
			n = quicMsgEncodeXferRefuse(buf, sizeof(buf), &ref);
			if (n > 0)
			{
				queueOn(st->sid, buf, (size_t) n);
			}

			printf("TX XFER_REFUSE txid=%llu reason=%d\n",
					(unsigned long long) seg->transferId,
					reason);
		}
	}

	st->xferLen += seg->segmentLength;
	if (!st->refusing)
	{
		QuicXferAck ack;

		ack.flags = seg->flags;
		ack.segmentId = seg->segmentId;
		ack.transferId = seg->transferId;
		ack.ackLength = st->xferLen;
		n = quicMsgEncodeXferAck(buf, sizeof(buf), &ack);
		if (n > 0)
		{
			queueOn(st->sid, buf, (size_t) n);
		}
	}

	if (seg->flags & QMSG_FLAG_END)
	{
		printf("RX XFER_END stream=%lld txid=%llu len=%llu\n",
				(long long) st->sid,
				(unsigned long long) seg->transferId,
				(unsigned long long) st->xferLen);
		note(EV_END);
	}
}

static const char *flagsName(uint8_t flags)
{
	switch (flags & (QMSG_FLAG_START | QMSG_FLAG_END))
	{
	case QMSG_FLAG_START | QMSG_FLAG_END:
		return "SE";

	case QMSG_FLAG_START:
		return "S";

	case QMSG_FLAG_END:
		return "E";

	default:
		return "-";
	}
}

/*
 * Decode the message at the head of st->hdr.  Returns the octets it
 * took, 0 when more are needed, or -1 when it cannot be parsed.
 */

static int parseMsg(Stream *st)
{
	int		n;
	long long	sid = (long long) st->sid;
	QuicSessInit	init;
	QuicXferSegment seg;
	QuicXferAck	ack;
	QuicXferRefuse	ref;
	QuicSessTerm	term;
	QuicMsgReject	rej;

	switch (quicMsgType(st->hdr, st->hdrLen))
	{
	case QMSG_SESS_INIT:
		n = quicMsgDecodeSessInit(st->hdr, st->hdrLen, &init);
		if (n > 0)
		{
			printf("RX SESS_INIT keepalive=%u segmru=%llu xfermru=%llu"
			       " node=%.*s\n",
					init.keepalive,
					(unsigned long long) init.segmentMru,
					(unsigned long long) init.transferMru,
					(int) init.nodeIdLen,
					(const char *) init.nodeId);
			P.negKeepalive = init.keepalive < P.keepalive ?
					init.keepalive :
					P.keepalive;
			note(EV_SESS_INIT);
		}

		return n;

	case QMSG_XFER_SEGMENT:
		n = quicMsgDecodeXferSegmentHdr(st->hdr, st->hdrLen, &seg);
		if (n > 0)
		{
			printf("RX XFER_SEGMENT stream=%lld txid=%llu flags=%s"
			       " seg=%u/%u len=%llu bundle=%llu\n",
					sid, (unsigned long long) seg.transferId,
					flagsName(seg.flags), seg.segmentId,
					seg.totalSegments,
					(unsigned long long) seg.segmentLength,
					(unsigned long long) seg.bundleLength);
			note(EV_SEGMENT);
			seg.xferExt = NULL;
			st->seg = seg;
			st->skip = seg.segmentLength;
			P.lastRxSid = st->sid;
			if (st->skip == 0)
			{
				segmentDone(st);
			}
		}

		return n;

	case QMSG_XFER_ACK:
		n = quicMsgDecodeXferAck(st->hdr, st->hdrLen, &ack);
		if (n > 0)
		{
			printf("RX XFER_ACK stream=%lld txid=%llu flags=%s len=%llu\n",
					sid, (unsigned long long) ack.transferId,
					flagsName(ack.flags),
					(unsigned long long) ack.ackLength);
			note(EV_ACK);
		}

		return n;

	case QMSG_XFER_REFUSE:
		n = quicMsgDecodeXferRefuse(st->hdr, st->hdrLen, &ref);
		if (n > 0)
		{
			printf("RX XFER_REFUSE stream=%lld txid=%llu reason=%u\n",
					sid, (unsigned long long) ref.transferId,
					ref.reason);
			note(EV_REFUSE);
		}

		return n;

	case QMSG_KEEPALIVE:
		printf("RX KEEPALIVE\n");
		note(EV_KEEPALIVE);
		return 1;

	case QMSG_SESS_TERM:
		n = quicMsgDecodeSessTerm(st->hdr, st->hdrLen, &term);
		if (n > 0)
		{
			printf("RX SESS_TERM flags=%u reason=%u\n", term.flags,
					term.reason);
			note(EV_TERM);
			if (!(term.flags & QMSG_TERM_FLAG_REPLY) &&
					!P.termSent && !P.noTermReply)
			{
				sendSessTerm(term.reason, 1);
			}
		}

		return n;

	case QMSG_MSG_REJECT:
		n = quicMsgDecodeMsgReject(st->hdr, st->hdrLen, &rej);
		if (n > 0)
		{
			printf("RX MSG_REJECT stream=%lld type=0x%02x reason=0x%02x\n",
					sid, rej.rejectedType, rej.reason);
			note(EV_REJECT);
		}

		return n;

	case -1:
		return 0;

	default:
		printf("RX UNKNOWN stream=%lld type=0x%02x\n", sid, st->hdr[0]);
		note(EV_UNKNOWN);
		return -1;
	}
}

/* Take what arrived on a stream, message by message. */

static void parseIn(Stream *st, const uint8_t *data, size_t len)
{
	while (len > 0 && !st->dead)
	{
		size_t old;
		size_t take;
		int    used;

		if (st->skip > 0)
		{
			take = len < st->skip ? len : (size_t) st->skip;
			st->skip -= take;
			data += take;
			len -= take;
			if (st->skip == 0)
			{
				segmentDone(st);
			}

			continue;
		}

		old = st->hdrLen;
		take = sizeof(st->hdr) - old;
		if (take > len)
		{
			take = len;
		}

		memcpy(st->hdr + old, data, take);
		st->hdrLen += take;
		used = parseMsg(st);
		if (used < 0 || (used == 0 && st->hdrLen == sizeof(st->hdr)))
		{
			st->dead = 1;
			return;
		}

		if (used == 0)
		{
			data += take;
			len -= take;
			continue;
		}

		/* The message ends inside what was just copied. */

		data += (size_t) used - old;
		len -= (size_t) used - old;
		st->hdrLen = 0;
	}
}

/* ngtcp2 callbacks */

static ngtcp2_conn *getConn(ngtcp2_crypto_conn_ref *ref)
{
	(void) ref;
	return P.conn;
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
	(void) user;
	P.handshake = 1;
	note(EV_HANDSHAKE);
	return 0;
}

static int recvStreamCb(ngtcp2_conn *conn, uint32_t flags, int64_t sid,
		uint64_t offset, const uint8_t *data, size_t len, void *user,
		void *streamUser)
{
	Stream *st;

	(void) flags;
	(void) offset;
	(void) user;
	(void) streamUser;
	st = streamFor(sid);
	if (st != NULL)
	{
		parseIn(st, data, len);
	}

	ngtcp2_conn_extend_max_stream_offset(conn, sid, len);
	ngtcp2_conn_extend_max_offset(conn, len);
	return 0;
}

/* Packet I/O */

static void notePath(ngtcp2_path_storage *ps)
{
	ngtcp2_path_storage_init(ps, (struct sockaddr *) &P.local, P.localLen,
			(struct sockaddr *) &P.remote, P.remoteLen, NULL);
}

static void noteClosed(int rv)
{
	if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING)
	{
#if NGTCP2_VERSION_NUM >= 0x010000
		const ngtcp2_ccerr *ccerr = ngtcp2_conn_get_ccerr(P.conn);
#else
		ngtcp2_connection_close_error	     buf;
		const ngtcp2_connection_close_error *ccerr = &buf;

		ngtcp2_conn_get_connection_close_error(P.conn, &buf);
#endif
		printf("CLOSED peer type=%d code=%llu\n", (int) ccerr->type,
				(unsigned long long) ccerr->error_code);
	}
	else if (rv == NGTCP2_ERR_IDLE_CLOSE)
	{
		printf("CLOSED idle\n");
	}
	else
	{
		printf("CLOSED error %s\n", ngtcp2_strerror(rv));
	}

	P.closed = 1;
	note(EV_CLOSED);
}

/* Write out everything that is queued, as QUIC allows. */

static void flushOut(void)
{
	uint8_t		    pkt[PEER_PKT];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ngtcp2_tstamp	    ts = now();
	int		    blocked[PEER_STREAMS];
	int		    i;

	if (P.closed)
	{
		return;
	}

	memset(blocked, 0, sizeof(blocked));
	notePath(&ps);
	for (;;)
	{
		Stream	    *st = NULL;
		ngtcp2_vec   v;
		ngtcp2_ssize pdatalen = -1;
		ngtcp2_ssize nwrite;

		for (i = 0; i < P.nStreams; i++)
		{
			if (!blocked[i] && P.streams[i].outOff < P.streams[i].outLen)
			{
				st = &P.streams[i];
				break;
			}
		}

		if (st != NULL)
		{
			v.base = st->out + st->outOff;
			v.len = st->outLen - st->outOff;
		}

		nwrite = ngtcp2_conn_writev_stream(P.conn, &ps.path, &pi, pkt,
				sizeof(pkt), &pdatalen, 0, st ? st->sid : -1,
				st ? &v : NULL, st ? 1 : 0, ts);
		if (nwrite < 0 && st != NULL && !ngtcp2_err_is_fatal((int) nwrite))
		{
			blocked[st - P.streams] = 1;
			continue;
		}

		if (nwrite < 0)
		{
			noteClosed((int) nwrite);
			return;
		}

		if (pdatalen > 0)
		{
			st->outOff += (size_t) pdatalen;
		}

		if (nwrite == 0)
		{
			break;
		}

		if (send(P.fd, pkt, (size_t) nwrite, 0) < 0 && errno != EAGAIN)
		{
			break;
		}
	}

	ngtcp2_conn_update_pkt_tx_time(P.conn, ts);
}

static int pump(ngtcp2_tstamp deadline, int ev);

/*
 * Send one QUIC DATAGRAM, waiting out pacing for up to a second: a
 * datagram has no stream to wait in.
 */

static void sendDatagram(const uint8_t *data, size_t len)
{
	uint8_t		    pkt[PEER_PKT];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ngtcp2_vec	    v;
	int		    accepted = 0;
	int		    tries;
	ngtcp2_ssize	    nwrite = 0;

	notePath(&ps);
	v.base = (uint8_t *) (uintptr_t) data;
	v.len = len;
	for (tries = 0; tries < 100 && !P.closed; tries++)
	{
		nwrite = ngtcp2_conn_writev_datagram(P.conn, &ps.path, &pi, pkt,
				sizeof(pkt), &accepted,
				NGTCP2_WRITE_DATAGRAM_FLAG_NONE, 0, &v, 1, now());
		if (nwrite > 0 && accepted)
		{
			(void) send(P.fd, pkt, (size_t) nwrite, 0);
			printf("TX datagram %zu octets\n", len);
			return;
		}

		if (nwrite < 0)
		{
			break;
		}

		(void) pump(now() + 10 * NGTCP2_MILLISECONDS, -1);
	}

	printf("ERROR datagram not sent (%s)\n",
			nwrite < 0 ? ngtcp2_strerror((int) nwrite) : "no room");
}

static void readIn(void)
{
	uint8_t		    buf[65536];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ssize_t		    n;
	int		    rv;

	memset(&pi, 0, sizeof(pi));
	notePath(&ps);
	while (!P.closed)
	{
		n = recv(P.fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n <= 0)
		{
			return; /* Nothing more, or an ICMP error. */
		}

		rv = ngtcp2_conn_read_pkt(P.conn, &ps.path, &pi, buf,
				(size_t) n, now());
		if (rv != 0)
		{
			noteClosed(rv);
		}
	}
}

/*
 * Run the connection until deadline, or until one more event ev has
 * arrived than earlier waits took (ev < 0: until the deadline).
 * Returns 1 when ev arrived, else 0.
 */

static int pump(ngtcp2_tstamp deadline, int ev)
{
	for (;;)
	{
		struct pollfd pfd;
		ngtcp2_tstamp t;
		ngtcp2_tstamp expiry;

		if (ev >= 0 && P.counts[ev] > P.used[ev])
		{
			P.used[ev]++;
			return 1;
		}

		if (P.closed)
		{
			return 0;
		}

		if (P.negKeepalive > 0 &&
				now() - P.lastTx >= (ngtcp2_tstamp) P.negKeepalive *
								NGTCP2_SECONDS)
		{
			uint8_t ka[1];

			if (quicMsgEncodeKeepalive(ka, 1) == 1)
			{
				queueOn(0, ka, 1);
			}
		}

		flushOut();
		t = now();
		if (t >= deadline)
		{
			return 0;
		}

		expiry = ngtcp2_conn_get_expiry(P.conn);
		if (expiry > deadline)
		{
			expiry = deadline;
		}

		pfd.fd = P.fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		(void) poll(&pfd, 1,
				expiry > t ? (int) ((expiry - t) /
							     NGTCP2_MILLISECONDS) +
								1 :
					     0);
		readIn();
		if (!P.closed && ngtcp2_conn_get_expiry(P.conn) <= now())
		{
			int rv = ngtcp2_conn_handle_expiry(P.conn, now());

			if (rv != 0)
			{
				noteClosed(rv);
			}
		}
	}
}

static void closeConn(void)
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
	if (P.closed)
	{
		return;
	}

	flushOut();
	notePath(&ps);
	nwrite = ngtcp2_conn_write_connection_close(P.conn, &ps.path, &pi, pkt,
			sizeof(pkt), &ccerr, now());
	if (nwrite > 0)
	{
		(void) send(P.fd, pkt, (size_t) nwrite, 0);
	}

	printf("CLOSED local\n");
	P.closed = 1;
}

/* Set-up */

static int setupTls(const char *cert, const char *key)
{
	gnutls_datum_t alpn;

	if (gnutls_certificate_allocate_credentials(&P.cred) != 0)
	{
		return -1;
	}

	if (cert != NULL && key != NULL &&
			gnutls_certificate_set_x509_key_file(P.cred, cert, key,
					GNUTLS_X509_FMT_PEM) != 0)
	{
		fprintf(stderr, "quicpeer: can't load %s and %s\n", cert, key);
		return -1;
	}

	if (gnutls_init(&P.tls, GNUTLS_CLIENT) != 0 ||
			ngtcp2_crypto_gnutls_configure_client_session(P.tls) != 0)
	{
		return -1;
	}

	gnutls_priority_set_direct(P.tls,
			"%DISABLE_TLS13_COMPAT_MODE:NORMAL:-VERS-ALL:"
			"+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:+AES-256-GCM:"
			"+CHACHA20-POLY1305:-GROUP-ALL:+GROUP-SECP256R1:"
			"+GROUP-X25519",
			NULL);
	gnutls_credentials_set(P.tls, GNUTLS_CRD_CERTIFICATE, P.cred);
	gnutls_server_name_set(P.tls, GNUTLS_NAME_DNS, "localhost", 9);
	alpn.data = (unsigned char *) (uintptr_t) "quicclav1";
	alpn.size = 9;
	gnutls_alpn_set_protocols(P.tls, &alpn, 1, 0);
	P.ref.get_conn = getConn;
	P.ref.user_data = NULL;
	gnutls_session_set_ptr(P.tls, &P.ref);
	return 0;
}

static int dial(const char *host, const char *port)
{
	struct addrinfo		hints;
	struct addrinfo	       *res;
	ngtcp2_cid		dcid;
	ngtcp2_cid		scid;
	ngtcp2_settings		settings;
	ngtcp2_transport_params params;
	ngtcp2_callbacks	cb;
	ngtcp2_path_storage	ps;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(host, port, &hints, &res) != 0)
	{
		return -1;
	}

	P.fd = socket(res->ai_family, SOCK_DGRAM, 0);
	if (P.fd < 0 || connect(P.fd, res->ai_addr, res->ai_addrlen) < 0)
	{
		freeaddrinfo(res);
		return -1;
	}

	memcpy(&P.remote, res->ai_addr, res->ai_addrlen);
	P.remoteLen = res->ai_addrlen;
	freeaddrinfo(res);
	P.localLen = sizeof(P.local);
	(void) getsockname(P.fd, (struct sockaddr *) &P.local, &P.localLen);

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
	params.initial_max_streams_bidi = 16;
	params.initial_max_stream_data_bidi_local = 16 << 20;
	params.initial_max_stream_data_bidi_remote = 16 << 20;
	params.initial_max_data = 64 << 20;
	params.max_idle_timeout = (ngtcp2_tstamp) P.idleSec * NGTCP2_SECONDS;
	params.max_datagram_frame_size = 1452;
	notePath(&ps);
	if (ngtcp2_conn_client_new(&P.conn, &dcid, &scid, &ps.path,
			    NGTCP2_PROTO_VER_V1, &cb, &settings, &params, NULL,
			    NULL) != 0)
	{
		return -1;
	}

	ngtcp2_conn_set_tls_native_handle(P.conn, P.tls);
	(void) pump(now() + 10 * NGTCP2_SECONDS, EV_HANDSHAKE);
	return 0;
}

/* Steps */

static uint64_t num(const char *s)
{
	return strtoull(s, NULL, 0);
}

static uint8_t flagsOf(const char *s)
{
	uint8_t flags = 0;

	if (strchr(s, 'S'))
	{
		flags |= QMSG_FLAG_START;
	}

	if (strchr(s, 'E'))
	{
		flags |= QMSG_FLAG_END;
	}

	return flags;
}

/* Split a step at ':' into at most max fields; returns their count. */

static int fields(char *step, char **f, int max)
{
	int n = 0;

	while (n < max)
	{
		f[n++] = step;
		step = strchr(step, ':');
		if (step == NULL)
		{
			break;
		}

		*step++ = '\0';
	}

	return n;
}

static void sendHex(int64_t sid, const char *hex)
{
	uint8_t buf[1024];
	size_t	n = 0;

	while (hex[0] && hex[1] && n < sizeof(buf))
	{
		char byte[3] = { hex[0], hex[1], '\0' };

		buf[n++] = (uint8_t) strtoul(byte, NULL, 16);
		hex += 2;
	}

	queueOn(sid, buf, n);
}

static void stepSeg(char **f, int n, int dgram)
{
	QuicXferSegment seg;
	uint8_t		hdr[64];
	uint8_t	       *buf;
	uint64_t	len;
	int		h;
	int		i = 1;

	if (n < (dgram ? 7 : 5))
	{
		printf("ERROR bad step\n");
		return;
	}

	memset(&seg, 0, sizeof(seg));
	seg.flags = flagsOf(f[i++]);
	seg.transferId = num(f[i++]);
	seg.serviceMode = dgram ? QMSG_SVC_UNRELIABLE : QMSG_SVC_RELIABLE;
	seg.totalSegments = 1;
	if (dgram)
	{
		seg.segmentId = (uint16_t) num(f[i++]);
		seg.totalSegments = (uint16_t) num(f[i++]);
	}

	len = num(f[i++]);
	seg.segmentLength = len;
	seg.bundleLength = num(f[i++]);
	h = quicMsgEncodeXferSegmentHdr(hdr, sizeof(hdr), &seg);
	buf = malloc((size_t) h + (size_t) len);
	if (h < 0 || buf == NULL)
	{
		free(buf);
		printf("ERROR can't encode the segment\n");
		return;
	}

	memcpy(buf, hdr, (size_t) h);
	for (i = 0; (uint64_t) i < len; i++)
	{
		buf[h + i] = (uint8_t) ('a' + i % 26);
	}

	if (dgram)
	{
		sendDatagram(buf, (size_t) h + (size_t) len);
	}
	else
	{
		queueOn(P.dataSid, buf, (size_t) h + (size_t) len);
		printf("TX XFER_SEGMENT txid=%llu flags=%s len=%llu bundle=%llu\n",
				(unsigned long long) seg.transferId,
				flagsName(seg.flags), (unsigned long long) len,
				(unsigned long long) seg.bundleLength);
	}

	free(buf);
}

static void stepInit(void)
{
	QuicSessInit init;
	uint8_t	     buf[512];
	int	     n;

	memset(&init, 0, sizeof(init));
	init.keepalive = P.keepalive;
	init.segmentMru = P.segMru;
	init.transferMru = P.xferMru;
	init.nodeId = (const uint8_t *) P.nodeId;
	init.nodeIdLen = (uint16_t) strlen(P.nodeId);
	n = quicMsgEncodeSessInit(buf, sizeof(buf), &init);
	if (n > 0)
	{
		queueOn(0, buf, (size_t) n);
	}
}

static int eventOf(const char *name)
{
	int ev;

	for (ev = 0; ev < EV_COUNT; ev++)
	{
		if (strcmp(name, EvNames[ev]) == 0)
		{
			return ev;
		}
	}

	return -1;
}

static void runStep(char *step)
{
	char	     *f[8];
	int	      n = fields(step, f, 8);
	uint8_t	      buf[32];
	int	      len;
	int	      ev;
	QuicMsgReject rej;

	if (strcmp(f[0], "init") == 0)
	{
		stepInit();
	}
	else if (strcmp(f[0], "wait") == 0 && n == 3 && (ev = eventOf(f[1])) >= 0)
	{
		ngtcp2_tstamp until = now() + num(f[2]) * NGTCP2_SECONDS;

		printf("WAIT %s %s\n", f[1], pump(until, ev) ? "ok" : "timeout");
	}
	else if (strcmp(f[0], "seg") == 0)
	{
		stepSeg(f, n, 0);
	}
	else if (strcmp(f[0], "dg") == 0)
	{
		stepSeg(f, n, 1);
	}
	else if (strcmp(f[0], "refuse") == 0 && n == 3)
	{
		QuicXferRefuse ref;

		ref.reason = (uint8_t) num(f[1]);
		ref.transferId = num(f[2]);
		len = quicMsgEncodeXferRefuse(buf, sizeof(buf), &ref);
		queueOn(P.lastRxSid, buf, (size_t) len);
	}
	else if (strcmp(f[0], "reject") == 0 && n == 3)
	{
		rej.rejectedType = (uint8_t) num(f[1]);
		rej.reason = (uint8_t) num(f[2]);
		len = quicMsgEncodeMsgReject(buf, sizeof(buf), &rej);
		queueOn(0, buf, (size_t) len);
	}
	else if (strcmp(f[0], "term") == 0 && n == 2)
	{
		sendSessTerm((uint8_t) num(f[1]), 0);
	}
	else if (strcmp(f[0], "sig") == 0 && n == 2)
	{
		sendHex(0, f[1]);
	}
	else if (strcmp(f[0], "data") == 0 && n == 2)
	{
		sendHex(P.dataSid, f[1]);
	}
	else if (strcmp(f[0], "sleep") == 0 && n == 2)
	{
		(void) pump(now() + num(f[1]) * NGTCP2_MILLISECONDS, -1);
	}
	else if (strcmp(f[0], "close") == 0)
	{
		closeConn();
	}
	else
	{
		printf("ERROR unknown step '%s'\n", f[0]);
	}

	fflush(stdout);
}

static void parseRefusals(char *list)
{
	char *tok;

	for (tok = strtok(list, ","); tok && P.nRefuses < PEER_REFUSES;
			tok = strtok(NULL, ","))
	{
		P.refuses[P.nRefuses++] =
				strcmp(tok, "-") == 0 ? -1 : (int) num(tok);
	}
}

int main(int argc, char *argv[])
{
	const char *cert = NULL;
	const char *key = NULL;
	int	    opt;
	int64_t	    sid;

	memset(&P, 0, sizeof(P));
	P.nodeId = "ipn:2.0";
	P.segMru = 16 << 20;
	P.xferMru = 16 << 20;
	P.idleSec = 30;
	P.dataSid = -1;
	P.lastRxSid = -1;
	while ((opt = getopt(argc, argv, "n:K:S:T:r:t:Qc:k:")) != -1)
	{
		switch (opt)
		{
		case 'n':
			P.nodeId = optarg;
			break;

		case 'K':
			P.keepalive = (uint16_t) num(optarg);
			break;

		case 'S':
			P.segMru = num(optarg);
			break;

		case 'T':
			P.xferMru = num(optarg);
			break;

		case 'r':
			parseRefusals(optarg);
			break;

		case 't':
			P.idleSec = (int) num(optarg);
			break;

		case 'Q':
			P.noTermReply = 1;
			break;

		case 'c':
			cert = optarg;
			break;

		case 'k':
			key = optarg;
			break;

		default:
			fprintf(stderr,
					"usage: quicpeer [-n nodeid] [-K secs]"
					" [-S octets] [-T octets] [-r list]"
					" [-t secs] [-Q] [-c cert -k key] host port"
					" step...\n");
			return 2;
		}
	}

	if (argc - optind < 2)
	{
		fprintf(stderr, "quicpeer: host and port needed\n");
		return 2;
	}

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (setupTls(cert, key) < 0 || dial(argv[optind], argv[optind + 1]) < 0)
	{
		fprintf(stderr, "quicpeer: can't set up the connection\n");
		return 1;
	}

	if (!P.handshake)
	{
		printf("HANDSHAKE failed\n");
		return 1;
	}

	/*
	 * Stream 0 is the signalling stream; the next bidirectional
	 * stream we open (4) carries our transfers.
	 */

	if (ngtcp2_conn_open_bidi_stream(P.conn, &sid, NULL) != 0 || sid != 0 ||
			ngtcp2_conn_open_bidi_stream(P.conn, &P.dataSid, NULL) !=
					0)
	{
		printf("ERROR can't open streams\n");
		return 1;
	}

	printf("CONNECTED\n");
	P.lastTx = now();
	for (optind += 2; optind < argc; optind++)
	{
		runStep(argv[optind]);
	}

	(void) pump(now() + 200 * NGTCP2_MILLISECONDS, -1);
	closeConn();
	ngtcp2_conn_del(P.conn);
	gnutls_deinit(P.tls);
	gnutls_certificate_free_credentials(P.cred);
	close(P.fd);
	return 0;
}

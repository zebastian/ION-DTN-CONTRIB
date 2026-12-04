// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quicsession.c: ngtcp2 QUIC engine for the QUICCL convergence layer.
 * Accepts and initiates connections on one bound UDP
 * socket, demultiplexed by connection id.  Stream 0
 * carries QUICCL signalling; bundles are carried as
 * XFER_SEGMENT messages on separate data streams.
 */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include "quicsession.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/version.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include "ion.h"
#include "ioncompat.h"
#include "platform_sm.h"
#include "quiccla.h"
#include "quicmsg.h"
#include "quictls.h"
#include "quicudp.h"

/*
 * One queued outbound QUIC DATAGRAM (a single XFER_SEGMENT) for the
 * unreliable service.
 */
typedef struct DgNode
{
	struct DgNode *next;
	int	       len;
	unsigned char  data[1]; /* flexible; allocated len octets. */
} DgNode;

typedef struct QuicConn
{
	struct QuicConn	       *next;
	QuicSession	       *owner;
	ngtcp2_conn	       *conn;
	QuicTlsConn	       *tls;
	ngtcp2_crypto_conn_ref	connRef;
	ngtcp2_cid		scid; /* our source CID (demux key). */
	struct sockaddr_storage remote;
	socklen_t		remoteLen;
	struct sockaddr_storage local;
	socklen_t		localLen;
	int64_t			sendStreamId; /* client: chosen send stream. */
	int64_t			lastSentStream; /* last logged send stream. */
	int64_t			ackStreamId; /* server: current ack stream. */
	int64_t			dataStreams[4]; /* client priority streams. */
	int			dataStreamsOpen;
	int			handshakeDone;
	int			failed;
	int			clientRole; /* 1 = we opened it (active). */
	char			peerHost[QUIC_MAX_HOST_LEN]; /* opened to. */
	uvast			peerNode; /* peer node nbr from SESS_INIT. */
	int			sendBusy; /* a sender holds this conn. */

	/* QUICCL session state (draft-caini-dtn-quiccl). */
	int	      sessState;      /* QSS_* */
	int	      sessInitSent;   /* our SESS_INIT queued. */
	int	      termSent;	      /* our SESS_TERM queued. */
	uint16_t      keepalive;      /* negotiated, seconds. */
	uint64_t      peerSegmentMru; /* peer's advertised segment MRU. */
	uint64_t      peerTransferMru;
	ngtcp2_tstamp lastTx; /* last stream-data send (keepalive timer). */

	/* Stream-0 signalling send channel (conn-owned bytes). */
	unsigned char *sigTx;
	int	       sigTxLen;
	int	       sigTxOff;
	int	       sigTxCap;

	/* Stream-0 signalling receive reassembly. */
	unsigned char *sigRx;
	int	       sigRxLen;
	int	       sigRxCap;

	/*
	 * Client data-stream send: one in-flight bundle, framed as
	 * one or more XFER_SEGMENTs.
	 */
	const unsigned char *sendData;
	int		     sendLen;
	int		     sendOff;
	int		     sendDone;
	int		     sendSlot; /* dataStreams index in use. */
	uint64_t	     nextTxId; /* next outbound Transfer ID. */

	/*
	 * Octets written to each of our data streams and how far QUIC
	 * has acknowledged them: ngtcp2 retransmits from the sender's
	 * buffer, so a bundle's frame may be freed only once its
	 * octets are acknowledged.  peerAckedTxId is one past the last
	 * transfer the peer acknowledged in full (XFER_ACK with END),
	 * 0 for none: only then is a bundle sent.  All three are
	 * written by the I/O thread under the session mutex.
	 */
	uint64_t dataSent[4];
	uint64_t dataAcked[4];
	uint64_t peerAckedTxId;

	/* Raw inbound data-stream bytes (XFER_* messages). */
	unsigned char *rxBuf;
	int	       rxCap;
	int	       rxLen;

	/* Reassembly of the current inbound transfer. */
	unsigned char *xfer;
	int	       xferCap;
	int	       xferLen;
	uint64_t       xferBundleLen;
	int	       xferActive;

	/*
	 * Receiver's cumulative XFER_ACK on the data stream: at most
	 * one in flight; a newer cumulative value supersedes a pending
	 * one.  Reclaimed via acked_stream_data_offset.
	 */
	uint8_t	      ackFlags;
	uint16_t      ackSegId;
	uint64_t      ackTransferId;
	uint64_t      ackCumLen;  /* cumulative octets received. */
	int	      ackPending; /* a value awaits sending. */
	unsigned char ackBuf[24]; /* one XFER_ACK (20 octets). */
	int	      ackBufLen;  /* 0 == buffer free for reuse. */
	int	      ackBufOff;  /* octets handed to ngtcp2. */
	uint64_t      dataTxOff;  /* octets we sent on the data stream. */
	uint64_t      dataAckOff; /* octets of those acked. */

	/* Unreliable (QUIC DATAGRAM) service. */
	DgNode	      *dgHead;	  /* outbound datagram queue (client). */
	DgNode	      *dgTail;
	int	       dgPending; /* queued datagrams not yet sent. */
	uint64_t       dgRxId;	  /* current inbound transfer (receiver). */
	int	       dgRxActive;
	int	       dgRxTotal;
	int	       dgRxCount; /* distinct segments received so far. */
	uint64_t       dgRxBundleLen;
	unsigned char *dgRxBuf;
	int	       dgRxCap;
	unsigned char *dgRxSeen;    /* per-segmentId received bitmap. */
	int	       dgRxSeenCap; /* bytes allocated for dgRxSeen. */
} QuicConn;

/* QUICCL session states. */
#define QSS_CONNECTING	  0 /* QUIC up, SESS_INIT not yet exchanged. */
#define QSS_ESTABLISHED	  1 /* SESS_INIT exchanged both ways. */
#define QSS_ENDING	  2 /* SESS_TERM exchanged; closing. */

/*
 * Stream 0 carries all signalling; bundle data uses a separate
 * client-initiated bidirectional stream.
 */
#define QUICCL_SIG_STREAM 0

/*
 * The reconnection backoff of one node.  Without it every bundle
 * offered for a node that can't be reached dials afresh, and a dial
 * that fails at once (no route to the peer) does so hundreds of times
 * a second.  As RFC 9174 4.1 has TCPCLv4 do, each failed dial doubles
 * the wait before the next, up to QUIC_MAX_RECONNECT, and only an
 * established session resets it.  Sessions the peer opens are not
 * held back: they carry bundles as soon as they are up.
 */
typedef struct QuicDial
{
	struct QuicDial *next;
	uvast		 nodeNbr;
	int		 interval;  /* Current backoff, seconds. */
	time_t		 notBefore; /* No dial before (monotonic s). */
} QuicDial;

struct QuicSession
{
	int	      fd;
	int	      useGso;	   /* UDP_SEGMENT available (TX coalescing). */
	int	      useGro;	   /* UDP_GRO enabled (RX coalescing). */
	QuicClaConfig cfg;
	QuicTlsCreds *serverCreds; /* TLS creds for accepted conns. */
	QuicTlsCreds *clientCreds; /* TLS creds for opened conns. */

	/*
	 * One I/O thread services every connection (accepted and
	 * opened), demultiplexed by connection id on one bound socket.
	 */

	pthread_t	ioThread;
	pthread_mutex_t mutex;
	pthread_cond_t	cond;
	int		running;
	int		wakePipe[2];

	QuicConn    *conns;
	QuicDial    *dials;	/* Per node, under the mutex. */
	int	     releasing; /* Senders must give up; mutex. */
	unsigned int randState; /* Backoff randomization (4.1). */
	QuicBundleCb cb;
	void	    *cbUser;

	/*
	 * The I/O thread's receive buffer, one GRO train long.  Not on
	 * its stack: a thread started without attributes has 128 KiB of
	 * stack on musl (8 MiB on glibc), and the TLS handshake run
	 * below the I/O loop overflowed what this left of it.
	 */

	uint8_t rxBuf[QUIC_RX_BUFSZ];
};

/*
 * The I/O thread reads this flag for as long as it runs, while the
 * thread that stops the engine clears it, so both go through a
 * relaxed atomic access: the reader acts on a whole poll cycle
 * rather than on the instant of the write, and the join that follows
 * is what orders everything else.
 */

#define QUIC_GET(field)	   __atomic_load_n(&(field), __ATOMIC_RELAXED)
#define QUIC_SET(field, v) __atomic_store_n(&(field), (v), __ATOMIC_RELAXED)

/* Time helpers */

static ngtcp2_tstamp quicNow(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ngtcp2_tstamp) ts.tv_sec * NGTCP2_SECONDS +
			(ngtcp2_tstamp) ts.tv_nsec;
}

/* ngtcp2 callbacks */

static ngtcp2_conn *getConnRef(ngtcp2_crypto_conn_ref *ref)
{
	QuicConn *qc = ref->user_data;

	return qc->conn;
}

static void randCb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
	(void) rand_ctx;
	oK(quicTlsRand(dest, destlen));
}

static int getNewCidCb(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token,
		size_t cidlen, void *user_data)
{
	(void) conn;
	(void) user_data;
	if (quicTlsRand(cid->data, cidlen) != 0)
	{
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	cid->datalen = cidlen;
	if (quicTlsRand(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 0)
	{
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	return 0;
}

static int handshakeDoneCb(ngtcp2_conn *conn, void *user_data)
{
	QuicConn *qc = user_data;

	(void) conn;
	qc->handshakeDone = 1;
	return 0;
}

/* QUICCL session layer */

/*
 * Append signalling bytes to the conn's stream-0 send channel.  The
 * buffer is append-only for the connection's lifetime (signalling
 * volume is tiny) so the bytes stay valid until ngtcp2 acks them.
 */

static int sigQueue(QuicConn *qc, const unsigned char *bytes, int len)
{
	QuicSession *s = qc->owner;
	int	     rc = 0;

	pthread_mutex_lock(&s->mutex);
	if (qc->sigTxLen + len > qc->sigTxCap)
	{
		int	       newCap = qc->sigTxCap ? qc->sigTxCap : 256;
		unsigned char *nb;

		while (newCap < qc->sigTxLen + len)
		{
			newCap *= 2;
		}

		nb = MTAKE(newCap);
		if (nb == NULL)
		{
			rc = -1;
		}
		else
		{
			if (qc->sigTxLen > 0)
			{
				memcpy(nb, qc->sigTx, qc->sigTxLen);
			}

			if (qc->sigTx)
			{
				MRELEASE(qc->sigTx);
			}

			qc->sigTx = nb;
			qc->sigTxCap = newCap;
		}
	}

	if (rc == 0)
	{
		memcpy(qc->sigTx + qc->sigTxLen, bytes, len);
		qc->sigTxLen += len;
	}

	pthread_mutex_unlock(&s->mutex);
	return rc;
}

/* Build and queue this entity's SESS_INIT on stream 0. */

static int sendSessInit(QuicConn *qc)
{
	QuicSession  *s = qc->owner;
	QuicSessInit  init;
	unsigned char out[128];
	char	      nodeId[32];
	int	      n;

	memset(&init, 0, sizeof(init));

	/*
	 * Offer a keepalive interval comfortably below the QUIC idle
	 * timeout (cfg.idleSec) so the session stays live when idle.
	 */

	init.keepalive = (uint16_t) (s->cfg.idleSec > 1 ? s->cfg.idleSec / 2 : 1);
	/*
	 * Never advertise an MRU larger than the receive path enforces
	 * (QUICCLA_BUFSZ), so a peer is not told it may send more than we
	 * will accept.
	 */
	init.segmentMru = s->cfg.segmentMru > 0 &&
					(uint64_t) s->cfg.segmentMru <
							QUICCLA_BUFSZ ?
			(uint64_t) s->cfg.segmentMru :
			QUICCLA_BUFSZ;
	init.datagramMru = 0;
	init.transferMru = QUICCLA_BUFSZ;
	isprintf(nodeId, sizeof(nodeId), "ipn:" UVAST_FIELDSPEC ".0",
			getOwnFqnn());
	init.nodeId = (const uint8_t *) nodeId;
	init.nodeIdLen = (uint16_t) strlen(nodeId);

	n = quicMsgEncodeSessInit(out, sizeof(out), &init);
	if (n < 0)
	{
		return -1;
	}

	qc->sessInitSent = 1;
	qc->lastTx = quicNow();
	return sigQueue(qc, out, n);
}

/*
 * Adopt the negotiated session parameters from the peer's SESS_INIT
 * (keepalive = min of the two; MRUs as advertised by the receiver).
 */

static void sessNegotiate(QuicConn *qc, const QuicSessInit *peer)
{
	int	 idle = qc->owner->cfg.idleSec;
	uint16_t ours = (uint16_t) (idle > 1 ? idle / 2 : 1);

	qc->keepalive = peer->keepalive < ours ? peer->keepalive : ours;
	qc->peerSegmentMru = peer->segmentMru;
	qc->peerTransferMru = peer->transferMru;
}

/*
 * Record the peer's node number from its SESS_INIT node id (an
 * "ipn:<node>.<service>" EID), so the engine can match a session to the
 * egress plan for that node.
 */

static void notePeerNode(QuicConn *qc, const QuicSessInit *peer)
{
	char  idbuf[64];
	char *end;
	int   len;
	uvast node = 0;

	if (peer->nodeId == NULL || peer->nodeIdLen <= 4)
	{
		return;
	}

	len = peer->nodeIdLen < (int) sizeof(idbuf) - 1 ?
			peer->nodeIdLen :
			(int) sizeof(idbuf) - 1;
	memcpy(idbuf, peer->nodeId, len);
	idbuf[len] = '\0';
	if (strncmp(idbuf, "ipn:", 4) == 0)
	{
		errno = 0;
		node = strtoull(idbuf + 4, &end, 10);
		if (errno == 0 && end != idbuf + 4 &&
				(*end == '.' || *end == '\0'))
		{
			qc->peerNode = node;
		}
	}
}

static int handleSessInit(QuicConn *qc, const QuicSessInit *peer)
{
	QuicSession *s = qc->owner;

	sessNegotiate(qc, peer);
	notePeerNode(qc, peer);

	/*
	 * The passive entity (the peer that accepted the connection)
	 * replies with its own SESS_INIT.
	 */

	if (!qc->clientRole && !qc->sessInitSent)
	{
		if (sendSessInit(qc) < 0)
		{
			return -1;
		}
	}

	pthread_mutex_lock(&s->mutex);
	qc->sessState = QSS_ESTABLISHED;
	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
	return 0;
}

static int sendKeepalive(QuicConn *qc)
{
	unsigned char out[1];
	int	      n = quicMsgEncodeKeepalive(out, sizeof(out));

	return n < 0 ? -1 : sigQueue(qc, out, n);
}

static int sendSessTerm(QuicConn *qc, uint8_t reason, int reply)
{
	QuicSessTerm  term;
	unsigned char out[16];
	int	      n;

	memset(&term, 0, sizeof(term));
	term.flags = reply ? QMSG_TERM_FLAG_REPLY : 0;
	term.reason = reason;
	n = quicMsgEncodeSessTerm(out, sizeof(out), &term);
	if (n < 0)
	{
		return -1;
	}

	qc->termSent = 1;
	return sigQueue(qc, out, n);
}

static int sendMsgReject(QuicConn *qc, uint8_t rejectedType, uint8_t reason)
{
	QuicMsgReject rej;
	unsigned char out[8];
	int	      n;

	rej.rejectedType = rejectedType;
	rej.reason = reason;
	n = quicMsgEncodeMsgReject(out, sizeof(out), &rej);
	return n < 0 ? -1 : sigQueue(qc, out, n);
}

/*
 * Send a KEEPALIVE on stream 0 once the negotiated keepalive interval
 * elapses with no stream-data transmission (i.e. the session is idle).
 * Called once per I/O loop iteration.
 */

static void sessionTick(QuicConn *qc)
{
	ngtcp2_tstamp now = quicNow();

	if (qc->sessState == QSS_ESTABLISHED && qc->keepalive > 0 &&
			now - qc->lastTx >= (ngtcp2_tstamp) qc->keepalive *
							NGTCP2_SECONDS)
	{
		oK(sendKeepalive(qc));
		qc->lastTx = now;
	}
}

/*
 * Parse and dispatch complete signalling messages buffered from
 * stream 0.  Returns 0 on success, -1 on a fatal protocol error.
 */

static int sessParseSig(QuicConn *qc)
{
	int off = 0;

	while (off < qc->sigRxLen)
	{
		const uint8_t *p = qc->sigRx + off;
		int	       avail = qc->sigRxLen - off;
		int	       type = quicMsgType(p, avail);
		int	       n;

		if (type == QMSG_SESS_INIT)
		{
			QuicSessInit init;

			n = quicMsgDecodeSessInit(p, avail, &init);
			if (n == 0)
			{
				break; /* Need more octets. */
			}

			if (n < 0 || handleSessInit(qc, &init) < 0)
			{
				return -1;
			}
		}
		else if (type == QMSG_KEEPALIVE)
		{
			n = 1;
		}
		else if (type == QMSG_SESS_TERM)
		{
			QuicSessTerm term;

			n = quicMsgDecodeSessTerm(p, avail, &term);
			if (n == 0)
			{
				break;
			}

			if (n < 0)
			{
				return -1;
			}

			qc->sessState = QSS_ENDING;
			writeMemo("[i] quic: received SESS_TERM.");
			if (!qc->termSent)
			{
				oK(sendSessTerm(qc, QMSG_TERM_UNKNOWN, 1));
			}
		}
		else if (type == QMSG_MSG_REJECT)
		{
			QuicMsgReject rej;

			n = quicMsgDecodeMsgReject(p, avail, &rej);
			if (n == 0)
			{
				break;
			}

			if (n < 0)
			{
				return -1;
			}
		}
		else
		{
			/*
			 * Unexpected/unknown message: reject and, since
			 * we cannot determine its length to resync,
			 * treat it as fatal.
			 */

			oK(sendMsgReject(qc, (uint8_t) type,
					QMSG_REJECT_UNSUPPORTED));
			return -1;
		}

		off += n;
	}

	if (off > 0)
	{
		memmove(qc->sigRx, qc->sigRx + off, qc->sigRxLen - off);
		qc->sigRxLen -= off;
	}

	return 0;
}

/*
 * Append received stream-0 octets to the signalling reassembly
 * buffer, then parse out whole messages.
 */

static int sessRecvSig(QuicConn *qc, const uint8_t *data, size_t datalen)
{
	if (qc->sigRxLen + (int) datalen > qc->sigRxCap)
	{
		int	       newCap = qc->sigRxCap ? qc->sigRxCap : 256;
		unsigned char *nb;

		while (newCap < qc->sigRxLen + (int) datalen)
		{
			newCap *= 2;
		}

		nb = MTAKE(newCap);
		if (nb == NULL)
		{
			return -1;
		}

		if (qc->sigRxLen > 0)
		{
			memcpy(nb, qc->sigRx, qc->sigRxLen);
		}

		if (qc->sigRx)
		{
			MRELEASE(qc->sigRx);
		}

		qc->sigRx = nb;
		qc->sigRxCap = newCap;
	}

	memcpy(qc->sigRx + qc->sigRxLen, data, datalen);
	qc->sigRxLen += (int) datalen;
	return sessParseSig(qc);
}

/*
 * Append one received XFER_SEGMENT's data to the reassembly buffer,
 * delivering the whole bundle on the END segment.
 */

static int xferReassemble(QuicConn *qc, const QuicXferSegment *seg,
		const uint8_t *segData)
{
	QuicSession *s = qc->owner;

	if (seg->flags & QMSG_FLAG_START)
	{
		qc->xferLen = 0;
		qc->xferBundleLen = seg->bundleLength;
		qc->xferActive = 1;
	}

	if (!qc->xferActive)
	{
		return -1; /* Segment without a START. */
	}

	/*
	 * Reject a transfer whose segments sum beyond the bundle length
	 * its START declared, rather than growing without bound.
	 */
	if (seg->segmentLength > qc->xferBundleLen ||
			(uint64_t) qc->xferLen >
					qc->xferBundleLen - seg->segmentLength)
	{
		return -1;
	}

	if (qc->xferLen + (int) seg->segmentLength > qc->xferCap)
	{
		int newCap = qc->xferCap ? qc->xferCap : QUICCLA_BUFSZ;
		unsigned char *nb;

		while (newCap < qc->xferLen + (int) seg->segmentLength)
		{
			newCap *= 2;
		}

		nb = MTAKE(newCap);
		if (nb == NULL)
		{
			return -1;
		}

		if (qc->xferLen > 0)
		{
			memcpy(nb, qc->xfer, qc->xferLen);
		}

		if (qc->xfer)
		{
			MRELEASE(qc->xfer);
		}

		qc->xfer = nb;
		qc->xferCap = newCap;
	}

	memcpy(qc->xfer + qc->xferLen, segData, seg->segmentLength);
	qc->xferLen += (int) seg->segmentLength;

	/* Queue a cumulative acknowledgement for this segment. */

	qc->ackTransferId = seg->transferId;
	qc->ackSegId = seg->segmentId;
	qc->ackFlags = seg->flags;
	qc->ackCumLen = (uint64_t) qc->xferLen;
	qc->ackPending = 1;

	if (seg->flags & QMSG_FLAG_END)
	{
		qc->xferActive = 0;
		if ((uint64_t) qc->xferLen != qc->xferBundleLen)
		{
			return -1; /* Length mismatch. */
		}

		if (s->cb && s->cb(s->cbUser, qc->xfer, qc->xferLen) < 0)
		{
			return -1;
		}
	}

	return 0;
}

/*
 * Parse XFER_* messages from the inbound data stream: reassemble and
 * deliver bundles (XFER_SEGMENT); an XFER_ACK of a whole transfer is
 * recorded for the sender (doSend), and REFUSE is consumed without
 * sender-side action.
 */

static int deliverBundles(QuicConn *qc)
{
	int off = 0;

	while (off < qc->rxLen)
	{
		const uint8_t *p = qc->rxBuf + off;
		int	       avail = qc->rxLen - off;
		int	       type = quicMsgType(p, avail);
		int	       hdr;

		if (type == QMSG_XFER_SEGMENT)
		{
			QuicXferSegment seg;

			hdr = quicMsgDecodeXferSegmentHdr(p, avail, &seg);
			if (hdr == 0)
			{
				break; /* Need more octets. */
			}

			if (hdr < 0 || seg.segmentLength > QUICCLA_BUFSZ ||
					seg.bundleLength > QUICCLA_BUFSZ)
			{
				return -1;
			}

			if ((uint64_t) (avail - hdr) < seg.segmentLength)
			{
				break; /* Segment data not all here yet. */
			}

			if (xferReassemble(qc, &seg, p + hdr) < 0)
			{
				return -1;
			}

			off += hdr + (int) seg.segmentLength;
		}
		else if (type == QMSG_XFER_ACK)
		{
			QuicXferAck ack;

			hdr = quicMsgDecodeXferAck(p, avail, &ack);
			if (hdr == 0)
			{
				break;
			}

			if (hdr < 0)
			{
				return -1;
			}

			off += hdr;

			/*
			 * The peer has the whole bundle once it
			 * acknowledges the END segment; doSend waits
			 * for that before reporting the bundle sent.
			 */

			if (ack.flags & QMSG_FLAG_END)
			{
				pthread_mutex_lock(&qc->owner->mutex);
				if (ack.transferId >= qc->peerAckedTxId)
				{
					qc->peerAckedTxId = ack.transferId + 1;
				}

				pthread_mutex_unlock(&qc->owner->mutex);
			}
		}
		else if (type == QMSG_XFER_REFUSE)
		{
			QuicXferRefuse ref;

			hdr = quicMsgDecodeXferRefuse(p, avail, &ref);
			if (hdr == 0)
			{
				break;
			}

			if (hdr < 0)
			{
				return -1;
			}

			off += hdr;
		}
		else
		{
			return -1; /* Unexpected message on a data stream. */
		}
	}

	if (off > 0)
	{
		memmove(qc->rxBuf, qc->rxBuf + off, qc->rxLen - off);
		qc->rxLen -= off;
	}

	return 0;
}

static int recvStreamDataCb(ngtcp2_conn *conn, uint32_t flags,
		int64_t stream_id, uint64_t offset, const uint8_t *data,
		size_t datalen, void *user_data, void *stream_user_data)
{
	QuicConn *qc = user_data;

	(void) conn;
	(void) flags;
	(void) offset;
	(void) stream_user_data;

	if (datalen > 0 && stream_id == QUICCL_SIG_STREAM)
	{
		/* Stream 0 carries QUICCL signalling. */

		if (sessRecvSig(qc, data, datalen) < 0)
		{
			return NGTCP2_ERR_CALLBACK_FAILURE;
		}
	}
	else if (datalen > 0)
	{
		/*
		 * Any other stream carries bundle data; track the current
		 * transfer's stream so XFER_ACKs go back on it.  Transfers
		 * do not interleave (one in-flight bundle), so a single
		 * reassembly buffer suffices across the priority streams.
		 */

		qc->ackStreamId = stream_id;

		if (qc->rxLen + (int) datalen > qc->rxCap)
		{
			int	       newCap = qc->rxCap * 2;
			unsigned char *nb;

			while (newCap < qc->rxLen + (int) datalen)
			{
				newCap *= 2;
			}

			nb = MTAKE(newCap);
			if (nb == NULL)
			{
				return NGTCP2_ERR_CALLBACK_FAILURE;
			}

			memcpy(nb, qc->rxBuf, qc->rxLen);
			MRELEASE(qc->rxBuf);
			qc->rxBuf = nb;
			qc->rxCap = newCap;
		}

		memcpy(qc->rxBuf + qc->rxLen, data, datalen);
		qc->rxLen += (int) datalen;

		if (deliverBundles(qc) < 0)
		{
			return NGTCP2_ERR_CALLBACK_FAILURE;
		}
	}

	ngtcp2_conn_extend_max_offset(conn, datalen);
	ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
	return 0;
}

/*
 * Place one received unreliable XFER_SEGMENT into the datagram
 * reassembly buffer and deliver the bundle once every distinct segment
 * has arrived.  Each segment is self-locating: a full (non-END) segment
 * sits at segmentId * its length; the END segment sits at the bundle
 * tail.  A per-segmentId bitmap tracks distinct coverage so duplicates
 * cannot fake completion, and the buffer is zeroed per transfer so an
 * incomplete or inconsistent transfer never delivers stale heap.  Loss
 * simply leaves a transfer incomplete (dropped) until the next
 * transfer's segments arrive.  Returns 0, or -1 on a fatal error.
 */

static int dgReassemble(QuicConn *qc, const QuicXferSegment *seg,
		const uint8_t *segData)
{
	QuicSession *s = qc->owner;
	int	     segId = seg->segmentId;
	int	     byteIdx = segId >> 3; /* bitmap byte for segId. */
	unsigned char bitMask = (unsigned char) (1 << (segId & 7)); /* its bit. */
	int offset;

	if (seg->bundleLength > QUICCLA_BUFSZ ||
			seg->segmentLength > QUICCLA_BUFSZ ||
			seg->totalSegments == 0)
	{
		return 0; /* Drop implausible segment. */
	}

	if ((seg->flags & QMSG_FLAG_START) || !qc->dgRxActive ||
			seg->transferId != qc->dgRxId)
	{
		/*
		 * First segment seen for this transfer: (re)size and reset
		 * the reassembly buffer and the coverage bitmap.
		 */
		int seenBytes = (seg->totalSegments + 7) / 8;

		qc->dgRxId = seg->transferId;
		qc->dgRxActive = 1;
		qc->dgRxTotal = seg->totalSegments;
		qc->dgRxCount = 0;
		qc->dgRxBundleLen = seg->bundleLength;
		if ((int) seg->bundleLength > qc->dgRxCap)
		{
			int newCap = qc->dgRxCap ? qc->dgRxCap : QUICCLA_BUFSZ;
			unsigned char *nb;

			while (newCap < (int) seg->bundleLength)
			{
				newCap *= 2;
			}

			nb = MTAKE(newCap);
			if (nb == NULL)
			{
				qc->dgRxActive = 0;
				return 0;
			}

			if (qc->dgRxBuf)
			{
				MRELEASE(qc->dgRxBuf);
			}

			qc->dgRxBuf = nb;
			qc->dgRxCap = newCap;
		}

		if (seenBytes > qc->dgRxSeenCap)
		{
			unsigned char *nb = MTAKE(seenBytes);

			if (nb == NULL)
			{
				qc->dgRxActive = 0;
				return 0;
			}

			if (qc->dgRxSeen)
			{
				MRELEASE(qc->dgRxSeen);
			}

			qc->dgRxSeen = nb;
			qc->dgRxSeenCap = seenBytes;
		}

		memset(qc->dgRxSeen, 0, seenBytes); /* No segments seen yet. */

		/*
		 * Zero the payload area so any gap left by a lost or
		 * inconsistent segment is delivered as zeros, never as
		 * stale heap contents.
		 */
		if (qc->dgRxBuf && seg->bundleLength > 0)
		{
			memset(qc->dgRxBuf, 0, (size_t) seg->bundleLength);
		}
	}

	if (segId >= qc->dgRxTotal)
	{
		return 0; /* Segment outside this transfer. */
	}

	offset = (seg->flags & QMSG_FLAG_END) ?
			(int) (seg->bundleLength - seg->segmentLength) :
			(int) (seg->segmentId * seg->segmentLength);
	if (offset < 0 || offset + (int) seg->segmentLength > qc->dgRxCap)
	{
		return 0; /* Drop inconsistent segment. */
	}

	memcpy(qc->dgRxBuf + offset, segData, seg->segmentLength);

	/*
	 * Count only the first arrival of each segmentId; a duplicate
	 * must not advance the completion count.
	 */
	if ((qc->dgRxSeen[byteIdx] & bitMask) == 0)
	{
		qc->dgRxSeen[byteIdx] |= bitMask;
		qc->dgRxCount++;
	}

	if (qc->dgRxCount == qc->dgRxTotal) /* Every segment now present. */
	{
		qc->dgRxActive = 0;
		if (s->cb &&
				s->cb(s->cbUser, qc->dgRxBuf,
						(int) qc->dgRxBundleLen) < 0)
		{
			return -1;
		}
	}

	return 0;
}

static int recvDatagramCb(ngtcp2_conn *conn, uint32_t flags,
		const uint8_t *data, size_t datalen, void *user_data)
{
	QuicConn       *qc = user_data;
	QuicXferSegment seg;
	int		hdr;

	(void) conn;
	(void) flags;

	hdr = quicMsgDecodeXferSegmentHdr(data, datalen, &seg);
	if (hdr <= 0 || (size_t) (datalen - hdr) < seg.segmentLength)
	{
		return 0; /* Drop malformed/incomplete datagram. */
	}

	return dgReassemble(qc, &seg, data + hdr) < 0 ?
			NGTCP2_ERR_CALLBACK_FAILURE :
			0;
}

static int ackedOffsetCb(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
		uint64_t datalen, void *user_data, void *stream_user_data)
{
	QuicConn *qc = user_data;
	int	  i;

	(void) conn;
	(void) stream_user_data;

	/*
	 * Bundle octets on one of our own data streams: acknowledged
	 * up to offset + datalen (ngtcp2 reports in order).
	 */

	for (i = 0; i < 4; i++)
	{
		if (qc->dataStreamsOpen && stream_id == qc->dataStreams[i])
		{
			pthread_mutex_lock(&qc->owner->mutex);
			qc->dataAcked[i] = offset + datalen;
			pthread_mutex_unlock(&qc->owner->mutex);
			return 0;
		}
	}

	/*
	 * Track acknowledgement of our XFER_ACKs on the peer's data
	 * stream so the single ACK buffer can be reused once fully
	 * acked.
	 */

	if (stream_id != QUICCL_SIG_STREAM)
	{
		qc->dataAckOff += datalen;
		if (qc->ackBufOff >= qc->ackBufLen &&
				qc->dataAckOff >= qc->dataTxOff)
		{
			qc->ackBufLen = 0; /* Buffer free. */
		}
	}

	return 0;
}

static void setCallbacks(ngtcp2_callbacks *cb, int isServer)
{
	memset(cb, 0, sizeof(*cb));

	if (isServer)
	{
		cb->recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
	}
	else
	{
		cb->client_initial = ngtcp2_crypto_client_initial_cb;
		cb->recv_retry = ngtcp2_crypto_recv_retry_cb;
	}

	cb->recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
	cb->encrypt = ngtcp2_crypto_encrypt_cb;
	cb->decrypt = ngtcp2_crypto_decrypt_cb;
	cb->hp_mask = ngtcp2_crypto_hp_mask_cb;
	cb->update_key = ngtcp2_crypto_update_key_cb;
	cb->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
	cb->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
	cb->get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
	cb->version_negotiation = ngtcp2_crypto_version_negotiation_cb;

	cb->handshake_completed = handshakeDoneCb;
	cb->recv_stream_data = recvStreamDataCb;
	cb->acked_stream_data_offset = ackedOffsetCb;
	cb->recv_datagram = recvDatagramCb;
	cb->rand = randCb;
	cb->get_new_connection_id = getNewCidCb;
}

static void defaultTransportParams(const QuicClaConfig *cfg,
		ngtcp2_transport_params		       *params)
{
	ngtcp2_transport_params_default(params);
	params->initial_max_streams_bidi = 8;
	params->initial_max_streams_uni = 0;
	params->initial_max_stream_data_bidi_local = QUICCLA_BUFSZ;
	params->initial_max_stream_data_bidi_remote = QUICCLA_BUFSZ;
	params->initial_max_data = QUICCLA_BUFSZ * 4;
	params->max_idle_timeout = (ngtcp2_tstamp) cfg->idleSec * NGTCP2_SECONDS;

	/* Enable the QUIC DATAGRAM extension for the unreliable service. */

	params->max_datagram_frame_size = QUIC_MAX_UDP;
}

/*
 * Wire the ngtcp2 conn-ref (used by the crypto layer to recover the
 * ngtcp2_conn) and create the backend TLS session.
 */

static int setupTls(QuicSession *s, QuicConn *qc, int isServer)
{
	qc->connRef.get_conn = getConnRef;
	qc->connRef.user_data = qc;
	qc->tls = quicTlsConnNew(&s->cfg,
			isServer ? s->serverCreds : s->clientCreds,
			&qc->connRef, isServer, isServer ? NULL : qc->peerHost);
	return qc->tls == NULL ? -1 : 0;
}

/* UDP / packet I/O */

/*
 * If an XFER_ACK is pending and the single ACK buffer is free, encode
 * the latest cumulative acknowledgement into it.  Called by the I/O
 * thread only, so the ACK fields need no lock.
 */

static void prepareAck(QuicConn *qc)
{
	QuicXferAck ack;
	int	    n;

	if (!qc->ackPending || qc->ackBufLen != 0 || qc->ackStreamId < 0)
	{
		return;
	}

	memset(&ack, 0, sizeof(ack));
	ack.flags = qc->ackFlags;
	ack.segmentId = qc->ackSegId;
	ack.transferId = qc->ackTransferId;
	ack.ackLength = qc->ackCumLen;
	n = quicMsgEncodeXferAck(qc->ackBuf, sizeof(qc->ackBuf), &ack);
	if (n < 0)
	{
		return;
	}

	qc->ackBufLen = n;
	qc->ackBufOff = 0;
	qc->ackPending = 0;
}

/* Drain all packets ngtcp2 wants to send for this connection. */

static int writeConn(QuicConn *qc)
{
	QuicSession	   *s = qc->owner;
	/*
	 * The engine's socket is bound (not connected), so every send
	 * names the peer explicitly, whether the connection was accepted
	 * or opened locally.
	 */
	struct sockaddr	   *dest = (struct sockaddr *) &qc->remote;
	socklen_t	    destLen = qc->remoteLen;
	QuicTxBatch	    batch;
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ngtcp2_tstamp	    ts = quicNow();
	int		    blocked = 0; /* 1 << chan: out of credit. */

	prepareAck(qc);
	quicTxBatchInit(&batch, s->fd, &s->useGso, dest, destLen);

	for (;;)
	{
		int		     rc;
		ngtcp2_ssize	     nwrite;
		ngtcp2_ssize	     pdatalen = -1;
		int64_t		     streamId = -1;
		ngtcp2_vec	     datav;
		ngtcp2_vec	    *pv = NULL;
		size_t		     pvcnt = 0;
		const unsigned char *curData = NULL;
		int		     curOff = 0;
		int		     curLen = 0;
		int		     chan = 0; /* 1 = signalling, 2 = data. */

		ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
				qc->localLen, (struct sockaddr *) &qc->remote,
				qc->remoteLen, NULL);

		/*
		 * Pick the next channel to drain under the lock:
		 * stream-0 signalling first (precedence), then the data
		 * stream.  Both buffers are sender-thread-set.  A channel
		 * whose stream is out of flow-control credit sits out the
		 * rest of this pass.
		 */

		pthread_mutex_lock(&s->mutex);
		if (qc->sigTxOff < qc->sigTxLen && !(blocked & (1 << 1)))
		{
			curData = qc->sigTx;
			curOff = qc->sigTxOff;
			curLen = qc->sigTxLen;
			streamId = QUICCL_SIG_STREAM;
			chan = 1;
		}
		else if (qc->sendData != NULL && qc->sendOff < qc->sendLen &&
				qc->sendStreamId >= 0 && !(blocked & (1 << 2)))
		{
			curData = qc->sendData;
			curOff = qc->sendOff;
			curLen = qc->sendLen;
			streamId = qc->sendStreamId;
			chan = 2;
		}

		pthread_mutex_unlock(&s->mutex);

		/*
		 * Else drain the receiver's XFER_ACK (ACK fields are
		 * I/O-thread-only, so no lock needed).
		 */

		if (chan == 0 && qc->ackBufOff < qc->ackBufLen &&
				qc->ackStreamId >= 0 && !(blocked & (1 << 3)))
		{
			curData = qc->ackBuf;
			curOff = qc->ackBufOff;
			curLen = qc->ackBufLen;
			streamId = qc->ackStreamId;
			chan = 3;
		}

		if (chan != 0)
		{
			datav.base = (uint8_t *) (uintptr_t) curData + curOff;
			datav.len = curLen - curOff;
			pv = &datav;
			pvcnt = 1;
		}

		/*
		 * Make room for the next packet (may flush the batch),
		 * then let ngtcp2 produce it into the batch buffer.
		 */

		rc = quicTxBatchReserve(&batch);
		if (rc != 0)
		{
			if (rc < 0)
			{
				qc->failed = 1;
			}

			return rc < 0 ? -1 : 0;
		}

		nwrite = ngtcp2_conn_writev_stream(qc->conn, &ps.path, &pi,
				quicTxBatchTail(&batch), quicTxBatchLimit(&batch),
				&pdatalen, 0, streamId, pv, pvcnt, ts);
		if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED && chan != 0)
		{
			/*
			 * The stream has used up the credit the peer gave
			 * it, which is flow control at work, not a failure:
			 * the peer's MAX_STREAM_DATA lets the channel go on
			 * in a later pass.  Meanwhile drain the others, and
			 * the ACKs and other frames QUIC has to send.
			 */

			blocked |= 1 << chan;
			continue;
		}

		if (nwrite < 0)
		{
			writeMemoNote("[?] quic: writev_stream failed",
					(char *) (uintptr_t) ngtcp2_strerror((int)
									nwrite));
			qc->failed = 1;
			return -1;
		}

		if (pdatalen > 0)
		{
			pthread_mutex_lock(&s->mutex);
			if (chan == 1)
			{
				qc->sigTxOff += (int) pdatalen;
			}
			else if (chan == 2)
			{
				qc->sendOff += (int) pdatalen;
				qc->dataSent[qc->sendSlot] += (uint64_t) pdatalen;
			}

			pthread_mutex_unlock(&s->mutex);

			if (chan == 3)
			{
				qc->ackBufOff += (int) pdatalen;
				qc->dataTxOff += (uint64_t) pdatalen;
			}

			qc->lastTx = ts; /* keepalive timer baseline. */
		}

		if (nwrite == 0)
		{
			/* Nothing more to send: flush the batch. */

			rc = quicTxBatchFlush(&batch);
			if (rc < 0)
			{
				qc->failed = 1;
			}

			return rc < 0 ? -1 : 0;
		}

		rc = quicTxBatchCommit(&batch, (size_t) nwrite);
		if (rc != 0)
		{
			if (rc < 0)
			{
				qc->failed = 1;
			}

			return rc < 0 ? -1 : 0;
		}
	}

	return 0;
}

/*
 * Drain the outbound datagram queue (unreliable service): each queued
 * XFER_SEGMENT is sent in one QUIC DATAGRAM frame.  A datagram that
 * cannot be framed is dropped (unreliable semantics) so the sender
 * never stalls.  Runs on the I/O thread.
 */

static int writeDatagrams(QuicConn *qc)
{
	QuicSession	   *s = qc->owner;
	uint8_t		    buf[QUIC_MAX_UDP];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ngtcp2_tstamp	    ts = quicNow();

	for (;;)
	{
		DgNode	    *node;
		ngtcp2_vec   datav;
		int	     accepted = 0;
		ngtcp2_ssize nwrite;

		pthread_mutex_lock(&s->mutex);
		node = qc->dgHead;
		pthread_mutex_unlock(&s->mutex);
		if (node == NULL)
		{
			break;
		}

		ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
				qc->localLen, (struct sockaddr *) &qc->remote,
				qc->remoteLen, NULL);
		datav.base = node->data;
		datav.len = node->len;
		nwrite = ngtcp2_conn_writev_datagram(qc->conn, &ps.path, &pi,
				buf, sizeof(buf), &accepted,
				NGTCP2_WRITE_DATAGRAM_FLAG_NONE, 0, &datav, 1,
				ts);
		if (nwrite < 0)
		{
			/*
			 * Datagram cannot be framed: drop it so the
			 * sender does not stall.
			 */

			accepted = 1;
			nwrite = 0;
		}

		if (nwrite > 0 &&
				sendto(s->fd, buf, nwrite, 0,
						(struct sockaddr *) &qc->remote,
						qc->remoteLen) < 0)
		{
			if (errno == EAGAIN || errno == EWOULDBLOCK)
			{
				break;
			}

			qc->failed = 1;
			return -1;
		}

		if (nwrite > 0)
		{
			qc->lastTx = ts;
		}

		if (accepted)
		{
			pthread_mutex_lock(&s->mutex);
			qc->dgHead = node->next;
			if (qc->dgHead == NULL)
			{
				qc->dgTail = NULL;
			}

			qc->dgPending--;
			pthread_mutex_unlock(&s->mutex);
			MRELEASE(node);
		}
		else if (nwrite == 0)
		{
			break; /* Cannot send now; retry later. */
		}
	}

	return 0;
}

static int feedConn(QuicConn *qc, const uint8_t *pkt, size_t pktlen)
{
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	int		    rc;

	memset(&pi, 0, sizeof(pi));
	ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
			qc->localLen, (struct sockaddr *) &qc->remote,
			qc->remoteLen, NULL);

	rc = ngtcp2_conn_read_pkt(qc->conn, &ps.path, &pi, pkt, pktlen,
			quicNow());
	if (rc != 0)
	{
		/*
		 * Include the peer's CONNECTION_CLOSE reason: for a TLS
		 * handshake failure this is a CRYPTO_ERROR (0x0100 + alert)
		 * in ccerr.error_code, which is the key clue when debugging
		 * interop against a different QUIC/TLS stack.
		 */

		char note[160];
#if NGTCP2_VERSION_NUM >= 0x010000
		/*
		 * ngtcp2 1.0 renamed the close error to ngtcp2_ccerr
		 * and hands back a pointer to the connection's own.
		 */
		const ngtcp2_ccerr *ccerr = ngtcp2_conn_get_ccerr(qc->conn);
#else
		ngtcp2_connection_close_error	     ccerrBuf;
		const ngtcp2_connection_close_error *ccerr = &ccerrBuf;

		ngtcp2_conn_get_connection_close_error(qc->conn, &ccerrBuf);
#endif
		isprintf(note, sizeof note, "%s (peer close type %d, code %llu)",
				ngtcp2_strerror(rc), (int) ccerr->type,
				(unsigned long long) ccerr->error_code);
		writeMemoNote("[?] quic: read_pkt failed", note);
		qc->failed = 1;
		return -1;
	}

	return 0;
}

static void freeConn(QuicConn *qc)
{
	if (qc == NULL)
	{
		return;
	}

	if (qc->conn)
	{
		ngtcp2_conn_del(qc->conn);
	}

	if (qc->tls)
	{
		quicTlsConnFree(qc->tls);
	}

	if (qc->rxBuf)
	{
		MRELEASE(qc->rxBuf);
	}

	if (qc->xfer)
	{
		MRELEASE(qc->xfer);
	}

	if (qc->sigTx)
	{
		MRELEASE(qc->sigTx);
	}

	if (qc->sigRx)
	{
		MRELEASE(qc->sigRx);
	}

	if (qc->dgRxBuf)
	{
		MRELEASE(qc->dgRxBuf);
	}

	if (qc->dgRxSeen)
	{
		MRELEASE(qc->dgRxSeen);
	}

	while (qc->dgHead)
	{
		DgNode *node = qc->dgHead;

		qc->dgHead = node->next;
		MRELEASE(node);
	}

	MRELEASE(qc);
}

/* Engine */

/*
 * Per-read context for serverFeedPacket: the peer of the current UDP
 * read (its GRO-coalesced packets all share one source).
 */
typedef struct
{
	QuicSession		*s;
	struct sockaddr_storage *remote;
	socklen_t		 remoteLen;
} ServerRxCtx;

static void *engineIo(void *parm);
static void  wakeIo(QuicSession *s);
static int   serverFeedPacket(void *user, const uint8_t *pkt, size_t len);
static void  removeConn(QuicSession *s, QuicConn *dead);

/* Walking the connection list */

/*
 * The list is prepended to by a sender thread (quicEngineConnect) and
 * by the I/O thread (acceptConn), so every read and write of conns and
 * of a node's next link is made under s->mutex.  The work a walk then
 * does on a connection is not: it can block for as long as BP takes to
 * acquire a bundle, and holding the engine lock across that would stop
 * every sender for the duration.  That is safe because only the I/O
 * thread removes a connection - a walk cannot have the entry it is
 * standing on taken away by anyone but itself.
 *
 * A walk therefore misses a connection prepended after it started,
 * which the next pass a millisecond later picks up.
 */

static QuicConn *firstConn(QuicSession *s)
{
	QuicConn *qc;

	pthread_mutex_lock(&s->mutex);
	qc = s->conns;
	pthread_mutex_unlock(&s->mutex);
	return qc;
}

static QuicConn *nextConn(QuicSession *s, QuicConn *qc)
{
	QuicConn *next;

	pthread_mutex_lock(&s->mutex);
	next = qc->next;
	pthread_mutex_unlock(&s->mutex);
	return next;
}

/*
 * Per-connection bring-up, run each I/O iteration.  The active peer (the
 * one that opened the connection) opens the signalling stream (stream 0)
 * and sends its SESS_INIT once the QUIC handshake completes.  Both peers
 * then open their own four priority data streams for the bundles they
 * will send, so bundles flow in both directions on every connection.
 */

static void perConnBringup(QuicConn *qc)
{
	QuicSession *s = qc->owner;
	int	     i;

	if (qc->clientRole && qc->handshakeDone && !qc->sessInitSent)
	{
		int64_t sid;

		if (ngtcp2_conn_open_bidi_stream(qc->conn, &sid, qc) != 0 ||
				sendSessInit(qc) < 0)
		{
			qc->failed = 1;
			return;
		}
	}

	if (!s->cfg.unreliable && qc->handshakeDone && qc->sessInitSent &&
			!qc->dataStreamsOpen)
	{
		for (i = 0; i < 4; i++)
		{
			if (ngtcp2_conn_open_bidi_stream(qc->conn,
					    &qc->dataStreams[i], qc) != 0)
			{
				qc->failed = 1;
				return;
			}
		}

		qc->dataStreamsOpen = 1;
	}
}

QuicSession *quicEngineStart(const QuicClaConfig *cfg, QuicBundleCb cb, void *user)
{
	QuicSession	*s;
	struct addrinfo	 hints;
	struct addrinfo *res = NULL;
	char		 portStr[16];

	if (cfg->certFile[0] == '\0' || cfg->keyFile[0] == '\0')
	{
		putErrmsg("quiccla: -c cert and -k key are required.", NULL);
		return NULL;
	}

	s = MTAKE(sizeof(QuicSession));
	if (s == NULL)
	{
		return NULL;
	}

	memset(s, 0, sizeof(*s));
	s->cfg = *cfg;
	s->cb = cb;
	s->cbUser = user;
	s->fd = -1;
	s->wakePipe[0] = s->wakePipe[1] = -1;
	s->randState = (unsigned int) (getpid() ^ (int) time(NULL));
	pthread_mutex_init(&s->mutex, NULL);
	pthread_cond_init(&s->cond, NULL);

	/*
	 * Two credential sets: one for connections this node accepts
	 * (TLS server role) and one for connections it opens (TLS client
	 * role).
	 */

	s->serverCreds = quicTlsCredsNew(cfg, 1);
	s->clientCreds = quicTlsCredsNew(cfg, 0);
	if (s->serverCreds == NULL || s->clientCreds == NULL)
	{
		goto fail;
	}

	isprintf(portStr, sizeof(portStr), "%d", cfg->port);
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_flags = AI_PASSIVE;
	if (getaddrinfo(cfg->host[0] ? cfg->host : NULL, portStr, &hints,
			    &res) != 0 ||
			res == NULL)
	{
		putErrmsg("quiccla: can't resolve bind address.", cfg->host);
		goto fail;
	}

	s->fd = socket(res->ai_family, SOCK_DGRAM, 0);
	if (s->fd < 0 || bind(s->fd, res->ai_addr, res->ai_addrlen) < 0)
	{
		putSysErrmsg("quiccla: can't bind UDP socket", NULL);
		goto fail;
	}

	quicUdpApplyOpts(s->fd, cfg->rcvBufSize, cfg->sndBufSize, &s->useGso,
			&s->useGro);
	freeaddrinfo(res);
	res = NULL;

	if (pipe(s->wakePipe) < 0)
	{
		putSysErrmsg("quiccla: pipe failed", NULL);
		goto fail;
	}

	oK(fcntl(s->fd, F_SETFL, O_NONBLOCK));
	oK(fcntl(s->wakePipe[0], F_SETFL, O_NONBLOCK));
	oK(fcntl(s->wakePipe[1], F_SETFL, O_NONBLOCK));
	QUIC_SET(s->running, 1);

	if (pthread_begin(&s->ioThread, NULL, engineIo, s))
	{
		putSysErrmsg("quiccla: can't start I/O thread", NULL);
		goto fail;
	}

	return s;

fail:
	if (res)
	{
		freeaddrinfo(res);
	}

	if (s->fd >= 0)
	{
		close(s->fd);
	}

	if (s->wakePipe[0] >= 0)
	{
		close(s->wakePipe[0]);
		close(s->wakePipe[1]);
	}

	quicTlsCredsFree(s->serverCreds);
	quicTlsCredsFree(s->clientCreds);
	pthread_mutex_destroy(&s->mutex);
	pthread_cond_destroy(&s->cond);
	MRELEASE(s);
	return NULL;
}

/*
 * Open a connection to host:port and wait until its QUICCL session is
 * established and ready to carry bundles.  The connection is added to
 * the engine's list and driven by the I/O thread; while this function
 * waits, the connection is pinned (sendBusy) so the I/O thread will not
 * reap it.  Returns 0 on success, -1 on failure.
 */

static int quicEngineConnect(QuicSession *s, const char *host, int port)
{
	QuicConn	       *qc;
	struct addrinfo		hints;
	struct addrinfo	       *res = NULL;
	char			portStr[16];
	ngtcp2_cid		dcid;
	ngtcp2_cid		scid;
	ngtcp2_settings		settings;
	ngtcp2_transport_params params;
	ngtcp2_callbacks	callbacks;
	ngtcp2_path_storage	ps;
	int			deadline;
	int			ready;

	qc = MTAKE(sizeof(QuicConn));
	if (qc == NULL)
	{
		return -1;
	}

	memset(qc, 0, sizeof(*qc));
	qc->owner = s;
	qc->clientRole = 1;
	qc->sendStreamId = -1;
	qc->lastSentStream = -1;
	qc->ackStreamId = -1;
	qc->dataStreams[0] = qc->dataStreams[1] = qc->dataStreams[2] =
			qc->dataStreams[3] = -1;
	qc->rxCap = QUICCLA_BUFSZ;
	qc->rxBuf = MTAKE(qc->rxCap);
	if (qc->rxBuf == NULL)
	{
		MRELEASE(qc);
		return -1;
	}

	isprintf(portStr, sizeof(portStr), "%d", port);
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(host, portStr, &hints, &res) != 0 || res == NULL)
	{
		putErrmsg("quiccla: can't resolve peer host.", host);
		freeConn(qc);
		return -1;
	}

	memcpy(&qc->remote, res->ai_addr, res->ai_addrlen);
	qc->remoteLen = res->ai_addrlen;
	freeaddrinfo(res);
	qc->localLen = sizeof(qc->local);
	oK(getsockname(s->fd, (struct sockaddr *) &qc->local, &qc->localLen));

	istrcpy(qc->peerHost, host, sizeof(qc->peerHost));
	if (setupTls(s, qc, 0) < 0)
	{
		putErrmsg("quiccla: TLS setup failed.", NULL);
		freeConn(qc);
		return -1;
	}

	dcid.datalen = NGTCP2_MAX_CIDLEN;
	scid.datalen = NGTCP2_MAX_CIDLEN;
	oK(quicTlsRand(dcid.data, dcid.datalen));
	oK(quicTlsRand(scid.data, scid.datalen));
	memcpy(&qc->scid, &scid, sizeof(ngtcp2_cid));

	ngtcp2_settings_default(&settings);
	settings.initial_ts = quicNow();
	defaultTransportParams(&s->cfg, &params);
	setCallbacks(&callbacks, 0);
	ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
			qc->localLen, (struct sockaddr *) &qc->remote,
			qc->remoteLen, NULL);

	if (ngtcp2_conn_client_new(&qc->conn, &dcid, &scid, &ps.path,
			    NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params,
			    NULL, qc) != 0)
	{
		putErrmsg("quiccla: ngtcp2_conn_client_new failed.", NULL);
		freeConn(qc);
		return -1;
	}

	ngtcp2_conn_set_tls_native_handle(qc->conn, quicTlsNativeHandle(qc->tls));

	/*
	 * Publish the connection (pinned) and let the I/O thread drive
	 * its handshake.
	 */

	pthread_mutex_lock(&s->mutex);
	qc->sendBusy = 1;
	qc->next = s->conns;
	s->conns = qc;
	pthread_mutex_unlock(&s->mutex);
	wakeIo(s);

	deadline = s->cfg.idleSec * 1000;
	pthread_mutex_lock(&s->mutex);
	while (!qc->failed && !s->releasing && deadline > 0 &&
			!(qc->sessState == QSS_ESTABLISHED &&
					(s->cfg.unreliable ||
							qc->dataStreamsOpen)))
	{
		struct timespec tw;

		clock_gettime(CLOCK_REALTIME, &tw);
		tw.tv_nsec += 100 * 1000000L;
		if (tw.tv_nsec >= 1000000000L)
		{
			tw.tv_sec += 1;
			tw.tv_nsec -= 1000000000L;
		}

		pthread_cond_timedwait(&s->cond, &s->mutex, &tw);
		deadline -= 100;
	}

	ready = (qc->sessState == QSS_ESTABLISHED && !qc->failed &&
			(s->cfg.unreliable || qc->dataStreamsOpen));
	qc->sendBusy = 0;
	pthread_mutex_unlock(&s->mutex);

	if (!ready)
	{
		if (!s->releasing)
		{
			putErrmsg("quiccla: QUICCL session did not establish.",
					host);
		}

		wakeIo(s); /* Let the I/O thread reap the failed conn. */
		return -1;
	}

	writeMemo("[i] quic: QUICCL session established.");
	return 0;
}

/* Mark send slots done and wake any waiting sender/connect threads. */

static void engineWakeWaiters(QuicSession *s)
{
	QuicConn *qc;

	pthread_mutex_lock(&s->mutex);
	for (qc = s->conns; qc != NULL; qc = qc->next)
	{
		if (qc->sendData && qc->sendOff >= qc->sendLen)
		{
			qc->sendDone = 1;
		}
	}

	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
}

/* Service every connection once: bring-up, keepalive, and flush. */

static void engineServiceConns(QuicSession *s)
{
	QuicConn *qc;

	for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
	{
		if (qc->failed)
		{
			continue;
		}

		perConnBringup(qc);
		sessionTick(qc);
		oK(writeConn(qc));
		oK(writeDatagrams(qc));
	}
}

static void *engineIo(void *parm)
{
	QuicSession *s = parm;
	QuicConn    *qc;
	QuicConn    *next;

	while (QUIC_GET(s->running))
	{
		struct pollfd		pfds[2];
		ssize_t			n;
		struct sockaddr_storage remote;
		socklen_t		remoteLen;
		ServerRxCtx		ctx;
		int			timeoutMs = 1000;
		int			seg;
		ngtcp2_tstamp		now;

		engineServiceConns(s);
		engineWakeWaiters(s);

		pfds[0].fd = s->fd;
		pfds[0].events = POLLIN;
		pfds[0].revents = 0;
		pfds[1].fd = s->wakePipe[0];
		pfds[1].events = POLLIN;
		pfds[1].revents = 0;

		/* Wake at the soonest connection expiry (capped at 1s). */

		now = quicNow();
		for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
		{
			ngtcp2_tstamp expiry;

			if (qc->failed)
			{
				continue;
			}

			expiry = ngtcp2_conn_get_expiry(qc->conn);
			if (expiry == UINT64_MAX)
			{
				continue;
			}

			if (expiry <= now)
			{
				timeoutMs = 0;
			}
			else
			{
				ngtcp2_tstamp d = (expiry - now) /
						NGTCP2_MILLISECONDS;

				if ((int) d < timeoutMs)
				{
					timeoutMs = (int) d;
				}
			}
		}

		if (poll(pfds, 2, timeoutMs) < 0 && errno != EINTR)
		{
			break;
		}

		if (pfds[1].revents & POLLIN)
		{
			char drain[64];

			while (read(s->wakePipe[0], drain, sizeof(drain)) > 0)
			{
				;
			}
		}

		/*
		 * Each read may be a GRO-coalesced train of seg-byte
		 * datagrams; split it back into individual QUIC packets and
		 * demultiplex each to its connection (accepting a new one
		 * when needed).
		 */

		while ((n = quicUdpRecv(s->fd, s->useGro, s->rxBuf,
					sizeof(s->rxBuf), &remote, &remoteLen,
					&seg)) > 0)
		{
			ctx.s = s;
			ctx.remote = &remote;
			ctx.remoteLen = remoteLen;
			oK(quicUdpForEachPacket(s->rxBuf, (size_t) n, seg,
					serverFeedPacket, &ctx));
		}

		now = quicNow();
		for (qc = firstConn(s); qc != NULL; qc = next)
		{
			next = nextConn(s, qc);
			if (!qc->failed)
			{
				if (ngtcp2_conn_handle_expiry(qc->conn, now) != 0)
				{
					qc->failed = 1;
				}
				else
				{
					perConnBringup(qc);
					sessionTick(qc);
					oK(writeConn(qc));
					oK(writeDatagrams(qc));
				}
			}

			/*
			 * Reap failed connections, but never one a sender
			 * or connect thread still holds (sendBusy).
			 */

			if (qc->failed && !qc->sendBusy)
			{
				engineWakeWaiters(s);
				removeConn(s, qc);
			}
		}

		engineWakeWaiters(s);
	}

	/*
	 * Stopping: cleanly terminate each established session with a
	 * SESS_TERM, flushed inline, then wake any waiters.
	 */

	for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
	{
		if (!qc->failed && qc->sessState == QSS_ESTABLISHED &&
				!qc->termSent)
		{
			oK(sendSessTerm(qc, QMSG_TERM_UNKNOWN, 0));
			oK(writeConn(qc));
			writeMemo("[i] quic: sending SESS_TERM.");
		}
	}

	pthread_mutex_lock(&s->mutex);
	for (qc = s->conns; qc != NULL; qc = qc->next)
	{
		qc->failed = 1;
	}

	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
	return NULL;
}

static void wakeIo(QuicSession *s)
{
	char b = 1;

	if (write(s->wakePipe[1], &b, 1) != 1)
	{
		; /* Wakeup is best-effort. */
	}
}

/*
 * Frame one bundle as one or more reliable XFER_SEGMENTs into a newly
 * allocated buffer (segmented to the peer's Segment MRU); *outLen
 * receives the total length.  Returns NULL on failure.
 */

static unsigned char *frameBundle(QuicConn *qc, const unsigned char *bundle,
		int len, int *outLen)
{
	uint64_t segMru = qc->peerSegmentMru ? qc->peerSegmentMru : QUICCLA_BUFSZ;
	uint64_t       txid = qc->nextTxId++;
	int	       nSeg = (int) (((uint64_t) len + segMru - 1) / segMru);
	int	       cap;
	int	       pos = 0;
	int	       segId;
	int	       remaining = len;
	const uint8_t *src = bundle;
	unsigned char *framed;

	if (nSeg < 1)
	{
		nSeg = 1; /* A zero-length bundle still gets one segment. */
	}

	cap = len + nSeg * 40; /* Worst-case header is < 40 octets. */
	framed = MTAKE(cap);
	if (framed == NULL)
	{
		return NULL;
	}

	for (segId = 0; segId < nSeg; segId++)
	{
		QuicXferSegment seg;
		int thisLen = (uint64_t) remaining > segMru ? (int) segMru :
							      remaining;
		int hdr;

		memset(&seg, 0, sizeof(seg));
		if (segId == 0)
		{
			seg.flags |= QMSG_FLAG_START;
		}

		if (segId == nSeg - 1)
		{
			seg.flags |= QMSG_FLAG_END;
		}

		seg.segmentId = (uint16_t) segId;
		seg.totalSegments = (uint16_t) nSeg;
		seg.transferId = txid;
		seg.segmentLength = (uint64_t) thisLen;
		seg.bundleLength = (uint64_t) len;
		seg.serviceMode = QMSG_SVC_RELIABLE;

		hdr = quicMsgEncodeXferSegmentHdr(framed + pos, cap - pos, &seg);
		if (hdr < 0)
		{
			MRELEASE(framed);
			return NULL;
		}

		pos += hdr;
		memcpy(framed + pos, src, thisLen);
		pos += thisLen;
		src += thisLen;
		remaining -= thisLen;
	}

	*outLen = pos;
	return framed;
}

/*
 * Map an ECOS ordinal (0-254, most urgent) to one of the four priority
 * data streams: stream 4 (expedited) ... stream 16 (no priority), per
 * the QUICCL default mapping.
 */

static int priorityIndex(int ordinal)
{
	int idx;

	if (ordinal >= 192)
	{
		idx = 0; /* stream 4  (expedited) */
	}
	else if (ordinal >= 128)
	{
		idx = 1; /* stream 8  (normal) */
	}
	else if (ordinal >= 1)
	{
		idx = 2; /* stream 12 (bulk) */
	}
	else
	{
		idx = 3; /* stream 16 (no priority) */
	}

	return idx;
}

/*
 * Datagram payload (XFER_SEGMENT data) per segment for the unreliable
 * service; kept well under the QUIC datagram frame size.
 */
#define QUIC_DG_SEG 1024

/*
 * Send one bundle as unreliable QUIC DATAGRAM segments.  Returns 0 on
 * success (all datagrams handed to QUIC), -1 on failure.
 */

static int quicClientSendDatagram(QuicSession *s, QuicConn *qc,
		const unsigned char *bundle, int len)
{
	int	       nSeg = (len + QUIC_DG_SEG - 1) / QUIC_DG_SEG;
	uint64_t       txid = qc->nextTxId++;
	int	       remaining = len;
	const uint8_t *src = bundle;
	DgNode	      *head = NULL;
	DgNode	      *tail = NULL;
	int	       i;

	if (nSeg < 1)
	{
		nSeg = 1;
	}

	for (i = 0; i < nSeg; i++)
	{
		QuicXferSegment seg;
		int thisLen = remaining > QUIC_DG_SEG ? QUIC_DG_SEG : remaining;
		DgNode *node = MTAKE(sizeof(DgNode) + 40 + thisLen);
		int	hdr;

		if (node == NULL)
		{
			break;
		}

		node->next = NULL;
		memset(&seg, 0, sizeof(seg));
		if (i == 0)
		{
			seg.flags |= QMSG_FLAG_START;
		}

		if (i == nSeg - 1)
		{
			seg.flags |= QMSG_FLAG_END;
		}

		seg.segmentId = (uint16_t) i;
		seg.totalSegments = (uint16_t) nSeg;
		seg.transferId = txid;
		seg.segmentLength = (uint64_t) thisLen;
		seg.bundleLength = (uint64_t) len;
		seg.serviceMode = QMSG_SVC_UNRELIABLE;
		hdr = quicMsgEncodeXferSegmentHdr(node->data, 40 + thisLen, &seg);
		if (hdr < 0)
		{
			MRELEASE(node);
			break;
		}

		memcpy(node->data + hdr, src, thisLen);
		node->len = hdr + thisLen;
		if (tail)
		{
			tail->next = node;
		}
		else
		{
			head = node;
		}

		tail = node;
		src += thisLen;
		remaining -= thisLen;
	}

	pthread_mutex_lock(&s->mutex);
	if (qc->dgTail)
	{
		qc->dgTail->next = head;
	}
	else
	{
		qc->dgHead = head;
	}

	if (tail)
	{
		qc->dgTail = tail;
	}

	qc->dgPending += nSeg;
	wakeIo(s);
	while (qc->dgPending > 0 && !qc->failed)
	{
		pthread_cond_wait(&s->cond, &s->mutex);
	}

	pthread_mutex_unlock(&s->mutex);
	return qc->failed ? -1 : 0;
}

/*
 * Claim a connection ready to carry a bundle to nodeNbr, pinning it
 * (sendBusy) so the I/O thread will not reap it while the sender uses
 * it.  Sets *exists when any live connection to nodeNbr is present
 * (ready or still coming up), so the caller can tell "not yet ready"
 * from "no connection at all".  Must be called with s->mutex held.
 */

static QuicConn *claimReadyConn(QuicSession *s, uvast nodeNbr, int *exists)
{
	QuicConn *qc;
	QuicConn *ready = NULL;

	*exists = 0;
	for (qc = s->conns; qc != NULL; qc = qc->next)
	{
		if (qc->failed || qc->peerNode != nodeNbr)
		{
			continue;
		}

		*exists = 1;
		if (qc->sessState != QSS_ESTABLISHED || qc->sendBusy ||
				!(s->cfg.unreliable || qc->dataStreamsOpen))
		{
			continue;
		}

		/*
		 * Prefer a connection this node opened: its data streams
		 * use the draft's 4/8/12/16 priority numbering.  Fall back
		 * to an accepted connection so a peer-opened session is
		 * reused rather than opening a second one.
		 */

		if (qc->clientRole)
		{
			qc->sendBusy = 1;
			return qc;
		}

		if (ready == NULL)
		{
			ready = qc;
		}
	}

	if (ready != NULL)
	{
		ready->sendBusy = 1;
	}

	return ready;
}

/*
 * Send one bundle on a claimed connection as reliable XFER_SEGMENT(s),
 * handing it to the I/O thread (the only thread that may touch the
 * non-thread-safe ngtcp2_conn) on the priority-appropriate data stream
 * and blocking until the peer has acknowledged it or the connection
 * fails; -1 hands the bundle back to ION.
 */

static int doSend(QuicSession *s, QuicConn *qc, const unsigned char *bundle,
		int len, int ordinal)
{
	unsigned char  *framed;
	int		flen;
	uint64_t	txid = qc->nextTxId; /* frameBundle takes this one. */
	int		slot = priorityIndex(ordinal);
	int		idle;
	int		delivered;
	struct timespec deadline;

	framed = frameBundle(qc, bundle, len, &flen);
	if (framed == NULL)
	{
		return -1;
	}

	pthread_mutex_lock(&s->mutex);
	qc->sendData = framed;
	qc->sendLen = flen;
	qc->sendOff = 0;
	qc->sendDone = 0;
	qc->sendSlot = slot;
	qc->sendStreamId = qc->dataStreams[slot];
	pthread_mutex_unlock(&s->mutex);

	if (qc->sendStreamId != qc->lastSentStream)
	{
		char memoBuf[80];

		isprintf(memoBuf, sizeof(memoBuf),
				"[i] quic: sending bundles on stream %d.",
				(int) qc->sendStreamId);
		writeMemo(memoBuf);
		qc->lastSentStream = qc->sendStreamId;
	}

	wakeIo(s);

	/*
	 * Handed to QUIC is not yet delivered: the bundle is sent once
	 * the peer acknowledges its END segment (XFER_ACK), and its
	 * frame may be freed once QUIC has acknowledged all of its
	 * octets, as ngtcp2 retransmits from it until then.  If the
	 * connection fails first - an outage that outlasts the idle
	 * timeout - the bundle goes back to ION, which forwards it
	 * again on a new session.  A peer that stays connected but
	 * never acknowledges ends the session after twice the idle
	 * timeout.
	 */

	idle = s->cfg.idleSec > 0 ? s->cfg.idleSec : QUIC_DEFAULT_IDLE_SEC;
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += 2 * idle;

	pthread_mutex_lock(&s->mutex);
	while (!qc->failed &&
			!(qc->sendDone && qc->peerAckedTxId > txid &&
					qc->dataAcked[slot] >= qc->dataSent[slot]))
	{
		if (pthread_cond_timedwait(&s->cond, &s->mutex, &deadline) ==
				ETIMEDOUT)
		{
			writeMemo("[?] quic: bundle not acknowledged in time; \
ending the session.");
			qc->failed = 1;

			/*
			 * Let the I/O thread finish any write from the
			 * frame it may be in before the frame is freed:
			 * from its next pass on it skips this connection.
			 */

			clock_gettime(CLOCK_REALTIME, &deadline);
			deadline.tv_sec += 2;
			oK(pthread_cond_timedwait(&s->cond, &s->mutex, &deadline));
			break;
		}
	}

	delivered = qc->sendDone && qc->peerAckedTxId > txid;
	qc->sendData = NULL;
	pthread_mutex_unlock(&s->mutex);

	MRELEASE(framed);
	return delivered ? 0 : -1;
}

/* Reconnection backoff */

static time_t monotonicSec(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

/*
 * The backoff of a node, made on first use.  Called with s->mutex
 * held.
 */

static QuicDial *findDial(QuicSession *s, uvast nodeNbr)
{
	QuicDial *dial;

	for (dial = s->dials; dial != NULL; dial = dial->next)
	{
		if (dial->nodeNbr == nodeNbr)
		{
			return dial;
		}
	}

	dial = MTAKE(sizeof(QuicDial));
	if (dial == NULL)
	{
		return NULL;
	}

	memset(dial, 0, sizeof(*dial));
	dial->nodeNbr = nodeNbr;
	dial->interval = 1;
	dial->next = s->dials;
	s->dials = dial;
	return dial;
}

/*
 * Whether a dial to the node may start now.  A node whose backoff
 * found no memory is dialled as if it had none.
 */

static int mayDial(QuicSession *s, uvast nodeNbr)
{
	QuicDial *dial;
	int	  allowed;

	pthread_mutex_lock(&s->mutex);
	dial = findDial(s, nodeNbr);
	allowed = (dial == NULL || monotonicSec() >= dial->notBefore);
	pthread_mutex_unlock(&s->mutex);
	return allowed;
}

/*
 * Record how a dial to the node ended.  A failure sets the wait before
 * the next dial and doubles the interval for the one after that.  The
 * wait is drawn from the upper half of the interval rather than being
 * the interval itself: 4.1 asks for randomization, so that nodes cut
 * off together do not come back in lockstep and collide again.
 */

static void noteDial(QuicSession *s, uvast nodeNbr, int established)
{
	QuicDial *dial;
	int	  half;

	pthread_mutex_lock(&s->mutex);
	dial = findDial(s, nodeNbr);
	if (dial != NULL)
	{
		if (established)
		{
			dial->interval = 1;
			dial->notBefore = 0;
		}
		else
		{
			half = dial->interval / 2;
			dial->notBefore = monotonicSec() + dial->interval - half +
					(int) (rand_r(&s->randState) %
							(unsigned) (half + 1));
			dial->interval <<= 1;
			if (dial->interval > QUIC_MAX_RECONNECT)
			{
				dial->interval = QUIC_MAX_RECONNECT;
			}
		}
	}

	pthread_mutex_unlock(&s->mutex);
}

int quicEngineSendTo(QuicSession *s, uvast nodeNbr, const char *host, int port,
		const unsigned char *bundle, int len, int ordinal)
{
	QuicConn *qc;
	int	  exists;
	int	  dialed = 0;
	int	  waited = 0;
	int	  established;
	int	  rc;

	for (;;)
	{
		pthread_mutex_lock(&s->mutex);
		qc = claimReadyConn(s, nodeNbr, &exists);
		pthread_mutex_unlock(&s->mutex);
		if (qc != NULL)
		{
			break;
		}

		if (exists)
		{
			/*
			 * A session to this node exists but is not yet
			 * ready (or is busy); wait briefly and retry.
			 */

			if (waited >= 50 || s->releasing)
			{
				return -1;
			}

			microsnooze(100000);
			waited++;
			continue;
		}

		/*
		 * No session to this node: open one (once), unless a
		 * dial to it failed too recently.
		 */

		if (dialed || s->releasing || !mayDial(s, nodeNbr))
		{
			return -1;
		}

		established = (quicEngineConnect(s, host, port) == 0);
		noteDial(s, nodeNbr, established);
		if (!established)
		{
			return -1;
		}

		dialed = 1;
	}

	rc = s->cfg.unreliable ? quicClientSendDatagram(s, qc, bundle, len) :
				 doSend(s, qc, bundle, len, ordinal);

	pthread_mutex_lock(&s->mutex);
	qc->sendBusy = 0;
	pthread_mutex_unlock(&s->mutex);
	return rc;
}

void quicEngineReleaseSenders(QuicSession *s)
{
	if (s == NULL)
	{
		return;
	}

	pthread_mutex_lock(&s->mutex);
	s->releasing = 1;
	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
}

void quicEngineStop(QuicSession *s)
{
	QuicConn *qc;
	QuicConn *next;
	QuicDial *dial;
	QuicDial *nextDial;

	if (s == NULL)
	{
		return;
	}

	/*
	 * The I/O thread flushes a SESS_TERM on each established session
	 * as it exits (it alone owns the ngtcp2 connections), so callers
	 * must stop their sender threads before calling this.
	 */

	if (QUIC_GET(s->running))
	{
		QUIC_SET(s->running, 0);
		wakeIo(s);
		pthread_join(s->ioThread, NULL);
	}

	for (qc = s->conns; qc != NULL; qc = next)
	{
		next = qc->next;
		freeConn(qc);
	}

	for (dial = s->dials; dial != NULL; dial = nextDial)
	{
		nextDial = dial->next;
		MRELEASE(dial);
	}

	if (s->fd >= 0)
	{
		close(s->fd);
	}

	if (s->wakePipe[0] >= 0)
	{
		close(s->wakePipe[0]);
		close(s->wakePipe[1]);
	}

	quicTlsCredsFree(s->serverCreds);
	quicTlsCredsFree(s->clientCreds);
	pthread_mutex_destroy(&s->mutex);
	pthread_cond_destroy(&s->cond);
	MRELEASE(s);
}

/* Connection demux */

static QuicConn *findConn(QuicSession *s, const uint8_t *dcid, size_t dcidlen)
{
	QuicConn *qc;

	for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
	{
		if (qc->scid.datalen == dcidlen &&
				memcmp(qc->scid.data, dcid, dcidlen) == 0)
		{
			return qc;
		}
	}

	return NULL;
}

static QuicConn *acceptConn(QuicSession *s, const uint8_t *pkt, size_t pktlen,
		struct sockaddr *remote, socklen_t remoteLen)
{
	QuicConn	       *qc;
	ngtcp2_pkt_hd		hd;
	ngtcp2_cid		scid;
	ngtcp2_settings		settings;
	ngtcp2_transport_params params;
	ngtcp2_callbacks	callbacks;
	ngtcp2_path_storage	ps;

	if (ngtcp2_accept(&hd, pkt, pktlen) != 0)
	{
		return NULL; /* Not an acceptable Initial. */
	}

	qc = MTAKE(sizeof(QuicConn));
	if (qc == NULL)
	{
		return NULL;
	}

	memset(qc, 0, sizeof(*qc));
	qc->owner = s;
	qc->sendStreamId = -1;
	qc->lastSentStream = -1;
	qc->ackStreamId = -1;
	qc->dataStreams[0] = qc->dataStreams[1] = qc->dataStreams[2] =
			qc->dataStreams[3] = -1;
	qc->rxCap = QUICCLA_BUFSZ;
	qc->rxBuf = MTAKE(qc->rxCap);
	if (qc->rxBuf == NULL)
	{
		MRELEASE(qc);
		return NULL;
	}

	memcpy(&qc->remote, remote, remoteLen);
	qc->remoteLen = remoteLen;
	qc->localLen = sizeof(qc->local);
	oK(getsockname(s->fd, (struct sockaddr *) &qc->local, &qc->localLen));

	if (setupTls(s, qc, 1) < 0)
	{
		freeConn(qc);
		return NULL;
	}

	scid.datalen = NGTCP2_MAX_CIDLEN;
	oK(quicTlsRand(scid.data, scid.datalen));
	memcpy(&qc->scid, &scid, sizeof(ngtcp2_cid));

	ngtcp2_settings_default(&settings);
	settings.initial_ts = quicNow();
	defaultTransportParams(&s->cfg, &params);
	params.original_dcid = hd.dcid;
#if NGTCP2_VERSION_NUM >= 0x010000
	/* Since ngtcp2 1.0 a server must say that it set it. */
	params.original_dcid_present = 1;
#endif
	setCallbacks(&callbacks, 1);

	ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
			qc->localLen, (struct sockaddr *) &qc->remote,
			qc->remoteLen, NULL);

	if (ngtcp2_conn_server_new(&qc->conn, &hd.scid, &scid, &ps.path,
			    hd.version, &callbacks, &settings, &params, NULL,
			    qc) != 0)
	{
		freeConn(qc);
		return NULL;
	}

	ngtcp2_conn_set_tls_native_handle(qc->conn, quicTlsNativeHandle(qc->tls));

	pthread_mutex_lock(&s->mutex);
	qc->next = s->conns;
	s->conns = qc;
	pthread_mutex_unlock(&s->mutex);
	return qc;
}

static void removeConn(QuicSession *s, QuicConn *dead)
{
	QuicConn **pp;

	/*
	 * The unlink is what a sender's prepend could otherwise
	 * undo, leaving the freed connection reachable, so it is made
	 * under the lock; the connection itself is beyond anyone's
	 * reach once unlinked, and is freed outside it.
	 */

	pthread_mutex_lock(&s->mutex);
	for (pp = &s->conns; *pp != NULL; pp = &(*pp)->next)
	{
		if (*pp == dead)
		{
			*pp = dead->next;
			break;
		}
	}

	pthread_mutex_unlock(&s->mutex);
	freeConn(dead);
}

/*
 * Dispatch one received packet (from a possibly GRO-coalesced read) to
 * its connection, accepting a new connection when needed.  Malformed or
 * unacceptable packets are dropped; the drain never stops early.
 */

static int serverFeedPacket(void *user, const uint8_t *pkt, size_t len)
{
	ServerRxCtx	  *ctx = user;
	ngtcp2_version_cid vc;
	QuicConn	  *qc;

	if (ngtcp2_pkt_decode_version_cid(&vc, pkt, len, NGTCP2_MAX_CIDLEN) != 0)
	{
		return 0;
	}

	qc = findConn(ctx->s, vc.dcid, vc.dcidlen);
	if (qc == NULL)
	{
		qc = acceptConn(ctx->s, pkt, len,
				(struct sockaddr *) ctx->remote, ctx->remoteLen);
		if (qc == NULL)
		{
			return 0;
		}
	}

	oK(feedConn(qc, pkt, len));
	return 0;
}

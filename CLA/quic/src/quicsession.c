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
#include "sdrxn.h"
#include "tcpv4nodeid.h"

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

/*
 * Room for the receiver's answers that QUIC has yet to acknowledge: a
 * dozen XFER_ACKs, or two dozen XFER_REFUSEs.
 */
#define QUIC_REV_BUFSZ	 256

/*
 * The peer's answers on this node's own data streams - XFER_ACK (20
 * octets), XFER_REFUSE (10), MSG_REJECT (3) - are read through a buffer
 * of their own, a few messages long.
 */
#define QUIC_RESP_BUFSZ	 64

/*
 * The peer's data streams are parsed apart, each through a buffer for
 * the message header being read: an XFER_SEGMENT's, extension items
 * included, must fit it.  A peer opens at most 8 bidirectional streams
 * (initial_max_streams_bidi), its data streams and perhaps stream 0.
 */
#define QUIC_RX_STREAMS	 8

/*
 * Stream 0's buffers, fixed with the connection.  What this node sends
 * there is small and the peer acknowledges it at once: a peer that
 * draws more MSG_REJECTs, or keepalives, than the ring holds
 * unacknowledged has the excess dropped, while QUIC_SIG_RESERVE octets
 * are kept for the SESS_INIT or SESS_TERM that starts or ends the
 * session.  A signalling message from the peer must fit QUIC_SIG_RXBUF.
 */
#define QUIC_SIG_TXBUF	 2048
#define QUIC_SIG_RESERVE 32
#define QUIC_SIG_RXBUF	 4096
#define QUIC_HDR_BUFSZ	 256

#define QRX_IDLE	 0 /* between transfers. */
#define QRX_RECEIVING	 1 /* the session's transfer is on this stream. */
#define QRX_DISCARDING	 2 /* a transfer refused: its data is passed over. */

/* Whose the acquisition window is (acqState, under the session mutex). */
#define QACQ_IDLE	 0 /* the I/O thread's, to fill. */
#define QACQ_QUEUED	 1 /* handed to the delivery thread... */
#define QACQ_DELIVERING	 2 /* ...which is handing it to ION... */
#define QACQ_DONE	 3 /* ...and is done with it. */

/*
 * A buffer handed to the delivery thread: len octets of buf for the
 * reception context ctx, with end the end of the bundle and, with
 * cancel, first, the end of a bundle cut short.
 */
typedef struct QuicJob
{
	struct QuicJob *next; /* the delivery queue. */
	void	       *ctx;
	unsigned char  *buf;
	int		len;
	int		end;
	int		cancel;
	int		state; /* QACQ_..., under the mutex. */
	int		rc;    /* how ION took it. */
} QuicJob;

/*
 * The largest bundle the unreliable service reassembles, in a buffer
 * taken with the session, and its bitmap of the segment IDs received.
 */
#define QUIC_DG_RX_MAX (64 * 1024)
#define QUIC_DG_SEEN   (65536 / 8)

/*
 * One of the peer's data streams as its octets are parsed: the header
 * of the next message, or the data of the XFER_SEGMENT just read, which
 * go into the session's acquisition window or, for a transfer refused,
 * are passed over.
 */
typedef struct
{
	int64_t	      id;      /* -1: unused. */
	int	      mode;    /* QRX_... */
	uint64_t      xferId;  /* the transfer under way on it. */
	uint64_t      segLeft; /* data octets of the segment still to come. */
	uint8_t	      segFlags;
	uint16_t      segId;
	int	      donePending; /* segment's end waits for the window. */
	int	      finPending;  /* FIN waits for the octets before it. */
	int	      hdrLen;
	unsigned char hdr[QUIC_HDR_BUFSZ];
} QuicRxStream;

/*
 * One transfer in a session's transmission window, from the moment a
 * sender starts framing it into the ring until its outcome is reported:
 * the peer's XFER_ACK, or the session's end, settles the bundle.
 */
typedef struct
{
	Object	 bundle;    /* handed back to the done callback. */
	uint64_t txid;	    /* its Transfer ID. */
	uint64_t streamEnd; /* data-stream offset just past it... */
	int	 complete;  /* ...once all of it is in the ring. */
	int	 refused;   /* the peer sent XFER_REFUSE for it. */
} QuicTxSlot;

/* What a session carried, logged as it ends. */
typedef struct
{
	unsigned long	   sent;	    /* bundles the peer settled. */
	unsigned long	   handedBack;	    /* bundles given back to BP. */
	unsigned long	   received;	    /* bundles delivered to BP. */
	unsigned long long octetsSent;	    /* XFER_SEGMENT octets out. */
	unsigned long long octetsReceived;  /* bundle octets delivered. */
	unsigned long	   refusalsSent;    /* XFER_REFUSEs, both ways. */
	unsigned long	   refusalsReceived;
	unsigned long	   rejectsReceived; /* MSG_REJECTs received. */
	unsigned long	   keepalivesSent;
	unsigned long	   keepalivesReceived;
} QuicConnStats;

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
	int64_t			lastSentStream; /* last logged send stream. */
	int64_t			ackStreamId; /* server: current ack stream. */
	int64_t			dataStreams[4]; /* client priority streams. */
	int			dataStreamsOpen;
	int			handshakeDone;
	int			failed;
	int			clientRole; /* 1 = we opened it (active). */
	char			peerHost[QUIC_MAX_HOST_LEN]; /* opened to. */
	int			peerPort;		     /* opened to. */
	/*
	 * Node IDs, in any scheme and as spelled: the node the egress
	 * plan dialled, the node the peer's SESS_INIT names, and the
	 * node the session carries bundles to ("": none, inbound only).
	 */
	char			dialNodeId[QUIC_MAX_NODEID_LEN];
	char			peerNodeId[QUIC_MAX_NODEID_LEN];
	char			routeNodeId[QUIC_MAX_NODEID_LEN];
	int			nodeIdAuthenticated; /* by the peer's cert. */
	int			refused;  /* at SESS_INIT: carries nothing. */
	int			sendBusy; /* a sender holds this conn. */

	/* QUICCL session state (draft-caini-dtn-quiccl). */
	int	      sessState;      /* QSS_* */
	int	      sessInitSent;   /* our SESS_INIT queued. */
	int	      termSent;	      /* our SESS_TERM queued. */
	uint16_t      keepalive;      /* negotiated, seconds. */
	uint64_t      peerSegmentMru; /* peer's advertised segment MRU. */
	uint64_t      peerTransferMru;
	ngtcp2_tstamp lastTx; /* last stream-data send (keepalive timer). */

	/*
	 * Stream-0 signalling send channel: a ring, stream offset o at
	 * o % QUIC_SIG_TXBUF, octets held until the peer has them.
	 */
	unsigned char sigTx[QUIC_SIG_TXBUF];
	uint64_t      sigTxLen;	  /* octets queued, */
	uint64_t      sigTxOff;	  /* of them in QUIC, */
	uint64_t      sigAcked;	  /* of them the peer has; mutex. */
	unsigned long sigDropped; /* dropped, the ring full. */

	/* Stream-0 signalling receive reassembly. */
	unsigned char sigRx[QUIC_SIG_RXBUF];
	int	      sigRxLen;

	/* The peer's answers on our data streams, being parsed. */
	unsigned char respBuf[QUIC_RESP_BUFSZ];
	int	      respLen;

	/*
	 * Set once the connection is to be closed: nothing more is read
	 * from it, and it is closed once the peer has what was queued
	 * for it, or at closeBy.
	 */
	int	      closing;
	ngtcp2_tstamp closeBy;
	int	      rejects;	   /* MSG_REJECTs sent. */
	int	      closeSent;   /* our CONNECTION_CLOSE sent. */
	int	      established; /* SESS_INITs were exchanged. */
	QuicConnStats stats;
	int	      busy;	   /* accepted past -L: to be refused "Busy". */
	int	      silent;	   /* idled out: no CONNECTION_CLOSE. */
	ngtcp2_tstamp lastXfer;	   /* last XFER_SEGMENT either way (-I). */

	/*
	 * The transmission window: a ring of slots, each a bundle
	 * framed as one or more XFER_SEGMENTs, numbered by sequence.
	 * txHead is the oldest slot, txTail the one the next bundle
	 * takes; txFreed is the oldest whose octets QUIC may still
	 * need.  A sender appends at txTail and only the I/O thread
	 * advances the others, all under the session mutex, so a slot
	 * is never reused before its outcome is reported.  The ring has
	 * cfg.txWindow slots, taken with the connection.
	 *
	 * The frames themselves go through txRing, cfg.txWindowBytes
	 * octets taken with the session: stream offset o of the stream
	 * in use is at o % cfg.txWindowBytes.  A sender frames a bundle
	 * into it as QUIC's acknowledgements (dataAcked) make room, so
	 * a bundle may be larger than the ring; the I/O thread hands
	 * ngtcp2 what lies between txWritten and dataQueued, and ngtcp2
	 * retransmits from there.
	 *
	 * Every transfer in the window goes on one data stream,
	 * txSlot, one after another: a receiver reassembles one
	 * transfer at a time, and the order is what lets an XFER_ACK
	 * of one transfer settle every transfer before it.  A bundle
	 * for another priority stream waits until the window drains.
	 */
	QuicTxSlot    *tx;
	uint64_t       txHead;
	uint64_t       txFreed;
	uint64_t       txTail;
	int	       txSlot;	   /* dataStreams index in use. */
	unsigned char *txRing;
	uint64_t       txWritten;  /* octets of txSlot's stream in QUIC. */
	int	       txBroken;   /* a bundle could not be read. */
	ngtcp2_tstamp  txProgress; /* last answer, or window started. */
	uint64_t       nextTxId;   /* next outbound Transfer ID. */

	/*
	 * Octets framed for each of our data streams and how far QUIC
	 * has acknowledged them (a slot's frame is freed once dataAcked
	 * reaches its streamEnd).  peerAckedTxId is one past the last
	 * transfer the peer has settled with an XFER_ACK (or
	 * XFER_REFUSE), 0 for none.  All under the session mutex.
	 */
	uint64_t dataQueued[4];
	uint64_t dataAcked[4];
	uint64_t peerAckedTxId;

	/* The peer's data streams, being parsed. */
	QuicRxStream rxs[QUIC_RX_STREAMS];

	/*
	 * The transfer being received, from one of those streams.  Its
	 * octets are gathered into acqBuf, a window of cfg.acqWindow
	 * octets, and handed to the delivery thread, which hands them to
	 * the bundle agent, each time the window fills and at the
	 * transfer's END, so a bundle of any size is received in fixed
	 * memory.  Meanwhile the stream's octets wait in the backlog, of
	 * twice the window: the credit the peer has on a stream (see
	 * defaultTransportParams).  The window, the backlog and the
	 * reception contexts are taken with the session (sessTakeMemory),
	 * before the peer may send it a transfer.  One transfer is
	 * received at a time; one begun on another stream meanwhile is
	 * refused.
	 */
	unsigned char *acqBuf;
	int	       acqLen;	      /* octets in acqBuf. */
	int64_t	       xferStream;    /* the transfer's stream; -1: none. */
	uint64_t       xferId;
	uint64_t       xferBundleLen;
	uint64_t       xferLen;	      /* octets of it received. */
	void	      *rxCtx;	      /* reception context: the streams... */
	void	      *dgCtx;	      /* ...and the datagrams. */
	unsigned char *backlog;
	int	       backlogLen;
	int64_t	       backlogStream; /* whose octets wait there. */
	int	       acqBusy;	      /* the delivery thread has acqBuf. */
	int	       cancelDue;     /* a cancel waits for acqBuf. */
	QuicJob	       acqJob;	      /* acqBuf, for the delivery thread. */
	int64_t	       endStream;     /* END to acknowledge once */
	uint64_t       endTxId;	      /* ION has the bundle. */
	uint16_t       endSegId;
	uint8_t	       endFlags;
	uint64_t       endLen;

	/*
	 * The receiver's answers on the peer's data stream: an
	 * XFER_REFUSE as each is decided, and the latest cumulative
	 * XFER_ACK, a newer value superseding one not yet encoded.  They
	 * are appended to revBuf, which ngtcp2 sends from and so must
	 * hold them until QUIC has acknowledged them; it starts over,
	 * empty, once all of it has been.  I/O thread only.
	 */
	uint8_t	      ackFlags;
	uint16_t      ackSegId;
	uint64_t      ackTransferId;
	uint64_t      ackCumLen;  /* cumulative octets received. */
	int	      ackPending; /* a value awaits encoding. */
	unsigned char revBuf[QUIC_REV_BUFSZ];
	int	      revLen;	  /* octets in revBuf. */
	int	      revOff;	  /* octets of them handed to ngtcp2. */
	int64_t	      revStream;  /* the stream they go on. */
	uint64_t      dataTxOff;  /* octets we sent on the data stream. */
	uint64_t      dataAckOff; /* octets of those acked. */

	/* Unreliable (QUIC DATAGRAM) service. */
	DgNode	      *dgHead;	     /* outbound datagram queue (client). */
	DgNode	      *dgTail;
	int	       dgPending;    /* queued datagrams not yet sent. */
	uint64_t       dgRxId;	     /* current inbound transfer (receiver). */
	int	       dgRxActive;
	int	       dgRxTotal;
	int	       dgRxCount;    /* distinct segments received so far. */
	uint64_t       dgRxBundleLen;
	unsigned char *dgRxBuf;	     /* QUIC_DG_RX_MAX octets, */
	unsigned char *dgRxSeen;     /* QUIC_DG_SEEN octets. */
	QuicJob	       dgJob;	     /* dgRxBuf, for the delivery thread. */
	int	       dgBusy;	     /* the delivery thread has dgRxBuf. */
	int	       dgNoted;	     /* drops logged: 1 too big, 2 busy. */
	int	       dgEmptyNoted; /* an empty transfer was logged. */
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
	char		 nodeId[QUIC_MAX_NODEID_LEN];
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

	/*
	 * The delivery thread hands the sessions' acquisition windows to
	 * ION, so that the I/O thread never waits for ION: a queue of
	 * jobs QACQ_QUEUED, under the mutex.
	 */

	pthread_t      deliverThread;
	pthread_cond_t deliverCond;
	QuicJob	      *deliverHead;
	QuicJob	      *deliverTail;
	int	       deliverStop;
	int	       deliverStarted;

	QuicConn     *conns;
	QuicDial     *dials;	 /* Per node, under the mutex. */
	int	      releasing; /* Senders must give up; mutex. */
	unsigned int  randState; /* Backoff randomization (4.1). */
	QuicRxOps     rx;
	QuicXmitCb    done;
	void	     *cbUser;
	ngtcp2_tstamp lastRefusalNote; /* -L memos, at most one a second. */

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

/*
 * The most bundles txRetire reports at a time, with the session mutex
 * released in between, however many one XFER_ACK settles.
 */
#define QUIC_SETTLE_BATCH  64

/* The transmission window's slot for sequence number seq. */

static QuicTxSlot *txAt(const QuicConn *qc, uint64_t seq)
{
	return &qc->tx[seq % (uint64_t) qc->owner->cfg.txWindow];
}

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

/*
 * Mark a connection failed, to be closed and reaped.  Only the I/O
 * thread fails a connection, but senders and the connect thread read
 * the flag under the session mutex, waiting on the condition, so it is
 * set under the mutex too and they are woken.
 */

static void connFail(QuicConn *qc)
{
	pthread_mutex_lock(&qc->owner->mutex);
	qc->failed = 1;
	pthread_cond_broadcast(&qc->owner->cond);
	pthread_mutex_unlock(&qc->owner->mutex);
}

/* QUICCL session layer */

/* A node ID as the log names it: "unnamed" for none. */

static const char *nodeName(const char *nodeId)
{
	return nodeId[0] != '\0' ? nodeId : "unnamed";
}

/*
 * Append a signalling message to the conn's stream-0 send ring, where
 * it stays until the peer has it.  A message that does not fit is
 * dropped: a keepalive or MSG_REJECT the peer drew while it left the
 * ring full.  Returns -1 only for a SESS_INIT or SESS_TERM that does
 * not fit, which the reserve rules out.
 */

static int sigQueue(QuicConn *qc, const unsigned char *bytes, int len)
{
	QuicSession *s = qc->owner;
	int vital = bytes[0] == QMSG_SESS_INIT || bytes[0] == QMSG_SESS_TERM;
	uint64_t room;
	int	 i;
	char	 memo[QUIC_MAX_NODEID_LEN + 160];

	pthread_mutex_lock(&s->mutex);
	room = QUIC_SIG_TXBUF - (qc->sigTxLen - qc->sigAcked);
	if (!vital)
	{
		room = room > QUIC_SIG_RESERVE ? room - QUIC_SIG_RESERVE : 0;
	}

	if ((uint64_t) len <= room)
	{
		for (i = 0; i < len; i++)
		{
			qc->sigTx[(qc->sigTxLen + (uint64_t) i) % QUIC_SIG_TXBUF] =
					bytes[i];
		}

		qc->sigTxLen += (uint64_t) len;
		pthread_mutex_unlock(&s->mutex);
		return 0;
	}

	pthread_mutex_unlock(&s->mutex);
	if (qc->sigDropped++ == 0)
	{
		isprintf(memo, sizeof(memo),
				"[?] quic: node %s draws more signalling than"
				" stream 0 holds unacknowledged; dropping the"
				" excess.",
				nodeName(qc->peerNodeId));
		writeMemo(memo);
	}

	return vital ? -1 : 0;
}
/* Build and queue this entity's SESS_INIT on stream 0. */

static int sendSessInit(QuicConn *qc)
{
	QuicSession  *s = qc->owner;
	QuicSessInit  init;
	unsigned char out[64 + QUIC_MAX_NODEID_LEN];
	int	      n;

	memset(&init, 0, sizeof(init));

	/*
	 * Offer a keepalive interval comfortably below the QUIC idle
	 * timeout (cfg.idleSec) so the session stays live when idle.
	 */

	init.keepalive = (uint16_t) (s->cfg.idleSec > 1 ? s->cfg.idleSec / 2 : 1);
	/*
	 * A segment is streamed into the acquisition window however long
	 * it is, so the Segment MRU bounds nothing here: it is -S, or
	 * QUICCLA_BUFSZ, which keeps a bundle's acknowledgments coming.
	 * The Transfer MRU is what the session will accept (-M).
	 */
	init.segmentMru = s->cfg.segmentMru > 0 ? (uint64_t) s->cfg.segmentMru :
						  QUICCLA_BUFSZ;
	init.datagramMru = 0;
	init.transferMru = s->cfg.transferMru;
	init.nodeId = (const uint8_t *) s->cfg.nodeId; /* -N, or ipn:N.0. */
	init.nodeIdLen = (uint16_t) strlen(s->cfg.nodeId);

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
 * Read the node ID of the peer's SESS_INIT into qc->peerNodeId, left
 * empty when it names none, or one longer than QUIC_MAX_NODEID_LEN.
 * It is kept as the peer spelled it, in whatever scheme (RFC 9174 4.6,
 * which the draft follows), not reduced to an ipn node number:
 * tcpv4NodeIdMatches knows the one scheme whose spelling is not its
 * identity.  Returns -1 when the node ID is no URI at all, so that
 * neither a NUL, which would shorten it, nor a control character
 * reaches the log.
 */

static int readPeerNode(QuicConn *qc, const QuicSessInit *peer)
{
	qc->peerNodeId[0] = '\0';
	if (peer->nodeIdLen == 0)
	{
		return 0; /* The draft lets a peer name no node ID. */
	}

	if (!tcpv4NodeIdIsWellFormed(peer->nodeId, peer->nodeIdLen))
	{
		return -1;
	}

	if (peer->nodeIdLen < QUIC_MAX_NODEID_LEN)
	{
		memcpy(qc->peerNodeId, peer->nodeId, peer->nodeIdLen);
		qc->peerNodeId[peer->nodeIdLen] = '\0';
	}

	return 0;
}

/*
 * Check the node ID the peer names against the NODE-IDs of its
 * certificate (RFC 9174 4.4.4.3), as -E has it.  Returns NULL when
 * the session may go on, with nodeIdAuthenticated set if the
 * certificate vouched for the node ID; otherwise why it may not.
 */

static const char *authenticatePeer(QuicConn *qc, const char *claimed)
{
	QuicSession *s = qc->owner;
	int	     require = (s->cfg.eidPolicy == QUIC_POL_REQUIRE);

	/*
	 * Only a certificate that was itself verified can vouch for
	 * anything, so under -n the node ID is never authenticated; nor
	 * under -E none, which does not ask; and a peer that names no
	 * node ID claims nothing to authenticate.
	 */

	if (s->cfg.noVerify || s->cfg.eidPolicy == QUIC_POL_NONE ||
			claimed[0] == '\0')
	{
		return NULL;
	}

	switch (quicTlsMatchNodeId(qc->tls, claimed))
	{
	case QUIC_NODEID_SUCCESS:
		qc->nodeIdAuthenticated = 1;
		return NULL;

	case QUIC_NODEID_FAILURE:
		/*
		 * The certificate says who the peer is, and it is not
		 * the node it names: refused whatever the policy.
		 */

		return "but its certificate's NODE-IDs name other nodes";

	case QUIC_NODEID_ABSENT:
		return require ? "but its certificate carries no NODE-ID, which"
				 " -E require asks for" :
				 NULL;

	default: /* No verified certificate: a client that had none. */
		return require ? "but it presented no certificate, which -E"
				 " require asks for" :
				 NULL;
	}
}

static int sendSessTerm(QuicConn *qc, uint8_t reason, int reply);

/*
 * Take the memory a session receives in: its acquisition window and
 * its two reception contexts, fixed for its life.  Called as this node
 * sends its SESS_INIT, before the peer may send it a transfer, so that
 * a node short of memory turns the session down rather than failing it
 * part way through a transfer.  Returns 0, or -1 when the memory cannot
 * be had (freeConn releases what was).
 */

static int sessTakeMemory(QuicConn *qc)
{
	QuicSession *s = qc->owner;
	char	     memo[160];

	qc->txRing = MTAKE(s->cfg.txWindowBytes);
	qc->acqBuf = MTAKE(s->cfg.acqWindow);
	qc->backlog = MTAKE(2 * (size_t) s->cfg.acqWindow);
	qc->dgRxBuf = MTAKE(QUIC_DG_RX_MAX);
	qc->dgRxSeen = MTAKE(QUIC_DG_SEEN);
	qc->rxCtx = s->rx.open(s->rx.user);
	qc->dgCtx = s->rx.open(s->rx.user);
	qc->acqJob.ctx = qc->rxCtx;
	qc->acqJob.buf = qc->acqBuf;
	qc->dgJob.ctx = qc->dgCtx;
	qc->dgJob.buf = qc->dgRxBuf;
	if (qc->txRing != NULL && qc->acqBuf != NULL && qc->backlog != NULL &&
			qc->dgRxBuf != NULL && qc->dgRxSeen != NULL &&
			qc->rxCtx != NULL && qc->dgCtx != NULL)
	{
		return 0;
	}

	isprintf(memo, sizeof(memo),
			"[?] quic: no memory for a session's %d-byte"
			" transmission and %d-byte acquisition windows;"
			" turning the session down.",
			s->cfg.txWindowBytes, s->cfg.acqWindow);
	writeMemo(memo);
	return -1;
}

/*
 * Turn a session down with SESS_TERM, in place of or after this
 * node's SESS_INIT (draft 4.10): "Init failure" for a peer that is
 * not who it may be, "Resource exhaustion" or "Busy" for a node
 * that cannot take it.  It carries no bundle (recvStreamDataCb), a
 * dial it was counts as failed, and the connection is closed once the
 * peer has the SESS_TERM.  Returns sendSessTerm's result.
 */

static int refuseSession(QuicConn *qc, uint8_t reason)
{
	QuicSession *s = qc->owner;
	int	     result;

	pthread_mutex_lock(&s->mutex);
	qc->refused = 1;
	qc->sessState = QSS_ENDING;
	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
	result = sendSessTerm(qc, reason, 0);
	qc->closing = 1;
	qc->closeBy = quicNow() + 3 * ngtcp2_conn_get_pto(qc->conn);
	qc->sigRxLen = 0;
	return result;
}

/*
 * Log that the peer of a session this node opened is not the node the
 * egress plan dialled: name both, and the address, since the cause is
 * a plan that routes the node to an address some other node answers.
 */

static void noteWrongNode(const QuicConn *qc)
{
	char memo[2 * QUIC_MAX_NODEID_LEN + QUIC_MAX_HOST_LEN + 128];
	int  ipv6 = (strchr(qc->peerHost, ':') != NULL); /* Bracket it. */

	isprintf(memo, sizeof(memo),
			"[?] quic: %s%s%s:%d is node %s, not node %s, which the"
			" plan routes there; ending the session.",
			ipv6 ? "[" : "", qc->peerHost, ipv6 ? "]" : "",
			qc->peerPort, nodeName(qc->peerNodeId), qc->dialNodeId);
	writeMemo(memo);
}

/*
 * Log who the peer of a session that has come up is, and whether it
 * carries bundles to it.
 */

static void noteSession(const QuicConn *qc, const char *name)
{
	char	    memo[QUIC_MAX_NODEID_LEN + QUIC_MAX_HOST_LEN + 128];
	const char *security;

	if (!quicTlsPeerAuthenticated(qc->tls))
	{
		security = "peer not verified";
	}
	else if (qc->nodeIdAuthenticated)
	{
		security = "node ID authenticated";
	}
	else
	{
		security = "node ID not authenticated";
	}

	isprintf(memo, sizeof memo,
			"[i] quic: session with %s, node %s (%s, %s).", name,
			nodeName(qc->peerNodeId), security,
			qc->routeNodeId[0] ? "bidirectional" : "inbound only");
	writeMemo(memo);
}

static int handleSessInit(QuicConn *qc, const QuicSessInit *peer)
{
	QuicSession *s = qc->owner;
	char	     name[QUIC_MAX_HOST_LEN + 16];
	char	     memo[QUIC_MAX_NODEID_LEN + QUIC_MAX_HOST_LEN + 128];
	const char  *why;

	sessNegotiate(qc, peer);
	quicUdpAddrName((const struct sockaddr *) &qc->remote, qc->remoteLen,
			name, sizeof name);
	if (readPeerNode(qc, peer) < 0)
	{
		writeMemoNote("[?] quic: ending a session whose SESS_INIT holds"
			      " a malformed node ID;",
				name);
		return refuseSession(qc, QMSG_TERM_INIT_FAILURE);
	}

	why = authenticatePeer(qc, qc->peerNodeId);
	if (why != NULL)
	{
		isprintf(memo, sizeof memo,
				"[?] quic: %s names itself %s, %s; ending the"
				" session.",
				name, qc->peerNodeId, why);
		writeMemo(memo);
		return refuseSession(qc, QMSG_TERM_INIT_FAILURE);
	}

	/*
	 * A session this node opened is for the node its egress plan
	 * routes to that address.  A peer that is some other node, or
	 * names none, may have its session established (draft 4.4.3),
	 * but only as one to the node it names, which the plan cannot
	 * use: the plan's next bundle would find no session to its node
	 * and dial again, for another session of no more use, each kept
	 * up by keepalives.  So end it, with "Init failure", and let the
	 * dial count as failed, which backs off the next.  Two spellings
	 * of one ipn node ID name the same node; other node IDs, of any
	 * scheme, must be spelled alike.
	 */

	if (qc->clientRole && !tcpv4NodeIdMatches(qc->peerNodeId, qc->dialNodeId))
	{
		noteWrongNode(qc);
		return refuseSession(qc, QMSG_TERM_INIT_FAILURE);
	}

	/*
	 * The passive entity (the peer that accepted the connection)
	 * replies with its own SESS_INIT, once it has the memory to
	 * receive in.
	 */

	if (!qc->clientRole && !qc->sessInitSent)
	{
		if (sessTakeMemory(qc) < 0)
		{
			refuseSession(qc, QMSG_TERM_RESOURCES);
			return 0;
		}

		if (sendSessInit(qc) < 0)
		{
			return -1;
		}
	}

	/*
	 * The node this session carries bundles to.  One this node
	 * opened is for the node its plan dialled, as the peer has just
	 * confirmed.  One the peer opened is for the node the peer names
	 * only if its certificate vouched for that, or -E none trusts
	 * the claim: else any peer could name itself as some node and
	 * collect that node's traffic (RFC 9174 7.9).  It is then
	 * inbound only, and still delivers bundles to this node.
	 */

	pthread_mutex_lock(&s->mutex);
	if (qc->clientRole)
	{
		istrcpy(qc->routeNodeId, qc->dialNodeId, sizeof(qc->routeNodeId));
	}
	else if (qc->nodeIdAuthenticated || s->cfg.eidPolicy == QUIC_POL_NONE)
	{
		istrcpy(qc->routeNodeId, qc->peerNodeId, sizeof(qc->routeNodeId));
	}

	qc->sessState = QSS_ESTABLISHED;
	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
	qc->lastXfer = quicNow();
	qc->established = 1;
	noteSession(qc, name);
	return 0;
}

static int sendKeepalive(QuicConn *qc)
{
	unsigned char out[1];
	int	      n = quicMsgEncodeKeepalive(out, sizeof(out));

	qc->stats.keepalivesSent++;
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

static unsigned char *revRoom(QuicConn *qc, int64_t stream, int len);

/*
 * Reject a message of the type given that came on stream.  Draft 4.11
 * sends the MSG_REJECT back on that stream: on stream 0, or on the
 * peer's data stream when there is room in the buffer for what goes
 * back on it.  A stream of this node's own carries its transfers, and
 * the rejection could not be put between their octets, so it goes on
 * stream 0, as it does when there is no room.
 *
 * A fatal rejection is the last thing the peer is sent: nothing it
 * sends is read any more, and the connection is closed once the peer
 * has the MSG_REJECT (closeWhenDone).  The first rejection on a session
 * and every fatal one are logged, so that a peer cannot fill the log.
 */

static void rejectMsg(QuicConn *qc, int64_t stream, uint8_t type,
		uint8_t reason, int fatal)
{
	QuicSession   *s = qc->owner;
	QuicMsgReject  rej;
	unsigned char  out[8];
	unsigned char *at = NULL;
	int	       own = (stream & 1) == (qc->clientRole ? 0 : 1);
	int	       n;

	rej.rejectedType = type;
	rej.reason = reason;
	n = quicMsgEncodeMsgReject(out, sizeof(out), &rej);
	if (stream != QUICCL_SIG_STREAM && !own)
	{
		at = revRoom(qc, stream, n);
	}

	if (at != NULL)
	{
		memcpy(at, out, n);
		qc->revLen += n;
	}
	else
	{
		oK(sigQueue(qc, out, n));
	}

	if (qc->rejects++ == 0 || fatal)
	{
		char memo[QUIC_MAX_NODEID_LEN + 160];

		isprintf(memo, sizeof(memo),
				"[?] quic: node %s sent a %s on stream %lld;"
				" rejecting it as %s%s",
				nodeName(qc->peerNodeId), quicMsgTypeName(type),
				(long long) stream,
				quicMsgRejectReasonName(reason),
				fatal ? " and closing the connection." : ".");
		writeMemo(memo);
	}

	if (fatal)
	{
		qc->closing = 1;
		qc->closeBy = quicNow() + 3 * ngtcp2_conn_get_pto(qc->conn);
		pthread_mutex_lock(&s->mutex);
		qc->sessState = QSS_ENDING; /* No more bundles. */
		pthread_cond_broadcast(&s->cond);
		pthread_mutex_unlock(&s->mutex);
	}
}

/*
 * Refuse a session accepted past -L: draft 4.10's SESS_TERM "Busy",
 * sent before our SESS_INIT, as the passive entity declines a session,
 * tells the peer to come back later, where a bare close would read as a
 * network fault.  The connection is closed once the peer has it.
 */

static void refuseBusy(QuicConn *qc)
{
	char memo[QUIC_MAX_HOST_LEN + 96];
	char host[QUIC_MAX_HOST_LEN];

	if (getnameinfo((struct sockaddr *) &qc->remote, qc->remoteLen, host,
			    sizeof(host), NULL, 0, NI_NUMERICHOST) != 0)
	{
		istrcpy(host, "?", sizeof(host));
	}

	isprintf(memo, sizeof(memo),
			"[?] quic: refusing a session from %s, too many "
			"sessions open (-L %d).",
			host, qc->owner->cfg.maxSessions);
	writeMemo(memo);
	refuseSession(qc, QMSG_TERM_BUSY);
}

/*
 * The peer rejected a message of ours.  It is never answered with
 * another rejection (draft 6.8).  Without SESS_INIT, XFER_SEGMENT or
 * XFER_ACK the two ends no longer agree about the session, and no
 * message will bring them back into step, so a rejection of one of
 * those ends the session; any other is logged, and the session goes
 * on.
 */

static void handleMsgReject(QuicConn *qc, const QuicMsgReject *rej)
{
	QuicSession *s = qc->owner;
	char	     memo[QUIC_MAX_NODEID_LEN + 160];
	int	     vital = rej->rejectedType == QMSG_SESS_INIT ||
			rej->rejectedType == QMSG_XFER_SEGMENT ||
			rej->rejectedType == QMSG_XFER_ACK;

	qc->stats.rejectsReceived++;
	isprintf(memo, sizeof(memo), "[?] quic: node %s rejected our %s (%s)%s",
			nodeName(qc->peerNodeId),
			quicMsgTypeName(rej->rejectedType),
			quicMsgRejectReasonName(rej->reason),
			vital ? "; ending the session." : ".");
	writeMemo(memo);
	if (vital && qc->sessState == QSS_ESTABLISHED && !qc->termSent)
	{
		pthread_mutex_lock(&s->mutex);
		qc->sessState = QSS_ENDING;
		pthread_cond_broadcast(&s->cond);
		pthread_mutex_unlock(&s->mutex);
		oK(sendSessTerm(qc, QMSG_TERM_UNKNOWN, 0));
	}
}

/*
 * Send a KEEPALIVE on stream 0 once the negotiated keepalive interval
 * elapses with no stream-data transmission (i.e. the session is idle).
 * Called once per I/O loop iteration.
 */

static void sessionTick(QuicConn *qc)
{
	QuicSession  *s = qc->owner;
	ngtcp2_tstamp now = quicNow();
	int	      busy;

	/*
	 * -I: a session that has carried no transfer either way for that
	 * long is ended with SESS_TERM "Idle timeout"; its keepalives
	 * alone would hold it up for as long as both nodes run.
	 */

	pthread_mutex_lock(&s->mutex);
	busy = qc->txHead < qc->txTail;
	pthread_mutex_unlock(&s->mutex);
	if (busy || qc->xferStream >= 0)
	{
		qc->lastXfer = now;
	}

	if (s->cfg.sessIdleSec > 0 && qc->sessState == QSS_ESTABLISHED &&
			!qc->termSent &&
			now - qc->lastXfer >= (ngtcp2_tstamp) s->cfg.sessIdleSec *
							NGTCP2_SECONDS)
	{
		writeMemo("[i] quic: ending an idle session.");
		pthread_mutex_lock(&s->mutex);
		qc->sessState = QSS_ENDING; /* No more bundles. */
		pthread_cond_broadcast(&s->cond);
		pthread_mutex_unlock(&s->mutex);
		oK(sendSessTerm(qc, QMSG_TERM_IDLE_TIMEOUT, 0));
	}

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

			if (n > 0 && qc->busy && qc->sessState == QSS_CONNECTING)
			{
				refuseBusy(qc);
				return 0;
			}

			if (n > 0 && qc->sessState != QSS_CONNECTING)
			{
				/* A session is initialised once. */

				rejectMsg(qc, QUICCL_SIG_STREAM, QMSG_SESS_INIT,
						QMSG_REJECT_UNEXPECTED, 0);
			}
			else if (n < 0 || handleSessInit(qc, &init) < 0)
			{
				return -1;
			}
			else if (qc->closing)
			{
				return 0; /* Turned down: nothing more is read. */
			}
		}
		else if (type == QMSG_KEEPALIVE)
		{
			n = 1;
			qc->stats.keepalivesReceived++;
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

			/*
			 * Both SESS_TERMs are out: close the connection
			 * once the peer has ours, rather than leave it to
			 * the QUIC idle timeout.
			 */

			qc->closing = 1;
			qc->closeBy = quicNow() +
					3 * ngtcp2_conn_get_pto(qc->conn);
			qc->sigRxLen = 0;
			return 0;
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

			handleMsgReject(qc, &rej);
		}
		else if (type == QMSG_XFER_ACK || type == QMSG_XFER_REFUSE)
		{
			/*
			 * Transfer messages belong on the data streams.
			 * These have a length of their own, so the
			 * session can go on past them.
			 */

			QuicXferAck    ack;
			QuicXferRefuse ref;

			n = type == QMSG_XFER_ACK ?
					quicMsgDecodeXferAck(p, avail, &ack) :
					quicMsgDecodeXferRefuse(p, avail, &ref);
			if (n == 0)
			{
				break;
			}

			if (n < 0)
			{
				return -1;
			}

			rejectMsg(qc, QUICCL_SIG_STREAM, (uint8_t) type,
					QMSG_REJECT_UNEXPECTED, 0);
		}
		else
		{
			/*
			 * An XFER_SEGMENT, whose data would have to be
			 * held to be passed over, or a message of a type
			 * unknown, whose length is unknown too: nothing
			 * after it can be read (draft 6.5).
			 */

			rejectMsg(qc, QUICCL_SIG_STREAM, (uint8_t) type,
					type == QMSG_XFER_SEGMENT ?
							QMSG_REJECT_UNEXPECTED :
							QMSG_REJECT_UNKNOWN,
					1);
			qc->sigRxLen = 0;
			return 0;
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
	size_t n;

	while (datalen > 0 && !qc->closing)
	{
		n = (size_t) (QUIC_SIG_RXBUF - qc->sigRxLen);
		if (n == 0)
		{
			writeMemo("[?] quic: a signalling message longer than "
				  "quiccla reads; closing the connection.");
			return -1;
		}

		if (n > datalen)
		{
			n = datalen;
		}

		memcpy(qc->sigRx + qc->sigRxLen, data, n);
		qc->sigRxLen += (int) n;
		data += n;
		datalen -= n;
		if (sessParseSig(qc) < 0)
		{
			return -1;
		}
	}

	return 0;
}
static int refuseXfer(QuicConn *qc, int64_t stream, uint8_t reason,
		uint64_t txid);

/*
 * The parse state of the peer's data stream id, taken on its first
 * octets.  Returns NULL when the peer has more streams than it may.
 */

static QuicRxStream *rxStreamFor(QuicConn *qc, int64_t id)
{
	QuicRxStream *unused = NULL;
	int	      i;

	for (i = 0; i < QUIC_RX_STREAMS; i++)
	{
		if (qc->rxs[i].id == id)
		{
			return &qc->rxs[i];
		}

		if (unused == NULL && qc->rxs[i].id < 0)
		{
			unused = &qc->rxs[i];
		}
	}

	if (unused != NULL)
	{
		memset(unused, 0, sizeof(*unused));
		unused->id = id;
		unused->mode = QRX_IDLE;
	}

	return unused;
}

/*
 * Hand a buffer to the delivery thread, and the acquisition window
 * (rxSubmit): its first len
 * octets for ION, with end the end of the bundle, and with cancel,
 * first, the end of a transfer cut short.  The window is the delivery
 * thread's until rxCollect takes it back.
 */

static void jobSubmit(QuicConn *qc, QuicJob *job, int len, int end, int cancel)
{
	QuicSession *s = qc->owner;

	pthread_mutex_lock(&s->mutex);
	job->len = len;
	job->end = end;
	job->cancel = cancel;
	job->state = QACQ_QUEUED;
	job->next = NULL;
	if (s->deliverTail != NULL)
	{
		s->deliverTail->next = job;
	}
	else
	{
		s->deliverHead = job;
	}

	s->deliverTail = job;
	pthread_cond_broadcast(&s->deliverCond);
	pthread_mutex_unlock(&s->mutex);
}

/* Take a job back once the delivery thread is done with it. */

static int jobTakeBack(QuicConn *qc, QuicJob *job)
{
	int done;

	pthread_mutex_lock(&qc->owner->mutex);
	done = job->state == QACQ_DONE;
	if (done)
	{
		job->state = QACQ_IDLE;
	}

	pthread_mutex_unlock(&qc->owner->mutex);
	return done;
}

static void rxSubmit(QuicConn *qc, int len, int end, int cancel)
{
	jobSubmit(qc, &qc->acqJob, len, end, cancel);
	qc->acqBusy = 1;
	qc->acqLen = 0;
}
/*
 * Take up to len octets of the transfer into the window, and hand the
 * window over once it is full.  Returns the octets taken.
 */

static size_t rxTake(QuicConn *qc, const uint8_t *data, size_t len)
{
	int    window = qc->owner->cfg.acqWindow;
	size_t n = (size_t) (window - qc->acqLen);

	if (n > len)
	{
		n = len;
	}

	memcpy(qc->acqBuf + qc->acqLen, data, n);
	qc->acqLen += (int) n;
	qc->xferLen += n;
	if (qc->acqLen == window)
	{
		rxSubmit(qc, qc->acqLen, 0, 0);
	}

	return n;
}

/*
 * Abandon the transfer being received, cut short: the bundle agent
 * lets go of what it took of it, once the window is back if it is
 * being delivered.
 */

static void rxAbandon(QuicConn *qc)
{
	if (qc->xferStream >= 0)
	{
		qc->xferStream = -1;
		qc->acqLen = 0;
		if (qc->acqBusy)
		{
			qc->cancelDue = 1;
		}
		else
		{
			rxSubmit(qc, 0, 0, 1);
		}
	}
}

/*
 * Refuse the transfer that starts on stream rs, and pass over its data.
 * Returns 0, or -1 when the refusal cannot be queued.
 */

static int rxRefuse(QuicConn *qc, QuicRxStream *rs, uint8_t reason,
		const char *why)
{
	char memo[160];

	if (why != NULL)
	{
		isprintf(memo, sizeof(memo), "[?] quic: %s; refusing it.", why);
		writeMemo(memo);
	}

	rs->mode = QRX_DISCARDING;
	return refuseXfer(qc, rs->id, reason, rs->xferId);
}

/*
 * Act on the header of an XFER_SEGMENT that came on stream rs; its data
 * follows.  A transfer starts receiving at its START unless it is to be
 * refused:
 *
 * - one that declares no data is no bundle, and handed to BP it would
 *   fail bpContinueAcq's assertion, which by default aborts the daemon:
 *   any host that can reach the induct could end every session on the
 *   node.  It is refused as "Not Acceptable";
 * - one longer than the Transfer MRU this node advertised (draft 4.4)
 *   is refused as "No Resources", before any of it is acquired;
 * - one begun while another stream's transfer is being received, or
 *   waits for the window, which a peer that keeps its transfers on one
 *   stream at a time never does, is refused as "No Resources": a
 *   session has one acquisition window.
 *
 * Returns 0, -1 for a segment that no transfer can have, which ends the
 * session, or -2 when the stream is not to be read any more.
 */

static int rxSegmentStart(QuicConn *qc, QuicRxStream *rs,
		const QuicXferSegment *seg)
{
	QuicSession *s = qc->owner;
	int	     rc = 0;
	char	     why[96];

	if (seg->flags & QMSG_FLAG_START)
	{
		if (rs->mode == QRX_RECEIVING)
		{
			rxAbandon(qc); /* Cut short by the next one. */
		}

		rs->xferId = seg->transferId;
		if (qc->acqBuf == NULL)
		{
			/* Before this node's SESS_INIT: no session yet. */

			rejectMsg(qc, rs->id, QMSG_XFER_SEGMENT,
					QMSG_REJECT_UNEXPECTED, 1);
			return -2;
		}

		if (seg->bundleLength == 0)
		{
			rc = rxRefuse(qc, rs, QMSG_REFUSE_NOT_ACCEPTABLE,
					"got an empty transfer");
		}
		else if (seg->bundleLength > s->cfg.transferMru)
		{
			isprintf(why, sizeof(why),
					"got a transfer of %llu octets, past the "
					"Transfer MRU",
					(unsigned long long) seg->bundleLength);
			rc = rxRefuse(qc, rs, QMSG_REFUSE_NO_RESOURCES, why);
		}
		else if (qc->xferStream >= 0 ||
				(qc->backlogLen > 0 &&
						qc->backlogStream != rs->id))
		{
			rc = rxRefuse(qc, rs, QMSG_REFUSE_NO_RESOURCES,
					"got a transfer while receiving one on "
					"another stream");
		}
		else
		{
			rs->mode = QRX_RECEIVING;
			qc->xferStream = rs->id;
			qc->xferId = seg->transferId;
			qc->xferBundleLen = seg->bundleLength;
			qc->xferLen = 0;
		}

		if (rc < 0)
		{
			return -1;
		}
	}
	else if (rs->mode == QRX_IDLE || seg->transferId != rs->xferId)
	{
		return -1; /* No START, or another transfer before its END. */
	}

	/*
	 * A transfer whose segments sum beyond the bundle length its START
	 * declared is no bundle either.
	 */

	if (rs->mode == QRX_RECEIVING &&
			seg->segmentLength > qc->xferBundleLen - qc->xferLen)
	{
		return -1;
	}

	rs->segLeft = seg->segmentLength;
	rs->segFlags = seg->flags;
	rs->segId = seg->segmentId;
	return 0;
}

/*
 * All of a segment's data is in: queue a cumulative acknowledgment of
 * it or, at the END segment, hand the rest of the bundle to the
 * delivery thread; the END is acknowledged once ION has the bundle.
 * While the window is being delivered this waits (donePending), so
 * that nothing of a later transfer is acknowledged before it.  Returns
 * 0, or -1 to end the session.
 */

static int rxSegmentDone(QuicConn *qc, QuicRxStream *rs)
{
	if (rs->mode != QRX_RECEIVING)
	{
		if (rs->segFlags & QMSG_FLAG_END)
		{
			rs->mode = QRX_IDLE;
		}

		return 0;
	}

	rs->donePending = qc->acqBusy;
	if (rs->donePending)
	{
		return 0;
	}

	if (rs->segFlags & QMSG_FLAG_END)
	{
		if (qc->xferLen != qc->xferBundleLen)
		{
			return -1;
		}

		qc->endStream = rs->id;
		qc->endTxId = rs->xferId;
		qc->endSegId = rs->segId;
		qc->endFlags = rs->segFlags;
		qc->endLen = qc->xferLen;
		rxSubmit(qc, qc->acqLen, 1, 0);
		qc->xferStream = -1;
		rs->mode = QRX_IDLE;
		return 0;
	}

	qc->ackStreamId = rs->id;
	qc->ackTransferId = rs->xferId;
	qc->ackSegId = rs->segId;
	qc->ackFlags = rs->segFlags;
	qc->ackCumLen = qc->xferLen;
	qc->ackPending = 1;
	return 0;
}

/*
 * The peer's data stream id has ended, its octets all read, or been
 * reset: a transfer of its that had not reached its END never will.
 */

static void rxStreamEnded(QuicConn *qc, int64_t id)
{
	int i;

	for (i = 0; i < QUIC_RX_STREAMS; i++)
	{
		if (qc->rxs[i].id == id)
		{
			if (qc->rxs[i].mode == QRX_RECEIVING)
			{
				rxAbandon(qc);
			}

			qc->rxs[i].id = -1;
		}
	}

	if (qc->backlogStream == id)
	{
		qc->backlogLen = 0;
		qc->backlogStream = -1;
	}
}

/*
 * Record that the peer has settled every transfer below through, and
 * refused the transfer refusedTxid if refused is set.  The window's
 * transfers travel one after another on one stream, so a peer that
 * acknowledges or refuses transfer k has had every transfer before k
 * in full.  What lies beyond the transfers queued is ignored: no
 * honest peer settles those, and a bundle queued later must not find
 * itself settled already.
 */

static void txSettle(QuicConn *qc, uint64_t through, int refused,
		uint64_t refusedTxid)
{
	uint64_t limit;
	uint64_t seq;

	pthread_mutex_lock(&qc->owner->mutex);
	if (qc->txTail > qc->txHead)
	{
		limit = txAt(qc, qc->txTail - 1)->txid + 1;
		if (through > limit)
		{
			through = limit;
		}

		if (through > qc->peerAckedTxId)
		{
			qc->peerAckedTxId = through;
		}

		/*
		 * The peer answers each segment, so a bundle larger
		 * than a round trip carries is no sign of a dead peer.
		 */

		qc->txProgress = quicNow();

		for (seq = qc->txHead; refused && seq < qc->txTail; seq++)
		{
			if (txAt(qc, seq)->txid == refusedTxid)
			{
				txAt(qc, seq)->refused = 1;
			}
		}
	}

	pthread_mutex_unlock(&qc->owner->mutex);
}

/* Log the peer's refusal of one of the bundles this node sent. */

static void noteRefusal(QuicConn *qc, const QuicXferRefuse *ref)
{
	char memo[QUIC_MAX_NODEID_LEN + 160];

	qc->stats.refusalsReceived++;
	isprintf(memo, sizeof(memo),
			"[i] quic: node %s refused transfer %llu (%s); the"
			" bundle %s.",
			nodeName(qc->peerNodeId),
			(unsigned long long) ref->transferId,
			quicMsgRefuseReasonName(ref->reason),
			ref->reason == QMSG_REFUSE_COMPLETED ?
					"is there already, so it counts as sent" :
					"goes back to BP to be offered again");
	writeMemo(memo);
}

/*
 * Parse one message other than an XFER_SEGMENT at p, avail octets read
 * from a data stream: settle the transfers of the transmission window
 * that an XFER_ACK or XFER_REFUSE reports on, and heed a MSG_REJECT.
 * Signalling or a message of an unknown type is rejected, and as the
 * stream's transfers can no longer be told apart from it, nothing more
 * is read.  Returns the octets the message took, 0 when more are
 * needed, -1 for a malformed message, which ends the session, or -2
 * when nothing more is to be read.
 */

static int parseAnswer(QuicConn *qc, const uint8_t *p, int avail, int64_t stream)
{
	int	       type = quicMsgType(p, avail);
	int	       hdr;
	QuicXferAck    ack;
	QuicXferRefuse ref;
	QuicMsgReject  rej;
	uint64_t       through;

	switch (type)
	{
	case QMSG_XFER_ACK:
		hdr = quicMsgDecodeXferAck(p, avail, &ack);
		if (hdr > 0)
		{
			/*
			 * The peer has a bundle whole once it acknowledges
			 * the END segment, and every earlier one as soon as
			 * it acknowledges any segment of a later one.
			 */

			through = ack.transferId;
			if (ack.flags & QMSG_FLAG_END)
			{
				through++;
			}

			txSettle(qc, through, 0, 0);
		}

		return hdr;

	case QMSG_XFER_REFUSE:
		hdr = quicMsgDecodeXferRefuse(p, avail, &ref);
		if (hdr > 0)
		{
			noteRefusal(qc, &ref);

			/*
			 * "Completed" says the peer has the bundle already
			 * (draft Table 5), so it counts as sent, as one
			 * acknowledged does; offered again, it would only
			 * be refused again for as long as it lived.  Any
			 * other refusal hands the bundle back to BP.
			 */

			txSettle(qc, ref.transferId + 1,
					ref.reason != QMSG_REFUSE_COMPLETED,
					ref.transferId);
		}

		return hdr;

	case QMSG_MSG_REJECT:
		/* Sent back on the stream of what it rejects. */

		hdr = quicMsgDecodeMsgReject(p, avail, &rej);
		if (hdr > 0)
		{
			handleMsgReject(qc, &rej);
		}

		return hdr;

	case -1:
		return 0;

	default:
		rejectMsg(qc, stream, (uint8_t) type,
				type >= QMSG_SESS_INIT && type <= QMSG_MSG_REJECT ?
						QMSG_REJECT_UNEXPECTED :
						QMSG_REJECT_UNKNOWN,
				1);
		return -2;
	}
}

/*
 * Read the peer's answers on one of this node's data streams, apart
 * from its transfers on its own streams: QUIC delivers each stream in
 * order but the streams in any order, so in one buffer an XFER_ACK could
 * land in the middle of one of the peer's XFER_SEGMENTs.  A transfer of
 * the peer's on this node's stream is rejected as "Unexpected".
 */

static int recvResponses(QuicConn *qc, int64_t stream, const uint8_t *data,
		size_t datalen)
{
	int off;
	int n;

	while (datalen > 0 && !qc->closing)
	{
		n = QUIC_RESP_BUFSZ - qc->respLen;
		if ((size_t) n > datalen)
		{
			n = (int) datalen;
		}

		if (n == 0)
		{
			return -1; /* Cannot happen: every answer fits. */
		}

		memcpy(qc->respBuf + qc->respLen, data, (size_t) n);
		qc->respLen += n;
		data += n;
		datalen -= (size_t) n;
		for (off = 0; off < qc->respLen; off += n)
		{
			n = parseAnswer(qc, qc->respBuf + off,
					qc->respLen - off, stream);
			if (n == 0)
			{
				break; /* Need more octets. */
			}

			if (n < 0)
			{
				qc->respLen = 0;
				return n == -1 ? -1 : 0;
			}
		}

		memmove(qc->respBuf, qc->respBuf + off,
				(size_t) (qc->respLen - off));
		qc->respLen -= off;
	}

	return 0;
}

/*
 * Parse the message whose header is being read on the peer's data
 * stream rs.  Returns as parseAnswer does.
 */

static int rxStreamMsg(QuicConn *qc, QuicRxStream *rs)
{
	QuicXferSegment seg;
	int		hdr;
	int		rc;

	if (quicMsgType(rs->hdr, rs->hdrLen) != QMSG_XFER_SEGMENT)
	{
		return parseAnswer(qc, rs->hdr, rs->hdrLen, rs->id);
	}

	hdr = quicMsgDecodeXferSegmentHdr(rs->hdr, rs->hdrLen, &seg);
	if (hdr <= 0)
	{
		return hdr;
	}

	rc = rxSegmentStart(qc, rs, &seg);
	if (rc == 0 && rs->segLeft == 0)
	{
		rc = rxSegmentDone(qc, rs);
	}

	return rc < 0 ? rc : hdr;
}

/*
 * Parse the octets that came on the peer's data stream rs: message
 * headers through the stream's header buffer, and the data of each
 * XFER_SEGMENT straight into the session's acquisition window.  While
 * the delivery thread has the window, the transfer being received
 * waits: parsing stops at its next octet that needs the window.
 * Returns the octets parsed, or -1 to end the session.
 */

static long rxParse(QuicConn *qc, QuicRxStream *rs, const uint8_t *data,
		size_t len)
{
	size_t take;
	size_t done = 0;
	int    old;
	int    used;

	while ((len > done || rs->donePending) && !qc->closing)
	{
		if (rs->mode == QRX_RECEIVING && qc->acqBusy)
		{
			break; /* Waits for the window. */
		}

		if (rs->donePending)
		{
			if (rxSegmentDone(qc, rs) < 0)
			{
				return -1;
			}

			continue;
		}

		if (rs->segLeft > 0)
		{
			take = len - done;
			if (take > rs->segLeft)
			{
				take = (size_t) rs->segLeft;
			}

			if (rs->mode == QRX_RECEIVING)
			{
				take = rxTake(qc, data + done, take);
			}

			rs->segLeft -= take;
			done += take;
			if (rs->segLeft == 0 && rxSegmentDone(qc, rs) < 0)
			{
				return -1;
			}

			continue;
		}

		old = rs->hdrLen;
		take = (size_t) (QUIC_HDR_BUFSZ - old);
		if (take > len - done)
		{
			take = len - done;
		}

		memcpy(rs->hdr + old, data + done, take);
		rs->hdrLen += (int) take;
		used = rxStreamMsg(qc, rs);
		if (used == -1)
		{
			return -1;
		}

		if (used == -2)
		{
			return (long) len; /* Nothing more is read. */
		}

		if (used == 0)
		{
			if (rs->hdrLen == QUIC_HDR_BUFSZ)
			{
				/* A header this long has items we cannot hold. */

				rejectMsg(qc, rs->id, rs->hdr[0],
						QMSG_REJECT_UNSUPPORTED, 1);
				return (long) len;
			}

			done += take;
			continue;
		}

		/* The message ends within what was just copied. */

		done += (size_t) (used - old);
		rs->hdrLen = 0;
	}

	return (long) done;
}

/*
 * Give the peer back flow-control credit for n octets of stream id
 * that were parsed.
 */

static void rxCredit(QuicConn *qc, int64_t id, size_t n)
{
	if (n > 0)
	{
		ngtcp2_conn_extend_max_offset(qc->conn, n);
		ngtcp2_conn_extend_max_stream_offset(qc->conn, id, n);
	}
}

/*
 * Go on with what waited for the window, once it is back: a segment's
 * end, the octets kept in the backlog, and the stream's FIN behind
 * them.  Returns 0, or -1 to end the session.
 */

static int rxResume(QuicConn *qc)
{
	int64_t id = qc->backlogLen > 0 ? qc->backlogStream : qc->xferStream;
	QuicRxStream *rs;
	long	      n;
	int	      i;

	if (id < 0 || qc->acqBusy)
	{
		return 0;
	}

	for (rs = NULL, i = 0; i < QUIC_RX_STREAMS; i++)
	{
		if (qc->rxs[i].id == id)
		{
			rs = &qc->rxs[i];
		}
	}

	if (rs == NULL)
	{
		return 0;
	}

	n = rxParse(qc, rs, qc->backlog, (size_t) qc->backlogLen);
	if (n < 0)
	{
		return -1;
	}

	if (n > 0)
	{
		qc->backlogLen -= (int) n;
		memmove(qc->backlog, qc->backlog + n, (size_t) qc->backlogLen);
		rxCredit(qc, id, (size_t) n);
	}

	if (rs->finPending && qc->backlogLen == 0 && !rs->donePending &&
			!(rs->mode == QRX_RECEIVING && qc->acqBusy))
	{
		rxStreamEnded(qc, id);
	}

	return 0;
}

/*
 * Take the window back from the delivery thread once it is done with
 * it, acknowledge the bundle it ended, and go on with what waited.
 * Returns 0, or -1 when ION could not take the bundle, which ends the
 * session.  Runs on the I/O thread.
 */

static int rxCollect(QuicConn *qc)
{
	if (qc->dgBusy && jobTakeBack(qc, &qc->dgJob))
	{
		qc->dgBusy = 0;
		if (qc->dgJob.rc < 0)
		{
			writeMemo("[?] quic: ION could not take a bundle "
				  "received; ending the session.");
			return -1;
		}

		qc->stats.received++;
		qc->stats.octetsReceived += (unsigned long long) qc->dgJob.len;
	}

	if (!qc->acqBusy || !jobTakeBack(qc, &qc->acqJob))
	{
		return 0;
	}

	qc->acqBusy = 0;
	if (qc->acqJob.rc < 0)
	{
		writeMemo("[?] quic: ION could not take a bundle received; "
			  "ending the session.");
		return -1;
	}

	if (qc->acqJob.end)
	{
		qc->stats.received++;
		qc->stats.octetsReceived += (unsigned long long) qc->endLen;
		qc->ackStreamId = qc->endStream;
		qc->ackTransferId = qc->endTxId;
		qc->ackSegId = qc->endSegId;
		qc->ackFlags = qc->endFlags;
		qc->ackCumLen = qc->endLen;
		qc->ackPending = 1;
	}

	if (qc->cancelDue)
	{
		qc->cancelDue = 0;
		rxSubmit(qc, 0, 0, 1);
		return 0;
	}

	return rxResume(qc);
}
/*
 * Read the octets that came on one of the peer's data streams.  What
 * cannot be parsed while the window is being delivered is kept in the
 * backlog, and its credit is given back only once it is parsed, so the
 * peer never has more octets outstanding than the backlog holds: ION's
 * congestion reaches it as QUIC back-pressure on this stream alone.
 * *parsed receives the octets parsed now.  Returns 0, or -1 to end the
 * session.
 */

static int recvTransfers(QuicConn *qc, int64_t stream, const uint8_t *data,
		size_t len, size_t *parsed)
{
	QuicRxStream *rs = rxStreamFor(qc, stream);
	long	      n = 0;
	size_t	      rest;

	*parsed = 0;
	if (rs == NULL)
	{
		return -1; /* More streams than the peer may open. */
	}

	if (qc->backlogLen == 0 || qc->backlogStream != stream)
	{
		n = rxParse(qc, rs, data, len);
		if (n < 0)
		{
			return -1;
		}

		*parsed = (size_t) n;
	}

	rest = len - (size_t) n;
	if (rest == 0 || qc->closing)
	{
		return 0;
	}

	/*
	 * Only the stream receiving a transfer waits, and only it has a
	 * backlog, and QUIC flow control keeps that within the backlog.
	 */

	if ((qc->backlogLen > 0 && qc->backlogStream != stream) ||
			rest > (size_t) (2 * qc->owner->cfg.acqWindow -
					       qc->backlogLen))
	{
		return -1;
	}

	memcpy(qc->backlog + qc->backlogLen, data + n, rest);
	qc->backlogLen += (int) rest;
	qc->backlogStream = stream;
	return 0;
}

static int recvStreamDataCb(ngtcp2_conn *conn, uint32_t flags,
		int64_t stream_id, uint64_t offset, const uint8_t *data,
		size_t datalen, void *user_data, void *stream_user_data)
{
	QuicConn     *qc = user_data;
	QuicRxStream *rs;
	size_t	      parsed = datalen;

	(void) conn;
	(void) offset;
	(void) stream_user_data;

	if (qc->closing)
	{
		; /* Nothing more is read. */
	}
	else if (datalen > 0 && stream_id == QUICCL_SIG_STREAM)
	{
		/* Stream 0 carries QUICCL signalling. */

		if (sessRecvSig(qc, data, datalen) < 0)
		{
			return NGTCP2_ERR_CALLBACK_FAILURE;
		}
	}
	else if (datalen > 0 && (stream_id & 1) == (qc->clientRole ? 0 : 1))
	{
		/* One of our own data streams: the peer's answers. */

		if (recvResponses(qc, stream_id, data, datalen) < 0)
		{
			return NGTCP2_ERR_CALLBACK_FAILURE;
		}
	}
	else if (stream_id != QUICCL_SIG_STREAM &&
			(stream_id & 1) != (qc->clientRole ? 0 : 1))
	{
		/*
		 * Bundles come only over a session whose SESS_INITs have
		 * settled who the peer is: a peer that opened it waits
		 * for this node's SESS_INIT before sending any, and one
		 * refused at SESS_INIT carries none.
		 */

		if (qc->refused ||
				(!qc->clientRole &&
						qc->sessState == QSS_CONNECTING))
		{
			return NGTCP2_ERR_CALLBACK_FAILURE;
		}

		/* One of the peer's data streams carries its transfers. */

		if (datalen > 0 &&
				recvTransfers(qc, stream_id, data, datalen,
						&parsed) < 0)
		{
			return NGTCP2_ERR_CALLBACK_FAILURE;
		}

		/*
		 * The FIN ends the stream once all of it is parsed, and
		 * the end of its transfer delivered.
		 */

		rs = rxStreamFor(qc, stream_id);
		if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) && rs != NULL)
		{
			rs->finPending = 1;
			if (!(qc->backlogLen > 0 &&
					    qc->backlogStream == stream_id) &&
					!rs->donePending &&
					!(rs->mode == QRX_RECEIVING &&
							qc->acqBusy))
			{
				rxStreamEnded(qc, stream_id);
			}
		}
	}

	rxCredit(qc, stream_id, parsed);
	return 0;
}

/*
 * The peer reset one of its data streams: a transfer on it is cut
 * short, and what of it waits is let go.
 */

static int streamResetCb(ngtcp2_conn *conn, int64_t stream_id,
		uint64_t final_size, uint64_t app_error_code, void *user_data,
		void *stream_user_data)
{
	(void) conn;
	(void) final_size;
	(void) app_error_code;
	(void) stream_user_data;
	rxStreamEnded(user_data, stream_id);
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
	int segId = seg->segmentId;
	int byteIdx = segId >> 3; /* bitmap byte for segId. */
	unsigned char bitMask = (unsigned char) (1 << (segId & 7)); /* its bit. */
	int offset;

	if (seg->totalSegments == 0 || qc->dgRxBuf == NULL)
	{
		return 0; /* Implausible, or before the session: dropped. */
	}

	/*
	 * A bundle is reassembled in the session's buffer and then handed
	 * to the delivery thread: one past the buffer, or one that comes
	 * while the last is being handed to ION, is dropped, as the
	 * unreliable service may, and logged once a session.
	 */

	if (seg->bundleLength > QUIC_DG_RX_MAX || qc->dgBusy)
	{
		int why = qc->dgBusy ? 2 : 1;

		if (!(qc->dgNoted & why))
		{
			char memo[160];

			isprintf(memo, sizeof(memo),
					why == 1 ? "[?] quic: got an unreliable bundle"
						   " of %llu octets, past the %d this"
						   " node reassembles; dropping it." :
						   "[?] quic: got an unreliable bundle"
						   " of %llu octets while ION takes the"
						   " last (at most %d); dropping it.",
					(unsigned long long) seg->bundleLength,
					QUIC_DG_RX_MAX);
			writeMemo(memo);
			qc->dgNoted |= why;
		}

		qc->dgRxActive = 0;
		return 0;
	}

	/*
	 * A transfer with no data is no bundle (see xferReassemble), and
	 * the unreliable service has no XFER_REFUSE to say so with: drop
	 * it, saying so once a session.
	 */

	if (seg->bundleLength == 0)
	{
		if (!qc->dgEmptyNoted)
		{
			writeMemo("[?] quic: got an empty transfer on the \
unreliable service; dropping it.");
			qc->dgEmptyNoted = 1;
		}

		return 0;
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
		memset(qc->dgRxSeen, 0, seenBytes); /* No segments seen yet. */

		/*
		 * Zero the payload area so any gap left by a lost or
		 * inconsistent segment is delivered as zeros, never as
		 * stale heap contents.
		 */
		memset(qc->dgRxBuf, 0, (size_t) seg->bundleLength);
	}

	if (segId >= qc->dgRxTotal)
	{
		return 0; /* Segment outside this transfer. */
	}

	offset = (seg->flags & QMSG_FLAG_END) ?
			(int) (seg->bundleLength - seg->segmentLength) :
			(int) (seg->segmentId * seg->segmentLength);
	if (offset < 0 || (uint64_t) offset + seg->segmentLength > qc->dgRxBundleLen)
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
		/* Counted once ION has it (rxCollect). */

		qc->dgRxActive = 0;
		jobSubmit(qc, &qc->dgJob, (int) qc->dgRxBundleLen, 1, 0);
		qc->dgBusy = 1;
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

	if (qc->refused || (!qc->clientRole && qc->sessState == QSS_CONNECTING))
	{
		return 0; /* Dropped, as recvStreamDataCb says. */
	}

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
			pthread_cond_broadcast(&qc->owner->cond); /* Ring room. */
			pthread_mutex_unlock(&qc->owner->mutex);
			return 0;
		}
	}

	/*
	 * Track acknowledgement of our XFER_ACKs on the peer's data
	 * stream so the single ACK buffer can be reused once fully
	 * acked.
	 */

	if (stream_id == QUICCL_SIG_STREAM)
	{
		pthread_mutex_lock(&qc->owner->mutex);
		qc->sigAcked = offset + datalen;
		pthread_mutex_unlock(&qc->owner->mutex);
	}
	else
	{
		qc->dataAckOff += datalen;
		if (qc->revOff >= qc->revLen && qc->dataAckOff >= qc->dataTxOff)
		{
			qc->revLen = qc->revOff = 0; /* Buffer free. */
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
	cb->stream_reset = streamResetCb;
	cb->recv_datagram = recvDatagramCb;
	cb->rand = randCb;
	cb->get_new_connection_id = getNewCidCb;
}

/*
 * The congestion controller -G chose.  ngtcp2 before 1.0 had BBR v1
 * and v2 side by side, as BBR and BBR2; 1.0 dropped v1 and kept the v2
 * line, under the name BBR, so -G bbr takes v2 either way.
 */

static ngtcp2_cc_algo ccAlgo(const QuicClaConfig *cfg)
{
	switch (cfg->ccAlgo)
	{
	case QUIC_CC_RENO:
		return NGTCP2_CC_ALGO_RENO;

	case QUIC_CC_BBR:
#if NGTCP2_VERSION_NUM < 0x010000
		return NGTCP2_CC_ALGO_BBR2;
#else
		return NGTCP2_CC_ALGO_BBR;
#endif

	default:
		return NGTCP2_CC_ALGO_CUBIC;
	}
}

/*
 * Flow-control credit, sized from our own transmission window (the -W
 * octets, though never less than one largest bundle), so that a peer
 * with the same -W can fill its window.  We consume what arrives at
 * once and extend the credit by as much, but ngtcp2 announces it in
 * steps of half the credit; a data stream therefore gets twice the
 * window, or a paced peer would wait on the announcements, idle for a
 * quarter of the time.  The connection gets four times the window,
 * enough for the one stream a peer like us sends on, and it is the
 * connection's credit that bounds what ngtcp2 holds out of order.
 */

static void defaultTransportParams(const QuicClaConfig *cfg,
		ngtcp2_transport_params		       *params)
{
	uint64_t window = cfg->txWindowBytes > QUICCLA_BUFSZ ?
			(uint64_t) cfg->txWindowBytes :
			QUICCLA_BUFSZ;

	ngtcp2_transport_params_default(params);
	params->initial_max_streams_bidi = 8;
	params->initial_max_streams_uni = 0;
	params->initial_max_stream_data_bidi_local = window * 2;
	params->initial_max_stream_data_bidi_remote =
			2 * (uint64_t) cfg->acqWindow;
	params->initial_max_data = window * 4;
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
 * Make room at the end of revBuf for len octets bound for the stream
 * of the current inbound transfer.  The buffer's octets all go on one
 * stream, so one bound elsewhere waits for it to empty.  Returns a
 * pointer to the room, or NULL when there is none now.
 */

static unsigned char *revRoom(QuicConn *qc, int64_t stream, int len)
{
	if (stream < 0 || qc->revLen + len > QUIC_REV_BUFSZ ||
			(qc->revLen > 0 && qc->revStream != stream))
	{
		return NULL;
	}

	qc->revStream = stream;
	return qc->revBuf + qc->revLen;
}

/*
 * If an XFER_ACK is pending and revBuf has room, encode the latest
 * cumulative acknowledgement into it.  Called by the I/O thread only,
 * so the ACK fields need no lock.
 */

static void prepareAck(QuicConn *qc)
{
	QuicXferAck    ack;
	unsigned char *at;
	int	       n;

	if (!qc->ackPending ||
			(at = revRoom(qc, qc->ackStreamId, QMSG_XFER_ACK_MAX)) ==
					NULL)
	{
		return;
	}

	memset(&ack, 0, sizeof(ack));
	ack.flags = qc->ackFlags;
	ack.segmentId = qc->ackSegId;
	ack.transferId = qc->ackTransferId;
	ack.ackLength = qc->ackCumLen;
	n = quicMsgEncodeXferAck(at, QMSG_XFER_ACK_MAX, &ack);
	if (n < 0)
	{
		return;
	}

	qc->revLen += n;
	qc->ackPending = 0;
}

/*
 * Refuse the inbound transfer txid with an XFER_REFUSE on its stream.
 * An acknowledgment still pending is of an earlier transfer, and goes
 * first, so that the peer never reads it as settling this one.
 * Returns 0, or -1 when the refusal cannot be queued.
 */

static int refuseXfer(QuicConn *qc, int64_t stream, uint8_t reason, uint64_t txid)
{
	QuicXferRefuse ref;
	unsigned char *at;
	int	       n;

	prepareAck(qc);
	if (qc->ackPending ||
			(at = revRoom(qc, stream, QMSG_XFER_REFUSE_MAX)) == NULL)
	{
		writeMemo("[?] quic: no room to refuse a transfer; ending the \
session.");
		return -1;
	}

	ref.reason = reason;
	ref.transferId = txid;
	n = quicMsgEncodeXferRefuse(at, QMSG_XFER_REFUSE_MAX, &ref);
	if (n < 0)
	{
		return -1;
	}

	qc->revLen += n;
	qc->stats.refusalsSent++;
	return 0;
}

/*
 * Have ngtcp2 pace the packets a pass sent at ts: until the instant it
 * sets from them, it writes no more than ACKs.  ngtcp2 before 0.14 sets
 * it at the congestion window per smoothed RTT, and before the first
 * RTT sample that is the 333 ms initial RTT: a 1200-octet Initial held
 * the next packet back until some 27 ms after it, the client's Finished
 * and SESS_INIT among them, so every new session waited some 22 ms on
 * the loopback.  ngtcp2 0.14 and later pace at the window per
 * millisecond until they have a sample.  Here, until then, the instant
 * is set from a time long past, so the handshake is not held back.
 */

static void pacePass(QuicConn *qc, ngtcp2_tstamp ts)
{
#if NGTCP2_VERSION_NUM < 0x000e00
	ngtcp2_conn_stat cstat;

	ngtcp2_conn_get_conn_stat(qc->conn, &cstat);
	if (cstat.first_rtt_sample_ts == UINT64_MAX)
	{
		ts = 0;
	}
#endif
	ngtcp2_conn_update_pkt_tx_time(qc->conn, ts);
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
	int		    rc;
	size_t		    quantum = ngtcp2_conn_get_send_quantum(qc->conn);
	size_t		    sent = 0;

	prepareAck(qc);
	quicTxBatchInit(&batch, s->fd, &s->useGso, dest, destLen);

	for (;;)
	{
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
		 * stream-0 signalling first (precedence), then the
		 * window's next frame.  Both are sender-thread-set.  A
		 * channel whose stream is out of flow-control credit
		 * sits out the rest of this pass.
		 */

		pthread_mutex_lock(&s->mutex);
		if (qc->sigTxOff < qc->sigTxLen && !(blocked & (1 << 1)))
		{
			/* As far as the queued octets or the ring's end. */

			uint64_t pos = qc->sigTxOff % QUIC_SIG_TXBUF;
			uint64_t n = qc->sigTxLen - qc->sigTxOff;

			curData = qc->sigTx + pos;
			curLen = (int) (n < QUIC_SIG_TXBUF - pos ?
							n :
							QUIC_SIG_TXBUF - pos);
			streamId = QUICCL_SIG_STREAM;
			chan = 1;
		}
		else if (qc->txWritten < qc->dataQueued[qc->txSlot] &&
				!(blocked & (1 << 2)))
		{
			/* As far as the queued octets or the ring's end. */

			uint64_t ring = (uint64_t) s->cfg.txWindowBytes;
			uint64_t pos = qc->txWritten % ring;
			uint64_t n = qc->dataQueued[qc->txSlot] - qc->txWritten;

			curData = qc->txRing + pos;
			curLen = (int) (n < ring - pos ? n : ring - pos);
			streamId = qc->dataStreams[qc->txSlot];
			chan = 2;
		}

		pthread_mutex_unlock(&s->mutex);

		/*
		 * Else drain the receiver's XFER_ACK (ACK fields are
		 * I/O-thread-only, so no lock needed).
		 */

		if (chan == 0 && qc->revOff < qc->revLen && !(blocked & (1 << 3)))
		{
			curData = qc->revBuf;
			curOff = qc->revOff;
			curLen = qc->revLen;
			streamId = qc->revStream;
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
			break;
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
			connFail(qc);
			return -1;
		}

		if (pdatalen > 0)
		{
			pthread_mutex_lock(&s->mutex);
			if (chan == 1)
			{
				qc->sigTxOff += (uint64_t) pdatalen;
			}
			else if (chan == 2)
			{
				qc->txWritten += (uint64_t) pdatalen;
			}

			pthread_mutex_unlock(&s->mutex);

			if (chan == 2)
			{
				qc->stats.octetsSent +=
						(unsigned long long) pdatalen;
			}

			if (chan == 3)
			{
				qc->revOff += (int) pdatalen;
				qc->dataTxOff += (uint64_t) pdatalen;
			}

			qc->lastTx = ts; /* keepalive timer baseline. */
		}

		if (nwrite == 0)
		{
			/*
			 * Nothing more to send, or not yet: flush the
			 * batch.
			 */

			rc = quicTxBatchFlush(&batch);
			break;
		}

		rc = quicTxBatchCommit(&batch, (size_t) nwrite);
		if (rc != 0)
		{
			break;
		}

		sent += (size_t) nwrite;
		if (sent >= quantum)
		{
			rc = quicTxBatchFlush(&batch);
			break;
		}
	}

	/*
	 * Pace what follows: from what this pass sent, ngtcp2 sets when
	 * the next packet may go, at the congestion controller's rate,
	 * and until then writes no more than ACKs.  Its expiry includes
	 * that instant, so the I/O loop wakes for it.  A pass sends at
	 * most one send quantum, so a window's worth does not leave in
	 * one burst.
	 */

	pacePass(qc, ts);
	if (rc < 0)
	{
		connFail(qc);
		return -1;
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
	size_t		    quantum = ngtcp2_conn_get_send_quantum(qc->conn);
	size_t		    sent = 0;

	while (sent < quantum)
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

			connFail(qc);
			return -1;
		}

		if (nwrite > 0)
		{
			qc->lastTx = ts;
			sent += (size_t) nwrite;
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

	pacePass(qc, ts); /* As in writeConn. */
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
		connFail(qc);
		return -1;
	}

	return 0;
}

/*
 * Log what a session carried, once its last bundles are reported: what
 * went each way, and what the two ends refused and rejected of each
 * other's.
 */

static void noteStats(const QuicConn *qc)
{
	const QuicConnStats *st = &qc->stats;
	char		     memo[QUIC_MAX_NODEID_LEN + 512];

	if (!qc->established)
	{
		return;
	}

	isprintf(memo, sizeof(memo),
			"[i] quic: session with node %s ended: bundles sent "
			"%lu (%llu octets on the wire), handed back %lu, "
			"received %lu (%llu octets); refusals sent %lu, "
			"received %lu; MSG_REJECTs sent %d, received %lu; "
			"keepalives sent %lu, received %lu.",
			nodeName(qc->peerNodeId), st->sent, st->octetsSent,
			st->handedBack, st->received, st->octetsReceived,
			st->refusalsSent, st->refusalsReceived, qc->rejects,
			st->rejectsReceived, st->keepalivesSent,
			st->keepalivesReceived);
	writeMemo(memo);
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

	if (qc->rxCtx)
	{
		qc->owner->rx.close(qc->rxCtx); /* Cancels a bundle begun. */
	}

	if (qc->dgCtx)
	{
		qc->owner->rx.close(qc->dgCtx);
	}

	if (qc->acqBuf)
	{
		MRELEASE(qc->acqBuf);
	}

	if (qc->txRing)
	{
		MRELEASE(qc->txRing);
	}

	if (qc->backlog)
	{
		MRELEASE(qc->backlog);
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

	/*
	 * Report every bundle still in the window: one the peer had
	 * settled was delivered, and the rest go back to BP, which
	 * forwards them again on a new session.  ngtcp2_conn_del above
	 * has let go of the frames.
	 */

	while (qc->txHead < qc->txTail)
	{
		QuicTxSlot *x = txAt(qc, qc->txHead);

		qc->txHead++;
		if (x->txid < qc->peerAckedTxId && !x->refused)
		{
			qc->stats.sent++;
			qc->owner->done(qc->owner->cbUser, x->bundle, 1);
		}
		else
		{
			qc->stats.handedBack++;
			qc->owner->done(qc->owner->cbUser, x->bundle, 0);
		}
	}

	noteStats(qc);

	if (qc->tx)
	{
		MRELEASE(qc->tx);
	}

	MRELEASE(qc);
}

/*
 * Take a new connection's memory: the connection itself and its
 * transmission window's cfg.txWindow slots, each fixed for its life;
 * what it receives in is taken with the session (sessTakeMemory).
 * Returns NULL when working memory is short.
 */

static QuicConn *newConn(QuicSession *s)
{
	QuicConn *qc = MTAKE(sizeof(QuicConn));
	int	  i;

	if (qc == NULL)
	{
		return NULL;
	}

	memset(qc, 0, sizeof(*qc));
	qc->owner = s;
	qc->lastSentStream = -1;
	qc->ackStreamId = -1;
	qc->dataStreams[0] = qc->dataStreams[1] = qc->dataStreams[2] =
			qc->dataStreams[3] = -1;
	qc->xferStream = -1;
	qc->backlogStream = -1;
	for (i = 0; i < QUIC_RX_STREAMS; i++)
	{
		qc->rxs[i].id = -1;
	}

	qc->tx = MTAKE(sizeof(QuicTxSlot) * (size_t) s->cfg.txWindow);
	if (qc->tx == NULL)
	{
		freeConn(qc);
		return NULL;
	}

	return qc;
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
static void *engineDeliver(void *parm);
static void  stopDelivery(QuicSession *s);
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

	if (qc->clientRole && qc->handshakeDone && !qc->sessInitSent &&
			qc->sessState == QSS_CONNECTING)
	{
		int64_t sid;

		if (ngtcp2_conn_open_bidi_stream(qc->conn, &sid, qc) != 0)
		{
			connFail(qc);
			return;
		}

		if (sessTakeMemory(qc) < 0)
		{
			refuseSession(qc, QMSG_TERM_RESOURCES);
			return;
		}

		if (sendSessInit(qc) < 0)
		{
			connFail(qc);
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
				connFail(qc);
				return;
			}
		}

		qc->dataStreamsOpen = 1;
	}
}

/*
 * Warn when this node's certificate does not name the node ID the node
 * names itself by (-N, or ipn:N.0), as peers will find at each
 * session: one that checks node IDs refuses a certificate naming other
 * nodes, and one under -E require, the default, a certificate naming
 * none.  Only a warning, since a peer under -E none takes the node at
 * its word.
 */

static void noteOwnNodeId(QuicSession *s)
{
	char memo[QUIC_MAX_NODEID_LEN + 160];

	if (!tcpv4NodeIdIsSet(s->cfg.nodeId))
	{
		return;
	}

	switch (quicTlsCredsMatchNodeId(s->serverCreds, s->cfg.nodeId))
	{
	case QUIC_NODEID_SUCCESS:
		return;

	case QUIC_NODEID_FAILURE:
		isprintf(memo, sizeof(memo),
				"[?] quiccla: node ID %s is not one this node's"
				" certificate (-c) names; peers that check node"
				" IDs will refuse it.",
				s->cfg.nodeId);
		break;

	case QUIC_NODEID_ABSENT:
		isprintf(memo, sizeof(memo),
				"[?] quiccla: this node's certificate (-c) names"
				" no node ID; peers under -E require will refuse"
				" node ID %s.",
				s->cfg.nodeId);
		break;

	default:
		isprintf(memo, sizeof(memo),
				"[?] quiccla: can't read this node's certificate"
				" (-c) to check that it names node ID %s.",
				s->cfg.nodeId);
		break;
	}

	writeMemo(memo);
}

QuicSession *quicEngineStart(const QuicClaConfig *cfg, const QuicRxOps *rx,
		QuicXmitCb done, void *user)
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
	if (s->cfg.txWindow < 1 || s->cfg.txWindowBytes < 1)
	{
		/* Not from parseQuicArgs: the ring needs a size. */

		s->cfg.txWindow = QUIC_TX_WINDOW;
		s->cfg.txWindowBytes = QUIC_TX_WINDOW_BYTES;
	}

	if (s->cfg.transferMru == 0)
	{
		s->cfg.transferMru = UINT64_MAX;
	}

	if (s->cfg.acqWindow < QUIC_ACQ_WINDOW_MIN)
	{
		s->cfg.acqWindow = QUIC_ACQ_WINDOW;
	}

	s->rx = *rx;
	s->done = done;
	s->cbUser = user;
	s->fd = -1;
	s->wakePipe[0] = s->wakePipe[1] = -1;
	s->randState = (unsigned int) (getpid() ^ (int) time(NULL));
	pthread_mutex_init(&s->mutex, NULL);
	pthread_cond_init(&s->cond, NULL);
	pthread_cond_init(&s->deliverCond, NULL);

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

	noteOwnNodeId(s);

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
	if (pthread_begin(&s->deliverThread, NULL, engineDeliver, s))
	{
		putSysErrmsg("quiccla: can't start delivery thread", NULL);
		goto fail;
	}

	s->deliverStarted = 1;
	QUIC_SET(s->running, 1);
	if (pthread_begin(&s->ioThread, NULL, engineIo, s))
	{
		putSysErrmsg("quiccla: can't start I/O thread", NULL);
		goto fail;
	}

	return s;

fail:
	stopDelivery(s);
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
	pthread_cond_destroy(&s->deliverCond);
	MRELEASE(s);
	return NULL;
}

/*
 * Open a connection to host:port, where the egress plan says the node
 * nodeId names is, and wait until its QUICCL session is established and
 * ready to carry bundles.  The connection is added to the engine's list
 * and driven by the I/O thread; while this function waits, the
 * connection is pinned (sendBusy) so the I/O thread will not reap it.
 * A peer that turns out to be another node ends the session
 * (handleSessInit), which fails the dial.  Returns 0 on success, -1 on
 * failure.
 */

static int  countSessions(QuicSession *s, const struct sockaddr *from,
		 int *negotiating);
static void noteNotTaken(QuicSession *s, char *memo);

static int quicEngineConnect(QuicSession *s, const char *nodeId,
		const char *host, int port)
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
	ngtcp2_tstamp		until;
	int			ready;
	int			ended;

	if (countSessions(s, NULL, NULL) >= s->cfg.maxSessions)
	{
		noteNotTaken(s,
				"[?] quic: not opening a session, -L session "
				"limit reached.");
		return -1;
	}

	qc = newConn(s);
	if (qc == NULL)
	{
		return -1;
	}

	qc->clientRole = 1;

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
	qc->peerPort = port;
	istrcpy(qc->dialNodeId, nodeId, sizeof(qc->dialNodeId));
	if (setupTls(s, qc, 0) < 0)
	{
		putErrmsg("quiccla: TLS setup failed.", NULL);
		freeConn(qc);
		return -1;
	}

	/*
	 * Zeroed first, padding and all: scid is copied whole into the
	 * connection, which is in ION's working memory, shared by every
	 * ION process, and no byte of the stack should go there.
	 */

	memset(&dcid, 0, sizeof(dcid));
	memset(&scid, 0, sizeof(scid));
	dcid.datalen = NGTCP2_MAX_CIDLEN;
	scid.datalen = NGTCP2_MAX_CIDLEN;
	oK(quicTlsRand(dcid.data, dcid.datalen));
	oK(quicTlsRand(scid.data, scid.datalen));
	memcpy(&qc->scid, &scid, sizeof(ngtcp2_cid));

	ngtcp2_settings_default(&settings);
	settings.initial_ts = quicNow();
	settings.cc_algo = ccAlgo(&s->cfg);
	settings.ack_thresh = (size_t) s->cfg.ackThresh;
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

	/*
	 * Wait up to the idle timeout for the session, by the clock: the
	 * I/O thread broadcasts on the condition on every pass of its
	 * loop, so a budget counted in wake-ups would run out early.
	 */

	until = quicNow() + (ngtcp2_tstamp) s->cfg.idleSec * NGTCP2_SECONDS;
	pthread_mutex_lock(&s->mutex);
	while (!qc->failed && !s->releasing && quicNow() < until &&
			qc->sessState != QSS_ENDING &&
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
	}

	ready = (qc->sessState == QSS_ESTABLISHED && !qc->failed &&
			(s->cfg.unreliable || qc->dataStreamsOpen));
	ended = (qc->sessState == QSS_ENDING);
	qc->sendBusy = 0;
	pthread_mutex_unlock(&s->mutex);

	if (!ready)
	{
		/*
		 * A session that ended while it was set up has had its
		 * reason logged already, by whichever end ended it.
		 */

		if (!s->releasing && !ended)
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

/* Wake any waiting sender/connect threads. */

static void engineWakeWaiters(QuicSession *s)
{
	pthread_mutex_lock(&s->mutex);
	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
}

/*
 * Retire what the window is done with: free each frame QUIC has
 * acknowledged in full, then report, oldest first, each bundle the
 * peer has settled, which frees its slot.  Frames are freed in order,
 * since the window's transfers follow one another on one stream.  The
 * reports are made a batch at a time with the session mutex released,
 * as BP may take a while over them.  A window that has settled nothing
 * for twice the idle timeout means a peer that stays connected but
 * never acknowledges, and ends the session, which hands the bundles
 * back to BP.  Runs on the I/O thread.
 */

static void txRetire(QuicConn *qc)
{
	QuicSession  *s = qc->owner;
	Object	      bundles[QUIC_SETTLE_BATCH];
	int	      outcomes[QUIC_SETTLE_BATCH];
	int	      n;
	int	      i;
	int	      idle;
	QuicTxSlot   *x;
	ngtcp2_tstamp now;

	pthread_mutex_lock(&s->mutex);
	while (qc->txFreed < qc->txTail)
	{
		x = txAt(qc, qc->txFreed);
		if (!x->complete || qc->dataAcked[qc->txSlot] < x->streamEnd)
		{
			break;
		}

		qc->txFreed++;
	}

	if (qc->txBroken && !qc->failed)
	{
		writeMemo("[?] quic: a bundle could not be read for sending; "
			  "ending the session.");
		qc->failed = 1;
	}

	idle = s->cfg.idleSec > 0 ? s->cfg.idleSec : QUIC_DEFAULT_IDLE_SEC;
	do
	{
		/*
		 * The clock is read with the mutex held: a sender that
		 * starts a window stamps txProgress under it, and a now
		 * from before that would make now - txProgress wrap.
		 */

		now = quicNow();
		n = 0;
		while (n < QUIC_SETTLE_BATCH && qc->txHead < qc->txFreed)
		{
			x = txAt(qc, qc->txHead);
			if (x->txid >= qc->peerAckedTxId)
			{
				break;
			}

			bundles[n] = x->bundle;
			outcomes[n] = !x->refused;
			n++;
			qc->txHead++;
		}

		if (n > 0 || qc->txHead == qc->txTail)
		{
			qc->txProgress = now;
		}
		else if (now - qc->txProgress >
				(ngtcp2_tstamp) (2 * idle) * NGTCP2_SECONDS)
		{
			writeMemo("[?] quic: bundle not acknowledged in time; \
ending the session.");
			qc->failed = 1;
		}

		if (n > 0)
		{
			pthread_cond_broadcast(&s->cond); /* Room in the window. */
		}

		pthread_mutex_unlock(&s->mutex);
		for (i = 0; i < n; i++)
		{
			if (outcomes[i])
			{
				qc->stats.sent++;
			}
			else
			{
				qc->stats.handedBack++;
			}

			s->done(s->cbUser, bundles[i], outcomes[i]);
		}

		pthread_mutex_lock(&s->mutex);
	} while (n == QUIC_SETTLE_BATCH);

	pthread_mutex_unlock(&s->mutex);
}

static void closeWhenDone(QuicConn *qc);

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

		if (rxCollect(qc) < 0)
		{
			connFail(qc);
			continue;
		}

		perConnBringup(qc);
		sessionTick(qc);
		oK(writeConn(qc));
		oK(writeDatagrams(qc));
		txRetire(qc);
		closeWhenDone(qc);
	}
}

/*
 * Write out a SESS_TERM queued as the engine stops.  Pacing may hold
 * the packet back for a moment after the last one sent, so wait for
 * the instant ngtcp2 names, though no later than deadline: the I/O
 * loop that would otherwise send it has ended.  Runs on the I/O
 * thread.
 */

static void flushSessTerm(QuicConn *qc, ngtcp2_tstamp deadline)
{
	QuicSession  *s = qc->owner;
	ngtcp2_tstamp now;
	ngtcp2_tstamp until;
	int	      queued;

	for (;;)
	{
		if (writeConn(qc) < 0)
		{
			return;
		}

		pthread_mutex_lock(&s->mutex);
		queued = qc->sigTxOff < qc->sigTxLen;
		pthread_mutex_unlock(&s->mutex);
		now = quicNow();
		if (!queued || now >= deadline)
		{
			return;
		}

		until = ngtcp2_conn_get_expiry(qc->conn);
		if (until > deadline)
		{
			until = deadline;
		}

		if (until > now)
		{
			microsnooze((unsigned int) ((until - now) /
					NGTCP2_MICROSECONDS));
		}

		if (ngtcp2_conn_handle_expiry(qc->conn, quicNow()) != 0)
		{
			return;
		}
	}
}

/*
 * Close the connection with a CONNECTION_CLOSE, so that the peer need
 * not wait out its idle timeout to learn of it, and leave it to be
 * reaped.  QUICCL defines no application error codes, so the code is
 * 0.
 */

static void closeConn(QuicConn *qc)
{
	QuicSession	   *s = qc->owner;
	QuicTxBatch	    batch;
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	ngtcp2_ssize	    nwrite;
#if NGTCP2_VERSION_NUM >= 0x010000
	ngtcp2_ccerr ccerr;

	ngtcp2_ccerr_default(&ccerr);
	ngtcp2_ccerr_set_application_error(&ccerr, 0, NULL, 0);
#else
	ngtcp2_connection_close_error ccerr;

	ngtcp2_connection_close_error_default(&ccerr);
	ngtcp2_connection_close_error_set_application_error(&ccerr, 0, NULL, 0);
#endif
	ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
			qc->localLen, (struct sockaddr *) &qc->remote,
			qc->remoteLen, NULL);
	quicTxBatchInit(&batch, s->fd, &s->useGso,
			(struct sockaddr *) &qc->remote, qc->remoteLen);
	if (quicTxBatchReserve(&batch) == 0)
	{
		nwrite = ngtcp2_conn_write_connection_close(qc->conn, &ps.path,
				&pi, quicTxBatchTail(&batch),
				quicTxBatchLimit(&batch), &ccerr, quicNow());
		if (nwrite > 0 && quicTxBatchCommit(&batch, (size_t) nwrite) == 0)
		{
			oK(quicTxBatchFlush(&batch));
		}
	}

	qc->closeSent = 1;
	connFail(qc);
}

/*
 * Whether QUIC is closing conn already, or draining it.  ngtcp2 1.0
 * renamed both calls.
 */

static int connClosing(ngtcp2_conn *conn)
{
#if NGTCP2_VERSION_NUM >= 0x010000
	return ngtcp2_conn_in_closing_period(conn) ||
			ngtcp2_conn_in_draining_period(conn);
#else
	return ngtcp2_conn_is_in_closing_period(conn) ||
			ngtcp2_conn_is_in_draining_period(conn);
#endif
}

/*
 * A connection that failed is closed with a CONNECTION_CLOSE before it
 * is let go of, unless QUIC has closed it already - the peer closed it,
 * it idled out, or its handshake never completed - so that the peer
 * does not keep it up with keepalives, unanswered, until its own idle
 * timeout.
 */

static void closeFailed(QuicConn *qc)
{
	if (!qc->closeSent && !qc->silent && qc->handshakeDone &&
			!connClosing(qc->conn))
	{
		closeConn(qc);
	}
}

/*
 * Close a connection that is closing once the peer has everything
 * queued for it - the last of it a MSG_REJECT, as a rule - or once
 * closeBy has passed: a lost packet has had time to be sent again.
 */

static void closeWhenDone(QuicConn *qc)
{
	int done;

	if (!qc->closing || qc->failed)
	{
		return;
	}

	pthread_mutex_lock(&qc->owner->mutex);
	done = qc->sigAcked >= qc->sigTxLen;
	pthread_mutex_unlock(&qc->owner->mutex);
	done = done && qc->revOff >= qc->revLen &&
			qc->dataAckOff >= qc->dataTxOff;
	if (done || quicNow() >= qc->closeBy)
	{
		closeConn(qc);
	}
}

/*
 * Whether the delivery thread has the connection's window, queued or
 * being handed to ION.  Runs on the I/O thread.
 */

static int rxDelivering(QuicConn *qc)
{
	int busy;

	pthread_mutex_lock(&qc->owner->mutex);
	busy = qc->acqJob.state == QACQ_QUEUED ||
			qc->acqJob.state == QACQ_DELIVERING ||
			qc->dgJob.state == QACQ_QUEUED ||
			qc->dgJob.state == QACQ_DELIVERING;
	pthread_mutex_unlock(&qc->owner->mutex);
	return busy;
}
/*
 * The delivery thread: hands each window queued to ION, which may wait
 * for reception space (the attendant), and hands it back.  It ends once
 * told to stop and the queue is empty.
 */

static void *engineDeliver(void *parm)
{
	QuicSession *s = parm;
	QuicJob	    *job;
	int	     rc;

	pthread_mutex_lock(&s->mutex);
	for (;;)
	{
		while (s->deliverHead == NULL && !s->deliverStop)
		{
			pthread_cond_wait(&s->deliverCond, &s->mutex);
		}

		job = s->deliverHead;
		if (job == NULL)
		{
			break;
		}

		s->deliverHead = job->next;
		if (s->deliverHead == NULL)
		{
			s->deliverTail = NULL;
		}

		job->state = QACQ_DELIVERING;
		pthread_mutex_unlock(&s->mutex);
		rc = 0;
		if (job->cancel)
		{
			s->rx.cancel(job->ctx);
		}

		if (job->len > 0)
		{
			rc = s->rx.append(job->ctx, job->buf, job->len);
		}

		if (rc == 0 && job->end)
		{
			rc = s->rx.end(job->ctx);
		}

		pthread_mutex_lock(&s->mutex);
		job->rc = rc;
		job->state = QACQ_DONE;
		wakeIo(s);
	}

	pthread_mutex_unlock(&s->mutex);
	return NULL;
}
static void *engineIo(void *parm)
{
	QuicSession  *s = parm;
	QuicConn     *qc;
	QuicConn     *next;
	ngtcp2_tstamp deadline;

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
			if (!qc->failed)
			{
				timeoutMs = quicPollTimeoutMs(
						ngtcp2_conn_get_expiry(qc->conn),
						now, timeoutMs);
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
				int rv = ngtcp2_conn_handle_expiry(qc->conn, now);

				if (rv != 0)
				{
					qc->silent = rv == NGTCP2_ERR_IDLE_CLOSE;
					connFail(qc);
				}
				else if (rxCollect(qc) < 0)
				{
					connFail(qc);
				}
				else
				{
					perConnBringup(qc);
					sessionTick(qc);
					oK(writeConn(qc));
					oK(writeDatagrams(qc));
					txRetire(qc);
					closeWhenDone(qc);
				}
			}

			/*
			 * Reap failed connections, but never one a sender
			 * or connect thread still holds (sendBusy), nor one
			 * whose window the delivery thread has.
			 */

			if (qc->failed && !qc->sendBusy && !rxDelivering(qc))
			{
				closeFailed(qc);
				engineWakeWaiters(s);
				removeConn(s, qc);
			}
		}

		engineWakeWaiters(s);
	}

	/*
	 * Stopping: cleanly terminate each established session with a
	 * SESS_TERM, flushed inline (within half a second for them all),
	 * then wake any waiters.
	 */

	deadline = quicNow() + 500 * NGTCP2_MILLISECONDS;
	for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
	{
		if (!qc->failed && qc->sessState == QSS_ESTABLISHED &&
				!qc->termSent)
		{
			oK(sendSessTerm(qc, QMSG_TERM_UNKNOWN, 0));
			flushSessTerm(qc, deadline);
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
 * The number of XFER_SEGMENTs a bundle of len octets is framed as,
 * segmented to the peer's Segment MRU.
 */

static uint64_t frameSegMru(const QuicConn *qc)
{
	return qc->peerSegmentMru ? qc->peerSegmentMru : QUICCLA_BUFSZ;
}

static uint64_t frameSegments(const QuicConn *qc, uint64_t len)
{
	uint64_t segMru = frameSegMru(qc);
	uint64_t nSeg = (len + segMru - 1) / segMru;

	return nSeg < 1 ? 1 : nSeg; /* A zero-length bundle gets one. */
}

/* A QuicReadFn reading from memory: a segment's header. */

static int readMem(void *ctx, unsigned char *buf, int len)
{
	const unsigned char **src = ctx;

	memcpy(buf, *src, (size_t) len);
	*src += len;
	return 0;
}

/*
 * Frame len octets, read with read, into the transmission ring; wait
 * for QUIC to acknowledge what the ring holds whenever it is full.  Only this sender adds to the ring
 * (it holds sendBusy), and only it reads or writes the octets past
 * dataQueued, so they are copied with the mutex released.  Returns 0,
 * or -1 when the session failed or the bundle could not be read.
 */

static int txFill(QuicConn *qc, int slot, QuicReadFn read, void *readCtx,
		uint64_t len)
{
	QuicSession *s = qc->owner;
	uint64_t     ring = (uint64_t) s->cfg.txWindowBytes;
	uint64_t     pos;
	uint64_t     n;
	int	     gone;

	while (len > 0)
	{
		pthread_mutex_lock(&s->mutex);
		while (!qc->failed && !s->releasing &&
				qc->dataQueued[slot] - qc->dataAcked[slot] >= ring)
		{
			pthread_cond_wait(&s->cond, &s->mutex);
		}

		n = ring - (qc->dataQueued[slot] - qc->dataAcked[slot]);
		pos = qc->dataQueued[slot] % ring;
		gone = qc->failed || s->releasing;
		pthread_mutex_unlock(&s->mutex);
		if (gone)
		{
			return -1;
		}

		if (n > ring - pos)
		{
			n = ring - pos; /* As far as the ring's end. */
		}

		if (n > len)
		{
			n = len;
		}

		if (read(readCtx, qc->txRing + pos, (int) n) < 0)
		{
			return -1;
		}

		pthread_mutex_lock(&s->mutex);
		qc->dataQueued[slot] += n;
		pthread_mutex_unlock(&s->mutex);
		wakeIo(s);
		len -= n;
	}

	return 0;
}

/*
 * Frame one bundle of len octets, read from the bundle a ring's room at
 * a time, as one or more reliable XFER_SEGMENTs with Transfer ID txid.
 */

static int frameBundle(QuicConn *qc, int slot, uint64_t txid, uint64_t len,
		QuicReadFn read, void *readCtx)
{
	uint64_t	     segMru = frameSegMru(qc);
	uint64_t	     nSeg = frameSegments(qc, len);
	uint64_t	     remaining = len;
	uint64_t	     segId;
	unsigned char	     hdrBuf[64]; /* A header takes < 40. */
	const unsigned char *src;

	for (segId = 0; segId < nSeg; segId++)
	{
		QuicXferSegment seg;
		uint64_t thisLen = remaining > segMru ? segMru : remaining;
		int	 hdr;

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
		seg.segmentLength = thisLen;
		seg.bundleLength = len;
		seg.serviceMode = QMSG_SVC_RELIABLE;
		hdr = quicMsgEncodeXferSegmentHdr(hdrBuf, sizeof(hdrBuf), &seg);
		src = hdrBuf;
		if (hdr < 0 || txFill(qc, slot, readMem, &src, (uint64_t) hdr) < 0 ||
				txFill(qc, slot, read, readCtx, thisLen) < 0)
		{
			return -1;
		}

		remaining -= thisLen;
	}

	return 0;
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
#define QUIC_DG_SEG   1024
#define QUIC_DG_BATCH 64 /* segments queued at a time. */

/*
 * Queue n datagrams, head to tail, and wait until QUIC has them all.
 * Returns 0, or -1 when the session failed first.
 */

static int dgQueue(QuicSession *s, QuicConn *qc, DgNode *head, DgNode *tail, int n)
{
	int rc;

	pthread_mutex_lock(&s->mutex);
	if (qc->dgTail)
	{
		qc->dgTail->next = head;
	}
	else
	{
		qc->dgHead = head;
	}

	qc->dgTail = tail;
	qc->dgPending += n;
	wakeIo(s);
	while (qc->dgPending > 0 && !qc->failed)
	{
		pthread_cond_wait(&s->cond, &s->mutex);
	}

	rc = qc->failed ? -1 : 0;
	pthread_mutex_unlock(&s->mutex);
	return rc;
}

/*
 * Send one bundle as unreliable QUIC DATAGRAM segments.  Returns 0 on
 * success (all datagrams handed to QUIC), -1 on failure.
 */

static int quicClientSendDatagram(QuicSession *s, QuicConn *qc, int len,
		QuicReadFn read, void *readCtx)
{
	int	 nSeg = (len + QUIC_DG_SEG - 1) / QUIC_DG_SEG;
	uint64_t txid = qc->nextTxId++;
	int	 remaining = len;
	DgNode	*head = NULL;
	DgNode	*tail = NULL;
	int	 batch = 0;
	int	 rc = 0;
	int	 i;

	if (nSeg < 1)
	{
		nSeg = 1;
	}

	if (nSeg > 65535)
	{
		writeMemo("[?] quic: bundle too large for the unreliable "
			  "service's 16-bit segment numbers.");
		return -1;
	}

	/*
	 * The bundle is read and queued QUIC_DG_BATCH segments at a time,
	 * so that it takes fixed memory whatever its size.
	 */

	for (i = 0; i < nSeg && rc == 0; i++)
	{
		QuicXferSegment seg;
		int thisLen = remaining > QUIC_DG_SEG ? QUIC_DG_SEG : remaining;
		DgNode *node = MTAKE(sizeof(DgNode) + 40 + thisLen);
		int	hdr = -1;

		memset(&seg, 0, sizeof(seg));
		seg.flags = (i == 0 ? QMSG_FLAG_START : 0) |
				(i == nSeg - 1 ? QMSG_FLAG_END : 0);
		seg.segmentId = (uint16_t) i;
		seg.totalSegments = (uint16_t) nSeg;
		seg.transferId = txid;
		seg.segmentLength = (uint64_t) thisLen;
		seg.bundleLength = (uint64_t) len;
		seg.serviceMode = QMSG_SVC_UNRELIABLE;
		if (node != NULL)
		{
			hdr = quicMsgEncodeXferSegmentHdr(node->data,
					40 + thisLen, &seg);
		}

		if (hdr < 0 || read(readCtx, node->data + hdr, thisLen) < 0)
		{
			if (node != NULL)
			{
				MRELEASE(node);
			}

			rc = -1;
		}
		else
		{
			node->next = NULL;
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
			batch++;
		}

		remaining -= thisLen;
		if (head != NULL &&
				(batch == QUIC_DG_BATCH || i == nSeg - 1 ||
						rc < 0))
		{
			if (dgQueue(s, qc, head, tail, batch) < 0)
			{
				rc = -1;
			}

			head = tail = NULL;
			batch = 0;
		}
	}

	return rc;
}

/*
 * Claim a connection ready to carry a bundle to the node nodeId names,
 * pinning it (sendBusy) so the I/O thread will not reap it while the
 * sender uses it.  Sets *exists when any live connection to that node
 * is present (ready or still coming up), so the caller can tell "not
 * yet ready" from "no connection at all".  Must be called with
 * s->mutex held.
 */

static QuicConn *claimReadyConn(QuicSession *s, const char *nodeId, int *exists)
{
	QuicConn *qc;
	QuicConn *ready = NULL;

	*exists = 0;
	for (qc = s->conns; qc != NULL; qc = qc->next)
	{
		if (qc->failed || !tcpv4NodeIdMatches(qc->routeNodeId, nodeId))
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
 * Whether the window may take a bundle bound for data stream slot.  An
 * empty window takes any; otherwise it must go on the stream the window
 * is using and find a free slot.  Called with the session mutex held.
 */

static int txHasRoom(const QuicConn *qc, int slot)
{
	if (qc->txTail == qc->txHead)
	{
		return 1;
	}

	return qc->txTail - qc->txHead < (uint64_t) qc->owner->cfg.txWindow &&
			slot == qc->txSlot;
}

/*
 * Queue one bundle on a claimed connection as reliable XFER_SEGMENT(s)
 * on the priority-appropriate data stream, framing it into the
 * transmission ring as room there allows.  The I/O thread (the only
 * thread that may touch the non-thread-safe ngtcp2_conn) writes it out
 * behind the bundles before it, and reports it to the done callback
 * once the peer settles it or the session ends: a bundle is sent only
 * once the peer acknowledges its END segment, and goes back to BP if
 * the connection fails first.  Returns 0 when queued, -1 when not (the
 * bundle is then still the caller's).
 */

static int enqueueXfer(QuicSession *s, QuicConn *qc, int len, QuicReadFn read,
		void *readCtx, int ordinal, Object bundleObj)
{
	int	    slot = priorityIndex(ordinal);
	int64_t	    streamId;
	uint64_t    txid;
	int	    rc;
	QuicTxSlot *x;

	pthread_mutex_lock(&s->mutex);
	while (!qc->failed && !s->releasing && !txHasRoom(qc, slot))
	{
		pthread_cond_wait(&s->cond, &s->mutex);
	}

	if (qc->failed || s->releasing)
	{
		pthread_mutex_unlock(&s->mutex);
		return -1;
	}

	if (qc->txTail == qc->txHead)
	{
		qc->txSlot = slot;
		qc->txWritten = qc->dataQueued[slot];
		qc->txProgress = quicNow();
	}

	/*
	 * The slot is the engine's from here on: it reports the bundle
	 * whatever becomes of the framing.
	 */

	txid = qc->nextTxId++;
	x = txAt(qc, qc->txTail);
	memset(x, 0, sizeof(*x));
	x->bundle = bundleObj;
	x->txid = txid;
	qc->txTail++;
	streamId = qc->dataStreams[slot];
	pthread_mutex_unlock(&s->mutex);

	if (streamId != qc->lastSentStream)
	{
		char memoBuf[80];

		isprintf(memoBuf, sizeof(memoBuf),
				"[i] quic: sending bundles on stream %d.",
				(int) streamId);
		writeMemo(memoBuf);
		qc->lastSentStream = streamId;
	}

	rc = frameBundle(qc, slot, txid, (uint64_t) len, read, readCtx);
	pthread_mutex_lock(&s->mutex);
	if (rc == 0)
	{
		x->streamEnd = qc->dataQueued[slot];
		x->complete = 1;
	}
	else if (!qc->failed && !s->releasing)
	{
		qc->txBroken = 1; /* Half a transfer is on the stream. */
	}

	pthread_mutex_unlock(&s->mutex);
	wakeIo(s);
	return 0;
}

/* Reconnection backoff */

static time_t monotonicSec(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

/*
 * The backoff of the node nodeId names, made on first use.  Called
 * with s->mutex held.
 */

static QuicDial *findDial(QuicSession *s, const char *nodeId)
{
	QuicDial *dial;

	for (dial = s->dials; dial != NULL; dial = dial->next)
	{
		if (tcpv4NodeIdMatches(dial->nodeId, nodeId))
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
	istrcpy(dial->nodeId, nodeId, sizeof(dial->nodeId));
	dial->interval = 1;
	dial->next = s->dials;
	s->dials = dial;
	return dial;
}

/*
 * Whether a dial to the node may start now.  A node whose backoff
 * found no memory is dialled as if it had none.
 */

static int mayDial(QuicSession *s, const char *nodeId)
{
	QuicDial *dial;
	int	  allowed;

	pthread_mutex_lock(&s->mutex);
	dial = findDial(s, nodeId);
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

static void noteDial(QuicSession *s, const char *nodeId, int established)
{
	QuicDial *dial;
	int	  half;

	pthread_mutex_lock(&s->mutex);
	dial = findDial(s, nodeId);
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

int quicEngineSendTo(QuicSession *s, const char *nodeId, const char *host,
		int port, int len, QuicReadFn read, void *readCtx, int ordinal,
		Object bundleObj)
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
		qc = claimReadyConn(s, nodeId, &exists);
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

		if (dialed || s->releasing || !mayDial(s, nodeId))
		{
			return -1;
		}

		established = (quicEngineConnect(s, nodeId, host, port) == 0);
		noteDial(s, nodeId, established);
		if (!established)
		{
			return -1;
		}

		dialed = 1;
	}

	rc = s->cfg.unreliable ?
			quicClientSendDatagram(s, qc, len, read, readCtx) :
			enqueueXfer(s, qc, len, read, readCtx, ordinal,
					bundleObj);

	pthread_mutex_lock(&s->mutex);
	if (rc == 0 && s->cfg.unreliable)
	{
		qc->stats.sent++; /* Before the I/O thread may reap qc. */
	}

	qc->sendBusy = 0;
	pthread_mutex_unlock(&s->mutex);

	/*
	 * The unreliable service is done with a bundle once QUIC has
	 * its datagrams: nothing will acknowledge them.
	 */

	if (rc == 0 && s->cfg.unreliable)
	{
		s->done(s->cbUser, bundleObj, 1);
	}

	return rc;
}

uvast quicSessionFootprint(const QuicClaConfig *cfg)
{
	return (uvast) sizeof(QuicConn) +
			(uvast) cfg->txWindow * sizeof(QuicTxSlot) +
			(uvast) cfg->txWindowBytes + 3 * (uvast) cfg->acqWindow +
			QUIC_DG_RX_MAX + QUIC_DG_SEEN;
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

static void stopDelivery(QuicSession *s)
{
	if (s->deliverStarted)
	{
		pthread_mutex_lock(&s->mutex);
		s->deliverStop = 1;
		pthread_cond_broadcast(&s->deliverCond);
		pthread_mutex_unlock(&s->mutex);
		pthread_join(s->deliverThread, NULL);
		s->deliverStarted = 0;
	}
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

	/*
	 * The delivery thread hands ION what is queued, and ends: the
	 * caller has paused the attendant, so ION waits for no space.
	 */

	stopDelivery(s);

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
	pthread_cond_destroy(&s->deliverCond);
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

/* Whether two socket addresses name the same host, ports aside. */

static int sameHost(const struct sockaddr_storage *a, const struct sockaddr *b)
{
	if (a->ss_family != b->sa_family)
	{
		return 0;
	}

	if (b->sa_family == AF_INET)
	{
		return memcmp(&((const struct sockaddr_in *) a)->sin_addr,
				       &((const struct sockaddr_in *) b)->sin_addr,
				       sizeof(struct in_addr)) == 0;
	}

	if (b->sa_family == AF_INET6)
	{
		return memcmp(&((const struct sockaddr_in6 *) a)->sin6_addr,
				       &((const struct sockaddr_in6 *) b)->sin6_addr,
				       sizeof(struct in6_addr)) == 0;
	}

	return 0;
}

/*
 * Count the connections not yet failed, and in *negotiating those from
 * the address from that have not yet exchanged SESS_INITs.
 */

static int countSessions(QuicSession *s, const struct sockaddr *from,
		int *negotiating)
{
	QuicConn *qc;
	int	  count = 0;

	if (negotiating)
	{
		*negotiating = 0;
	}

	pthread_mutex_lock(&s->mutex);
	for (qc = s->conns; qc != NULL; qc = qc->next)
	{
		if (qc->failed)
		{
			continue;
		}

		count++;
		if (from && negotiating && qc->sessState == QSS_CONNECTING &&
				sameHost(&qc->remote, from))
		{
			(*negotiating)++;
		}
	}

	pthread_mutex_unlock(&s->mutex);
	return count;
}

/*
 * Log why a connection was not taken, at most once a second: a peer
 * sends its Initial packet again and again while it waits.
 */

static void noteNotTaken(QuicSession *s, char *memo)
{
	ngtcp2_tstamp now = quicNow();

	if (now - s->lastRefusalNote >= NGTCP2_SECONDS)
	{
		s->lastRefusalNote = now;
		writeMemo(memo);
	}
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

	int count;
	int negotiating;

	if (ngtcp2_accept(&hd, pkt, pktlen) != 0)
	{
		return NULL; /* Not an acceptable Initial. */
	}

	/*
	 * Past -L a peer is still worth a SESS_TERM "Busy", which costs a
	 * handshake, so only QUIC_BUSY_SLACK of them get it.
	 */

	count = countSessions(s, remote, &negotiating);
	if (negotiating >= QUIC_PEER_NEGOTIATING)
	{
		noteNotTaken(s,
				"[?] quic: refusing a connection, too many "
				"sessions being negotiated from one address.");
		return NULL;
	}

	if (count >= s->cfg.maxSessions + QUIC_BUSY_SLACK)
	{
		noteNotTaken(s,
				"[?] quic: refusing a connection, session "
				"limit reached.");
		return NULL;
	}

	qc = newConn(s);
	if (qc == NULL)
	{
		return NULL;
	}

	qc->busy = count >= s->cfg.maxSessions;

	memcpy(&qc->remote, remote, remoteLen);
	qc->remoteLen = remoteLen;
	qc->localLen = sizeof(qc->local);
	oK(getsockname(s->fd, (struct sockaddr *) &qc->local, &qc->localLen));

	if (setupTls(s, qc, 1) < 0)
	{
		freeConn(qc);
		return NULL;
	}

	/*
	 * Zeroed first, padding and all: scid is copied whole into the
	 * connection, which is in ION's working memory, shared by every
	 * ION process, and no byte of the stack should go there.
	 */

	memset(&scid, 0, sizeof(scid));
	scid.datalen = NGTCP2_MAX_CIDLEN;
	oK(quicTlsRand(scid.data, scid.datalen));
	memcpy(&qc->scid, &scid, sizeof(ngtcp2_cid));

	ngtcp2_settings_default(&settings);
	settings.initial_ts = quicNow();
	settings.cc_algo = ccAlgo(&s->cfg);
	settings.ack_thresh = (size_t) s->cfg.ackThresh;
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

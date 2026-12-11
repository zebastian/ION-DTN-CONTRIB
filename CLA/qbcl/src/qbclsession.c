// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbclsession.c: QUIC engine for the Qubicle convergence layer
 * (draft-ek-dtn-qubicle).
 *
 * Accepts and initiates connections on one bound UDP
 * socket, demultiplexed by connection id.  Each bundle
 * is written to a unidirectional stream of its own and
 * the stream is closed with FIN; the bundle is framed
 * implicitly by the stream boundaries, so there is no
 * application-layer framing to encode or parse.
 */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include "qbclsession.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include "contribnum.h"
#include "ion.h"
#include "platform_sm.h"
#include "qbcla.h"
#include "qbclparse.h"
#include "qbcltls.h"
#include "qbcludp.h"
#include "tcpv4nodeid.h"

/*
 * ngtcp2 1.0 renamed the connection close error ngtcp2_ccerr, and the
 * call that reads a connection's now hands back a pointer to the
 * connection's own.  0.12, which Ubuntu 24.04 still carries, has the old
 * names; these take either.
 */

#if NGTCP2_VERSION_NUM >= 0x010000
typedef ngtcp2_ccerr QbclCcErr;
#else
typedef ngtcp2_connection_close_error QbclCcErr;
#endif

static void qbclCcErrApp(QbclCcErr *ccerr, uint64_t code, const char *reason)
{
	const uint8_t *text = (const uint8_t *) reason;
	size_t	       len = reason ? strlen(reason) : 0;

#if NGTCP2_VERSION_NUM >= 0x010000
	ngtcp2_ccerr_default(ccerr);
	ngtcp2_ccerr_set_application_error(ccerr, code, text, len);
#else
	ngtcp2_connection_close_error_default(ccerr);
	ngtcp2_connection_close_error_set_application_error(ccerr, code, text,
			len);
#endif
}

/* The close error of conn, valid while conn is. */
static void qbclConnCcErr(ngtcp2_conn *conn, QbclCcErr *ccerr)
{
#if NGTCP2_VERSION_NUM >= 0x010000
	*ccerr = *ngtcp2_conn_get_ccerr(conn);
#else
	ngtcp2_conn_get_connection_close_error(conn, ccerr);
#endif
}

/*
 * One inbound bundle under way, on one unidirectional stream.  Its octets
 * are kept, in order, in pages of the connection's reception pool, and
 * handed to the engine's delivery thread a batch at a time: a window (-M)
 * of them, or what is left once the stream's FIN has arrived.  That
 * thread copies a batch out of its pages and hands it to the bundle
 * agent's acquisition, which may wait for reception space, while the I/O
 * thread goes on serving every connection and keeping what arrives; the
 * I/O thread frees a batch's pages, and returns their flow-control
 * credit, once the delivery thread is done with it.  A stream has at
 * most one batch out at a time.  A connection has one of these for each
 * stream a peer may have open at once (-W count), reception contexts
 * included, from the moment it is set up.
 */

#define RX_IDLE	      0 /* no batch out. */
#define RX_QUEUED     1 /* a batch awaits the delivery thread. */
#define RX_DELIVERING 2 /* the delivery thread holds it. */
#define RX_DELIVERED  3 /* done: the I/O thread takes it back. */

typedef struct QbclRxStream
{
	struct QbclRxStream *nextReady; /* delivery queue, under the mutex. */
	struct QbclConn	    *conn;
	int64_t		     id;
	int		     inUse;
	int		     state; /* RX_..., under the mutex. */
	int		     out;   /* a batch is out: the I/O thread's own. */
	int		     fin;   /* FIN received. */
	int		     aborted; /* stream ended without FIN. */
	int		     first;   /* first page held, -1 for none. */
	int		     last;    /* last page held, -1 for none. */
	int		     lastLen; /* octets in last; a page once sealed. */
	size_t		     held;    /* octets held, past the batch out. */
	int		     jobPage; /* first page of the batch. */
	size_t		     jobLen;  /* octets of the batch. */
	int		     jobFin;  /* and then end the bundle. */
	int		     result;  /* of the delivery: 0 or -1. */
	uint64_t	     total;   /* octets of the bundle so far. */
	void		    *acq;     /* reception context. */
} QbclRxStream;

/*
 * A connection's reception pool: pages that its streams' octets are kept
 * in until they are delivered.  The peer may have -W bytes unreturned,
 * the connection's flow-control credit and each stream's, on one stream
 * or spread over many; the pool holds that much, and a part-full page at
 * either end of each stream's octets besides (rxPoolPages), so a page is
 * free whenever octets arrive within the credit.
 */
#define QBCL_RX_PAGE 1024

/*
 * One outbound bundle, on a unidirectional stream of its own.  Its octets
 * pass through the connection's transmit ring: the sender reads them in
 * as the ring has room, and they stay there until the peer has
 * acknowledged them, since ngtcp2 may retransmit any octet it has not had
 * acknowledged, and does so from the ring.  The bundles of a connection
 * follow one another in its ring, so a bundle's octets are reused only
 * once every older bundle's have been acknowledged.  A connection has
 * -W count of these, and its ring, from the moment it is set up.  All of
 * it is read and written under the mutex.
 */

typedef struct
{
	int	 inUse;
	int	 filling;   /* the sender still reads it, and owns it. */
	int	 fin;	    /* FIN serialized. */
	int	 cancelled; /* the peer ended the stream early. */
	int	 blocked;   /* flow-controlled, this writeConn pass. */
	int64_t	 stream;    /* -1 until opened. */
	uint64_t seq;	    /* order in which it was queued. */
	uint64_t len;
	uint64_t base;	    /* ring offset of its first octet. */
	uint64_t filled;    /* octets read into the ring. */
	uint64_t off;	    /* octets handed to ngtcp2. */
	uint64_t acked;	    /* octets acknowledged, in order. */
	Object	 bundle;    /* reported to the engine's done. */
} QbclTxSlot;

typedef struct QbclConn
{
	struct QbclConn	       *next;
	QbclSession	       *owner;
	ngtcp2_conn	       *conn;
	QbclTlsConn	       *tls;
	ngtcp2_crypto_conn_ref	connRef;
	ngtcp2_cid		scid; /* our source CID (demux key). */
	struct sockaddr_storage remote;
	socklen_t		remoteLen;
	struct sockaddr_storage local;
	socklen_t		localLen;
	int			handshakeDone;
	int			failed;
	int			clientRole; /* 1 = we opened it. */
	int protoError; /* close with QBCL_PROTOCOL_ERROR. */
	int wrongNode;	/* close with QBCL_NO_ERROR: not the node dialled. */
	int busy;    /* accepted past -L: refused once its handshake is done. */
	int carried; /* a bundle went out on it, which ends a dial backoff. */
	int closeSent; /* CONNECTION_CLOSE written. */
	int sendBusy;  /* a sender thread holds it. */
	int giveUp;    /* a sender gave it up: the I/O thread fails it. */

	/*
	 * Qubicle sends no node id on the wire, so the peer is named by
	 * the BundleEID otherName of its certificate (draft section 6.1).
	 * That is what lets a connection this node accepted be matched to
	 * the egress plan for the node at the far end, and so be used to
	 * send as well as to receive.  A peer that offers no certificate,
	 * or one with no Node ID in it, leaves peerEid empty: such a
	 * connection can only receive.  An outbound connection is matched
	 * by node id too, and failing that by the endpoint it was opened
	 * to (expectNode is the node the plan says lives there).  Both are
	 * node IDs in any scheme (RFC 9174 4.6), peerEid as the certificate
	 * spells it, compared as tcpv4NodeIdMatches compares them; "" is
	 * none.
	 */
	char peerHost[QBCL_MAX_HOST_LEN];
	int  peerPort;
	char peerEid[QBCL_MAX_NODEID_LEN];
	char expectNode[QBCL_MAX_NODEID_LEN];

	/*
	 * Whether the peer's certificate verified (-E require and prefer),
	 * and, for a session this node accepted, whether it therefore only
	 * receives: a certificate that does not verify merely claims its
	 * Node ID, and must not draw that node's bundles.
	 */
	int authenticated;
	int inboundOnly;

	/*
	 * The bundles in flight, and the ring their octets pass through.
	 * txProgress is when a transfer last made progress - was queued
	 * into an idle window, given its stream, had octets acknowledged or
	 * settled - and a connection whose transfers make none for the idle
	 * time is stalled: its peer keeps it alive but takes no bundle.
	 */
	QbclTxSlot    *tx;
	unsigned char *txRing;
	uint64_t       txHead;	 /* octets ever read into the ring. */
	uint64_t       txSeq;	 /* transfers ever queued. */
	int	       txBusy;	 /* slots in use. */
	ngtcp2_tstamp  txProgress;
	int	       stalled;	 /* close with QBCL_NO_ERROR. */
	ngtcp2_tstamp  lastXfer; /* a bundle last in flight either way (-I). */
	int	       idled;	 /* close with QBCL_NO_ERROR, "idle". */

	QbclRxStream  *rx;	 /* one per inbound stream (-W count). */
	int	       rxSpent;	 /* streams spent and not yet granted again. */
	unsigned char *rxPages;	 /* the reception pool. */
	int	      *rxNext;	 /* each page's successor, or the next free. */
	int	       rxFree;	 /* first free page, -1 for none. */
	size_t	       rxHeld;	 /* octets held, past the batches out. */
	int	       rxOut;	 /* batches out. */

	/*
	 * What the session carried, logged as it ends.  Out: bundles whose
	 * stream the peer acknowledged whole, and their octets; those that
	 * failed as the session ended; those whose stream the peer ended
	 * early, refusing them.  In: bundles handed to ION whole, and their
	 * octets; those whose stream ended before its FIN, or that the
	 * session ended part way.  Out is counted under the mutex, as a
	 * transfer settles or as its sender gives it up part read; in, by
	 * the I/O thread alone.  Read once the session is reaped, when no
	 * sender holds it any more.
	 */
	uvast	      outBundles;
	uvast	      outOctets;
	uvast	      outFailed;
	uvast	      outRefused;
	uvast	      inBundles;
	uvast	      inOctets;
	uvast	      inCancelled;
	ngtcp2_tstamp upSince; /* when the handshake was done. */
} QbclConn;

/*
 * The reconnection backoff of one node.  Without it every bundle offered
 * for a node that cannot be reached dials afresh.  As RFC 9174 4.1 has
 * TCPCLv4 do, each failed dial doubles the wait before the next, up to
 * QBCL_MAX_RECONNECT, and only an established session resets it.
 * Sessions the peer opens are not held back: they carry bundles as soon
 * as they are up.
 */

typedef struct QbclDial
{
	struct QbclDial *next;
	char		 nodeId[QBCL_MAX_NODEID_LEN];
	int		 interval;  /* Current backoff, seconds. */
	time_t		 notBefore; /* No dial before (monotonic s). */
} QbclDial;

struct QbclSession
{
	int	      fd;
	int	      useGso;	   /* UDP_SEGMENT available (TX coalescing). */
	int	      useGro;	   /* UDP_GRO enabled (RX coalescing). */
	QbclConfig    cfg;
	QbclTlsCreds *serverCreds; /* TLS creds for accepted conns. */
	QbclTlsCreds *clientCreds; /* TLS creds for opened conns. */

	/*
	 * One I/O thread services every connection (accepted and opened),
	 * demultiplexed by connection id on one bound socket.  It alone
	 * touches the ngtcp2 connections.
	 */

	pthread_t	ioThread;
	pthread_t	deliverThread;
	int		hasDeliverThread;
	pthread_cond_t	deliverCond;
	QbclRxStream   *readyHead; /* delivery queue. */
	QbclRxStream   *readyTail;
	unsigned char  *rxStage;   /* a batch, copied out of its pages. */
	pthread_mutex_t mutex;
	pthread_cond_t	cond;
	int		running;
	int		releasing; /* Senders must give up. */
	int		wakePipe[2];

	QbclConn     *conns;
	QbclDial     *dials;	       /* Per node, under the mutex. */
	unsigned int  randState;       /* Backoff randomization (4.1). */
	QbclRxOps     rxOps;
	QbclXmitFn    xmitDone;
	ngtcp2_tstamp lastRefusalNote; /* -L memos, at most one a second. */
};

/* Shared state */

/*
 * One I/O thread drives every connection, while sender threads claim
 * connections, publish the ones they dial and wait on them.  So every
 * read and write of the connection list, and of the fields a sender
 * reads (failed, handshakeDone, peerEid, sendBusy and the transmit
 * state), is made under s->mutex - by the I/O thread too, when it
 * writes them; it alone writes most of them, so its own reads need no
 * lock.  The work a walk does on a connection is not made under the
 * lock: it can block for as long as BP takes to acquire a bundle, and
 * writeConn takes the lock itself.  That is safe because only the I/O
 * thread removes a connection, so a walk cannot lose the entry it
 * stands on to anyone but itself; it can miss one prepended after it
 * started, which the next pass picks up.
 */

static QbclConn *firstConn(QbclSession *s)
{
	QbclConn *qc;

	pthread_mutex_lock(&s->mutex);
	qc = s->conns;
	pthread_mutex_unlock(&s->mutex);
	return qc;
}

static QbclConn *nextConn(QbclSession *s, QbclConn *qc)
{
	QbclConn *next;

	pthread_mutex_lock(&s->mutex);
	next = qc->next;
	pthread_mutex_unlock(&s->mutex);
	return next;
}

/* Fail a connection from outside the lock. */

static void failConn(QbclConn *qc)
{
	pthread_mutex_lock(&qc->owner->mutex);
	qc->failed = 1;
	pthread_mutex_unlock(&qc->owner->mutex);
}

static int sendersReleased(QbclSession *s)
{
	int releasing;

	pthread_mutex_lock(&s->mutex);
	releasing = s->releasing;
	pthread_mutex_unlock(&s->mutex);
	return releasing;
}

static int engineRunning(QbclSession *s)
{
	int running;

	pthread_mutex_lock(&s->mutex);
	running = s->running;
	pthread_mutex_unlock(&s->mutex);
	return running;
}

/* Time helpers */

static ngtcp2_tstamp qbclNow(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ngtcp2_tstamp) ts.tv_sec * NGTCP2_SECONDS +
			(ngtcp2_tstamp) ts.tv_nsec;
}

/* Inbound streams */

static void wakeIo(QbclSession *s);

/*
 * The reception slot of an inbound stream, claimed for it on its first
 * octets if claim is set.  NULL if the stream has none (and, claiming,
 * if every slot is taken, which the peer's stream credit rules out).
 */

static QbclRxStream *rxSlot(QbclConn *qc, int64_t id, int claim)
{
	QbclRxStream *rxs;
	int	      i;

	for (i = 0; i < qc->owner->cfg.txWindow; i++)
	{
		if (qc->rx[i].inUse && qc->rx[i].id == id)
		{
			return &qc->rx[i];
		}
	}

	if (!claim)
	{
		return NULL;
	}

	for (i = 0; i < qc->owner->cfg.txWindow; i++)
	{
		rxs = &qc->rx[i];
		if (!rxs->inUse)
		{
			rxs->inUse = 1;
			rxs->state = RX_IDLE;
			rxs->out = 0;
			rxs->fin = 0;
			rxs->aborted = 0;
			rxs->id = id;
			rxs->first = -1;
			rxs->last = -1;
			rxs->lastLen = 0;
			rxs->held = 0;
			rxs->total = 0;
			return rxs;
		}
	}

	return NULL;
}

/* Abandon the bundle on a slot, if any, and free the slot. */

static void rxRelease(QbclConn *qc, QbclRxStream *rxs)
{
	if (rxs->total > 0)
	{
		qc->owner->rxOps.cancel(rxs->acq);
		qc->inCancelled++;
	}

	rxs->inUse = 0;
	rxs->total = 0;
}

/* The pages of a connection's reception pool. */

static int rxPoolPages(const QbclConfig *cfg)
{
	return (cfg->txWindowBytes + QBCL_RX_PAGE - 1) / QBCL_RX_PAGE +
			2 * cfg->txWindow;
}

/* The most octets of a batch: a window, in whole pages. */

static size_t rxBatchMax(const QbclConfig *cfg)
{
	return (size_t) (cfg->window / QBCL_RX_PAGE) * QBCL_RX_PAGE;
}

/*
 * Keep octets that arrived in order on a stream, after those it holds.
 * The pool has room for every octet the peer's credit allows, and ngtcp2
 * lets no more through.  Returns 0, or -1 for no room.
 */

static int rxKeep(QbclConn *qc, QbclRxStream *rxs, const uint8_t *data, size_t len)
{
	size_t n;
	int    page;

	while (len > 0)
	{
		if (rxs->last < 0 || rxs->lastLen == QBCL_RX_PAGE)
		{
			page = qc->rxFree;
			if (page < 0)
			{
				return -1;
			}

			qc->rxFree = qc->rxNext[page];
			qc->rxNext[page] = -1;
			if (rxs->last < 0)
			{
				rxs->first = page;
			}
			else
			{
				qc->rxNext[rxs->last] = page;
			}

			rxs->last = page;
			rxs->lastLen = 0;
		}

		n = (size_t) (QBCL_RX_PAGE - rxs->lastLen);
		if (n > len)
		{
			n = len;
		}

		memcpy(qc->rxPages + (size_t) rxs->last * QBCL_RX_PAGE +
						rxs->lastLen,
				data, n);
		rxs->lastLen += (int) n;
		rxs->held += n;
		qc->rxHeld += n;
		data += n;
		len -= n;
	}

	return 0;
}

/* Give back to the pool up to n pages, the first a stream holds. */

static void rxFreePages(QbclConn *qc, QbclRxStream *rxs, size_t n)
{
	int page;

	while (n > 0 && rxs->first >= 0)
	{
		page = rxs->first;
		if (page == rxs->last)
		{
			rxs->first = -1;
			rxs->last = -1;
			rxs->lastLen = 0;
		}
		else
		{
			rxs->first = qc->rxNext[page];
		}

		qc->rxNext[page] = qc->rxFree;
		qc->rxFree = page;
		n--;
	}
}

/*
 * Abandon what a stream holds and free its slot: the bundle is
 * cancelled, its pages go back to the pool and their credit to the peer
 * (ngtcp2 returns only that of octets it never handed over).  Not while
 * a batch of it is out.
 */

static void rxDrop(QbclConn *qc, QbclRxStream *rxs)
{
	size_t held = rxs->held;

	rxFreePages(qc, rxs, (size_t) -1);
	rxs->held = 0;
	qc->rxHeld -= held;
	if (held > 0)
	{
		ngtcp2_conn_extend_max_offset(qc->conn, (uint64_t) held);
	}

	rxRelease(qc, rxs);
}

/*
 * Let the peer open another stream in place of one spent, which a stream
 * limit needs: it is a budget for the lifetime of the connection, not for
 * concurrency, so without this the peer could only ever send as many
 * bundles as -W count.  The credit goes back in steps of an eighth of -W
 * count, not a stream at a time: each MAX_STREAMS frame is a packet of
 * its own that the peer acknowledges, one more each way for every bundle,
 * on what may be a thin return link.  The peer keeps at least seven
 * eighths of its streams.  Called on the I/O thread.
 */

static void rxGrantStream(QbclConn *qc)
{
	int step = qc->owner->cfg.txWindow / 8;

	if (step < 1)
	{
		step = 1;
	}

	qc->rxSpent++;
	if (qc->rxSpent >= step)
	{
		ngtcp2_conn_extend_max_streams_uni(qc->conn,
				(size_t) qc->rxSpent);
		qc->rxSpent = 0;
	}
}

/*
 * Hand the first len octets a slot holds, and the end of its bundle if
 * fin, to the delivery thread.  Called on the I/O thread with no batch
 * of the slot out.
 */

static void rxQueue(QbclConn *qc, QbclRxStream *rxs, size_t len, int fin)
{
	QbclSession *s = qc->owner;

	pthread_mutex_lock(&s->mutex);
	rxs->conn = qc;
	rxs->jobPage = rxs->first;
	rxs->jobLen = len;
	rxs->jobFin = fin;
	rxs->state = RX_QUEUED;
	rxs->nextReady = NULL;
	if (s->readyTail != NULL)
	{
		s->readyTail->nextReady = rxs;
	}
	else
	{
		s->readyHead = rxs;
	}

	s->readyTail = rxs;
	pthread_cond_signal(&s->deliverCond);
	pthread_mutex_unlock(&s->mutex);
}

/*
 * Hand the delivery thread a batch of what a stream holds: a window, or
 * all of it where less is held, then with the FIN if that has come.  A
 * batch that takes the last page seals it, so that what arrives next
 * starts a page of its own: the delivery thread reads this one.
 */

static void rxBatch(QbclConn *qc, QbclRxStream *rxs)
{
	size_t len = rxs->held;

	if (len > rxBatchMax(&qc->owner->cfg))
	{
		len = rxBatchMax(&qc->owner->cfg);
	}

	if (len == rxs->held)
	{
		rxs->lastLen = QBCL_RX_PAGE;
	}

	rxs->held -= len;
	qc->rxHeld -= len;
	rxs->out = 1;
	qc->rxOut++;
	rxQueue(qc, rxs, len, rxs->fin && rxs->held == 0);
}

/*
 * Hand over a stream's next batch if one is due and none is out: once a
 * window is held, or once the FIN has come.
 */

static void rxPump(QbclConn *qc, QbclRxStream *rxs)
{
	if (!rxs->out && !rxs->aborted &&
			(rxs->fin || rxs->held >= rxBatchMax(&qc->owner->cfg)))
	{
		rxBatch(qc, rxs);
	}
}

/*
 * A stream's octets wait until it holds a window of them, but the peer
 * may run out of credit first, on one stream or across several, with
 * none of them holding a window: then nothing would be delivered, no
 * credit come back, and the connection would stall.  So once less than a
 * window of the connection's credit is left and no batch is out that
 * would bring some back, every stream hands over what it holds.
 */

static void rxFlush(QbclConn *qc)
{
	QbclSession  *s = qc->owner;
	QbclRxStream *rxs;
	int	      i;

	if (qc->rxOut > 0 || qc->rxHeld == 0 ||
			qc->rxHeld + rxBatchMax(&s->cfg) <=
					(size_t) s->cfg.txWindowBytes)
	{
		return;
	}

	for (i = 0; i < s->cfg.txWindow; i++)
	{
		rxs = &qc->rx[i];
		if (rxs->inUse && !rxs->aborted && rxs->held > 0)
		{
			rxBatch(qc, rxs);
		}
	}
}

/*
 * Take a connection's batches off the delivery queue, so that it can be
 * released.  Returns 1 if the delivery thread holds one of them, when
 * the connection must be kept until it is done.  Called with the mutex.
 */

static int rxRetract(QbclSession *s, QbclConn *qc)
{
	QbclRxStream **pp = &s->readyHead;
	int	       busy = 0;
	int	       i;

	s->readyTail = NULL;
	while (*pp != NULL)
	{
		if ((*pp)->conn == qc)
		{
			(*pp)->state = RX_IDLE;
			*pp = (*pp)->nextReady;
			continue;
		}

		s->readyTail = *pp;
		pp = &(*pp)->nextReady;
	}

	for (i = 0; i < s->cfg.txWindow; i++)
	{
		if (qc->rx[i].inUse && qc->rx[i].state == RX_DELIVERING)
		{
			busy = 1;
		}
	}

	return busy;
}

/*
 * Take back the batches the delivery thread is done with: free their
 * pages and return their flow-control credit, release the slot of a
 * bundle that has ended, hand over the next batch of one that goes on,
 * and fail the connection if a delivery failed.  Runs on the I/O thread.
 */

static void rxTakeBack(QbclConn *qc)
{
	QbclSession  *s = qc->owner;
	QbclRxStream *rxs;
	int	      i;
	int	      done;

	for (i = 0; i < s->cfg.txWindow; i++)
	{
		rxs = &qc->rx[i];
		if (!rxs->inUse || !rxs->out)
		{
			continue;
		}

		pthread_mutex_lock(&s->mutex);
		done = (rxs->state == RX_DELIVERED);
		if (done)
		{
			rxs->state = RX_IDLE;
		}

		pthread_mutex_unlock(&s->mutex);
		if (!done)
		{
			continue;
		}

		rxs->out = 0;
		qc->rxOut--;
		if (rxs->result < 0)
		{
			failConn(qc);
			continue;
		}

		rxFreePages(qc, rxs,
				(rxs->jobLen + QBCL_RX_PAGE - 1) / QBCL_RX_PAGE);
		ngtcp2_conn_extend_max_offset(qc->conn, (uint64_t) rxs->jobLen);
		if (rxs->jobFin)
		{
			/* The stream is spent, its bundle delivered. */

			qc->inBundles++;
			qc->inOctets += (uvast) rxs->total;
			rxs->total = 0; /* Delivered: no cancel. */
			rxRelease(qc, rxs);
			rxGrantStream(qc);
			continue;
		}

		if (rxs->aborted)
		{
			rxDrop(qc, rxs);
			rxGrantStream(qc);
			continue;
		}

		if (!rxs->fin)
		{
			ngtcp2_conn_extend_max_stream_offset(qc->conn, rxs->id,
					(uint64_t) rxs->jobLen);
		}

		rxPump(qc, rxs);
	}

	rxFlush(qc);
}

/*
 * Copy a batch out of its pages, which the delivery thread reads but the
 * I/O thread does not change until the batch is taken back - except the
 * link from its last page, which is not followed.
 */

static void rxGather(const QbclConn *qc, int page, size_t len, unsigned char *to)
{
	size_t n;

	for (;;)
	{
		n = len < QBCL_RX_PAGE ? len : QBCL_RX_PAGE;
		memcpy(to, qc->rxPages + (size_t) page * QBCL_RX_PAGE, n);
		to += n;
		len -= n;
		if (len == 0)
		{
			return;
		}

		page = qc->rxNext[page];
	}
}

/*
 * The delivery thread: hands each queued batch to the bundle agent,
 * which may wait for reception space, while the I/O thread goes on.
 */

static void *engineDeliver(void *parm)
{
	QbclSession  *s = parm;
	QbclRxStream *rxs;
	QbclConn     *qc;
	int	      page;
	size_t	      len;
	int	      fin;
	int	      rc;

	pthread_mutex_lock(&s->mutex);
	for (;;)
	{
		while (s->running && s->readyHead == NULL)
		{
			pthread_cond_wait(&s->deliverCond, &s->mutex);
		}

		if (!s->running)
		{
			break;
		}

		rxs = s->readyHead;
		s->readyHead = rxs->nextReady;
		if (s->readyHead == NULL)
		{
			s->readyTail = NULL;
		}

		rxs->state = RX_DELIVERING;
		qc = rxs->conn;
		page = rxs->jobPage;
		len = rxs->jobLen;
		fin = rxs->jobFin;
		pthread_mutex_unlock(&s->mutex);

		rc = 0;
		if (len > 0)
		{
			rxGather(qc, page, len, s->rxStage);
			rc = s->rxOps.append(rxs->acq, s->rxStage, (int) len);
		}

		if (rc == 0 && fin)
		{
			rc = s->rxOps.end(rxs->acq);
		}

		pthread_mutex_lock(&s->mutex);
		rxs->result = rc;
		rxs->state = RX_DELIVERED;
		pthread_mutex_unlock(&s->mutex);
		wakeIo(s);
		pthread_mutex_lock(&s->mutex);
	}

	pthread_mutex_unlock(&s->mutex);
	return NULL;
}

/*
 * Give a connection its reception pool and contexts, and its transmit
 * slots and ring, when it is set up, so that what it holds does not grow
 * with what is sent either way.
 */

uvast qbclConnFootprint(const QbclConfig *cfg)
{
	return (uvast) sizeof(QbclConn) +
			(uvast) cfg->txWindow *
			(sizeof(QbclTxSlot) + sizeof(QbclRxStream)) +
			(uvast) rxPoolPages(cfg) * (QBCL_RX_PAGE + sizeof(int)) +
			(uvast) cfg->txWindowBytes;
}

static int allocRx(QbclConn *qc)
{
	QbclSession *s = qc->owner;
	size_t	     size;
	int	     pages;
	int	     i;

	size = sizeof(QbclTxSlot) * (size_t) s->cfg.txWindow;
	qc->tx = MTAKE(size);
	qc->txRing = MTAKE(s->cfg.txWindowBytes);
	size = sizeof(QbclRxStream) * (size_t) s->cfg.txWindow;
	qc->rx = MTAKE(size);
	if (qc->tx == NULL || qc->txRing == NULL || qc->rx == NULL)
	{
		putErrmsg("qbcla: no memory for a connection's window.",
				itoa(s->cfg.txWindowBytes));
		return -1;
	}

	memset(qc->tx, 0, sizeof(QbclTxSlot) * (size_t) s->cfg.txWindow);
	memset(qc->rx, 0, size);
	pages = rxPoolPages(&s->cfg);
	qc->rxPages = MTAKE((size_t) pages * QBCL_RX_PAGE);
	qc->rxNext = MTAKE(sizeof(int) * (size_t) pages);
	if (qc->rxPages == NULL || qc->rxNext == NULL)
	{
		putErrmsg("qbcla: no memory for a reception pool.",
				itoa(s->cfg.txWindowBytes));
		return -1;
	}

	for (i = 0; i < pages; i++)
	{
		qc->rxNext[i] = (i + 1 < pages) ? i + 1 : -1;
	}

	qc->rxFree = 0;
	for (i = 0; i < s->cfg.txWindow; i++)
	{
		qc->rx[i].acq = s->rxOps.open(s->rxOps.user);
		if (qc->rx[i].acq == NULL)
		{
			putErrmsg("qbcla: can't open a reception context.", NULL);
			return -1;
		}
	}

	return 0;
}

static void freeRx(QbclConn *qc)
{
	QbclSession *s = qc->owner;
	int	     i;

	if (qc->tx != NULL)
	{
		MRELEASE(qc->tx);
		qc->tx = NULL;
	}

	if (qc->txRing != NULL)
	{
		MRELEASE(qc->txRing);
		qc->txRing = NULL;
	}

	if (qc->rxPages != NULL)
	{
		MRELEASE(qc->rxPages);
		qc->rxPages = NULL;
	}

	if (qc->rxNext != NULL)
	{
		MRELEASE(qc->rxNext);
		qc->rxNext = NULL;
	}

	if (qc->rx == NULL)
	{
		return;
	}

	for (i = 0; i < s->cfg.txWindow; i++)
	{
		if (qc->rx[i].inUse)
		{
			rxRelease(qc, &qc->rx[i]);
		}

		if (qc->rx[i].acq != NULL)
		{
			s->rxOps.close(qc->rx[i].acq);
			qc->rx[i].acq = NULL;
		}
	}

	MRELEASE(qc->rx);
	qc->rx = NULL;
}

/* ngtcp2 callbacks */

static ngtcp2_conn *getConnRef(ngtcp2_crypto_conn_ref *ref)
{
	QbclConn *qc = ref->user_data;

	return qc->conn;
}

static void randCb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
	(void) rand_ctx;
	oK(qbclTlsRand(dest, destlen));
}

static int getNewCidCb(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token,
		size_t cidlen, void *user_data)
{
	(void) conn;
	(void) user_data;
	if (qbclTlsRand(cid->data, cidlen) != 0)
	{
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	cid->datalen = cidlen;
	if (qbclTlsRand(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 0)
	{
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	return 0;
}

/*
 * The handshake is the whole of a Qubicle session set-up.  Learn who the
 * peer is from its certificate, which is the only place Qubicle names it,
 * and hold a connection this node opened to the claim its plan makes: a
 * peer that authenticates as some other node is not the node the bundles
 * were routed to, so the connection is failed rather than used.
 */

/*
 * host and port as a duct names them, "host:port", with an IPv6 address
 * in brackets, since its own colons would otherwise run into the port's.
 */

static void qbclHostPort(char *buf, int len, const char *host, int port)
{
	if (strchr(host, ':') != NULL)
	{
		isprintf(buf, len, "[%s]:%d", host, port);
	}
	else
	{
		isprintf(buf, len, "%s:%d", host, port);
	}
}

/*
 * The peer's address and port, as host:port or [host]:port, into buf;
 * "?" if it cannot be had.
 */

static void connAddress(QbclConn *qc, char *buf, int len)
{
	char host[QBCL_MAX_HOST_LEN];
	char port[8];
	int  portNbr;

	if (getnameinfo((struct sockaddr *) &qc->remote, qc->remoteLen, host,
			    sizeof(host), port, sizeof(port),
			    NI_NUMERICHOST | NI_NUMERICSERV) != 0 ||
			contribParseInt(port, 0, 65535, &portNbr) < 0)
	{
		istrcpy(buf, "?", len);
	}
	else
	{
		qbclHostPort(buf, len, host, portNbr);
	}
}

/*
 * A node ID as the log names it, into buf of size octets: an ipn node
 * of the default allocator by its number, as the log always has ("node
 * 2"), any other node ID as it is ("node dtn://node2/"), and none as
 * "unnamed".  Returns buf.
 */

static const char *nodeName(const char *nodeId, char *buf, size_t size)
{
	uint64_t allocator;
	uint64_t node;

	if (nodeId == NULL || nodeId[0] == '\0')
	{
		istrcpy(buf, "unnamed", size);
	}
	else if (tcpv4NodeIdIpn(nodeId, &allocator, &node) && allocator == 0)
	{
		isprintf(buf, size, "%llu", (unsigned long long) node);
	}
	else
	{
		istrcpy(buf, nodeId, size);
	}

	return buf;
}

/*
 * The node a connection is with, as the log names it, into buf: the one
 * its peer's certificate names, else the one the plan expected there.
 * Called on the I/O thread, which alone writes either.
 */

static const char *connNodeName(const QbclConn *qc, char *buf, size_t size)
{
	return nodeName(qc->peerEid[0] != '\0' ? qc->peerEid : qc->expectNode,
			buf, size);
}

static int handshakeDoneCb(ngtcp2_conn *conn, void *user_data)
{
	QbclConn    *qc = user_data;
	QbclSession *s = qc->owner;
	char	     memoBuf[QBCL_MAX_HOST_LEN + 2 * QBCL_MAX_NODEID_LEN + 160];
	char	     peerEid[QBCL_MAX_NODEID_LEN];
	char	     peerName[QBCL_MAX_NODEID_LEN];
	char	     expectName[QBCL_MAX_NODEID_LEN];

	(void) conn;

	if (qbclTlsPeerNodeId(qc->tls, peerEid, sizeof(peerEid)) == 0)
	{
		int  verified = 0;
		char where[QBCL_MAX_HOST_LEN + 8];

		if (s->cfg.nodeIdPolicy != QBCL_POL_NONE)
		{
			verified = qbclTlsPeerVerified(qc->tls);
		}

		/* Senders read the node ID, so it is written under the lock. */

		pthread_mutex_lock(&s->mutex);
		istrcpy(qc->peerEid, peerEid, sizeof(qc->peerEid));
		qc->authenticated = verified;
		qc->inboundOnly = !qc->clientRole && !verified &&
				s->cfg.nodeIdPolicy != QBCL_POL_NONE;
		pthread_mutex_unlock(&s->mutex);
		isprintf(memoBuf, sizeof(memoBuf), "[i] qbcl: peer is '%s'%s.",
				qc->peerEid,
				verified ? ", authenticated" :
						s->cfg.nodeIdPolicy ==
								QBCL_POL_NONE ?
					   ", as it claims (-E none)" :
					   ", not authenticated");
		writeMemo(memoBuf);
		connAddress(qc, where, sizeof(where));
		if (qc->inboundOnly)
		{
			isprintf(memoBuf, sizeof(memoBuf),
					"[?] qbcl: the certificate of %s does not "
					"verify, so its session only receives: "
					"bundles for '%s' are not sent over it.",
					where, qc->peerEid);
			writeMemo(memoBuf);
		}
		else if (qc->clientRole && !verified &&
				s->cfg.nodeIdPolicy == QBCL_POL_PREFER)
		{
			isprintf(memoBuf, sizeof(memoBuf),
					"[?] qbcl: the certificate of %s does not "
					"verify; sending to '%s' unauthenticated "
					"(-E prefer).",
					where, qc->peerEid);
			writeMemo(memoBuf);
		}
	}

	/*
	 * A connection accepted past -L is refused now that it can be told
	 * why: an application close needs the handshake's keys.
	 */

	if (qc->busy)
	{
		char host[QBCL_MAX_HOST_LEN];

		if (getnameinfo((struct sockaddr *) &qc->remote, qc->remoteLen,
				    host, sizeof(host), NULL, 0,
				    NI_NUMERICHOST) != 0)
		{
			istrcpy(host, "?", sizeof(host));
		}

		isprintf(memoBuf, sizeof(memoBuf),
				"[?] qbcl: refusing a session from %s, too many "
				"sessions open (-L %d).",
				host, s->cfg.maxSessions);
		writeMemo(memoBuf);
		pthread_mutex_lock(&s->mutex);
		qc->failed = 1;
		pthread_mutex_unlock(&s->mutex);
		return 0;
	}

	/*
	 * A connection this node opened is for the node the plan routes to
	 * the address dialled.  A peer that names another node is not that
	 * node, whatever -n says: bundles sent over the connection would go
	 * to the wrong node.  So the session is ended, and the dial counts
	 * as failed.  A peer that names no node can only be trusted under
	 * -E none.  Two spellings of one ipn node ID name the same node;
	 * node IDs of any other scheme must be spelled alike.
	 */

	if (qc->clientRole && qc->expectNode[0] != '\0' &&
			!tcpv4NodeIdMatches(qc->peerEid, qc->expectNode) &&
			(qc->peerEid[0] != '\0' ||
					s->cfg.nodeIdPolicy != QBCL_POL_NONE))
	{
		char where[QBCL_MAX_HOST_LEN + 8];

		qbclHostPort(where, sizeof(where), qc->peerHost, qc->peerPort);
		nodeName(qc->expectNode, expectName, sizeof(expectName));
		if (qc->peerEid[0] != '\0')
		{
			isprintf(memoBuf, sizeof(memoBuf),
					"[?] qbcl: %s is node %s, not node %s, "
					"which the plan routes there; ending the "
					"session.",
					where,
					nodeName(qc->peerEid, peerName,
							sizeof(peerName)),
					expectName);
		}
		else
		{
			isprintf(memoBuf, sizeof(memoBuf),
					"[?] qbcl: %s names no node, not node %s, "
					"which the plan routes there; ending the "
					"session.",
					where, expectName);
		}

		writeMemo(memoBuf);
		pthread_mutex_lock(&s->mutex);
		qc->wrongNode = 1;
		qc->failed = 1;
		pthread_mutex_unlock(&s->mutex);
		return 0;
	}

	qc->upSince = qbclNow();
	pthread_mutex_lock(&s->mutex);
	qc->handshakeDone = 1;
	pthread_mutex_unlock(&s->mutex);
	return 0;
}

/*
 * A stream carries exactly one bundle: keep its octets and hand them to
 * the BPA a batch at a time, the last with the FIN.  Delivery waits while
 * ZCO reception space is exhausted, on the delivery thread, and what is
 * kept meanwhile is not returned as credit, which lets QUIC flow control
 * backpressure the peer.
 */

static int recvStreamDataCb(ngtcp2_conn *conn, uint32_t flags,
		int64_t stream_id, uint64_t offset, const uint8_t *data,
		size_t datalen, void *user_data, void *stream_user_data)
{
	QbclConn     *qc = user_data;
	QbclSession  *s = qc->owner;
	QbclRxStream *rxs;

	(void) conn;
	(void) offset;
	(void) stream_user_data;

	rxs = rxSlot(qc, stream_id, 1);
	if (rxs == NULL)
	{
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	if (flags & NGTCP2_STREAM_DATA_FLAG_FIN)
	{
		rxs->fin = 1;
	}

	if (datalen > s->cfg.mru || rxs->total > s->cfg.mru - datalen)
	{
		writeMemoNote("[?] qbcl: bundle exceeds the MRU",
				itoa((int) (s->cfg.mru > INT_MAX ? INT_MAX :
								   s->cfg.mru)));
		qc->protoError = 1;
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	if (rxKeep(qc, rxs, data, datalen) < 0)
	{
		return NGTCP2_ERR_CALLBACK_FAILURE; /* Beyond its credit. */
	}

	rxs->total += datalen;
	if (rxs->fin && rxs->total == 0)
	{
		/* An empty stream: no bundle, so just free its slot. */

		rxRelease(qc, rxs);
		rxGrantStream(qc);
		return 0;
	}

	rxPump(qc, rxs);
	rxFlush(qc);
	return 0;
}

/*
 * The peer has acknowledged octets of a bundle we are sending, which
 * ngtcp2 reports in order; the transfer is complete once the whole
 * stream is acknowledged.  A stream's user data is its transfer's slot,
 * which a stream that has ended may no longer hold.
 */

static int ackedOffsetCb(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
		uint64_t datalen, void *user_data, void *stream_user_data)
{
	QbclConn    *qc = user_data;
	QbclSession *s = qc->owner;
	QbclTxSlot  *slot = stream_user_data;

	(void) conn;
	(void) offset;

	pthread_mutex_lock(&s->mutex);
	if (slot != NULL && slot->inUse && slot->stream == stream_id)
	{
		slot->acked += datalen;
		if (datalen > 0)
		{
			qc->txProgress = qbclNow();
		}
	}

	pthread_mutex_unlock(&s->mutex);
	return 0;
}

/*
 * Registered only to stop ngtcp2 from extending the stream limit on its
 * own (it does so for streams it opened without telling the application);
 * credit is granted where the bundle ends, so that it is granted once.
 */

static int streamOpenCb(ngtcp2_conn *conn, int64_t stream_id, void *user_data)
{
	(void) conn;
	(void) stream_id;
	(void) user_data;
	return 0;
}

/*
 * An inbound stream that ends before its FIN was aborted: discard the
 * partial bundle and return the credit of what it held, and the stream
 * credit the FIN path would have returned.
 * Our own stream ending means the bundle was carried (a clean close
 * implies every octet and the FIN were acknowledged) unless the peer
 * cancelled it, which fails that transfer alone.
 */

static int streamCloseCb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
		uint64_t app_error_code, void *user_data, void *stream_user_data)
{
	QbclConn    *qc = user_data;
	QbclSession *s = qc->owner;

	(void) app_error_code;

	if (!ngtcp2_conn_is_local_stream(conn, stream_id))
	{
		QbclRxStream *rxs = rxSlot(qc, stream_id, 0);

		if (rxs != NULL && !rxs->fin)
		{
			rxs->aborted = 1;
			if (!rxs->out)
			{
				rxDrop(qc, rxs);
				rxGrantStream(qc);
			}
		}

		return 0;
	}

	pthread_mutex_lock(&s->mutex);
	{
		QbclTxSlot *slot = stream_user_data;

		if (slot != NULL && slot->inUse && slot->stream == stream_id)
		{
			if (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET)
			{
				slot->cancelled = 1;
			}
			else
			{
				slot->acked = slot->len;
			}
		}
	}

	pthread_mutex_unlock(&s->mutex);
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
	cb->stream_open = streamOpenCb;
	cb->recv_stream_data = recvStreamDataCb;
	cb->acked_stream_data_offset = ackedOffsetCb;
	cb->stream_close = streamCloseCb;
	cb->rand = randCb;
	cb->get_new_connection_id = getNewCidCb;
}

/*
 * Bundles travel on unidirectional streams only, so no bidirectional
 * stream is ever opened.  A peer may have as many streams open at once
 * as -W count, and as many octets unreturned as -W bytes, the size of the
 * connection's reception pool: on one stream or spread over many, so
 * that one bundle may have the whole of it.
 */

static void defaultTransportParams(const QbclConfig *cfg,
		ngtcp2_transport_params		    *params)
{
	ngtcp2_transport_params_default(params);
	params->initial_max_streams_uni = (uint64_t) cfg->txWindow;
	params->initial_max_streams_bidi = 0;
	params->initial_max_stream_data_uni = (uint64_t) cfg->txWindowBytes;
	params->initial_max_data = (uint64_t) cfg->txWindowBytes;
	params->max_idle_timeout = (ngtcp2_tstamp) cfg->idleSec * NGTCP2_SECONDS;

	/* -a packets:ms longer than max_ack_delay: the peer must know, for
	 * its probe timeout, and ngtcp2 waits no longer than it says. */
	if ((ngtcp2_duration) cfg->ackDelayMs * NGTCP2_MILLISECONDS >
			params->max_ack_delay)
	{
		params->max_ack_delay = (ngtcp2_duration) cfg->ackDelayMs *
				NGTCP2_MILLISECONDS;
	}
}

/*
 * The ACK delay is a setting of an ngtcp2 patched for it, whose settings
 * are at version 6 (stock ngtcp2 stops at 5).
 */
int qbclAckDelayAvailable(void)
{
#ifdef NGTCP2_SETTINGS_V6
	return 1;
#else
	return 0;
#endif
}

/*
 * The congestion controller -G chose.  ngtcp2 before 1.0 had BBR v1
 * and v2 side by side, as BBR and BBR2; 1.0 dropped v1 and kept the v2
 * line, under the name BBR, so -G bbr takes v2 either way.  Cruise,
 * Hybla and open loop are in an ngtcp2 that defines NGTCP2_CC_ALGO_CRUISE,
 * NGTCP2_CC_ALGO_HYBLA or NGTCP2_CC_ALGO_OPEN_LOOP as a macro, as one
 * patched for them does; qbcla takes each only then (qbclCcAvailable).
 */

int qbclCcAvailable(int ccAlgo)
{
	switch (ccAlgo)
	{
	case QBCL_CC_CUBIC:
	case QBCL_CC_RENO:
	case QBCL_CC_BBR:
		return 1;

#ifdef NGTCP2_CC_ALGO_CRUISE
	case QBCL_CC_CRUISE:
		return 1;
#endif

#ifdef NGTCP2_CC_ALGO_HYBLA
	case QBCL_CC_HYBLA:
		return 1;
#endif

#ifdef NGTCP2_CC_ALGO_OPEN_LOOP
	case QBCL_CC_OPENLOOP:
		return 1;
#endif

	default:
		return 0;
	}
}

static ngtcp2_cc_algo ccAlgo(const QbclConfig *cfg)
{
	switch (cfg->ccAlgo)
	{
	case QBCL_CC_RENO:
		return NGTCP2_CC_ALGO_RENO;

	case QBCL_CC_BBR:
#if NGTCP2_VERSION_NUM < 0x010000
		return NGTCP2_CC_ALGO_BBR2;
#else
		return NGTCP2_CC_ALGO_BBR;
#endif

#ifdef NGTCP2_CC_ALGO_CRUISE
	case QBCL_CC_CRUISE:
		return NGTCP2_CC_ALGO_CRUISE;
#endif

#ifdef NGTCP2_CC_ALGO_HYBLA
	case QBCL_CC_HYBLA:
		return NGTCP2_CC_ALGO_HYBLA;
#endif

#ifdef NGTCP2_CC_ALGO_OPEN_LOOP
	case QBCL_CC_OPENLOOP:
		return NGTCP2_CC_ALGO_OPEN_LOOP;
#endif

	default:
		return NGTCP2_CC_ALGO_CUBIC;
	}
}

/*
 * Wire the ngtcp2 conn-ref (used by the crypto layer to recover the
 * ngtcp2_conn) and create the backend TLS session, which logs what it
 * finds of the peer's certificate under the peer's address.
 */

static int setupTls(QbclSession *s, QbclConn *qc, int isServer)
{
	char where[QBCL_MAX_HOST_LEN + 8];

	connAddress(qc, where, sizeof(where));
	qc->connRef.get_conn = getConnRef;
	qc->connRef.user_data = qc;
	qc->tls = qbclTlsConnNew(&s->cfg,
			isServer ? s->serverCreds : s->clientCreds, &qc->connRef,
			isServer, isServer ? NULL : qc->peerHost, where);
	return qc->tls == NULL ? -1 : 0;
}

/* Packet I/O */

/*
 * The transfer whose octets go out next: the oldest that has a stream,
 * octets read in and not yet written, and is not flow-controlled.  cur
 * is the one chosen last, which stays the choice until it has nothing
 * to write, so that the slots are not searched for every packet.  Called
 * with the mutex.
 */

static QbclTxSlot *txNextData(QbclConn *qc, QbclTxSlot *cur)
{
	QbclTxSlot *slot;
	QbclTxSlot *best = NULL;
	int	    i;

	if (cur != NULL && cur->inUse && cur->stream >= 0 && !cur->fin &&
			!cur->blocked && !cur->cancelled &&
			cur->off < cur->filled)
	{
		return cur;
	}

	for (i = 0; i < qc->owner->cfg.txWindow; i++)
	{
		slot = &qc->tx[i];
		if (slot->inUse && slot->stream >= 0 && !slot->fin &&
				!slot->blocked && !slot->cancelled &&
				slot->off < slot->filled &&
				(best == NULL || slot->seq < best->seq))
		{
			best = slot;
		}
	}

	return best;
}

/*
 * Have ngtcp2 pace the packets a pass sent at ts: until the instant it
 * sets from them, it writes no more than ACKs.  ngtcp2 before 0.14 sets
 * it at the congestion window per smoothed RTT, and before the first
 * RTT sample that is the 333 ms initial RTT: a 1200-octet Initial held
 * the next packet back until some 22 ms after it, the client's Finished
 * among them, so every new session waited that long on the loopback.
 * ngtcp2 0.14 and later pace at the window per millisecond until they
 * have a sample.  Here, until then, the instant is set from a time long
 * past, so the handshake is not held back.
 */

static void pacePass(QbclConn *qc, ngtcp2_tstamp ts)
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

/*
 * Write the packets ngtcp2 has for this connection, offering it the
 * octets of the bundles in flight, oldest first, until each bundle plus
 * FIN has been serialized - but at most one send quantum per pass, and
 * then let ngtcp2 set when the next packet may go, so that packets leave
 * at the congestion controller's rate rather than a window's worth in
 * one burst.  A packet that one bundle's octets do not fill - its tail,
 * all of a small bundle, or what its flow-control credit allows - takes
 * the next bundle's too, so that bundles do not each cost a packet.
 * Runs on the I/O thread.
 */

static int writeConn(QbclConn *qc)
{
	QbclSession	   *s = qc->owner;
	QbclTxBatch	    batch;
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	QbclTxSlot	   *cur = NULL;
	int		    i;
	int		    rc = 0;
	size_t		    quantum = ngtcp2_conn_get_send_quantum(qc->conn);
	size_t		    sent = 0;
	ngtcp2_tstamp	    ts = qbclNow();

	qbclTxBatchInit(&batch, s->fd, &s->useGso,
			(struct sockaddr *) &qc->remote, qc->remoteLen);
	pthread_mutex_lock(&s->mutex);
	for (i = 0; i < s->cfg.txWindow; i++)
	{
		qc->tx[i].blocked = 0;
	}

	pthread_mutex_unlock(&s->mutex);
	for (;;)
	{
		ngtcp2_vec   datav;
		ngtcp2_vec  *pv = NULL;
		size_t	     pvcnt = 0;
		int64_t	     streamId = -1;
		uint32_t     flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
		ngtcp2_ssize pdatalen = -1;
		ngtcp2_ssize nwrite;
		size_t	     cap = (size_t) s->cfg.txWindowBytes;

		ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
				qc->localLen, (struct sockaddr *) &qc->remote,
				qc->remoteLen, NULL);

		pthread_mutex_lock(&s->mutex);
		cur = txNextData(qc, cur);
		if (cur != NULL)
		{
			size_t at = (size_t) ((cur->base + cur->off) %
					(uint64_t) cap);
			size_t run = (size_t) (cur->filled - cur->off);

			/*
			 * The octets read into the ring and not yet
			 * written, up to its end: what lies past the end
			 * is written on the next pass, from the start.
			 */

			if (run > cap - at)
			{
				run = cap - at;
			}

			streamId = cur->stream;
			datav.base = qc->txRing + at;
			datav.len = run;
			pv = &datav;
			pvcnt = 1;

			/*
			 * The bundle is the whole stream, so the write
			 * that takes its last octet carries FIN; ngtcp2
			 * sets it on the frame that takes that octet.
			 * With MORE, ngtcp2 leaves a packet these octets
			 * do not fill open for another stream's.
			 */

			flags = NGTCP2_WRITE_STREAM_FLAG_MORE;
			if (cur->off + run == cur->len)
			{
				flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
			}
		}

		pthread_mutex_unlock(&s->mutex);

		/*
		 * Make room for the next packet (may flush the batch),
		 * then let ngtcp2 produce it into the batch buffer.  While
		 * a packet is left open (NGTCP2_ERR_WRITE_MORE) nothing is
		 * committed, so it stays where it is, as ngtcp2 needs.
		 */

		rc = qbclTxBatchReserve(&batch);
		if (rc != 0)
		{
			break;
		}

		nwrite = ngtcp2_conn_writev_stream(qc->conn, &ps.path, &pi,
				qbclTxBatchTail(&batch), qbclTxBatchLimit(&batch),
				&pdatalen, flags, streamId, pv, pvcnt, ts);
		if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
				nwrite == NGTCP2_ERR_STREAM_SHUT_WR)
		{
			/*
			 * The peer's flow-control window is full; keep
			 * sending the connection's other bundles and
			 * frames, in the packet left open if there is one,
			 * and offer this one again on a later pass, once
			 * the peer has enlarged the window.
			 */

			if (cur != NULL)
			{
				pthread_mutex_lock(&s->mutex);
				cur->blocked = 1;
				pthread_mutex_unlock(&s->mutex);
			}

			continue;
		}

		if (nwrite < 0 && nwrite != NGTCP2_ERR_WRITE_MORE)
		{
			writeMemoNote("[?] qbcl: writev_stream failed",
					(char *) (uintptr_t) ngtcp2_strerror((int)
									nwrite));
			failConn(qc);
			return -1;
		}

		if (pdatalen >= 0 && cur != NULL)
		{
			pthread_mutex_lock(&s->mutex);
			cur->off += (uint64_t) pdatalen;
			if (cur->off >= cur->len)
			{
				/*
				 * All the octets given were serialized,
				 * so ngtcp2 set FIN on the frame.
				 */

				cur->fin = 1;
			}

			pthread_mutex_unlock(&s->mutex);
		}

		if (nwrite == NGTCP2_ERR_WRITE_MORE)
		{
			/*
			 * The packet has room for more: offer the next
			 * bundle's octets, or none, which closes it.
			 */

			continue;
		}

		if (nwrite == 0)
		{
			/*
			 * Nothing more to send, or not yet (pacing): flush
			 * the batch.
			 */

			rc = qbclTxBatchFlush(&batch);
			break;
		}

		rc = qbclTxBatchCommit(&batch, (size_t) nwrite);
		if (rc != 0)
		{
			break;
		}

		sent += (size_t) nwrite;
		if (sent >= quantum)
		{
			rc = qbclTxBatchFlush(&batch);
			break;
		}
	}

	/*
	 * Pace what follows: from what this pass sent, ngtcp2 sets when the
	 * next packet may go, and until then writes no more than ACKs.  Its
	 * expiry includes that instant, so the I/O loop wakes for it.
	 */

	pacePass(qc, ts);
	if (rc < 0)
	{
		failConn(qc);
		return -1;
	}

	return 0;
}

/*
 * Terminate the session (draft section 4.4): one CONNECTION_CLOSE frame
 * carrying the Qubicle application error code.  Must not be called from
 * an ngtcp2 callback.
 */

static void closeConn(QbclConn *qc, uint64_t code, const char *reason)
{
	QbclSession	   *s = qc->owner;
	uint8_t		    buf[QBCL_MAX_UDP];
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	QbclCcErr	    ccerr;
	ngtcp2_ssize	    n;

	if (qc->closeSent || qc->conn == NULL)
	{
		return;
	}

	qc->closeSent = 1;
	qbclCcErrApp(&ccerr, code, reason);
	ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
			qc->localLen, (struct sockaddr *) &qc->remote,
			qc->remoteLen, NULL);
	n = ngtcp2_conn_write_connection_close(qc->conn, &ps.path, &pi, buf,
			sizeof(buf), &ccerr, qbclNow());
	if (n > 0)
	{
		oK(sendto(s->fd, buf, (size_t) n, 0,
				(struct sockaddr *) &qc->remote, qc->remoteLen));
	}
}

/* Send a failed connection's peer the close it is owed, if any. */

static void closeFailedConn(QbclConn *qc)
{
	if (qc->protoError)
	{
		closeConn(qc, QBCL_PROTOCOL_ERROR, NULL);
	}
	else if (qc->busy)
	{
		closeConn(qc, QBCL_NO_ERROR, QBCL_BUSY_REASON);
	}
	else if (qc->idled)
	{
		closeConn(qc, QBCL_NO_ERROR, QBCL_IDLE_REASON);
	}
	else if (qc->wrongNode || qc->stalled)
	{
		closeConn(qc, QBCL_NO_ERROR, NULL);
	}
}

static int feedConn(QbclConn *qc, const uint8_t *pkt, size_t pktlen)
{
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info	    pi;
	int		    rc;

	memset(&pi, 0, sizeof(pi));
	ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
			qc->localLen, (struct sockaddr *) &qc->remote,
			qc->remoteLen, NULL);

	rc = ngtcp2_conn_read_pkt(qc->conn, &ps.path, &pi, pkt, pktlen,
			qbclNow());
	if (rc == NGTCP2_ERR_DRAINING)
	{
		/* The peer closed the connection: no failure of ours. */

		QbclCcErr ccerr;
		char	  note[64];

		qbclConnCcErr(qc->conn, &ccerr);
		isprintf(note, sizeof note, "code %llu%s%.*s",
				(unsigned long long) ccerr.error_code,
				ccerr.reasonlen > 0 ? ", " : "",
				(int) (ccerr.reasonlen < 32 ? ccerr.reasonlen :
							      32),
				ccerr.reason ? (char *) ccerr.reason : "");
		writeMemoNote("[i] qbcl: peer closed the session", note);
		failConn(qc);
		return -1;
	}

	if (rc != 0)
	{
		/*
		 * Include the peer's CONNECTION_CLOSE reason: for a TLS
		 * handshake failure this is a CRYPTO_ERROR (0x0100 + alert)
		 * in ccerr.error_code, which is the key clue when debugging
		 * interop against a different QUIC/TLS stack.
		 */

		QbclCcErr ccerr;
		char	  note[160];

		qbclConnCcErr(qc->conn, &ccerr);
		isprintf(note, sizeof note, "%s (peer close type %d, code %llu)",
				ngtcp2_strerror(rc), (int) ccerr.type,
				(unsigned long long) ccerr.error_code);
		writeMemoNote("[?] qbcl: read_pkt failed", note);
		failConn(qc);
		return -1;
	}

	return 0;
}

static void freeConn(QbclConn *qc)
{
	if (qc == NULL)
	{
		return;
	}

	freeRx(qc);

	if (qc->conn)
	{
		ngtcp2_conn_del(qc->conn);
	}

	if (qc->tls)
	{
		qbclTlsConnFree(qc->tls);
	}

	MRELEASE(qc);
}

/* Engine */

/*
 * Per-read context for serverFeedPacket: the peer of the current UDP read
 * (its GRO-coalesced packets all share one source).
 */
typedef struct
{
	QbclSession		*s;
	struct sockaddr_storage *remote;
	socklen_t		 remoteLen;
} ServerRxCtx;

static void *engineIo(void *parm);
static int   serverFeedPacket(void *user, const uint8_t *pkt, size_t len);
static void  removeConn(QbclSession *s, QbclConn *dead);

/*
 * Open a stream for each bundle awaiting one, oldest first, once the
 * handshake is done.  A peer that is momentarily out of stream credit
 * simply leaves the bundles pending until it grants more.  Each stream's
 * user data is its transfer's slot.
 */

static void perConnBringup(QbclConn *qc)
{
	QbclSession *s = qc->owner;
	QbclTxSlot  *slot;
	QbclTxSlot  *next;
	int64_t	     sid;
	int	     rc;
	int	     i;

	if (!qc->handshakeDone)
	{
		return;
	}

	pthread_mutex_lock(&s->mutex);
	for (;;)
	{
		next = NULL;
		for (i = 0; i < s->cfg.txWindow; i++)
		{
			slot = &qc->tx[i];
			if (slot->inUse && slot->stream < 0 && !slot->cancelled &&
					(next == NULL || slot->seq < next->seq))
			{
				next = slot;
			}
		}

		if (next == NULL)
		{
			break;
		}

		rc = ngtcp2_conn_open_uni_stream(qc->conn, &sid, next);
		if (rc != 0)
		{
			if (rc != NGTCP2_ERR_STREAM_ID_BLOCKED)
			{
				qc->failed = 1;
			}

			break;
		}

		next->stream = sid;
		qc->txProgress = qbclNow();
	}

	pthread_mutex_unlock(&s->mutex);
}

QbclSession *qbclEngineStart(const QbclConfig *cfg, const QbclRxOps *rx,
		QbclXmitFn done)
{
	QbclSession	*s;
	struct addrinfo	 hints;
	struct addrinfo *res = NULL;
	char		 portStr[16];
	int		 fd;

	if (cfg->certFile[0] == '\0' || cfg->keyFile[0] == '\0')
	{
		putErrmsg("qbcla: -c cert and -k key are required.", NULL);
		return NULL;
	}

	s = MTAKE(sizeof(QbclSession));
	if (s == NULL)
	{
		return NULL;
	}

	memset(s, 0, sizeof(*s));
	s->cfg = *cfg;
	s->rxOps = *rx;
	s->xmitDone = done;
	s->fd = -1;
	s->wakePipe[0] = s->wakePipe[1] = -1;
	pthread_mutex_init(&s->mutex, NULL);
	pthread_cond_init(&s->cond, NULL);
	pthread_cond_init(&s->deliverCond, NULL);
	s->randState = (unsigned int) (getpid() ^ (int) time(NULL));
	s->rxStage = MTAKE(rxBatchMax(cfg));
	if (s->rxStage == NULL)
	{
		putErrmsg("qbcla: no memory for the delivery buffer.",
				itoa(cfg->window));
		goto fail;
	}

	/*
	 * Two credential sets: one for connections this node accepts (TLS
	 * server role) and one for connections it opens (TLS client role).
	 */

	s->serverCreds = qbclTlsCredsNew(cfg, 1);
	s->clientCreds = qbclTlsCredsNew(cfg, 0);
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
		putErrmsg("qbcla: can't resolve bind address.", cfg->host);
		goto fail;
	}

	fd = socket(res->ai_family, SOCK_DGRAM, 0);
	if (fd < 0)
	{
		putSysErrmsg("qbcla: can't open UDP socket", NULL);
		goto fail;
	}

	s->fd = fd;
	if (bind(fd, res->ai_addr, res->ai_addrlen) < 0)
	{
		putSysErrmsg("qbcla: can't bind UDP socket", NULL);
		goto fail;
	}

	qbclUdpApplyOpts(s->fd, cfg->rcvBufSize, cfg->sndBufSize, &s->useGso,
			&s->useGro);
	freeaddrinfo(res);
	res = NULL;

	if (pipe(s->wakePipe) < 0)
	{
		putSysErrmsg("qbcla: pipe failed", NULL);
		goto fail;
	}

	oK(fcntl(s->fd, F_SETFL, O_NONBLOCK));
	oK(fcntl(s->wakePipe[0], F_SETFL, O_NONBLOCK));
	oK(fcntl(s->wakePipe[1], F_SETFL, O_NONBLOCK));
	pthread_mutex_lock(&s->mutex);
	s->running = 1;
	pthread_mutex_unlock(&s->mutex);

	if (pthread_begin(&s->ioThread, NULL, engineIo, s))
	{
		putSysErrmsg("qbcla: can't start I/O thread", NULL);
		goto fail;
	}

	if (pthread_begin(&s->deliverThread, NULL, engineDeliver, s))
	{
		putErrmsg("qbcla: can't start the delivery thread.", NULL);
		qbclEngineStop(s);
		return NULL;
	}

	s->hasDeliverThread = 1;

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

	qbclTlsCredsFree(s->serverCreds);
	qbclTlsCredsFree(s->clientCreds);
	if (s->rxStage != NULL)
	{
		MRELEASE(s->rxStage);
	}

	pthread_mutex_destroy(&s->mutex);
	pthread_cond_destroy(&s->cond);
	pthread_cond_destroy(&s->deliverCond);
	MRELEASE(s);
	return NULL;
}

/*
 * Open a connection to host:port and wait for its QUIC handshake, which
 * is all a Qubicle session needs: there is no contact header to exchange.
 * The connection is added to the engine's list and driven by the I/O
 * thread; while this function waits, it is pinned (sendBusy) so the I/O
 * thread will not reap it.  Returns 0 on success, -1 on failure.
 */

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
 * Count the connections not yet failed, either way, and in *negotiating
 * those accepted from the address from whose handshake is not yet done.
 */

static int countSessions(QbclSession *s, const struct sockaddr *from,
		int *negotiating)
{
	QbclConn *qc;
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
		if (from && negotiating && !qc->clientRole &&
				!qc->handshakeDone && sameHost(&qc->remote, from))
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

static void noteNotTaken(QbclSession *s, char *memo)
{
	ngtcp2_tstamp now = qbclNow();
	int	      note;

	pthread_mutex_lock(&s->mutex);
	note = (now - s->lastRefusalNote >= NGTCP2_SECONDS);
	if (note)
	{
		s->lastRefusalNote = now;
	}

	pthread_mutex_unlock(&s->mutex);
	if (note)
	{
		writeMemo(memo);
	}
}

static int qbclEngineConnect(QbclSession *s, const char *nodeId,
		const char *host, int port)
{
	QbclConn	       *qc;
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
	int			releasing;
	int			ready;

	if (countSessions(s, NULL, NULL) >= s->cfg.maxSessions)
	{
		noteNotTaken(s,
				"[?] qbcl: not opening a session, -L session "
				"limit reached.");
		return -1;
	}

	qc = MTAKE(sizeof(QbclConn));
	if (qc == NULL)
	{
		return -1;
	}

	memset(qc, 0, sizeof(*qc));
	qc->owner = s;
	qc->clientRole = 1;
	if (allocRx(qc) < 0)
	{
		freeConn(qc);
		return -1;
	}

	istrcpy(qc->peerHost, host, sizeof(qc->peerHost));
	qc->peerPort = port;
	istrcpy(qc->expectNode, nodeId, sizeof(qc->expectNode));

	isprintf(portStr, sizeof(portStr), "%d", port);
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(host, portStr, &hints, &res) != 0 || res == NULL)
	{
		putErrmsg("qbcla: can't resolve peer host.", host);
		freeConn(qc);
		return -1;
	}

	memcpy(&qc->remote, res->ai_addr, res->ai_addrlen);
	qc->remoteLen = res->ai_addrlen;
	freeaddrinfo(res);
	qc->localLen = sizeof(qc->local);
	oK(getsockname(s->fd, (struct sockaddr *) &qc->local, &qc->localLen));

	if (setupTls(s, qc, 0) < 0)
	{
		putErrmsg("qbcla: TLS setup failed.", NULL);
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
	oK(qbclTlsRand(dcid.data, dcid.datalen));
	oK(qbclTlsRand(scid.data, scid.datalen));
	memcpy(&qc->scid, &scid, sizeof(ngtcp2_cid));

	ngtcp2_settings_default(&settings);
	settings.initial_ts = qbclNow();
	settings.cc_algo = ccAlgo(&s->cfg);
	settings.ack_thresh = (size_t) s->cfg.ackThresh;
#ifdef NGTCP2_SETTINGS_V6
	settings.ack_delay = (ngtcp2_duration) s->cfg.ackDelayMs *
			NGTCP2_MILLISECONDS;
#endif
#ifdef NGTCP2_CC_ALGO_OPEN_LOOP
	settings.cc_rate = (uint64_t) s->cfg.ccRate / 8;
#endif
	defaultTransportParams(&s->cfg, &params);
	setCallbacks(&callbacks, 0);
	ngtcp2_path_storage_init(&ps, (struct sockaddr *) &qc->local,
			qc->localLen, (struct sockaddr *) &qc->remote,
			qc->remoteLen, NULL);

	if (ngtcp2_conn_client_new(&qc->conn, &dcid, &scid, &ps.path,
			    NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params,
			    NULL, qc) != 0)
	{
		putErrmsg("qbcla: ngtcp2_conn_client_new failed.", NULL);
		freeConn(qc);
		return -1;
	}

	ngtcp2_conn_set_tls_native_handle(qc->conn, qbclTlsNativeHandle(qc->tls));

	/*
	 * Keep the connection alive between bundles with QUIC PING
	 * (draft section 4.6), so that a lull shorter than the idle
	 * timeout does not cost a new handshake.
	 */

	ngtcp2_conn_set_keep_alive_timeout(qc->conn,
			(ngtcp2_tstamp) (s->cfg.idleSec / 2) * NGTCP2_SECONDS);

	/*
	 * Publish the connection (pinned) and let the I/O thread drive its
	 * handshake.
	 */

	pthread_mutex_lock(&s->mutex);
	qc->sendBusy = 1;
	qc->next = s->conns;
	s->conns = qc;
	pthread_mutex_unlock(&s->mutex);
	wakeIo(s);

	/*
	 * Wait up to the idle timeout for the handshake, by the clock: the
	 * I/O thread broadcasts on the condition on every pass of its
	 * loop, at least once a second, so a budget counted in wake-ups
	 * would run out early, and the deadline is checked often enough
	 * without a timed wait of our own.
	 */

	until = qbclNow() + (ngtcp2_tstamp) s->cfg.idleSec * NGTCP2_SECONDS;
	pthread_mutex_lock(&s->mutex);
	while (!qc->failed && !qc->handshakeDone && !s->releasing &&
			qbclNow() < until)
	{
		pthread_cond_wait(&s->cond, &s->mutex);
	}

	ready = (qc->handshakeDone && !qc->failed);
	releasing = s->releasing;
	if (!ready)
	{
		/*
		 * A handshake that timed out is given up, so that the I/O
		 * thread reaps the connection rather than leave it to be
		 * found, still handshaking, by the next bundle.  Only the
		 * I/O thread sets failed, which it reads without the lock.
		 */

		qc->giveUp = 1;
	}

	qc->sendBusy = 0;
	pthread_mutex_unlock(&s->mutex);

	if (!ready)
	{
		if (!releasing)
		{
			putErrmsg("qbcla: QUIC handshake did not complete.",
					host);
		}

		wakeIo(s); /* Let the I/O thread reap the failed conn. */
		return -1;
	}

	writeMemo("[i] qbcl: session established.");
	return 0;
}

/* Wake any waiting sender/connect threads. */

static void engineWakeWaiters(QbclSession *s)
{
	pthread_mutex_lock(&s->mutex);
	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->mutex);
}

/*
 * Report the transfers of a connection that are settled: those whose
 * whole stream the peer has acknowledged, and those the peer ended
 * early, which failed; with failAll, also every other one the sender is
 * done with, since the connection has ended.  A transfer still being
 * read in belongs to its sender, which a connection that has ended
 * fails.  Each slot is freed before its bundle is reported, outside the
 * lock: the report waits for ION's SDR.  Runs on the I/O thread, or once
 * it has ended on the thread that stops the engine.
 */

static void noteDial(QbclSession *s, const char *nodeId, int established);

/*
 * Log what a session carried, as it ends, once its last bundles are
 * reported.  A session that was never up carried nothing, and is not
 * logged.  A bundle still coming in is given up with the session.
 */

static void logSessionEnd(QbclConn *qc)
{
	char  memoBuf[QBCL_MAX_HOST_LEN + QBCL_MAX_NODEID_LEN + 320];
	char  peer[QBCL_MAX_HOST_LEN + 8];
	char  node[QBCL_MAX_NODEID_LEN];
	uvast cut = qc->inCancelled;
	int   i;

	if (qc->upSince == 0)
	{
		return;
	}

	for (i = 0; i < qc->owner->cfg.txWindow; i++)
	{
		if (qc->rx[i].inUse && qc->rx[i].total > 0)
		{
			cut++;
		}
	}

	connAddress(qc, peer, sizeof(peer));

	isprintf(memoBuf, sizeof(memoBuf),
			"[i] qbcl: session with node %s"
			" at %s ended after %lu s: out " UVAST_FIELDSPEC
			" bundles (" UVAST_FIELDSPEC
			" octets), " UVAST_FIELDSPEC " failed, " UVAST_FIELDSPEC
			" refused; in " UVAST_FIELDSPEC " bundles (" UVAST_FIELDSPEC
			" octets), " UVAST_FIELDSPEC " cancelled.",
			connNodeName(qc, node, sizeof(node)), peer,
			(unsigned long) ((qbclNow() - qc->upSince) /
					NGTCP2_SECONDS),
			qc->outBundles, qc->outOctets, qc->outFailed,
			qc->outRefused, qc->inBundles, qc->inOctets, cut);
	writeMemo(memoBuf);
}

static void settleTransfers(QbclConn *qc, int failAll)
{
	QbclSession *s = qc->owner;
	QbclTxSlot  *slot;
	Object	     bundle;
	int	     report;
	int	     ok;
	int	     i;

	for (i = 0; i < s->cfg.txWindow; i++)
	{
		report = 0;
		ok = 0;
		pthread_mutex_lock(&s->mutex);
		slot = &qc->tx[i];
		if (slot->inUse && !slot->filling)
		{
			if (slot->fin && slot->acked >= slot->len)
			{
				report = ok = 1;
			}
			else if (slot->cancelled || failAll)
			{
				report = 1;
			}
		}

		if (report)
		{
			if (ok)
			{
				qc->outBundles++;
				qc->outOctets += (uvast) slot->len;
			}
			else if (slot->cancelled)
			{
				qc->outRefused++;
			}
			else
			{
				qc->outFailed++;
			}

			bundle = slot->bundle;
			slot->inUse = 0;
			qc->txBusy--;
			qc->txProgress = qbclNow();
		}

		pthread_mutex_unlock(&s->mutex);
		if (report)
		{
			s->xmitDone(bundle, ok);
		}

		/*
		 * The first bundle a dialled session carries shows that the
		 * peer took the session, which ends the node's backoff.
		 */

		if (ok && qc->clientRole && !qc->carried)
		{
			qc->carried = 1;
			noteDial(s, qc->expectNode, 1);
		}
	}
}

/*
 * Whether a connection's transfers have made no progress for the idle
 * time.  QUIC ends a connection on which nothing at all arrives for that
 * long; this ends one on which packets still arrive but bundles do not
 * move, such as one whose peer keeps it alive but never extends the
 * flow-control credit of a stream, so that a bundle in flight is never
 * acknowledged and would hold its place in the window for good.
 */

static int connStalled(QbclConn *qc, ngtcp2_tstamp now)
{
	QbclSession *s = qc->owner;
	int	     stalled;

	pthread_mutex_lock(&s->mutex);
	stalled = (qc->txBusy > 0 &&
			now - qc->txProgress > (ngtcp2_tstamp) s->cfg.idleSec *
							NGTCP2_SECONDS);
	pthread_mutex_unlock(&s->mutex);
	return stalled;
}

/*
 * -I: whether a session has carried no bundle either way for that long:
 * none in flight out, none coming in.  Its keepalives alone would hold
 * it up for as long as both nodes run.  A session a sender holds is not
 * idle, so a bundle about to be queued on it is not lost with it; once
 * failed is set under the lock, no sender takes the session.
 */

static int connIdle(QbclConn *qc, ngtcp2_tstamp now)
{
	QbclSession *s = qc->owner;
	int	     busy;
	int	     idle = 0;
	int	     i;

	if (s->cfg.sessIdleSec == 0 || !qc->handshakeDone)
	{
		return 0;
	}

	busy = (qc->lastXfer == 0);
	for (i = 0; i < s->cfg.txWindow && !busy; i++)
	{
		busy = qc->rx[i].inUse;
	}

	pthread_mutex_lock(&s->mutex);
	if (busy || qc->txBusy > 0 || qc->sendBusy)
	{
		qc->lastXfer = now;
	}
	else if (now - qc->lastXfer >=
			(ngtcp2_tstamp) s->cfg.sessIdleSec * NGTCP2_SECONDS)
	{
		qc->idled = 1;
		qc->failed = 1;
		idle = 1;
	}

	pthread_mutex_unlock(&s->mutex);
	return idle;
}

/*
 * Service every connection once: settle transfers, bring-up, close-out,
 * and flush.
 */

static void engineServiceConns(QbclSession *s)
{
	QbclConn *qc;
	char	  memoBuf[QBCL_MAX_NODEID_LEN + 120];
	char	  node[QBCL_MAX_NODEID_LEN];

	for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
	{
		pthread_mutex_lock(&s->mutex);
		if (qc->giveUp)
		{
			qc->failed = 1;
		}

		pthread_mutex_unlock(&s->mutex);
		if (!qc->failed && connStalled(qc, qbclNow()))
		{
			isprintf(memoBuf, sizeof(memoBuf),
					"[?] qbcl: no bundle to node %s has moved "
					"for %d s; ending the session.",
					connNodeName(qc, node, sizeof(node)),
					s->cfg.idleSec);
			writeMemo(memoBuf);
			pthread_mutex_lock(&s->mutex);
			qc->stalled = 1;
			qc->failed = 1;
			pthread_mutex_unlock(&s->mutex);
		}

		if (!qc->failed && connIdle(qc, qbclNow()))
		{
			isprintf(memoBuf, sizeof(memoBuf),
					"[i] qbcl: ending a session with node %s "
					"that has carried no bundle for %d s.",
					connNodeName(qc, node, sizeof(node)),
					s->cfg.sessIdleSec);
			writeMemo(memoBuf);
		}

		if (qc->failed)
		{
			closeFailedConn(qc);
			continue;
		}

		rxTakeBack(qc);
		settleTransfers(qc, 0);
		perConnBringup(qc);
		oK(writeConn(qc));
	}
}

static void *engineIo(void *parm)
{
	QbclSession *s = parm;
	QbclConn    *qc;
	QbclConn    *next;

	while (engineRunning(s))
	{
		struct pollfd		pfds[2];
		uint8_t			buf[QBCL_RX_BUFSZ];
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

		now = qbclNow();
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
		 * Fire the timers that are due before reading what is
		 * queued: a connection whose idle time ran out while this
		 * process could not run (stopped, or starved) is gone, its
		 * peer having discarded it (RFC 9000 10.1) and counted what
		 * was in flight as failed.  Read first, the packets queued
		 * for it would deliver those bundles all the same, and ION,
		 * forwarding them again, would deliver them twice.
		 */

		now = qbclNow();
		for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
		{
			if (!qc->failed &&
					ngtcp2_conn_get_expiry(qc->conn) <= now &&
					ngtcp2_conn_handle_expiry(qc->conn,
							now) != 0)
			{
				failConn(qc);
			}
		}

		/*
		 * Each read may be a GRO-coalesced train of seg-byte
		 * datagrams; split it back into individual QUIC packets and
		 * demultiplex each to its connection (accepting a new one
		 * when needed).
		 */

		while ((n = qbclUdpRecv(s->fd, s->useGro, buf, sizeof(buf),
					&remote, &remoteLen, &seg)) > 0)
		{
			ctx.s = s;
			ctx.remote = &remote;
			ctx.remoteLen = remoteLen;
			oK(qbclUdpForEachPacket(buf, (size_t) n, seg,
					serverFeedPacket, &ctx));
		}

		now = qbclNow();
		for (qc = firstConn(s); qc != NULL; qc = next)
		{
			int reap;

			next = nextConn(s, qc);
			if (!qc->failed)
			{
				if (ngtcp2_conn_handle_expiry(qc->conn, now) != 0)
				{
					failConn(qc);
				}
				else
				{
					perConnBringup(qc);
					oK(writeConn(qc));
				}
			}

			/*
			 * Reap failed connections, but never one a sender
			 * or connect thread still holds (sendBusy).
			 */

			pthread_mutex_lock(&s->mutex);
			reap = (qc->failed && !qc->sendBusy && !rxRetract(s, qc));
			pthread_mutex_unlock(&s->mutex);
			if (reap)
			{
				/*
				 * A dialled session that ends before it has
				 * carried a bundle - refused by its peer, or
				 * ended for any other cause - is a failed
				 * dial, lest the next bundle dial again at
				 * once.
				 */

				if (qc->clientRole && qc->handshakeDone &&
						!qc->carried &&
						!sendersReleased(s))
				{
					noteDial(s, qc->expectNode, 0);
				}

				closeFailedConn(qc);
				settleTransfers(qc, 1);
				logSessionEnd(qc);
				engineWakeWaiters(s);
				removeConn(s, qc);
			}
		}

		engineWakeWaiters(s);
	}

	/*
	 * Stopping: terminate each live session with a CONNECTION_CLOSE
	 * carrying QBCL_NO_ERROR (draft section 4.4), then wake any
	 * waiters.
	 */

	for (qc = firstConn(s); qc != NULL; qc = nextConn(s, qc))
	{
		if (!qc->failed && qc->handshakeDone)
		{
			closeConn(qc, QBCL_NO_ERROR, NULL);
			writeMemo("[i] qbcl: sending CONNECTION_CLOSE.");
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

static void wakeIo(QbclSession *s)
{
	char b = 1;

	if (write(s->wakePipe[1], &b, 1) != 1)
	{
		; /* Wakeup is best-effort. */
	}
}

/*
 * Claim a connection to the node nodeId names, pinning it (sendBusy) so
 * the I/O thread will not reap it while the sender uses it.  A
 * connection this node accepted serves just as well as one it opened,
 * provided the peer's certificate identified it as that node, in
 * whatever spelling of its node ID (tcpv4NodeIdMatches); reusing it
 * spares the pair of nodes a second connection.  A connection opened to
 * host:port counts whatever its peer's certificate said, since the plan,
 * not the certificate, is what places the node at that endpoint; a peer
 * that authenticates as somebody else has already been refused at the
 * handshake unless verification is off.  Sets *exists when a live
 * connection to the peer is present (ready or still handshaking), so the
 * caller can tell "not yet ready" from "no connection at all".  Must be
 * called with s->mutex held.
 */

static QbclConn *claimReadyConn(QbclSession *s, const char *nodeId,
		const char *host, int port, int *exists)
{
	QbclConn *qc;

	*exists = 0;
	for (qc = s->conns; qc != NULL; qc = qc->next)
	{
		int isPeer;

		if (qc->failed || qc->giveUp)
		{
			continue;
		}

		isPeer = (tcpv4NodeIdMatches(qc->peerEid, nodeId) &&
					 !qc->inboundOnly) ||
				(qc->clientRole && qc->peerPort == port &&
						strcmp(qc->peerHost, host) == 0);
		if (!isPeer)
		{
			continue;
		}

		*exists = 1;
		if (qc->handshakeDone && !qc->sendBusy)
		{
			qc->sendBusy = 1;
			return qc;
		}
	}

	return NULL;
}

/*
 * The octets of the transmit ring that hold what the peer has yet to
 * acknowledge, from the oldest such octet of any transfer to the last
 * one read in.  Called with the mutex.
 */

static uint64_t txRingUsed(QbclConn *qc)
{
	QbclTxSlot *slot;
	uint64_t    tail = qc->txHead;
	int	    i;

	for (i = 0; i < qc->owner->cfg.txWindow; i++)
	{
		slot = &qc->tx[i];
		if (slot->inUse && !slot->cancelled &&
				slot->base + slot->acked < tail)
		{
			tail = slot->base + slot->acked;
		}
	}

	return qc->txHead - tail;
}

/*
 * Hand one bundle to the I/O thread (the only thread that may touch the
 * non-thread-safe ngtcp2 connection): take a slot in the connection's
 * window and read the bundle into its ring, as the ring has room, and
 * return once the last octet is in.  The I/O thread reports the outcome
 * from then on, when the peer has acknowledged the whole stream - which
 * the draft deems transfer completion - or the stream or the connection
 * has ended.  A wait for a slot or for room ends when the connection
 * does, which a stall ends too, or when the senders are released.
 */

static int queueTransfer(QbclSession *s, QbclConn *qc, Object bundle, uvast len,
		QbclReadFn read, void *ctx)
{
	QbclTxSlot *slot = NULL;
	uint64_t    cap = (uint64_t) s->cfg.txWindowBytes;
	int	    i;

	pthread_mutex_lock(&s->mutex);
	while (slot == NULL)
	{
		if (qc->failed || qc->giveUp || s->releasing)
		{
			pthread_mutex_unlock(&s->mutex);
			return -1;
		}

		for (i = 0; i < s->cfg.txWindow; i++)
		{
			if (!qc->tx[i].inUse)
			{
				slot = &qc->tx[i];
				break;
			}
		}

		if (slot == NULL)
		{
			pthread_cond_wait(&s->cond, &s->mutex);
		}
	}

	memset(slot, 0, sizeof(*slot));
	slot->inUse = 1;
	slot->filling = 1;
	slot->stream = -1;
	slot->seq = qc->txSeq++;
	slot->len = len;
	slot->base = qc->txHead;
	slot->bundle = bundle;
	if (qc->txBusy++ == 0)
	{
		qc->txProgress = qbclNow();
	}

	while (slot->filled < slot->len)
	{
		uint64_t at;
		uint64_t room;
		uint64_t want;
		int	 got;

		while (!qc->failed && !qc->giveUp && !s->releasing &&
				!slot->cancelled && txRingUsed(qc) >= cap)
		{
			pthread_cond_wait(&s->cond, &s->mutex);
		}

		if (qc->failed || qc->giveUp || s->releasing || slot->cancelled)
		{
			break;
		}

		at = qc->txHead % cap;
		room = cap - txRingUsed(qc);
		want = slot->len - slot->filled;
		if (want > room)
		{
			want = room;
		}

		if (want > cap - at)
		{
			want = cap - at;
		}

		pthread_mutex_unlock(&s->mutex);
		got = read(ctx, qc->txRing + at, (int) want);
		pthread_mutex_lock(&s->mutex);
		if (got <= 0)
		{
			/*
			 * Part of the bundle may be on the wire; ending
			 * the connection is what tells the peer to discard
			 * it.
			 */

			putErrmsg("qbcla: can't read the bundle.", NULL);
			qc->giveUp = 1;
			break;
		}

		slot->filled += (uint64_t) got;
		qc->txHead += (uint64_t) got;
		if (slot->filled == slot->len)
		{
			slot->filling = 0; /* The I/O thread reports it. */
		}

		pthread_mutex_unlock(&s->mutex);
		wakeIo(s);
		pthread_mutex_lock(&s->mutex);
	}

	if (slot->filling)
	{
		/*
		 * Not all of it was read in, so it is not taken: free its
		 * slot, and end the connection, which is what tells the peer
		 * to discard what it has of the bundle, unless the peer has
		 * ended the stream itself.
		 */

		if (slot->cancelled)
		{
			qc->outRefused++;
		}
		else
		{
			qc->giveUp = 1;
			qc->outFailed++;
		}

		slot->inUse = 0;
		qc->txBusy--;
		pthread_mutex_unlock(&s->mutex);
		wakeIo(s);
		return -1;
	}

	pthread_mutex_unlock(&s->mutex);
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
 * The backoff of a node, made on first use; NULL for no node, or when
 * there is no memory for one.  Called with s->mutex held.
 */

static QbclDial *findDial(QbclSession *s, const char *nodeId)
{
	QbclDial *dial;

	if (!tcpv4NodeIdIsSet(nodeId))
	{
		return NULL;
	}

	for (dial = s->dials; dial != NULL; dial = dial->next)
	{
		if (tcpv4NodeIdMatches(dial->nodeId, nodeId))
		{
			return dial;
		}
	}

	dial = MTAKE(sizeof(QbclDial));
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
 * Whether a dial to the node may start now.  A node whose backoff found
 * no memory is dialled as if it had none.
 */

static int mayDial(QbclSession *s, const char *nodeId)
{
	QbclDial *dial;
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
 * wait is drawn from the upper half of the interval rather than being the
 * interval itself: 4.1 asks for randomization, so that nodes cut off
 * together do not come back in lockstep and collide again.
 */

static void noteDial(QbclSession *s, const char *nodeId, int established)
{
	QbclDial *dial;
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
			if (dial->interval > QBCL_MAX_RECONNECT)
			{
				dial->interval = QBCL_MAX_RECONNECT;
			}
		}
	}

	pthread_mutex_unlock(&s->mutex);
}

int qbclEngineSendTo(QbclSession *s, const char *nodeId, const char *host,
		int port, Object bundle, uvast len, QbclReadFn read, void *ctx)
{
	QbclConn *qc;
	int	  exists;
	int	  dialed = 0;
	int	  waited = 0;
	int	  established;
	int	  rc;

	for (;;)
	{
		pthread_mutex_lock(&s->mutex);
		qc = claimReadyConn(s, nodeId, host, port, &exists);
		pthread_mutex_unlock(&s->mutex);
		if (qc != NULL)
		{
			break;
		}

		if (exists)
		{
			/*
			 * A session to this peer exists but is not yet
			 * ready (or is busy with another bundle); wait
			 * briefly and retry.
			 */

			if (waited >= 50 || sendersReleased(s))
			{
				return -1;
			}

			microsnooze(100000);
			waited++;
			continue;
		}

		/*
		 * No session to this peer: open one (once), unless a dial
		 * to it failed too recently.
		 */

		if (dialed || sendersReleased(s) || !mayDial(s, nodeId))
		{
			return -1;
		}

		/*
		 * A dial that fails backs the node off.  One that succeeds
		 * does not yet end the backoff: a peer can complete the
		 * handshake and then refuse the session (-L), and only a
		 * bundle carried over it, in settleTransfers, shows that it
		 * took it.  A dial a stop cut short says nothing of the peer.
		 */

		established = (qbclEngineConnect(s, nodeId, host, port) == 0);
		if (!established && !sendersReleased(s))
		{
			noteDial(s, nodeId, 0);
		}

		if (!established)
		{
			return -1;
		}

		dialed = 1;
	}

	rc = queueTransfer(s, qc, bundle, len, read, ctx);

	pthread_mutex_lock(&s->mutex);
	qc->sendBusy = 0;
	pthread_mutex_unlock(&s->mutex);
	return rc;
}

void qbclEngineReleaseSenders(QbclSession *s)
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

void qbclEngineStop(QbclSession *s)
{
	QbclConn *qc;
	QbclConn *next;
	QbclDial *dial;
	QbclDial *nextDial;

	if (s == NULL)
	{
		return;
	}

	/*
	 * The I/O thread closes each live session as it exits (it alone
	 * owns the ngtcp2 connections), so callers must stop their sender
	 * threads before calling this.
	 */

	if (engineRunning(s))
	{
		pthread_mutex_lock(&s->mutex);
		s->running = 0;
		pthread_mutex_unlock(&s->mutex);
		wakeIo(s);
		pthread_join(s->ioThread, NULL);
	}

	if (s->hasDeliverThread)
	{
		/*
		 * A delivery waiting for reception space has been released
		 * by the caller (ionPauseAttendant); windows still queued
		 * are abandoned with their connections.
		 */

		pthread_mutex_lock(&s->mutex);
		s->running = 0;
		pthread_cond_broadcast(&s->deliverCond);
		pthread_mutex_unlock(&s->mutex);
		pthread_join(s->deliverThread, NULL);
		s->hasDeliverThread = 0;
	}

	/*
	 * Bundles still in flight go back to BP: the I/O thread, which
	 * reports them otherwise, has ended.
	 */

	for (qc = s->conns; qc != NULL; qc = next)
	{
		next = qc->next;
		settleTransfers(qc, 1);
		logSessionEnd(qc);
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

	qbclTlsCredsFree(s->serverCreds);
	qbclTlsCredsFree(s->clientCreds);
	if (s->rxStage != NULL)
	{
		MRELEASE(s->rxStage);
	}

	pthread_mutex_destroy(&s->mutex);
	pthread_cond_destroy(&s->cond);
	pthread_cond_destroy(&s->deliverCond);
	MRELEASE(s);
}

/* Connection demux */

static QbclConn *findConn(QbclSession *s, const uint8_t *dcid, size_t dcidlen)
{
	QbclConn *qc;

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

/*
 * Refuse a connection with no state kept: an Initial packet carrying a
 * CONNECTION_CLOSE with CONNECTION_REFUSED, as RFC 9000 5.2.2 has a
 * server that will not take a connection do.  It is smaller than the
 * client's Initial, which QUIC pads to 1200 octets, so it amplifies
 * nothing.
 */

static void refuseConnection(QbclSession *s, const ngtcp2_pkt_hd *hd,
		const struct sockaddr *remote, socklen_t remoteLen)
{
	uint8_t	     buf[QBCL_MAX_UDP];
	ngtcp2_ssize n;

	n = ngtcp2_crypto_write_connection_close(buf, sizeof(buf), hd->version,
			&hd->scid, &hd->dcid, NGTCP2_CONNECTION_REFUSED, NULL, 0);
	if (n > 0)
	{
		oK(sendto(s->fd, buf, (size_t) n, 0, remote, remoteLen));
	}
}

static QbclConn *acceptConn(QbclSession *s, const uint8_t *pkt, size_t pktlen,
		struct sockaddr *remote, socklen_t remoteLen)
{
	QbclConn	       *qc;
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
	 * Past -L a peer is still worth being told "busy", which costs a
	 * handshake, so only QBCL_BUSY_SLACK of them are; the rest, and an
	 * address with too many handshakes under way, are refused before
	 * any state is kept.
	 */

	count = countSessions(s, remote, &negotiating);
	if (negotiating >= QBCL_PEER_NEGOTIATING)
	{
		noteNotTaken(s,
				"[?] qbcl: refusing a connection, too many "
				"sessions being negotiated from one address.");
		refuseConnection(s, &hd, remote, remoteLen);
		return NULL;
	}

	if (count >= s->cfg.maxSessions + QBCL_BUSY_SLACK)
	{
		noteNotTaken(s,
				"[?] qbcl: refusing a connection, session "
				"limit reached.");
		refuseConnection(s, &hd, remote, remoteLen);
		return NULL;
	}

	qc = MTAKE(sizeof(QbclConn));
	if (qc == NULL)
	{
		return NULL;
	}

	memset(qc, 0, sizeof(*qc));
	qc->owner = s;
	qc->busy = (count >= s->cfg.maxSessions);
	if (allocRx(qc) < 0)
	{
		freeConn(qc);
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

	/*
	 * Zeroed first, padding and all: scid is copied whole into the
	 * connection, which is in ION's working memory, shared by every
	 * ION process, and no byte of the stack should go there.
	 */

	memset(&scid, 0, sizeof(scid));
	scid.datalen = NGTCP2_MAX_CIDLEN;
	oK(qbclTlsRand(scid.data, scid.datalen));
	memcpy(&qc->scid, &scid, sizeof(ngtcp2_cid));

	ngtcp2_settings_default(&settings);
	settings.initial_ts = qbclNow();
	settings.cc_algo = ccAlgo(&s->cfg);
	settings.ack_thresh = (size_t) s->cfg.ackThresh;
#ifdef NGTCP2_SETTINGS_V6
	settings.ack_delay = (ngtcp2_duration) s->cfg.ackDelayMs *
			NGTCP2_MILLISECONDS;
#endif
#ifdef NGTCP2_CC_ALGO_OPEN_LOOP
	settings.cc_rate = (uint64_t) s->cfg.ccRate / 8;
#endif
	defaultTransportParams(&s->cfg, &params);
	params.original_dcid = hd.dcid;
#if NGTCP2_VERSION_NUM >= 0x010000
	params.original_dcid_present = 1; /* Since 1.0 a server must say so. */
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

	ngtcp2_conn_set_tls_native_handle(qc->conn, qbclTlsNativeHandle(qc->tls));

	pthread_mutex_lock(&s->mutex);
	qc->next = s->conns;
	s->conns = qc;
	pthread_mutex_unlock(&s->mutex);
	return qc;
}

static void removeConn(QbclSession *s, QbclConn *dead)
{
	QbclConn **pp;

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
 * Dispatch one received packet (from a possibly GRO-coalesced read) to its
 * connection, accepting a new connection when needed.  Malformed or
 * unacceptable packets are dropped; the drain never stops early.
 */

static int serverFeedPacket(void *user, const uint8_t *pkt, size_t len)
{
	ServerRxCtx	  *ctx = user;
	ngtcp2_version_cid vc;
	QbclConn	  *qc;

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
	else if (qc->failed)
	{
		/* Gone, if not yet reaped: what it is sent is dropped. */

		return 0;
	}

	oK(feedConn(qc, pkt, len));
	return 0;
}

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quicsession.h: ngtcp2 + GnuTLS QUIC engine for the QUICCL
 * convergence layer.
 *
 * The engine drives every QUIC connection.  QUICCL sessions are
 * peer-symmetric (draft-caini-dtn-quiccl): once established, either peer
 * may send bundles over the connection, regardless of which peer opened
 * it.  The engine both accepts inbound connections and initiates outbound
 * ones on a single bound UDP socket, and carries bundles in both
 * directions on every connection.
 */

#ifndef QUICSESSION_H
#define QUICSESSION_H

#include "platform.h"
#include "quiccla.h"
#include "sdrxn.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct QuicSession QuicSession;

/*
 * Reception into the bundle agent.  A session takes two reception
 * contexts from open when it is established, one for the transfers on
 * its streams and one for those in datagrams, and gives them back to
 * close as it ends, so its reception memory is fixed.  A bundle arrives
 * as one or more append calls, a window at a time, and then end; cancel
 * abandons one cut short.  append and end return 0, or -1 to end the
 * session.  open returns NULL when there is no memory.
 */
typedef struct
{
	void *(*open)(void *user);
	int (*append)(void *ctx, const unsigned char *data, int len);
	int (*end)(void *ctx);
	void (*cancel)(void *ctx);
	void (*close)(void *ctx);
	void *user;
} QuicRxOps;

/*
 * Reports the outcome of one bundle handed to quicEngineSendTo:
 * succeeded is 1 once the peer has acknowledged all of it, 0 when the
 * session ended first or the peer refused it.  Runs on the engine's I/O
 * thread, or on the sender's own thread for the unreliable service, and
 * every bundle quicEngineSendTo accepted is reported exactly once.
 */
typedef void (*QuicXmitCb)(void *user, Object bundle, int succeeded);

/*
 * Reads the next len octets of the bundle being sent into buf, on the
 * sender's thread.  Returns 0, or -1 when they cannot be read.
 */
typedef int (*QuicReadFn)(void *ctx, unsigned char *buf, int len);

/*
 * Start the QUICCL engine: bind a UDP socket to cfg->host:cfg->port, load
 * TLS credentials, and spawn the internal I/O thread.  The engine accepts
 * inbound connections and can initiate outbound ones on that socket;
 * every connection carries bundles both ways.  Each received bundle is
 * handed to rx, and the outcome of each sent one to done, with user.
 * Returns NULL on failure.
 */
QuicSession *quicEngineStart(const QuicClaConfig *cfg, const QuicRxOps *rx,
		QuicXmitCb done, void *user);

/*
 * Send one bundle to the node named by nodeId, a node ID in any scheme,
 * whose QUICCL induct is at host:port.  If a live session to that node
 * already exists - whether this node accepted it or opened it - it is
 * reused; otherwise a new connection is opened, and its peer has to
 * name that node in its SESS_INIT.  The bundle is sent as QUICCL
 * XFER_SEGMENT(s) on the data stream selected by ordinal (the bundle's
 * ECOS ordinal, 0-254; higher is more urgent), or as QUIC datagrams
 * when the unreliable service is configured.
 *
 * The len octets of the bundle are read with read, a ring's room at a
 * time, into the session's transmission ring, so a bundle may be larger
 * than the ring.  The call returns as soon as all of them are there: it
 * waits for QUIC to acknowledge what the ring held, but not for the
 * peer's XFER_ACK, so that several bundles are in flight at once.  Returns 0 when the bundle was taken, in which
 * case its outcome is reported to done with bundle as given; -1 when it
 * was not, in which case the caller still owns it and done is never
 * called.
 */
int quicEngineSendTo(QuicSession *s, const char *nodeId, const char *host,
		int port, int len, QuicReadFn read, void *readCtx, int ordinal,
		Object bundleObj);

/*
 * Release the senders, so that they can be stopped: from now on
 * quicEngineSendTo dials no node and fails at once, including in a
 * wait for a handshake or for a session that is coming up.
 */
void quicEngineReleaseSenders(QuicSession *s);

/*
 * The ION working memory one session of the engine takes at most, with
 * the configuration given: its connection, transfer slots, transmission
 * ring, acquisition window and backlog, and datagram reassembly buffer;
 * the reception contexts are the caller's.
 */
uvast quicSessionFootprint(const QuicClaConfig *cfg);

/*
 * Stop the engine: cleanly terminate every session and join the I/O
 * thread.
 */
void quicEngineStop(QuicSession *s);

#ifdef __cplusplus
}
#endif

#endif /* QUICSESSION_H */

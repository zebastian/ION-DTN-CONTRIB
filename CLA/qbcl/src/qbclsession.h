// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbclsession.h: QUIC transport engine for the Qubicle convergence
 * layer (draft-ek-dtn-qubicle).
 *
 * One engine owns one bound UDP socket and one I/O thread; it accepts
 * inbound connections and opens outbound ones, all demultiplexed by
 * connection id.  Each bundle is carried on its own unidirectional
 * stream, closed with FIN.
 */

#ifndef QBCLSESSION_H
#define QBCLSESSION_H

#include "platform.h"
#include "qbcla.h"
#include "sdrxn.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct QbclSession QbclSession;

/*
 * Reception into the bundle agent.  Each connection has one reception
 * context per inbound stream it may have open, made by open when the
 * connection is set up and given back to close when it is released, so
 * a connection's reception memory is fixed.  A bundle arrives as one or
 * more append calls, of a window at most, and then end; cancel abandons
 * one whose stream was aborted.  append and end return 0, or -1 to fail
 * the connection; they run on the engine's delivery thread, and may wait
 * there for reception space while the I/O thread goes on.  cancel and
 * close run on the I/O thread, never on a context append or end holds.
 */
typedef struct
{
	void *(*open)(void *user);
	int (*append)(void *ctx, const unsigned char *data, int len);
	int (*end)(void *ctx);
	void (*cancel)(void *ctx);
	void (*close)(void *ctx);
	void *user;
} QbclRxOps;

/*
 * Reads up to len octets of the bundle being sent into buf: returns the
 * octets read, or -1 on failure.
 */
typedef int (*QbclReadFn)(void *ctx, unsigned char *buf, int len);

/*
 * Reports the outcome of a bundle qbclEngineSendTo took: succeeded is 1
 * once the peer has acknowledged its whole stream, 0 when the stream or
 * the connection ended first.  Runs on the engine's I/O thread, or on
 * the thread that stops the engine, once for every bundle taken.
 */
typedef void (*QbclXmitFn)(Object bundle, int succeeded);

/*
 * Bind the UDP socket named by cfg and start the I/O thread.  The
 * outcome of each bundle sent is reported to done.  Returns NULL on
 * failure.
 */
/*
 * The ION working memory one connection takes from the moment it is set
 * up: its own state, its transmit slots and ring, and its reception pool.
 */
uvast qbclConnFootprint(const QbclConfig *cfg);

/*
 * Whether the ngtcp2 qbcla is built against has the congestion
 * controller ccAlgo, a QBCL_CC_ value.
 */
int qbclCcAvailable(int ccAlgo);

/*
 * Whether the ngtcp2 qbcla is built against lets the ACK delay be set
 * (-a packets:ms).
 */
int qbclAckDelayAvailable(void);

QbclSession *qbclEngineStart(const QbclConfig *cfg, const QbclRxOps *rx,
		QbclXmitFn done);

/*
 * Send one bundle to the node nodeId names, a node ID in any scheme,
 * which the egress plan places at host:port.  Any live connection whose
 * peer certificate identified it as that node is used, whether this node
 * opened it or accepted it; failing that a connection to host:port is
 * opened, whose peer's certificate has to name that node.  The bundle,
 * len octets, is
 * read with read(ctx) into the connection's transmit ring as the ring has
 * room, on a stream of its own.  The call returns once the last octet is
 * in the ring, without waiting for the peer to acknowledge them, so that
 * several bundles are in flight at once; it waits only for a place in
 * the connection's window and for room in its ring.  Returns 0 when the
 * bundle was taken, whose outcome is then reported to done with bundle
 * as given; -1 when it was not, when the caller still owns it.
 */
int qbclEngineSendTo(QbclSession *s, const char *nodeId, const char *host,
		int port, Object bundle, uvast len, QbclReadFn read, void *ctx);

/*
 * Close every connection with QBCL_NO_ERROR, stop the I/O thread and
 * release the engine.  Senders must be stopped first.
 */
void qbclEngineStop(QbclSession *s);

/*
 * Release the senders, so that they can be stopped: from now on
 * qbclEngineSendTo dials no node and fails at once, including in a wait
 * for a handshake or for a connection that is coming up.
 */
void qbclEngineReleaseSenders(QbclSession *s);

#ifdef __cplusplus
}
#endif

#endif /* QBCLSESSION_H */

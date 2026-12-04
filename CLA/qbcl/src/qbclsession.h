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

#ifdef __cplusplus
extern "C" {
#endif

typedef struct QbclSession QbclSession;

/*
 * Reception into the bundle agent.  Each connection has one reception
 * context per inbound stream it may have open, made by open when the
 * connection is set up and given back to close when it is released, so
 * a connection's reception memory is fixed.  A bundle arrives as one or
 * more append calls, a window at a time, and then end; cancel abandons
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
 * Bind the UDP socket named by cfg and start the I/O thread.  Returns
 * NULL on failure.
 */
QbclSession *qbclEngineStart(const QbclConfig *cfg, const QbclRxOps *rx);

/*
 * Send one bundle to node nodeNbr, which the egress plan places at
 * host:port.  Any live connection whose peer certificate identified it as
 * nodeNbr is used, whether this node opened it or accepted it; failing
 * that a connection to host:port is opened.  Blocks until QUIC has
 * acknowledged the whole stream (the point at which the draft deems the
 * transfer complete).  The bundle, len octets, is read with read(ctx)
 * into buf, bufLen octets at a time, as the peer acknowledges what
 * buf held before.  Returns 0 on success, -1 on failure (the bundle
 * should be re-queued).
 */
int qbclEngineSendTo(QbclSession *s, uvast nodeNbr, const char *host, int port,
		uvast len, QbclReadFn read, void *ctx, unsigned char *buf,
		int bufLen);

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

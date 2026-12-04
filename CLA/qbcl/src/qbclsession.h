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
 * Called (on the engine's I/O thread) with each fully received bundle,
 * i.e. everything read from one unidirectional stream up to its FIN.
 * Returns 0 on success, -1 to fail the connection.
 */
typedef int (*QbclBundleCb)(void *user, unsigned char *bundle, int len);

/*
 * Bind the UDP socket named by cfg and start the I/O thread.  Returns
 * NULL on failure.
 */
QbclSession *qbclEngineStart(const QbclConfig *cfg, QbclBundleCb cb, void *user);

/*
 * Send one bundle to node nodeNbr, which the egress plan places at
 * host:port.  Any live connection whose peer certificate identified it as
 * nodeNbr is used, whether this node opened it or accepted it; failing
 * that a connection to host:port is opened.  Blocks until QUIC has
 * acknowledged the whole stream (the point at which the draft deems the
 * transfer complete).  Returns 0 on success, -1 on failure (the bundle
 * should be re-queued).
 */
int qbclEngineSendTo(QbclSession *s, uvast nodeNbr, const char *host, int port,
		const unsigned char *bundle, int len);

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

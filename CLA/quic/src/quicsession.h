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
 * Delivers one reassembled bundle received on any connection.  Return 0
 * on success, -1 to tear the connection down.
 */
typedef int (*QuicBundleCb)(void *user, unsigned char *bundle, int len);

/*
 * Reports the outcome of one bundle handed to quicEngineSendTo:
 * succeeded is 1 once the peer has acknowledged all of it, 0 when the
 * session ended first or the peer refused it.  Runs on the engine's I/O
 * thread, or on the sender's own thread for the unreliable service, and
 * every bundle quicEngineSendTo accepted is reported exactly once.
 */
typedef void (*QuicXmitCb)(void *user, Object bundle, int succeeded);

/*
 * Start the QUICCL engine: bind a UDP socket to cfg->host:cfg->port, load
 * TLS credentials, and spawn the internal I/O thread.  The engine accepts
 * inbound connections and can initiate outbound ones on that socket;
 * every connection carries bundles both ways.  Each received bundle is
 * delivered via cb, and the outcome of each sent one via done; both get
 * user.  Returns NULL on failure.
 */
QuicSession *quicEngineStart(const QuicClaConfig *cfg, QuicBundleCb cb,
		QuicXmitCb done, void *user);

/*
 * Send one bundle to node nodeNbr, whose QUICCL induct is at host:port.
 * If a live session to that node already exists - whether this node
 * accepted it or opened it - it is reused; otherwise a new connection is
 * opened.  The bundle is sent as QUICCL XFER_SEGMENT(s) on the data
 * stream selected by ordinal (the bundle's ECOS ordinal, 0-254; higher
 * is more urgent), or as QUIC datagrams when the unreliable service is
 * configured.
 *
 * The octets are copied, and the call returns as soon as the bundle has
 * a place in the session's transmission window: it waits only for room
 * there, not for the peer's acknowledgement, so that several bundles
 * are in flight at once.  Returns 0 when the bundle was taken, in which
 * case its outcome is reported to done with bundle as given; -1 when it
 * was not, in which case the caller still owns it and done is never
 * called.
 */
int quicEngineSendTo(QuicSession *s, uvast nodeNbr, const char *host, int port,
		const unsigned char *bundle, int len, int ordinal,
		Object bundleObj);

/*
 * Release the senders, so that they can be stopped: from now on
 * quicEngineSendTo dials no node and fails at once, including in a
 * wait for a handshake or for a session that is coming up.
 */
void quicEngineReleaseSenders(QuicSession *s);

/*
 * Stop the engine: cleanly terminate every session and join the I/O
 * thread.
 */
void quicEngineStop(QuicSession *s);

#ifdef __cplusplus
}
#endif

#endif /* QUICSESSION_H */

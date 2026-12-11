// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbcla.h: common definitions for the Qubicle convergence-layer
 * adapter (draft-ek-dtn-qubicle).
 *
 * Each bundle travels on its own QUIC unidirectional stream and is
 * framed implicitly by the stream boundaries: the sender writes the
 * bundle and closes the stream with FIN, and the receiver delivers
 * everything it read when the FIN arrives.  There is no
 * application-layer framing, signalling or acknowledgement.
 */

#ifndef QBCLA_H
#define QBCLA_H

#include "qbclparse.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The draft requests no UDP port from IANA; it recommends only that a
 * dedicated one be used.  4570 is this implementation's default and is
 * overridden by naming a port in the duct ("host:port").
 */
#define QBCL_DEFAULT_PORT     4570

#define QBCL_ALPN	      "qbcl" /* draft-ek-dtn-qubicle, section 8.1. */
/*
 * Octets of a bundle held at once, by default: a bundle is read from its
 * ZCO into a sender's buffer of this size, and an inbound stream's octets
 * are gathered into one of this size before each is handed to ION's
 * acquisition, so no bundle is held whole, however large.  -M sets it.
 */
#define QBCL_DEFAULT_WINDOW   (64 * 1024)
#define QBCL_DEFAULT_IDLE_SEC 30

/*
 * -a: a session acknowledges after this many packets that ask for it, or
 * once the max_ack_delay it advertises has passed.  2 is what RFC 9000
 * 13.2.2 advises, and ngtcp2's default.
 */
#define QBCL_ACK_THRESH	      2

/*
 * The window of one connection, -W count[:bytes]: how many bundles may be
 * in flight on it at once, each on a stream of its own, and the octets of
 * the transmit ring they pass through, which bounds the octets awaiting
 * acknowledgement.  A link carries about one window per round trip.  It
 * holds inbound too: count bounds the streams a peer may have open to
 * this node at once, and bytes the octets of the reception pool, the
 * flow-control credit the peer has.  A connection holds the ring and the
 * pool from the moment it is set up.
 */
#define QBCL_TX_WINDOW	      16
#define QBCL_TX_WINDOW_BYTES  (256 * 1024)

/*
 * Each failed dial to a node doubles the wait before the next one, up to
 * this cap (seconds), as RFC 9174 4.1 has TCPCLv4 do.
 */
#define QBCL_MAX_RECONNECT    60

/*
 * The longest a sender waits before taking a bundle again after one found
 * no session (seconds).
 */
#define QBCL_RETRY_MAX_SEC    5

/*
 * -L: the connections open at once, either way.  A peer that opens one
 * past the bound is refused.  Up to QBCL_BUSY_SLACK of those complete
 * their handshake and are then closed with QBCL_NO_ERROR, reason "busy",
 * since the draft has no code of its own for it and an application code
 * cannot be sent before the handshake is done; past those, the handshake
 * is not begun, and the peer is answered with no state kept, by a QUIC
 * CONNECTION_REFUSED (RFC 9000 5.2.2).  Handshakes, the phase an
 * unauthenticated peer drives, are also rationed per address, lest one
 * address hold every slot.
 */
#define QBCL_MAX_SESSIONS     64
#define QBCL_SESSIONS_LIMIT   1024
#define QBCL_BUSY_SLACK	      8
#define QBCL_PEER_NEGOTIATING 4
#define QBCL_BUSY_REASON      "busy"

/* -I: the reason phrase of the close that ends an idle session. */
#define QBCL_IDLE_REASON      "idle"

/*
 * -G: the congestion controllers to choose among, ngtcp2's.  CUBIC, the
 * default, and Reno read every lost packet as congestion; BBR paces at
 * the bandwidth it measures, so it keeps far more of a link whose losses
 * are noise rather than congestion - but less of a long link that fades
 * (misc/linkbench).  Cruise is made for a link in space that one flow
 * has to itself: it ignores loss and paces at the highest rate the link
 * has proven it carries, holding it through fades.  Hybla is Reno with
 * the window growing per RTT as Reno's would at 25 ms, for long
 * satellite paths.  Open loop sends at a rate a schedule gives (-G
 * openloop:bit/s), whatever the link does.  Stock ngtcp2 has none of the
 * three, so each is there only with an ngtcp2 that has it
 * (qbclCcAvailable).
 */
#define QBCL_CC_CUBIC	      0
#define QBCL_CC_RENO	      1
#define QBCL_CC_BBR	      2
#define QBCL_CC_CRUISE	      3
#define QBCL_CC_HYBLA	      4
#define QBCL_CC_OPENLOOP      5
#define QBCL_CC_LAST	      QBCL_CC_OPENLOOP

/*
 * The policies -E and -B choose among.
 *
 * -E: how far a peer's Node ID, which only its certificate gives, must be
 * authenticated before bundles are sent to it.  require, the default: the
 * certificate must verify against the trust anchors (-C, or the system's)
 * and the revocation lists (-R), a dialled peer's for the address dialled
 * too, and meet the profile of RFC 9174 4.4.2.  prefer: a dialled peer
 * whose certificate does not verify is sent to all the same, if it names
 * the node dialled.  none (-n): nothing is verified, and the Node ID the
 * certificate claims is taken as it stands.  Under require and prefer a
 * session this node accepted only receives unless its peer's certificate
 * verified: anyone may connect, and a certificate that merely claims a
 * node must not draw that node's bundles.
 *
 * -B: whether a peer's certificate that carries an Extended Key Usage
 * must name id-kp-bundleSecurity in it, as RFC 9174 4.4.5 recommends.
 * require: one that does not does not verify; prefer, the default: it
 * does, and it is logged, since requiring it would refuse certificates
 * in service; none asks only what RFC 5280 asks.  No policy refuses a
 * certificate with no Extended Key Usage at all, which 4.4.2 allows.
 */
#define QBCL_POL_REQUIRE      0
#define QBCL_POL_PREFER	      1
#define QBCL_POL_NONE	      2

/* Qubicle application error codes, for QUIC CONNECTION_CLOSE. */
#define QBCL_NO_ERROR	      0x00
#define QBCL_PROTOCOL_ERROR   0x01

#define QBCL_MAX_HOST_LEN     256
#define QBCL_MAX_PATH_LEN     1024
#define QBCL_MAX_ALPN_LEN     64

/*
 * Configuration parsed from command-line arguments.  A certificate and key
 * are required (used when accepting connections); when opening a connection
 * the peer certificate is verified against caFile unless noVerify is set.
 */
typedef struct
{
	char	 host[QBCL_MAX_HOST_LEN];
	int	 port;
	char	 certFile[QBCL_MAX_PATH_LEN]; /* server cert (PEM). */
	char	 keyFile[QBCL_MAX_PATH_LEN];  /* server key (PEM). */
	char	 caFile[QBCL_MAX_PATH_LEN];   /* trust anchors (PEM). */
	char	 crlFile[QBCL_MAX_PATH_LEN];  /* -R: revocation lists (PEM). */
	int	 noVerify;		      /* -n: verify nothing. */
	char	 alpn[QBCL_MAX_ALPN_LEN];
	int	 idleSec;		      /* QUIC max_idle_timeout. */
	int	 rcvBufSize;	/* SO_RCVBUF, bytes; 0 = OS default. */
	int	 sndBufSize;	/* SO_SNDBUF, bytes; 0 = OS default. */
	uint64_t mru;		/* Largest bundle accepted; 0 = ION's budget. */
	int	 window;	/* -M window: octets handed to ION at once. */
	int	 txWindow;	/* -W count: bundles in flight, each way. */
	int	 txWindowBytes; /* -W bytes: ring, reception pool. */
	int	 maxSessions;	/* -L: connections open at once. */
	int	 sessIdleSec;  /* -I: end a session idle this long; 0: never. */
	int	 ccAlgo;       /* -G: the congestion controller, a QBCL_CC_. */
	long	 ccRate;       /* -G openloop:bit/s: the rate it sends at. */
	int	 ackThresh;    /* -a: acknowledge after this many packets. */
	int	 ackDelayMs;   /* -a packets:ms: or after this long; 0: ngtcp2's. */
	int	 nodeIdPolicy; /* -E: a QBCL_POL_ value. */
	int	 ekuPolicy;    /* -B: id-kp-bundleSecurity, a QBCL_POL_. */

	/*
	 * -N: the node ID this node goes by, which its certificate has to
	 * name; "" until qbcla, attached to ION, sets its own ipn node ID.
	 */
	char nodeId[QBCL_MAX_NODEID_LEN];
} QbclConfig;

/*
 * The name -E and -B give a policy, a QBCL_POL_ value.
 */
static inline const char *qbclPolicyName(int policy)
{
	switch (policy)
	{
	case QBCL_POL_PREFER:
		return "prefer";

	case QBCL_POL_NONE:
		return "none";

	default:
		return "require";
	}
}

/*
 * The name -G gives a congestion controller, a QBCL_CC_ value.
 */
static inline const char *qbclCcName(int ccAlgo)
{
	switch (ccAlgo)
	{
	case QBCL_CC_RENO:
		return "reno";

	case QBCL_CC_BBR:
		return "bbr";

	case QBCL_CC_CRUISE:
		return "cruise";

	case QBCL_CC_HYBLA:
		return "hybla";

	case QBCL_CC_OPENLOOP:
		return "openloop";

	default:
		return "cubic";
	}
}

/*
 * Parse the options in argv[1..argc-2]; ION appends the duct name as the final
 * argument, which the caller consumes.  Returns 0 on success, -1 on error.
 */
int parseQbclArgs(int argc, char *argv[], QbclConfig *cfg);

#ifdef __cplusplus
}
#endif

#endif /* QBCLA_H */

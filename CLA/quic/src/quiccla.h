// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quiccla.h: common definitions for the QUIC convergence layer
 * adapter (ngtcp2 + GnuTLS).
 *
 * Bundles are carried as XFER_SEGMENT messages on QUIC streams
 * (reliable) or, with -u, as QUIC datagrams (unreliable).
 */

#ifndef QUICCLA_H
#define QUICCLA_H

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "contribnum.h"
#include "platform.h"
#include "tcpv4nodeid.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QUIC_DEFAULT_PORT     4560	   /* draft-caini-dtn-quiccl. */
#define QUIC_ALPN	      "quicclav1"  /* ALPN protocol id (QUICCLv1). */
#define QUICCLA_BUFSZ	      (256 * 1024) /* Default sizes. */
#define QUIC_LEN_PREFIX	      4		   /* uint32 BE per bundle. */
#define QUIC_DEFAULT_IDLE_SEC 30

/*
 * -L: past this many sessions a new one is refused with SESS_TERM
 * "Busy"; past QUIC_BUSY_SLACK more, its handshake is not even begun.
 * Sessions being negotiated, the phase an unauthenticated peer drives,
 * are also rationed per address, lest one address hold every slot.
 */
#define QUIC_MAX_SESSIONS     64
#define QUIC_BUSY_SLACK	      8
#define QUIC_PEER_NEGOTIATING 4

/*
 * The transmission window of one session: the transfers that may await
 * the peer's XFER_ACK at once, and the octets of their frames that may
 * be held, in ION working memory, for QUIC to retransmit from; -W
 * overrides both.  The window is what bounds a delayed link's
 * throughput: about one window per round trip.  The default octet bound
 * is one largest bundle, what a session held when it carried one
 * transfer at a time.  A frame larger than the bound is still sent, on
 * its own.
 *
 * QUIC flow control bounds the window too, from the receiving end: a
 * node gives each of a peer's data streams twice its own octet bound
 * as credit, and the connection four times it, counting the bound as
 * no less than one largest bundle.  A window past the default
 * therefore needs -W at both ends of the link.
 */
#define QUIC_TX_WINDOW	      64
#define QUIC_TX_WINDOW_MAX    65536
#define QUIC_TX_WINDOW_BYTES  QUICCLA_BUFSZ
#define QUIC_TX_BYTES_MAX     (1 << 30)

/*
 * The congestion controllers -G chooses among, ngtcp2's: CUBIC, the
 * default, and Reno read every lost packet as congestion, while BBR
 * paces at the bandwidth it measures, so it keeps far more of a link
 * whose losses are noise rather than congestion.
 */
#define QUIC_CC_CUBIC	      0
#define QUIC_CC_RENO	      1
#define QUIC_CC_BBR	      2

/*
 * Each failed dial to a node doubles the wait before the next one, up
 * to this cap (seconds), as RFC 9174 4.1 has TCPCLv4 do.
 */
#define QUIC_MAX_RECONNECT    60

/*
 * The longest a sender waits before taking a bundle again after one
 * found no session (seconds).
 */
#define QUIC_RETRY_MAX_SEC    5

/*
 * Reception: a session receives a bundle into a window of this many
 * octets and hands it to ION's acquisition a window at a time, so a
 * bundle of any size is received in fixed memory; -M sets the window.
 */
#define QUIC_ACQ_WINDOW	      (256 * 1024)
#define QUIC_ACQ_WINDOW_MIN   4096
#define QUIC_ACQ_WINDOW_MAX   (1 << 30)

#define QUIC_MAX_HOST_LEN     256
#define QUIC_MAX_PATH_LEN     1024
#define QUIC_MAX_ALPN_LEN     64

/*
 * Sessions, dials and senders are keyed on node IDs, in any scheme
 * (RFC 9174 4.6, which the draft follows), each held in this many
 * octets: room for any EID that ION can name a plan's neighbour by
 * (MAX_EID_LEN, 80) and for any ipn node ID, whose three numbers are
 * 20 digits at most.  A peer that names a longer node ID names none.
 */
#define QUIC_MAX_NODEID_LEN   128

/*
 * The policies -E and -B choose among.  QUICCL leaves certificates to
 * QUIC's TLS, so both are TCPCLv4's, from RFC 9174.
 *
 * -E: how far a peer's certificate must vouch for the node ID it names
 * in its SESS_INIT, by a NODE-ID (4.4.1, 4.4.4.3).  REQUIRE ends a
 * session whose peer's certificate carries no NODE-ID; PREFER keeps
 * it, but one the peer opened is then inbound only; NONE routes on the
 * node ID as claimed.  A certificate whose NODE-IDs name other nodes
 * ends the session whatever the policy.
 *
 * -B: whether a peer's certificate that carries an Extended Key Usage
 * must name id-kp-bundleSecurity in it, as 4.4.5 recommends.  REQUIRE
 * refuses one that does not; PREFER, the default, accepts it and says
 * so, since requiring it would refuse certificates in service; NONE
 * asks only what RFC 5280 asks.  None refuses a certificate with no
 * EKU, which 4.4.2 does not ask for.
 */
#define QUIC_POL_REQUIRE      0
#define QUIC_POL_PREFER	      1
#define QUIC_POL_NONE	      2

/*
 * Configuration parsed from command-line arguments.  A certificate and key
 * are required (used when accepting connections); when opening a connection
 * the peer certificate is verified against caFile unless noVerify is set.
 */
typedef struct
{
	char host[QUIC_MAX_HOST_LEN];
	int  port;
	char certFile[QUIC_MAX_PATH_LEN]; /* server cert (PEM). */
	char keyFile[QUIC_MAX_PATH_LEN];  /* server key (PEM). */
	char caFile[QUIC_MAX_PATH_LEN];	  /* trust anchors (PEM). */
	char crlFile[QUIC_MAX_PATH_LEN];  /* -R: revocation lists (PEM). */
	int  noVerify;			  /* -n: verify no peer. */
	char alpn[QUIC_MAX_ALPN_LEN];
	int  idleSec;
	int  unreliable;		  /* use QUIC datagrams, not streams. */
	int  segmentMru; /* advertised Segment MRU; 0 = default. */
	int  rcvBufSize; /* SO_RCVBUF, bytes; 0 = OS default. */
	int  sndBufSize; /* SO_SNDBUF, bytes; 0 = OS default. */

	/* -W: transfers awaiting XFER_ACK, and octets of their frames. */
	int txWindow;
	int txWindowBytes;

	/* -G: the congestion controller, a QUIC_CC_ value. */
	int ccAlgo;

	/* -I: end a session that carried no transfer this long; 0: never. */
	int sessIdleSec;

	/* -L: sessions open at once. */
	int maxSessions;

	/* -E: node ID authentication, a QUIC_POL_ value. */
	int eidPolicy;

	/*
	 * -N: the node ID this node names itself by in its SESS_INIT; ""
	 * until quiccla, attached to ION, sets its own ipn node ID.
	 */
	char nodeId[QUIC_MAX_NODEID_LEN];

	/* -B: id-kp-bundleSecurity in the peer's EKU, a QUIC_POL_ value. */
	int ekuPolicy;

	/*
	 * -M: the largest bundle accepted (0: ION's reception budget), and
	 * the octets of one acquired at a time.
	 */
	uint64_t transferMru;
	int	 acqWindow;
} QuicClaConfig;

/*
 * Parse a duct name of the form "host[:port]" into components, where
 * host is a DNS name, an IPv4 address, or an IPv6 address in brackets
 * ("[::1]:4556"); the brackets are stripped, so host is what
 * getaddrinfo() wants.  An IPv6 address without them ("::1") is taken
 * whole, as a host with no port.  Returns 0 on success, -1 on error.
 * Leaves *port at the caller's default when no ":port" is present.
 */
static inline int parseQuicDuctName(const char *ductName, char *host, int *port)
{
	const char *hostStart;
	const char *colon;
	size_t	    hostLen;

	if (ductName == NULL || host == NULL || port == NULL)
	{
		return -1;
	}

	if (*ductName == '[') /* An IPv6 address in brackets. */
	{
		hostStart = ductName + 1;
		colon = strchr(hostStart, ']');
		if (colon == NULL || (colon[1] != ':' && colon[1] != '\0'))
		{
			return -1;
		}

		hostLen = (size_t) (colon - hostStart);
		colon = (colon[1] == ':' ? colon + 1 : NULL);
	}
	else
	{
		/*
		 * A name without brackets has at most one colon, before
		 * the port; more than one makes it an IPv6 address,
		 * with no port.
		 */

		hostStart = ductName;
		colon = strchr(hostStart, ':');
		if (colon != NULL && strchr(colon + 1, ':') != NULL)
		{
			colon = NULL;
		}

		hostLen = (colon == NULL ? strlen(hostStart) :
					   (size_t) (colon - hostStart));
	}

	if (hostLen == 0 || hostLen >= QUIC_MAX_HOST_LEN)
	{
		return -1;
	}

	if (colon != NULL && contribParseInt(colon + 1, 1, 65535, port) < 0)
	{
		return -1;
	}

	memcpy(host, hostStart, hostLen);
	host[hostLen] = '\0';
	return 0;
}

/*
 * The node ID of the node an EID names, into nodeId, which holds size
 * octets: for an ipn EID "ipn:N.0" ("ipn:A.N.0" with an allocator
 * other than the default), its service being no part of the node; for
 * a dtn EID "dtn://name/", the EID up to its node name (RFC 9171
 * 4.2.5.1.1); any other EID as it is, there being no rule to apply.
 * Returns 0, or -1, nodeId left empty, when the EID names no node -
 * none at all, an ipn EID that does not parse, dtn:none, a dtn EID
 * with no node name - or its node ID does not fit.
 */
static inline int quicNodeIdOfEid(const char *eid, char *nodeId, size_t size)
{
	uint64_t allocator;
	uint64_t node;
	size_t	 nameLen;
	int	 n;

	if (nodeId == NULL || size == 0)
	{
		return -1;
	}

	nodeId[0] = '\0';
	if (eid == NULL || eid[0] == '\0')
	{
		return -1;
	}

	if (tcpv4NodeIdIpn(eid, &allocator, &node))
	{
		if (allocator == 0)
		{
			n = snprintf(nodeId, size, "ipn:%llu.0",
					(unsigned long long) node);
		}
		else
		{
			n = snprintf(nodeId, size, "ipn:%llu.%llu.0",
					(unsigned long long) allocator,
					(unsigned long long) node);
		}
	}
	else if (strncasecmp(eid, "ipn:", 4) == 0)
	{
		return -1; /* Not a well-formed ipn EID. */
	}
	else if (strncmp(eid, "dtn:", 4) == 0)
	{
		if (strncmp(eid + 4, "//", 2) != 0)
		{
			return -1; /* dtn:none, or no node name. */
		}

		nameLen = strcspn(eid + 6, "/");
		if (nameLen == 0 || nameLen >= size)
		{
			return -1;
		}

		n = snprintf(nodeId, size, "dtn://%.*s/", (int) nameLen, eid + 6);
	}
	else
	{
		n = snprintf(nodeId, size, "%s", eid);
	}

	if (n < 0 || (size_t) n >= size)
	{
		nodeId[0] = '\0';
		return -1;
	}

	return 0;
}

/*
 * The node ID of the neighbour an egress plan names, into nodeId, which
 * holds size octets: a plan's neighbour EID is a node ID in whatever
 * scheme, "ipn:2.0" from ipnadmin or bpadmin, "dtn://name/" from
 * dtn2admin or bpadmin, and is reduced as quicNodeIdOfEid reduces an
 * EID.  Returns -1, nodeId left empty, for a plan whose neighbour is no
 * one node: one of ION's wild cards, which end in '~' and stand for
 * every node whose ID they begin (lookupPlan), or an EID that names no
 * node.
 */
static inline int quicPlanNodeId(const char *neighborEid, char *nodeId,
		size_t size)
{
	size_t len;

	if (nodeId != NULL && size > 0)
	{
		nodeId[0] = '\0';
	}

	if (neighborEid == NULL)
	{
		return -1;
	}

	len = strlen(neighborEid);
	if (len > 0 && neighborEid[len - 1] == '~')
	{
		return -1;
	}

	return quicNodeIdOfEid(neighborEid, nodeId, size);
}

/*
 * Parse -N's node ID, the one this node names itself by, into nodeId,
 * which holds size octets.  It has to be a node ID, a URI (RFC 9174
 * 4.6) that names a node and is that node's ID as peers compare node
 * IDs: "dtn://name/", not "dtn://name/in" or "dtn://name"; an ipn EID,
 * whose service is no part of its node, kept as "ipn:N.0"; any other
 * URI as it is.  Returns 0, or -1, nodeId left empty, if it is not one
 * or does not fit.
 */
static inline int parseQuicNodeId(const char *arg, char *nodeId, size_t size)
{
	size_t len;

	if (nodeId != NULL && size > 0)
	{
		nodeId[0] = '\0';
	}

	if (arg == NULL)
	{
		return -1;
	}

	len = strlen(arg);
	if (len >= size || !tcpv4NodeIdIsWellFormed((const uint8_t *) arg, len))
	{
		return -1;
	}

	if (quicNodeIdOfEid(arg, nodeId, size) < 0)
	{
		return -1;
	}

	if (!tcpv4NodeIdMatches(nodeId, arg))
	{
		nodeId[0] = '\0';
		return -1; /* An endpoint, not its node. */
	}

	return 0;
}

/*
 * Parse -W's "count[:bytes]": how many transfers, and how many octets
 * of their frames, may await acknowledgment on one session at once.
 * Omitting ":bytes" leaves the octet bound at its default.  Neither
 * may be 0: a session takes its window's slots when it starts, and the
 * frames are copies held in working memory.  Returns 0, or -1.
 */
static inline int parseQuicTxWindow(const char *arg, QuicClaConfig *cfg)
{
	char *end;
	long  count;
	long  bytes = cfg->txWindowBytes;

	errno = 0;
	count = strtol(arg, &end, 10);
	if (errno != 0 || end == arg || count < 1 || count > QUIC_TX_WINDOW_MAX)
	{
		return -1;
	}

	if (*end == ':')
	{
		arg = end + 1;
		errno = 0;
		bytes = strtol(arg, &end, 10);
		if (errno != 0 || end == arg || bytes < 1 ||
				bytes > QUIC_TX_BYTES_MAX)
		{
			return -1;
		}
	}

	if (*end != '\0')
	{
		return -1;
	}

	cfg->txWindow = (int) count;
	cfg->txWindowBytes = (int) bytes;
	return 0;
}

/*
 * Parse -M's "mru[:window]": the largest bundle accepted, 0 for no
 * limit, and the acquisition window.  Omitting ":window" leaves the
 * window at its default.  Returns 0, or -1.
 */
static inline int parseQuicMru(const char *arg, QuicClaConfig *cfg)
{
	char		  *end;
	unsigned long long mru;
	long		   window = cfg->acqWindow;

	if (*arg < '0' || *arg > '9')
	{
		return -1;
	}

	errno = 0;
	mru = strtoull(arg, &end, 10);
	if (errno != 0)
	{
		return -1;
	}

	if (*end == ':')
	{
		arg = end + 1;
		errno = 0;
		window = strtol(arg, &end, 10);
		if (errno != 0 || end == arg || window < QUIC_ACQ_WINDOW_MIN ||
				window > QUIC_ACQ_WINDOW_MAX)
		{
			return -1;
		}
	}

	if (*end != '\0')
	{
		return -1;
	}

	cfg->transferMru = mru == 0 ? UINT64_MAX : (uint64_t) mru;
	cfg->acqWindow = (int) window;
	return 0;
}

/*
 * The name -G gives a congestion controller, a QUIC_CC_ value.
 */
static inline const char *quicCcName(int ccAlgo)
{
	switch (ccAlgo)
	{
	case QUIC_CC_RENO:
		return "reno";

	case QUIC_CC_BBR:
		return "bbr";

	default:
		return "cubic";
	}
}

/*
 * Parse -G's congestion controller: reno, cubic or bbr.  Returns 0, or
 * -1.
 */
static inline int parseQuicCc(const char *arg, QuicClaConfig *cfg)
{
	int cc;

	for (cc = QUIC_CC_CUBIC; cc <= QUIC_CC_BBR; cc++)
	{
		if (strcmp(arg, quicCcName(cc)) == 0)
		{
			cfg->ccAlgo = cc;
			return 0;
		}
	}

	return -1;
}

/*
 * The name of a QUIC_POL_ policy; and parse one, "require",
 * "prefer" or "none", into *policy, returning 0, or -1.
 */
static inline const char *quicPolicyName(int policy)
{
	switch (policy)
	{
	case QUIC_POL_PREFER:
		return "prefer";

	case QUIC_POL_NONE:
		return "none";

	default:
		return "require";
	}
}

static inline int parseQuicPolicy(const char *arg, int *policy)
{
	int p;

	for (p = QUIC_POL_REQUIRE; p <= QUIC_POL_NONE; p++)
	{
		if (strcmp(arg, quicPolicyName(p)) == 0)
		{
			*policy = p;
			return 0;
		}
	}

	return -1;
}

/*
 * Parse optional command-line arguments.
 *
 *   -c <certfile>  certificate (PEM)               [required]
 *   -k <keyfile>   private key (PEM)               [required]
 *   -C <cafile>    CA trust anchors (PEM)
 *   -R <crlfile>   certificate revocation lists (PEM)
 *   -A <alpn>      ALPN protocol id (default "quicclav1")
 *   -n             do not verify the peer certificate (implies -E none)
 *   -E <policy>    node ID authentication: require (default), prefer,
 *                  none
 *   -N <node ID>   the node ID this node names itself by (default
 *                  ipn:N.0, N being ION's own node number)
 *   -B <policy>    id-kp-bundleSecurity: require, prefer (default), none
 *   -u             use the unreliable (QUIC datagram) service
 *   -S <bytes>     advertised Segment MRU (default 262144)
 *   -r <bytes>     UDP socket receive buffer (SO_RCVBUF; 0 = OS default)
 *   -w <bytes>     UDP socket send buffer (SO_SNDBUF; 0 = OS default)
 *   -t <seconds>   idle timeout (default 30)
 *   -W <count>[:<bytes>]  transfers, and octets of their frames, that
 *                  may await acknowledgment on one session at once
 *                  (default 64:262144)
 *   -M <mru>[:<window>]  largest bundle accepted (0: no limit; default
 *                  ION's reception budget), and the octets of one
 *                  acquired at a time (default 262144)
 *
 * Scans the options in argv[1..argc-2]; ION appends the duct name as
 * the final argument (the host), which the caller consumes.
 * Returns 0 on success, -1 on error.
 */
static inline int parseQuicArgs(int argc, char *argv[], QuicClaConfig *cfg)
{
	int i;
	int eidGiven = 0;

	memset(cfg, 0, sizeof(QuicClaConfig));
	cfg->port = QUIC_DEFAULT_PORT;
	cfg->idleSec = QUIC_DEFAULT_IDLE_SEC;
	cfg->maxSessions = QUIC_MAX_SESSIONS;
	cfg->txWindow = QUIC_TX_WINDOW;
	cfg->txWindowBytes = QUIC_TX_WINDOW_BYTES;
	cfg->ccAlgo = QUIC_CC_CUBIC;
	cfg->ekuPolicy = QUIC_POL_PREFER;
	cfg->acqWindow = QUIC_ACQ_WINDOW;
	istrcpy(cfg->alpn, QUIC_ALPN, QUIC_MAX_ALPN_LEN);

	for (i = 1; i < argc - 1; i++)
	{
		if (strcmp(argv[i], "-c") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->certFile, argv[++i], QUIC_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->keyFile, argv[++i], QUIC_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-C") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->caFile, argv[++i], QUIC_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-R") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->crlFile, argv[++i], QUIC_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-A") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->alpn, argv[++i], QUIC_MAX_ALPN_LEN);
		}
		else if (strcmp(argv[i], "-n") == 0)
		{
			cfg->noVerify = 1;
		}
		else if (strcmp(argv[i], "-E") == 0 && i + 1 < argc)
		{
			if (parseQuicPolicy(argv[++i], &cfg->eidPolicy) < 0)
			{
				putErrmsg("quiccla: bad -E policy.", argv[i]);
				return -1;
			}

			eidGiven = 1;
		}
		else if (strcmp(argv[i], "-N") == 0 && i + 1 < argc)
		{
			if (parseQuicNodeId(argv[++i], cfg->nodeId,
					    sizeof(cfg->nodeId)) < 0)
			{
				putErrmsg("quiccla: bad -N node ID.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-B") == 0 && i + 1 < argc)
		{
			if (parseQuicPolicy(argv[++i], &cfg->ekuPolicy) < 0)
			{
				putErrmsg("quiccla: bad -B policy.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-u") == 0)
		{
			cfg->unreliable = 1;
		}
		else if (strcmp(argv[i], "-S") == 0 && i + 1 < argc)
		{
			cfg->segmentMru = atoi(argv[++i]);
		}
		else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc)
		{
			cfg->rcvBufSize = atoi(argv[++i]);
		}
		else if (strcmp(argv[i], "-w") == 0 && i + 1 < argc)
		{
			cfg->sndBufSize = atoi(argv[++i]);
		}
		else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
		{
			cfg->idleSec = atoi(argv[++i]);
			if (cfg->idleSec < 1)
			{
				cfg->idleSec = QUIC_DEFAULT_IDLE_SEC;
			}
		}
		else if (strcmp(argv[i], "-I") == 0 && i + 1 < argc)
		{
			cfg->sessIdleSec = atoi(argv[++i]);
			if (cfg->sessIdleSec < 0)
			{
				cfg->sessIdleSec = 0;
			}
		}
		else if (strcmp(argv[i], "-L") == 0 && i + 1 < argc)
		{
			cfg->maxSessions = atoi(argv[++i]);
			if (cfg->maxSessions < 1)
			{
				putErrmsg("quiccla: bad -L session limit.",
						argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-W") == 0 && i + 1 < argc)
		{
			if (parseQuicTxWindow(argv[++i], cfg) < 0)
			{
				putErrmsg("quiccla: bad -W window.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-M") == 0 && i + 1 < argc)
		{
			if (parseQuicMru(argv[++i], cfg) < 0)
			{
				putErrmsg("quiccla: bad -M mru[:window].",
						argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-G") == 0 && i + 1 < argc)
		{
			if (parseQuicCc(argv[++i], cfg) < 0)
			{
				putErrmsg("quiccla: bad -G congestion control.",
						argv[i]);
				return -1;
			}
		}
		else
		{
			putErrmsg("quiccla: unknown argument.", argv[i]);
			return -1;
		}
	}

	/*
	 * A NODE-ID is only as good as the certificate that carries it,
	 * so -n, which gives up on checking certificates, gives up on
	 * node IDs too, unless -E says otherwise.
	 */

	if (cfg->noVerify && !eidGiven)
	{
		cfg->eidPolicy = QUIC_POL_NONE;
	}

	/*
	 * Revocation is a question about a certificate one checks at
	 * all; -n with -R would leave the operator believing it asked.
	 */

	if (cfg->noVerify && cfg->crlFile[0] != '\0')
	{
		putErrmsg("quiccla: -R is meaningless with -n.", NULL);
		return -1;
	}

	return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* QUICCLA_H */

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbcla.c: BP Qubicle convergence-layer daemon
 * (draft-ek-dtn-qubicle).
 *
 * Accepts inbound connections and injects the bundles
 * they carry into ION, and drains each qbcl outduct,
 * transmitting over a connection to that outduct's
 * endpoint (opening one on demand).
 */
// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include "qbcla.h"
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "bp.h"
#include "bpP.h"
#include "contribnum.h"
#include "ion.h"
#include "ioncompat.h"
#include "platform_sm.h"
#include "psm.h"
#include "qbclparse.h"
#include "qbclsession.h"
#include "qbcltls.h"
#include "sdrlist.h"
#include "sdrxn.h"
#include "tcpv4nodeid.h"
#include "zco.h"

/*
 * Receive-side state: the induct whose acquisition areas every inbound
 * bundle (on any connection) is acquired into, and the attendant that
 * lets an acquisition wait for reception space.
 */

typedef struct
{
	VInduct	    *vduct;
	ReqAttendant attendant;
} ReceiverParms;

/* The reception context of one inbound stream. */

typedef struct
{
	AcqWorkArea *work;
	int	     begun; /* bpBeginAcq called for the bundle. */
} RxContext;

/* What a sender reads a bundle from. */

typedef struct
{
	Sdr	  sdr;
	ZcoReader reader;
} ZcoSource;

/*
 * One egress neighbour: a node reachable via a qbcl outduct named
 * "host[:port]".  A sender thread drains the outduct and transmits each
 * bundle over a connection to the node nodeId names, the neighbour of the
 * plan that cites the outduct, in any scheme; the engine finds it among
 * the connections it has accepted (the peer certificate names the node)
 * or opens one to host:port.  nodeId is empty for an outduct that no plan
 * cites; each of its bundles then goes to its own proximate node (see
 * bundleProxNode).
 */

typedef struct QbclNeighbor
{
	struct QbclNeighbor *next;
	char		     nodeId[QBCL_MAX_NODEID_LEN];
	char		     host[QBCL_MAX_HOST_LEN];
	int		     port;
	char		     outductName[MAX_CL_DUCT_NAME_LEN + 1];
	VOutduct	    *vduct;
	pthread_t	     sender;
	int		     hasSender;
} QbclNeighbor;

static QbclSession    *Engine;
static ReceiverParms   Rx;
static QbclNeighbor   *Neighbors;
static pthread_mutex_t NeighborsMutex = PTHREAD_MUTEX_INITIALIZER;
static volatile int    Running;

static void interruptThread(int signum)
{
	(void) signum;

	isignal(SIGTERM, interruptThread);
	Running = 0;
	ionKillMainThread("qbcla");
}

/* A policy's name, for -E and -B, as a QBCL_POL_ value; -1 if none. */

static int parsePolicy(const char *arg)
{
	int policy;

	for (policy = QBCL_POL_REQUIRE; policy <= QBCL_POL_NONE; policy++)
	{
		if (strcmp(arg, qbclPolicyName(policy)) == 0)
		{
			return policy;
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
 *   -A <alpn>      ALPN protocol id (default "qbcl")
 *   -n             do not verify the peer certificate (implies -E none)
 *   -E <policy>    Node ID authentication: require (default), prefer or
 *                  none
 *   -B <policy>    id-kp-bundleSecurity: require, prefer (default), none
 *   -N <node ID>   the node ID this node goes by, which its certificate
 *                  must name (default ipn:N.0, N being ION's node number)
 *   -r <bytes>     UDP socket receive buffer (SO_RCVBUF; 0 = OS default)
 *   -w <bytes>     UDP socket send buffer (SO_SNDBUF; 0 = OS default)
 *   -t <seconds>   idle timeout (default 30)
 *   -M <mru>[:<window>]  largest bundle accepted, and acquisition window
 *   -W <count>[:<bytes>]  bundles in flight on one connection, and the
 *                  octets of its transmit ring and reception pool
 *                  (default 16:262144)
 *   -L <count>     connections open at once (default 64)
 *   -I <seconds>   end a session that carries no bundle for this long
 *                  (default 0: never)
 *   -G <cc>        congestion control: reno, cubic (default), bbr, or,
 *                  where ngtcp2 has them, cruise, hybla, or
 *                  openloop:<bit/s>, which sends at that rate, IP and
 *                  UDP headers included, whatever the link does
 *   -a <packets>[:<ms>]
 *                  acknowledge after this many packets that ask for it
 *                  (default 2), or after ms (1-16383) when fewer came,
 *                  advertised as max_ack_delay where above its 25 ms;
 *                  without ms, ngtcp2 waits an eighth of the RTT, which
 *                  on a short path with a narrow return link sends an
 *                  ACK for nearly every packet of a paced sender.  ms
 *                  needs an ngtcp2 that has the setting
 *
 * Scans the options in argv[1..argc-2]; ION appends the duct name as the
 * final argument (the host), which the caller consumes.
 */
int parseQbclArgs(int argc, char *argv[], QbclConfig *cfg)
{
	int i;
	int policySet = 0;

	memset(cfg, 0, sizeof(QbclConfig));
	cfg->port = QBCL_DEFAULT_PORT;
	cfg->idleSec = QBCL_DEFAULT_IDLE_SEC;
	cfg->window = QBCL_DEFAULT_WINDOW;
	cfg->txWindow = QBCL_TX_WINDOW;
	cfg->txWindowBytes = QBCL_TX_WINDOW_BYTES;
	cfg->maxSessions = QBCL_MAX_SESSIONS;
	cfg->ccAlgo = QBCL_CC_CUBIC;
	cfg->ackThresh = QBCL_ACK_THRESH;
	cfg->ekuPolicy = QBCL_POL_PREFER;
	istrcpy(cfg->alpn, QBCL_ALPN, QBCL_MAX_ALPN_LEN);

	for (i = 1; i < argc - 1; i++)
	{
		if (strcmp(argv[i], "-c") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->certFile, argv[++i], QBCL_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->keyFile, argv[++i], QBCL_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-C") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->caFile, argv[++i], QBCL_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-R") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->crlFile, argv[++i], QBCL_MAX_PATH_LEN);
		}
		else if (strcmp(argv[i], "-A") == 0 && i + 1 < argc)
		{
			istrcpy(cfg->alpn, argv[++i], QBCL_MAX_ALPN_LEN);
		}
		else if (strcmp(argv[i], "-E") == 0 && i + 1 < argc)
		{
			cfg->nodeIdPolicy = parsePolicy(argv[++i]);
			if (cfg->nodeIdPolicy < 0)
			{
				putErrmsg("qbcla: bad -E node ID policy.",
						argv[i]);
				return -1;
			}

			policySet = 1;
		}
		else if (strcmp(argv[i], "-B") == 0 && i + 1 < argc)
		{
			cfg->ekuPolicy = parsePolicy(argv[++i]);
			if (cfg->ekuPolicy < 0)
			{
				putErrmsg("qbcla: bad -B policy.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-N") == 0 && i + 1 < argc)
		{
			if (qbclParseNodeId(argv[++i], cfg->nodeId,
					    sizeof(cfg->nodeId)) < 0)
			{
				putErrmsg("qbcla: bad -N node ID.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-n") == 0)
		{
			cfg->noVerify = 1;
		}
		else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc)
		{
			if (contribParseInt(argv[++i], 0, INT_MAX,
					    &cfg->rcvBufSize) < 0)
			{
				putErrmsg("qbcla: bad -r size.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-w") == 0 && i + 1 < argc)
		{
			if (contribParseInt(argv[++i], 0, INT_MAX,
					    &cfg->sndBufSize) < 0)
			{
				putErrmsg("qbcla: bad -w size.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-M") == 0 && i + 1 < argc)
		{
			if (qbclParseMru(argv[++i], &cfg->mru, &cfg->window) < 0)
			{
				putErrmsg("qbcla: bad -M mru[:window].", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-W") == 0 && i + 1 < argc)
		{
			if (qbclParseWindow(argv[++i], &cfg->txWindow,
					    &cfg->txWindowBytes) < 0)
			{
				putErrmsg("qbcla: bad -W count[:bytes].",
						argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-L") == 0 && i + 1 < argc)
		{
			if (contribParseInt(argv[++i], 1, QBCL_SESSIONS_LIMIT,
					    &cfg->maxSessions) < 0)
			{
				putErrmsg("qbcla: bad -L session limit.",
						argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-I") == 0 && i + 1 < argc)
		{
			if (contribParseInt(argv[++i], 0, 86400,
					    &cfg->sessIdleSec) < 0)
			{
				putErrmsg("qbcla: bad -I seconds.", argv[i]);
				return -1;
			}
		}
		else if (strcmp(argv[i], "-a") == 0 && i + 1 < argc)
		{
			char packets[16];
			const char *colon;
			size_t len;

			i++;
			colon = strchr(argv[i], ':');
			len = colon ? (size_t) (colon - argv[i]) : strlen(argv[i]);
			if (len >= sizeof(packets))
			{
				putErrmsg("qbcla: bad -a packets.", argv[i]);
				return -1;
			}

			memcpy(packets, argv[i], len);
			packets[len] = '\0';
			if (contribParseInt(packets, 1, 1000,
					    &cfg->ackThresh) < 0)
			{
				putErrmsg("qbcla: bad -a packets.", argv[i]);
				return -1;
			}

			/* packets:ms waits ms before acknowledging fewer;
			 * RFC 9000 18.2 keeps max_ack_delay below 2^14 ms. */
			cfg->ackDelayMs = 0;
			if (colon != NULL)
			{
				if (!qbclAckDelayAvailable())
				{
					putErrmsg("qbcla: this ngtcp2 cannot "
						  "set the ACK delay.",
							argv[i]);
					return -1;
				}

				if (contribParseInt(colon + 1, 1, 16383,
						    &cfg->ackDelayMs) < 0)
				{
					putErrmsg("qbcla: bad -a ms.",
							argv[i]);
					return -1;
				}
			}
		}
		else if (strcmp(argv[i], "-G") == 0 && i + 1 < argc)
		{
			int	    cc;
			const char *colon;
			size_t	    len;

			i++;
			colon = strchr(argv[i], ':');
			len = colon ? (size_t) (colon - argv[i]) : strlen(argv[i]);
			for (cc = QBCL_CC_CUBIC; cc <= QBCL_CC_LAST; cc++)
			{
				if (strlen(qbclCcName(cc)) == len &&
				    strncmp(argv[i], qbclCcName(cc), len) == 0)
				{
					break;
				}
			}

			if (cc > QBCL_CC_LAST)
			{
				putErrmsg("qbcla: bad -G congestion control.",
						argv[i]);
				return -1;
			}

			if (!qbclCcAvailable(cc))
			{
				putErrmsg("qbcla: this ngtcp2 has no such "
					  "congestion control.",
						argv[i]);
				return -1;
			}

			/* openloop needs its rate; no other takes one. */
			cfg->ccRate = 0;
			if ((cc == QBCL_CC_OPENLOOP) != (colon != NULL) ||
			    (colon != NULL &&
			     contribParseLong(colon + 1, 8000, 2000000000L,
					      &cfg->ccRate) < 0))
			{
				putErrmsg("qbcla: bad -G rate; openloop "
					  "takes openloop:bit/s.",
						argv[i]);
				return -1;
			}

			cfg->ccAlgo = cc;
		}
		else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
		{
			if (contribParseInt(argv[++i], 2, 86400, &cfg->idleSec) <
					0)
			{
				putErrmsg("qbcla: bad -t seconds.", argv[i]);
				return -1;
			}
		}
		else
		{
			putErrmsg("qbcla: unknown argument.", argv[i]);
			return -1;
		}
	}

	/*
	 * -n verifies nothing, so no Node ID can be authenticated: it
	 * implies -E none, and goes with no other policy.
	 */

	if (cfg->noVerify)
	{
		if (policySet && cfg->nodeIdPolicy != QBCL_POL_NONE)
		{
			putErrmsg("qbcla: -n verifies nothing, so only -E none "
				  "goes with it.",
					qbclPolicyName(cfg->nodeIdPolicy));
			return -1;
		}

		cfg->nodeIdPolicy = QBCL_POL_NONE;
	}

	/*
	 * Revocation is a question about a certificate one checks at
	 * all; under -E none, which -n implies, nothing is checked, and
	 * -R would leave the operator believing it asked.
	 */

	if (cfg->nodeIdPolicy == QBCL_POL_NONE && cfg->crlFile[0] != '\0')
	{
		putErrmsg("qbcla: -R is meaningless when nothing is verified "
			  "(-n, -E none).",
				NULL);
		return -1;
	}

	return 0;
}

/*
 * Reception into ION.  Each inbound stream a connection may have open has
 * an acquisition area of its own, taken when the connection is set up:
 * the streams of a connection interleave, so their bundles are acquired
 * side by side.  bpContinueAcq is given the attendant so that, when ZCO
 * reception space is exhausted, it blocks until space frees rather than
 * dropping the bundle; that stalls the engine's delivery thread, and the
 * connection's flow-control credit, which comes back only for what was
 * delivered, backpressures the QUIC sender.  rxAppend and rxEnd run on
 * the delivery thread, rxCancel and rxClose on the I/O thread.
 */

static void *rxOpen(void *user)
{
	ReceiverParms *rx = user;
	RxContext     *ctx = MTAKE(sizeof(RxContext));

	if (ctx == NULL)
	{
		return NULL;
	}

	ctx->begun = 0;
	ctx->work = bpGetAcqArea(rx->vduct);
	if (ctx->work == NULL)
	{
		MRELEASE(ctx);
		return NULL;
	}

	return ctx;
}

static int rxAppend(void *c, const unsigned char *data, int len)
{
	RxContext *ctx = c;

	if (!ctx->begun)
	{
		if (bpBeginAcq(ctx->work, 0, NULL) < 0)
		{
			putErrmsg("qbcla: can't begin acquisition.", NULL);
			return -1;
		}

		ctx->begun = 1;
	}

	if (bpContinueAcq(ctx->work, (char *) (uintptr_t) data, len,
			    &Rx.attendant, 0) < 0)
	{
		putErrmsg("qbcla: can't acquire bundle.", itoa(len));
		return -1;
	}

	return 0;
}

static int rxEnd(void *c)
{
	RxContext *ctx = c;

	ctx->begun = 0;
	if (bpEndAcq(ctx->work) < 0)
	{
		putErrmsg("qbcla: can't end acquisition.", NULL);
		return -1;
	}

	return 0;
}

static void rxCancel(void *c)
{
	RxContext *ctx = c;

	if (ctx->begun)
	{
		oK(bpCancelAcq(ctx->work));
		ctx->begun = 0;
	}
}

static void rxClose(void *c)
{
	RxContext *ctx = c;

	rxCancel(ctx);
	bpReleaseAcqArea(ctx->work);
	MRELEASE(ctx);
}

/*
 * Report one bundle's outcome to BP, once the engine has settled it: on
 * the engine's I/O thread when the peer has acknowledged the bundle's
 * whole stream or the stream or connection ended first, or on the thread
 * that stops the engine for what was still in flight.
 */

static void xmitDone(Object bundleZco, int succeeded)
{
	if (succeeded)
	{
		if (bpHandleXmitSuccess(bundleZco) < 0)
		{
			putErrmsg("qbcla can't handle xmit success.", NULL);
			ionKillMainThread("qbcla");
		}

		return;
	}

	if (bpHandleXmitFailure(bundleZco) < 0)
	{
		putErrmsg("qbcla can't handle xmit failure.", NULL);
		ionKillMainThread("qbcla");
	}
}

/* Read the next part of a bundle out of its ZCO. */

static int readZco(void *c, unsigned char *buf, int len)
{
	ZcoSource *src = c;
	int	   n;

	if (sdr_begin_xn(src->sdr) == 0)
	{
		return -1;
	}

	n = zco_transmit(src->sdr, &src->reader, len, (char *) buf);
	if (sdr_end_xn(src->sdr) < 0 || n < 0)
	{
		putErrmsg("Can't issue from ZCO.", NULL);
		return -1;
	}

	return n;
}

/*
 * Fill in the MRU the operator left to us - what ION will accept, the
 * reception ZCO budget of this node, as tcpv4cla does - and say what it
 * and the window came to.
 */

static void resolveMru(QbclConfig *cfg)
{
	Sdr    sdr = getIonsdr();
	double budget;
	char   txt[160];

	if (cfg->mru == 0)
	{
		CHKVOID(sdr_begin_xn(sdr)); /* Just to lock memory. */
		budget = zco_get_max_heap_occupancy(sdr, ZcoInbound) +
				zco_get_max_file_occupancy(sdr, ZcoInbound) +
				zco_get_max_bulk_occupancy(sdr, ZcoInbound);
		sdr_exit_xn(sdr);
		cfg->mru = budget > 0.0 ? (uint64_t) budget : UINT64_MAX;
	}

	isprintf(txt, sizeof(txt),
			"[i] qbcla: MRU " UVAST_FIELDSPEC ", window %d bytes, %d \
bundles in flight in %d bytes.",
			(uvast) cfg->mru, cfg->window, cfg->txWindow,
			cfg->txWindowBytes);
	writeMemo(txt);
}

#if defined(BPP_BUNDLE_LAYOUT_EXACT)
/*
 * The node a bundle in an outduct that no plan cites is to be sent to:
 * its proximate node, the neighbour EID of the plan that enqueued it,
 * which ION records with the bundle and keeps while it is in transit.  A
 * shaper or tunnel CLA that moves bundles on from its own duct to such an
 * outduct (quotaclo; zclo with its carriers) leaves it as the plan set
 * it.  The node therefore comes from the local configuration, as a plan's
 * does, and is matched against the peer's certificate in the same way.
 *
 * ION can look a bundle up only by its ID, which an anonymous bundle
 * (source dtn:none) does not have - zclo sends its carriers that way.
 * Such a bundle goes to the node it is destined for, which for a carrier
 * is the peer's zcl endpoint and so the neighbour; should the node at the
 * duct's address be another, its certificate will not match, and the
 * session is not used.
 *
 * Either is a node ID in any scheme, reduced to its node's: a dtn EID to
 * dtn://name/, an ipn EID to ipn:N.0.  bundleProxNode fills nodeId, which
 * holds QBCL_MAX_NODEID_LEN octets, and returns 0; or leaves it empty and
 * returns -1 if neither yields a node.
 */

static void destinationNode(Sdr sdr, Object bundleZco, char *nodeId)
{
	unsigned char *buffer;
	Bundle	       image;
	char	      *dest = NULL;

	buffer = MTAKE(BP_MAX_BLOCK_SIZE);
	if (buffer == NULL)
	{
		return;
	}

	memset((char *) &image, 0, sizeof image);
	if (decodeBundle(sdr, bundleZco, buffer, &image) == 0)
	{
		readEid(&image.destination, &dest);
	}

	MRELEASE(buffer);
	if (dest != NULL)
	{
		oK(tcpv4NodeIdOfEid(dest, nodeId, QBCL_MAX_NODEID_LEN));
		MRELEASE(dest);
	}

	eraseEid(&image.id.source);
	eraseEid(&image.destination);
	eraseEid(&image.reportTo);
}

static int bundleProxNode(Object bundleZco, char *nodeId)
{
	Sdr    sdr = getIonsdr();
	Object bundleObj = 0;
	char   eid[SDRSTRING_BUFSZ];
	OBJ_POINTER(Bundle, bundle);

	nodeId[0] = '\0';
	CHKERR(sdr_begin_xn(sdr));
	if (retrieveSerializedBundle(bundleZco, &bundleObj) == 0)
	{
		if (bundleObj == 0) /* Not catalogued. */
		{
			destinationNode(sdr, bundleZco, nodeId);
		}
		else
		{
			GET_OBJ_POINTER(sdr, Bundle, bundle, bundleObj);
			if (bundle->proxNodeEid)
			{
				sdr_string_read(sdr, eid, bundle->proxNodeEid);
				oK(tcpv4NodeIdOfEid(eid, nodeId,
						QBCL_MAX_NODEID_LEN));
			}
		}
	}

	sdr_exit_xn(sdr);
	return nodeId[0] != '\0' ? 0 : -1;
}
#endif

/*
 * Wait seconds before the next bundle, or less if the outduct is stopped
 * meanwhile: a stop joins the sender, and bpStop kills a convergence
 * layer that has not ended 5 s after it was asked to.
 */

static void pauseSender(QbclNeighbor *nb, int seconds)
{
	int tenths;

	for (tenths = 10 * seconds;
			tenths > 0 && !sm_SemEnded(nb->vduct->semaphore);
			tenths--)
	{
		microsnooze(100000);
	}
}

/*
 * Drain one qbcl outduct, transmitting each bundle over the connection to
 * the outduct's endpoint (opening one on demand).  The engine reads the
 * bundle into the connection's transmit ring and does not wait for the
 * peer to acknowledge it, so this thread goes straight back to the
 * outduct and several bundles are in flight at once; xmitDone reports
 * each.
 */

static void *senderThread(void *parm)
{
	QbclNeighbor   *nb = parm;
	Sdr		sdr = getIonsdr();
	Object		bundleZco;
	BpAncillaryData ancillaryData;
	unsigned int	bundleLength;
	ZcoSource	src;
	int		refusals = 0;
	const char     *nodeId = nb->nodeId;
#if defined(BPP_BUNDLE_LAYOUT_EXACT)
	char proxNode[QBCL_MAX_NODEID_LEN];
#endif

	/*
	 * Adopt the outduct: mark it serviced by this thread and make sure
	 * its semaphore is live so bpDequeue can be woken.
	 */

	nb->vduct->hasThread = 1;
	nb->vduct->cloThread = pthread_self();
	sm_SemUnend(nb->vduct->semaphore);

	while (!(sm_SemEnded(nb->vduct->semaphore)))
	{
		if (bpDequeue(nb->vduct, &bundleZco, &ancillaryData, -1) < 0)
		{
			putErrmsg("Can't dequeue bundle.", nb->outductName);
			break;
		}

		if (bundleZco == 0) /* Outduct closed. */
		{
			break;
		}

		if (bundleZco == 1) /* Corrupt bundle. */
		{
			continue;
		}

		CHKNULL(sdr_begin_xn(sdr));
		bundleLength = zco_length(sdr, bundleZco);
		sdr_exit_xn(sdr);

		/*
		 * The bundle is read out of its ZCO into the connection's
		 * transmit ring as the peer acknowledges what the ring
		 * held, so a bundle of any size is sent from a ring of
		 * fixed size.
		 */

#if defined(BPP_BUNDLE_LAYOUT_EXACT)
		/*
		 * An outduct that no plan cites names no node; each bundle's
		 * proximate node does.  A bundle without one cannot be sent,
		 * and goes back to BP like one no session took.
		 */

		if (nb->nodeId[0] == '\0')
		{
			nodeId = proxNode;
			if (bundleProxNode(bundleZco, proxNode) < 0)
			{
				writeMemoNote("[?] qbcla: a bundle in an outduct no "
					      "plan cites names no node to send "
					      "it to",
						nb->outductName);
			}
		}
#endif

		src.sdr = sdr;
		zco_start_transmitting(bundleZco, &src.reader);
		zco_track_file_offset(&src.reader);
		if (nodeId[0] == '\0' ||
				qbclEngineSendTo(Engine, nodeId, nb->host,
						nb->port, bundleZco,
						bundleLength, readZco, &src) < 0)
		{
			/*
			 * No session took the bundle, so it goes back to
			 * BP, which offers it again at once.  What stopped
			 * it - a peer that cannot be reached, a dial
			 * backoff with seconds to run - has not gone away
			 * a microsecond later, and without a pause here
			 * the two of us spin: dequeue, fail, requeue,
			 * dequeue.  So wait, a little longer after each
			 * successive failure, and say so once rather than
			 * each time round the loop.
			 */

			if (refusals == 0)
			{
				writeMemoNote("[?] qbcla: send failed, will retry",
						nb->outductName);
			}

			if (bpHandleXmitFailure(bundleZco) < 0)
			{
				break;
			}

			refusals++;
			pauseSender(nb,
					refusals < QBCL_RETRY_MAX_SEC ?
							refusals :
							QBCL_RETRY_MAX_SEC);
			continue;
		}

		refusals = 0;
		sm_TaskYield();
	}

	nb->vduct->hasThread = 0;
	return NULL;
}

/*
 * Add a sender for a qbcl outduct if one is not already running; nodeId
 * is empty for an outduct that no plan cites.  Called on the (single)
 * rescan thread, so no lock is needed to insert; the NeighborsMutex only
 * guards traversal from the shutdown path.
 */

static int ensureNeighbor(const char *nodeId, const char *outductName,
		VOutduct *vduct)
{
	QbclNeighbor *nb;
	char	      host[QBCL_MAX_HOST_LEN];
	int	      port = QBCL_DEFAULT_PORT;

	for (nb = Neighbors; nb != NULL; nb = nb->next)
	{
		if (strcmp(nb->outductName, outductName) == 0)
		{
			return 0; /* Already have a sender. */
		}
	}

	if (qbclParseDuctName(outductName, host, sizeof(host), &port) < 0)
	{
		writeMemoNote("[?] qbcla: bad qbcl outduct name",
				(char *) (uintptr_t) outductName);
		return 0;
	}

	nb = MTAKE(sizeof(QbclNeighbor));
	if (nb == NULL)
	{
		putErrmsg("qbcla can't allocate neighbour.", outductName);
		return -1;
	}

	memset(nb, 0, sizeof(*nb));
	istrcpy(nb->nodeId, nodeId, sizeof(nb->nodeId));
	istrcpy(nb->host, host, sizeof(nb->host));
	nb->port = port;
	istrcpy(nb->outductName, outductName, sizeof(nb->outductName));
	nb->vduct = vduct;

	pthread_mutex_lock(&NeighborsMutex);
	nb->next = Neighbors;
	Neighbors = nb;
	pthread_mutex_unlock(&NeighborsMutex);

	if (pthread_begin(&nb->sender, NULL, senderThread, nb))
	{
		putSysErrmsg("qbcla can't start sender thread", outductName);
		return -1;
	}

	nb->hasSender = 1;
	return 0;
}

/*
 * Scan the egress plans for qbcl outducts and make sure each has a sender.
 * The plan is what says which node lives behind an outduct, and its node
 * ID is what a connection's peer certificate is matched against, so a
 * connection accepted from that node can carry the bundles routed to it.
 * Every plan whose neighbour is one node counts, in whatever scheme
 * (qbclPlanNodeId): an ipn plan, which ipnfw routes by, and a dtn plan,
 * which the dtn scheme's forwarder, dtn2fw, routes by.  Plans may be
 * added after start-up, so this is rescanned periodically.
 */

static int scanPlans(void)
{
	Sdr	     sdr = getIonsdr();
	PsmPartition wm = getIonwm();
	BpVdb	    *vdb = getBpVdb();
	ClProtocol   clp;
	Object	     protocolElt;
	Object	     protocolObj;
	PsmAddress   vplanElt;
	VPlan	    *vplan;
	Object	     planObj;
	OBJ_POINTER(BpPlan, plan);
	Object ductElt;
	Object outductElt;
	OBJ_POINTER(Outduct, outduct);
	char	   nodeId[QBCL_MAX_NODEID_LEN];
	char	   outductName[MAX_CL_DUCT_NAME_LEN + 1];
	VOutduct  *vduct;
	PsmAddress vductElt;
	int	   result = 0;

	CHKERR(sdr_begin_xn(sdr));
	fetchProtocol("qbcl", &clp, &protocolElt);
	if (protocolElt == 0)
	{
		sdr_exit_xn(sdr);
		return 0; /* No qbcl protocol configured yet. */
	}

	protocolObj = sdr_list_data(sdr, protocolElt);
	for (vplanElt = sm_list_first(wm, vdb->plans); vplanElt;
			vplanElt = sm_list_next(wm, vplanElt))
	{
		vplan = (VPlan *) psp(wm, sm_list_data(wm, vplanElt));
		if (qbclPlanNodeId(vplan->neighborEid, nodeId, sizeof(nodeId)) < 0)
		{
			continue; /* Its neighbour is no one node. */
		}

		planObj = sdr_list_data(sdr, vplan->planElt);
		GET_OBJ_POINTER(sdr, BpPlan, plan, planObj);
		for (ductElt = sdr_list_first(sdr, plan->ducts); ductElt;
				ductElt = sdr_list_next(sdr, ductElt))
		{
			outductElt = sdr_list_data(sdr, ductElt);
			GET_OBJ_POINTER(sdr, Outduct, outduct,
					sdr_list_data(sdr, outductElt));
			if (outduct->protocol != protocolObj ||
					outduct->name[0] == '#')
			{
				continue; /* Not a plannable qbcl duct. */
			}

			istrcpy(outductName, outduct->name, sizeof(outductName));
			findOutduct("qbcl", outductName, &vduct, &vductElt);
			if (vductElt == 0)
			{
				continue;
			}

			if (ensureNeighbor(nodeId, outductName, vduct) < 0)
			{
				result = -1;
				break;
			}
		}

		if (result < 0)
		{
			break;
		}
	}

	sdr_exit_xn(sdr);
	return result;
}

/*
 * Scan the qbcl outducts that no plan cites and make sure each has a
 * sender as well.  A shaper or tunnel CLA hands its bundles on to such a
 * duct (quotaclo; zclo -T), and insists that no plan cite it, or bpclm
 * could pass the bundles to it directly and skip the shaper or the
 * tunnel.  Their sender takes the node each bundle is for from the bundle
 * (bundleProxNode), which needs ION's own Bundle layout; without it such
 * ducts are left alone, as before.
 */

static int scanUnplannedDucts(void)
{
#if defined(BPP_BUNDLE_LAYOUT_EXACT)
	Sdr	     sdr = getIonsdr();
	PsmPartition wm = getIonwm();
	BpVdb	    *vdb = getBpVdb();
	PsmAddress   vductElt;
	VOutduct    *vduct;
	int	     result = 0;
	OBJ_POINTER(Outduct, outduct);

	CHKERR(sdr_begin_xn(sdr));
	for (vductElt = sm_list_first(wm, vdb->outducts); vductElt;
			vductElt = sm_list_next(wm, vductElt))
	{
		vduct = (VOutduct *) psp(wm, sm_list_data(wm, vductElt));
		if (strcmp(vduct->protocolName, "qbcl") != 0)
		{
			continue;
		}

		GET_OBJ_POINTER(sdr, Outduct, outduct,
				sdr_list_data(sdr, vduct->outductElt));
		if (outduct->planDuctListElt != 0 || outduct->name[0] == '#')
		{
			continue; /* A plan cites it: scanPlans' duct. */
		}

		if (ensureNeighbor("", vduct->ductName, vduct) < 0)
		{
			result = -1;
			break;
		}
	}

	sdr_exit_xn(sdr);
	return result;
#else
	return 0;
#endif
}

/*
 * ION acquires a bundle into the SDR heap only while the whole of it fits
 * maxAcqInHeap - bpadmin's "m heapmax" - and writes the rest to a file,
 * one open/write/close/unlink per bundle.  That costs far more than this
 * convergence layer does, and the default is 560 bytes, so a node that
 * has not raised it spools very nearly every bundle through the file
 * system.  The cliff is silent, so say so when it lies below a bundle
 * that fits one acquisition window (-M), as tcpv4cla does.
 */

static void checkAcqHeapMax(int window)
{
	Sdr	     sdr = getIonsdr();
	unsigned int maxAcqInHeap;
	char	     txt[400];
	OBJ_POINTER(BpDB, bpdb);

	CHKVOID(sdr_begin_xn(sdr));
	GET_OBJ_POINTER(sdr, BpDB, bpdb, getBpDbObject());
	maxAcqInHeap = bpdb->maxAcqInHeap;
	sdr_exit_xn(sdr);
	if (maxAcqInHeap >= (unsigned int) window)
	{
		return;
	}

	isprintf(txt, sizeof(txt),
			"[?] qbcla: ION acquires at most %u bytes into the heap, "
			"below the acquisition window of %d; every larger bundle "
			"is spooled through a file on reception.  Consider "
			"'m heapmax %d' in bpadmin.",
			maxAcqInHeap, window, window);
	writeMemo(txt);
}

/*
 * ION's working memory is one partition shared by every ION task on the
 * node, and each connection takes its reception pool and ring from it as
 * it is set up: the -L sessions, and the few refused past them once their
 * handshake is done.  A partition too small for them fails only as they
 * come up, a connection at a time, so compare the two at start-up.
 */

static void checkWorkingMemory(const QbclConfig *cfg)
{
	PsmUsageSummary usage;
	uvast		perConn = qbclConnFootprint(cfg);
	uvast		total;
	char		txt[400];

	total = perConn * (uvast) (cfg->maxSessions + QBCL_BUSY_SLACK);
	psm_usage(getIonwm(), &usage);
	if (total <= (uvast) usage.partitionSize)
	{
		return;
	}

	isprintf(txt, sizeof(txt),
			"[?] qbcla: a connection takes " UVAST_FIELDSPEC
			" bytes of ION working memory, so the %d that -L %d "
			"admits could take " UVAST_FIELDSPEC
			", more than the " UVAST_FIELDSPEC
			" there is.  Lower -L or -W, or raise "
			"wmSize.",
			perConn, cfg->maxSessions + QBCL_BUSY_SLACK,
			cfg->maxSessions, total, (uvast) usage.partitionSize);
	writeMemo(txt);
}

/*
 * The node ID this node goes by, -N's or else ION's own ipn node ID, and
 * the one its certificate names, by which its peers know it: Qubicle
 * sends no node ID, so the certificate is all a peer goes by (draft
 * 6.1).  Under -N the two have to be the same node, or the node would
 * draw another node's bundles, or not those of the node it is meant to
 * be, so qbcla does not start.  Without -N, a certificate that names
 * another node, or none, is logged: a node named in another scheme than
 * ipn, dtn://name/ say, says so with -N.  Returns -1 to stop.
 */

static int checkOwnNodeId(QbclConfig *cfg)
{
	char certId[QBCL_MAX_NODEID_LEN];
	char memo[2 * QBCL_MAX_NODEID_LEN + 200];
	int  named = cfg->nodeId[0] != '\0';

	if (!named)
	{
		isprintf(cfg->nodeId, sizeof(cfg->nodeId),
				"ipn:" UVAST_FIELDSPEC ".0", getOwnFqnn());
	}

	if (qbclTlsCertNodeId(cfg->certFile, certId, sizeof(certId)) < 0)
	{
		istrcpy(certId, "no node", sizeof(certId));
	}
	else if (tcpv4NodeIdMatches(certId, cfg->nodeId))
	{
		return 0;
	}

	if (named)
	{
		isprintf(memo, sizeof(memo),
				"[?] qbcla: its certificate names %s, not -N's "
				"%s; not starting.",
				certId, cfg->nodeId);
		writeMemo(memo);
		return -1;
	}

	isprintf(memo, sizeof(memo),
			"[?] qbcla: its certificate names %s, not this node's "
			"%s; peers know a node by its certificate, so -N "
			"should name the node it is.",
			certId, cfg->nodeId);
	writeMemo(memo);
	return 0;
}

#if defined(ION_LWT)
int qbcla(saddr a1, saddr a2, saddr a3, saddr a4, saddr a5, saddr a6, saddr a7,
		saddr a8, saddr a9, saddr a10)
{
	char *ductName = (char *) a1;
	int   largc = 2;
	char *largv[2];

	largv[0] = "qbcla";
	largv[1] = ductName;
#else
int main(int argc, char *argv[])
{
	char  *ductName = (argc > 1 ? argv[argc - 1] : NULL);
	int    largc = argc;
	char **largv = argv;
#endif
	VInduct	     *vduct;
	PsmAddress    vductElt;
	QbclConfig    cfg;
	QbclRxOps     rxOps;
	char	      hostName[QBCL_MAX_HOST_LEN];
	QbclNeighbor *nb;

	if (ductName == NULL)
	{
		PUTS("Usage: qbcla -c cert -k key [-C cafile] [-R crlfile] "
		     "[-n] [-E require|prefer|none] [-B require|prefer|none] "
		     "[-N nodeid] [-A alpn] "
		     "[-t idlesec] [-M mru[:window]] [-W count[:bytes]] "
		     "[-L count] [-I idlesec] "
		     "[-G reno|cubic|bbr|cruise|hybla|openloop:bit/s] "
		     "[-a packets[:ms]] [-r bytes] [-w bytes] <host[:port]>");
		PUTS("  -G chooses the congestion control (default cubic); "
		     "bbr keeps far more of a link with random loss, cubic "
		     "more of a long link that fades.");
		PUTS("  -a acknowledges after that many packets that ask for "
		     "it (default 2, as RFC 9000 advises); more spare a "
		     "narrow return link.");
		PUTS("  -R checks peers' certificates against revocation "
		     "lists; -B: whether a certificate with an extended key "
		     "usage must name id-kp-bundleSecurity (default "
		     "prefer).");
		PUTS("  -N: the node ID this node goes by, in any scheme, e.g. "
		     "dtn://name/ (default ipn:N.0, N being this node's "
		     "number); its certificate must name it.");
		return 0;
	}

	if (parseQbclArgs(largc, largv, &cfg) < 0)
	{
		putErrmsg("qbcla: invalid arguments.", NULL);
		return -1;
	}

	if (qbclParseDuctName(ductName, hostName, sizeof(hostName), &cfg.port) < 0)
	{
		putErrmsg("qbcla: invalid duct name.", ductName);
		return -1;
	}

	istrcpy(cfg.host, hostName, sizeof(cfg.host));

	if (bpAttach() < 0)
	{
		putErrmsg("qbcla can't attach to BP.", NULL);
		return -1;
	}

	/*
	 * Have ION set up the locks of its error message pool now, while
	 * this is the only thread.  It sets each up on first use, and two
	 * threads whose first messages coincide can both do it, one of them
	 * while the other holds the lock.
	 */

	writeErrmsgMemos();

	findInduct("qbcl", ductName, &vduct, &vductElt);
	if (vductElt == 0)
	{
		putErrmsg("No such qbcl duct.", ductName);
		return -1;
	}

	if (vduct->cliPid != ERROR && vduct->cliPid != sm_TaskIdSelf())
	{
		putErrmsg("CLI task is already started for this duct.",
				itoa(vduct->cliPid));
		return -1;
	}

	if (checkOwnNodeId(&cfg) < 0)
	{
		return -1;
	}

	/*
	 * Set up the shared acquisition area and attendant into which every
	 * inbound bundle is injected.
	 */

	memset((char *) &Rx, 0, sizeof(Rx));
	Rx.vduct = vduct;
	if (ionStartAttendant(&Rx.attendant) < 0)
	{
		putErrmsg("qbcla can't initialize blocking acquisition.", NULL);
		return -1;
	}

	resolveMru(&cfg);
	checkAcqHeapMax(cfg.window);
	checkWorkingMemory(&cfg);
	rxOps.open = rxOpen;
	rxOps.append = rxAppend;
	rxOps.end = rxEnd;
	rxOps.cancel = rxCancel;
	rxOps.close = rxClose;
	rxOps.user = &Rx;
	Engine = qbclEngineStart(&cfg, &rxOps, xmitDone);
	if (Engine == NULL)
	{
		putErrmsg("qbcla: can't start QUIC engine.", NULL);
		ionStopAttendant(&Rx.attendant);
		return -1;
	}

	ionNoteMainThread("qbcla");
	isignal(SIGTERM, interruptThread);
	Running = 1;

	{
		char txt[1024];

		isprintf(txt, sizeof(txt),
				"[i] qbcla is running, duct '%s', node ID %s, "
				"congestion control %s, node IDs: %s, "
				"id-kp-bundleSecurity: %s%s.",
				ductName, cfg.nodeId, qbclCcName(cfg.ccAlgo),
				qbclPolicyName(cfg.nodeIdPolicy),
				qbclPolicyName(cfg.ekuPolicy),
				cfg.crlFile[0] ? ", revocation lists checked" :
						 "");
		writeMemo(txt);
	}

	/*
	 * Discover qbcl outducts and keep discovering them (plans and ducts
	 * may be added after start-up), spawning a sender per outduct: for
	 * those that plans cite, and for those that none does.
	 */

	while (Running)
	{
		if (scanPlans() < 0 || scanUnplannedDucts() < 0)
		{
			ionKillMainThread("qbcla");
			break;
		}

		snooze(2);
	}

	/* Shut down: stop the senders, then the engine. */

	Running = 0;
	pthread_mutex_lock(&NeighborsMutex);
	for (nb = Neighbors; nb != NULL; nb = nb->next)
	{
		if (nb->vduct->semaphore != SM_SEM_NONE)
		{
			sm_SemEnd(nb->vduct->semaphore);
		}
	}

	pthread_mutex_unlock(&NeighborsMutex);

	/*
	 * A sender may be waiting for the handshake with a peer that does
	 * not answer, or for a connection that is coming up; bpStop kills
	 * a convergence layer that has not ended 5 s after it was asked to.
	 */

	qbclEngineReleaseSenders(Engine);
	for (nb = Neighbors; nb != NULL; nb = nb->next)
	{
		if (nb->hasSender)
		{
			pthread_join(nb->sender, NULL);
			nb->hasSender = 0;
		}
	}

	ionPauseAttendant(&Rx.attendant); /* Unblock a stalled acquisition. */
	qbclEngineStop(Engine);
	ionStopAttendant(&Rx.attendant);

	while (Neighbors != NULL)
	{
		nb = Neighbors;
		Neighbors = nb->next;
		MRELEASE(nb);
	}

	writeErrmsgMemos();
	writeMemo("[i] qbcla duct has ended.");
	ionDetach();
	return 0;
}

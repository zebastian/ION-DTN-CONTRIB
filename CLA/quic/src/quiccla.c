// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quiccla.c: BP QUIC convergence-layer daemon (draft-caini-dtn-quiccl).
 *
 * Accepts inbound connections and injects the bundles they
 * carry into ION, and opens connections for the egress
 * plans that cite quic outducts and drains those outducts,
 * transmitting over the session to that node (reusing an
 * existing session to the node when one exists).  It drains
 * the quic outducts that no plan cites as well, which a
 * shaper or tunnel CLA (quotaclo, zclo -T) hands its bundles
 * on to, sending each to the node its plan named.
 */
// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include "quiccla.h"
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "bp.h"
#include "bpP.h"
#include "ion.h"
#include "ioncompat.h"
#include "platform_sm.h"
#include "psm.h"
#include "quicsession.h"
#include "sdrlist.h"
#include "sdrstring.h"
#include "sdrxn.h"
#include "smlist.h"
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

/* One reception context of a session: an acquisition area of its own. */

typedef struct
{
	AcqWorkArea *work;
	int	     begun; /* bpBeginAcq called for the bundle. */
} RxContext;

/*
 * One egress neighbour: a node reachable via a quic outduct.  A sender
 * thread drains the outduct and transmits over the session to the node
 * nodeId names, the neighbour of the plan that cites the outduct,
 * opening one to host:port if none exists yet.  nodeId is empty for an
 * outduct that no plan cites; each of its bundles then goes to its own
 * proximate node (see bundleProxNode).
 */

typedef struct QuicNeighbor
{
	struct QuicNeighbor *next;
	char		     nodeId[QUIC_MAX_NODEID_LEN];
	char		     host[QUIC_MAX_HOST_LEN];
	int		     port;
	char		     outductName[MAX_CL_DUCT_NAME_LEN + 1];
	VOutduct	    *vduct;
	pthread_t	     sender;
	int		     hasSender;
} QuicNeighbor;

static QuicSession    *Engine;
static ReceiverParms   Rx;
static QuicNeighbor   *Neighbors;
static pthread_mutex_t NeighborsMutex = PTHREAD_MUTEX_INITIALIZER;
static volatile int    Running;

static void interruptThread(int signum)
{
	(void) signum;

	isignal(SIGTERM, interruptThread);
	Running = 0;
	ionKillMainThread("quiccla");
}

/*
 * Reception into ION.  Each session has acquisition areas of its own,
 * taken when it is established, and a bundle is handed to one a window
 * at a time.  bpContinueAcq is given the attendant so that, when ZCO
 * reception space is exhausted, it blocks until space frees rather than
 * dropping the bundle; that stalls the engine's I/O thread and so
 * backpressures the QUIC sender.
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
			putErrmsg("quiccla: can't begin acquisition.", NULL);
			return -1;
		}

		ctx->begun = 1;
	}

	if (bpContinueAcq(ctx->work, (char *) (uintptr_t) data, len,
			    &Rx.attendant, 0) < 0)
	{
		putErrmsg("quiccla: can't acquire bundle.", itoa(len));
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
		putErrmsg("quiccla: can't end acquisition.", NULL);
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
 * Warn when ION acquires less of a bundle into its heap than the
 * acquisition window hands it at a time: every larger bundle is then
 * spooled through a file on reception.
 */

static void checkAcqHeapMax(int acqWindow)
{
	Sdr	     sdr = getIonsdr();
	unsigned int maxAcqInHeap;
	char	     txt[512];
	OBJ_POINTER(BpDB, bpdb);

	CHKVOID(sdr_begin_xn(sdr));
	GET_OBJ_POINTER(sdr, BpDB, bpdb, getBpDbObject());
	maxAcqInHeap = bpdb->maxAcqInHeap;
	sdr_exit_xn(sdr);
	if (maxAcqInHeap >= (unsigned int) acqWindow)
	{
		return;
	}

	isprintf(txt, sizeof(txt),
			"[?] quiccla: ION acquires at most %u bytes into the"
			" heap, below this induct's acquisition window of %d;"
			" every larger bundle is spooled through a file on"
			" reception.  Consider 'm heapmax %d' in bpadmin.",
			maxAcqInHeap, acqWindow, acqWindow);
	writeMemo(txt);
}

/*
 * Warn when the sessions -L admits could take more ION working memory
 * than there is: each takes its windows as it is set up.
 */

static void checkWorkingMemory(const QuicClaConfig *cfg)
{
	PsmUsageSummary usage;
	uvast		perSession = quicSessionFootprint(cfg) +
			2 * (uvast) (sizeof(RxContext) + sizeof(AcqWorkArea));
	uvast total = perSession * (uvast) cfg->maxSessions;
	char  txt[512];

	psm_usage(getIonwm(), &usage);
	if (total <= (uvast) usage.partitionSize)
	{
		return;
	}

	isprintf(txt, sizeof(txt),
			"[?] quiccla: a session takes " UVAST_FIELDSPEC
			" bytes of ION working memory, so the %d sessions -L"
			" admits could take " UVAST_FIELDSPEC
			", more than the " UVAST_FIELDSPEC
			" there is.  Lower -L, the -W octets or the -M"
			" window, or raise wmSize.",
			perSession, cfg->maxSessions, total,
			(uvast) usage.partitionSize);
	writeMemo(txt);
}

/*
 * Fill in the Transfer MRU the operator left to us - what ION will
 * accept, the node's reception ZCO budget, as tcpv4cla does - and say
 * what it and the window came to: an operator reading the log should
 * not have to work out what this induct tells its peers.
 */

static void resolveTransferMru(QuicClaConfig *cfg)
{
	Sdr    sdr = getIonsdr();
	double budget;
	char   txt[160];

	if (cfg->transferMru == 0)
	{
		CHKVOID(sdr_begin_xn(sdr)); /* Just to lock memory. */
		budget = zco_get_max_heap_occupancy(sdr, ZcoInbound) +
				zco_get_max_file_occupancy(sdr, ZcoInbound) +
				zco_get_max_bulk_occupancy(sdr, ZcoInbound);
		sdr_exit_xn(sdr);
		cfg->transferMru = budget > 0.0 ? (uint64_t) budget : UINT64_MAX;
	}

	isprintf(txt, sizeof(txt),
			"[i] quiccla: Transfer MRU " UVAST_FIELDSPEC
			", acquisition window %d bytes.",
			(uvast) cfg->transferMru, cfg->acqWindow);
	writeMemo(txt);
}

/*
 * Report one bundle's outcome to BP, once the engine has settled it:
 * runs on the engine's I/O thread when the peer acknowledges or refuses
 * a bundle or a session ends with bundles still in its window, and
 * every bundle the engine took reaches it once.
 */

static void xmitDone(void *user, Object bundleZco, int succeeded)
{
	(void) user;

	if (succeeded)
	{
		if (bpHandleXmitSuccess(bundleZco) < 0)
		{
			putErrmsg("quiccla can't handle xmit success.", NULL);
			ionKillMainThread("quiccla");
		}

		return;
	}

	if (bpHandleXmitFailure(bundleZco) < 0)
	{
		putErrmsg("quiccla can't handle xmit failure.", NULL);
		ionKillMainThread("quiccla");
	}
}

/*
 * The node ID of the node an anonymous bundle is destined for, read
 * from the bundle itself, into nodeId (QUIC_MAX_NODEID_LEN octets);
 * left empty if none.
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
		oK(tcpv4NodeIdOfEid(dest, nodeId, QUIC_MAX_NODEID_LEN));
		MRELEASE(dest);
	}

	eraseEid(&image.id.source);
	eraseEid(&image.destination);
	eraseEid(&image.reportTo);
}

/*
 * The node a bundle in an outduct that no plan cites is to be sent to:
 * its proximate node, the neighbour EID of the plan that enqueued it,
 * which ION records with the bundle and keeps while it is in transit.
 * A shaper or tunnel CLA that moves bundles on from its own duct to
 * such an outduct (quotaclo; zclo with its carriers) leaves it as the
 * plan set it.  The node therefore comes from the local configuration,
 * as a plan's does, and the peer's SESS_INIT has to name it, as for a
 * plan's.
 *
 * ION can look a bundle up only by its ID, which an anonymous bundle
 * (source dtn:none) does not have, and zclo sends its carriers that
 * way.  Such a bundle goes to the node it is destined for, which for a
 * carrier is the peer's zcl endpoint and so the neighbour; should the
 * node at the duct's address be another, its SESS_INIT will not match
 * and the session is not used.
 *
 * Either is a node ID in any scheme.  Fills nodeId, which holds
 * QUIC_MAX_NODEID_LEN octets, and returns 0; or leaves it empty and
 * returns -1 if neither yields a node.
 */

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
						QUIC_MAX_NODEID_LEN));
			}
		}
	}

	sdr_exit_xn(sdr);
	return nodeId[0] != '\0' ? 0 : -1;
}

/*
 * Wait seconds before the next bundle, or less if the outduct is
 * stopped meanwhile: a stop joins the sender, and bpStop kills a CLA
 * that has not ended 5 s after it was asked to.
 */

static void pauseSender(QuicNeighbor *nb, int seconds)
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
 * Drain one quic outduct, transmitting each bundle over the session to
 * the neighbour (opening one on demand, or reusing an accepted one).
 * The engine reads the bundle into its transmission ring as room there
 * allows, so a bundle may be larger than the ring, and does not wait
 * for the peer to acknowledge it: this thread goes back to the outduct
 * and several bundles are in flight at once; xmitDone reports each.
 */

/* Reads the next len octets of the bundle being sent (QuicReadFn). */

static int readZco(void *ctx, unsigned char *buf, int len)
{
	Sdr sdr = getIonsdr();
	int n;

	CHKERR(sdr_begin_xn(sdr));
	n = zco_transmit(sdr, ctx, len, (char *) buf);
	if (sdr_end_xn(sdr) < 0 || n != len)
	{
		putErrmsg("Can't issue from ZCO.", NULL);
		return -1;
	}

	return 0;
}

static void *senderThread(void *parm)
{
	QuicNeighbor   *nb = parm;
	Sdr		sdr = getIonsdr();
	Object		bundleZco;
	BpAncillaryData ancillaryData;
	unsigned int	bundleLength;
	ZcoReader	reader;
	int		refusals = 0;
	const char     *nodeId = nb->nodeId;
	char		proxNode[QUIC_MAX_NODEID_LEN];

	/*
	 * Adopt the outduct: mark it serviced by this thread and make
	 * sure its semaphore is live so bpDequeue can be woken.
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

		zco_start_transmitting(bundleZco, &reader);
		zco_track_file_offset(&reader);
		/*
		 * An outduct that no plan cites names no node; each
		 * bundle's proximate node does.  A bundle without one
		 * cannot be sent, and goes back to BP like a declined
		 * one.
		 */

		if (nb->nodeId[0] == '\0')
		{
			nodeId = proxNode;
			if (bundleProxNode(bundleZco, proxNode) < 0)
			{
				writeMemoNote("[?] quiccla: a bundle in an"
					      " outduct no plan cites names no"
					      " node to send it to;",
						nb->outductName);
			}
		}

		if (nodeId[0] == '\0' ||
				quicEngineSendTo(Engine, nodeId, nb->host,
						nb->port, (int) bundleLength,
						readZco, &reader,
						ancillaryData.ordinal,
						bundleZco) < 0)
		{
			/*
			 * No session took the bundle, so it goes back
			 * to BP, which offers it again at once.  What
			 * stopped it - a peer that can't be reached, a
			 * reconnection backoff with seconds to run - has
			 * not gone away a microsecond later, and without
			 * a pause here the two of us spin: dequeue,
			 * fail, requeue, dequeue, hundreds of times a
			 * second.  So wait, a little longer after each
			 * successive failure, and say so once rather
			 * than each time round the loop.
			 */

			if (refusals == 0)
			{
				writeMemoNote("[?] quiccla: send failed, will"
					      " retry",
						nb->outductName);
			}

			if (bpHandleXmitFailure(bundleZco) < 0)
			{
				break;
			}

			refusals++;
			pauseSender(nb,
					refusals < QUIC_RETRY_MAX_SEC ?
							refusals :
							QUIC_RETRY_MAX_SEC);
			continue;
		}

		refusals = 0;
		sm_TaskYield();
	}

	nb->vduct->hasThread = 0;
	return NULL;
}

/*
 * Add a sender for a quic outduct if one is not already running;
 * nodeId is empty for an outduct that no plan cites.  Called on the
 * (single) rescan thread, so no lock is needed to insert; the
 * NeighborsMutex only guards traversal from the shutdown path.
 */

static int ensureNeighbor(const char *nodeId, const char *outductName,
		VOutduct *vduct)
{
	QuicNeighbor *nb;
	char	      host[QUIC_MAX_HOST_LEN];
	int	      port = QUIC_DEFAULT_PORT;

	for (nb = Neighbors; nb != NULL; nb = nb->next)
	{
		if (strcmp(nb->outductName, outductName) == 0)
		{
			return 0; /* Already have a sender. */
		}
	}

	if (parseQuicDuctName(outductName, host, &port) < 0)
	{
		writeMemoNote("[?] quiccla: bad quic outduct name",
				(char *) (uintptr_t) outductName);
		return 0;
	}

	nb = MTAKE(sizeof(QuicNeighbor));
	if (nb == NULL)
	{
		putErrmsg("quiccla can't allocate neighbour.", outductName);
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
		putSysErrmsg("quiccla can't start sender thread", outductName);
		return -1;
	}

	nb->hasSender = 1;
	return 0;
}

/*
 * Scan egress plans for quic outducts and make sure each has a sender.
 * Every plan whose neighbour is one node counts, in whatever scheme
 * (quicPlanNodeId): an ipn plan, which ipnfw routes by, and a dtn plan,
 * which the dtn scheme's forwarder, dtn2fw, routes by.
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
	char	   nodeId[QUIC_MAX_NODEID_LEN];
	char	   outductName[MAX_CL_DUCT_NAME_LEN + 1];
	VOutduct  *vduct;
	PsmAddress vductElt;
	int	   result = 0;

	CHKERR(sdr_begin_xn(sdr));
	fetchProtocol("quic", &clp, &protocolElt);
	if (protocolElt == 0)
	{
		sdr_exit_xn(sdr);
		return 0; /* No quic protocol configured yet. */
	}

	protocolObj = sdr_list_data(sdr, protocolElt);
	for (vplanElt = sm_list_first(wm, vdb->plans); vplanElt;
			vplanElt = sm_list_next(wm, vplanElt))
	{
		vplan = (VPlan *) psp(wm, sm_list_data(wm, vplanElt));
		if (quicPlanNodeId(vplan->neighborEid, nodeId, sizeof(nodeId)) < 0)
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
				continue; /* Not a plannable quic duct. */
			}

			istrcpy(outductName, outduct->name, sizeof(outductName));
			findOutduct("quic", outductName, &vduct, &vductElt);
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
 * Scan the quic outducts that no plan cites and make sure each has a
 * sender as well.  A shaper or tunnel CLA hands its bundles on to such
 * a duct (quotaclo; zclo -T), and insists that no plan cite it, or
 * bpclm could pass the bundles to it directly and skip the shaper or
 * the tunnel.  Their sender takes the node each bundle is for from the
 * bundle (bundleProxNode).
 */

static int scanUnplannedDucts(void)
{
	Sdr	     sdr = getIonsdr();
	PsmPartition wm = getIonwm();
	BpVdb	    *vdb = getBpVdb();
	PsmAddress   vductElt;
	VOutduct    *vduct;
	OBJ_POINTER(Outduct, outduct);
	int result = 0;

	CHKERR(sdr_begin_xn(sdr));
	for (vductElt = sm_list_first(wm, vdb->outducts); vductElt;
			vductElt = sm_list_next(wm, vductElt))
	{
		vduct = (VOutduct *) psp(wm, sm_list_data(wm, vductElt));
		if (strcmp(vduct->protocolName, "quic") != 0)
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
}

#if defined(ION_LWT)
int quiccla(saddr a1, saddr a2, saddr a3, saddr a4, saddr a5, saddr a6,
		saddr a7, saddr a8, saddr a9, saddr a10)
{
	char *ductName = (char *) a1;
	int   largc = 2;
	char *largv[2];

	largv[0] = "quiccla";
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
	QuicClaConfig cfg;
	QuicRxOps     rxOps;
	char	      hostName[QUIC_MAX_HOST_LEN];
	QuicNeighbor *nb;

	if (ductName == NULL)
	{
		PUTS("Usage: quiccla -c cert -k key [-C cafile] [-R crlfile] "
		     "[-n] [-E require|prefer|none] [-B require|prefer|none] "
		     "[-N nodeid] [-u] [-A alpn] [-t idlesec] [-I sessidlesec] "
		     "[-L sessions] [-W count[:bytes]] [-M mru[:window]] "
		     "[-G reno|cubic|bbr] [-a packets] <host[:port]>");
		PUTS("  -E: whether a peer's certificate must name the node "
		     "it claims to be before bundles are routed to it "
		     "(default require; -n implies none).");
		PUTS("  -N names this node by that node ID, in any scheme, "
		     "e.g. dtn://name/ (default ipn:N.0, N being this "
		     "node's number); its certificate should name it too.");
		PUTS("  -M sets the largest bundle accepted (default ION's "
		     "reception budget, 0 no limit) and the octets of one "
		     "received at a time (default 262144).");
		PUTS("  -L bounds the sessions open at once (default 64); "
		     "one past it is refused with SESS_TERM \"Busy\".");
		PUTS("  -I ends a session that has carried no transfer "
		     "for that long with SESS_TERM \"Idle timeout\" "
		     "(default 0, never).");
		PUTS("  -R checks peers' certificates against revocation "
		     "lists; -B: whether a certificate with an extended key "
		     "usage must name id-kp-bundleSecurity (default "
		     "prefer).");
		PUTS("  -W bounds the transfers awaiting acknowledgment on "
		     "one session, by count and by octets of their frames "
		     "held in working memory (default 64:262144); a link "
		     "carries about one window per round trip, and a "
		     "window past the default needs -W at both ends.");
		PUTS("  -G chooses the congestion control (default cubic); "
		     "bbr keeps far more of a link with random loss, cubic "
		     "more of a long link that fades.");
		PUTS("  -a acknowledges after that many packets that ask for "
		     "it (default 2, as RFC 9000 advises); more spare a "
		     "narrow return link.");
		return 0;
	}

	if (parseQuicArgs(largc, largv, &cfg) < 0)
	{
		putErrmsg("quiccla: invalid arguments.", NULL);
		return -1;
	}

	if (parseQuicDuctName(ductName, hostName, &cfg.port) < 0)
	{
		putErrmsg("quiccla: invalid duct name.", ductName);
		return -1;
	}

	istrcpy(cfg.host, hostName, sizeof(cfg.host));

	if (bpAttach() < 0)
	{
		putErrmsg("quiccla can't attach to BP.", NULL);
		return -1;
	}

	/*
	 * Have ION set up the locks of its error message pool now, while
	 * this is the only thread.  It sets each up on first use, and two
	 * threads whose first messages coincide can both do it, one of them
	 * while the other holds the lock.
	 */

	writeErrmsgMemos();

	if (cfg.nodeId[0] == '\0') /* No -N: ION's own ipn node ID. */
	{
		isprintf(cfg.nodeId, sizeof(cfg.nodeId),
				"ipn:" UVAST_FIELDSPEC ".0", getOwnFqnn());
	}

	findInduct("quic", ductName, &vduct, &vductElt);
	if (vductElt == 0)
	{
		putErrmsg("No such quic duct.", ductName);
		return -1;
	}

	if (vduct->cliPid != ERROR && vduct->cliPid != sm_TaskIdSelf())
	{
		putErrmsg("CLI task is already started for this duct.",
				itoa(vduct->cliPid));
		return -1;
	}

	/*
	 * Set up the attendant that lets an acquisition wait for
	 * reception space; each session takes acquisition areas of its
	 * own from the induct.
	 */

	memset((char *) &Rx, 0, sizeof(Rx));
	Rx.vduct = vduct;
	if (ionStartAttendant(&Rx.attendant) < 0)
	{
		putErrmsg("quiccla can't initialize blocking acquisition.", NULL);
		return -1;
	}

	resolveTransferMru(&cfg);
	checkAcqHeapMax(cfg.acqWindow);
	checkWorkingMemory(&cfg);
	rxOps.open = rxOpen;
	rxOps.append = rxAppend;
	rxOps.end = rxEnd;
	rxOps.cancel = rxCancel;
	rxOps.close = rxClose;
	rxOps.user = &Rx;
	Engine = quicEngineStart(&cfg, &rxOps, xmitDone, NULL);
	if (Engine == NULL)
	{
		putErrmsg("quiccla: can't start QUIC engine.", NULL);
		ionStopAttendant(&Rx.attendant);
		return -1;
	}

	ionNoteMainThread("quiccla");
	isignal(SIGTERM, interruptThread);
	Running = 1;

	{
		char txt[1024];

		isprintf(txt, sizeof(txt),
				"[i] quiccla is running, duct '%s', node ID %s, "
				"congestion control %s, node ID policy %s, "
				"id-kp-bundleSecurity policy %s%s%s.",
				ductName, cfg.nodeId, quicCcName(cfg.ccAlgo),
				quicPolicyName(cfg.eidPolicy),
				quicPolicyName(cfg.ekuPolicy),
				cfg.crlFile[0] ? ", revocation lists checked" : "",
				cfg.noVerify ? " (peers not verified)" : "");
		writeMemo(txt);
	}

	/*
	 * Discover quic outducts and keep discovering them (plans and
	 * ducts may be added after start-up), spawning a sender per
	 * outduct: for those that plans cite, and for those that none
	 * does.
	 */

	while (Running)
	{
		if (scanPlans() < 0 || scanUnplannedDucts() < 0)
		{
			ionKillMainThread("quiccla");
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
	 * A sender may be waiting for the handshake with a peer that
	 * does not answer, or for a session that is coming up.
	 */

	quicEngineReleaseSenders(Engine);
	for (nb = Neighbors; nb != NULL; nb = nb->next)
	{
		if (nb->hasSender)
		{
			pthread_join(nb->sender, NULL);
			nb->hasSender = 0;
		}
	}

	ionPauseAttendant(&Rx.attendant); /* Unblock a stalled acquisition. */
	quicEngineStop(Engine);
	ionStopAttendant(&Rx.attendant);

	while (Neighbors != NULL)
	{
		nb = Neighbors;
		Neighbors = nb->next;
		MRELEASE(nb);
	}

	writeErrmsgMemos();
	writeMemo("[i] quiccla duct has ended.");
	ionDetach();
	return 0;
}

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quiccla.c: BP QUIC convergence-layer daemon (draft-caini-dtn-quiccl).
 *
 * Accepts inbound connections and injects the bundles they
 * carry into ION, and opens connections for the egress
 * plans that cite quic outducts and drains those outducts,
 * transmitting over the session to that node (reusing an
 * existing session to the node when one exists).
 */
// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include "quiccla.h"
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "bp.h"
#include "bpP.h"
#include "ion.h"
#include "platform_sm.h"
#include "psm.h"
#include "quicsession.h"
#include "sdrlist.h"
#include "sdrxn.h"
#include "smlist.h"
#include "zco.h"

/*
 * Receive-side state: the acquisition work area and attendant into which
 * every inbound bundle (on any connection) is injected.
 */

typedef struct
{
	AcqWorkArea *work;
	ReqAttendant attendant;
} ReceiverParms;

/*
 * One egress neighbour: a node reachable via a quic outduct.  A sender
 * thread drains the outduct and transmits over the session to nodeNbr,
 * opening one to host:port if none exists yet.
 */

typedef struct QuicNeighbor
{
	struct QuicNeighbor *next;
	uvast		     nodeNbr;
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
 * Inject one reassembled bundle into ION.  bpContinueAcq is given the
 * attendant so that, when ZCO reception space is exhausted, it blocks
 * until space frees rather than dropping the bundle; that stalls the
 * engine's I/O thread and so backpressures the QUIC sender.  Runs on
 * the engine I/O thread.  Returns 0 on success, -1 to fail the
 * connection.
 */

static int acquireBundle(void *user, unsigned char *bundle, int len)
{
	ReceiverParms *rx = user;

	if (bpBeginAcq(rx->work, 0, NULL) < 0 ||
			bpContinueAcq(rx->work, (char *) bundle, len,
					&rx->attendant, 0) < 0 ||
			bpEndAcq(rx->work) < 0)
	{
		putErrmsg("quiccla: can't acquire bundle.", NULL);
		return -1;
	}

	return 0;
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
 * Parse the node number from an "ipn:<node>[.<service>]" EID.  Returns
 * 0 (an invalid node) when the EID is not an ipn EID.
 */

static uvast nodeNbrFromEid(const char *eid)
{
	uvast node = 0;
	char *end;

	if (eid != NULL && strncmp(eid, "ipn:", 4) == 0)
	{
		errno = 0;
		node = strtoull(eid + 4, &end, 10);
		if (errno != 0 || end == eid + 4 || (*end != '.' && *end != '\0'))
		{
			node = 0;
		}
	}

	return node;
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
 * The engine takes a copy of the bundle and does not wait for the peer
 * to acknowledge it, so this thread goes straight back to the outduct
 * and several bundles are in flight at once; xmitDone reports each.
 */

static void *senderThread(void *parm)
{
	QuicNeighbor   *nb = parm;
	Sdr		sdr = getIonsdr();
	unsigned char  *buffer;
	Object		bundleZco;
	BpAncillaryData ancillaryData;
	unsigned int	bundleLength;
	ZcoReader	reader;
	int		bytesToSend;
	int		refusals = 0;

	buffer = MTAKE(QUICCLA_BUFSZ);
	if (buffer == NULL)
	{
		putErrmsg("No memory for QUIC buffer in quiccla.", NULL);
		ionKillMainThread("quiccla");
		return NULL;
	}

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

		if (bundleLength > QUICCLA_BUFSZ)
		{
			putErrmsg("Bundle too big for QUIC CLA buffer.",
					itoa(bundleLength));
			if (bpHandleXmitFailure(bundleZco) < 0)
			{
				break;
			}

			continue;
		}

		zco_start_transmitting(bundleZco, &reader);
		zco_track_file_offset(&reader);
		CHKNULL(sdr_begin_xn(sdr));
		bytesToSend = zco_transmit(sdr, &reader, QUICCLA_BUFSZ,
				(char *) buffer);
		if (sdr_end_xn(sdr) < 0 || bytesToSend < 0)
		{
			putErrmsg("Can't issue from ZCO.", NULL);
			break;
		}

		if (quicEngineSendTo(Engine, nb->nodeNbr, nb->host, nb->port,
				    buffer, bytesToSend, ancillaryData.ordinal,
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
	MRELEASE(buffer);
	return NULL;
}

/*
 * Add a sender for a quic outduct if one is not already running.  Called
 * on the (single) rescan thread, so no lock is needed to insert; the
 * NeighborsMutex only guards traversal from the shutdown path.
 */

static int ensureNeighbor(uvast nodeNbr, const char *outductName, VOutduct *vduct)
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
	nb->nodeNbr = nodeNbr;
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

/* Scan egress plans for quic outducts and make sure each has a sender. */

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
	uvast	   nodeNbr;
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
		nodeNbr = nodeNbrFromEid(vplan->neighborEid);
		if (nodeNbr == 0)
		{
			continue; /* Not an ipn neighbour. */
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

			if (ensureNeighbor(nodeNbr, outductName, vduct) < 0)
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
	char	      hostName[QUIC_MAX_HOST_LEN];
	QuicNeighbor *nb;

	if (ductName == NULL)
	{
		PUTS("Usage: quiccla -c cert -k key [-C cafile] [-R crlfile] "
		     "[-n] [-E require|prefer|none] [-B require|prefer|none] "
		     "[-u] [-A alpn] [-t idlesec] [-I sessidlesec] "
		     "[-L sessions] [-W count[:bytes]] "
		     "[-G reno|cubic|bbr] <host[:port]>");
		PUTS("  -E: whether a peer's certificate must name the node "
		     "it claims to be before bundles are routed to it "
		     "(default require; -n implies none).");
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
		     "on a link whose losses are noise rather than "
		     "congestion, bbr keeps far more of its rate.");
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
	 * Set up the shared acquisition area and attendant into which
	 * every inbound bundle is injected.
	 */

	memset((char *) &Rx, 0, sizeof(Rx));
	Rx.work = bpGetAcqArea(vduct);
	if (Rx.work == NULL)
	{
		putErrmsg("quiccla can't get acquisition work area.", NULL);
		return -1;
	}

	if (ionStartAttendant(&Rx.attendant) < 0)
	{
		putErrmsg("quiccla can't initialize blocking acquisition.", NULL);
		bpReleaseAcqArea(Rx.work);
		return -1;
	}

	Engine = quicEngineStart(&cfg, acquireBundle, xmitDone, &Rx);
	if (Engine == NULL)
	{
		putErrmsg("quiccla: can't start QUIC engine.", NULL);
		ionStopAttendant(&Rx.attendant);
		bpReleaseAcqArea(Rx.work);
		return -1;
	}

	ionNoteMainThread("quiccla");
	isignal(SIGTERM, interruptThread);
	Running = 1;

	{
		char txt[1024];

		isprintf(txt, sizeof(txt),
				"[i] quiccla is running, duct '%s', congestion "
				"control %s, node ID policy %s, "
				"id-kp-bundleSecurity policy %s%s%s.",
				ductName, quicCcName(cfg.ccAlgo),
				quicPolicyName(cfg.eidPolicy),
				quicPolicyName(cfg.ekuPolicy),
				cfg.crlFile[0] ? ", revocation lists checked" : "",
				cfg.noVerify ? " (peers not verified)" : "");
		writeMemo(txt);
	}

	/*
	 * Discover quic outducts and keep discovering them (plans may be
	 * added after start-up), spawning a sender per neighbour.
	 */

	while (Running)
	{
		if (scanPlans() < 0)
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
	bpReleaseAcqArea(Rx.work);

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

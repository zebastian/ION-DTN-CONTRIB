// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bptime.c: two-way time transfer between neighboring ION-DTN nodes,
 * NTP-style (t1..t4), carried in bundles.
 *
 * bptime serve <own EID> [--beacon <EID>]...
 *     Answers every request with the time it arrived (t2) and the
 *     time the reply leaves (t3), by this node's clock.  Run it on
 *     the nodes whose clock others should follow.
 *     It also sends beacons: 2 s or more into each contact to a node
 *     that has asked for time before, or is named with --beacon, once
 *     a second has passed with no request, one to the endpoint that
 *     asked, with the time it leaves and the plan's one-way light
 *     time, unless that node has asked in this contact.
 *     A node whose clock is off by more than a contact can't ask: ION
 *     sends only in the contacts its own clock sees open.  It can
 *     still receive.
 *
 * bptime listen <own EID> [<seconds>]
 *     Prints each beacon as it comes, a line of JSON with the time it
 *     came (t4) by this node's clock, until stopped or for that many
 *     seconds.  Beacons that were waiting when it started are dropped:
 *     when they came, no one can tell.
 *
 * bptime utcdelta [<change>]
 *     Changes ION's utcdelta by <change> seconds, if given, and
 *     prints it before and after, as JSON.  It is how ION corrects a
 *     clock it must not step (ionrc(5)).
 *
 * bptime neighbors
 *     Prints, as JSON, the nodes this node has a scheduled contact
 *     with right now: when that contact and the contact back end,
 *     and the contact plan's one-way light time.
 *
 * bptime probe <own EID> <peer EID> [options]
 *     Runs one session with a direct neighbor and prints it as JSON:
 *     every exchange with its t1..t4, and whether the session is
 *     accepted (exit 0) or rejected (exit 2, with the reasons).
 *     Exit 1 is an error.  bptimed fits the result and steers the
 *     clock with it.
 *
 * A session sizes itself.  One request goes out at once, more at
 * doubling gaps until the first reply gives the round-trip time,
 * then one every max(RTT/8, 0.25 s), stretched a little so that each
 * reply comes back halfway between two requests, until the burst
 * spans at least twice the RTT and holds at least 16 requests.  (At
 * RTT/8 a reply would come back just as a request went out, and the
 * two would wait for each other in ION.)  On a slow link the
 * requests go out further apart, never closer than twice the time a
 * reply or a request takes to send at the contact plan's rates, so
 * that none waits behind the one before.  A request goes out
 * only while the contact to the peer is open and the contact back
 * will be open for the reply, and never in the first 2 s of a
 * contact: ION switches contacts on a one-second clock, and bundles
 * sent right at a contact's start were seen to wait.
 *
 * If the contact closes first, the session pauses and goes on in the
 * next contact with the same peer (within 2 h, the session within
 * 12 h), as long as the contacts and ranges between the two nodes
 * are what they were at its start.  A session split like this goes
 * on until it has used at least 3 contacts, so that the fit sees the
 * orbit's signature in the round-trip times.
 *
 * The session is rejected if a request goes unanswered or is
 * answered twice, if a request left outside the contact to the peer
 * or a reply outside the contact back, or if the plan between the
 * two nodes changed.  An exchange whose round trip differs from the
 * contact plan's ranges by more than 3 s (a segment sent again, a
 * bundle held back) is marked, not used; most of them, and the
 * session is rejected: the path is not the one in the plan.
 *
 * Each exchange carries the bytes its request and reply take on the
 * link, as ION reckons them against a contact's volume, and the
 * plan's rates each way, so that bptimed can take the time they took
 * to send out of the legs.
 *
 * Times are UTC as ION sees it: CLOCK_REALTIME less the node's
 * utcdelta, in integer nanoseconds.
 *
 * Built against an installed ION-DTN; uses ION's public API, and
 * reads the contact and range indexes that ion.h declares.
 *
 * Author: Sebastian Jennen
 */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include "bp.h"

/*
 * Whether this ION names nodes by fully qualified node number (4.1.4
 * on): decided before ioncompat.h, which supplies FQN_MAX_LENGTH
 * itself for the older releases.
 */
#ifdef FQN_MAX_LENGTH
#define BPTIME_HAVE_FQNN 1
#endif

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "bpP.h"
#include "bptime_msg.h"
#include "bptime_plan.h"
#include "ion.h"
#include "ioncompat.h"
#include "psm.h"
#include "sdrmgt.h"
#include "sdrxn.h"
#include "smrbt.h"
#include "zco.h"

#ifdef BPTIME_HAVE_FQNN
#define CX_FROM(x) ((x)->fromFqnn)
#define CX_TO(x)   ((x)->toFqnn)
#else
#define CX_FROM(x) ((x)->fromNode)
#define CX_TO(x)   ((x)->toNode)
#endif

/* The most requests in one session. */
#define MAX_SAMPLES	512

/* The most neighbors 'bptime neighbors' lists. */
#define MAX_NEIGHBORS	256

#define MAX_REASONS	32
#define REASON_LEN	200
#define EID_LEN		256

/* Lifetime of a reply or a beacon, s. */
#define REPLY_LIFETIME	86400

/* The most clients 'bptime serve' beacons to. */
#define MAX_CLIENTS	64

/*
 * A beacon leaves this long into a contact (ION switches contacts on
 * a one-second clock), and only while the contact stays open this
 * much longer, s.
 */
#define BEACON_GUARD	2.0
#define BEACON_MARGIN	1.0

/*
 * A probe's first request waits this long, or one interval if longer,
 * s.  Sent at once, it would go through ION on CPUs still at full
 * clock from the probe's start-up, the later ones on CPUs that slowed
 * down while the probe waited between them: the RTT would seem to grow
 * from the first, and bptimed would take that for the light time's.
 */
#define START_PAUSE	0.25

/*
 * ION's nominal size of a primary block, which its guessBundleSize()
 * adds to the payload (NOMINAL_PRIMARY_BLKSIZE in libbpP.c).
 */
#define PRIMARY_BLKSIZE 29

#define EXIT_ACCEPTED	0
#define EXIT_ERROR	1
#define EXIT_REJECTED	2

static BpSAP sap = NULL;

/*
 * Set by the signal handler.  'probe' blocks the signals in its
 * sender thread, so the handler only ever runs on the main thread,
 * the one that reads this.
 */
static volatile sig_atomic_t interrupted = 0;

static void handleQuit(int signum)
{
	isignal(signum, handleQuit);
	interrupted = 1;
	if (sap)
	{
		bp_interrupt(sap);
	}
}

/* UTC as ION sees it, in nanoseconds. */

static int64_t utcNs(void)
{
	IonVdb	       *vdb = getIonVdb();
	struct timespec ts;
	int64_t		delta = vdb ? vdb->deltaFromUTC : 0;

	clock_gettime(CLOCK_REALTIME, &ts);
	return ((int64_t) ts.tv_sec - delta) * 1000000000LL + ts.tv_nsec;
}

static double seconds(int64_t ns)
{
	return (double) ns / 1e9;
}

static double nowSeconds(void)
{
	return seconds(utcNs());
}

/*
 * Reads the decimal number at '*text' and moves past it.  On
 * overflow, '*text' stays where it was, as if there were no digits.
 */

static void decimal(const char **text, uint64_t *value)
{
	const char *p = *text;
	uint64_t    v = 0;

	while (*p >= '0' && *p <= '9')
	{
		if (v > (UINT64_MAX - 9) / 10)
		{
			return;
		}

		v = v * 10 + (uint64_t) (*p - '0');
		p++;
	}

	*value = v;
	*text = p;
}

/* The node of an "ipn:<node>.<service>" EID, or 0 if it isn't one. */

static uint64_t ipnNode(const char *eid)
{
	const char *p = eid + 4;
	const char *start;
	uint64_t    node;
	uint64_t    service;

	if (strncmp(eid, "ipn:", 4) != 0)
	{
		return 0;
	}

	start = p;
	decimal(&p, &node);
	if (p == start || *p != '.')
	{
		return 0;
	}

	start = ++p;
	decimal(&p, &service);
	if (p == start || *p != '\0')
	{
		return 0;
	}

	return node;
}

static BptimeContactType contactType(int type)
{
	if (type == CtScheduled)
	{
		return BptimeScheduled;
	}

	if (type == CtPredicted)
	{
		return BptimePredicted;
	}

	return BptimeOtherContact;
}

/*
 * Copies the contacts and ranges between nodes 'a' and 'b', both
 * ways, from ION's contact plan into 'plan'.  Returns 0, or -1 if the
 * plan can't be read or holds more of them than 'plan' takes.
 */

static int takeSnapshot(BptimePlan *plan, const BptimeUse *use, uint64_t a,
		uint64_t b)
{
	Sdr	      sdr = getIonsdr();
	PsmPartition  wm = getIonwm();
	IonVdb	     *vdb = getIonVdb();
	PsmAddress    elt;
	IonCXref     *cx;
	IonRXref     *rx;
	BptimeContact contact;
	BptimeRange   range;

	bptimeClearPlan(plan, use);
	if (vdb == NULL || sdr_begin_xn(sdr) < 0)
	{
		fprintf(stderr, "bptime: can't read the contact plan.\n");
		return -1;
	}

	for (elt = sm_rbt_first(wm, vdb->contactIndex); elt;
			elt = sm_rbt_next(wm, elt))
	{
		cx = (IonCXref *) psp(wm, sm_rbt_data(wm, elt));
		if (!bptimeBetween(CX_FROM(cx), CX_TO(cx), a, b))
		{
			continue;
		}

		contact.from = CX_FROM(cx);
		contact.to = CX_TO(cx);
		contact.start = (double) cx->fromTime;
		contact.end = (double) cx->toTime;
		contact.confidence = cx->confidence;
		contact.type = contactType(cx->type);
		contact.rate = (double) cx->xmitRate;
		(void) bptimeAddContact(plan, &contact);
	}

	for (elt = sm_rbt_first(wm, vdb->rangeIndex); elt;
			elt = sm_rbt_next(wm, elt))
	{
		rx = (IonRXref *) psp(wm, sm_rbt_data(wm, elt));
		if (!bptimeBetween(CX_FROM(rx), CX_TO(rx), a, b))
		{
			continue;
		}

		range.from = CX_FROM(rx);
		range.to = CX_TO(rx);
		range.start = (double) rx->fromTime;
		range.end = (double) rx->toTime;
		range.owlt = (double) rx->owlt;
		(void) bptimeAddRange(plan, &range);
	}

	sdr_exit_xn(sdr);
	if (plan->full)
	{
		fprintf(stderr,
				"bptime: the contact plan has more than %d "
				"contacts or %d ranges between nodes %" PRIu64
				" and %" PRIu64 ".\n",
				BPTIME_MAX_CONTACTS, BPTIME_MAX_RANGES, a, b);
		return -1;
	}

	return 0;
}

/*
 * Copies the payload of 'dlv' into 'buf'.  Returns its length, or -1
 * if it can't be read or doesn't fit, with room for a NUL to spare.
 */

static int readPayload(BpDelivery *dlv, char *buf, size_t size)
{
	Sdr	  sdr = bp_get_sdr();
	ZcoReader reader;
	vast	  length;
	vast	  got;

	if (sdr_begin_xn(sdr) < 0)
	{
		return -1;
	}

	length = zco_source_data_length(sdr, dlv->adu);
	if (length < 0 || (size_t) length >= size)
	{
		sdr_exit_xn(sdr);
		return -1;
	}

	zco_start_receiving(dlv->adu, &reader);
	got = zco_receive_source(sdr, &reader, length, buf);
	if (sdr_end_xn(sdr) < 0 || got != length)
	{
		return -1;
	}

	return (int) got;
}

/* Sends 'text' as a bundle to 'dest'.  Returns 0 or -1. */

static int sendText(char *dest, char *text, int lifetime)
{
	Sdr    sdr = bp_get_sdr();
	int    len = (int) strlen(text);
	Object extent;
	Object zco;
	Object newBundle;

	if (sdr_begin_xn(sdr) < 0)
	{
		return -1;
	}

	extent = sdr_malloc(sdr, len);
	if (extent)
	{
		sdr_write(sdr, extent, text, len);
	}

	if (sdr_end_xn(sdr) < 0 || extent == 0)
	{
		return -1;
	}

	zco = ionCreateZco(ZcoSdrSource, extent, 0, len, BP_EXPEDITED_PRIORITY,
			0, ZcoOutbound, NULL);
	if (zco == 0 || zco == (Object) ERROR)
	{
		return -1;
	}

	if (bp_send(sap, dest, NULL, lifetime, BP_EXPEDITED_PRIORITY,
			    NoCustodyRequested, 0, 0, NULL, zco, &newBundle) <= 0)
	{
		if (sdr_begin_xn(sdr) == 0)
		{
			zco_destroy(sdr, zco);
			(void) sdr_end_xn(sdr);
		}

		return -1;
	}

	return 0;
}

static BptimePlan planAtStart;
static BptimePlan planNow;

/* A node 'bptime serve' beacons to: the endpoint it last asked from. */

typedef struct
{
	uint64_t node;
	char	 eid[EID_LEN];
	double	 heard;	   /* its last request, s; -1: never */
	double	 pass;	   /* start of the contact to it open now, or 0 */
	double	 beaconed; /* start of the last contact dealt with, or 0 */
	int	 pinned;   /* named with --beacon: never gives way */
} Client;

static Client	clients[MAX_CLIENTS];
static int	nClients = 0;
static uint32_t nBeacons = 0;

/*
 * Notes that 'eid' asked for time at 'now', or, if 'pinned', that it
 * is to have beacons whether it asks or not.  A node has one client,
 * the endpoint it last asked from.  With the table full, the client
 * heard from least lately gives way, unless every one is pinned.
 * Returns 0, or -1 if 'eid' names no ipn node, or if it is to be
 * pinned and every client is.
 */

static int remember(const char *eid, double now, int pinned)
{
	uint64_t node = ipnNode(eid);
	Client	*c = NULL;
	int	 i;

	if (node == 0 || strlen(eid) >= EID_LEN)
	{
		return -1;
	}

	for (i = 0; i < nClients && c == NULL; i++)
	{
		if (clients[i].node == node)
		{
			c = &clients[i];
		}
	}

	if (c == NULL && nClients < MAX_CLIENTS)
	{
		c = &clients[nClients++];
	}

	if (c == NULL)
	{
		for (i = 0; i < MAX_CLIENTS; i++)
		{
			if (!clients[i].pinned &&
					(c == NULL || clients[i].heard < c->heard))
			{
				c = &clients[i];
			}
		}

		if (c == NULL)
		{
			return pinned ? -1 : 0; /* all pinned: those stay */
		}
	}

	if (c->node != node)
	{
		c->node = node;
		c->heard = -1.0;
		c->beaconed = 0.0;
	}

	istrcpy(c->eid, eid, sizeof(c->eid));
	if (pinned)
	{
		c->pinned = 1;
	}
	else
	{
		c->heard = now;
	}

	return 0;
}

/*
 * Sets each client's 'pass': the start of the usable contacts from
 * 'local' to it that hold 'now', the earliest, or 0.  One pass over
 * ION's contacts for all of them.  Returns 0 or -1.
 */

static int findPasses(const BptimeUse *use, uint64_t local, double now)
{
	Sdr	      sdr = getIonsdr();
	PsmPartition  wm = getIonwm();
	IonVdb	     *vdb = getIonVdb();
	PsmAddress    elt;
	IonCXref     *cx;
	BptimeContact contact;
	int	      i;

	for (i = 0; i < nClients; i++)
	{
		clients[i].pass = 0.0;
	}

	if (vdb == NULL || sdr_begin_xn(sdr) < 0)
	{
		return -1;
	}

	for (elt = sm_rbt_first(wm, vdb->contactIndex); elt;
			elt = sm_rbt_next(wm, elt))
	{
		cx = (IonCXref *) psp(wm, sm_rbt_data(wm, elt));
		contact.from = CX_FROM(cx);
		contact.to = CX_TO(cx);
		contact.start = (double) cx->fromTime;
		contact.end = (double) cx->toTime;
		contact.confidence = cx->confidence;
		contact.type = contactType(cx->type);
		contact.rate = (double) cx->xmitRate;
		if (contact.from != local || contact.start > now ||
				contact.end <= now ||
				!bptimeUsable(use, &contact))
		{
			continue;
		}

		for (i = 0; i < nClients; i++)
		{
			if (clients[i].node == contact.to &&
					(clients[i].pass == 0.0 ||
							contact.start < clients[i].pass))
			{
				clients[i].pass = contact.start;
			}
		}
	}

	sdr_exit_xn(sdr);
	return 0;
}

/*
 * A beacon to each client whose contact opened BEACON_GUARD seconds or
 * more ago and stays open BEACON_MARGIN longer, once a contact, unless
 * it asked in that contact or the plan gives no light time to it.
 */

static void sendBeacons(uint64_t local, double now)
{
	BptimeUse use = { 1.0, 0 };
	BptimeMsg msg;
	Client	 *c;
	char	  text[BPTIME_MSG_MAX];
	double	  owlt;
	int	  i;

	if (nClients == 0 || findPasses(&use, local, now) < 0)
	{
		return;
	}

	for (i = 0; i < nClients; i++)
	{
		c = &clients[i];
		if (c->pass == 0.0 || c->pass == c->beaconed ||
				now - c->pass < BEACON_GUARD)
		{
			continue;
		}

		c->beaconed = c->pass;
		if (c->heard >= c->pass ||
				takeSnapshot(&planNow, &use, local, c->node) < 0 ||
				!bptimeCovered(&planNow, local, c->node,
						now - BEACON_GUARD,
						now + BEACON_MARGIN))
		{
			continue;
		}

		owlt = bptimeOwlt(&planNow, local, c->node, now);
		if (owlt < 0.0)
		{
			continue;
		}

		memset(&msg, 0, sizeof(msg));
		msg.type = BptimeBeacon;
		msg.seq = nBeacons++;
		msg.owlt = (int64_t) (owlt * 1e9);
		msg.t3 = utcNs();
		if (bptimeFormatMsg(&msg, text, sizeof(text)) < 0 ||
				sendText(c->eid, text, REPLY_LIFETIME) < 0)
		{
			writeMemoNote("[?] bptime can't send a beacon to",
					c->eid);
		}
	}
}

/*
 * Answers the request in 'dlv', which arrived at 'received', and
 * releases it.  Returns 0 if it was one, else -1.
 */

static int answer(BpDelivery *dlv, int64_t received)
{
	BptimeMsg msg;
	char	  text[BPTIME_MSG_MAX];
	char	  source[EID_LEN];
	int	  len;

	len = dlv->result == BpPayloadPresent ?
			readPayload(dlv, text, sizeof(text)) :
			-1;
	if (len < 0 || bptimeParseMsg(text, (size_t) len, &msg) < 0 ||
			msg.type != BptimeRequest ||
			dlv->bundleSourceEid == NULL ||
			strlen(dlv->bundleSourceEid) >= sizeof(source))
	{
		bp_release_delivery(dlv, 1);
		return -1;
	}

	istrcpy(source, dlv->bundleSourceEid, sizeof(source));
	bp_release_delivery(dlv, 1);
	msg.type = BptimeReply;
	msg.t2 = received;
	msg.t3 = utcNs();
	if (bptimeFormatMsg(&msg, text, sizeof(text)) < 0 ||
			sendText(source, text, REPLY_LIFETIME) < 0)
	{
		writeMemoNote("[?] bptime can't reply to", source);
	}

	(void) remember(source, seconds(received), 0);
	return 0;
}

/*
 * Wakes serve's receive once a second, for the beacons.  A receive
 * with a timeout would start a timer thread for each request, and
 * cancel and join it inside an SDR transaction, before the request's
 * t2 is taken.  Ends cancelled, in its sleep.
 */

static void *tick(void *arg)
{
	BpSAP		own = (BpSAP) arg;
	struct timespec second = { 1, 0 };

	for (;;)
	{
		nanosleep(&second, NULL);
		bp_interrupt(own);
	}

	return NULL;
}

static int serve(int argc, char **argv)
{
	BpDelivery dlv;
	char	  *ownEid = argv[0];
	uint64_t   local;
	int64_t	   received;
	double	   now;
	double	   lastRequest = 0.0;
	pthread_t  ticker;
	sigset_t   quit;
	sigset_t   previous;
	int	   rc = 0;
	int	   i;

	for (i = 1; i < argc; i += 2)
	{
		if (strcmp(argv[i], "--beacon") != 0 || i + 1 == argc ||
				remember(argv[i + 1], 0.0, 1) < 0)
		{
			fprintf(stderr,
					"bptime: serve takes --beacon "
					"ipn:<node>.<service>, at most %d.\n",
					MAX_CLIENTS);
			return EXIT_ERROR;
		}
	}

	if (bp_attach() < 0)
	{
		putErrmsg("bptime can't attach to BP.", NULL);
		return EXIT_ERROR;
	}

	if (bp_open(ownEid, &sap) < 0)
	{
		putErrmsg("bptime can't open own endpoint.", ownEid);
		bp_detach();
		return EXIT_ERROR;
	}

	sigemptyset(&quit);
	sigaddset(&quit, SIGINT);
	sigaddset(&quit, SIGTERM);
	pthread_sigmask(SIG_BLOCK, &quit, &previous);
	rc = pthread_create(&ticker, NULL, tick, sap);
	pthread_sigmask(SIG_SETMASK, &previous, NULL);
	if (rc != 0)
	{
		putErrmsg("bptime can't start its ticker.", NULL);
		bp_close(sap);
		sap = NULL;
		bp_detach();
		return EXIT_ERROR;
	}

	isignal(SIGINT, handleQuit);
	isignal(SIGTERM, handleQuit);
	local = getOwnFqnn();
	writeMemoNote("[i] bptime is serving time on", ownEid);
	while (!interrupted)
	{
		if (bp_receive(sap, &dlv, BP_BLOCKING) < 0)
		{
			putErrmsg("bptime bundle reception failed.", NULL);
			rc = EXIT_ERROR;
			break;
		}

		received = utcNs();
		if (dlv.result == BpEndpointStopped)
		{
			bp_release_delivery(&dlv, 1);
			break;
		}

		/*
		 * The ticker, or a quit.  Beacons wait for a second with no
		 * request: no reply waits for them.
		 */

		if (dlv.result == BpReceptionInterrupted)
		{
			bp_release_delivery(&dlv, 1);
			now = seconds(received);
			if (!interrupted &&
					(now - lastRequest >= 1.0 ||
							now < lastRequest))
			{
				sendBeacons(local, now);
			}

			continue;
		}

		lastRequest = seconds(received);
		(void) answer(&dlv, received);
	}

	pthread_cancel(ticker);
	pthread_join(ticker, NULL);
	writeMemoNote("[i] bptime has stopped serving time on", ownEid);
	bp_close(sap);
	sap = NULL;
	writeErrmsgMemos();
	bp_detach();
	return rc;
}

typedef struct
{
	uint64_t node;
	double	 contactStart;
	double	 outUntil; /* end of the contact to the neighbor */
	double	 inUntil;  /* end of the contact back, at arrival */
	double	 owlt;	   /* -1: no range */
} Neighbor;

static int listed(const uint64_t *nodes, int count, uint64_t node)
{
	int i;

	for (i = 0; i < count; i++)
	{
		if (nodes[i] == node)
		{
			return 1;
		}
	}

	return 0;
}

/*
 * The nodes 'local' has a usable contact to at 'now', each once, at
 * most MAX_NEIGHBORS.  Returns their number, or -1.
 */

static int findNeighbors(const BptimeUse *use, uint64_t local, double now,
		uint64_t *nodes)
{
	Sdr	      sdr = getIonsdr();
	PsmPartition  wm = getIonwm();
	IonVdb	     *vdb = getIonVdb();
	PsmAddress    elt;
	IonCXref     *cx;
	BptimeContact contact;
	int	      count = 0;
	int	      more = 0;

	if (vdb == NULL || sdr_begin_xn(sdr) < 0)
	{
		fprintf(stderr, "bptime: can't read the contact plan.\n");
		return -1;
	}

	for (elt = sm_rbt_first(wm, vdb->contactIndex); elt;
			elt = sm_rbt_next(wm, elt))
	{
		cx = (IonCXref *) psp(wm, sm_rbt_data(wm, elt));
		contact.from = CX_FROM(cx);
		contact.to = CX_TO(cx);
		contact.start = (double) cx->fromTime;
		contact.end = (double) cx->toTime;
		contact.confidence = cx->confidence;
		contact.type = contactType(cx->type);
		contact.rate = (double) cx->xmitRate;
		if (contact.from != local || contact.to == local ||
				contact.start > now || contact.end <= now ||
				!bptimeUsable(use, &contact))
		{
			continue;
		}

		if (listed(nodes, count, contact.to))
		{
			continue;
		}

		if (count == MAX_NEIGHBORS)
		{
			more = 1;
			continue;
		}

		nodes[count++] = contact.to;
	}

	sdr_exit_xn(sdr);
	if (more)
	{
		fprintf(stderr,
				"bptime: more than %d neighbors; listing "
				"the first %d.\n",
				MAX_NEIGHBORS, MAX_NEIGHBORS);
	}

	return count;
}

static int listNeighbors(void)
{
	static Neighbor found[MAX_NEIGHBORS];
	uint64_t	nodes[MAX_NEIGHBORS];
	BptimeUse	use;
	Neighbor       *n;
	uint64_t	local;
	double		now;
	int		count;
	int		i;

	if (bp_attach() < 0)
	{
		fprintf(stderr, "bptime: can't attach to BP.\n");
		return EXIT_ERROR;
	}

	use.minConfidence = 1.0;
	use.allowPredicted = 0;
	local = getOwnFqnn();
	now = nowSeconds();
	count = findNeighbors(&use, local, now, nodes);
	for (i = 0; i < count; i++)
	{
		n = &found[i];
		n->node = nodes[i];
		if (takeSnapshot(&planNow, &use, local, n->node) < 0)
		{
			bp_detach();
			return EXIT_ERROR;
		}

		n->owlt = bptimeOwlt(&planNow, local, n->node, now);
		n->contactStart = bptimeContactStart(&planNow, local, n->node,
				now);
		n->outUntil = bptimeCoverageEnd(&planNow, local, n->node, now);
		n->inUntil = bptimeCoverageEnd(&planNow, n->node, local,
				now + (n->owlt > 0.0 ? n->owlt : 0.0));
	}

	bp_detach();
	if (count < 0)
	{
		return EXIT_ERROR;
	}

	printf("{\"local\":%" PRIu64 ",\"now\":%.3f,\"neighbors\":[", local, now);
	for (i = 0; i < count; i++)
	{
		n = &found[i];
		printf("%s{\"node\":%" PRIu64 ",\"contact_start\":%.0f,"
		       "\"out_until\":%.0f,\"in_until\":%.0f,\"owlt\":",
				i ? "," : "", n->node, n->contactStart,
				n->outUntil, n->inUntil);
		if (n->owlt < 0.0)
		{
			printf("null}");
		}
		else
		{
			printf("%.0f}", n->owlt);
		}
	}

	printf("]}\n");
	return fflush(stdout) == 0 ? 0 : EXIT_ERROR;
}

typedef struct
{
	int64_t t1;
	int64_t t2;
	int64_t t3;
	int64_t t4;
	int	window; /* the contact it was sent in, from 0 */
	int	answered;
	int	reqLen; /* payload bytes of the request */
	int	rspLen; /* and of the reply */
} Sample;

typedef struct
{
	/* Set before the sender starts, then only read. */
	char		 *peerEid;
	uint64_t	  local;
	uint64_t	  peer;
	uint64_t	  session;
	BptimeUse	  use;
	const BptimePlan *atStart;
	double		  tStart;
	double		  planOwlt;	/* -1: no range */
	double		  minInterval;	/* between requests, s */
	double		  margin;	/* a contact must stay open, s */
	double		  maxWait;	/* for the first reply, s */
	double		  maxGap;	/* between contacts, s */
	double		  maxDuration;	/* of the session, s */
	double		  minSpan;	/* the session spans at least, s */
	double		  startGuard;	/* skipped at a contact's start */
	double		  rttTolerance; /* against the plan's ranges, s */
	int		  minWindows;	/* contacts used, once split */
	int		  minSamples;
	int		  lifetime;	/* of a request, s */

	/* Shared by both threads, under 'lock'. */
	pthread_mutex_t lock;
	Sample		samples[MAX_SAMPLES];
	int		nSent;
	int		nAnswered;
	double		rtt;  /* the first measured; -1 until then */
	double		back; /* the latest reply came, after its request */
	int		senderDone;
	int		stop;

	/* The sender's; the main thread reads them once it has joined it. */
	int  windows;
	int  sendErrors;
	int  planChanged;
	char stopReason[160];

	/* The main thread's: the peer's last beacon, and when it came. */
	int	  beaconSeen;
	int	  beaconStop; /* it ended the session */
	BptimeMsg beacon;
	int64_t	  beaconT4;
} Session;

static Session theSession;
static int     nReasons = 0;
static char    reasons[MAX_REASONS][REASON_LEN];

static void reject(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void reject(const char *format, ...)
{
	va_list args;

	if (nReasons == MAX_REASONS)
	{
		return;
	}

	va_start(args, format);
	vsnprintf(reasons[nReasons++], REASON_LEN, format, args);
	va_end(args);
}

static int stopping(Session *s)
{
	int stop;

	pthread_mutex_lock(&s->lock);
	stop = s->stop;
	pthread_mutex_unlock(&s->lock);
	return stop;
}

static double firstRtt(Session *s)
{
	double rtt;

	pthread_mutex_lock(&s->lock);
	rtt = s->rtt;
	pthread_mutex_unlock(&s->lock);
	return rtt;
}

static double lastBack(Session *s)
{
	double back;

	pthread_mutex_lock(&s->lock);
	back = s->back;
	pthread_mutex_unlock(&s->lock);
	return back;
}

/*
 * The interval, 'base' or a little more, at which a reply that comes
 * back 'back' s after its request comes halfway between two later
 * ones: back / (m + 1/2).  Were it back with one, the two would wait
 * for each other in ION, the send most toward the burst's end, where
 * the RTT would seem to grow: bptimed would take that for the light
 * time's, and the legs for unequal.
 */

static double offPhase(double base, double back)
{
	double m;

	if (base <= 0.0 || back <= 0.0)
	{
		return base;
	}

	m = floor(back / base - 0.5);
	return m < 0.0 ? base : back / (m + 0.5);
}

/* The one-way light time to expect: measured, else from the plan. */

static double owlEstimate(const Session *s, double rtt)
{
	if (rtt >= 0.0)
	{
		return rtt / 2.0;
	}

	return s->planOwlt > 0.0 ? s->planOwlt : 0.0;
}

/*
 * The bytes a bundle with a 'payload'-byte payload takes on the link,
 * as ION reckons them against a contact's volume: guessBundleSize()
 * (no extension blocks), then computeECCC() for the convergence-layer
 * stack.
 */

static double linkBytes(int payload)
{
	return (double) computeECCC((unsigned int) (PRIMARY_BLKSIZE + payload));
}

/*
 * Sleeps until time 't' - or until told to stop, or, if 'wakeOnRtt',
 * until the first round trip is known.
 */

static void waitUntil(Session *s, double t, int wakeOnRtt)
{
	struct timespec ts;
	double		d;

	for (;;)
	{
		d = t - nowSeconds();
		if (d <= 0.0 || stopping(s) || (wakeOnRtt && firstRtt(s) >= 0.0))
		{
			return;
		}

		if (d > 0.05)
		{
			d = 0.05;
		}

		ts.tv_sec = 0;
		ts.tv_nsec = (long) (d * 1e9);
		nanosleep(&ts, NULL);
	}
}

/*
 * Whether a request sent at 'now' has both contacts it needs: the
 * one to the peer now, and the one back when the reply leaves.  A
 * contact counts as open only 'startGuard' seconds after it opened.
 */

static int linkOpen(const Session *s, double now, double owl)
{
	return bptimeCovered(s->atStart, s->local, s->peer, now - s->startGuard,
			       now + s->margin) &&
			bptimeCovered(s->atStart, s->peer, s->local,
					now + owl - s->startGuard,
					now + owl + s->margin);
}

/*
 * The contact has closed: waits, a second at a time, for the next one
 * with the peer.  Returns 0 once it is open, with 'now' set, or -1
 * when the session ends here (with the reason in s->stopReason).
 */

static int awaitNextContact(Session *s, int nSent, double first, double *now)
{
	struct timespec second = { 1, 0 };
	double		pauseStart = *now;

	for (;;)
	{
		nanosleep(&second, NULL);
		if (stopping(s))
		{
			return -1;
		}

		*now = nowSeconds();
		if (linkOpen(s, *now, owlEstimate(s, firstRtt(s))))
		{
			break;
		}

		if (*now - pauseStart > s->maxGap)
		{
			snprintf(s->stopReason, sizeof(s->stopReason),
					"no further contact within %.0f s",
					s->maxGap);
			return -1;
		}

		if (nSent > 0 && *now - first > s->maxDuration)
		{
			snprintf(s->stopReason, sizeof(s->stopReason),
					"maximum session duration %.0f s",
					s->maxDuration);
			return -1;
		}
	}

	/*
	 * The same path?  The plan between the two nodes must be what it
	 * was when the session started.
	 */

	if (takeSnapshot(&planNow, &s->use, s->local, s->peer) < 0 ||
			bptimePlanChanges(s->atStart, &planNow, s->local,
					s->peer, s->tStart, *now) > 0)
	{
		s->planChanged = 1;
		snprintf(s->stopReason, sizeof(s->stopReason),
				"contact plan changed between contacts");
		return -1;
	}

	return 0;
}

/*
 * The sender: the first request after START_PAUSE; before the first
 * reply, requests at doubling gaps (0.25, 0.5, 1 s, ...); after it,
 * one every max(RTT/8, minInterval, minSpan/256), off the replies'
 * phase (offPhase()), again in each contact.  A session in one contact
 * ends once the burst spans 2 RTT and minSpan and holds minSamples.  A
 * session split over several contacts ends when the contact closes in
 * which both that and minWindows are met.
 */

static void *sendRequests(void *arg)
{
	Session	       *s = arg;
	struct timespec second = { 1, 0 };
	BptimeMsg	msg;
	char		text[BPTIME_MSG_MAX];
	double		first = 0.0;
	double		last = 0.0;
	double		base = 0.0; /* the interval, before offPhase() */
	double		interval = 0.0;
	double		targetEnd = 0.0;
	double		next;
	double		gap;
	double		rtt;
	double		now;
	int64_t		t1;
	int		sized = 0;
	int		split = 0;
	int		met;
	int		len;
	int		n;

	next = nowSeconds() +
			(s->minInterval > START_PAUSE ? s->minInterval :
							START_PAUSE);
	gap = s->minInterval;
	s->windows = 1;
	while (!stopping(s))
	{
		pthread_mutex_lock(&s->lock);
		rtt = s->rtt;
		n = s->nSent;
		pthread_mutex_unlock(&s->lock);
		if (n >= MAX_SAMPLES)
		{
			snprintf(s->stopReason, sizeof(s->stopReason),
					"sample limit");
			break;
		}

		if (rtt >= 0.0 && !sized)
		{
			/* Size the burst from the measured round trip. */

			base = rtt / 8.0;
			if (base < s->minInterval)
			{
				base = s->minInterval;
			}

			/* A long span takes at most half the samples. */

			if (base < s->minSpan / (MAX_SAMPLES / 2.0))
			{
				base = s->minSpan / (MAX_SAMPLES / 2.0);
			}

			interval = offPhase(base, lastBack(s));
			next = last + interval;
			now = nowSeconds();
			if (next < now)
			{
				next = now;
			}

			targetEnd = first + 2.0 * rtt;
			if (next + (s->minSamples - n - 1) * interval > targetEnd)
			{
				targetEnd = next +
						(s->minSamples - n - 1) *
								interval;
			}

			if (first + s->minSpan > targetEnd)
			{
				targetEnd = first + s->minSpan;
			}

			sized = 1;
		}

		met = sized && n >= s->minSamples &&
				last - first >= 2.0 * rtt - interval - 1e-6 &&
				last - first >= s->minSpan - interval - 1e-6;
		if (sized && !split && next > targetEnd + 1e-6)
		{
			break;
		}

		now = nowSeconds();
		if (!sized && n > 0 && now - first > s->maxWait)
		{
			snprintf(s->stopReason, sizeof(s->stopReason),
					"no reply within %.0f s", s->maxWait);
			break;
		}

		if (n > 0 && now - first > s->maxDuration)
		{
			snprintf(s->stopReason, sizeof(s->stopReason),
					"maximum session duration %.0f s",
					s->maxDuration);
			break;
		}

		waitUntil(s, next, !sized);
		if (stopping(s))
		{
			break;
		}

		rtt = firstRtt(s);
		if (!sized && rtt >= 0.0)
		{
			continue; /* size the burst first */
		}

		now = nowSeconds();
		if (now < next - 1e-3)
		{
			continue;
		}

		if (!linkOpen(s, now, owlEstimate(s, rtt)))
		{
			if (met && (!split || s->windows >= s->minWindows))
			{
				break;
			}

			if (awaitNextContact(s, n, first, &now) < 0)
			{
				break;
			}

			/* A wait before the first request is no new contact. */

			if (n > 0)
			{
				s->windows++;
				split = 1;
			}

			/* The light time may have moved since. */

			if (sized)
			{
				interval = offPhase(base, lastBack(s));
			}

			next = now;
			continue;
		}

		t1 = utcNs();
		msg.type = BptimeRequest;
		msg.session = s->session;
		msg.seq = (uint32_t) n;
		msg.t1 = t1;
		msg.t2 = 0;
		msg.t3 = 0;
		len = bptimeFormatMsg(&msg, text, sizeof(text));
		pthread_mutex_lock(&s->lock);
		s->samples[n].t1 = t1;
		s->samples[n].window = s->windows - 1;
		s->samples[n].reqLen = len > 0 ? len : 0;
		s->nSent = n + 1;
		pthread_mutex_unlock(&s->lock);
		if (len < 0 || sendText(s->peerEid, text, s->lifetime) < 0)
		{
			s->sendErrors++;
		}

		if (n == 0)
		{
			first = seconds(t1);
		}

		last = seconds(t1);
		if (sized)
		{
			next += interval;
		}
		else
		{
			next = first + gap; /* doubling gaps until the RTT */
			gap *= 2.0;
		}
	}

	pthread_mutex_lock(&s->lock);
	s->senderDone = 1;
	pthread_mutex_unlock(&s->lock);

	/*
	 * The main thread waits for replies with no timeout: a receive
	 * with one would start a timer thread for each reply, and cancel
	 * and join it inside an SDR transaction before the reply's t4 is
	 * taken, holding up the sends meanwhile.  It is woken from here
	 * instead, once sending is done and then each second, to see
	 * whether every reply is in or the last request has had its time.
	 */

	bp_interrupt(sap);
	while (!stopping(s))
	{
		nanosleep(&second, NULL);
		bp_interrupt(sap);
	}

	return NULL;
}

/* The offset a beacon gives, s: server minus this node. */

static double beaconOffset(const BptimeMsg *beacon, int64_t t4)
{
	return seconds(beacon->t3 + beacon->owlt - t4);
}

/*
 * Notes the peer's beacon, which came at 't4'.  Returns 1 if it ends
 * the session: no reply has come, and it puts the offset further off
 * than any round trip may be off the plan.  This node's clock is
 * then off by more than a contact, likely, and its requests went
 * out while the link was down.
 */

static int heardBeacon(Session *s, const BptimeMsg *msg, int64_t t4)
{
	int none;

	s->beaconSeen = 1;
	s->beacon = *msg;
	s->beaconT4 = t4;
	pthread_mutex_lock(&s->lock);
	none = s->nAnswered == 0;
	if (none && msg->owlt >= 0 &&
			fabs(beaconOffset(msg, t4)) > s->rttTolerance)
	{
		s->beaconStop = 1;
		s->stop = 1;
	}

	pthread_mutex_unlock(&s->lock);
	return s->beaconStop;
}

/*
 * The main thread's part of a session: takes the replies as they
 * come, until the sender is done and every request is answered, or
 * the last request has had its time.
 */

static void collectReplies(Session *s, int *strays, int *duplicates)
{
	BpDelivery dlv;
	BptimeMsg  msg;
	Sample	  *sample;
	char	   text[BPTIME_MSG_MAX];
	double	   rtt;
	double	   lastT1;
	int64_t	   t4;
	int	   done;
	int	   nSent;
	int	   nAnswered;
	int	   fromPeer;
	int	   len;

	for (;;)
	{
		pthread_mutex_lock(&s->lock);
		done = s->senderDone;
		nSent = s->nSent;
		nAnswered = s->nAnswered;
		rtt = s->rtt;
		lastT1 = nSent > 0 ? seconds(s->samples[nSent - 1].t1) : 0.0;
		pthread_mutex_unlock(&s->lock);
		if (interrupted || (done && nAnswered == nSent))
		{
			return;
		}

		if (done && nowSeconds() > lastT1 + (rtt >= 0.0 ? 1.5 * rtt + 10.0 : s->maxWait))
		{
			return;
		}

		if (bp_receive(sap, &dlv, BP_BLOCKING) < 0)
		{
			fprintf(stderr, "bptime: bundle reception failed.\n");
			return;
		}

		t4 = utcNs();
		if (dlv.result == BpEndpointStopped)
		{
			bp_release_delivery(&dlv, 1);
			return;
		}

		len = dlv.result == BpPayloadPresent ?
				readPayload(&dlv, text, sizeof(text)) :
				-2;
		fromPeer = dlv.bundleSourceEid != NULL &&
				ipnNode(dlv.bundleSourceEid) == s->peer;
		bp_release_delivery(&dlv, 1);
		if (len == -2)
		{
			continue; /* woken by the sender, or a quit */
		}

		if (len >= 0 && bptimeParseMsg(text, (size_t) len, &msg) == 0 &&
				msg.type == BptimeBeacon && fromPeer)
		{
			if (heardBeacon(s, &msg, t4))
			{
				return;
			}

			continue;
		}

		if (len < 0 || bptimeParseMsg(text, (size_t) len, &msg) < 0 ||
				msg.type != BptimeReply ||
				msg.session != s->session)
		{
			(*strays)++; /* a late reply to another session? */
			continue;
		}

		pthread_mutex_lock(&s->lock);
		sample = msg.seq < (uint32_t) s->nSent ? &s->samples[msg.seq] :
							 NULL;
		if (sample == NULL || sample->answered || sample->t1 != msg.t1)
		{
			(*duplicates)++;
		}
		else
		{
			sample->t2 = msg.t2;
			sample->t3 = msg.t3;
			sample->t4 = t4;
			sample->rspLen = len;
			sample->answered = 1;
			s->nAnswered++;
			s->back = seconds(t4 - sample->t1);
			if (s->rtt < 0.0)
			{
				s->rtt = seconds((t4 - sample->t1) -
						(msg.t3 - msg.t2));
			}
		}

		pthread_mutex_unlock(&s->lock);
	}
}

/* Runs the session: the sender on its own thread, replies on this one. */

static void runSession(Session *s, int *strays, int *duplicates)
{
	pthread_t sender;
	sigset_t  quit;
	sigset_t  previous;
	int	  rc;

	sigemptyset(&quit);
	sigaddset(&quit, SIGINT);
	sigaddset(&quit, SIGTERM);
	pthread_sigmask(SIG_BLOCK, &quit, &previous);
	rc = pthread_create(&sender, NULL, sendRequests, s);
	pthread_sigmask(SIG_SETMASK, &previous, NULL);
	if (rc != 0)
	{
		reject("can't start the sender thread");
		return;
	}

	collectReplies(s, strays, duplicates);
	pthread_mutex_lock(&s->lock);
	s->stop = 1;
	pthread_mutex_unlock(&s->lock);
	pthread_join(sender, NULL);
	if (interrupted)
	{
		reject("interrupted");
	}

	if (s->beaconStop)
	{
		snprintf(s->stopReason, sizeof(s->stopReason),
				"a beacon puts the offset at %+.0f s",
				beaconOffset(&s->beacon, s->beaconT4));
		reject("no reply, and %s (this node's clock off?)",
				s->stopReason);
	}

	/*
	 * Why the sender stopped rejects the session if the plan changed,
	 * or if nothing came back; otherwise the replies decide.
	 */

	if (s->planChanged ||
			(s->stopReason[0] && s->nAnswered == 0 && !s->beaconStop))
	{
		reject("%s", s->stopReason);
	}

	if (s->sendErrors)
	{
		reject("%d request(s) failed to send", s->sendErrors);
	}

	if (s->nSent == 0)
	{
		reject("nothing sent");
	}
	else if (s->nAnswered < s->nSent)
	{
		reject("only %d of %d replies received", s->nAnswered, s->nSent);
	}

	if (*duplicates)
	{
		reject("%d duplicate or mismatched replies", *duplicates);
	}
}

/*
 * Why an answered sample can't be used, or NULL.  Its request or reply
 * left outside a contact: '*fatal' is set, as the session can't be
 * trusted.  Its round trip is far from what the plan's ranges give:
 * the exchange was held up, and only it is left out.
 */

static const char *sampleFault(const Session *s, const Sample *sample,
		char *buf, size_t size, int *fatal)
{
	double t1 = seconds(sample->t1);
	double t3 = seconds(sample->t3);
	double rtt = seconds((sample->t4 - sample->t1) -
			(sample->t3 - sample->t2));
	double out = bptimeOwlt(s->atStart, s->local, s->peer, t1);
	double back = bptimeOwlt(s->atStart, s->peer, s->local, t3);

	*fatal = 1;
	if (!bptimeCovered(s->atStart, s->local, s->peer, t1, t1))
	{
		return "request sent outside the contact to the peer";
	}

	if (!bptimeCovered(s->atStart, s->peer, s->local, t3, t3))
	{
		return "reply sent outside the contact back";
	}

	*fatal = 0;

	if (out >= 0.0 && back >= 0.0 &&
			fabs(rtt - (out + back)) > s->rttTolerance)
	{
		snprintf(buf, size,
				"round trip %.3f s against %.0f s in the "
				"plan (queued or rerouted?)",
				rtt, out + back);
		return buf;
	}

	return NULL;
}

/* Prints 's' as a JSON string, quotes included. */

static void printJsonString(const char *s)
{
	putchar('"');
	for (; *s; s++)
	{
		if (*s == '"' || *s == '\\')
		{
			printf("\\%c", *s);
		}
		else if ((unsigned char) *s < 0x20)
		{
			printf("\\u%04x", (unsigned) (unsigned char) *s);
		}
		else
		{
			putchar(*s);
		}
	}

	putchar('"');
}

static void printSession(const Session *s, int strays, int planChanges)
{
	static const char *faults[MAX_SAMPLES];
	static char	   faultText[MAX_SAMPLES][REASON_LEN];
	const Sample	  *sample;
	int		   first = 1;
	int		   offPlan = 0;
	int		   fatal = 0;
	int		   i;

	for (i = 0; i < s->nSent; i++)
	{
		faults[i] = NULL;
		if (s->samples[i].answered)
		{
			faults[i] = sampleFault(s, &s->samples[i], faultText[i],
					REASON_LEN, &fatal);
		}

		if (faults[i] && fatal)
		{
			reject("sample %d: %s", i, faults[i]);
		}
		else if (faults[i])
		{
			offPlan++;
		}
	}

	/*
	 * A few exchanges held up are left out; when most are off the
	 * plan, the path is not the plan's.
	 */

	if (offPlan > 0 && 2 * offPlan > s->nAnswered)
	{
		reject("%d of %d round trips off the plan by more than %.0f s "
		       "(queued or rerouted?)",
				offPlan, s->nAnswered, s->rttTolerance);
	}

	printf("{\"proto\":\"%s\",\"session\":%" PRIu64 ",\"peer_eid\":",
			BPTIME_PROTO, s->session);
	printJsonString(s->peerEid);
	printf(",\"local_node\":%" PRIu64 ",\"peer_node\":%" PRIu64
	       ",\"delta_from_utc\":%d,\"plan_owlt\":",
			s->local, s->peer, getIonVdb()->deltaFromUTC);
	if (s->planOwlt < 0.0)
	{
		printf("null");
	}
	else
	{
		printf("%.0f", s->planOwlt);
	}

	printf(",\"windows\":%d,\"first_rtt\":%.6f,\"min_interval\":%.3f,"
	       "\"min_span\":%.0f,"
	       "\"sent\":%d,\"received\":%d,\"stopped_because\":\"%s\","
	       "\"stray_replies\":%d,\"plan_changes\":%d,\"beacon\":",
			s->windows, s->rtt, s->minInterval, s->minSpan,
			s->nSent, s->nAnswered,
			s->stopReason[0] ? s->stopReason : "burst complete",
			strays, planChanges);
	if (s->beaconSeen)
	{
		printf("{\"node\":%" PRIu64 ",\"seq\":%" PRIu32 ",\"t3\":%" PRId64
		       ",\"t4\":%" PRId64 ",\"owlt\":%" PRId64 "}",
				s->peer, s->beacon.seq, s->beacon.t3,
				s->beaconT4, s->beacon.owlt);
	}
	else
	{
		printf("null");
	}

	printf(",\"samples\":[");
	for (i = 0; i < s->nSent; i++)
	{
		sample = &s->samples[i];
		if (!sample->answered)
		{
			continue;
		}

		printf("%s{\"seq\":%d,\"t1\":%" PRId64 ",\"t2\":%" PRId64
		       ",\"t3\":%" PRId64 ",\"t4\":%" PRId64
		       ",\"rtt\":%.9f,\"win\":%d,\"req_bytes\":%.0f,"
		       "\"rsp_bytes\":%.0f,\"rate_up\":%.0f,"
		       "\"rate_down\":%.0f,\"ok\":%s",
				first ? "" : ",", i, sample->t1, sample->t2,
				sample->t3, sample->t4,
				seconds((sample->t4 - sample->t1) -
						(sample->t3 - sample->t2)),
				sample->window, linkBytes(sample->reqLen),
				linkBytes(sample->rspLen),
				bptimeRate(s->atStart, s->local, s->peer,
						seconds(sample->t1)),
				bptimeRate(s->atStart, s->peer, s->local,
						seconds(sample->t3)),
				faults[i] ? "false" : "true");
		if (faults[i])
		{
			printf(",\"fault\":");
			printJsonString(faults[i]);
		}

		putchar('}');
		first = 0;
	}

	printf("],\"ok\":%s,\"reasons\":[", nReasons ? "false" : "true");
	for (i = 0; i < nReasons; i++)
	{
		printf("%s\"%s\"", i ? "," : "", reasons[i]);
	}

	printf("]}\n");
	fflush(stdout);
}

/*
 * The least time between requests: twice what the longer of a request
 * and a reply takes to send at the plan's rates when the session
 * starts, at 'now', so that a slow link holds none behind the one
 * before.  0 if the plan gives no rates.
 */

static double sendSpacing(const Session *s, double now)
{
	BptimeMsg msg;
	char	  text[BPTIME_MSG_MAX];
	double	  rate;
	double	  longest = 0.0;
	int	  len;

	memset(&msg, 0, sizeof(msg));
	msg.type = BptimeRequest;
	msg.session = s->session;
	msg.seq = MAX_SAMPLES - 1;
	msg.t1 = utcNs();
	len = bptimeFormatMsg(&msg, text, sizeof(text));
	rate = bptimeRate(s->atStart, s->local, s->peer, now);
	if (len > 0 && rate > 0.0)
	{
		longest = linkBytes(len) / rate;
	}

	msg.type = BptimeReply;
	msg.t2 = msg.t1;
	msg.t3 = msg.t1;
	len = bptimeFormatMsg(&msg, text, sizeof(text));
	rate = bptimeRate(s->atStart, s->peer, s->local,
			now + owlEstimate(s, -1.0));
	if (len > 0 && rate > 0.0 && linkBytes(len) / rate > longest)
	{
		longest = linkBytes(len) / rate;
	}

	return 2.0 * longest;
}

/* A non-negative number for option 'name'. */

static int numberArg(const char *name, const char *value, double *result)
{
	char  *end;
	double v;

	if (value == NULL)
	{
		fprintf(stderr, "bptime: %s needs a value.\n", name);
		return -1;
	}

	v = strtod(value, &end);
	if (end == value || *end != '\0' || !(v >= 0.0) || !isfinite(v))
	{
		fprintf(stderr, "bptime: bad value for %s: %s\n", name, value);
		return -1;
	}

	*result = v;
	return 0;
}

/* A whole number from 1 to MAX_SAMPLES for option 'name'. */

static int countArg(const char *name, const char *value, int *result)
{
	double v;

	if (numberArg(name, value, &v) < 0)
	{
		return -1;
	}

	if (v < 1.0 || v > MAX_SAMPLES || v != floor(v))
	{
		fprintf(stderr,
				"bptime: %s must be a whole number from 1 to "
				"%d.\n",
				name, MAX_SAMPLES);
		return -1;
	}

	*result = (int) v;
	return 0;
}

/* Tuning knobs, for tests: the defaults need no configuration. */

static int parseOptions(Session *s, int argc, char **argv)
{
	const char *o;
	const char *v;
	int	    i;
	int	    rc;

	for (i = 0; i < argc; i++)
	{
		o = argv[i];
		v = i + 1 < argc ? argv[i + 1] : NULL;
		if (strcmp(o, "--allow-predicted") == 0)
		{
			s->use.allowPredicted = 1;
			continue;
		}

		if (strcmp(o, "--min-interval") == 0)
		{
			rc = numberArg(o, v, &s->minInterval);
		}
		else if (strcmp(o, "--margin") == 0)
		{
			rc = numberArg(o, v, &s->margin);
		}
		else if (strcmp(o, "--max-wait") == 0)
		{
			rc = numberArg(o, v, &s->maxWait);
		}
		else if (strcmp(o, "--rtt-tol") == 0)
		{
			rc = numberArg(o, v, &s->rttTolerance);
		}
		else if (strcmp(o, "--max-gap") == 0)
		{
			rc = numberArg(o, v, &s->maxGap);
		}
		else if (strcmp(o, "--max-duration") == 0)
		{
			rc = numberArg(o, v, &s->maxDuration);
		}
		else if (strcmp(o, "--min-span") == 0)
		{
			rc = numberArg(o, v, &s->minSpan);
		}
		else if (strcmp(o, "--start-guard") == 0)
		{
			rc = numberArg(o, v, &s->startGuard);
		}
		else if (strcmp(o, "--min-confidence") == 0)
		{
			rc = numberArg(o, v, &s->use.minConfidence);
		}
		else if (strcmp(o, "--min-samples") == 0)
		{
			rc = countArg(o, v, &s->minSamples);
		}
		else if (strcmp(o, "--min-arcs") == 0)
		{
			rc = countArg(o, v, &s->minWindows);
		}
		else
		{
			fprintf(stderr, "bptime: unknown option %s\n", o);
			return -1;
		}

		if (rc < 0)
		{
			return -1;
		}

		i++;
	}

	return 0;
}

static int probe(int argc, char **argv)
{
	Session *s = &theSession;
	char	*ownEid = argv[0];
	double	 outEnd;
	double	 spacing;
	double	 now;
	int	 strays = 0;
	int	 duplicates = 0;
	int	 planChanges = 0;

	memset(s, 0, sizeof(*s));
	s->peerEid = argv[1];
	s->use.minConfidence = 1.0;
	s->use.allowPredicted = 0;
	s->minInterval = 0.25;
	s->margin = 1.0;
	s->maxWait = -1.0;
	s->maxGap = 7200.0;
	s->maxDuration = 43200.0;
	s->startGuard = 2.0;
	s->rttTolerance = 3.0;
	s->minWindows = 3;
	s->minSamples = 16;
	s->rtt = -1.0;
	s->back = -1.0;
	if (parseOptions(s, argc - 2, argv + 2) < 0)
	{
		return EXIT_ERROR;
	}

	s->peer = ipnNode(s->peerEid);
	if (bp_attach() < 0)
	{
		fprintf(stderr, "bptime: can't attach to BP.\n");
		return EXIT_ERROR;
	}

	if (bp_open(ownEid, &sap) < 0)
	{
		fprintf(stderr, "bptime: can't open own endpoint %s.\n", ownEid);
		bp_detach();
		return EXIT_ERROR;
	}

	isignal(SIGINT, handleQuit);
	isignal(SIGTERM, handleQuit);
	pthread_mutex_init(&s->lock, NULL);
	s->local = getOwnFqnn();
	bptimeClearPlan(&planAtStart, &s->use);
	if (s->peer != 0 && s->peer != s->local &&
			takeSnapshot(&planAtStart, &s->use, s->local, s->peer) < 0)
	{
		bp_close(sap);
		bp_detach();
		return EXIT_ERROR;
	}

	s->atStart = &planAtStart;
	now = s->tStart = nowSeconds();
	s->planOwlt = bptimeOwlt(&planAtStart, s->local, s->peer, now);
	outEnd = bptimeCoverageEnd(&planAtStart, s->local, s->peer, now);
	if (s->maxWait < 0.0)
	{
		s->maxWait = s->planOwlt >= 0.0 ? 2.0 * s->planOwlt + 60.0 :
						  3600.0;
	}

	s->lifetime = (int) (s->planOwlt >= 0.0 ? 6.0 * s->planOwlt : 0.0) + 3600;
	s->session = ((uint64_t) utcNs() ^ (uint64_t) getpid()) &
			0xffffffffffffULL;
	spacing = sendSpacing(s, now);
	if (spacing > s->minInterval)
	{
		s->minInterval = spacing;
	}

	if (s->peer == 0)
	{
		reject("peer EID must be ipn:<node>.<service>");
	}
	else if (s->peer == s->local)
	{
		reject("peer is the local node");
	}
	else if (outEnd <= now + s->margin)
	{
		reject("no scheduled contact %" PRIu64 "->%" PRIu64
		       " now (direct neighbors only)",
				s->local, s->peer);
	}

	if (nReasons == 0)
	{
		runSession(s, &strays, &duplicates);
		if (takeSnapshot(&planNow, &s->use, s->local, s->peer) < 0)
		{
			reject("can't read the contact plan at the end");
		}
		else
		{
			planChanges = bptimePlanChanges(&planAtStart, &planNow,
					s->local, s->peer, s->tStart,
					nowSeconds());
		}

		if (planChanges)
		{
			reject("contact plan between %" PRIu64 " and %" PRIu64
			       " changed during the session",
					s->local, s->peer);
		}
	}

	printSession(s, strays, planChanges);
	bp_close(sap);
	sap = NULL;
	pthread_mutex_destroy(&s->lock);
	bp_detach();
	return nReasons ? EXIT_REJECTED : EXIT_ACCEPTED;
}

/*
 * The beacon in 'dlv', parsed into 'msg', with its source in 'source';
 * 0, or -1 if it holds none.  Doesn't release 'dlv'.
 */

static int beaconIn(BpDelivery *dlv, BptimeMsg *msg, char *source, size_t size)
{
	char text[BPTIME_MSG_MAX];
	int  len;

	len = dlv->result == BpPayloadPresent ?
			readPayload(dlv, text, sizeof(text)) :
			-1;
	if (len < 0 || bptimeParseMsg(text, (size_t) len, msg) < 0 ||
			msg->type != BptimeBeacon ||
			dlv->bundleSourceEid == NULL ||
			strlen(dlv->bundleSourceEid) >= size)
	{
		return -1;
	}

	istrcpy(source, dlv->bundleSourceEid, size);
	return 0;
}

static void printBeacon(const BptimeMsg *msg, const char *source, int64_t t4)
{
	printf("{\"local\":%" PRIu64 ",\"delta_from_utc\":%d,\"source\":",
			getOwnFqnn(), getIonVdb()->deltaFromUTC);
	printJsonString(source);
	printf(",\"node\":%" PRIu64 ",\"seq\":%" PRIu32 ",\"t3\":%" PRId64
	       ",\"t4\":%" PRId64 ",\"owlt\":%" PRId64 "}\n",
			ipnNode(source), msg->seq, msg->t3, t4, msg->owlt);
}

static int awaitBeacons(char *ownEid, const char *forText)
{
	BpDelivery dlv;
	BptimeMsg  msg;
	char	   source[EID_LEN];
	double	   span = -1.0;
	double	   end = 0.0;
	double	   left;
	int64_t	   t4;
	int	   timeout = BP_POLL;
	int	   rc = 0;

	if (forText && numberArg("<seconds>", forText, &span) < 0)
	{
		return EXIT_ERROR;
	}

	/* bptimed stops it at any time, even while it starts. */

	isignal(SIGINT, handleQuit);
	isignal(SIGTERM, handleQuit);
	if (bp_attach() < 0)
	{
		fprintf(stderr, "bptime: can't attach to BP.\n");
		return EXIT_ERROR;
	}

	if (bp_open(ownEid, &sap) < 0)
	{
		fprintf(stderr, "bptime: can't open own endpoint %s.\n", ownEid);
		bp_detach();
		return EXIT_ERROR;
	}

	/*
	 * First the bundles that wait already: when they came, no one can
	 * tell, so they are dropped.  Then each beacon as it comes.
	 */

	while (!interrupted)
	{
		if (bp_receive(sap, &dlv, timeout) < 0)
		{
			fprintf(stderr, "bptime: bundle reception failed.\n");
			rc = EXIT_ERROR;
			break;
		}

		t4 = utcNs();
		if (dlv.result == BpEndpointStopped)
		{
			bp_release_delivery(&dlv, 1);
			break;
		}

		if (timeout == BP_POLL && dlv.result == BpPayloadPresent)
		{
			bp_release_delivery(&dlv, 1);
			continue;
		}

		if (timeout != BP_POLL &&
				beaconIn(&dlv, &msg, source, sizeof(source)) == 0)
		{
			printBeacon(&msg, source, t4);
			if (fflush(stdout) != 0)
			{
				rc = EXIT_ERROR;
			}
		}

		bp_release_delivery(&dlv, 1);
		if (rc != 0)
		{
			break;
		}

		if (timeout == BP_POLL)
		{
			end = nowSeconds() + span;
		}

		timeout = BP_BLOCKING;
		if (span >= 0.0)
		{
			left = end - nowSeconds();
			if (left <= 0.0)
			{
				break;
			}

			timeout = (int) ceil(left);
		}
	}

	bp_close(sap);
	sap = NULL;
	bp_detach();
	return rc;
}

static int utcDelta(const char *change)
{
	IonVdb *vdb;
	char   *end = NULL;
	long	by = 0;
	long	now;
	int	was;

	if (change)
	{
		errno = 0;
		by = strtol(change, &end, 10);
		if (end == change || *end != '\0' || errno != 0 ||
				by < -(long) INT_MAX / 2 || by > INT_MAX / 2)
		{
			fprintf(stderr, "bptime: bad utcdelta change: %s\n",
					change);
			return EXIT_ERROR;
		}
	}

	if (ionAttach() < 0 || (vdb = getIonVdb()) == NULL)
	{
		fprintf(stderr, "bptime: can't attach to ION.\n");
		return EXIT_ERROR;
	}

	was = vdb->deltaFromUTC;
	now = (long) was + by;
	if (now < -(long) INT_MAX || now > INT_MAX ||
			(by != 0 && setDeltaFromUTC((int) now) < 0))
	{
		fprintf(stderr, "bptime: can't set utcdelta to %ld.\n", now);
		ionDetach();
		return EXIT_ERROR;
	}

	ionDetach();
	printf("{\"was\":%d,\"utcdelta\":%ld}\n", was, now);
	return fflush(stdout) == 0 ? 0 : EXIT_ERROR;
}

int main(int argc, char **argv)
{
	if (argc >= 3 && strcmp(argv[1], "serve") == 0)
	{
		return serve(argc - 2, argv + 2);
	}

	if (argc == 2 && strcmp(argv[1], "neighbors") == 0)
	{
		return listNeighbors();
	}

	if (argc >= 4 && strcmp(argv[1], "probe") == 0)
	{
		return probe(argc - 2, argv + 2);
	}

	if ((argc == 3 || argc == 4) && strcmp(argv[1], "listen") == 0)
	{
		return awaitBeacons(argv[2], argc == 4 ? argv[3] : NULL);
	}

	if ((argc == 2 || argc == 3) && strcmp(argv[1], "utcdelta") == 0)
	{
		return utcDelta(argc == 3 ? argv[2] : NULL);
	}

	fprintf(stderr,
			"usage: bptime serve <own EID> [--beacon <EID>]...\n"
			"       bptime neighbors\n"
			"       bptime probe <own EID> <peer EID> [options]\n"
			"       bptime listen <own EID> [<seconds>]\n"
			"       bptime utcdelta [<change>]\n"
			"see bptime(1) for the options\n");
	return EXIT_ERROR;
}

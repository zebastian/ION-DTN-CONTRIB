// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bpsh_wait.c: the line shown while bpsh waits (see bpsh_wait.h). */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include "ion.h"

/*
 * Whether this ION names nodes by fully qualified node number (4.1.4
 * on): decided before ioncompat.h, which supplies FQN_MAX_LENGTH
 * itself for the older releases.
 */
#ifdef FQN_MAX_LENGTH
#define CX_FROM(x) ((x)->fromFqnn)
#define CX_TO(x)   ((x)->toFqnn)
#else
#define CX_FROM(x) ((x)->fromNode)
#define CX_TO(x)   ((x)->toNode)
#endif

#include <bp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include "bpsh_eta.h"
#include "bpsh_proto.h"
#include "bpsh_route.h"
#include "bpsh_wait.h"
#include "ioncompat.h"
#include "psm.h"
#include "sdrxn.h"
#include "smrbt.h"

/*
 * The most contacts and ranges, not yet over, that an estimate takes
 * in.  A plan with more gets no estimate rather than one from part of
 * it.
 */
#define MAX_CONTACTS	1024
#define MAX_RANGES	1024

/* Columns assumed when the terminal doesn't say. */
#define DEFAULT_COLUMNS 80

/*
 * With an estimate of at least this many seconds the line is shown at
 * once; otherwise only if the reply isn't there by the first tick, so
 * that it doesn't flash up on every command over a fast link.
 */
#define SHOW_AT_ONCE	2.0

static RouteContact contacts[MAX_CONTACTS];
static int	    nContacts;
static RouteRange   ranges[MAX_RANGES];
static int	    nRanges;

static BpshEta	       eta;
static int	       waiting;
static int	       shown;
static double	       sentAt;	      /* Wall clock, UNIX seconds. */
static struct timespec sentMono;

static struct termios	     echoing; /* To restore. */
static volatile sig_atomic_t echoOff;

static double wallClock(void)
{
	struct timeval tv;

	gettimeofday(&tv, NULL);
	return (double) tv.tv_sec + (double) tv.tv_usec / 1e6;
}

static double sinceSent(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (double) (now.tv_sec - sentMono.tv_sec) +
			(double) (now.tv_nsec - sentMono.tv_nsec) / 1e9;
}

/*
 * Copies what is left of the contact plan at 'now' out of ION's
 * working memory, so that the estimate is made without holding ION's
 * lock.  Registration, hypothetical and suppressed contacts carry
 * nothing and are left out, as contact graph routing leaves them out.
 * Returns 0, or -1 if the plan can't be read or is too large.
 */
static int snapshotPlan(IonVdb *vdb, double now)
{
	PsmPartition wm = getIonwm();
	PsmAddress   elt;
	int	     full = 0;

	nContacts = 0;
	nRanges = 0;
	if (sdr_begin_xn(bp_get_sdr()) < 0)
	{
		return -1;
	}

	for (elt = sm_rbt_first(wm, vdb->contactIndex); elt && !full;
			elt = sm_rbt_next(wm, elt))
	{
		IonCXref     *cx = (IonCXref *) psp(wm, sm_rbt_data(wm, elt));
		RouteContact *c;

		if ((cx->type != CtScheduled && cx->type != CtPredicted &&
				    cx->type != CtDiscovered) ||
				(double) cx->toTime <= now)
		{
			continue;
		}

		if (nContacts == MAX_CONTACTS)
		{
			full = 1;
			break;
		}

		c = &contacts[nContacts++];
		c->from = CX_FROM(cx);
		c->to = CX_TO(cx);
		c->fromTime = (double) cx->fromTime;
		c->toTime = (double) cx->toTime;
		c->rate = (double) cx->xmitRate;
		c->confidence = cx->confidence;
	}

	for (elt = sm_rbt_first(wm, vdb->rangeIndex); elt && !full;
			elt = sm_rbt_next(wm, elt))
	{
		IonRXref   *rx = (IonRXref *) psp(wm, sm_rbt_data(wm, elt));
		RouteRange *r;

		if ((double) rx->toTime <= now)
		{
			continue;
		}

		if (nRanges == MAX_RANGES)
		{
			full = 1;
			break;
		}

		r = &ranges[nRanges++];
		r->from = CX_FROM(rx);
		r->to = CX_TO(rx);
		r->fromTime = (double) rx->fromTime;
		r->toTime = (double) rx->toTime;
		r->owlt = (double) rx->owlt;
	}

	sdr_exit_xn(bp_get_sdr());
	return full ? -1 : 0;
}

static void estimate(const char *remoteEid, size_t cmdBytes)
{
	IonVdb	*vdb = getIonVdb();
	uint64_t remote;
	double	 now;

	bpshEtaUnknown(&eta, NULL);
	if (vdb == NULL || bpshEtaNode(remoteEid, &remote) < 0)
	{
		return;
	}

	/* The contact plan is kept in ION's time, as getCtime gives it. */
	now = sentAt - vdb->deltaFromUTC;
	if (snapshotPlan(vdb, now) < 0)
	{
		return;
	}

	bpshEtaPredict(&eta, contacts, nContacts, ranges, nRanges, getOwnFqnn(),
			remote, now, cmdBytes, BPSH_LIFETIME);
}

void bpshWaitBegin(const char *remoteEid, size_t cmdBytes)
{
	struct termios quiet;

	sentAt = wallClock();
	clock_gettime(CLOCK_MONOTONIC, &sentMono);
	estimate(remoteEid, cmdBytes);
	waiting = 1;
	shown = 0;
	if (tcgetattr(STDIN_FILENO, &echoing) == 0)
	{
		quiet = echoing;
		quiet.c_lflag &= ~(tcflag_t) ECHO;
		echoOff = 1;
		tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
	}

	if (eta.known && eta.wait >= SHOW_AT_ONCE)
	{
		bpshWaitTick();
	}
}

int bpshWaiting(void)
{
	return waiting;
}

void bpshWaitTick(void)
{
	struct winsize size;
	char	       line[BPSH_ETA_LINE];
	int	       columns = DEFAULT_COLUMNS;

	if (ioctl(STDERR_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0)
	{
		columns = size.ws_col;
	}

	bpshEtaFormat(&eta, sentAt, sinceSent(), columns, line);
	fprintf(stderr, "\r%s\033[K", line);
	fflush(stderr);
	shown = 1;
}

void bpshWaitEnd(void)
{
	if (!waiting)
	{
		return;
	}

	waiting = 0;
	if (shown)
	{
		fprintf(stderr, "\r\033[K");
		fflush(stderr);
	}

	bpshWaitRestoreEcho();
}

void bpshWaitRestoreEcho(void)
{
	if (echoOff)
	{
		tcsetattr(STDIN_FILENO, TCSANOW, &echoing);
		echoOff = 0;
	}
}

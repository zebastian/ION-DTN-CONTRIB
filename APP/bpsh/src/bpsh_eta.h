// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bpsh_eta.h: when the reply to a command can be back at the
 * earliest, and the line that says so while bpsh waits.
 *
 * The estimate is the predicted route of the command there plus that
 * of a small reply back, the second starting when the first ends (see
 * bpsh_route.h).  How long the command itself runs is not known, so
 * it is a lower bound.
 *
 * Needs nothing of ION nor of a terminal, so that it can be tested
 * without either.
 */

#ifndef BPSH_ETA_H
#define BPSH_ETA_H

#include <stddef.h>
#include <stdint.h>
#include "bpsh_route.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Ample for every line bpshEtaFormat writes. */
#define BPSH_ETA_LINE 256

typedef struct
{
	int	    known;  /* Whether there is an estimate. */
	double	    wait;   /* Seconds from sending to the reply. */
	int	    nOpens; /* Contacts to wait for, out and back. */
	double	    opens[2 * ROUTE_MAX_HOPS]; /* When they open, as 'wait'. */
	const char *why; /* Without an estimate: why, or NULL. */
} BpshEta;

/*
 * The node number of an ipn EID, "ipn:<node>.<service>" or
 * "ipn:<allocator>.<node>.<service>".  Returns 0, or -1 if eid is
 * neither.
 */
extern int bpshEtaNode(const char *eid, uint64_t *node);

/* No estimate, for the reason 'why' (or NULL). */
extern void bpshEtaUnknown(BpshEta *eta, const char *why);

/*
 * Estimates when the reply to a command of 'cmdBytes' that node 'own'
 * sends to node 'remote' at 'now' can be back.  A bundle that would
 * take longer than 'lifetime' seconds one way expires on the way, so
 * that counts as no route.
 */
extern void bpshEtaPredict(BpshEta *eta, const RouteContact *contacts,
		int nContacts, const RouteRange *ranges, int nRanges,
		uint64_t own, uint64_t remote, double now, size_t cmdBytes,
		double lifetime);

/*
 * Writes the line to show 'elapsed' seconds after a command was sent
 * at 'sentAt' (UNIX seconds) to 'line', of BPSH_ETA_LINE bytes.  It
 * takes fewer than 'columns' columns: as the terminal gets narrower,
 * first the note goes, then the progress bar, then all but the time
 * left.  Times of day are local time.
 */
extern void bpshEtaFormat(const BpshEta *eta, double sentAt, double elapsed,
		int columns, char *line);

#ifdef __cplusplus
}
#endif

#endif /* BPSH_ETA_H */

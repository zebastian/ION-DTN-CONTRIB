// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bpsh_route.h: the route a bundle can be expected to take, from a
 * snapshot of the node's contact plan.
 *
 * The prediction is the earliest-arrival path through the contact
 * graph, which is what contact graph routing's best route is when
 * nothing else - volume already booked, excluded neighbors, the
 * bundle's own history - has a say.  It is the anticipated route, not
 * a promise.
 *
 * Needs nothing of ION, so that it can be tested without a node;
 * bpsh_wait.c fills the arrays from ION's contact and range indexes.
 * Times are UNIX seconds, as doubles.
 */

#ifndef BPSH_ROUTE_H
#define BPSH_ROUTE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ROUTE_MAX_HOPS (64)

typedef struct
{
	uint64_t from;
	uint64_t to;
	double	 fromTime;
	double	 toTime;
	double	 rate;	     /* Bytes per second. */
	double	 confidence; /* 0 .. 1. */
} RouteContact;

typedef struct
{
	uint64_t from;
	uint64_t to;
	double	 fromTime;
	double	 toTime;
	double	 owlt; /* Seconds. */
} RouteRange;

typedef struct
{
	uint64_t node;	     /* Reached by this hop. */
	double	 departure;  /* Transmission done. */
	double	 arrival;    /* At 'node'. */
	double	 owlt;
	double	 confidence; /* Of this hop's contact. */
	double	 rate;
	double	 contactStart;
	double	 contactEnd;
} RouteHop;

/*
 * Finds the earliest-arrival path from 'source' to 'destination' for
 * a bundle of 'bundleBytes' handed over at 'startTime', and writes
 * its hops, in order, to 'hops' (hops[0] is the first neighbor).  A
 * contact is usable only while a range gives its one-way light time;
 * a range asserted for one direction serves the other too, as ION
 * imputes it.  A bundle to its own node takes the node's loopback
 * contact.  Returns the number of hops, 0 if there is no path, -1 if
 * out of memory.
 */
extern int routePredict(const RouteContact *contacts, int nContacts,
		const RouteRange *ranges, int nRanges, uint64_t source,
		uint64_t destination, double startTime, size_t bundleBytes,
		RouteHop *hops, int maxHops);

#ifdef __cplusplus
}
#endif

#endif /* BPSH_ROUTE_H */

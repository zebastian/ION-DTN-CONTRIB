// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bpsh_route.c: earliest-arrival path through a contact plan (see
 * bpsh_route.h).
 *
 * Dijkstra's algorithm over nodes, with a node's cost the earliest
 * time a bundle can be there: from a node reached at time t, a
 * contact to a neighbor can carry the bundle if it has not ended by
 * t; transmission starts at the later of t and the contact's start,
 * takes the bundle's size over the contact's rate, must be done
 * before the contact ends, and the bundle arrives one-way light time
 * later.  Contact plans are small (tens to a few thousand contacts),
 * so the plain O(nodes x contacts) form is used.
 */

#include "bpsh_route.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define NEVER (1e300)

typedef struct
{
	uint64_t id;
	double	 arrival;
	int	 via;	    /* Contact index, or -1. */
	double	 departure; /* Over 'via'. */
	double	 owlt;	    /* Over 'via'. */
	int	 done;
} Node;

/*
 * The one-way light time between two nodes at 'when', from a range in
 * either direction; -1 if no range covers that time.
 */
static double owltAt(const RouteRange *ranges, int nRanges, uint64_t a,
		uint64_t b, double when)
{
	int    i;
	double reverse = -1.0;

	for (i = 0; i < nRanges; i++)
	{
		const RouteRange *r = &ranges[i];

		if (when < r->fromTime || when >= r->toTime)
		{
			continue;
		}

		if (r->from == a && r->to == b)
		{
			return r->owlt;
		}

		if (r->from == b && r->to == a && reverse < 0.0)
		{
			reverse = r->owlt;
		}
	}

	return reverse;
}

/*
 * When a bundle handed to contact 'c' at 'when' has been sent, and
 * the light time it then takes; returns -1 if it can't be.
 */
static int traverse(const RouteContact *c, const RouteRange *ranges, int nRanges,
		double when, size_t bundleBytes, double *departure, double *owlt)
{
	double start;

	if (c->toTime <= when || c->rate <= 0.0)
	{
		return -1;
	}

	start = when > c->fromTime ? when : c->fromTime;
	*departure = start + (double) bundleBytes / c->rate;
	if (*departure > c->toTime)
	{
		return -1;
	}

	*owlt = owltAt(ranges, nRanges, c->from, c->to, start);
	if (*owlt < 0.0)
	{
		return -1;
	}

	return 0;
}

static int findNode(const Node *nodes, int nNodes, uint64_t id)
{
	int i;

	for (i = 0; i < nNodes; i++)
	{
		if (nodes[i].id == id)
		{
			return i;
		}
	}

	return -1;
}

static void setHop(RouteHop *hop, const RouteContact *c, uint64_t node,
		double departure, double owlt)
{
	hop->node = node;
	hop->departure = departure;
	hop->owlt = owlt;
	hop->arrival = departure + owlt;
	hop->confidence = c->confidence;
	hop->rate = c->rate;
	hop->contactStart = c->fromTime;
	hop->contactEnd = c->toTime;
}

/*
 * A bundle for the node itself goes over the loopback contact: the
 * earliest one that can carry it.
 */
static int predictLoopback(const RouteContact *contacts, int nContacts,
		const RouteRange *ranges, int nRanges, uint64_t node,
		double startTime, size_t bundleBytes, RouteHop *hops)
{
	int    i;
	int    best = -1;
	double bestDeparture = NEVER;
	double bestOwlt = 0.0;

	for (i = 0; i < nContacts; i++)
	{
		double departure;
		double owlt;

		if (contacts[i].from != node || contacts[i].to != node)
		{
			continue;
		}

		if (traverse(&contacts[i], ranges, nRanges, startTime,
				    bundleBytes, &departure, &owlt) == 0 &&
				departure + owlt < bestDeparture + bestOwlt)
		{
			best = i;
			bestDeparture = departure;
			bestOwlt = owlt;
		}
	}

	if (best < 0)
	{
		return 0;
	}

	setHop(&hops[0], &contacts[best], node, bestDeparture, bestOwlt);
	return 1;
}

int routePredict(const RouteContact *contacts, int nContacts,
		const RouteRange *ranges, int nRanges, uint64_t source,
		uint64_t destination, double startTime, size_t bundleBytes,
		RouteHop *hops, int maxHops)
{
	Node *nodes;
	int   nNodes = 0;
	int   i;
	int   u;
	int   count;
	int   at;

	if (maxHops < 1)
	{
		return 0;
	}

	if (source == destination)
	{
		return predictLoopback(contacts, nContacts, ranges, nRanges,
				source, startTime, bundleBytes, hops);
	}

	nodes = calloc((size_t) nContacts * 2 + 2, sizeof(Node));
	if (nodes == NULL)
	{
		return -1;
	}

	nodes[nNodes].id = source;
	nodes[nNodes].arrival = startTime;
	nodes[nNodes].via = -1;
	nNodes++;
	for (i = 0; i < nContacts; i++)
	{
		uint64_t ends[2];
		int	 e;

		ends[0] = contacts[i].from;
		ends[1] = contacts[i].to;
		for (e = 0; e < 2; e++)
		{
			if (findNode(nodes, nNodes, ends[e]) < 0)
			{
				nodes[nNodes].id = ends[e];
				nodes[nNodes].arrival = NEVER;
				nodes[nNodes].via = -1;
				nNodes++;
			}
		}
	}

	for (;;)
	{
		u = -1;
		for (i = 0; i < nNodes; i++)
		{
			if (!nodes[i].done && nodes[i].arrival < NEVER &&
					(u < 0 || nodes[i].arrival < nodes[u].arrival))
			{
				u = i;
			}
		}

		if (u < 0 || nodes[u].id == destination)
		{
			break;
		}

		nodes[u].done = 1;
		for (i = 0; i < nContacts; i++)
		{
			const RouteContact *c = &contacts[i];
			double		    departure;
			double		    owlt;
			int		    v;

			if (c->from != nodes[u].id || c->to == c->from)
			{
				continue;
			}

			if (traverse(c, ranges, nRanges, nodes[u].arrival,
					    bundleBytes, &departure, &owlt) < 0)
			{
				continue;
			}

			v = findNode(nodes, nNodes, c->to);
			if (!nodes[v].done && departure + owlt < nodes[v].arrival)
			{
				nodes[v].arrival = departure + owlt;
				nodes[v].via = i;
				nodes[v].departure = departure;
				nodes[v].owlt = owlt;
			}
		}
	}

	at = findNode(nodes, nNodes, destination);
	if (at < 0 || nodes[at].arrival >= NEVER)
	{
		free(nodes);
		return 0;
	}

	/*
	 * Count the hops back to the source, then write them out in
	 * forward order.
	 */

	count = 0;
	for (i = at; nodes[i].via >= 0;
			i = findNode(nodes, nNodes, contacts[nodes[i].via].from))
	{
		count++;
	}

	if (count > maxHops)
	{
		free(nodes);
		return 0;
	}

	u = count;
	for (i = at; nodes[i].via >= 0;
			i = findNode(nodes, nNodes, contacts[nodes[i].via].from))
	{
		u--;
		setHop(&hops[u], &contacts[nodes[i].via], nodes[i].id,
				nodes[i].departure, nodes[i].owlt);
	}

	free(nodes);
	return count;
}

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bpsh_route_test.c: unit tests of the route predictor (make check). */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include "bpsh_route.h"

static int failures;

#define CHECK(cond)                                                      \
	do                                                               \
	{                                                                \
		if (!(cond))                                             \
		{                                                        \
			failures++;                                      \
			fprintf(stderr, "%s:%d: FAILED: %s\n", __FILE__, \
					__LINE__, #cond);                \
		}                                                        \
	} while (0)

#define NEAR(a, b) (fabs((a) - (b)) < 1e-6)

#define T0	   (1000.0)
#define FAST	   (1e9) /* Transmission time ~ 0. */

static RouteContact contact(uint64_t from, uint64_t to, double start,
		double end, double rate)
{
	RouteContact c;

	c.from = from;
	c.to = to;
	c.fromTime = start;
	c.toTime = end;
	c.rate = rate;
	c.confidence = 1.0;
	return c;
}

static RouteRange range(uint64_t from, uint64_t to, double owlt)
{
	RouteRange r;

	r.from = from;
	r.to = to;
	r.fromTime = 0.0;
	r.toTime = 1e12;
	r.owlt = owlt;
	return r;
}

static void testChain(void)
{
	RouteContact c[] = { contact(1, 2, 0, 1e9, FAST),
		contact(2, 3, 0, 1e9, FAST), contact(3, 2, 0, 1e9, FAST) };
	RouteRange   r[] = { range(1, 2, 1), range(2, 3, 2) };
	RouteHop     h[ROUTE_MAX_HOPS];
	int	     n;

	n = routePredict(c, 3, r, 2, 1, 3, T0, 100, h, ROUTE_MAX_HOPS);
	CHECK(n == 2);
	CHECK(h[0].node == 2 && h[1].node == 3);
	CHECK(fabs(h[0].arrival - (T0 + 1)) < 1e-3);
	CHECK(fabs(h[1].arrival - (T0 + 3)) < 1e-3);
	CHECK(h[1].owlt == 2);

	/* Too few hops allowed: no path rather than half a one. */
	CHECK(routePredict(c, 3, r, 2, 1, 3, T0, 100, h, 1) == 0);
}

/* A later contact delays the hop; transmission time counts. */
static void testWaitingAndRate(void)
{
	RouteContact c[] = { contact(1, 2, 0, 1e9, 100),
		contact(2, 3, T0 + 50, T0 + 60, 1000) };
	RouteRange   r[] = { range(1, 2, 0), range(2, 3, 0) };
	RouteHop     h[ROUTE_MAX_HOPS];

	CHECK(routePredict(c, 2, r, 2, 1, 3, T0, 1000, h, 8) == 2);
	CHECK(NEAR(h[0].departure, T0 + 10)); /* 1000 B at 100 B/s. */
	CHECK(NEAR(h[1].departure, T0 + 51)); /* Waits for the start. */
	CHECK(NEAR(h[1].contactStart, T0 + 50));
	CHECK(NEAR(h[1].contactEnd, T0 + 60));

	/* A bundle too big for what is left of the contact. */
	CHECK(routePredict(c, 2, r, 2, 1, 3, T0, 20000, h, 8) == 0);
}

/* The earliest arrival wins, not the fewest hops. */
static void testFastestWins(void)
{
	RouteContact c[] = { contact(1, 3, T0 + 100, 1e9, FAST),
		contact(1, 4, 0, 1e9, FAST), contact(4, 5, 0, 1e9, FAST),
		contact(5, 3, 0, 1e9, FAST) };
	RouteRange   r[] = { range(1, 3, 1), range(1, 4, 1), range(4, 5, 1),
		  range(5, 3, 1) };
	RouteHop     h[ROUTE_MAX_HOPS];

	CHECK(routePredict(c, 4, r, 4, 1, 3, T0, 10, h, 8) == 3);
	CHECK(h[0].node == 4 && h[1].node == 5 && h[2].node == 3);
}

/*
 * No range, no contact; a reverse range serves as ION imputes it; an
 * ended contact is no use.
 */
static void testRanges(void)
{
	RouteContact c[] = { contact(1, 2, 0, 1e9, FAST) };
	RouteContact ended[] = { contact(1, 2, 0, T0 - 1, FAST) };
	RouteRange   reverse[] = { range(2, 1, 4) };
	RouteRange   other[] = { range(1, 9, 4) };
	RouteHop     h[ROUTE_MAX_HOPS];

	CHECK(routePredict(c, 1, other, 1, 1, 2, T0, 10, h, 8) == 0);
	CHECK(routePredict(c, 1, reverse, 1, 1, 2, T0, 10, h, 8) == 1);
	CHECK(h[0].owlt == 4);
	CHECK(routePredict(ended, 1, reverse, 1, 1, 2, T0, 10, h, 8) == 0);
	CHECK(routePredict(c, 1, reverse, 1, 1, 7, T0, 10, h, 8) == 0);
}

static void testLoopback(void)
{
	RouteContact c[] = { contact(1, 2, 0, 1e9, FAST),
		contact(1, 1, 0, 1e9, FAST) };
	RouteRange   r[] = { range(1, 1, 0), range(1, 2, 1) };
	RouteHop     h[ROUTE_MAX_HOPS];

	CHECK(routePredict(c, 2, r, 2, 1, 1, T0, 10, h, 8) == 1);
	CHECK(h[0].node == 1 && fabs(h[0].arrival - T0) < 1e-3);
	CHECK(routePredict(c, 1, r, 2, 1, 1, T0, 10, h, 8) == 0);
}

int main(void)
{
	testChain();
	testWaitingAndRate();
	testFastestWins();
	testRanges();
	testLoopback();
	if (failures)
	{
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}

	printf("bpsh_route_test: all checks passed\n");
	return 0;
}

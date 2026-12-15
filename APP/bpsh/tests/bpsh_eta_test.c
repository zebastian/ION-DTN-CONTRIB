// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bpsh_eta_test.c: unit tests of the reply estimate (make check). */

#define _POSIX_C_SOURCE 200809L /* setenv, tzset */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "bpsh_eta.h"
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

/* 2026-12-15 14:28:05 UTC. */
#define SENT	 1797344885.0
#define END	 2e9
#define FAST	 1e9 /* Transmission time ~ 0. */
#define LIFETIME 86400.0

static RouteContact contacts[8];
static int	    nContacts;
static RouteRange   ranges[8];
static int	    nRanges;

static void clearPlan(void)
{
	nContacts = 0;
	nRanges = 0;
}

static void contact(uint64_t from, uint64_t to, double start, double end)
{
	RouteContact *c = &contacts[nContacts++];

	c->from = from;
	c->to = to;
	c->fromTime = start;
	c->toTime = end;
	c->rate = FAST;
	c->confidence = 1.0;
}

static void range(uint64_t from, uint64_t to, double owlt)
{
	RouteRange *r = &ranges[nRanges++];

	r->from = from;
	r->to = to;
	r->fromTime = 0.0;
	r->toTime = END;
	r->owlt = owlt;
}

static void predict(BpshEta *eta, uint64_t remote)
{
	bpshEtaPredict(eta, contacts, nContacts, ranges, nRanges, 1, remote,
			SENT, 10, LIFETIME);
}

static int near(double a, double b)
{
	double d = a - b;

	return d < 1e-3 && d > -1e-3;
}

static void line(const BpshEta *eta, double elapsed, int columns,
		const char *expected)
{
	char got[BPSH_ETA_LINE];

	bpshEtaFormat(eta, SENT, elapsed, columns, got);
	if (strcmp(got, expected) != 0)
	{
		failures++;
		fprintf(stderr, "at %.1f s, %d columns: got \"%s\", not \"%s\"\n",
				elapsed, columns, got, expected);
	}
}

static void testNode(void)
{
	uint64_t node = 0;

	CHECK(bpshEtaNode("ipn:3.22", &node) == 0 && node == 3);
	CHECK(bpshEtaNode("ipn:977000.3.22", &node) == 0 &&
			node == (((uint64_t) 977000 << 32) | 3));
	CHECK(bpshEtaNode("dtn://node3/bpsh", &node) < 0);
	CHECK(bpshEtaNode("ipn:3", &node) < 0);
	CHECK(bpshEtaNode("ipn:3.", &node) < 0);
	CHECK(bpshEtaNode("ipn:.22", &node) < 0);
	CHECK(bpshEtaNode("ipn:-3.22", &node) < 0);
	CHECK(bpshEtaNode("ipn:3.22x", &node) < 0);
	CHECK(bpshEtaNode("ipn:1.2.3.4", &node) < 0);
	CHECK(bpshEtaNode("ipn:4294967296.3.22", &node) < 0);
	CHECK(bpshEtaNode("ipn:99999999999999999999.22", &node) < 0);
}

/* Light time there and back, over contacts that are open. */
static void testOpen(void)
{
	BpshEta eta;

	clearPlan();
	contact(1, 2, 0, END);
	contact(2, 1, 0, END);
	contact(2, 3, 0, END);
	contact(3, 2, 0, END);
	range(1, 2, 4);
	range(2, 3, 1);
	predict(&eta, 3);
	CHECK(eta.known && near(eta.wait, 10) && eta.nOpens == 0);
}

/* The way back starts at the arrival there, and waits for contacts. */
static void testContacts(void)
{
	BpshEta eta;

	clearPlan();
	contact(1, 2, SENT + 235, SENT + 300);
	contact(2, 1, 0, SENT + 200);
	contact(2, 1, SENT + 500, SENT + 600);
	range(1, 2, 5);
	predict(&eta, 2);
	CHECK(eta.known && near(eta.wait, 505));
	CHECK(eta.nOpens == 2 && near(eta.opens[0], 235) &&
			near(eta.opens[1], 500));

	/* The note names the next one to open, then goes. */
	line(&eta, 0, 80,
			"reply expected 14:36:30, in 8m25s (next contact opens "
			"14:32:00) [>            ]");
	line(&eta, 300, 80,
			"reply expected 14:36:30, in 3m25s (next contact opens "
			"14:36:25) [=======>     ]");
	line(&eta, 501, 80,
			"reply expected 14:36:30, in 4s "
			"[=============================>]");
}

static void testNoRoute(void)
{
	BpshEta eta;

	clearPlan();
	contact(1, 2, 0, END);
	range(1, 2, 1);
	predict(&eta, 3);
	CHECK(!eta.known && eta.nOpens == 0);
	line(&eta, 65, 80,
			"waiting for a reply, 1m05s (no route there in the "
			"contact plan)");
	predict(&eta, 2);
	CHECK(!eta.known && eta.nOpens == 0);
	line(&eta, 7, 80,
			"waiting for a reply, 7s (no route back in the contact "
			"plan)");
	line(&eta, 7, 59, "waiting for a reply, 7s");
	line(&eta, 7, 10, "7s");

	/* The command expires before the contact opens. */
	clearPlan();
	contact(1, 2, SENT + LIFETIME + 1, END);
	contact(2, 1, 0, END);
	range(1, 2, 1);
	predict(&eta, 2);
	CHECK(!eta.known);

	bpshEtaUnknown(&eta, NULL);
	line(&eta, 7, 80, "waiting for a reply, 7s");
}

/* What goes as the terminal gets narrower, and what is never cut. */
static void testWidths(void)
{
	BpshEta eta;
	char	got[BPSH_ETA_LINE];
	int	columns;
	size_t	last = 0;

	clearPlan();
	contact(1, 2, SENT + 235, END);
	contact(2, 1, 0, END);
	range(1, 2, 5);
	predict(&eta, 2);
	CHECK(near(eta.wait, 245));
	line(&eta, 123, 200,
			"reply expected 14:32:10, in 2m02s (next contact opens "
			"14:32:00) [===============>              ]");
	line(&eta, 123, 77,
			"reply expected 14:32:10, in 2m02s (next contact opens "
			"14:32:00) [=====>    ]");
	line(&eta, 123, 76,
			"reply expected 14:32:10, in 2m02s "
			"[===============>              ]");
	line(&eta, 123, 47, "reply expected 14:32:10, in 2m02s [=====>    ]");
	line(&eta, 123, 46, "reply expected 14:32:10, in 2m02s");
	line(&eta, 123, 34, "reply expected 14:32:10, in 2m02s");
	line(&eta, 123, 33, "in 2m02s");
	line(&eta, 123, 9, "in 2m02s");
	line(&eta, 123, 8, "");

	/* It never reaches the last column. */
	for (columns = 1; columns <= 200; columns++)
	{
		bpshEtaFormat(&eta, SENT, 123, columns, got);
		CHECK((int) strlen(got) < columns);
		last = strlen(got);
	}

	CHECK(last > 60);
}

static void testDue(void)
{
	BpshEta eta;

	clearPlan();
	contact(1, 2, 0, END);
	contact(2, 1, 0, END);
	range(1, 2, 5);
	predict(&eta, 2);
	line(&eta, 7.95, 30, "in 2s"); /* 2.05 s left */
	line(&eta, 9.95, 30, "due now");
	line(&eta, 9.5, 50, "reply expected 14:28:15, in 1s [===============>]");
	line(&eta, 10.5, 50, "reply expected 14:28:15, due now [==============]");
	line(&eta, 45, 49, "reply expected 14:28:15, 34s overdue");
	line(&eta, 45, 60,
			"reply expected 14:28:15, 34s overdue "
			"[====================]");
}

/* Long waits, and a reply due on another day. */
static void testSpans(void)
{
	BpshEta eta;

	clearPlan();
	contact(1, 2, SENT + 7440, END);
	contact(2, 1, 0, END);
	range(1, 2, 0);
	predict(&eta, 2);
	line(&eta, 0, 40, "reply expected 16:32:05, in 2h04m");

	clearPlan();
	contact(1, 2, SENT + 80000, END);
	contact(2, 1, SENT + 160000, END);
	range(1, 2, 0);
	predict(&eta, 2);
	CHECK(eta.known);
	line(&eta, 0, 50, "reply expected 2026-12-17 10:54:45, in 1d20h");
	line(&eta, 159990, 50,
			"reply expected 10:54:45, in 10s [==============>]");
}

int main(void)
{
	setenv("TZ", "UTC", 1);
	tzset();
	testNode();
	testOpen();
	testContacts();
	testNoRoute();
	testWidths();
	testDue();
	testSpans();
	if (failures)
	{
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}

	printf("bpsh_eta_test: all checks passed\n");
	return 0;
}

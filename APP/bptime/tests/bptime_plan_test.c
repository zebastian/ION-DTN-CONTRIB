// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bptime_plan_test.c: unit tests for bptime's contact-plan checks. */

#include <stdint.h>
#include <stdio.h>
#include "bptime_plan.h"

static int failures = 0;

#define CHECK(cond, what)                                                     \
	do                                                                    \
	{                                                                     \
		if (!(cond))                                                  \
		{                                                             \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, what); \
			failures++;                                           \
		}                                                             \
	} while (0)

/* Large: kept out of the stack. */
static BptimePlan plan;
static BptimePlan before;
static BptimePlan after;

static const BptimeUse scheduledOnly = { 1.0, 0 };

static void contact(BptimePlan *p, uint64_t from, uint64_t to, double start,
		double end)
{
	BptimeContact c;

	c.from = from;
	c.to = to;
	c.start = start;
	c.end = end;
	c.confidence = 1.0;
	c.type = BptimeScheduled;
	c.rate = 100000.0;
	(void) bptimeAddContact(p, &c);
}

static void range(BptimePlan *p, uint64_t from, uint64_t to, double start,
		double end, double owlt)
{
	BptimeRange r;

	r.from = from;
	r.to = to;
	r.start = start;
	r.end = end;
	r.owlt = owlt;
	(void) bptimeAddRange(p, &r);
}

static void testUsable(void)
{
	BptimeUse     predictedToo = { 0.5, 1 };
	BptimeContact c = { 1, 2, 0.0, 10.0, 1.0, BptimeScheduled, 0.0 };

	CHECK(bptimeUsable(&scheduledOnly, &c), "scheduled");
	c.confidence = 0.9;
	CHECK(!bptimeUsable(&scheduledOnly, &c), "below the confidence");
	CHECK(bptimeUsable(&predictedToo, &c), "lower confidence asked");
	c.type = BptimePredicted;
	CHECK(!bptimeUsable(&scheduledOnly, &c), "predicted, not asked");
	CHECK(bptimeUsable(&predictedToo, &c), "predicted, asked");
	c.type = BptimeOtherContact;
	CHECK(!bptimeUsable(&predictedToo, &c), "discovered: never");
}

static void testCovered(void)
{
	bptimeClearPlan(&plan, &scheduledOnly);
	contact(&plan, 1, 2, 0.0, 10.0);
	contact(&plan, 1, 2, 10.0, 20.0);
	contact(&plan, 1, 2, 30.0, 40.0);
	contact(&plan, 2, 1, 0.0, 100.0);

	CHECK(bptimeCovered(&plan, 1, 2, 0.0, 20.0), "back to back");
	CHECK(bptimeCovered(&plan, 1, 2, 5.0, 15.0), "across the join");
	CHECK(!bptimeCovered(&plan, 1, 2, 15.0, 35.0), "across a gap");
	CHECK(!bptimeCovered(&plan, 1, 2, -1.0, 5.0), "before the start");
	CHECK(bptimeCovered(&plan, 1, 2, 35.0, 35.0), "a moment inside");
	CHECK(!bptimeCovered(&plan, 1, 2, 25.0, 25.0), "a moment in a gap");
	CHECK(!bptimeCovered(&plan, 1, 2, 50.0, 50.0), "a moment after all");
	CHECK(!bptimeCovered(&plan, 1, 2, 40.0, 40.0), "the end is outside");
	CHECK(bptimeCovered(&plan, 1, 2, 30.0, 30.0), "the start is inside");
	CHECK(!bptimeCovered(&plan, 1, 2, 5.0, 4.0), "backwards");
	CHECK(!bptimeCovered(&plan, 1, 3, 5.0, 5.0), "other node");
	CHECK(bptimeCovered(&plan, 2, 1, 5.0, 95.0), "other direction");

	CHECK(bptimeCoverageEnd(&plan, 1, 2, 5.0) == 20.0, "coverage end");
	CHECK(bptimeCoverageEnd(&plan, 1, 2, 35.0) == 40.0, "second pass");
	CHECK(bptimeCoverageEnd(&plan, 1, 2, 25.0) == 0.0, "none in a gap");

	/* An unusable contact covers nothing. */

	bptimeClearPlan(&plan, &scheduledOnly);
	contact(&plan, 1, 2, 0.0, 10.0);
	plan.contacts[0].type = BptimePredicted;
	CHECK(!bptimeCovered(&plan, 1, 2, 5.0, 5.0), "predicted");
	CHECK(bptimeCoverageEnd(&plan, 1, 2, 5.0) == 0.0, "predicted end");
}

static void testContactStart(void)
{
	bptimeClearPlan(&plan, &scheduledOnly);
	contact(&plan, 1, 2, 10.0, 30.0);
	contact(&plan, 1, 2, 5.0, 20.0);
	contact(&plan, 1, 2, 25.0, 40.0);
	CHECK(bptimeContactStart(&plan, 1, 2, 15.0) == 5.0, "earliest start");
	CHECK(bptimeContactStart(&plan, 1, 2, 35.0) == 25.0, "later pass");
	CHECK(bptimeContactStart(&plan, 1, 2, 45.0) == 0.0, "none");
}

static void testOwlt(void)
{
	bptimeClearPlan(&plan, &scheduledOnly);
	range(&plan, 1, 2, 0.0, 100.0, 2.0);
	range(&plan, 3, 1, 0.0, 100.0, 7.0);
	CHECK(bptimeOwlt(&plan, 1, 2, 50.0) == 2.0, "given");
	CHECK(bptimeOwlt(&plan, 2, 1, 50.0) == 2.0, "imputed back");
	CHECK(bptimeOwlt(&plan, 1, 3, 50.0) == 7.0, "imputed the other way");
	CHECK(bptimeOwlt(&plan, 1, 2, 100.0) == 2.0, "end inclusive");
	CHECK(bptimeOwlt(&plan, 1, 2, 101.0) < 0.0, "after the range");
	CHECK(bptimeOwlt(&plan, 2, 3, 50.0) < 0.0, "no range");
}

static void testRate(void)
{
	bptimeClearPlan(&plan, &scheduledOnly);
	contact(&plan, 1, 2, 0.0, 100.0);
	contact(&plan, 1, 2, 50.0, 150.0);
	plan.contacts[1].rate = 250.0;
	contact(&plan, 1, 2, 200.0, 300.0);
	plan.contacts[2].rate = 0.0;
	contact(&plan, 1, 2, 300.0, 400.0);
	plan.contacts[3].confidence = 0.5;
	CHECK(bptimeRate(&plan, 1, 2, 10.0) == 100000.0, "given");
	CHECK(bptimeRate(&plan, 1, 2, 60.0) == 250.0, "the slower of two");
	CHECK(bptimeRate(&plan, 1, 2, 120.0) == 250.0, "the later contact");
	CHECK(bptimeRate(&plan, 1, 2, 250.0) == 0.0, "no rate given");
	CHECK(bptimeRate(&plan, 1, 2, 350.0) == 0.0, "not usable");
	CHECK(bptimeRate(&plan, 2, 1, 10.0) == 0.0, "no contact that way");
	CHECK(bptimeRate(&plan, 1, 2, 150.0) == 0.0, "end exclusive");
}

static void testBetween(void)
{
	CHECK(bptimeBetween(1, 2, 1, 2), "a to b");
	CHECK(bptimeBetween(2, 1, 1, 2), "b to a");
	CHECK(!bptimeBetween(1, 3, 1, 2), "a to c");
	CHECK(!bptimeBetween(3, 2, 1, 2), "c to b");
	CHECK(!bptimeBetween(1, 1, 1, 2), "a to a");
}

/* Two nodes 1 and 2, and node 3, which both also have contacts with. */

static void basePlan(BptimePlan *p)
{
	bptimeClearPlan(p, &scheduledOnly);
	contact(p, 1, 2, 0.0, 100.0);
	contact(p, 2, 1, 0.0, 100.0);
	contact(p, 1, 2, 200.0, 300.0);
	contact(p, 1, 3, 0.0, 300.0);
	range(p, 1, 2, 0.0, 300.0, 2.0);
	range(p, 1, 3, 0.0, 300.0, 5.0);
}

static void testPlanChanges(void)
{
	basePlan(&before);
	basePlan(&after);
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 0,
			"unchanged");

	contact(&after, 2, 1, 200.0, 300.0);
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 1,
			"contact added");

	basePlan(&after);
	after.contacts[2].end = 310.0;
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 2,
			"contact changed: one new, one gone");

	basePlan(&after);
	after.nContacts = 2; /* drops 1->2 200..300 and 1->3 */
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 1,
			"contact gone before its end");

	basePlan(&after);
	after.ranges[0].owlt = 3.0;
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 2,
			"range changed");

	basePlan(&after);
	after.contacts[1].rate = 500.0;
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 2,
			"rate changed");

	/* Other nodes' contacts are not the path between 1 and 2. */

	basePlan(&after);
	contact(&after, 3, 1, 0.0, 300.0);
	range(&after, 2, 3, 0.0, 300.0, 1.0);
	after.contacts[3].end = 150.0;
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 0,
			"third node's entries");

	/* ION drops what is over: no change. */

	basePlan(&after);
	after.contacts[0] = after.contacts[2];
	after.contacts[1] = after.contacts[3];
	after.nContacts = 2;
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 99.5) == 0,
			"ended within a second");
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 98.0) == 2,
			"gone two seconds early");

	/* An entry that ended before the session began doesn't count. */

	basePlan(&after);
	contact(&after, 1, 2, 10.0, 40.0);
	CHECK(bptimePlanChanges(&before, &after, 1, 2, 50.0, 60.0) == 0,
			"old entry");
}

static void testFull(void)
{
	int i;
	int rc = 0;

	bptimeClearPlan(&plan, &scheduledOnly);
	for (i = 0; i < BPTIME_MAX_CONTACTS; i++)
	{
		contact(&plan, 1, 2, i * 10.0, i * 10.0 + 5.0);
	}

	CHECK(!plan.full && plan.nContacts == BPTIME_MAX_CONTACTS,
			"contacts up to the limit");
	{
		BptimeContact c = plan.contacts[0];

		rc = bptimeAddContact(&plan, &c);
	}

	CHECK(rc < 0 && plan.full && plan.nContacts == BPTIME_MAX_CONTACTS,
			"one contact too many");

	bptimeClearPlan(&plan, &scheduledOnly);
	CHECK(!plan.full && plan.nContacts == 0, "cleared");
	for (i = 0; i <= BPTIME_MAX_RANGES; i++)
	{
		range(&plan, 1, 2, i * 10.0, i * 10.0 + 5.0, 1.0);
	}

	CHECK(plan.full && plan.nRanges == BPTIME_MAX_RANGES,
			"one range too many");
}

int main(void)
{
	testUsable();
	testCovered();
	testContactStart();
	testOwlt();
	testRate();
	testBetween();
	testPlanChanges();
	testFull();
	if (failures)
	{
		printf("%d failure(s)\n", failures);
		return 1;
	}

	printf("bptime_plan_test: all passed\n");
	return 0;
}

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bptime_plan.c: contact-plan checks for bptime (see bptime_plan.h). */

#include "bptime_plan.h"
#include <stdint.h>

int bptimeBetween(uint64_t from, uint64_t to, uint64_t a, uint64_t b)
{
	return (from == a && to == b) || (from == b && to == a);
}

int bptimeUsable(const BptimeUse *use, const BptimeContact *contact)
{
	if (contact->type == BptimeScheduled ||
			(contact->type == BptimePredicted && use->allowPredicted))
	{
		return contact->confidence >= use->minConfidence;
	}

	return 0;
}

void bptimeClearPlan(BptimePlan *plan, const BptimeUse *use)
{
	plan->use = *use;
	plan->nContacts = 0;
	plan->nRanges = 0;
	plan->full = 0;
}

int bptimeAddContact(BptimePlan *plan, const BptimeContact *contact)
{
	if (plan->nContacts == BPTIME_MAX_CONTACTS)
	{
		plan->full = 1;
		return -1;
	}

	plan->contacts[plan->nContacts++] = *contact;
	return 0;
}

int bptimeAddRange(BptimePlan *plan, const BptimeRange *range)
{
	if (plan->nRanges == BPTIME_MAX_RANGES)
	{
		plan->full = 1;
		return -1;
	}

	plan->ranges[plan->nRanges++] = *range;
	return 0;
}

/*
 * The latest end among the usable contacts from 'from' to 'to' that
 * hold time 't', or 't' itself if none does.
 */

static double reach(const BptimePlan *plan, uint64_t from, uint64_t to, double t)
{
	const BptimeContact *c;
	double		     end = t;
	int		     i;

	for (i = 0; i < plan->nContacts; i++)
	{
		c = &plan->contacts[i];
		if (c->from == from && c->to == to && c->start <= t &&
				c->end > end && bptimeUsable(&plan->use, c))
		{
			end = c->end;
		}
	}

	return end;
}

int bptimeCovered(const BptimePlan *plan, uint64_t from, uint64_t to, double t0,
		double t1)
{
	double at = t0;
	double next;

	if (t1 < t0)
	{
		return 0;
	}

	/* Each pass moves 'at' to a later contact end, so this ends. */

	for (;;)
	{
		next = reach(plan, from, to, at);
		if (next <= at)
		{
			return 0;
		}

		if (next >= t1)
		{
			return 1;
		}

		at = next;
	}
}

double bptimeCoverageEnd(const BptimePlan *plan, uint64_t from, uint64_t to,
		double t)
{
	double at = t;
	double next;

	while ((next = reach(plan, from, to, at)) > at)
	{
		at = next;
	}

	return at > t ? at : 0.0;
}

double bptimeContactStart(const BptimePlan *plan, uint64_t from, uint64_t to,
		double t)
{
	const BptimeContact *c;
	double		     start = 0.0;
	int		     i;

	for (i = 0; i < plan->nContacts; i++)
	{
		c = &plan->contacts[i];
		if (c->from == from && c->to == to && c->start <= t &&
				t < c->end && bptimeUsable(&plan->use, c) &&
				(start == 0.0 || c->start < start))
		{
			start = c->start;
		}
	}

	return start;
}

double bptimeRate(const BptimePlan *plan, uint64_t from, uint64_t to, double t)
{
	const BptimeContact *c;
	double		     rate = 0.0;
	int		     i;

	for (i = 0; i < plan->nContacts; i++)
	{
		c = &plan->contacts[i];
		if (c->from == from && c->to == to && c->start <= t &&
				t < c->end && bptimeUsable(&plan->use, c) &&
				c->rate > 0.0 && (rate == 0.0 || c->rate < rate))
		{
			rate = c->rate;
		}
	}

	return rate;
}

static double rangeOwlt(const BptimePlan *plan, uint64_t from, uint64_t to,
		double t)
{
	const BptimeRange *r;
	int		   i;

	for (i = 0; i < plan->nRanges; i++)
	{
		r = &plan->ranges[i];
		if (r->from == from && r->to == to && r->start <= t && t <= r->end)
		{
			return r->owlt;
		}
	}

	return -1.0;
}

double bptimeOwlt(const BptimePlan *plan, uint64_t from, uint64_t to, double t)
{
	double owlt = rangeOwlt(plan, from, to, t);

	return owlt >= 0.0 ? owlt : rangeOwlt(plan, to, from, t);
}

static int sameContact(const BptimeContact *x, const BptimeContact *y)
{
	return x->from == y->from && x->to == y->to && x->start == y->start &&
			x->end == y->end && x->confidence == y->confidence &&
			x->type == y->type && x->rate == y->rate;
}

static int sameRange(const BptimeRange *x, const BptimeRange *y)
{
	return x->from == y->from && x->to == y->to && x->start == y->start &&
			x->end == y->end && x->owlt == y->owlt;
}

static int hasContact(const BptimePlan *plan, const BptimeContact *contact)
{
	int i;

	for (i = 0; i < plan->nContacts; i++)
	{
		if (sameContact(&plan->contacts[i], contact))
		{
			return 1;
		}
	}

	return 0;
}

static int hasRange(const BptimePlan *plan, const BptimeRange *range)
{
	int i;

	for (i = 0; i < plan->nRanges; i++)
	{
		if (sameRange(&plan->ranges[i], range))
		{
			return 1;
		}
	}

	return 0;
}

int bptimePlanChanges(const BptimePlan *before, const BptimePlan *after,
		uint64_t a, uint64_t b, double tStart, double tNow)
{
	const BptimeContact *c;
	const BptimeRange   *r;
	int		     changes = 0;
	int		     i;

	for (i = 0; i < after->nContacts; i++)
	{
		c = &after->contacts[i];
		if (bptimeBetween(c->from, c->to, a, b) && c->end > tStart &&
				!hasContact(before, c))
		{
			changes++;
		}
	}

	for (i = 0; i < before->nContacts; i++)
	{
		c = &before->contacts[i];
		if (bptimeBetween(c->from, c->to, a, b) &&
				c->end > tNow + 1.0 && !hasContact(after, c))
		{
			changes++;
		}
	}

	for (i = 0; i < after->nRanges; i++)
	{
		r = &after->ranges[i];
		if (bptimeBetween(r->from, r->to, a, b) && r->end > tStart &&
				!hasRange(before, r))
		{
			changes++;
		}
	}

	for (i = 0; i < before->nRanges; i++)
	{
		r = &before->ranges[i];
		if (bptimeBetween(r->from, r->to, a, b) &&
				r->end > tNow + 1.0 && !hasRange(after, r))
		{
			changes++;
		}
	}

	return changes;
}

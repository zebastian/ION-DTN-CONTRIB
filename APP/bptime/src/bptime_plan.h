// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bptime_plan.h: what bptime needs to know of the contact plan
 * between two nodes: whether a link is open in each direction, when
 * it closes, its rate, its one-way light time, and whether the plan
 * changed during a session.
 *
 * Needs nothing of ION, so that it can be tested without a node;
 * bptime fills a BptimePlan from ION's contact and range indexes.
 * Times are UNIX seconds, as doubles.  A contact covers
 * [start, end).
 */

#ifndef BPTIME_PLAN_H
#define BPTIME_PLAN_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The most contacts and ranges between two nodes, both ways, that a
 * snapshot holds.  A plan with more is refused, not cut short.
 */
#define BPTIME_MAX_CONTACTS 1024
#define BPTIME_MAX_RANGES   1024

typedef enum
{
	BptimeScheduled = 0,
	BptimePredicted = 1,
	BptimeOtherContact = 2 /* discovered, suppressed, ... */
} BptimeContactType;

typedef struct
{
	uint64_t	  from;
	uint64_t	  to;
	double		  start;
	double		  end;
	double		  confidence; /* 0 .. 1 */
	BptimeContactType type;
	double		  rate;	      /* bytes/s; 0: not given */
} BptimeContact;

typedef struct
{
	uint64_t from;
	uint64_t to;
	double	 start;
	double	 end;
	double	 owlt; /* seconds */
} BptimeRange;

/* Which contacts a session may rely on. */
typedef struct
{
	double minConfidence;  /* below it, a contact is not used */
	int    allowPredicted; /* predicted contacts count too */
} BptimeUse;

typedef struct
{
	BptimeUse     use;
	BptimeContact contacts[BPTIME_MAX_CONTACTS];
	int	      nContacts;
	BptimeRange   ranges[BPTIME_MAX_RANGES];
	int	      nRanges;
	int	      full; /* an entry did not fit */
} BptimePlan;

/* Whether a contact or range from 'from' to 'to' links 'a' and 'b'. */
int bptimeBetween(uint64_t from, uint64_t to, uint64_t a, uint64_t b);

/* Whether a session may rely on 'contact'. */
int bptimeUsable(const BptimeUse *use, const BptimeContact *contact);

/* Empties 'plan' and sets the contacts it will rely on. */
void bptimeClearPlan(BptimePlan *plan, const BptimeUse *use);

/*
 * Add an entry.  Return 0, or -1 if the plan is full, which also
 * sets plan->full.
 */
int bptimeAddContact(BptimePlan *plan, const BptimeContact *contact);
int bptimeAddRange(BptimePlan *plan, const BptimeRange *range);

/*
 * Whether usable contacts from 'from' to 'to' cover all of [t0, t1],
 * back to back.  For t0 == t1, whether one contact holds that time.
 */
int bptimeCovered(const BptimePlan *plan, uint64_t from, uint64_t to, double t0,
		double t1);

/*
 * The end of the run of back-to-back usable contacts from 'from' to
 * 'to' that holds time 't', or 0 if no usable contact holds it.
 */
double bptimeCoverageEnd(const BptimePlan *plan, uint64_t from, uint64_t to,
		double t);

/*
 * The earliest start of the usable contacts from 'from' to 'to' that
 * hold time 't', or 0 if none does.  It names the pass a node is in.
 */
double bptimeContactStart(const BptimePlan *plan, uint64_t from, uint64_t to,
		double t);

/*
 * The rate, bytes/s, of the usable contact from 'from' to 'to' that
 * holds time 't' (the slowest, if several do), or 0 if none does or
 * the plan gives none.
 */
double bptimeRate(const BptimePlan *plan, uint64_t from, uint64_t to, double t);

/*
 * The one-way light time from 'from' to 'to' at time 't', or -1 if no
 * range gives it.  A range given only for the other direction
 * serves this one too, as ION imputes it.
 */
double bptimeOwlt(const BptimePlan *plan, uint64_t from, uint64_t to, double t);

/*
 * Counts the contacts and ranges between 'a' and 'b' that differ
 * between 'before', taken at 'tStart', and 'after', taken at 'tNow':
 * entries added or changed that end after 'tStart', and entries
 * gone before their end.  ION removes contacts and ranges once they
 * are over, on a one-second clock, so an entry gone within a second
 * of its end is not a change.
 */
int bptimePlanChanges(const BptimePlan *before, const BptimePlan *after,
		uint64_t a, uint64_t b, double tStart, double tNow);

#ifdef __cplusplus
}
#endif

#endif /* BPTIME_PLAN_H */

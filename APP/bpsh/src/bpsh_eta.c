// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bpsh_eta.c: when a reply can be back (see bpsh_eta.h). */

#define _POSIX_C_SOURCE 200809L /* localtime_r, strtoull */

#include "bpsh_eta.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "bpsh_route.h"

/*
 * What a bundle carries besides the command or the output: bpsh's
 * frame and the BPv7 blocks.
 */
#define HEADER_BYTES 150

/* The smallest progress bar worth showing, and the largest. */
#define BAR_MIN	     10
#define BAR_MAX	     30

#define TIME_LEN     32
#define TEXT_LEN     96

static int parseNumber(const char **text, uint64_t *value)
{
	char *end;

	if (**text < '0' || **text > '9')
	{
		return -1;
	}

	errno = 0;
	*value = strtoull(*text, &end, 10);
	*text = end;
	return errno == 0 ? 0 : -1;
}

int bpshEtaNode(const char *eid, uint64_t *node)
{
	uint64_t n[3];
	int	 count = 0;

	if (strncmp(eid, "ipn:", 4) != 0)
	{
		return -1;
	}

	eid += 4;
	for (;;)
	{
		if (parseNumber(&eid, &n[count]) < 0)
		{
			return -1;
		}

		count++;
		if (count == 3 || *eid != '.')
		{
			break;
		}

		eid++;
	}

	if (*eid != '\0' || count < 2)
	{
		return -1;
	}

	if (count == 2)
	{
		*node = n[0];
		return 0;
	}

	if (n[0] > UINT32_MAX || n[1] > UINT32_MAX)
	{
		return -1;
	}

	*node = (n[0] << 32) | n[1];
	return 0;
}

void bpshEtaUnknown(BpshEta *eta, const char *why)
{
	memset(eta, 0, sizeof(*eta));
	eta->why = why;
}

/*
 * Follows the route from 'from' to 'to', starting at 'start', and
 * notes the contacts on it that open only later than 'now'.  Returns
 * the arrival time, or -1 if there is no route.
 */
static double follow(BpshEta *eta, const RouteContact *contacts, int nContacts,
		const RouteRange *ranges, int nRanges, uint64_t from, uint64_t to,
		double start, size_t bytes, double lifetime, double now)
{
	RouteHop hops[ROUTE_MAX_HOPS];
	int	 n;
	int	 i;

	n = routePredict(contacts, nContacts, ranges, nRanges, from, to, start,
			bytes, hops, ROUTE_MAX_HOPS);
	if (n <= 0 || hops[n - 1].arrival - start > lifetime)
	{
		return -1.0;
	}

	for (i = 0; i < n; i++)
	{
		if (hops[i].contactStart > now)
		{
			eta->opens[eta->nOpens++] = hops[i].contactStart - now;
		}
	}

	return hops[n - 1].arrival;
}

void bpshEtaPredict(BpshEta *eta, const RouteContact *contacts, int nContacts,
		const RouteRange *ranges, int nRanges, uint64_t own,
		uint64_t remote, double now, size_t cmdBytes, double lifetime)
{
	double there;
	double back;

	bpshEtaUnknown(eta, NULL);
	there = follow(eta, contacts, nContacts, ranges, nRanges, own, remote,
			now, cmdBytes + HEADER_BYTES, lifetime, now);
	if (there < 0.0)
	{
		bpshEtaUnknown(eta, "no route there in the contact plan");
		return;
	}

	back = follow(eta, contacts, nContacts, ranges, nRanges, remote, own,
			there, HEADER_BYTES, lifetime, now);
	if (back < 0.0)
	{
		bpshEtaUnknown(eta, "no route back in the contact plan");
		return;
	}

	eta->known = 1;
	eta->wait = back - now;
}

/* A span in its two largest units: 35s, 4m05s, 2h04m, 3d01h. */
static void formatSpan(double seconds, char *buf, size_t size)
{
	unsigned long long s = (unsigned long long) seconds;

	if (s < 60)
	{
		snprintf(buf, size, "%llus", s);
	}
	else if (s < 3600)
	{
		snprintf(buf, size, "%llum%02llus", s / 60, s % 60);
	}
	else if (s < 86400)
	{
		snprintf(buf, size, "%lluh%02llum", s / 3600, s % 3600 / 60);
	}
	else
	{
		snprintf(buf, size, "%llud%02lluh", s / 86400, s % 86400 / 3600);
	}
}

/* The local time of day of 'when', with the date unless it is today's. */
static void formatTime(double when, double now, char *buf, size_t size)
{
	time_t	  whenSecs = (time_t) when;
	time_t	  nowSecs = (time_t) now;
	struct tm tm;
	struct tm today;

	buf[0] = '\0';
	if (localtime_r(&whenSecs, &tm) == NULL ||
			localtime_r(&nowSecs, &today) == NULL)
	{
		return;
	}

	if (tm.tm_year == today.tm_year && tm.tm_yday == today.tm_yday)
	{
		strftime(buf, size, "%H:%M:%S", &tm);
	}
	else
	{
		strftime(buf, size, "%Y-%m-%d %H:%M:%S", &tm);
	}
}

/* " [=====>    ]": 'done' (0 .. 1) of a bar 'width' columns wide inside. */
static void formatBar(double done, int width, char *buf)
{
	int filled = (int) (done * width);
	int i;

	*buf++ = ' ';
	*buf++ = '[';
	for (i = 0; i < width; i++)
	{
		if (i < filled)
		{
			*buf++ = '=';
		}
		else
		{
			*buf++ = i == filled ? '>' : ' ';
		}
	}

	*buf++ = ']';
	*buf = '\0';
}

/* The next contact on the route to open: when, or -1 if all have. */
static double nextOpening(const BpshEta *eta, double elapsed)
{
	double next = -1.0;
	int    i;

	for (i = 0; i < eta->nOpens; i++)
	{
		if (eta->opens[i] > elapsed &&
				(next < 0.0 || eta->opens[i] < next))
		{
			next = eta->opens[i];
		}
	}

	return next;
}

void bpshEtaFormat(const BpshEta *eta, double sentAt, double elapsed,
		int columns, char *line)
{
	double now = sentAt + elapsed;
	double left = eta->wait - elapsed;
	double next;
	double done;
	char   span[TIME_LEN];
	char   when[TIME_LEN];
	char   brief[TEXT_LEN];
	char   text[TEXT_LEN];
	char   note[TEXT_LEN] = "";
	char   bar[BAR_MAX + 4] = "";
	int    room = columns - 1; /* The last column would wrap. */
	int    barRoom;

	if (!eta->known)
	{
		formatSpan(elapsed, brief, sizeof brief);
		snprintf(text, sizeof text, "waiting for a reply, %.31s", brief);
		if (eta->why != NULL)
		{
			snprintf(note, sizeof note, " (%s)", eta->why);
		}
	}
	else
	{
		/*
		 * Seconds are rounded up, but not for less than a tenth,
		 * so that the few ms that transmission takes don't count.
		 */
		if (left > 0.1)
		{
			formatSpan(left + 0.9, span, sizeof span);
			snprintf(brief, sizeof brief, "in %s", span);
		}
		else if (left > -1.0)
		{
			snprintf(brief, sizeof brief, "due now");
		}
		else
		{
			formatSpan(-left, span, sizeof span);
			snprintf(brief, sizeof brief, "%s overdue", span);
		}

		formatTime(sentAt + eta->wait, now, when, sizeof when);
		snprintf(text, sizeof text, "reply expected %s, %.40s", when,
				brief);
		next = nextOpening(eta, elapsed);
		if (next >= 0.0)
		{
			formatTime(sentAt + next, now, when, sizeof when);
			snprintf(note, sizeof note, " (next contact opens %s)",
					when);
		}

		/* When both don't fit, the note gives way to the bar. */
		barRoom = room - (int) strlen(text) - 3;
		if (barRoom >= BAR_MIN)
		{
			if (barRoom - (int) strlen(note) >= BAR_MIN)
			{
				barRoom -= (int) strlen(note);
			}
			else
			{
				note[0] = '\0';
			}

			done = left > 0.0 ? elapsed / eta->wait : 1.0;
			formatBar(done, barRoom < BAR_MAX ? barRoom : BAR_MAX,
					bar);
		}
	}

	line[0] = '\0';
	if ((int) (strlen(text) + strlen(note) + strlen(bar)) <= room)
	{
		snprintf(line, BPSH_ETA_LINE, "%s%s%s", text, note, bar);
	}
	else if ((int) strlen(text) <= room)
	{
		snprintf(line, BPSH_ETA_LINE, "%s", text);
	}
	else if ((int) strlen(brief) <= room)
	{
		snprintf(line, BPSH_ETA_LINE, "%s", brief);
	}
}

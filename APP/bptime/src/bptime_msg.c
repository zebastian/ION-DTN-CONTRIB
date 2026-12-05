// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bptime_msg.c: bptime's messages as text (see bptime_msg.h). */

#include "bptime_msg.h"
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define REQUEST_TAG BPTIME_PROTO " REQ "
#define REPLY_TAG   BPTIME_PROTO " RSP "
#define BEACON_TAG  BPTIME_PROTO " BCN "

int bptimeFormatMsg(const BptimeMsg *msg, char *buf, size_t size)
{
	int n;

	switch (msg->type)
	{
	case BptimeRequest:
		n = snprintf(buf, size,
				REQUEST_TAG "%" PRIu64 " %" PRIu32 " %" PRId64,
				msg->session, msg->seq, msg->t1);
		break;

	case BptimeReply:
		n = snprintf(buf, size,
				REPLY_TAG "%" PRIu64 " %" PRIu32 " %" PRId64
					  " %" PRId64 " %" PRId64,
				msg->session, msg->seq, msg->t1, msg->t2,
				msg->t3);
		break;

	case BptimeBeacon:
		n = snprintf(buf, size,
				BEACON_TAG "%" PRIu32 " %" PRId64 " %" PRId64,
				msg->seq, msg->t3, msg->owlt);
		break;

	default:
		return -1;
	}

	if (n < 0 || (size_t) n >= size)
	{
		return -1;
	}

	return n;
}

typedef struct
{
	const char *at;
	const char *end;
} Cursor;

/* Consumes 'word' if the text continues with it. */

static int literal(Cursor *c, const char *word)
{
	size_t len = strlen(word);

	if ((size_t) (c->end - c->at) < len || memcmp(c->at, word, len) != 0)
	{
		return -1;
	}

	c->at += len;
	return 0;
}

/* An unsigned decimal of at most 'max', without sign or leading zero. */

static int unsignedNumber(Cursor *c, uint64_t max, uint64_t *value)
{
	const char *start = c->at;
	uint64_t    v = 0;
	unsigned    digit;

	while (c->at < c->end && *c->at >= '0' && *c->at <= '9')
	{
		digit = (unsigned) (*c->at - '0');
		if (v > (max - digit) / 10)
		{
			return -1;
		}

		v = v * 10 + digit;
		c->at++;
	}

	if (c->at == start || (*start == '0' && c->at - start > 1))
	{
		return -1;
	}

	*value = v;
	return 0;
}

/* A signed decimal that fits int64_t, without "+" or "-0". */

static int signedNumber(Cursor *c, int64_t *value)
{
	uint64_t magnitude;
	int	 negative = 0;

	if (c->at < c->end && *c->at == '-')
	{
		negative = 1;
		c->at++;
	}

	if (unsignedNumber(c, negative ? (uint64_t) INT64_MAX + 1 : INT64_MAX,
			    &magnitude) < 0)
	{
		return -1;
	}

	if (!negative)
	{
		*value = (int64_t) magnitude;
	}
	else if (magnitude == 0)
	{
		return -1;
	}
	else if (magnitude == (uint64_t) INT64_MAX + 1)
	{
		*value = INT64_MIN;
	}
	else
	{
		*value = -(int64_t) magnitude;
	}

	return 0;
}

int bptimeParseMsg(const char *text, size_t len, BptimeMsg *msg)
{
	Cursor	 c;
	uint64_t seq;

	c.at = text;
	c.end = text + len;
	memset(msg, 0, sizeof(*msg));
	if (literal(&c, REQUEST_TAG) == 0)
	{
		msg->type = BptimeRequest;
	}
	else if (literal(&c, REPLY_TAG) == 0)
	{
		msg->type = BptimeReply;
	}
	else if (literal(&c, BEACON_TAG) == 0)
	{
		msg->type = BptimeBeacon;
		if (unsignedNumber(&c, UINT32_MAX, &seq) < 0 ||
				literal(&c, " ") < 0 ||
				signedNumber(&c, &msg->t3) < 0 ||
				literal(&c, " ") < 0 ||
				signedNumber(&c, &msg->owlt) < 0)
		{
			return -1;
		}

		msg->seq = (uint32_t) seq;
		return c.at == c.end ? 0 : -1;
	}
	else
	{
		return -1;
	}

	if (unsignedNumber(&c, UINT64_MAX, &msg->session) < 0 ||
			literal(&c, " ") < 0 ||
			unsignedNumber(&c, UINT32_MAX, &seq) < 0 ||
			literal(&c, " ") < 0 || signedNumber(&c, &msg->t1) < 0)
	{
		return -1;
	}

	msg->seq = (uint32_t) seq;
	if (msg->type == BptimeReply &&
			(literal(&c, " ") < 0 || signedNumber(&c, &msg->t2) < 0 ||
					literal(&c, " ") < 0 ||
					signedNumber(&c, &msg->t3) < 0))
	{
		return -1;
	}

	return c.at == c.end ? 0 : -1;
}

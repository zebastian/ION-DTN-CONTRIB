// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * fuzz_msg.c: libFuzzer target for bptime's messages.
 *
 * The input is a bundle payload, as `bptime serve`, `bptime probe` and
 * `bptime listen` receive it from other nodes.  Whatever parses must format back to
 * the very same bytes, since a message has one spelling only.  The
 * reply a server makes from a parsed request, with the most extreme
 * times there are, must fit BPTIME_MSG_MAX and parse back to the
 * same fields.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "bptime_msg.h"

static void check(int cond)
{
	if (!cond)
	{
		abort();
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	BptimeMsg msg;
	BptimeMsg again;
	char	  text[BPTIME_MSG_MAX];
	int	  len;

	if (bptimeParseMsg((const char *) data, size, &msg) < 0)
	{
		return 0;
	}

	check(msg.type == BptimeRequest || msg.type == BptimeReply ||
			msg.type == BptimeBeacon);
	check(msg.type != BptimeRequest || (msg.t2 == 0 && msg.t3 == 0));
	check(msg.type == BptimeBeacon || msg.owlt == 0);
	check(msg.type != BptimeBeacon ||
			(msg.session == 0 && msg.t1 == 0 && msg.t2 == 0));
	len = bptimeFormatMsg(&msg, text, sizeof(text));
	check(len >= 0 && (size_t) len == size && memcmp(text, data, size) == 0);
	if (msg.type == BptimeRequest)
	{
		msg.type = BptimeReply;
		msg.t2 = INT64_MIN;
		msg.t3 = INT64_MAX;
		len = bptimeFormatMsg(&msg, text, sizeof(text));
		check(len > 0);
		check(bptimeParseMsg(text, (size_t) len, &again) == 0);
		check(again.type == BptimeReply && again.session == msg.session &&
				again.seq == msg.seq && again.t1 == msg.t1 &&
				again.t2 == INT64_MIN && again.t3 == INT64_MAX);
	}

	return 0;
}

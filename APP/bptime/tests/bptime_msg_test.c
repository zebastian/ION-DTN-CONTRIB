// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* bptime_msg_test.c: unit tests for bptime's messages (no ION). */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "bptime_msg.h"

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

static int parses(const char *text, BptimeMsg *msg)
{
	return bptimeParseMsg(text, strlen(text), msg) == 0;
}

static void testRequest(void)
{
	BptimeMsg msg;
	char	  buf[BPTIME_MSG_MAX];

	CHECK(parses("BPTIME/1 REQ 12345 7 1700000000123456789", &msg),
			"request parses");
	CHECK(msg.type == BptimeRequest && msg.session == 12345 && msg.seq == 7 &&
					msg.t1 == 1700000000123456789LL &&
					msg.t2 == 0 && msg.t3 == 0,
			"request fields");
	CHECK(bptimeFormatMsg(&msg, buf, sizeof(buf)) == 40 &&
					strcmp(buf,
							"BPTIME/1 REQ 12345 7 "
							"1700000000123456789") ==
							0,
			"request formats back");
	CHECK(parses("BPTIME/1 REQ 0 0 0", &msg) && msg.session == 0, "zeros");
	CHECK(parses("BPTIME/1 REQ 1 2 -3", &msg) && msg.t1 == -3,
			"negative time");
}

static void testReply(void)
{
	BptimeMsg msg;
	BptimeMsg again;
	char	  buf[BPTIME_MSG_MAX];

	CHECK(parses("BPTIME/1 RSP 9 511 100 200 300", &msg), "reply parses");
	CHECK(msg.type == BptimeReply && msg.session == 9 && msg.seq == 511 &&
					msg.t1 == 100 && msg.t2 == 200 &&
					msg.t3 == 300,
			"reply fields");
	CHECK(bptimeFormatMsg(&msg, buf, sizeof(buf)) > 0 &&
					strcmp(buf,
							"BPTIME/1 RSP 9 511 100 "
							"200 300") == 0,
			"reply formats back");

	/* The longest message there is fits BPTIME_MSG_MAX. */

	msg.session = UINT64_MAX;
	msg.seq = UINT32_MAX;
	msg.t1 = INT64_MIN;
	msg.t2 = INT64_MIN;
	msg.t3 = INT64_MAX;
	CHECK(bptimeFormatMsg(&msg, buf, sizeof(buf)) > 0, "extremes format");
	CHECK(parses(buf, &again) && again.session == UINT64_MAX &&
					again.seq == UINT32_MAX &&
					again.t1 == INT64_MIN &&
					again.t2 == INT64_MIN &&
					again.t3 == INT64_MAX,
			"extremes round trip");
	CHECK(bptimeFormatMsg(&msg, buf, 20) < 0, "buffer too small");
	msg.type = (BptimeMsgType) 4;
	CHECK(bptimeFormatMsg(&msg, buf, sizeof(buf)) < 0, "unknown type");
}

static void testBeacon(void)
{
	BptimeMsg msg;
	BptimeMsg again;
	char	  buf[BPTIME_MSG_MAX];

	CHECK(parses("BPTIME/1 BCN 3 1764849602000456789 2000000000", &msg),
			"beacon parses");
	CHECK(msg.type == BptimeBeacon && msg.seq == 3 &&
					msg.t3 == 1764849602000456789LL &&
					msg.owlt == 2000000000 &&
					msg.session == 0 && msg.t1 == 0 &&
					msg.t2 == 0,
			"beacon fields");
	CHECK(bptimeFormatMsg(&msg, buf, sizeof(buf)) > 0 &&
					strcmp(buf,
							"BPTIME/1 BCN 3 "
							"1764849602000456789 "
							"2000000000") == 0,
			"beacon formats back");
	msg.seq = UINT32_MAX;
	msg.t3 = INT64_MIN;
	msg.owlt = INT64_MIN;
	CHECK(bptimeFormatMsg(&msg, buf, sizeof(buf)) > 0 && parses(buf, &again) &&
					again.seq == UINT32_MAX &&
					again.t3 == INT64_MIN &&
					again.owlt == INT64_MIN,
			"beacon extremes round trip");
}

static void testMalformed(void)
{
	static const char *bad[] = {
		"",
		"BPTIME/1",
		"BPTIME/1 REQ",
		"BPTIME/1 REQ ",
		"BPTIME/1 REQ 1 2",
		"BPTIME/1 REQ 1 2 ",
		"BPTIME/1 REQ 1 2 3 ",
		"BPTIME/1 REQ 1 2 3 4",
		"BPTIME/1 REQ 1  2 3",
		" BPTIME/1 REQ 1 2 3",
		"BPTIME/1 REQ 01 2 3",
		"BPTIME/1 REQ 1 02 3",
		"BPTIME/1 REQ 1 2 03",
		"BPTIME/1 REQ 1 2 -0",
		"BPTIME/1 REQ 1 2 +3",
		"BPTIME/1 REQ 1 2 --3",
		"BPTIME/1 REQ -1 2 3",
		"BPTIME/1 REQ 1 -2 3",
		"BPTIME/1 REQ 18446744073709551616 2 3",
		"BPTIME/1 REQ 1 4294967296 3",
		"BPTIME/1 REQ 1 2 9223372036854775808",
		"BPTIME/1 REQ 1 2 -9223372036854775809",
		"BPTIME/1 REQ 1 2 3x",
		"BPTIME/1 REQ 1 2 3\n",
		"BPTIME/1 RSP 1 2 3 4",
		"BPTIME/1 RSP 1 2 3 4 5 6",
		"BPTIME/1 BCN 1 2",
		"BPTIME/1 BCN 1 2 3 4",
		"BPTIME/1 BCN -1 2 3",
		"BPTIME/1 BCN 4294967296 2 3",
		"BPTIME/1 BCN 1 2 -0",
		"BPTIME/1 BCN 1 2 3 ",
		"BPTIME/1 bcn 1 2 3",
		"BPTIME/1 req 1 2 3",
		"BPTIME/2 REQ 1 2 3",
		"DTNSYNC/1 REQ 1 2 3",
	};
	BptimeMsg msg;
	size_t	  i;
	char	  what[96];

	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
	{
		snprintf(what, sizeof(what), "rejects \"%s\"", bad[i]);
		CHECK(!parses(bad[i], &msg), what);
	}

	/* The limits themselves are fine. */

	CHECK(parses("BPTIME/1 REQ 18446744073709551615 4294967295 "
		     "-9223372036854775808",
			      &msg),
			"limits");

	/* Only 'len' bytes count, and a NUL inside them is no end. */

	CHECK(bptimeParseMsg("BPTIME/1 REQ 1 2 34", 18, &msg) == 0 && msg.t1 == 3,
			"length, not NUL");
	CHECK(bptimeParseMsg("BPTIME/1 REQ 1 2 3\0", 19, &msg) < 0,
			"embedded NUL");
}

int main(void)
{
	testRequest();
	testReply();
	testBeacon();
	testMalformed();
	if (failures)
	{
		printf("%d failure(s)\n", failures);
		return 1;
	}

	printf("bptime_msg_test: all passed\n");
	return 0;
}

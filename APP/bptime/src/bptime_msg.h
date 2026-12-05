// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bptime_msg.h: the messages of bptime's time transfer, as they
 * travel in bundle payloads.  Plain C, no ION, so the tests and the
 * fuzzer build with the source dir alone.
 *
 *   BPTIME/1 REQ <session> <seq> <t1>
 *   BPTIME/1 RSP <session> <seq> <t1> <t2> <t3>
 *   BPTIME/1 BCN <seq> <t3> <owlt>
 *
 * The prober sends a request at t1 by its own clock.  The server
 * notes when the request arrived (t2) and when its reply leaves (t3)
 * by its own clock, and echoes session, seq and t1.  A beacon is the
 * server's own: it leaves at t3, at the start of a contact to a node
 * whose clock may be too far off for it to ask, and carries the plan's
 * one-way light time to that node (owlt).  Times are integer
 * nanoseconds of UTC as each node's ION sees it.
 *
 * Every message has exactly one spelling: decimal numbers, single
 * spaces, no leading zeros, no "-0", and nothing after the last
 * number.  Formatting a parsed message gives back the same bytes.
 */

#ifndef BPTIME_MSG_H
#define BPTIME_MSG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The protocol tag that starts every message. */
#define BPTIME_PROTO   "BPTIME/1"

/* Room for the longest message and its terminating NUL. */
#define BPTIME_MSG_MAX 128

typedef enum
{
	BptimeRequest = 1,
	BptimeReply = 2,
	BptimeBeacon = 3
} BptimeMsgType;

typedef struct
{
	BptimeMsgType type;
	uint64_t      session; /* the prober's session */
	uint32_t      seq;     /* request number in the session, from 0;
				  a beacon's: the server's count */
	int64_t	      t1;      /* request sent, prober's clock */
	int64_t	      t2;      /* request received, server's clock */
	int64_t	      t3;      /* reply or beacon sent, server's clock */
	int64_t	      owlt;    /* a beacon's: the plan's light time */
} BptimeMsg;

/*
 * Writes 'msg' to 'buf' as text, NUL-terminated.  A request carries
 * no t2 and t3, a beacon only seq, t3 and owlt.  Returns the length without the NUL, or -1 if the
 * type is unknown or 'size' is too small.
 */
int bptimeFormatMsg(const BptimeMsg *msg, char *buf, size_t size);

/*
 * Parses the 'len' bytes at 'text', which need no NUL.  Returns 0
 * and fills 'msg', or -1 unless they are exactly one well-formed
 * message.
 */
int bptimeParseMsg(const char *text, size_t len, BptimeMsg *msg);

#ifdef __cplusplus
}
#endif

#endif /* BPTIME_MSG_H */

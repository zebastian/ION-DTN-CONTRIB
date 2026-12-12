// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quicmsg_test.c: round-trip unit tests for the QUICCL codec.
 * Built and run via `make check`.
 */

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "quicmsg.h"

static uint8_t buf[512];

static void test_sess_init(void)
{
	const char  *nodeId = "ipn:1.0";
	QuicSessInit in;
	QuicSessInit out;
	int	     n;

	memset(&in, 0, sizeof(in));
	in.keepalive = 30;
	in.segmentMru = 65536;
	in.datagramMru = 1200;
	in.transferMru = 1000000;
	in.nodeId = (const uint8_t *) nodeId;
	in.nodeIdLen = (uint16_t) strlen(nodeId);

	n = quicMsgEncodeSessInit(buf, sizeof(buf), &in);
	assert(n > 0);
	assert(quicMsgType(buf, n) == QMSG_SESS_INIT);
	assert(quicMsgDecodeSessInit(buf, n, &out) == n);
	assert(out.keepalive == 30);
	assert(out.segmentMru == 65536);
	assert(out.datagramMru == 1200);
	assert(out.transferMru == 1000000);
	assert(out.nodeIdLen == in.nodeIdLen);
	assert(memcmp(out.nodeId, nodeId, out.nodeIdLen) == 0);
	assert(out.sessExtLen == 0);

	/* A truncated buffer must report "need more" (0). */
	assert(quicMsgDecodeSessInit(buf, n - 1, &out) == 0);
}

static void test_xfer_segment(void)
{
	QuicXferSegment in;
	QuicXferSegment out;
	int		n;

	memset(&in, 0, sizeof(in));
	in.flags = QMSG_FLAG_START | QMSG_FLAG_END;
	in.segmentId = 1;
	in.totalSegments = 1;
	in.transferId = 0x1122334455667788ULL;
	in.segmentLength = 4096;
	in.bundleLength = 4096;
	in.serviceMode = QMSG_SVC_RELIABLE;

	n = quicMsgEncodeXferSegmentHdr(buf, sizeof(buf), &in);
	assert(n > 0);
	assert(quicMsgDecodeXferSegmentHdr(buf, n, &out) == n);
	assert(out.flags == in.flags);
	assert(out.segmentId == 1);
	assert(out.totalSegments == 1);
	assert(out.transferId == in.transferId);
	assert(out.xferExtLen == 0);
	assert(out.segmentLength == 4096);
	assert(out.bundleLength == 4096);
	assert(out.serviceMode == QMSG_SVC_RELIABLE);

	/*
	 * Without START the 4-octet Transfer Extension Items Length
	 * field is omitted, so the header is 4 octets shorter.
	 */
	in.flags = QMSG_FLAG_END;
	assert(quicMsgEncodeXferSegmentHdr(buf, sizeof(buf), &in) == n - 4);

	/*
	 * Every segment of a bundle after its first comes without START,
	 * and the decoder must not look for that field in it either.
	 */
	assert(quicMsgDecodeXferSegmentHdr(buf, n - 4, &out) == n - 4);
	assert(out.flags == QMSG_FLAG_END && out.xferExtLen == 0);
	assert(out.segmentLength == 4096 && out.bundleLength == 4096);
}

static void test_xfer_ack(void)
{
	QuicXferAck in = { QMSG_FLAG_END, 7, 0xABCDEF01ULL, 13371337ULL };
	QuicXferAck out;
	int	    n;

	n = quicMsgEncodeXferAck(buf, sizeof(buf), &in);
	assert(n > 0);
	assert(quicMsgDecodeXferAck(buf, n, &out) == n);
	assert(out.flags == QMSG_FLAG_END);
	assert(out.segmentId == 7);
	assert(out.transferId == 0xABCDEF01ULL);
	assert(out.ackLength == 13371337ULL);
}

static void test_small_messages(void)
{
	QuicXferRefuse refIn = { QMSG_REFUSE_NO_RESOURCES, 42 };
	QuicXferRefuse refOut;
	QuicSessTerm termIn = { QMSG_TERM_FLAG_REPLY, QMSG_TERM_UNKNOWN, NULL, 0 };
	QuicSessTerm  termOut;
	QuicMsgReject rejIn = { QMSG_KEEPALIVE, QMSG_REJECT_UNEXPECTED };
	QuicMsgReject rejOut;
	int	      n;

	n = quicMsgEncodeXferRefuse(buf, sizeof(buf), &refIn);
	assert(n > 0 && quicMsgDecodeXferRefuse(buf, n, &refOut) == n);
	assert(refOut.reason == QMSG_REFUSE_NO_RESOURCES &&
			refOut.transferId == 42);

	n = quicMsgEncodeKeepalive(buf, sizeof(buf));
	assert(n == 1 && quicMsgType(buf, n) == QMSG_KEEPALIVE);

	n = quicMsgEncodeSessTerm(buf, sizeof(buf), &termIn);
	assert(n > 0 && quicMsgDecodeSessTerm(buf, n, &termOut) == n);
	assert(termOut.flags == QMSG_TERM_FLAG_REPLY);
	assert(termOut.reason == QMSG_TERM_UNKNOWN && termOut.sessExtLen == 0);

	/*
	 * Draft Figure 20: the Reason Code comes before the Rejected
	 * Message Header, and Table 8 numbers the reasons from 0x01.
	 */

	n = quicMsgEncodeMsgReject(buf, sizeof(buf), &rejIn);
	assert(n == 3 && buf[0] == 0x07 && buf[1] == 0x03 && buf[2] == 0x05);
	assert(quicMsgDecodeMsgReject(buf, n, &rejOut) == n);
	assert(rejOut.rejectedType == QMSG_KEEPALIVE);
	assert(rejOut.reason == QMSG_REJECT_UNEXPECTED);
}

static void test_names(void)
{
	assert(strcmp(quicMsgRefuseReasonName(QMSG_REFUSE_COMPLETED),
			       "completed") == 0);
	assert(strcmp(quicMsgRefuseReasonName(QMSG_REFUSE_NOT_ACCEPTABLE),
			       "not acceptable") == 0);
	assert(strcmp(quicMsgRefuseReasonName(0x7f), "unassigned reason") == 0);
	assert(strcmp(quicMsgTypeName(QMSG_XFER_ACK), "XFER_ACK") == 0);
	assert(strcmp(quicMsgTypeName(0x0f), "message of an unknown type") == 0);
	assert(QMSG_REJECT_UNKNOWN == 0x01 && QMSG_REJECT_UNSUPPORTED == 0x02);
	assert(strcmp(quicMsgRejectReasonName(QMSG_REJECT_UNEXPECTED),
			       "unexpected") == 0);
}

static void test_wrong_type(void)
{
	QuicXferAck out;

	/*
	 * A complete message of the wrong type is malformed (-1), not
	 * "need more".
	 */
	assert(quicMsgEncodeKeepalive(buf, sizeof(buf)) == 1);
	assert(quicMsgDecodeXferAck(buf, 1, &out) == -1);
}

/*
 * buf filled with GUARD before an encode shows any octet the encoder
 * writes past its cap.
 */
#define GUARD 0xa5

/*
 * Session extension items, which are opaque to the codec.  A SESS_TERM
 * that carries them is its 7 fixed octets and these 4: 11 octets.
 */
static const uint8_t ext[4] = { 'a', 'b', 'c', 'd' };

static void fillGuard(void)
{
	memset(buf, GUARD, sizeof(buf));
}

static void test_exact_room(void)
{
	QuicXferAck    ack = { QMSG_FLAG_END, 7, 1, 2 };
	QuicXferRefuse ref = { QMSG_REFUSE_COMPLETED, 3 };
	QuicSessTerm   term = { 0, QMSG_TERM_BUSY, ext, sizeof(ext) };

	/*
	 * quicsession.c gives an encoder exactly the room its message
	 * needs: XFER_ACK and XFER_REFUSE their fixed sizes, KEEPALIVE one
	 * octet.  A message that fits exactly is encoded whole, and so is
	 * one whose extension ends exactly at the cap.
	 */
	fillGuard();
	assert(quicMsgEncodeXferAck(buf, QMSG_XFER_ACK_MAX, &ack) ==
			QMSG_XFER_ACK_MAX);
	assert(buf[QMSG_XFER_ACK_MAX] == GUARD);
	fillGuard();
	assert(quicMsgEncodeXferRefuse(buf, QMSG_XFER_REFUSE_MAX, &ref) ==
			QMSG_XFER_REFUSE_MAX);
	assert(buf[QMSG_XFER_REFUSE_MAX] == GUARD);
	fillGuard();
	assert(quicMsgEncodeKeepalive(buf, 1) == 1);
	assert(buf[1] == GUARD);
	fillGuard();
	assert(quicMsgEncodeSessTerm(buf, 11, &term) == 11);
	assert(buf[11] == GUARD);

	/*
	 * One octet less is an error, not a shorter message, whether the
	 * room runs out in a fixed field or in an extension, and nothing
	 * is written past the cap.
	 */
	fillGuard();
	assert(quicMsgEncodeXferAck(buf, QMSG_XFER_ACK_MAX - 1, &ack) == -1);
	assert(buf[QMSG_XFER_ACK_MAX - 1] == GUARD);
	fillGuard();
	assert(quicMsgEncodeSessTerm(buf, 3, &term) == -1);
	assert(buf[3] == GUARD);
	fillGuard();
	assert(quicMsgEncodeSessTerm(buf, 10, &term) == -1);
	assert(buf[10] == GUARD);
}

static void test_extension_past_input(void)
{
	QuicSessTerm in = { 0, QMSG_TERM_BUSY, ext, sizeof(ext) };
	QuicSessTerm out;
	int	     n;

	n = quicMsgEncodeSessTerm(buf, sizeof(buf), &in);
	assert(n == 11);
	assert(quicMsgDecodeSessTerm(buf, n, &out) == n);
	assert(out.sessExtLen == sizeof(ext));
	assert(memcmp(out.sessExt, ext, sizeof(ext)) == 0);

	/*
	 * Extension items that run past the input are not all there yet:
	 * the decoder asks for more (0) rather than consume more octets
	 * than it was given and point sessExt past them.
	 */
	assert(quicMsgDecodeSessTerm(buf, n - 1, &out) == 0);
}

int main(void)
{
	test_sess_init();
	test_xfer_segment();
	test_xfer_ack();
	test_small_messages();
	test_names();
	test_wrong_type();
	test_exact_room();
	test_extension_past_input();
	return 0;
}

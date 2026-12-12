// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* zclcodec_test.c: unit tests for the zcl codec (no ION). */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zclcodec.h"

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

/* Test bundles */

#define MAXB 64

/*
 * Bundle i: telemetry-like text, so it compresses, with its index
 * in front so every one is distinct.
 */
static size_t makeBundle(int i, unsigned char *buf, size_t cap)
{
	int    n;
	size_t len;

	n = snprintf((char *) buf, cap,
			"#%05d ipn:10.1 -> ipn:20.1 temp=%d volt=%d.%02d mode=NOMINAL ",
			i, 20 + i % 7, 3, i % 100);
	len = (size_t) n;
	while (len + 16 < cap && len < (size_t) (80 + (i * 37) % 900))
	{
		buf[len] = (unsigned char) ('a' + (i + len) % 26);
		len++;
	}

	return len;
}

typedef struct
{
	int count;
	int seen[1000]; /* times bundle i arrived */
	int order[1000];
	int bad;
	int failEvery;	/* refuse bundle i if i % failEvery == 0 */
} Sink;

static int sinkEmit(void *ctx, const unsigned char *bundle, size_t len)
{
	Sink	     *sk = (Sink *) ctx;
	unsigned char want[2048];
	char	      num[6];
	int	      i;

	/*
	 * The bundle is not NUL-terminated, so its index is copied
	 * out before sscanf reads it.
	 */
	if (len < 7 || bundle[0] != '#')
	{
		sk->bad++;
		return 0;
	}

	memcpy(num, bundle + 1, 5);
	num[5] = '\0';
	if (sscanf(num, "%5d", &i) != 1 || i < 0 || i >= 1000)
	{
		sk->bad++;
		return 0;
	}

	if (makeBundle(i, want, sizeof want) != len ||
			memcmp(want, bundle, len) != 0)
	{
		sk->bad++;
		return 0;
	}

	if (sk->failEvery > 0 && i % sk->failEvery == 0)
	{
		return -1;
	}

	sk->seen[i]++;
	if (sk->count < 1000)
	{
		sk->order[sk->count] = i;
	}

	sk->count++;
	return 0;
}

/* Carrier list */

typedef struct
{
	unsigned char *data[512];
	size_t	       len[512];
	int	       first[512]; /* first bundle in carrier */
	int	       n;
} Carriers;

static void freeCarriers(Carriers *c)
{
	int i;

	for (i = 0; i < c->n; i++)
	{
		free(c->data[i]);
	}

	c->n = 0;
}

/*
 * Encodes bundles [0, count) cutting a carrier every 'perCarrier'
 * bundles and ending a chunk every 'perChunk' carriers, with a zstd
 * window of 2^windowLog bytes (0: zstd's default).
 */
static void encodeWindow(Carriers *c, int count, int perCarrier, int perChunk,
		uint64_t streamId, int windowLog)
{
	ZclEnc	       enc;
	unsigned char  b[2048];
	unsigned char *carrier;
	size_t	       len;
	size_t	       blen;
	int	       i;
	int	       inCarrier = 0;
	int	       carriersInChunk = 0;
	int	       first = 0;

	memset(c, 0, sizeof(Carriers));
	CHECK(zclEncInit(&enc, 3, windowLog, streamId) == 0, "encoder init");
	for (i = 0; i < count; i++)
	{
		blen = makeBundle(i, b, sizeof b);
		CHECK(zclEncAdd(&enc, b, blen) == 0, "add bundle");
		if (++inCarrier == perCarrier || i == count - 1)
		{
			int end = (++carriersInChunk == perChunk ||
					i == count - 1);

			CHECK(zclEncCut(&enc, end, &carrier, &len) == 1, "cut");
			c->data[c->n] = carrier;
			c->len[c->n] = len;
			c->first[c->n] = first;
			c->n++;
			first = i + 1;
			inCarrier = 0;
			if (end)
			{
				carriersInChunk = 0;
			}
		}
	}

	CHECK(zclEncCut(&enc, 0, &carrier, &len) == 0, "nothing to cut");
	zclEncFree(&enc);
}

static void encode(Carriers *c, int count, int perCarrier, int perChunk,
		uint64_t streamId)
{
	encodeWindow(c, count, perCarrier, perChunk, streamId, 0);
}

static ZclRx *newRx(Sink *sk, unsigned int reorderMs)
{
	ZclRxLimits lim;

	memset(sk, 0, sizeof(Sink));
	zclRxDefaults(&lim);
	lim.reorderMs = reorderMs;
	return zclRxNew(&lim, sinkEmit, sk);
}

/* Feeds all of 'c', in order, to a new receiver with 'lim'. */
static void feed(const Carriers *c, const ZclRxLimits *lim, Sink *sk,
		ZclRxStats *st)
{
	ZclRx *rx;
	int    i;

	memset(sk, 0, sizeof(Sink));
	memset(st, 0, sizeof(ZclRxStats));
	rx = zclRxNew(lim, sinkEmit, sk);
	CHECK(rx != NULL, "receiver");
	if (rx == NULL)
	{
		return;
	}

	for (i = 0; i < c->n; i++)
	{
		zclRxCarrier(rx, c->data[i], c->len[i], 0);
	}

	zclRxGetStats(rx, st);
	zclRxFree(rx);
}

/* Feeds carriers [from, to) of 'c' to 'rx'. */
static void feedRange(ZclRx *rx, const Carriers *c, int from, int to)
{
	int i;

	for (i = from; i < to; i++)
	{
		zclRxCarrier(rx, c->data[i], c->len[i], 0);
	}
}

/* Puts a fresh CRC into a carrier that a test has changed. */
static void reseal(unsigned char *carrier, size_t len)
{
	uint32_t crc;

	crc = zclCrc32c(0, carrier, 32);
	crc = zclCrc32c(crc, carrier + ZCL_HDR_LEN, len - ZCL_HDR_LEN);
	carrier[32] = (unsigned char) (crc >> 24);
	carrier[33] = (unsigned char) (crc >> 16);
	carrier[34] = (unsigned char) (crc >> 8);
	carrier[35] = (unsigned char) crc;
}

/* Tests */

static void testHeader(void)
{
	unsigned char buf[ZCL_HDR_LEN + 3] = { 0 };
	ZclHeader     h = { ZCL_FLAG_END, 0x0102030405060708ull, 42, 7, 3 };
	ZclHeader     g;

	memcpy(buf + ZCL_HDR_LEN, "abc", 3);
	zclHeaderPut(buf, &h, buf + ZCL_HDR_LEN);
	CHECK(zclHeaderGet(buf, sizeof buf, &g) == 0, "header round trip");
	CHECK(g.flags == h.flags && g.streamId == h.streamId && g.chunkId == 42 &&
					g.seq == 7 && g.length == 3,
			"header fields");
	CHECK(zclHeaderGet(buf, sizeof buf - 1, &g) < 0, "short carrier");
	buf[ZCL_HDR_LEN + 1] ^= 1;
	CHECK(zclHeaderGet(buf, sizeof buf, &g) < 0, "payload CRC");
	buf[ZCL_HDR_LEN + 1] ^= 1;

	/*
	 * The CRC covers the header as well, so each field below is
	 * changed with the CRC put right after it: only the check of
	 * that field can refuse the carrier.
	 */

	reseal(buf, sizeof buf);
	CHECK(zclHeaderGet(buf, sizeof buf, &g) == 0, "resealed carrier");
	buf[5] = 1;
	reseal(buf, sizeof buf);
	CHECK(zclHeaderGet(buf, sizeof buf, &g) < 0, "reserved bits");
	buf[5] = 0;
	buf[4] = 2;
	reseal(buf, sizeof buf);
	CHECK(zclHeaderGet(buf, sizeof buf, &g) < 0, "unknown flag");
	buf[4] = ZCL_FLAG_END;
	buf[0] ^= 1;
	reseal(buf, sizeof buf);
	CHECK(zclHeaderGet(buf, sizeof buf, &g) < 0, "magic");

	/* CRC-32C check value. */
	CHECK(zclCrc32c(0, (const unsigned char *) "123456789", 9) == 0xe3069283,
			"crc32c check value");
}

static void testLargestCarrier(void)
{
	size_t	       len = ZCL_HDR_LEN + ZCL_MAX_CARRIER;
	unsigned char *buf = calloc(1, len + 1);
	ZclHeader      h = { 0, 1, 0, 0, ZCL_MAX_CARRIER };
	ZclHeader      g;

	CHECK(buf != NULL, "alloc");
	if (buf == NULL)
	{
		return;
	}

	zclHeaderPut(buf, &h, buf + ZCL_HDR_LEN);
	CHECK(zclHeaderGet(buf, len, &g) == 0, "largest carrier");
	h.length++;
	zclHeaderPut(buf, &h, buf + ZCL_HDR_LEN);
	CHECK(zclHeaderGet(buf, len + 1, &g) < 0, "one byte too large");
	free(buf);
}

static void testRoundTrip(void)
{
	Carriers   c;
	Sink	   sk;
	ZclRx	  *rx = newRx(&sk, 1000);
	ZclRxStats st;
	size_t	   in = 0;
	size_t	   out = 0;
	int	   i;

	encode(&c, 300, 10, 4, 1);
	for (i = 0; i < c.n; i++)
	{
		out += c.len[i];
		CHECK(zclRxCarrier(rx, c.data[i], c.len[i], 0) == 0, "accept");
	}

	for (i = 0; i < 300; i++)
	{
		unsigned char b[2048];

		in += makeBundle(i, b, sizeof b);
	}

	CHECK(sk.count == 300 && sk.bad == 0, "all bundles delivered");
	for (i = 0; i < 300; i++)
	{
		CHECK(sk.order[i] == i, "in order");
	}

	zclRxGetStats(rx, &st);
	CHECK(st.chunksDone == 8, "8 chunks completed");
	CHECK(st.carriersIn == (uint64_t) c.n && st.carriersBad == 0 &&
					st.carriersStale == 0 &&
					st.carriersDropped == 0,
			"every carrier taken");
	CHECK(st.bytesIn == out - (size_t) c.n * ZCL_HDR_LEN,
			"zstd bytes counted");
	CHECK(st.bundlesOut == 300 && st.bytesOut == in && st.emitFailed == 0,
			"bundles counted");
	CHECK(st.chunksLost == 0 && st.chunksCorrupt == 0 &&
					st.streamsEvicted == 0,
			"nothing lost");
	CHECK(out < in / 3, "compresses");
	printf("round trip: %zu bytes of bundles in %zu bytes of carriers\n",
			in, out);
	zclRxFree(rx);
	freeCarriers(&c);
}

static void testReorder(void)
{
	Carriers   c;
	Sink	   sk;
	ZclRx	  *rx = newRx(&sk, 1000);
	ZclRxStats st;
	int	   order[64];
	int	   i;

	encode(&c, 200, 10, 5, 2); /* 20 carriers, 4 chunks */
	for (i = 0; i < c.n; i++)
	{
		order[i] = i;
	}

	/* Swap neighbours and move whole chunks around. */
	for (i = 0; i + 1 < c.n; i += 2)
	{
		int t = order[i];

		order[i] = order[i + 1];
		order[i + 1] = t;
	}

	for (i = 0; i < 5; i++)
	{
		int t = order[i];

		order[i] = order[i + 10];
		order[i + 10] = t;
	}

	/*
	 * Each carrier comes twice.  The copy is stale whether the
	 * original still waits in the buffer or is decoded already.
	 */

	for (i = 0; i < c.n; i++)
	{
		zclRxCarrier(rx, c.data[order[i]], c.len[order[i]], 10);
		zclRxCarrier(rx, c.data[order[i]], c.len[order[i]], 10);
	}

	CHECK(sk.count == 200 && sk.bad == 0, "reordered: all delivered");
	for (i = 0; i < 200; i++)
	{
		CHECK(sk.seen[i] == 1, "reordered: each once");
	}

	zclRxGetStats(rx, &st);
	CHECK(st.carriersStale == (uint64_t) c.n, "reordered: each copy stale");
	zclRxFree(rx);
	freeCarriers(&c);
}

static void testLoss(void)
{
	Carriers   c;
	Sink	   sk;
	ZclRx	  *rx = newRx(&sk, 500);
	ZclRxStats st;
	int	   lost = 7;	   /* chunk 1, seq 2 */
	int	   i;

	encode(&c, 200, 10, 5, 3); /* 20 carriers, 4 chunks */
	for (i = 0; i < c.n; i++)
	{
		if (i != lost)
		{
			zclRxCarrier(rx, c.data[i], c.len[i], 100);
		}
	}

	/*
	 * Chunk 1 waits for its missing carrier until the timeout;
	 * chunks 2 and 3 wait behind it.
	 */

	CHECK(sk.count == 70, "before timeout: chunk 0 and head of 1");
	zclRxTick(rx, 400);
	CHECK(sk.count == 70, "still waiting");
	zclRxTick(rx, 600);
	CHECK(sk.count == 170, "after timeout: chunks 2, 3 delivered");
	for (i = 0; i < 200; i++)
	{
		int want = (i >= 70 && i < 100) ? 0 : 1;

		CHECK(sk.seen[i] == want, "rest of the lost chunk is gone");
	}

	zclRxGetStats(rx, &st);
	CHECK(st.chunksLost == 1 && st.chunksDone == 3, "one chunk lost");
	CHECK(st.carriersDropped == 2, "its last two carriers dropped undecoded");

	/* The lost carrier turning up late changes nothing. */
	zclRxCarrier(rx, c.data[lost], c.len[lost], 700);
	CHECK(sk.count == 170, "late carrier ignored");
	zclRxFree(rx);
	freeCarriers(&c);
}

static void testQueuedGaps(void)
{
	Carriers   c;
	Sink	   sk;
	ZclRx	  *rx = newRx(&sk, 500);
	ZclRxStats st;
	int	   i;

	/*
	 * Chunks 1 and 2 each lose a carrier.  Both gaps are older
	 * than the timeout at the same tick, so both are given up
	 * then - not one per timeout.
	 */

	encode(&c, 200, 10, 5, 10); /* 20 carriers, 4 chunks */
	for (i = 0; i < c.n; i++)
	{
		if (i != 7 && i != 12)
		{
			zclRxCarrier(rx, c.data[i], c.len[i], 0);
		}
	}

	CHECK(sk.count == 70, "waiting at the first gap");
	zclRxTick(rx, 500);
	CHECK(sk.count == 140, "both gaps given up in one tick");
	zclRxGetStats(rx, &st);
	CHECK(st.chunksLost == 2 && st.chunksDone == 2, "two chunks lost");
	zclRxFree(rx);
	freeCarriers(&c);
}

static void testLostStart(void)
{
	Carriers c;
	Sink	 sk;
	ZclRx	*rx = newRx(&sk, 500);
	int	 i;

	encode(&c, 200, 10, 5, 4);
	for (i = 0; i < c.n; i++)
	{
		if (i != 5) /* chunk 1, seq 0 */
		{
			zclRxCarrier(rx, c.data[i], c.len[i], 0);
		}
	}

	CHECK(sk.count == 50, "chunk 0 only");
	zclRxTick(rx, 1000);
	CHECK(sk.count == 150, "chunks 2, 3 after timeout");
	zclRxFree(rx);
	freeCarriers(&c);
}

static void testCorruptAndDup(void)
{
	Carriers   c;
	Sink	   sk;
	ZclRx	  *rx = newRx(&sk, 500);
	ZclRxStats st;
	int	   i;

	encode(&c, 100, 10, 5, 5); /* 10 carriers, 2 chunks */
	c.data[2][ZCL_HDR_LEN + 3] ^= 0x40;
	for (i = 0; i < c.n; i++)
	{
		zclRxCarrier(rx, c.data[i], c.len[i], 0);
		zclRxCarrier(rx, c.data[i], c.len[i], 0);
	}

	zclRxTick(rx, 1000);
	zclRxGetStats(rx, &st);
	CHECK(st.carriersBad == 2, "CRC catches corruption");
	CHECK(sk.count == 70, "chunk 0 up to the bad carrier, chunk 1");
	CHECK(st.carriersStale >= 8, "duplicates dropped");
	for (i = 0; i < 100; i++)
	{
		CHECK(sk.seen[i] <= 1, "no bundle twice");
	}

	zclRxFree(rx);
	freeCarriers(&c);
}

static void testStreams(void)
{
	Carriers    a;
	Carriers    b;
	Carriers    c;
	Sink	    sk;
	ZclRx	   *rx = newRx(&sk, 500);
	ZclRxLimits lim;
	ZclRxStats  st;
	int	    i;

	/* A restarted sender: same chunk numbers, new stream id. */

	encode(&a, 50, 10, 5, 6);
	encode(&b, 50, 10, 5, 7);
	for (i = 0; i < a.n; i++)
	{
		zclRxCarrier(rx, a.data[i], a.len[i], 0);
	}

	for (i = 0; i < b.n; i++)
	{
		zclRxCarrier(rx, b.data[i], b.len[i], 0);
	}

	CHECK(sk.count == 100, "both streams delivered");
	zclRxFree(rx);

	/* Two senders at once, with room for just the two of them. */

	memset(&sk, 0, sizeof sk);
	zclRxDefaults(&lim);
	lim.maxStreams = 2;
	rx = zclRxNew(&lim, sinkEmit, &sk);
	for (i = 0; i < a.n; i++)
	{
		zclRxCarrier(rx, a.data[i], a.len[i], 0);
		zclRxCarrier(rx, b.data[i], b.len[i], 0);
	}

	zclRxGetStats(rx, &st);
	CHECK(sk.count == 100 && st.streamsEvicted == 0, "interleaved streams");
	zclRxFree(rx);

	/*
	 * A third sender takes the place of the one heard from least
	 * recently, and what that one had buffered is dropped.  Here
	 * both were heard from since they began, a before b.
	 */

	encode(&c, 50, 10, 5, 13);
	memset(&sk, 0, sizeof sk);
	rx = zclRxNew(&lim, sinkEmit, &sk);
	feedRange(rx, &a, 0, 1);
	feedRange(rx, &b, 0, 1);
	feedRange(rx, &a, 2, 3); /* waits for a1 */
	feedRange(rx, &b, 1, 2);
	feedRange(rx, &c, 0, c.n);
	feedRange(rx, &b, 2, b.n);
	zclRxGetStats(rx, &st);
	CHECK(sk.count == 10 + 50 + 50, "the head of a, b, c delivered");
	CHECK(st.streamsEvicted == 1 && st.carriersDropped == 1, "a evicted");
	zclRxFree(rx);

	/* Here a was not heard from since it began. */

	memset(&sk, 0, sizeof sk);
	rx = zclRxNew(&lim, sinkEmit, &sk);
	feedRange(rx, &a, 0, 1);
	feedRange(rx, &b, 0, 2);
	feedRange(rx, &c, 0, c.n);
	feedRange(rx, &b, 2, b.n);
	zclRxGetStats(rx, &st);
	CHECK(sk.count == 10 + 50 + 50 && st.streamsEvicted == 1 &&
					st.carriersDropped == 0,
			"a evicted, not heard from since it began");
	zclRxFree(rx);
	freeCarriers(&a);
	freeCarriers(&b);
	freeCarriers(&c);
}

static void testLimits(void)
{
	Carriers    c;
	Sink	    sk;
	ZclRxLimits lim;
	ZclRx	   *rx;
	ZclRxStats  st;
	int	    i;

	memset(&sk, 0, sizeof sk);
	zclRxDefaults(&lim);
	lim.maxBundle = 500; /* some bundles are larger */
	rx = zclRxNew(&lim, sinkEmit, &sk);
	encode(&c, 40, 10, 2, 8);
	for (i = 0; i < c.n; i++)
	{
		zclRxCarrier(rx, c.data[i], c.len[i], 0);
	}

	zclRxGetStats(rx, &st);
	CHECK(st.chunksCorrupt >= 1, "oversized record refused");
	CHECK(sk.bad == 0, "nothing wrong delivered");
	zclRxFree(rx);

	freeCarriers(&c);

	/*
	 * A full reorder buffer forces the gap without waiting
	 * for the timeout.
	 */

	memset(&sk, 0, sizeof sk);
	zclRxDefaults(&lim);
	lim.maxCarriers = 3;
	rx = zclRxNew(&lim, sinkEmit, &sk);
	encode(&c, 100, 10, 2, 9); /* 10 carriers, 5 chunks */
	for (i = 0; i < c.n; i++)
	{
		if (i != 1)	   /* chunk 0, seq 1 lost */
		{
			zclRxCarrier(rx, c.data[i], c.len[i], 0);
		}
	}

	CHECK(sk.count == 90, "overflow skips the stuck chunk");
	zclRxFree(rx);
	freeCarriers(&c);
}

static void testChunkOut(void)
{
	Carriers    c;
	Sink	    sk;
	ZclRxLimits lim;
	ZclRxStats  st;
	uint64_t    total = 0;
	int	    i;

	/*
	 * maxChunkOut bounds what one chunk decompresses to.  A chunk
	 * of exactly that size passes; with a byte less its second
	 * carrier is refused, although each carrier alone would fit.
	 */

	encode(&c, 20, 10, 2, 11); /* 2 carriers, 1 chunk */
	for (i = 0; i < 20; i++)
	{
		unsigned char b[2048];

		total += ZCL_REC_HDR_LEN + makeBundle(i, b, sizeof b);
	}

	zclRxDefaults(&lim);
	lim.maxChunkOut = total;
	feed(&c, &lim, &sk, &st);
	CHECK(sk.count == 20 && st.chunksDone == 1 && st.chunksCorrupt == 0,
			"chunk at the limit");
	lim.maxChunkOut = total - 1;
	feed(&c, &lim, &sk, &st);
	CHECK(sk.count == 10 && st.chunksDone == 0 && st.chunksCorrupt == 1,
			"chunk over the limit");
	freeCarriers(&c);
}

static void testWindow(void)
{
	Carriers    c;
	Sink	    sk;
	ZclRxLimits lim;
	ZclRxStats  st;

	/*
	 * windowLogMax bounds the zstd window, and so the memory of
	 * each stream; a sender's windowLog must fit within it.
	 */

	zclRxDefaults(&lim);
	lim.windowLogMax = 10;
	encodeWindow(&c, 20, 10, 2, 15, 10);
	feed(&c, &lim, &sk, &st);
	CHECK(sk.count == 20 && st.chunksCorrupt == 0, "window within the limit");
	freeCarriers(&c);
	encodeWindow(&c, 20, 10, 2, 16, 11);
	feed(&c, &lim, &sk, &st);
	CHECK(sk.count == 0 && st.chunksCorrupt == 1, "window over the limit");
	freeCarriers(&c);
}

/*
 * Big bundle k: pseudo-random, so it does not compress, and larger
 * than zstd's 128 KiB buffers, so the encoder's output grows several
 * times and the receiver takes each record in pieces.
 */

#define BIG_CAP 310000

static size_t makeBig(int k, unsigned char *buf)
{
	uint32_t x = 0x9e3779b9u + (uint32_t) k;
	size_t	 len = 300000 + 1000 * (size_t) k;
	size_t	 i;

	for (i = 0; i < len; i++)
	{
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		buf[i] = (unsigned char) x;
	}

	return len;
}

typedef struct
{
	unsigned char *want;
	int	       count;
	int	       bad;
} BigSink;

static int bigEmit(void *ctx, const unsigned char *bundle, size_t len)
{
	BigSink *sk = (BigSink *) ctx;

	if (len != makeBig(sk->count, sk->want) ||
			memcmp(sk->want, bundle, len) != 0)
	{
		sk->bad++;
	}

	sk->count++;
	return 0;
}

static void testBigBundles(void)
{
	ZclEnc	       enc;
	ZclRxLimits    lim;
	ZclRx	      *rx;
	ZclRxStats     st;
	BigSink	       sk = { NULL, 0, 0 };
	unsigned char *b = malloc(BIG_CAP);
	unsigned char *carrier;
	size_t	       len;
	uint64_t       total = 0;
	int	       k;

	sk.want = malloc(BIG_CAP);
	zclRxDefaults(&lim);
	rx = zclRxNew(&lim, bigEmit, &sk);
	CHECK(b != NULL && sk.want != NULL && rx != NULL, "alloc");
	if (b == NULL || sk.want == NULL || rx == NULL)
	{
		zclRxFree(rx);
		free(sk.want);
		free(b);
		return;
	}

	/* Bundle 0 in one carrier, 1 and 2 in one that ends the chunk. */

	CHECK(zclEncInit(&enc, 3, 0, 12) == 0, "init");
	for (k = 0; k < 3; k++)
	{
		len = makeBig(k, b);
		total += len;
		CHECK(zclEncAdd(&enc, b, len) == 0, "add big bundle");
		if (k != 1)
		{
			CHECK(zclEncCut(&enc, k == 2, &carrier, &len) == 1,
					"cut");
			CHECK(len > 300000, "random data does not compress");
			CHECK(zclRxCarrier(rx, carrier, len, 0) == 0, "accept");
			free(carrier);
		}
	}

	zclEncFree(&enc);
	zclRxGetStats(rx, &st);
	CHECK(sk.count == 3 && sk.bad == 0, "big bundles delivered");
	CHECK(st.bundlesOut == 3 && st.bytesOut == total && st.chunksDone == 1,
			"big bundles counted");
	zclRxFree(rx);
	free(sk.want);
	free(b);
}

static void testEmitFailed(void)
{
	Carriers   c;
	Sink	   sk;
	ZclRx	  *rx = newRx(&sk, 500);
	ZclRxStats st;
	uint64_t   bytes = 0;
	int	   i;

	/* A bundle the emit function refuses is lost alone. */

	sk.failEvery = 3;
	encode(&c, 30, 10, 3, 14);
	for (i = 0; i < c.n; i++)
	{
		zclRxCarrier(rx, c.data[i], c.len[i], 0);
	}

	for (i = 0; i < 30; i++)
	{
		unsigned char b[2048];

		if (i % 3 != 0)
		{
			bytes += makeBundle(i, b, sizeof b);
		}
	}

	zclRxGetStats(rx, &st);
	CHECK(sk.count == 20 && st.emitFailed == 10, "refused bundles counted");
	CHECK(st.bundlesOut == 20 && st.bytesOut == bytes && st.chunksDone == 1,
			"the others delivered");
	zclRxFree(rx);
	freeCarriers(&c);
}

static void testAbort(void)
{
	ZclEnc	       enc;
	unsigned char  b[2048];
	unsigned char *carrier;
	size_t	       len;
	ZclHeader      h;
	Sink	       sk;
	ZclRx	      *rx;

	CHECK(zclEncInit(&enc, 1, 0, 9) == 0, "init");
	CHECK(zclEncAdd(&enc, b, makeBundle(0, b, sizeof b)) == 0, "add");
	zclEncAbort(&enc); /* nothing sent: keep id */
	CHECK(zclEncAdd(&enc, b, makeBundle(1, b, sizeof b)) == 0, "add");
	CHECK(zclEncCut(&enc, 0, &carrier, &len) == 1, "cut");
	CHECK(zclHeaderGet(carrier, len, &h) == 0 && h.chunkId == 0 && h.seq == 0,
			"chunk 0 kept");
	free(carrier);
	zclEncAbort(&enc); /* partly sent: next id */
	CHECK(zclEncAdd(&enc, b, makeBundle(2, b, sizeof b)) == 0, "add");
	CHECK(zclEncCut(&enc, 1, &carrier, &len) == 1, "cut");
	CHECK(zclHeaderGet(carrier, len, &h) == 0 && h.chunkId == 1 &&
					h.seq == 0 && h.flags == ZCL_FLAG_END,
			"chunk 1 started");
	free(carrier);

	/* An idle chunk can be ended with nothing pending. */
	CHECK(zclEncAdd(&enc, b, makeBundle(3, b, sizeof b)) == 0, "add");
	CHECK(zclEncCut(&enc, 0, &carrier, &len) == 1, "cut");
	free(carrier);
	CHECK(zclEncCut(&enc, 0, &carrier, &len) == 0, "nothing pending");
	CHECK(zclEncCut(&enc, 1, &carrier, &len) == 1, "end idle chunk");
	CHECK(zclHeaderGet(carrier, len, &h) == 0 && h.seq == 1 &&
					h.flags == ZCL_FLAG_END,
			"END carrier");
	free(carrier);
	zclEncFree(&enc);

	/* What is sent after an abort decodes without the aborted bundle. */

	CHECK(zclEncInit(&enc, 1, 0, 9) == 0, "init");
	CHECK(zclEncAdd(&enc, b, makeBundle(0, b, sizeof b)) == 0, "add");
	zclEncAbort(&enc);
	CHECK(zclEncAdd(&enc, b, makeBundle(1, b, sizeof b)) == 0, "add");
	CHECK(zclEncCut(&enc, 1, &carrier, &len) == 1, "cut");
	rx = newRx(&sk, 500);
	zclRxCarrier(rx, carrier, len, 0);
	CHECK(sk.count == 1 && sk.seen[1] == 1 && sk.bad == 0,
			"only the bundle after the abort");
	zclRxFree(rx);
	free(carrier);
	zclEncFree(&enc);
}

static void testEncCounters(void)
{
	ZclEnc	       enc;
	unsigned char  b[2048];
	unsigned char *carrier;
	size_t	       len;
	size_t	       l0;
	size_t	       l1;
	size_t	       l2;

	/*
	 * zclo cuts a carrier by pendingIn and ends a chunk by
	 * chunkIn, so both must count what was added.
	 */

	CHECK(zclEncInit(&enc, 1, 0, 9) == 0, "init");
	l0 = makeBundle(0, b, sizeof b);
	CHECK(zclEncAdd(&enc, b, l0) == 0, "add");
	l1 = makeBundle(1, b, sizeof b);
	CHECK(zclEncAdd(&enc, b, l1) == 0, "add");
	CHECK(enc.pendingIn == l0 + l1 && enc.chunkIn == l0 + l1, "two added");
	CHECK(zclEncCut(&enc, 0, &carrier, &len) == 1, "cut");
	free(carrier);
	CHECK(enc.pendingIn == 0 && enc.chunkIn == l0 + l1, "after a cut");
	l2 = makeBundle(2, b, sizeof b);
	CHECK(zclEncAdd(&enc, b, l2) == 0, "add");
	CHECK(enc.pendingIn == l2 && enc.chunkIn == l0 + l1 + l2, "one more");
	CHECK(zclEncCut(&enc, 1, &carrier, &len) == 1, "cut");
	free(carrier);
	CHECK(enc.pendingIn == 0 && enc.chunkIn == 0 && !enc.inChunk,
			"after the end of the chunk");
	CHECK(zclEncAdd(&enc, b, l2) == 0, "add");
	zclEncAbort(&enc);
	CHECK(enc.pendingIn == 0 && enc.chunkIn == 0 && !enc.inChunk,
			"after an abort");
	zclEncFree(&enc);
}

/* Bundle inspection */

/* A tiny CBOR writer for building test bundles. */
typedef struct
{
	unsigned char b[512];
	size_t	      n;
} Buf;

static void put(Buf *w, unsigned char c)
{
	if (w->n < sizeof w->b)
	{
		w->b[w->n++] = c;
	}
}

static void head(Buf *w, int major, uint64_t v)
{
	int bytes;
	int i;

	if (v < 24)
	{
		put(w, (unsigned char) ((major << 5) | v));
		return;
	}

	bytes = v < 0x100 ? 1 : v < 0x10000 ? 2 : v < 0x100000000ULL ? 4 : 8;
	put(w,
			(unsigned char) ((major << 5) |
					(bytes == 1 ? 24 :
									bytes == 2 ?
						      25 :
									bytes == 4 ?
						      26 :
						      27)));
	for (i = bytes - 1; i >= 0; i--)
	{
		put(w, (unsigned char) (v >> (8 * i)));
	}
}

static void ipnEid(Buf *w, uint64_t node, uint64_t service)
{
	head(w, 4, 2);
	head(w, 0, 2);
	head(w, 4, 2);
	head(w, 0, node);
	head(w, 0, service);
}

/* Appends a canonical block with 'data' as its content. */
static void block(Buf *w, uint64_t type, uint64_t number, const Buf *data, int crc)
{
	size_t i;

	head(w, 4, crc ? 6 : 5);
	head(w, 0, type);
	head(w, 0, number);
	head(w, 0, 0);
	head(w, 0, crc ? 1 : 0);
	head(w, 2, data->n);
	for (i = 0; i < data->n; i++)
	{
		put(w, data->b[i]);
	}

	if (crc)
	{
		head(w, 2, 2);
		put(w, 0xab);
		put(w, 0xcd);
	}
}

/*
 * A bundle from ipn:1.1 to ipn:20.1: primary block (with CRC and
 * fragment fields when asked), then the given blocks, a payload
 * and the break.
 */
static void bundle(Buf *w, uint64_t creation, uint64_t lifetime, int fragment,
		int ageMs, int priority)
{
	Buf data;

	memset(w, 0, sizeof *w);
	put(w, 0x9f);
	head(w, 4, 8 + (fragment ? 2 : 0) + 1);
	head(w, 0, 7);
	head(w, 0, fragment ? 1 : 0);
	head(w, 0, 1); /* CRC-16 */
	ipnEid(w, 20, 1);
	ipnEid(w, 1, 1);
	ipnEid(w, 1, 1);
	head(w, 4, 2);
	head(w, 0, creation);
	head(w, 0, 42);
	head(w, 0, lifetime);
	if (fragment)
	{
		head(w, 0, 1000);
		head(w, 0, 5000);
	}

	head(w, 2, 2);
	put(w, 0x12);
	put(w, 0x34);
	if (ageMs >= 0)
	{
		memset(&data, 0, sizeof data);
		head(&data, 0, (uint64_t) ageMs);
		block(w, ZCL_AGE_BLOCK, 2, &data, 0);
	}

	if (priority >= 0)
	{
		memset(&data, 0, sizeof data);
		head(&data, 4, 4);
		head(&data, 0, 0);
		head(&data, 0, (uint64_t) priority);
		head(&data, 0, 0);
		head(&data, 0, 8020844);
		block(w, ZCL_QOS_BLOCK, 3, &data, 1);
	}

	memset(&data, 0, sizeof data);
	put(&data, 'h');
	put(&data, 'i');
	block(w, 1, 1, &data, 0);
	put(w, 0xff);
}

static void testBundleInfo(void)
{
	ZclBundleInfo info;
	Buf	      w;
	size_t	      n;

	bundle(&w, 815000000000ULL, 3600000, 0, -1, 2);
	CHECK(zclBundleInfo(w.b, w.n, &info) == 0, "plain bundle");
	CHECK(info.creationMs == 815000000000ULL, "creation time");
	CHECK(info.lifetimeMs == 3600000, "lifetime");
	CHECK(!info.hasAge, "no age block");
	CHECK(info.priority == 2, "QoS priority");

	bundle(&w, 815000000000ULL, 86400000ULL * 400, 1, -1, -1);
	CHECK(zclBundleInfo(w.b, w.n, &info) == 0, "fragment");
	CHECK(info.lifetimeMs == 86400000ULL * 400, "long lifetime");
	CHECK(info.priority == -1, "no QoS block");

	bundle(&w, 0, 60000, 0, 5000, 0);
	CHECK(zclBundleInfo(w.b, w.n, &info) == 0, "no clock");
	CHECK(info.creationMs == 0 && info.hasAge && info.ageMs == 5000,
			"age block");
	CHECK(info.priority == 0, "bulk");

	/* Anything cut short, or not a bundle, is refused. */

	bundle(&w, 815000000000ULL, 3600000, 0, 5000, 1);
	for (n = 0; n < w.n; n++)
	{
		if (zclBundleInfo(w.b, n, &info) == 0)
		{
			CHECK(0, "truncated bundle accepted");
			break;
		}
	}

	w.b[0] = 0x9e;
	CHECK(zclBundleInfo(w.b, w.n, &info) < 0, "not an indefinite array");
	bundle(&w, 815000000000ULL, 3600000, 0, -1, -1);
	w.b[2] = 6; /* Version 6. */
	CHECK(zclBundleInfo(w.b, w.n, &info) < 0, "BPv6 refused");
	CHECK(zclBundleInfo(NULL, 0, &info) < 0, "nothing");

	/* A QoS block that is not ION's shape is ignored. */

	{
		Buf data;

		memset(&w, 0, sizeof w);
		bundle(&w, 815000000000ULL, 3600000, 0, -1, -1);
		w.n--; /* Drop the break. */
		memset(&data, 0, sizeof data);
		head(&data, 4, 4);
		head(&data, 0, 0);
		head(&data, 0, 9); /* No such priority. */
		head(&data, 0, 0);
		head(&data, 0, 0);
		block(&w, ZCL_QOS_BLOCK, 3, &data, 0);
		put(&w, 0xff);
		CHECK(zclBundleInfo(w.b, w.n, &info) == 0 && info.priority == -1,
				"odd QoS ignored");
	}
}

int main(void)
{
	testHeader();
	testLargestCarrier();
	testBundleInfo();
	testRoundTrip();
	testReorder();
	testLoss();
	testQueuedGaps();
	testLostStart();
	testCorruptAndDup();
	testStreams();
	testLimits();
	testChunkOut();
	testWindow();
	testBigBundles();
	testEmitFailed();
	testAbort();
	testEncCounters();
	if (failures)
	{
		printf("%d failure(s)\n", failures);
		return 1;
	}

	printf("all zcl codec tests passed\n");
	return 0;
}

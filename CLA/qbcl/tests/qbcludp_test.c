// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbcludp_test.c: unit tests for the Qubicle CLA's transmit batching:
 * the datagrams a batch puts on the wire, read back from a loopback UDP
 * socket, with GSO and without.  Built and run via `make check`.
 */

#define _POSIX_C_SOURCE 200809L /* setenv, unsetenv. */

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include "qbcludp.h"

static int		  rxFd = -1;
static int		  txFd = -1;
static struct sockaddr_in dest;

static void openSockets(void)
{
	socklen_t len = sizeof(dest);

	rxFd = socket(AF_INET, SOCK_DGRAM, 0);
	txFd = socket(AF_INET, SOCK_DGRAM, 0);
	assert(rxFd >= 0 && txFd >= 0);
	memset(&dest, 0, sizeof(dest));
	dest.sin_family = AF_INET;
	dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(rxFd, (struct sockaddr *) &dest, sizeof(dest)) == 0);
	assert(getsockname(rxFd, (struct sockaddr *) &dest, &len) == 0);
}

static void initBatch(QbclTxBatch *b, int *useGso)
{
	qbclTxBatchInit(b, txFd, useGso, (struct sockaddr *) &dest, sizeof(dest));
}

/*
 * Produce a packet of len octets, each the tag, as the I/O thread has
 * ngtcp2 produce one: room first, then at most Limit() octets at Tail().
 */
static int put(QbclTxBatch *b, size_t len, uint8_t tag)
{
	assert(qbclTxBatchReserve(b) == 0);
	assert(len <= qbclTxBatchLimit(b));
	memset(qbclTxBatchTail(b), tag, len);
	return qbclTxBatchCommit(b, len);
}

/*
 * Read back the datagrams sent so far: the count expected, of the sizes
 * given, tagged 1, 2, ... in order, and nothing after them.
 */
static void expect(const size_t *lens, int count)
{
	uint8_t	      buf[2048];
	struct pollfd pfd;
	ssize_t	      n;
	int	      i;
	size_t	      j;

	for (i = 0; i < count; i++)
	{
		pfd.fd = rxFd;
		pfd.events = POLLIN;
		assert(poll(&pfd, 1, 1000) == 1);
		n = recv(rxFd, buf, sizeof(buf), MSG_DONTWAIT);
		assert(n == (ssize_t) lens[i]);
		for (j = 0; j < lens[i]; j++)
		{
			assert(buf[j] == (uint8_t) (i + 1));
		}
	}

	pfd.fd = rxFd;
	pfd.events = POLLIN;
	assert(poll(&pfd, 1, 50) == 0);
}

/*
 * A train of equal packets ends with a shorter one, which is sent with
 * it there and then: only the last segment of a GSO send may be short.
 */
static void test_short_packet_ends_train(int gso)
{
	static const size_t lens[] = { 1400, 1400, 1400, 600 };
	QbclTxBatch	    b;
	int		    useGso = gso;

	initBatch(&b, &useGso);
	assert(put(&b, 1400, 1) == 0);
	assert(put(&b, 1400, 2) == 0);
	assert(put(&b, 1400, 3) == 0);
	assert(put(&b, 600, 4) == 0);
	expect(lens, 4);
}

/*
 * A short first packet, such as an ACK or the tail of a bundle, must not
 * set the size of the packets after it.  It used to: each packet of the
 * pass was then capped at its size, and ngtcp2, given that little room,
 * sent a bundle's octets a few at a time, up to QBCL_TX_MAX_PKTS packets
 * of them.
 */
static void test_short_first_packet(int gso)
{
	static const size_t lens[] = { 100, 1400, 1400, 1400 };
	QbclTxBatch	    b;
	int		    useGso = gso;

	initBatch(&b, &useGso);
	assert(put(&b, 100, 1) == 0);
	assert(qbclTxBatchLimit(&b) == QBCL_MAX_UDP);
	assert(put(&b, 1400, 2) == 0);
	assert(put(&b, 1400, 3) == 0);
	assert(put(&b, 1400, 4) == 0);
	assert(qbclTxBatchFlush(&b) == 0);
	expect(lens, 4);
}

/* A packet longer than the train's starts a train of its own. */
static void test_longer_packet_starts_train(int gso)
{
	static const size_t lens[] = { 1200, 1200, 1444, 1444, 1444 };
	QbclTxBatch	    b;
	int		    useGso = gso;

	initBatch(&b, &useGso);
	assert(put(&b, 1200, 1) == 0);
	assert(put(&b, 1200, 2) == 0);
	assert(put(&b, 1444, 3) == 0);
	assert(put(&b, 1444, 4) == 0);
	assert(put(&b, 1444, 5) == 0);
	assert(qbclTxBatchFlush(&b) == 0);
	expect(lens, 5);
}

/* A full batch is sent at the packet cap, and the next one starts empty. */
static void test_packet_cap(int gso)
{
	size_t	    lens[QBCL_TX_MAX_PKTS + 1];
	QbclTxBatch b;
	int	    useGso = gso;
	int	    i;

	initBatch(&b, &useGso);
	for (i = 0; i < QBCL_TX_MAX_PKTS; i++)
	{
		lens[i] = QBCL_MAX_UDP;
		assert(put(&b, QBCL_MAX_UDP, (uint8_t) (i + 1)) == 0);
	}

	expect(lens, QBCL_TX_MAX_PKTS);
	assert(put(&b, 1, 1) == 0);
	assert(qbclTxBatchFlush(&b) == 0);
	lens[0] = 1;
	expect(lens, 1);
}

/* QBCLA_GSO=0 sends one packet a datagram; unset, or anything else, not. */
static void test_gso_switch(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	int useGso = 0;
	int useGro = 0;

	assert(fd >= 0);
	assert(setenv("QBCLA_GSO", "0", 1) == 0);
	qbclUdpApplyOpts(fd, 0, 0, &useGso, &useGro);
	assert(useGso == 0);

	assert(setenv("QBCLA_GSO", "1", 1) == 0);
	qbclUdpApplyOpts(fd, 0, 0, &useGso, &useGro);
#ifdef UDP_SEGMENT
	assert(useGso == 1);
#endif

	useGso = 0;
	assert(unsetenv("QBCLA_GSO") == 0);
	qbclUdpApplyOpts(fd, 0, 0, &useGso, &useGro);
#ifdef UDP_SEGMENT
	assert(useGso == 1);
#endif
	close(fd);
}

int main(void)
{
	int gso;

	openSockets();
	for (gso = 0; gso <= 1; gso++)
	{
		test_short_packet_ends_train(gso);
		test_short_first_packet(gso);
		test_longer_packet_starts_train(gso);
		test_packet_cap(gso);
	}

	test_gso_switch();

	close(txFd);
	close(rxFd);
	return 0;
}

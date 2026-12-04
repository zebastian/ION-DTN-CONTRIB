// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbclparse_test.c: unit tests for the Qubicle CLA's duct name,
 * node ID and DER parsing.  Built and run via `make check`.
 */

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "qbclparse.h"

static void test_duct_name(void)
{
	char host[16];
	int  port = 4570;

	assert(qbclParseDuctName("peer", host, sizeof(host), &port) == 0);
	assert(strcmp(host, "peer") == 0 && port == 4570);

	assert(qbclParseDuctName("127.0.0.1:4671", host, sizeof(host), &port) ==
			0);
	assert(strcmp(host, "127.0.0.1") == 0 && port == 4671);

	/* The port must be a number from 1 to 65535 and nothing else. */
	port = 7;
	assert(qbclParseDuctName("peer:0", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("peer:65536", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("peer:", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("peer:12x", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("peer:-1", host, sizeof(host), &port) < 0);
	assert(port == 7);

	/* A host must be present and fit. */
	assert(qbclParseDuctName("", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName(":4570", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("a-name-too-long-to-fit", host, sizeof(host),
			       &port) < 0);
	assert(qbclParseDuctName("123456789012345", host, sizeof(host), &port) ==
			0);
	assert(qbclParseDuctName(NULL, host, sizeof(host), &port) < 0);

	/* An IPv6 address in brackets, with a port or without. */
	port = 4570;
	assert(qbclParseDuctName("[::1]:4680", host, sizeof(host), &port) == 0);
	assert(strcmp(host, "::1") == 0 && port == 4680);
	port = 4570;
	assert(qbclParseDuctName("[::1]", host, sizeof(host), &port) == 0);
	assert(strcmp(host, "::1") == 0 && port == 4570);
	assert(qbclParseDuctName("[fe80::1%lo]:9", host, sizeof(host), &port) ==
			0);
	assert(strcmp(host, "fe80::1%lo") == 0 && port == 9);

	/* Out of brackets it is taken whole, with no port. */
	port = 4570;
	assert(qbclParseDuctName("::1", host, sizeof(host), &port) == 0);
	assert(strcmp(host, "::1") == 0 && port == 4570);
	assert(qbclParseDuctName("fe80::1:4680", host, sizeof(host), &port) == 0);
	assert(strcmp(host, "fe80::1:4680") == 0 && port == 4570);

	/* Brackets hold an IPv6 address, and then comes a port or nothing. */
	port = 7;
	assert(qbclParseDuctName("[::1", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[]:4680", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[peer]:4680", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[::1]4680", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[::1]:", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[::1]:0", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[::1]: 80", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[::1]:+80", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[[::1]]:80", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("::1]:80", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("pe[er:80", host, sizeof(host), &port) < 0);
	assert(qbclParseDuctName("[0123:4567:89ab:cdef::1]:80", host,
			       sizeof(host), &port) < 0);
	assert(port == 7);
}

static void test_node_from_eid(void)
{
	assert(qbclNodeFromEid("ipn:1.0") == 1);
	assert(qbclNodeFromEid("ipn:42") == 42);
	assert(qbclNodeFromEid("ipn:18446744073709551615.0") == UINT64_MAX);

	assert(qbclNodeFromEid("ipn:18446744073709551616.0") == 0);
	assert(qbclNodeFromEid("dtn://node/") == 0);
	assert(qbclNodeFromEid("ipn:") == 0);
	assert(qbclNodeFromEid("ipn:-1.0") == 0);
	assert(qbclNodeFromEid("ipn: 1.0") == 0);
	assert(qbclNodeFromEid("ipn:1x") == 0);
	assert(qbclNodeFromEid(NULL) == 0);
}

static void test_parse_mru(void)
{
	uint64_t mru = 7;
	int	 window = 9;

	assert(qbclParseMru("1000000", &mru, &window) == 0);
	assert(mru == 1000000 && window == 9);
	assert(qbclParseMru("0:1024", &mru, &window) == 0);
	assert(mru == UINT64_MAX && window == 1024);
	assert(qbclParseMru("5:2147483647", &mru, &window) == 0);
	assert(mru == 5 && window == 2147483647);

	mru = 7;
	window = 9;
	assert(qbclParseMru("5:1023", &mru, &window) < 0);
	assert(qbclParseMru("5:2147483648", &mru, &window) < 0);
	assert(qbclParseMru("5:", &mru, &window) < 0);
	assert(qbclParseMru("5:-2000", &mru, &window) < 0);
	assert(qbclParseMru("5x", &mru, &window) < 0);
	assert(qbclParseMru("-5", &mru, &window) < 0);
	assert(qbclParseMru("", &mru, &window) < 0);
	assert(qbclParseMru("18446744073709551616", &mru, &window) < 0);
	assert(qbclParseMru(NULL, &mru, &window) < 0);
	assert(mru == 7 && window == 9);
}

static void test_parse_window(void)
{
	int count = 7;
	int bytes = 9;

	assert(qbclParseWindow("16", &count, &bytes) == 0);
	assert(count == 16 && bytes == 9);
	assert(qbclParseWindow("1:1024", &count, &bytes) == 0);
	assert(count == 1 && bytes == 1024);
	assert(qbclParseWindow("1024:1073741824", &count, &bytes) == 0);
	assert(count == 1024 && bytes == 1073741824);

	count = 7;
	bytes = 9;
	assert(qbclParseWindow("0", &count, &bytes) < 0);
	assert(qbclParseWindow("1025", &count, &bytes) < 0);
	assert(qbclParseWindow("16:1023", &count, &bytes) < 0);
	assert(qbclParseWindow("16:1073741825", &count, &bytes) < 0);
	assert(qbclParseWindow("16:", &count, &bytes) < 0);
	assert(qbclParseWindow("16:-4096", &count, &bytes) < 0);
	assert(qbclParseWindow("16x", &count, &bytes) < 0);
	assert(qbclParseWindow("-16", &count, &bytes) < 0);
	assert(qbclParseWindow(" 16", &count, &bytes) < 0);
	assert(qbclParseWindow("", &count, &bytes) < 0);
	assert(qbclParseWindow("99999999999999999999", &count, &bytes) < 0);
	assert(qbclParseWindow(NULL, &count, &bytes) < 0);
	assert(count == 7 && bytes == 9);
}

static void test_ia5_string(void)
{
	static const unsigned char shortForm[] = { 0x16, 0x07, 'i', 'p', 'n',
		':', '1', '.', '0' };
	static const unsigned char longForm[] = { 0x16, 0x81, 0x03, 'i', 'p',
		'n' };
	static const unsigned char overrun[] = { 0x16, 0x08, 'i', 'p', 'n', ':',
		'1', '.', '0' };
	static const unsigned char wrongTag[] = { 0x0c, 0x01, 'x' };
	static const unsigned char hugeLen[] = { 0x16, 0x82, 0xff, 0xff, 'x' };
	static const unsigned char tooManyOctets[] = { 0x16, 0x83, 0x00, 0x00,
		0x01, 'x' };
	const unsigned char	  *id = NULL;

	assert(qbclIa5String(shortForm, sizeof(shortForm), &id) == 7);
	assert(id == shortForm + 2 && memcmp(id, "ipn:1.0", 7) == 0);

	assert(qbclIa5String(longForm, sizeof(longForm), &id) == 3);
	assert(id == longForm + 3);

	assert(qbclIa5String(overrun, sizeof(overrun), &id) < 0);
	assert(qbclIa5String(wrongTag, sizeof(wrongTag), &id) < 0);
	assert(qbclIa5String(hugeLen, sizeof(hugeLen), &id) < 0);
	assert(qbclIa5String(tooManyOctets, sizeof(tooManyOctets), &id) < 0);
	assert(qbclIa5String(shortForm, 1, &id) < 0);
	assert(qbclIa5String(longForm, 2, &id) < 0);
}

int main(void)
{
	test_duct_name();
	test_node_from_eid();
	test_parse_mru();
	test_parse_window();
	test_ia5_string();
	return 0;
}

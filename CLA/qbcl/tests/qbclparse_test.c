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

/*
 * The node ID of the node eid names, as qbclNodeIdOfEid gives it into a
 * buffer of size octets; NULL when it gives none, in which case the
 * buffer must have been left empty.
 */
static const char *nodeOf(const char *eid, size_t size)
{
	static char nodeId[QBCL_MAX_NODEID_LEN];

	assert(size <= sizeof(nodeId));
	memset(nodeId, 'x', sizeof(nodeId));
	if (qbclNodeIdOfEid(eid, nodeId, size) < 0)
	{
		assert(size == 0 || nodeId[0] == '\0');
		return NULL;
	}

	assert(strlen(nodeId) < size);
	return nodeId;
}

static int nodeIsIn(const char *eid, size_t size, const char *expected)
{
	const char *got = nodeOf(eid, size);

	return got != NULL && strcmp(got, expected) == 0;
}

static int nodeIs(const char *eid, const char *expected)
{
	return nodeIsIn(eid, QBCL_MAX_NODEID_LEN, expected);
}

static void test_node_of_eid(void)
{
	char longEid[QBCL_MAX_NODEID_LEN + 16];

	/* An ipn EID's node, whatever its service and spelling. */
	assert(nodeIs("ipn:5.0", "ipn:5.0"));
	assert(nodeIs("ipn:5.7", "ipn:5.0"));
	assert(nodeIs("ipn:5", "ipn:5.0"));
	assert(nodeIs("ipn:0.5.3", "ipn:5.0"));
	assert(nodeIs("IPN:5.1", "ipn:5.0"));
	assert(nodeIs("ipn:977000.5.0", "ipn:977000.5.0"));
	assert(nodeIs("ipn:18446744073709551615.0", "ipn:18446744073709551615.0"));

	/* A dtn EID's node name, and nothing after it. */
	assert(nodeIs("dtn://node2/", "dtn://node2/"));
	assert(nodeIs("dtn://node2/in", "dtn://node2/"));
	assert(nodeIs("dtn://node2/~mc/x", "dtn://node2/"));
	assert(nodeIs("dtn://node2", "dtn://node2/"));

	/* Other schemes have no rule to apply, so are taken whole. */
	assert(nodeIs("imc:3.1", "imc:3.1"));
	assert(nodeIs("x-scheme:anything", "x-scheme:anything"));

	/*
	 * No node: nothing at all, a malformed ipn EID, dtn:none, a dtn
	 * EID with no node name.
	 */
	assert(nodeOf(NULL, QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:5.x", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:-1.0", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn: 1.0", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:1.2.3.4", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:18446744073709551616.0", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn:none", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn:", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn://", QBCL_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn:///in", QBCL_MAX_NODEID_LEN) == NULL);

	/* The node ID has to fit, with its NUL. */
	assert(nodeOf("ipn:5.0", 0) == NULL);
	assert(nodeOf("ipn:5.0", 7) == NULL);
	assert(nodeIsIn("ipn:5.1", 8, "ipn:5.0"));
	assert(nodeOf("dtn://node2/in", 12) == NULL);
	assert(nodeIsIn("dtn://node2/in", 13, "dtn://node2/"));
	assert(nodeOf("imc:3.1", 7) == NULL);
	assert(nodeIsIn("imc:3.1", 8, "imc:3.1"));
	memset(longEid, 'a', sizeof(longEid));
	memcpy(longEid, "dtn://", 6);
	longEid[sizeof(longEid) - 1] = '\0';
	assert(nodeOf(longEid, QBCL_MAX_NODEID_LEN) == NULL);
	memcpy(longEid, "x-scheme:", 9);
	assert(nodeOf(longEid, QBCL_MAX_NODEID_LEN) == NULL);
}

/* The neighbour of an egress plan, as qbclPlanNodeId gives it. */
static int planIs(const char *neighborEid, const char *expected)
{
	char nodeId[QBCL_MAX_NODEID_LEN];

	memset(nodeId, 'x', sizeof(nodeId));
	if (qbclPlanNodeId(neighborEid, nodeId, sizeof(nodeId)) < 0)
	{
		assert(nodeId[0] == '\0');
		return expected == NULL;
	}

	return expected != NULL && strcmp(nodeId, expected) == 0;
}

static void test_plan_node_id(void)
{
	/* The neighbours ipnadmin, dtn2admin and bpadmin name. */
	assert(planIs("ipn:2.0", "ipn:2.0"));
	assert(planIs("ipn:2", "ipn:2.0"));
	assert(planIs("dtn://node2/", "dtn://node2/"));
	assert(planIs("x-scheme:peer", "x-scheme:peer"));

	/* ION's wild cards stand for many nodes; no session is for them. */
	assert(planIs("~", NULL));
	assert(planIs("dtn://~", NULL));
	assert(planIs("dtn://node-~", NULL));
	assert(planIs("ipn:2~", NULL));

	/* A '~' that does not end the EID is no wild card. */
	assert(planIs("dtn://node2/~mc", "dtn://node2/"));

	/* Nor is a plan for no node. */
	assert(planIs(NULL, NULL));
	assert(planIs("", NULL));
	assert(planIs("dtn:none", NULL));
	assert(planIs("ipn:x", NULL));
}

/*
 * The node ID -N names this node by, as qbclParseNodeId gives it into a
 * buffer of size octets; NULL when it gives none, in which case the
 * buffer must have been left empty.
 */
static const char *ownIn(const char *arg, size_t size)
{
	static char nodeId[QBCL_MAX_NODEID_LEN];

	assert(size > 0 && size <= sizeof(nodeId));
	memset(nodeId, 'x', sizeof(nodeId));
	if (qbclParseNodeId(arg, nodeId, size) < 0)
	{
		assert(nodeId[0] == '\0');
		return NULL;
	}

	assert(strlen(nodeId) < size);
	return nodeId;
}

static int ownIs(const char *arg, const char *expected)
{
	const char *got = ownIn(arg, QBCL_MAX_NODEID_LEN);

	return expected == NULL ? got == NULL :
				  got != NULL && strcmp(got, expected) == 0;
}

static void test_own_node_id(void)
{
	char id[QBCL_MAX_NODEID_LEN + 1];

	/* A node ID in any scheme; an ipn one in its own spelling. */
	assert(ownIs("dtn://node2/", "dtn://node2/"));
	assert(ownIs("ipn:5.0", "ipn:5.0"));
	assert(ownIs("ipn:0.5.0", "ipn:5.0"));
	assert(ownIs("ipn:5.1", "ipn:5.0"));
	assert(ownIs("ipn:977000.5.0", "ipn:977000.5.0"));
	assert(ownIs("x-scheme:peer", "x-scheme:peer"));

	/* An endpoint is not its node, and a dtn node ID ends in '/'. */
	assert(ownIs("dtn://node2/in", NULL));
	assert(ownIs("dtn://node2", NULL));
	assert(ownIs("dtn:none", NULL));
	assert(ownIs("dtn://", NULL));

	/* No URI, or none that names a node. */
	assert(ownIs(NULL, NULL));
	assert(ownIs("", NULL));
	assert(ownIs("node2", NULL));
	assert(ownIs("2dtn://node2/", NULL));
	assert(ownIs("dtn://node 2/", NULL));
	assert(ownIs("dtn://node2/\n", NULL));
	assert(ownIs("ipn:", NULL));
	assert(ownIs("ipn:5.x", NULL));

	/* It has to fit, with its NUL. */
	memset(id, 'a', sizeof(id));
	memcpy(id, "x-scheme:", 9);
	id[QBCL_MAX_NODEID_LEN - 1] = '\0';
	assert(ownIn(id, QBCL_MAX_NODEID_LEN) != NULL);
	id[QBCL_MAX_NODEID_LEN - 1] = 'a';
	id[QBCL_MAX_NODEID_LEN] = '\0';
	assert(ownIn(id, QBCL_MAX_NODEID_LEN) == NULL);
	assert(ownIn("ipn:5", 8) != NULL);
	assert(ownIn("ipn:5", 7) == NULL);
}

/*
 * The node ID a certificate's otherName holds, as qbclCertNodeId gives
 * it into a buffer of size octets from the DER given; NULL when it
 * gives none, in which case the buffer must have been left empty.
 */
static const char *certIdIn(const unsigned char *der, size_t derLen, size_t size)
{
	static char nodeId[QBCL_MAX_NODEID_LEN];

	assert(size > 0 && size <= sizeof(nodeId));
	memset(nodeId, 'x', sizeof(nodeId));
	if (qbclCertNodeId(der, derLen, nodeId, size) < 0)
	{
		assert(nodeId[0] == '\0');
		return NULL;
	}

	assert(strlen(nodeId) < size);
	return nodeId;
}

/* The same for an IA5String of the text given, which has no NUL. */
static const char *certId(const char *text, size_t size)
{
	unsigned char der[2 + QBCL_MAX_NODEID_LEN + 8];
	size_t	      len = strlen(text);

	assert(len < 128 && len + 2 <= sizeof(der));
	der[0] = 0x16;
	der[1] = (unsigned char) len;
	memcpy(der + 2, text, len);
	return certIdIn(der, len + 2, size);
}

static void test_cert_node_id(void)
{
	static const unsigned char withNul[] = { 0x16, 0x0a, 'i', 'p', 'n', ':',
		'2', '.', '0', 0x00, 'x', 'y' };
	static const unsigned char wrongTag[] = { 0x0c, 0x07, 'i', 'p', 'n',
		':', '2', '.', '0' };
	static const unsigned char overrun[] = { 0x16, 0x08, 'i', 'p', 'n', ':',
		'2', '.', '0' };
	unsigned char		   longDer[2 + QBCL_MAX_NODEID_LEN];
	const char		  *got;

	/* A node ID in any scheme, as the certificate spells it. */
	got = certId("ipn:2.0", QBCL_MAX_NODEID_LEN);
	assert(got != NULL && strcmp(got, "ipn:2.0") == 0);
	got = certId("ipn:0.2.0", QBCL_MAX_NODEID_LEN);
	assert(got != NULL && strcmp(got, "ipn:0.2.0") == 0);
	got = certId("dtn://node2/", QBCL_MAX_NODEID_LEN);
	assert(got != NULL && strcmp(got, "dtn://node2/") == 0);

	/*
	 * Not a URI: a NUL would shorten ipn:2.0\0xy into node 2's ID, a
	 * control character or a blank would reach the log.
	 */
	assert(certIdIn(withNul, sizeof(withNul), QBCL_MAX_NODEID_LEN) == NULL);
	assert(certId("ipn:2.0\n", QBCL_MAX_NODEID_LEN) == NULL);
	assert(certId("dtn://node 2/", QBCL_MAX_NODEID_LEN) == NULL);
	assert(certId("node2", QBCL_MAX_NODEID_LEN) == NULL);
	assert(certId("", QBCL_MAX_NODEID_LEN) == NULL);

	/* Not an IA5String, or one past the end of the DER. */
	assert(certIdIn(wrongTag, sizeof(wrongTag), QBCL_MAX_NODEID_LEN) == NULL);
	assert(certIdIn(overrun, sizeof(overrun), QBCL_MAX_NODEID_LEN) == NULL);
	assert(certIdIn(NULL, 0, QBCL_MAX_NODEID_LEN) == NULL);

	/* It has to fit, with its NUL. */
	assert(certId("ipn:2.0", 8) != NULL);
	assert(certId("ipn:2.0", 7) == NULL);
	memset(longDer, 'a', sizeof(longDer));
	longDer[0] = 0x16;
	longDer[1] = QBCL_MAX_NODEID_LEN - 1;
	memcpy(longDer + 2, "dtn://", 6);
	assert(certIdIn(longDer, 1 + QBCL_MAX_NODEID_LEN, QBCL_MAX_NODEID_LEN) !=
			NULL);
	longDer[1] = QBCL_MAX_NODEID_LEN;
	assert(certIdIn(longDer, sizeof(longDer), QBCL_MAX_NODEID_LEN) == NULL);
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
	test_node_of_eid();
	test_plan_node_id();
	test_own_node_id();
	test_cert_node_id();
	test_parse_mru();
	test_parse_window();
	test_ia5_string();
	return 0;
}

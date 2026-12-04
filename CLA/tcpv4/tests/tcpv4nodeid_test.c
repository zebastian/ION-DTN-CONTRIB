// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * tcpv4nodeid_test.c: unit tests for node ID comparison, and for the
 * node ID of an EID.  Built and run via `make check`.
 *
 * A TCPCLv4 session is keyed on the peer's node ID (RFC 9174 4.6), so
 * getting this comparison wrong either sends a node's traffic to
 * somebody else or refuses to send it at all.
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "tcpv4nodeid.h"

#define NODEID_LEN 128 /* What the tests reduce EIDs into. */

static void test_ipn_parsing(void)
{
	uint64_t allocator;
	uint64_t node;

	/*
	 * RFC 9758: "ipn:5" and "ipn:5.0" are the same node, and the
	 * three-element form names the allocator explicitly.  The
	 * service number is no part of a node's identity.
	 */

	assert(tcpv4NodeIdIpn("ipn:5", &allocator, &node) == 1);
	assert(allocator == 0 && node == 5);

	assert(tcpv4NodeIdIpn("ipn:5.0", &allocator, &node) == 1);
	assert(allocator == 0 && node == 5);

	assert(tcpv4NodeIdIpn("ipn:5.42", &allocator, &node) == 1);
	assert(allocator == 0 && node == 5);

	assert(tcpv4NodeIdIpn("ipn:7.5.0", &allocator, &node) == 1);
	assert(allocator == 7 && node == 5);

	/* The scheme name of a URI is case insensitive. */

	assert(tcpv4NodeIdIpn("IPN:5.0", &allocator, &node) == 1);
	assert(allocator == 0 && node == 5);

	/*
	 * Anything that is not an ipn node ID is simply not one; it
	 * is not an error, and it is not a match either.
	 */

	assert(tcpv4NodeIdIpn("dtn://node/", &allocator, &node) == 0);
	assert(tcpv4NodeIdIpn("ipn:", &allocator, &node) == 0);
	assert(tcpv4NodeIdIpn("ipn:abc", &allocator, &node) == 0);
	assert(tcpv4NodeIdIpn("ipn:5.", &allocator, &node) == 0);
	assert(tcpv4NodeIdIpn("ipn:5.0.0.0", &allocator, &node) == 0);
	assert(tcpv4NodeIdIpn("ipn:5x", &allocator, &node) == 0);
	assert(tcpv4NodeIdIpn(NULL, &allocator, &node) == 0);
	assert(tcpv4NodeIdIpn("", &allocator, &node) == 0);

	/*
	 * A component too large to hold is not a component we can
	 * compare, so it is malformed rather than truncated.
	 */

	assert(tcpv4NodeIdIpn("ipn:99999999999999999999999.0", &allocator,
			       &node) == 0);
}

static void test_ipn_matching(void)
{
	/*
	 * The same node, spelled every way ION and its peers spell
	 * it, has to compare equal: an egress plan says "ipn:5.0"
	 * while the peer's SESS_INIT may say "ipn:5".
	 */

	assert(tcpv4NodeIdMatches("ipn:5", "ipn:5.0"));
	assert(tcpv4NodeIdMatches("ipn:5.0", "ipn:0.5.0"));
	assert(tcpv4NodeIdMatches("ipn:5.1", "ipn:5.2"));
	assert(tcpv4NodeIdMatches("IPN:5.0", "ipn:5.0"));

	assert(!tcpv4NodeIdMatches("ipn:5.0", "ipn:6.0"));
	assert(!tcpv4NodeIdMatches("ipn:0.5.0", "ipn:7.5.0"));
}

static void test_other_schemes(void)
{
	/*
	 * No scheme-specific rule to apply outside ipn, so two node
	 * IDs are the same node only if they are spelled the same.
	 */

	assert(tcpv4NodeIdMatches("dtn://node/", "dtn://node/"));
	assert(!tcpv4NodeIdMatches("dtn://node/", "dtn://other/"));

	/*
	 * An ipn node ID and a dtn one are never the same node, and
	 * the malformed spelling of an ipn EID is not silently taken
	 * for a literal string that happens to match.
	 */

	assert(!tcpv4NodeIdMatches("ipn:5.0", "dtn://node/"));
	assert(tcpv4NodeIdMatches("ipn:bogus", "ipn:bogus"));
	assert(!tcpv4NodeIdMatches("ipn:bogus", "ipn:5.0"));
}

static void test_unset(void)
{
	/*
	 * An unset node ID names no node, so it matches nothing -
	 * itself included.  That is what keeps a session whose peer
	 * could not be identified (RFC 9174 7.9) from being selected
	 * to carry anybody's traffic.
	 */

	assert(!tcpv4NodeIdIsSet(NULL));
	assert(!tcpv4NodeIdIsSet(""));
	assert(tcpv4NodeIdIsSet("ipn:5.0"));

	assert(!tcpv4NodeIdMatches("", ""));
	assert(!tcpv4NodeIdMatches("", "ipn:5.0"));
	assert(!tcpv4NodeIdMatches("ipn:5.0", ""));
	assert(!tcpv4NodeIdMatches(NULL, "ipn:5.0"));
	assert(!tcpv4NodeIdMatches("ipn:5.0", NULL));
}

/*
 * The node ID a peer sends in SESS_INIT, as the octets came off the
 * wire - not NUL-terminated, so the length is what counts.
 */

static int wellFormed(const char *s, size_t len)
{
	return tcpv4NodeIdIsWellFormed((const uint8_t *) s, len);
}

static void test_well_formed(void)
{
	assert(wellFormed("ipn:5.0", 7));
	assert(wellFormed("ipn:0.5.0", 9));
	assert(wellFormed("dtn://peer-b/", 13));
	assert(wellFormed("dtn:none", 8));
	assert(wellFormed("x-y.z+1:%41", 11));

	/* No scheme, an empty one, or one that starts with a digit. */

	assert(!wellFormed("5.0", 3));
	assert(!wellFormed(":5.0", 4));
	assert(!wellFormed("1pn:5.0", 7));
	assert(!wellFormed("ipn", 3));
	assert(!wellFormed("", 0));
	assert(!wellFormed(NULL, 0));

	/*
	 * A NUL would shorten the node ID to "ipn:5.0" once it is a
	 * C string; a newline or other control character would reach
	 * the log as it stands; a space or non-ASCII is not a URI.
	 */

	assert(!wellFormed("ipn:5.0\0junk", 12));
	assert(!wellFormed("ipn:5.0\nforged", 14));
	assert(!wellFormed("ipn:5\t0", 7));
	assert(!wellFormed("dtn://a b/", 10));
	assert(!wellFormed("dtn://\xc3\xa9/", 9));
	assert(!wellFormed("ipn:5.0\x7f", 8));
}

/*
 * The node ID of the node eid names, as tcpv4NodeIdOfEid gives it into
 * a buffer of size octets; NULL when it gives none, in which case the
 * buffer must have been left empty.
 */
static const char *nodeOf(const char *eid, size_t size)
{
	static char nodeId[NODEID_LEN];

	assert(size <= sizeof(nodeId));
	memset(nodeId, 'x', sizeof(nodeId));
	if (tcpv4NodeIdOfEid(eid, nodeId, size) < 0)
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
	return nodeIsIn(eid, NODEID_LEN, expected);
}

static void test_node_of_eid(void)
{
	char longEid[NODEID_LEN + 16];

	/* An ipn EID's node, whatever its service and spelling. */
	assert(nodeIs("ipn:5.0", "ipn:5.0"));
	assert(nodeIs("ipn:5.7", "ipn:5.0"));
	assert(nodeIs("ipn:5", "ipn:5.0"));
	assert(nodeIs("ipn:0.5.3", "ipn:5.0"));
	assert(nodeIs("IPN:5.1", "ipn:5.0"));
	assert(nodeIs("ipn:977000.5.0", "ipn:977000.5.0"));
	assert(nodeIs("ipn:18446744073709551615.0", "ipn:18446744073709551615.0"));

	/*
	 * A dtn EID's node name, and nothing after it: a bundle for
	 * dtn://peer-b/zcl goes to the node whose SESS_INIT says
	 * dtn://peer-b/, which the EID itself does not match.
	 */
	assert(nodeIs("dtn://peer-b/", "dtn://peer-b/"));
	assert(nodeIs("dtn://peer-b/in", "dtn://peer-b/"));
	assert(nodeIs("dtn://peer-b/zcl", "dtn://peer-b/"));
	assert(tcpv4NodeIdMatches(nodeOf("dtn://peer-b/zcl", NODEID_LEN),
			"dtn://peer-b/"));
	assert(!tcpv4NodeIdMatches("dtn://peer-b/zcl", "dtn://peer-b/"));
	assert(nodeIs("dtn://peer-b/~mc/x", "dtn://peer-b/"));
	assert(nodeIs("dtn://peer-b", "dtn://peer-b/"));

	/* Other schemes have no rule to apply, so are taken whole. */
	assert(nodeIs("imc:3.1", "imc:3.1"));
	assert(nodeIs("x-scheme:anything", "x-scheme:anything"));

	/*
	 * No node: nothing at all, a malformed ipn EID, dtn:none, a dtn
	 * EID with no node name.
	 */
	assert(nodeOf(NULL, NODEID_LEN) == NULL);
	assert(nodeOf("", NODEID_LEN) == NULL);
	assert(nodeOf("ipn:", NODEID_LEN) == NULL);
	assert(nodeOf("ipn:5.x", NODEID_LEN) == NULL);
	assert(nodeOf("ipn:1.2.3.4", NODEID_LEN) == NULL);
	assert(nodeOf("ipn:18446744073709551616.0", NODEID_LEN) == NULL);
	assert(nodeOf("dtn:none", NODEID_LEN) == NULL);
	assert(nodeOf("dtn:", NODEID_LEN) == NULL);
	assert(nodeOf("dtn://", NODEID_LEN) == NULL);
	assert(nodeOf("dtn:///in", NODEID_LEN) == NULL);

	/* The node ID has to fit, with its NUL. */
	assert(nodeOf("ipn:5.0", 0) == NULL);
	assert(nodeOf("ipn:5.0", 7) == NULL);
	assert(nodeIsIn("ipn:5.1", 8, "ipn:5.0"));
	assert(nodeOf("dtn://peer-b/in", 13) == NULL);
	assert(nodeIsIn("dtn://peer-b/in", 14, "dtn://peer-b/"));
	assert(nodeOf("imc:3.1", 7) == NULL);
	assert(nodeIsIn("imc:3.1", 8, "imc:3.1"));
	memset(longEid, 'a', sizeof(longEid));
	memcpy(longEid, "dtn://", 6);
	longEid[sizeof(longEid) - 1] = '\0';
	assert(nodeOf(longEid, NODEID_LEN) == NULL);
	memcpy(longEid, "x-scheme:", 9);
	assert(nodeOf(longEid, NODEID_LEN) == NULL);
}

int main(void)
{
	test_ipn_parsing();
	test_ipn_matching();
	test_other_schemes();
	test_unset();
	test_well_formed();
	test_node_of_eid();
	return 0;
}

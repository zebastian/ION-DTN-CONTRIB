// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * quiccla_test.c: unit tests for the command-line parsing of quiccla.h.
 * Built and run via `make check`.
 *
 * The parsers are inline in quiccla.h and call two ION functions,
 * istrcpy and putErrmsg; this file defines both, so the test runs
 * without ION's libraries and touches no ION state.
 */

#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "platform.h"
#include "quiccla.h"

static int errmsgs; /* putErrmsg calls seen. */

char *istrcpy(char *buffer, const char *from, size_t bufSize)
{
	snprintf(buffer, bufSize, "%s", from);
	return buffer;
}

void _putErrmsg(const char *fileName, int lineNbr, const char *text,
		const char *arg)
{
	(void) fileName;
	(void) lineNbr;
	(void) text;
	(void) arg;
	errmsgs++;
}

static char words[16][64]; /* argv is writable; string literals aren't. */

static char *word(int i, const char *text)
{
	snprintf(words[i], sizeof(words[i]), "%s", text);
	return words[i];
}

/*
 * Parse the options in args, a NULL-terminated list, as quiccla's
 * induct command: argv[0] the program, the options, and the duct name,
 * which ION appends last.  Returns parseQuicArgs' result.
 */
static int parseArgs(const char *const *args, QuicClaConfig *cfg)
{
	char *argv[16];
	int   argc = 0;

	argv[argc] = word(argc, "quiccla");
	argc++;
	while (*args != NULL)
	{
		assert(argc < 15);
		argv[argc] = word(argc, *args++);
		argc++;
	}

	argv[argc] = word(argc, "127.0.0.1:4556");
	argc++;
	return parseQuicArgs(argc, argv, cfg);
}

static void test_policy_names(void)
{
	int p;
	int parsed;

	for (p = QUIC_POL_REQUIRE; p <= QUIC_POL_NONE; p++)
	{
		parsed = -1;
		assert(parseQuicPolicy(quicPolicyName(p), &parsed) == 0);
		assert(parsed == p);
	}

	parsed = 42;
	assert(parseQuicPolicy("", &parsed) < 0);
	assert(parseQuicPolicy("Require", &parsed) < 0);
	assert(parseQuicPolicy("requir", &parsed) < 0);
	assert(parseQuicPolicy("requires", &parsed) < 0);
	assert(parsed == 42);
}

static void test_node_id_policy(void)
{
	QuicClaConfig cfg;

	{
		const char *args[] = { "-c", "c.pem", "-k", "c.key", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.eidPolicy == QUIC_POL_REQUIRE);
		assert(!cfg.noVerify);
	}
	{
		const char *args[] = { "-E", "prefer", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.eidPolicy == QUIC_POL_PREFER);
	}
	{
		const char *args[] = { "-E", "none", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.eidPolicy == QUIC_POL_NONE);
	}

	/* -n verifies no certificate, so it checks no NODE-ID either. */
	{
		const char *args[] = { "-n", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.noVerify);
		assert(cfg.eidPolicy == QUIC_POL_NONE);
	}

	/* ... unless -E says otherwise, before -n or after it. */
	{
		const char *args[] = { "-n", "-E", "prefer", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.eidPolicy == QUIC_POL_PREFER);
	}
	{
		const char *args[] = { "-E", "require", "-n", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.eidPolicy == QUIC_POL_REQUIRE);
	}

	/* A policy it doesn't know is refused. */
	errmsgs = 0;
	{
		const char *args[] = { "-E", "maybe", NULL };

		assert(parseArgs(args, &cfg) < 0);
	}
	{
		/* "-E" last takes the duct name for its policy. */
		const char *args[] = { "-E", NULL };

		assert(parseArgs(args, &cfg) < 0);
	}
	assert(errmsgs == 2);
}

static void test_profile_options(void)
{
	QuicClaConfig cfg;

	/* -B defaults to prefer, not the require RFC 9174 4.4.5 advises. */
	{
		const char *args[] = { NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.ekuPolicy == QUIC_POL_PREFER);
		assert(cfg.crlFile[0] == '\0');
	}
	{
		const char *args[] = { "-B", "require", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.ekuPolicy == QUIC_POL_REQUIRE);
		assert(cfg.eidPolicy == QUIC_POL_REQUIRE); /* Its own. */
	}
	{
		const char *args[] = { "-B", "none", "-R", "crl.pem", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.ekuPolicy == QUIC_POL_NONE);
		assert(strcmp(cfg.crlFile, "crl.pem") == 0);
	}

	/* -n leaves -B as given, with no certificate for it to judge. */
	{
		const char *args[] = { "-n", "-B", "require", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.ekuPolicy == QUIC_POL_REQUIRE);
	}

	/*
	 * Revocation is a question about a certificate one checks, so
	 * -R with -n is refused, as is a -B policy it doesn't know.
	 */

	errmsgs = 0;
	{
		const char *args[] = { "-R", "crl.pem", "-n", NULL };

		assert(parseArgs(args, &cfg) < 0);
	}
	{
		const char *args[] = { "-B", "always", NULL };

		assert(parseArgs(args, &cfg) < 0);
	}
	assert(errmsgs == 2);
}

/*
 * Parse name as a duct name, the port defaulting to 4560; returns the
 * parser's result, with the host and port in *host and *port.
 */
static int duct(const char *name, char *host, int *port)
{
	*port = QUIC_DEFAULT_PORT;
	memset(host, 'x', QUIC_MAX_HOST_LEN);
	return parseQuicDuctName(name, host, port);
}

static void test_duct_names(void)
{
	char host[QUIC_MAX_HOST_LEN];
	char longName[QUIC_MAX_HOST_LEN + 8];
	int  port;

	assert(duct("127.0.0.1:4556", host, &port) == 0);
	assert(strcmp(host, "127.0.0.1") == 0 && port == 4556);
	assert(duct("peer.example", host, &port) == 0);
	assert(strcmp(host, "peer.example") == 0 && port == 4560);

	/* An IPv6 address takes brackets to be given a port. */
	assert(duct("[::1]:4556", host, &port) == 0);
	assert(strcmp(host, "::1") == 0 && port == 4556);
	assert(duct("[fe80::1%lo]:1", host, &port) == 0);
	assert(strcmp(host, "fe80::1%lo") == 0 && port == 1);
	assert(duct("[::1]", host, &port) == 0);
	assert(strcmp(host, "::1") == 0 && port == 4560);

	/* Without them it is taken whole, with no port. */
	assert(duct("::1", host, &port) == 0);
	assert(strcmp(host, "::1") == 0 && port == 4560);
	assert(duct("2001:db8::1:4556", host, &port) == 0);
	assert(strcmp(host, "2001:db8::1:4556") == 0 && port == 4560);

	/* No host, no port after a colon, a port out of range or with
	 * more than digits in it, and unmatched brackets are refused. */
	assert(duct("", host, &port) < 0);
	assert(duct(":4556", host, &port) < 0);
	assert(duct("[]:4556", host, &port) < 0);
	assert(duct("host:", host, &port) < 0);
	assert(duct("host:0", host, &port) < 0);
	assert(duct("host:65536", host, &port) < 0);
	assert(duct("host:4556x", host, &port) < 0);
	assert(duct("host:-1", host, &port) < 0);
	assert(duct("[::1", host, &port) < 0);
	assert(duct("[::1]4556", host, &port) < 0);
	assert(duct("[::1]:", host, &port) < 0);
	assert(port == 4560); /* Left as it was. */
	assert(parseQuicDuctName(NULL, host, &port) < 0);

	/* The host has to fit, with its NUL. */
	memset(longName, 'a', QUIC_MAX_HOST_LEN - 1);
	longName[QUIC_MAX_HOST_LEN - 1] = '\0';
	assert(duct(longName, host, &port) == 0);
	assert(strlen(host) == QUIC_MAX_HOST_LEN - 1);
	longName[QUIC_MAX_HOST_LEN - 1] = 'a';
	longName[QUIC_MAX_HOST_LEN] = '\0';
	assert(duct(longName, host, &port) < 0);
}

/*
 * The node ID of the node eid names, as quicNodeIdOfEid gives it into
 * a buffer of size octets; NULL when it gives none, in which case the
 * buffer must have been left empty.
 */
static const char *nodeOf(const char *eid, size_t size)
{
	static char nodeId[QUIC_MAX_NODEID_LEN];

	assert(size <= sizeof(nodeId));
	memset(nodeId, 'x', sizeof(nodeId));
	if (quicNodeIdOfEid(eid, nodeId, size) < 0)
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
	return nodeIsIn(eid, QUIC_MAX_NODEID_LEN, expected);
}

static void test_node_of_eid(void)
{
	char longEid[QUIC_MAX_NODEID_LEN + 16];

	/* An ipn EID's node, whatever its service and spelling. */
	assert(nodeIs("ipn:5.0", "ipn:5.0"));
	assert(nodeIs("ipn:5.7", "ipn:5.0"));
	assert(nodeIs("ipn:5", "ipn:5.0"));
	assert(nodeIs("ipn:0.5.3", "ipn:5.0"));
	assert(nodeIs("IPN:5.1", "ipn:5.0"));
	assert(nodeIs("ipn:977000.5.0", "ipn:977000.5.0"));
	assert(nodeIs("ipn:18446744073709551615.0", "ipn:18446744073709551615.0"));

	/* A dtn EID's node name, and nothing after it. */
	assert(nodeIs("dtn://peer-b/", "dtn://peer-b/"));
	assert(nodeIs("dtn://peer-b/in", "dtn://peer-b/"));
	assert(nodeIs("dtn://peer-b/~mc/x", "dtn://peer-b/"));
	assert(nodeIs("dtn://peer-b", "dtn://peer-b/"));

	/* Other schemes have no rule to apply, so are taken whole. */
	assert(nodeIs("imc:3.1", "imc:3.1"));
	assert(nodeIs("x-scheme:anything", "x-scheme:anything"));

	/* No node: nothing at all, a malformed ipn EID, dtn:none, a dtn
	 * EID with no node name. */
	assert(nodeOf(NULL, QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:5.x", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:1.2.3.4", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("ipn:18446744073709551616.0", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn:none", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn:", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn://", QUIC_MAX_NODEID_LEN) == NULL);
	assert(nodeOf("dtn:///in", QUIC_MAX_NODEID_LEN) == NULL);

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
	assert(nodeOf(longEid, QUIC_MAX_NODEID_LEN) == NULL);
	memcpy(longEid, "x-scheme:", 9);
	assert(nodeOf(longEid, QUIC_MAX_NODEID_LEN) == NULL);
}

/* The neighbour of an egress plan, as quicPlanNodeId gives it. */
static int planIs(const char *neighborEid, const char *expected)
{
	char nodeId[QUIC_MAX_NODEID_LEN];

	memset(nodeId, 'x', sizeof(nodeId));
	if (quicPlanNodeId(neighborEid, nodeId, sizeof(nodeId)) < 0)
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
	assert(planIs("dtn://peer-b/", "dtn://peer-b/"));
	assert(planIs("x-scheme:peer", "x-scheme:peer"));

	/* ION's wild cards stand for many nodes; no session is for them. */
	assert(planIs("~", NULL));
	assert(planIs("dtn://~", NULL));
	assert(planIs("dtn://peer-~", NULL));
	assert(planIs("ipn:2~", NULL));

	/* A '~' that does not end the EID is no wild card. */
	assert(planIs("dtn://peer-b/~mc", "dtn://peer-b/"));

	/* Nor is a plan for no node. */
	assert(planIs(NULL, NULL));
	assert(planIs("", NULL));
	assert(planIs("dtn:none", NULL));
	assert(planIs("ipn:x", NULL));
}

/*
 * The node ID -N names this node by, as parseQuicNodeId gives it into a
 * buffer of size octets; NULL when it gives none, in which case the
 * buffer must have been left empty.
 */
static const char *ownIn(const char *arg, size_t size)
{
	static char nodeId[QUIC_MAX_NODEID_LEN];

	assert(size > 0 && size <= sizeof(nodeId));
	memset(nodeId, 'x', sizeof(nodeId));
	if (parseQuicNodeId(arg, nodeId, size) < 0)
	{
		assert(nodeId[0] == '\0');
		return NULL;
	}

	assert(strlen(nodeId) < size);
	return nodeId;
}

static int ownIs(const char *arg, const char *expected)
{
	const char *got = ownIn(arg, QUIC_MAX_NODEID_LEN);

	return expected == NULL ? got == NULL :
				  got != NULL && strcmp(got, expected) == 0;
}

static void test_own_node_id(void)
{
	QuicClaConfig cfg;
	char	      id[QUIC_MAX_NODEID_LEN + 1];

	/* Without -N, quiccla names itself by ION's ipn node ID later. */
	{
		const char *args[] = { "-c", "c.pem", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(cfg.nodeId[0] == '\0');
	}
	{
		const char *args[] = { "-N", "dtn://node2/", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(strcmp(cfg.nodeId, "dtn://node2/") == 0);
	}
	{
		const char *args[] = { "-N", "ipn:5", "-E", "prefer", NULL };

		assert(parseArgs(args, &cfg) == 0);
		assert(strcmp(cfg.nodeId, "ipn:5.0") == 0);
		assert(cfg.eidPolicy == QUIC_POL_PREFER);
	}
	{
		const char *args[] = { "-N", "dtn://node2/in", NULL };
		int	    before = errmsgs;

		assert(parseArgs(args, &cfg) < 0);
		assert(errmsgs > before);
	}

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

	/* It has to fit, with its NUL, here and in SESS_INIT. */
	memset(id, 'a', sizeof(id));
	memcpy(id, "x-scheme:", 9);
	id[QUIC_MAX_NODEID_LEN - 1] = '\0';
	assert(ownIn(id, QUIC_MAX_NODEID_LEN) != NULL);
	id[QUIC_MAX_NODEID_LEN - 1] = 'a';
	id[QUIC_MAX_NODEID_LEN] = '\0';
	assert(ownIn(id, QUIC_MAX_NODEID_LEN) == NULL);
	assert(ownIn("ipn:5", 8) != NULL);
	assert(ownIn("ipn:5", 7) == NULL);
}

int main(void)
{
	test_policy_names();
	test_node_id_policy();
	test_profile_options();
	test_duct_names();
	test_node_of_eid();
	test_plan_node_id();
	test_own_node_id();
	printf("quiccla_test: all tests passed\n");
	return 0;
}

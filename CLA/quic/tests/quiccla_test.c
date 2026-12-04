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

int main(void)
{
	test_policy_names();
	test_node_id_policy();
	test_profile_options();
	test_duct_names();
	printf("quiccla_test: all tests passed\n");
	return 0;
}

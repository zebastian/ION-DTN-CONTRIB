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

int main(void)
{
	test_policy_names();
	test_node_id_policy();
	printf("quiccla_test: all tests passed\n");
	return 0;
}

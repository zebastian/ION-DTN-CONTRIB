// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * covexit.c: preloaded by vgcheck's "coverage" wrappers, so that a
 * program that SIGTERM, SIGINT or SIGHUP would end
 * outright still writes its coverage data.
 *
 * gcov writes its counters only when a process exits normally.  Many
 * programs install handlers of their own for these signals, and these
 * take precedence over the ones installed here; for the rest, the
 * signal turns into exit(128 + signal), which writes the data.  This
 * is for measuring coverage only: exit() is not safe in a signal
 * handler in general.
 */

#include <signal.h>
#include <stdlib.h>

static void exitOnSignal(int sig)
{
	exit(128 + sig);
}

__attribute__((constructor)) static void catchSignals(void)
{
	signal(SIGTERM, exitOnSignal);
	signal(SIGINT, exitOnSignal);
	signal(SIGHUP, exitOnSignal);
}

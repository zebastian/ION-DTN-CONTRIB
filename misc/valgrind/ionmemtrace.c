// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * ionmemtrace.c: start, or report, ION's allocation traces for
 * vgcheck's "ionmem" tool.
 *
 * While a trace is on, ION records every allocation from its working
 * memory (MTAKE, psm) and from the SDR heap, with the source file,
 * line and process that made it, in every process attached to the
 * node.  "start" turns both traces on, or joins them if they are on
 * already; "report" prints what was allocated and is not yet freed,
 * and what was freed without being allocated while the trace ran;
 * "probe" only tells, by its exit status, whether a node is running.
 *
 * vgcheck builds this against the installed ION.
 */

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "ion.h"
#include "platform.h"
#include "sdrmgt.h"

#define TRACE_SIZE (64 * 1024 * 1024)

static void toStdout(char *text)
{
	puts(text);
}

int main(int argc, char **argv)
{
	if (argc != 2 ||
			(strcmp(argv[1], "start") != 0 &&
					strcmp(argv[1], "report") != 0 &&
					strcmp(argv[1], "probe") != 0))
	{
		fputs("usage: ionmemtrace start|report|probe\n", stderr);
		return 2;
	}

	if (ionAttach() < 0)
	{
		return 1; /* No ION node running here. */
	}

	/*
	 * A process sees the trace only once it has joined it, which
	 * starting it again with the same size does; so "report"
	 * starts it too.
	 */

	if (strcmp(argv[1], "probe") != 0)
	{
		if (startIonMemTrace(TRACE_SIZE) < 0 ||
				sdr_start_trace(getIonsdr(), TRACE_SIZE, NULL) < 0)
		{
			writeErrmsgMemos();
			ionDetach();
			return 1;
		}
	}

	if (strcmp(argv[1], "report") == 0)
	{
		setLogger(toStdout);
		puts("== working memory");
		printIonMemTrace(0);
		puts("== sdr");
		sdr_print_trace(getIonsdr(), 0);
		fflush(stdout);
	}

	ionDetach();
	return 0;
}

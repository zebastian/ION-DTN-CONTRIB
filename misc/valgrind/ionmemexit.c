// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * ionmemexit.c: preloaded by vgcheck's "ionmem" wrappers, so that
 * the report can tell a process that ended normally
 * from one killed by a signal.
 *
 * A process killed by a signal releases none of the ION memory it
 * holds, so what it left allocated says nothing about its code.  On a
 * normal exit this leaves an empty file <pid>.exited in
 * $VGCHECK_EXITDIR.
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void noteExit(void)
{
	const char *dir = getenv("VGCHECK_EXITDIR");
	char	    path[4096];
	FILE	   *f;

	if (dir == NULL)
	{
		return;
	}

	snprintf(path, sizeof path, "%s/%d.exited", dir, (int) getpid());
	f = fopen(path, "w");
	if (f != NULL)
	{
		fclose(f);
	}
}

__attribute__((constructor)) static void watchExit(void)
{
	atexit(noteExit);
}

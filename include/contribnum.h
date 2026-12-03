// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * contribnum.h: numbers from operator input, parsed without the
 * blind spots of atoi: the text must be a decimal
 * number and nothing else, and lie in the range
 * given.  Shared by the contributions.
 *
 * Include it after ION's headers: it includes the C library's,
 * which must follow ION's platform.h (see README).
 */

#ifndef CONTRIBNUM_H
#define CONTRIBNUM_H

#include <errno.h>
#include <limits.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Parses text, a decimal integer from min to max, into *value.
 * Returns 0, or -1 if text is not such a number; *value is then left
 * as it was.
 */
static inline int contribParseLong(const char *text, long min, long max,
		long *value)
{
	char *end;
	long  v;

	if (text == NULL || *text == '\0')
	{
		return -1;
	}

	errno = 0;
	v = strtol(text, &end, 10);
	if (errno != 0 || *end != '\0' || v < min || v > max)
	{
		return -1;
	}

	*value = v;
	return 0;
}

/* The same, for an int. */
static inline int contribParseInt(const char *text, int min, int max, int *value)
{
	long v;

	if (contribParseLong(text, min, max, &v) < 0)
	{
		return -1;
	}

	*value = (int) v;
	return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* CONTRIBNUM_H */

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * fuzz_nodeid.c: fuzz target for node ID parsing and comparison.
 *
 * The input is two node IDs separated by a newline.  Comparison
 * must be symmetric, an ipn node ID must match itself, and a node
 * ID that passes the SESS_INIT well-formedness check must hold no
 * octet that could shorten it or reach the log as a control
 * character.  The node ID of an EID is its own node ID, fits a
 * buffer just its size and no smaller, and, for an ipn EID, names
 * the EID's node.
 *
 * Built two ways: as a libFuzzer target (`make fuzz`), and against
 * fuzz_replay.c to replay the checked-in corpus under `make check`.
 */

#define _POSIX_C_SOURCE 200809L /* strdup and friends. */

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "tcpv4nodeid.h"

static void checkNodeOfEid(const char *eid)
{
	char	 nodeId[256];
	char	 again[256];
	size_t	 len;
	uint64_t allocator;
	uint64_t node;

	if (tcpv4NodeIdOfEid(eid, nodeId, sizeof nodeId) < 0)
	{
		assert(nodeId[0] == '\0');
		return;
	}

	len = strlen(nodeId);
	assert(len > 0 && len < sizeof nodeId);
	assert(tcpv4NodeIdOfEid(nodeId, again, sizeof again) == 0);
	assert(strcmp(nodeId, again) == 0);
	assert(tcpv4NodeIdOfEid(eid, again, len + 1) == 0);
	assert(strcmp(nodeId, again) == 0);
	assert(tcpv4NodeIdOfEid(eid, again, len) < 0 && again[0] == '\0');
	assert(tcpv4NodeIdMatches(nodeId, nodeId));
	if (tcpv4NodeIdIpn(eid, &allocator, &node))
	{
		assert(tcpv4NodeIdMatches(nodeId, eid));
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	const uint8_t *sep = memchr(data, '\n', len);
	size_t	       lenA = sep ? (size_t) (sep - data) : len;
	char	      *a;
	char	      *b;
	uint64_t       allocator;
	uint64_t       node;
	size_t	       i;

	if (tcpv4NodeIdIsWellFormed(data, len))
	{
		for (i = 0; i < len; i++)
		{
			assert(data[i] > 0x20 && data[i] < 0x7f);
		}
	}

	a = strndup((const char *) data, lenA);
	b = sep ? strndup((const char *) sep + 1, len - lenA - 1) : strdup("");
	assert(a != NULL && b != NULL);

	(void) tcpv4NodeIdIpn(a, &allocator, &node);
	assert(!tcpv4NodeIdMatches(a, b) == !tcpv4NodeIdMatches(b, a));
	if (tcpv4NodeIdIpn(a, &allocator, &node))
	{
		assert(tcpv4NodeIdMatches(a, a));
	}

	checkNodeOfEid(a);
	free(a);
	free(b);
	return 0;
}

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * fuzz_parse.c: fuzz target for the Qubicle CLA's parsing of
 * outside input: duct names, node IDs and the DER of a
 * certificate's BundleEID otherName.
 *
 * The input is handed to the DER unwrapper as it is, and, cut at its
 * first NUL, to the text parsers.  Whatever the unwrapper accepts
 * must lie inside the input, and a duct name the parser accepts must
 * leave a host that fits its buffer and a port in range.
 *
 * Built two ways: as a libFuzzer target (`make fuzz`), and against
 * fuzz_replay.c to replay the checked-in corpus under `make check`.
 */

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "qbclparse.h"
#include "tcpv4nodeid.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	const unsigned char *id = NULL;
	char		     host[64];
	char		    *text;
	int		     port = 4570;
	int		     n;

	n = qbclIa5String(data, len, &id);
	if (n >= 0)
	{
		assert(id >= data && (size_t) n <= len && id + n <= data + len);
	}

	{
		char certId[QBCL_MAX_NODEID_LEN];

		if (qbclCertNodeId(data, len, certId, sizeof(certId)) == 0)
		{
			/* A URI, so no NUL shortened it: all of it was kept. */
			assert(n > 0 && strlen(certId) == (size_t) n);
			assert(memcmp(certId, id, (size_t) n) == 0);
		}
		else
		{
			assert(certId[0] == '\0');
		}
	}

	text = malloc(len + 1);
	if (text == NULL)
	{
		return 0;
	}

	memcpy(text, data, len);
	text[len] = '\0';

	if (qbclParseDuctName(text, host, sizeof(host), &port) == 0)
	{
		assert(strlen(host) > 0 && strlen(host) < sizeof(host));
		assert(port >= 1 && port <= 65535);
		assert(strchr(host, '[') == NULL && strchr(host, ']') == NULL);
		assert(text[0] != '[' || strchr(host, ':') != NULL);
	}

	{
		char nodeId[QBCL_MAX_NODEID_LEN];

		if (qbclNodeIdOfEid(text, nodeId, sizeof(nodeId)) == 0)
		{
			assert(nodeId[0] != '\0' &&
					strlen(nodeId) < sizeof(nodeId));
		}
		else
		{
			assert(nodeId[0] == '\0');
		}

		if (qbclParseNodeId(text, nodeId, sizeof(nodeId)) == 0)
		{
			/* A node ID, as peers compare them: its own node's. */
			assert(strlen(nodeId) < sizeof(nodeId));
			assert(tcpv4NodeIdMatches(nodeId, text));
		}
		else
		{
			assert(nodeId[0] == '\0');
		}

		if (qbclPlanNodeId(text, nodeId, sizeof(nodeId)) == 0)
		{
			assert(nodeId[0] != '\0' &&
					strlen(nodeId) < sizeof(nodeId));
		}
		else
		{
			assert(nodeId[0] == '\0');
		}
	}

	{
		uint64_t mru = 0;
		int	 window = 0;

		if (qbclParseMru(text, &mru, &window) == 0)
		{
			assert(mru > 0);
			assert(window == 0 || window >= QBCL_MIN_WINDOW);
		}
	}

	{
		int count = 0;
		int bytes = 0;

		if (qbclParseWindow(text, &count, &bytes) == 0)
		{
			assert(count >= 1 && count <= QBCL_MAX_TX_WINDOW);
			assert(bytes == 0 ||
					(bytes >= QBCL_MIN_TX_BYTES &&
							bytes <= QBCL_MAX_TX_BYTES));
		}
	}

	free(text);
	return 0;
}

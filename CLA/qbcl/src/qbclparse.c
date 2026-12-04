// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbclparse.c: duct name, node ID and DER parsing for the Qubicle
 * convergence layer (see qbclparse.h).
 */

#include "qbclparse.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "tcpv4nodeid.h"

int qbclParseDuctName(const char *ductName, char *host, size_t hostCap, int *port)
{
	const char *start = ductName;
	const char *portStr = NULL;
	const char *close;
	const char *colon;
	size_t	    hostLen;
	char	   *end;
	long	    p;

	if (ductName == NULL || host == NULL || port == NULL)
	{
		return -1;
	}

	if (*ductName == '[')
	{
		/*
		 * An IPv6 address in brackets, as in a URI (RFC 3986 3.2.2),
		 * which is what lets it be followed by a port: the brackets
		 * hold an address with a colon in it and nothing else, and
		 * after them comes the port or the end of the name.
		 */

		start = ductName + 1;
		close = strchr(start, ']');
		if (close == NULL)
		{
			return -1;
		}

		hostLen = (size_t) (close - start);
		if (memchr(start, ':', hostLen) == NULL ||
				memchr(start, '[', hostLen) != NULL)
		{
			return -1;
		}

		if (close[1] == ':')
		{
			portStr = close + 2;
		}
		else if (close[1] != '\0')
		{
			return -1;
		}
	}
	else
	{
		/*
		 * A name or an IPv4 address has at most one colon, before
		 * the port.  A name with more is an IPv6 address out of
		 * brackets, taken whole and with no port, since its last
		 * group could not be told from one.
		 */

		colon = strchr(ductName, ':');
		if (colon != NULL && strchr(colon + 1, ':') != NULL)
		{
			colon = NULL;
		}

		hostLen = (colon == NULL ? strlen(ductName) :
					   (size_t) (colon - ductName));
		if (colon != NULL)
		{
			portStr = colon + 1;
		}

		if (memchr(ductName, '[', hostLen) != NULL ||
				memchr(ductName, ']', hostLen) != NULL)
		{
			return -1;
		}
	}

	if (hostLen == 0 || hostLen >= hostCap)
	{
		return -1;
	}

	if (portStr != NULL)
	{
		if (*portStr < '0' || *portStr > '9')
		{
			return -1;
		}

		errno = 0;
		p = strtol(portStr, &end, 10);
		if (errno != 0 || *end != '\0' || p < 1 || p > 65535)
		{
			return -1;
		}

		*port = (int) p;
	}

	memcpy(host, start, hostLen);
	host[hostLen] = '\0';
	return 0;
}

int qbclParseMru(const char *arg, uint64_t *mru, int *window)
{
	char		  *end;
	unsigned long long value;
	long long	   win = -1;

	if (arg == NULL || *arg < '0' || *arg > '9')
	{
		return -1;
	}

	errno = 0;
	value = strtoull(arg, &end, 10);
	if (errno != 0)
	{
		return -1;
	}

	if (*end == ':')
	{
		arg = end + 1;
		if (*arg < '0' || *arg > '9')
		{
			return -1;
		}

		errno = 0;
		win = strtoll(arg, &end, 10);
		if (errno != 0 || win < QBCL_MIN_WINDOW || win > INT32_MAX)
		{
			return -1;
		}
	}

	if (*end != '\0')
	{
		return -1;
	}

	*mru = (value == 0 ? UINT64_MAX : (uint64_t) value);
	if (win > 0)
	{
		*window = (int) win;
	}

	return 0;
}

int qbclParseWindow(const char *arg, int *count, int *bytes)
{
	char *end;
	long  n;
	long  b = -1;

	if (arg == NULL || *arg < '0' || *arg > '9')
	{
		return -1;
	}

	errno = 0;
	n = strtol(arg, &end, 10);
	if (errno != 0 || n < 1 || n > QBCL_MAX_TX_WINDOW)
	{
		return -1;
	}

	if (*end == ':')
	{
		arg = end + 1;
		if (*arg < '0' || *arg > '9')
		{
			return -1;
		}

		errno = 0;
		b = strtol(arg, &end, 10);
		if (errno != 0 || b < QBCL_MIN_TX_BYTES || b > QBCL_MAX_TX_BYTES)
		{
			return -1;
		}
	}

	if (*end != '\0')
	{
		return -1;
	}

	*count = (int) n;
	if (b > 0)
	{
		*bytes = (int) b;
	}

	return 0;
}

int qbclIa5String(const unsigned char *der, size_t derLen,
		const unsigned char **out)
{
	size_t hdr;
	size_t len;

	if (der == NULL || derLen < 2 || der[0] != 0x16)
	{
		return -1;
	}

	if ((der[1] & 0x80) == 0) /* Short form length. */
	{
		hdr = 2;
		len = der[1];
	}
	else /* Long form: der[1] & 0x7f length octets follow. */
	{
		size_t nOctets = der[1] & 0x7f;
		size_t i;

		if (nOctets == 0 || nOctets > 2 || derLen < 2 + nOctets)
		{
			return -1;
		}

		len = 0;
		for (i = 0; i < nOctets; i++)
		{
			len = (len << 8) | der[2 + i];
		}

		hdr = 2 + nOctets;
	}

	if (len > derLen - hdr)
	{
		return -1;
	}

	*out = der + hdr;
	return (int) len;
}

int qbclNodeIdOfEid(const char *eid, char *nodeId, size_t size)
{
	uint64_t allocator;
	uint64_t node;
	size_t	 nameLen;
	int	 n;

	if (nodeId == NULL || size == 0)
	{
		return -1;
	}

	nodeId[0] = '\0';
	if (eid == NULL || eid[0] == '\0')
	{
		return -1;
	}

	if (tcpv4NodeIdIpn(eid, &allocator, &node))
	{
		if (allocator == 0)
		{
			n = snprintf(nodeId, size, "ipn:%llu.0",
					(unsigned long long) node);
		}
		else
		{
			n = snprintf(nodeId, size, "ipn:%llu.%llu.0",
					(unsigned long long) allocator,
					(unsigned long long) node);
		}
	}
	else if (strncasecmp(eid, "ipn:", 4) == 0)
	{
		return -1; /* Not a well-formed ipn EID. */
	}
	else if (strncmp(eid, "dtn:", 4) == 0)
	{
		if (strncmp(eid + 4, "//", 2) != 0)
		{
			return -1; /* dtn:none, or no node name. */
		}

		nameLen = strcspn(eid + 6, "/");
		if (nameLen == 0 || nameLen >= size)
		{
			return -1;
		}

		n = snprintf(nodeId, size, "dtn://%.*s/", (int) nameLen, eid + 6);
	}
	else
	{
		n = snprintf(nodeId, size, "%s", eid);
	}

	if (n < 0 || (size_t) n >= size)
	{
		nodeId[0] = '\0';
		return -1;
	}

	return 0;
}

int qbclPlanNodeId(const char *neighborEid, char *nodeId, size_t size)
{
	size_t len;

	if (nodeId != NULL && size > 0)
	{
		nodeId[0] = '\0';
	}

	if (neighborEid == NULL)
	{
		return -1;
	}

	len = strlen(neighborEid);
	if (len > 0 && neighborEid[len - 1] == '~')
	{
		return -1; /* A wild card, for many nodes. */
	}

	return qbclNodeIdOfEid(neighborEid, nodeId, size);
}

int qbclParseNodeId(const char *arg, char *nodeId, size_t size)
{
	size_t len;

	if (nodeId != NULL && size > 0)
	{
		nodeId[0] = '\0';
	}

	if (arg == NULL)
	{
		return -1;
	}

	len = strlen(arg);
	if (len >= size || !tcpv4NodeIdIsWellFormed((const uint8_t *) arg, len))
	{
		return -1;
	}

	if (qbclNodeIdOfEid(arg, nodeId, size) < 0)
	{
		return -1;
	}

	if (!tcpv4NodeIdMatches(nodeId, arg))
	{
		nodeId[0] = '\0';
		return -1; /* An endpoint, not its node. */
	}

	return 0;
}

int qbclCertNodeId(const unsigned char *der, size_t derLen, char *nodeId,
		size_t size)
{
	const unsigned char *id;
	int		     idLen;

	if (nodeId == NULL || size == 0)
	{
		return -1;
	}

	nodeId[0] = '\0';
	idLen = qbclIa5String(der, derLen, &id);
	if (idLen <= 0 || (size_t) idLen >= size ||
			!tcpv4NodeIdIsWellFormed(id, (size_t) idLen))
	{
		return -1;
	}

	memcpy(nodeId, id, (size_t) idLen);
	nodeId[idLen] = '\0';
	return 0;
}

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bpsendreliable.c: send one bundle that ION will forward again after
 * a convergence-layer failure.
 *
 * ION keeps a bundle for re-forwarding after a failure only when it
 * can find it again by its ID, which an anonymous bundle - one sent
 * with no endpoint of its own, as bpsource sends - does not have, and
 * only when it asks for a reliable convergence layer (BP_RELIABLE),
 * which no bp tool does: their bundles are simply lost when a CLA
 * reports a failed transmission.  A test that needs to see a failed
 * bundle offered again sends it with this instead.
 *
 * Usage: bpsendreliable <own EID> <destination EID> <text> [ttl]
 */

// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bp.h"
#include "ion.h"
#include "sdrxn.h"
#include "zco.h"

int main(int argc, char *argv[])
{
	BpSAP		sap;
	Sdr		sdr;
	SdrObject	extent;
	SdrObject	zco;
	SdrObject	bundle;
	BpAncillaryData anc;
	int		len;
	int		ttl;

	if (argc < 4)
	{
		fprintf(stderr,
				"usage: bpsendreliable <own EID> <dest EID> "
				"<text> [ttl]\n");
		return 2;
	}

	len = (int) strlen(argv[3]);
	ttl = argc > 4 ? atoi(argv[4]) : 300;
	if (len == 0 || bp_attach() < 0)
	{
		fprintf(stderr, "bpsendreliable: no text, or no BP.\n");
		return 1;
	}

	if (bp_open(argv[1], &sap) < 0)
	{
		fprintf(stderr, "bpsendreliable: can't open %s.\n", argv[1]);
		bp_detach();
		return 1;
	}

	sdr = bp_get_sdr();
	CHKZERO(sdr_begin_xn(sdr));
	extent = sdr_malloc(sdr, len);
	if (extent)
	{
		sdr_write(sdr, extent, argv[3], len);
	}

	if (sdr_end_xn(sdr) < 0 || extent == 0)
	{
		bp_close(sap);
		bp_detach();
		return 1;
	}

	zco = ionCreateZco(ZcoSdrSource, extent, 0, len, BP_STD_PRIORITY, 0,
			ZcoOutbound, NULL);
	memset(&anc, 0, sizeof(anc));
	anc.flags = BP_RELIABLE;
	if (zco == 0 || zco == (SdrObject) ERROR ||
			bp_send(sap, argv[2], NULL, ttl, BP_STD_PRIORITY,
					NoCustodyRequested, 0, 0, &anc, zco,
					&bundle) < 1)
	{
		fprintf(stderr, "bpsendreliable: can't send.\n");
		bp_close(sap);
		bp_detach();
		return 1;
	}

	bp_close(sap);
	bp_detach();
	return 0;
}

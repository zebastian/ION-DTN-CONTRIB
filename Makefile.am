ACLOCAL_AMFLAGS = -I m4

# One subdirectory per contribution; each is included only when enabled at
# configure time (see --disable-cla-mqtt / --disable-app-bpsh).
SUBDIRS =
if ENABLE_CLA_MAIL
SUBDIRS += CLA/mail
endif
if ENABLE_CLA_MQTT
SUBDIRS += CLA/mqtt
endif
if ENABLE_CLA_MYSQL
SUBDIRS += CLA/mysql
endif
if ENABLE_CLA_QBCL
SUBDIRS += CLA/qbcl
endif
if ENABLE_CLA_QUIC
SUBDIRS += CLA/quic
endif
if ENABLE_CLA_QUOTA
SUBDIRS += CLA/quota
endif
if ENABLE_CLA_TCPV4
SUBDIRS += CLA/tcpv4
endif
if ENABLE_CLA_ZCL
SUBDIRS += CLA/zcl
endif
if ENABLE_APP_BPSH
SUBDIRS += APP/bpsh
endif
if ENABLE_APP_BPCMD
SUBDIRS += APP/bpcmd
endif
if ENABLE_APP_BPTUN
SUBDIRS += APP/bptun
endif
if ENABLE_APP_BPDEMUX
SUBDIRS += APP/bpdemux
endif
if ENABLE_APP_BPTIME
SUBDIRS += APP/bptime
endif

# Vendored ION-DTN private headers and the compatibility shims, shared by all
# contributions (see include/README).
EXTRA_DIST = README.md include/README include/bpP.h include/bpP-4.0.1.h \
	include/bpP-4.0.2.h include/bpP-4.1.3s.h include/bpP-4.1.4.h \
	include/bpP-4.2.0.h include/ioncompat.h include/compat/cbor.h \
	include/compat/crc.h include/contribnum.h

# `make valgrind` builds the enabled contributions and runs their unit tests
# and tests/ folders under valgrind and the sanitizers; it fails on anything
# found in the contributions' own code (see misc/valgrind/README.md).
# VALGRIND_TOOLS is a comma-separated choice of memcheck, helgrind, drd, tsan,
# asan, ionmem and coverage, or "all";
# VGCHECK_FLAGS passes further vgcheck options, e.g. "-k loopback".
VALGRIND_TOOLS = memcheck
VGCHECK_FLAGS =
valgrind:
	$(top_srcdir)/misc/valgrind/vgcheck -B $(abs_top_builddir) \
		-t $(VALGRIND_TOOLS) $(VGCHECK_FLAGS) $(SUBDIRS)
.PHONY: valgrind

EXTRA_DIST += misc/valgrind/README.md misc/valgrind/vgcheck \
	misc/valgrind/vgreport.py misc/valgrind/contrib.supp \
	misc/valgrind/tsan.supp misc/valgrind/ionmemtrace.c misc/valgrind/ionmemexit.c misc/valgrind/covexit.c \
	CLA/tcpv4/.vgcheck

# `make analyze` runs the static checks on the enabled contributions: gcc's
# -fanalyzer, clang-tidy and a build with ION's own compiler flags; it fails
# on findings not in misc/analyze/baseline.tsv (see misc/analyze/README.md).
ANALYZE_FLAGS =
analyze:
	$(top_srcdir)/misc/analyze/analyze -B $(abs_top_builddir) \
		$(ANALYZE_FLAGS) $(SUBDIRS)
.PHONY: analyze

EXTRA_DIST += misc/analyze/README.md misc/analyze/analyze \
	misc/analyze/summarize.py misc/analyze/clang-tidy.yaml \
	misc/analyze/baseline.tsv

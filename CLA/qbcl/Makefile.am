# Qubicle convergence layer adapter for ION-DTN (ngtcp2 + GnuTLS).
#
# Builds the qbcla daemon against an installed ION-DTN.  bpP.h is a private
# ION header that ION does not install; a copy is vendored under the top-level
# include/ (see include/README).

# The node ID unit of the TCPCLv4 CLA (see below), by an absolute path:
# the dependency files record it, and must still hold in a copy of this
# directory (misc/analyze, misc/valgrind).
TCPV4_SRC = $(abs_top_srcdir)/CLA/tcpv4/src

AM_CPPFLAGS = -I$(top_srcdir)/include -I$(TCPV4_SRC) $(ION_CFLAGS) \
	$(QBCL_CFLAGS)

bin_PROGRAMS = qbcla

noinst_HEADERS = src/qbcla.h src/qbclparse.h src/qbclsession.h \
	src/qbcltls.h src/qbcludp.h

# TLS backend (GnuTLS is the only one apt-installable today; an OpenSSL or
# wolfSSL qbcltls_*.c can be swapped in here behind the same interface).
QBCL_TLS_SOURCES = src/qbcltls_gnutls.c

# Sessions are keyed on node IDs, compared as RFC 9174 has TCPCLv4
# compare them.  The TCPCLv4 CLA's unit for that is free of any
# dependency, and is compiled here from CLA/tcpv4/src rather than copied,
# so that a fix to one is a fix to both; CLA/tcpv4's make check and make
# fuzz test it, and so do this directory's.  vpath finds it there, and
# its object stays in this directory.
vpath tcpv4%.c $(TCPV4_SRC)
TCPV4_SHARED_SOURCES = tcpv4nodeid.c

qbcla_SOURCES = src/qbcla.c src/qbclparse.c src/qbclsession.c \
	src/qbcludp.c $(QBCL_TLS_SOURCES)
nodist_qbcla_SOURCES = $(TCPV4_SHARED_SOURCES)
qbcla_LDADD = $(ION_LIBS) $(QBCL_LIBS) -lpthread

# --- test peer --- #
# tests/qbclpeer opens QUIC connections to a qbcla and does as little as a
# test needs: it holds a session open, or stops a handshake half way.  It
# needs ngtcp2 and GnuTLS but not ION, and it is built with the daemon,
# not installed.

noinst_PROGRAMS = tests/qbclpeer
tests_qbclpeer_SOURCES = tests/qbclpeer.c
tests_qbclpeer_CPPFLAGS = $(QBCL_CFLAGS)
tests_qbclpeer_LDADD = $(QBCL_LIBS)

# --- unit tests (make check) --- #
# qbclparse is dependency-free (no ION/ngtcp2), so the test overrides the
# ION include path with the source dir and the TCPCLv4 node ID unit's
# only.  It, and the fuzz replay below, link that unit's object as built
# for qbcla: with flags of their own, automake would compile it again by
# a rule that names the source as it is listed, which vpath cannot find.

check_PROGRAMS = qbclparse_test
TESTS = qbclparse_test
qbclparse_test_SOURCES = tests/qbclparse_test.c src/qbclparse.c
qbclparse_test_LDADD = tcpv4nodeid.$(OBJEXT)
qbclparse_test_CPPFLAGS = -I$(srcdir)/src -I$(TCPV4_SRC)

# qbcludp reports socket errors through ION's libraries, but its test
# needs no node: it sends batches over a loopback UDP socket and reads
# back the datagrams.
check_PROGRAMS += qbcludp_test
TESTS += qbcludp_test
qbcludp_test_SOURCES = tests/qbcludp_test.c src/qbcludp.c
qbcludp_test_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/src
qbcludp_test_LDADD = $(ION_LIBS)

# --- fuzzing --- #
# tests/fuzz/fuzz_parse.c is a libFuzzer entry point over src/qbclparse.c.
# Under `make check` it is linked with a plain driver that replays its
# checked-in corpus, so the inputs the fuzzer once found interesting keep
# passing whatever the compiler.  `make fuzz` builds it with clang's
# libFuzzer and sanitizers and runs it for FUZZ_TIME seconds, starting from
# that corpus; anything it finds is left in fuzz-artifacts/.

FUZZ_DIR = $(srcdir)/tests/fuzz
check_PROGRAMS += fuzz_parse_replay
TESTS += fuzz_parse_replay
fuzz_parse_replay_SOURCES = tests/fuzz/fuzz_replay.c \
	tests/fuzz/fuzz_parse.c src/qbclparse.c
fuzz_parse_replay_LDADD = tcpv4nodeid.$(OBJEXT)
fuzz_parse_replay_CPPFLAGS = -I$(srcdir)/src -I$(TCPV4_SRC) \
	-DFUZZ_CORPUS=\"$(FUZZ_DIR)/corpus/parse\"

FUZZ_CC = clang
FUZZ_TIME = 60
FUZZ_JOBS = 4
FUZZ_CFLAGS = -g -O1 -fsanitize=fuzzer,address,undefined \
	-fno-sanitize-recover=undefined -I$(srcdir)/src -I$(TCPV4_SRC)

fuzz:
	$(MKDIR_P) fuzz-bin fuzz-corpus/parse fuzz-artifacts
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_DIR)/fuzz_parse.c \
		$(srcdir)/src/qbclparse.c $(TCPV4_SRC)/tcpv4nodeid.c \
		-o fuzz-bin/fuzz_parse
	@echo "fuzzing parse for $(FUZZ_TIME) s..."
	@fuzz-bin/fuzz_parse fuzz-corpus/parse $(FUZZ_DIR)/corpus/parse \
		-max_total_time=$(FUZZ_TIME) -fork=$(FUZZ_JOBS) \
		-max_len=4096 -artifact_prefix=fuzz-artifacts/parse- \
		> fuzz-parse.log 2>&1; rc=$$?; tail -1 fuzz-parse.log; \
	if ls fuzz-artifacts/* >/dev/null 2>&1; then \
		echo "fuzzing found inputs, see fuzz-artifacts/:"; \
		ls fuzz-artifacts; exit 1; \
	fi; \
	exit $$rc

clean-local:
	rm -rf fuzz-bin fuzz-corpus fuzz-artifacts fuzz-*.log

.PHONY: fuzz

# --- man pages (generated from POD when pod2man is available) --- #

POD1 = doc/qbcla.pod

if HAVE_POD2MAN
man1_MANS = doc/qbcla.1
CLEANFILES = $(man1_MANS)

doc/%.1: doc/%.pod
	$(MKDIR_P) doc
	$(POD2MAN) -s 1 -c "ION-DTN-CONTRIB executables" $< $@
endif

EXTRA_DIST = \
	README.md \
	$(POD1) \
	tests

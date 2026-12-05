# bptime — two-way time transfer between ION-DTN neighbors.
#
# bptime runs the exchanges with ION: it serves time, lists the
# neighbors in contact, and runs one session with a neighbor.
# bptimed watches the contacts, runs a session when one opens, fits
# it and steers the clock through chrony.  Builds against an
# installed ION-DTN; uses ION's public headers, and include/ioncompat.h
# for the node-number calls that ION before 4.1.4 lacks.

AM_CPPFLAGS = -I$(top_srcdir)/include $(ION_CFLAGS)

bin_PROGRAMS = bptime
dist_bin_SCRIPTS = src/bptimed

noinst_HEADERS = src/bptime_msg.h src/bptime_plan.h
bptime_SOURCES = src/bptime.c src/bptime_msg.c src/bptime_plan.c
bptime_LDADD = $(ION_LIBS) -lpthread -lm

# --- unit tests (make check) --- #
# The message codec and the contact-plan checks need no ION, so their
# tests build with the source dir alone.  The simulation runs bptimed's
# estimator over sessions with exact light times, from low Earth orbit
# to Jupiter; the frame simulation, over both nodes moving in an inertial
# frame, against the time in that frame.

check_PROGRAMS = bptime_msg_test bptime_plan_test
TESTS = bptime_msg_test bptime_plan_test tests/bptime_sim_test.py \
	tests/bptime_frame_sim.py
bptime_msg_test_SOURCES = tests/bptime_msg_test.c src/bptime_msg.c
bptime_msg_test_CPPFLAGS = -I$(srcdir)/src
bptime_plan_test_SOURCES = tests/bptime_plan_test.c src/bptime_plan.c
bptime_plan_test_CPPFLAGS = -I$(srcdir)/src

TEST_EXTENSIONS = .py
PY_LOG_COMPILER = python3
AM_TESTS_ENVIRONMENT = BPTIMED=$(srcdir)/src/bptimed; export BPTIMED;

# --- fuzzing --- #
# tests/fuzz/fuzz_msg.c is a libFuzzer entry point over what reaches
# bptime from other nodes: the payloads of requests and replies.  Under
# `make check` it is linked with a plain driver that replays its
# checked-in corpus; `make fuzz` builds it with clang's libFuzzer and
# sanitizers and runs it for FUZZ_TIME seconds, starting from that
# corpus; anything it finds is left in fuzz-artifacts/.

FUZZ_DIR = $(srcdir)/tests/fuzz
check_PROGRAMS += fuzz_msg_replay
TESTS += fuzz_msg_replay
fuzz_msg_replay_SOURCES = tests/fuzz/fuzz_replay.c tests/fuzz/fuzz_msg.c \
	src/bptime_msg.c
fuzz_msg_replay_CPPFLAGS = -I$(srcdir)/src \
	-DFUZZ_CORPUS=\"$(FUZZ_DIR)/corpus/msg\"

FUZZ_CC = clang
FUZZ_TIME = 60
FUZZ_JOBS = 4
FUZZ_CFLAGS = -g -O1 -fsanitize=fuzzer,address,undefined \
	-fno-sanitize-recover=undefined -I$(srcdir)/src

fuzz:
	$(MKDIR_P) fuzz-bin fuzz-corpus/msg fuzz-artifacts
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_DIR)/fuzz_msg.c \
		$(srcdir)/src/bptime_msg.c -o fuzz-bin/fuzz_msg
	@echo "fuzzing messages for $(FUZZ_TIME) s..."
	@fuzz-bin/fuzz_msg fuzz-corpus/msg $(FUZZ_DIR)/corpus/msg \
		-max_total_time=$(FUZZ_TIME) -fork=$(FUZZ_JOBS) \
		-max_len=256 -artifact_prefix=fuzz-artifacts/msg- \
		> fuzz-msg.log 2>&1; rc=$$?; tail -1 fuzz-msg.log; \
	if ls fuzz-artifacts/* >/dev/null 2>&1; then \
		echo "fuzzing found inputs, see fuzz-artifacts/:"; \
		ls fuzz-artifacts; exit 1; \
	fi; \
	exit $$rc

clean-local:
	rm -rf fuzz-bin fuzz-corpus fuzz-artifacts fuzz-*.log tests/__pycache__

.PHONY: fuzz

# --- man pages (generated from POD when pod2man is available) --- #

POD1 = doc/bptime.pod doc/bptimed.pod

if HAVE_POD2MAN
man1_MANS = doc/bptime.1 doc/bptimed.1
CLEANFILES = $(man1_MANS)

doc/%.1: doc/%.pod
	$(MKDIR_P) doc
	$(POD2MAN) -s 1 -c "ION-DTN-CONTRIB executables" $< $@
endif

EXTRA_DIST = \
	README.md \
	install-deps.sh \
	tests/bptime_sim_test.py \
	tests/bptime_frame_sim.py \
	tests/fuzz/corpus/msg/request \
	tests/fuzz/corpus/msg/reply \
	tests/fuzz/corpus/msg/beacon \
	tests/fuzz/corpus/msg/extremes \
	tests/fuzz/corpus/msg/leading-zero \
	tests/fuzz/corpus/msg/minus-zero \
	tests/fuzz/corpus/msg/overflow \
	tests/fuzz/corpus/msg/trailing \
	tests/common/lib.sh \
	tests/common/check.py \
	tests/common/chronysock.py \
	tests/common/delayproxy.py \
	tests/bptime-2node/dotest \
	tests/bptime-2node/cleanup \
	tests/bptime-2node/.DURATION \
	tests/bptime-2node/node1/node.ionconfig \
	tests/bptime-2node/node1/node.ionrc \
	tests/bptime-2node/node1/node.bprc \
	tests/bptime-2node/node1/node.ipnrc \
	tests/bptime-2node/node2/node.ionconfig \
	tests/bptime-2node/node2/node.ionrc \
	tests/bptime-2node/node2/node.bprc \
	tests/bptime-2node/node2/node.ipnrc \
	tests/bptime-faults/dotest \
	tests/bptime-faults/cleanup \
	tests/bptime-faults/.DURATION \
	tests/bptime-faults/node1/node.ionconfig \
	tests/bptime-faults/node1/node.ionrc \
	tests/bptime-faults/node1/node.bprc \
	tests/bptime-faults/node1/node.ipnrc \
	tests/bptime-faults/node2/node.ionconfig \
	tests/bptime-faults/node2/node.ionrc \
	tests/bptime-faults/node2/node.bprc \
	tests/bptime-faults/node2/node.ipnrc \
	tests/bptime-ltp/dotest \
	tests/bptime-ltp/cleanup \
	tests/bptime-ltp/.DURATION \
	tests/bptime-ltp/node1/node.ionconfig \
	tests/bptime-ltp/node1/node.ionrc \
	tests/bptime-ltp/node1/node.ltprc \
	tests/bptime-ltp/node1/node.bprc \
	tests/bptime-ltp/node1/node.ipnrc \
	tests/bptime-ltp/node2/node.ionconfig \
	tests/bptime-ltp/node2/node.ionrc \
	tests/bptime-ltp/node2/node.ltprc \
	tests/bptime-ltp/node2/node.bprc \
	tests/bptime-ltp/node2/node.ipnrc \
	tests/bptime-relay/dotest \
	tests/bptime-relay/cleanup \
	tests/bptime-relay/.DURATION \
	tests/bptime-relay/node1/node.ionconfig \
	tests/bptime-relay/node1/node.ionrc \
	tests/bptime-relay/node1/node.bprc \
	tests/bptime-relay/node1/node.ipnrc \
	tests/bptime-relay/node2/node.ionconfig \
	tests/bptime-relay/node2/node.ionrc \
	tests/bptime-relay/node2/node.bprc \
	tests/bptime-relay/node2/node.ipnrc \
	tests/bptime-relay/node3/node.ionconfig \
	tests/bptime-relay/node3/node.ionrc \
	tests/bptime-relay/node3/node.bprc \
	tests/bptime-relay/node3/node.ipnrc \
	tests/bptime-ground/dotest \
	tests/bptime-ground/cleanup \
	tests/bptime-ground/.DURATION \
	tests/bptime-ground/node1/node.ionconfig \
	tests/bptime-ground/node1/node.ionrc \
	tests/bptime-ground/node1/node.bprc \
	tests/bptime-ground/node1/node.ipnrc \
	tests/bptime-ground/node2/node.ionconfig \
	tests/bptime-ground/node2/node.ionrc \
	tests/bptime-ground/node2/node.bprc \
	tests/bptime-ground/node2/node.ipnrc \
	tests/bptime-coldstart/dotest \
	tests/bptime-coldstart/cleanup \
	tests/bptime-coldstart/.DURATION \
	tests/bptime-coldstart/node1/node.ionconfig \
	tests/bptime-coldstart/node1/node.ionrc \
	tests/bptime-coldstart/node1/node.bprc \
	tests/bptime-coldstart/node1/node.ipnrc \
	tests/bptime-coldstart/node2/node.ionconfig \
	tests/bptime-coldstart/node2/node.ionrc \
	tests/bptime-coldstart/node2/node.bprc \
	tests/bptime-coldstart/node2/node.ipnrc \
	$(POD1)

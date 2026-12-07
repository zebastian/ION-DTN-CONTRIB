# linkimpair is a benchmarking helper, not part of the contrib build: it needs
# libnetfilter_queue and root to run, neither of which the CLAs themselves do.
#
#   make            build linkimpair
#   make check      check it on real packets, in namespaces of its own
#   make clean

CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra
LDLIBS  := -lm $(shell pkg-config --libs libnetfilter_queue 2>/dev/null || \
	echo -lnetfilter_queue -lnfnetlink)
CFLAGS  += $(shell pkg-config --cflags libnetfilter_queue 2>/dev/null)

all: linkimpair

linkimpair: linkimpair.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

check: linkimpair
	./selftest.py ./linkimpair

clean:
	rm -f linkimpair

.PHONY: all check clean

# shellcheck shell=sh
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
#
# Shared by bptime's tests: sourced by each dotest from its own test
# directory, which holds a node<N>/ directory per ION node.  The dotest
# reads FAIL, LIMIT, COMMON and BPTIMED.
# shellcheck disable=SC2034

HERE=$PWD
COMMON=$HERE/../common
export ION_NODE_LIST_DIR="$HERE"

FAIL=0
fail() { echo "FAILURE: $1"; FAIL=1; }
pass() { echo "  PASS: $1"; }

# On one host, ION's processing makes one leg differ from the other by a
# millisecond or so (the client's node is the busier), and a session in
# one contact reports a sigma of 1 to 2 ms: offsets are held to 3 ms.
# Under vgcheck the programs run many times slower and their timestamps
# jitter by tens of ms, so a fit may be rejected: the sessions must still
# complete, but their offsets are not held to a limit.
LIMIT=0.003
if [ -n "${VGCHECK_LOGDIR:-}" ]; then
    LIMIT=-
    echo "Under vgcheck: measuring only, limits not applied."
fi

# bptimed_ok <exit status>: 0, or 2 (rejected) when measuring only
bptimed_ok()
{
    [ "$1" -eq 0 ] || { [ "$LIMIT" = - ] && [ "$1" -eq 2 ]; }
}

# Stops what the test started (its *.pid files), then every node.
stop_all()
{
    for p in ./*.pid node*/*.pid; do
        [ -f "$p" ] || continue
        kill "$(cat "$p")" 2>/dev/null
        rm -f "$p"
    done

    for n in node*/; do
        (cd "$n" && ionstop >/dev/null 2>&1)
    done

    killm f >/dev/null 2>&1
}

# The program built in this tree comes first, else an installed one;
# skips the test (exit 2) if bptime, bptimed or a tool is missing,
# ION's own or one named in NEED.
find_programs()
{
    BUILT="$HERE/../.."
    if [ ! -x "$BUILT/bptime" ] && ! command -v bptime >/dev/null 2>&1; then
        echo "SKIP: bptime not built."
        exit 2
    fi
    export PATH="$BUILT:$PATH"

    BPTIMED=${BPTIMED:-$HERE/../../src/bptimed}
    [ -f "$BPTIMED" ] || BPTIMED=$(command -v bptimed)
    if [ -z "$BPTIMED" ]; then
        echo "SKIP: bptimed not found."
        exit 2
    fi

    # shellcheck disable=SC2086
    for t in ionadmin bpadmin ipnadmin ionstop killm python3 ${NEED:-}; do
        if ! command -v "$t" >/dev/null 2>&1; then
            echo "SKIP: '$t' not found."
            exit 2
        fi
    done
}

# start_node <N>: ION, LTP if configured, BP and the ipn plans
start_node()
{
    (
        cd "node$1" || exit 1
        ionadmin node.ionrc >/dev/null
        if [ -f node.ltprc ]; then
            ltpadmin node.ltprc >/dev/null
        fi
        bpadmin node.bprc >/dev/null
        ipnadmin node.ipnrc >/dev/null
    )
}

# start_nodes <N>...: starts each node and waits until it runs
start_nodes()
{
    for n in "$@"; do
        start_node "$n"
        if ! await "node$n/ion.log" "ipnfw is running" 50; then
            echo "ERROR: node $n did not start."
            tail -20 "node$n/ion.log" 2>/dev/null
            exit 1
        fi
    done
}

# load_plan <file> <N>...: gives each node the contact plan in <file>
load_plan()
{
    _lp_file=$1
    shift
    for n in "$@"; do
        (cd "node$n" && ionadmin "../$_lp_file" >/dev/null)
    done
}

# await <file> <text> <tenths of a second>
await()
{
    _aw_i=0
    while [ "$_aw_i" -lt "$3" ]; do
        _aw_i=$((_aw_i + 1))
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.1
    done

    return 1
}

# until_time <UNIX time>: sleeps until then
until_time()
{
    _ut_now=$(date +%s)
    [ "$1" -gt "$_ut_now" ] && sleep $(($1 - _ut_now))
}

stamp() { date -u -d "@$1" +%Y/%m/%d-%H:%M:%S; }

# Every test's plan gives its contacts this rate, bytes/s.
PLAN_RATE=100000

# proxy <pid file> <delayproxy.py arguments...>: starts a delay proxy.
# Both ways it sends at the plan's rate, one datagram after the other,
# as a radio does, so that what bptimed takes out of each leg for the
# sending time is there; a test that plans other rates gives them too.
proxy()
{
    _px_pid=$1
    shift
    python3 "$COMMON/delayproxy.py" --up-rate "$PLAN_RATE" \
        --down-rate "$PLAN_RATE" "$@" > "${_px_pid%.pid}.out" 2>&1 &
    echo $! > "$_px_pid"
    if ! await "${_px_pid%.pid}.out" "delayproxy" 50; then
        echo "ERROR: the delay proxy did not start."
        cat "${_px_pid%.pid}.out"
        exit 1
    fi
}

# serve <N> <EID>: runs bptime serve on node N
serve()
{
    (cd "node$1" && exec bptime serve "$2") &
    echo $! > "node$1/serve.pid"
    if ! await "node$1/ion.log" "bptime is serving time on: $2" 50; then
        echo "ERROR: bptime serve did not start on node $1."
        tail -20 "node$1/ion.log"
        exit 1
    fi
}

# check <what> <check.py arguments...>
check()
{
    _ck_what=$1
    shift
    if python3 "$COMMON/check.py" "$@" > check.out 2>&1; then
        pass "$_ck_what"
    else
        fail "$_ck_what"
    fi

    sed 's/^/      | /' check.out
}

# The banner ION's tests print: banner <purpose line>...
banner()
{
    echo "########################################"
    echo
    pwd | sed "s/\/.*\///" | xargs echo "NAME: "
    echo
    _bn_first=1
    for line in "$@"; do
        if [ "$_bn_first" = 1 ]; then
            echo "PURPOSE: $line"
            _bn_first=0
        else
            echo "         $line"
        fi
    done

    echo
    echo "########################################"
}

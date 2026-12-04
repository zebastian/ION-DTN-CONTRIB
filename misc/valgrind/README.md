# Valgrind and sanitizer checks

`vgcheck` runs the contributions' unit tests and `tests/` folders under these
tools:
- valgrind's memcheck, helgrind and drd;
- the compiler's ThreadSanitizer and AddressSanitizer;
- ION's own allocation trace.

It also measures which lines the tests run. `vgreport.py` then decides, for
every finding, whether it lies in the contributions' own code. The run fails
only on findings in the contributions' own code.

ION's shared-memory allocator leads valgrind to report a good deal inside ION
itself (see [Findings inside ION](#findings-inside-ion)). Those findings are
counted separately and do not fail the run.

```bash
make valgrind                                  # memcheck, every enabled contribution
make valgrind VALGRIND_TOOLS=all               # all tools, and coverage
misc/valgrind/vgcheck -t all CLA_TCPV4         # one contribution
misc/valgrind/vgcheck -t tsan,asan -k loopback APP_BPSH CLA_QUIC
misc/valgrind/vgcheck -B ../build --unit ALL   # a VPATH build, unit tests only
```

| Option | Meaning |
|---|---|
| `-t LIST` | `memcheck`, `helgrind`, `drd`, `tsan`, `asan`, `ionmem`, `coverage`, comma-separated, or `all` (default `memcheck`) |
| `-j N` | run up to N tests at once (default: half the CPUs, at most 8) |
| `--host` | run the tests in the host's namespaces, one at a time |
| `-B DIR` | the configured build tree (default: the source tree) |
| `-o DIR` | where logs and `report.txt` go (default: a new directory under `$TMPDIR`) |
| `--unit` / `--integ` | only the unit tests / only the `tests/` folders |
| `-k RE` | only the `tests/` folders whose name matches `RE` |
| `--scale N` | a test may take N times its `.DURATION` (default 8, 20 for helgrind and drd) |
| `--no-build` | do not run `make` first |

Contributions are named as for `test.sh` (`CLA_TCPV4` means `CLA/tcpv4`) or
as directories. `ALL` means every contribution the build tree has configured.

Exit status:
- 0: nothing was found in contribution code;
- 1: findings in contribution code, or in a program's own source that lies
  under no root (see "In the programs' own source" below);
- 2: a usage or setup error.

The tests need ION installed, as for `test.sh`.

## The tools

| Tool | Finds | How it runs |
|---|---|---|
| `memcheck` | invalid reads and writes on the heap, use after free, uninitialised values, leaks, descriptors left open | valgrind, on the normal build |
| `helgrind` | data races, lock misuse, lock-order inversions | valgrind, on the normal build |
| `drd` | data races, lock misuse | valgrind, on the normal build |
| `tsan` | data races, including correct use of atomics; deadlocks, thread leaks | ThreadSanitizer: a `-fsanitize=thread` build |
| `asan` | overruns of heap, stack and global buffers, use after free and after return, leaks, undefined behaviour | AddressSanitizer with UBSan and LeakSanitizer: a `-fsanitize=address,undefined` build |
| `ionmem` | ION working memory (`MTAKE`) and SDR space that a contribution's process allocated and never released | ION's own allocation trace, on the normal build |
| `coverage` | which lines the unit tests, corpus replays and integration tests run (does not fail the run) | a `--coverage` build |

**Where the tools differ:**
- **memcheck and ASan** find different things. ASan sees overruns of stack
  and global buffers, which memcheck cannot, but it sees nothing inside
  uninstrumented code: an overread done inside glibc's `sscanf` is one that
  only memcheck reports.
- **Helgrind and DRD** see the machine code only, where a relaxed atomic
  load or store is a plain `mov`. They report every atomic access as a race.
  TSan is compiled into the program and knows atomics for what they are.

**The sanitizer builds:** vgcheck builds the components again under the log
directory (`<tool>-build/`) and leaves the build tree alone. TSan uses the
build tree's compiler. ASan is built with clang where there is one; gcc
puts UBSan in a library of its own, which writes its findings to stderr
instead of the log. Both sanitizers run with the kernel's address-space
randomisation turned off (`setarch -R`). The sanitizers in Ubuntu 24.04
cannot cope with the randomisation its kernel uses.

## ION's allocation trace (`ionmem`)

ION's working memory and SDR outlive the processes that use them. Memory a
CLA or application allocates there and does not release stays allocated
until the node is restarted, or forever, in the case of the SDR. No other
tool sees this: valgrind and the sanitizers know nothing of ION's allocators,
except that memcheck reports some of it when a process exits cleanly.

ION can trace its allocators itself (`psm_start_trace`, `sdr_start_trace`,
built into ION 4.2.0). It records every allocation and release with the
source file, line and process. `ionmem` puts this to use:

- **Starting the trace:** the wrapper of each contribution program turns it
  on before the program starts (`ionmemtrace start`). Every process attached
  to the node joins it from then on.
- **Reading it out:** `killm` tears the node down, and the trace with it.
  So a `killm` shim, which `ionstop` runs too, first stops BP with
  `bpadmin .`. The CLAs shut down and release their memory, and the
  contributions' other programs get SIGTERM. Then the shim saves what the
  trace holds, and only then runs the real `killm`.
- **Which processes are judged:** only those that exited normally. A
  library preloaded by the wrapper (`ionmemexit.c`) notes each normal exit.
  A process killed by a signal releases nothing, so what it leaves says
  nothing about its code. The notes count such processes.
- **What counts as a finding:** working memory allocated in one of the
  contributions' source files, by one of their processes that exited
  normally, and never released.
- **For review, without failing the run:**
  - SDR space a contribution allocated and left in place. The SDR is
    persistent, and records such as an admin program's rules are meant to
    stay; only a reader of the code can tell them from leaks.
  - Working memory that ION's code allocated inside a contribution's
    process and never released. An example is an acquisition area from
    `bpGetAcqArea` that was never given back with `bpReleaseAcqArea`. ION
    also allocates on its own behalf in every process, so these need a
    look rather than a verdict.
- **Not reported:** ION's own SDR allocations inside a CLA's process. These
  are bundles still in flight.

**Limits:**
- Allocations made before the first contribution program started are not
  traced.
- In tests with several nodes, only the node the test directory belongs to
  is read out.

## Coverage (`coverage`)

`coverage` runs the tests against a `--coverage` build and lists, per
contribution and per source file, how many of the lines were run. gcov
writes its data only when a process exits normally. So the wrappers preload
`covexit.c`, which turns SIGTERM, SIGINT or SIGHUP into a normal exit for a
program that has no handler of its own for them. The test
programs' own sources are left out. The list goes into the report and into
`coverage.tsv`.
- **What it shows:** where none of the other tools can find anything,
  because the tests never get there.
- **For a change:** check that new code is run at all.

## Per-contribution settings: `.vgcheck`

A contribution may carry a `.vgcheck` file. At present it understands one
setting, `skip`, followed by tools that should not run on it. Give the reason
in a comment. `CLA/tcpv4` uses it because its session counters and flags are
relaxed atomics, by design. It runs under TSan, which handles them, instead of
under Helgrind and DRD:

```
# Races in tcpv4cla are checked with ThreadSanitizer only.  ...
skip helgrind drd
```

The report notes each tool a contribution skipped.

## Tests in their own namespaces

Most of a test's time goes to waiting for ION's timers and for bundles to
arrive, not to the tools. Running tests side by side is therefore what makes
a run short. All the tools on every contribution take about a quarter of an
hour on 24 CPUs.

Where the kernel lets an ordinary user create user namespaces, vgcheck starts
each test (`unshare --user --map-current-user --pid --net --ipc --mount`)
with these of its own:

- a loopback network, so ports cannot clash;
- System V and POSIX IPC and `/dev/shm`, so each test has its own ION node;
- `/tmp`, in which the source, build and log trees stay visible;
- a process table, so `killm` and `pkill` only reach the test's own
  processes;
- a copy of its test directory, so two tools can run the same test at once.
  The copy is kept in the log directory if the test fails;
- each program built in the build tree, or in an in-tree source directory,
  replaced by its wrapper. A test that starts a program by path
  (`../../prog`, or with its component's directory first on `PATH`) runs it
  under the tool too.

The test itself runs as the user, with none of the privileges used to set
this up.

Tests in namespaces cannot disturb one another, nor an ION node running on
the host. Use `--host` for a test that needs a service on the host's own
network, such as `CLA/mysql`'s MySQL server. Without namespaces, or with
`--host`, tests run one at a time as `test.sh` runs them, and each is
followed by `killm`, which stops every ION node on the host.

## What runs

1. **Build:** vgcheck runs `make` for each contribution (`all` plus its
   `check_PROGRAMS`), and builds the sanitizer copies. `make` judges by
   timestamps, so a source file copied in with its old timestamp is not
   rebuilt.
2. **Unit tests:** every program in the contribution's `check_PROGRAMS`
   (unit tests and fuzz-corpus replays) runs under each tool, from the
   contribution's build directory.
3. **Integration tests:** every `tests/*/dotest` runs from the source tree,
   under each tool. Each program in the contribution's `bin_PROGRAMS` is
   replaced by a wrapper that runs it under the tool:
   - **`PATH`:** the wrappers come first. That is also how ION's pseudoshell
     finds a CLA daemon when `bpadmin` or `ionstart` starts it.
   - **`$<PROGRAM>`:** each wrapper is also exported this way (`$BPTUN`,
     `$BPCMDD`, `$BPTRACEROUTE`), so a test can be given that binary.
   - **Process matching:** under valgrind a program is no longer named after
     itself. `pgrep`/`pkill` shims turn `-x <program>` into a match on the
     valgrind command line.
4. **Stopping the node gently:** ION's `killm`, which `ionstop` also runs,
   kills the node's processes with SIGKILL. A process killed that way writes
   no leak report and no coverage data, and releases none of ION's memory.
   So every tool has a `killm` shim, which does the following:
   1. it stops BP (`bpadmin .`), so the CLAs shut down;
   2. it sends the contributions' other programs SIGTERM;
   3. under `ionmem`, it saves ION's allocation trace;
   4. only then does it run the real `killm`.

   After each test, whatever still runs under a tool gets SIGTERM, and
   SIGKILL if that doesn't stop it. A test that kills a program itself with
   `pkill -9` still loses that program's reports; the notes count those
   processes.

**Valgrind settings:**
- All three valgrind tools run with `--num-callers=40 --gen-suppressions=all`.
  They write XML, which names the object file of every stack frame, and load
  `contrib.supp` on top of valgrind's default suppressions.
- Memcheck also runs with `--leak-check=full
  --show-leak-kinds=definite,indirect --errors-for-leak-kinds=definite,indirect
  --track-origins=yes --track-fds=yes`.

**Sanitizer settings:**
- All of them write a log per process.
- TSan, UBSan and LeakSanitizer never change a program's exit status. An
  ASan error ends the program, since it has already corrupted memory.

## Reading the report

`report.txt` (also printed) has these parts:

- **Tests:** every unit test and `tests/` folder with its result under each
  tool. It also shows how many of the contribution's processes ran under the
  tool, and how many of those were killed before they could report. A test
  that checks timing may fail under a tool, since the tools are many times
  slower. That is shown but does not by itself fail the run.
- **Findings in contribution code:** each distinct finding, with how often
  and where it occurred, its stacks, and a ready-made suppression where the
  tool has them. These fail the run.
- **In the programs' own source, under no `--root`:** findings in a C file
  of a program under test that lies under none of the roots, as when the
  tree was built or run at another path than the one the report was given
  (a tree bind-mounted elsewhere, say). They cannot be told from findings in
  contribution code, so they fail the run too; report again with `--root`
  set to the path the tree was at. The part is left out when there are none.
- **For review:** uninitialised values without a recorded origin (see below),
  and ION memory that ION's code left allocated in a contribution's process
  (see `ionmem`). These do not fail the run.
- **Not in contribution code:** counts per library (`libici`, `libbp`,
  `libgnutls`, ...).
- **Coverage:** with the `coverage` tool, lines run per contribution and per
  file.
- **Notes:** several kinds:
  - a program a test names but that never ran under the tool, because the
    test started it some way vgcheck cannot follow;
  - processes killed before they could report leaks and descriptors;
  - tools a contribution's `.vgcheck` file skips.

A finding belongs to the contributions when the first stack frame outside the
C library and the tool lies in the contributions' code. The vendored ION
headers in `include/` count as ION. Some kinds of finding use a different
stack:

- **Leak:** the stack that allocated the block, after skipping ION's
  allocators (`MTAKE`, `bpGetAcqArea`, the `psm` allocators). Whoever called
  the allocator received the memory.
- **Uninitialised value:** the stack that created the value, where valgrind
  recorded one.
- **Race (helgrind, TSan):** either of the two conflicting accesses.
- **Descriptor left open at exit:** the code that opened it.
- **Crash:** a crash by SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT or SIGSYS.
- **UBSan:** the source line it names.

## Findings inside ION

ION 4.2.0 tells memcheck about `MTAKE`/`MRELEASE` blocks, but not about the
`psm` partition's own headers or the list and tree nodes it allocates directly
(`psm_zalloc`). It also frees a block before telling valgrind. Memcheck
therefore reports invalid reads and writes and uninitialised values inside
`psm.c`, `smlist.c`, `smrbt.c`, `sdrmgt.c` and `zco.c`, whichever program
runs them. ION's working memory and SDR are also shared between processes,
but valgrind follows only one. ION's own `tcpcli` shows the same pattern under
memcheck.

The same taint reaches the pointers ION's allocator returns. A contribution
that tests or uses a pointer it just got from `MTAKE` can be reported as
using an uninitialised value, with no origin recorded. bpshd shows this. Real
uninitialised data in the contributions' code has an origin (a stack or heap
allocation). Findings without one are therefore listed for review instead of
failing the run.

## Suppressions

- **`contrib.supp`** (valgrind) and **`tsan.supp`** (ThreadSanitizer) hold
  suppressions for findings in contribution code that were checked and found
  to be false positives.
- **When to add one:** only once the finding is understood. Say in a comment
  why it is not a bug, and keep the entry as narrow as it can be. The report
  prints a ready-made entry under each finding, to trim from.
- **Findings in ION** need no suppression.

## Writing tests vgcheck can follow

- Start the contribution's programs from `PATH`, or through
  `PROG=${PROG:-prog}` when a test wants a particular binary, as
  `APP/bptun/tests/bptun-loopback` does with `$BPTUN`. In namespaces,
  vgcheck also catches programs started by path from the build tree. Without
  namespaces, these run without the tool, and the report's notes say so.
- Find processes with `pgrep`/`pkill`, either `-x <program>` or `-f`
  matching its name.
- Keep `.DURATION` realistic: it sets how long the test may take under a
  tool.
- Put unit tests and corpus replays in `check_PROGRAMS`, so they run here and
  under `make check`.

## Limits

- **Killed processes:** a process killed with SIGKILL writes no leak or
  descriptor report. The notes list such runs. Daemons should shut down on
  SIGTERM.
- **Overruns inside MTAKE blocks:** not seen by any tool, because ION's
  allocator has no red zones and is not instrumented.
- **What the sanitizers see:** only the contributions' own code is
  instrumented, not ION or the C library. An error inside those, such as an
  overread inside `sscanf`, is one only memcheck reports.
- **Races between processes:** all race detectors see the threads of one
  process. ION's shared memory is used by several processes at once, and
  races between processes through it are out of reach.
- **ION's locks:** on Linux these are POSIX named semaphores, which all
  three race detectors follow within a process.

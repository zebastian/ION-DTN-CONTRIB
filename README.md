# ION-DTN-CONTRIB

![ION-DTN-CONTRIB logo](misc/logo.png)

Community contributions for [ION-DTN](https://github.com/nasa-jpl/ION-DTN), NASA/JPL's
implementation of Delay/Disruption Tolerant Networking (DTN).

This repository collects contributions extending ION-DTN: 
- Convergence Layer Adapter (CLA)
- Link Service Adapter (LSA)
- applications interacting with ION-DTN / sending over it
- other software

## Information about the Software 
- The software in this repository is licensed under MIT.
- Each sub-project is written and maintained by the author of that project.

## Feedback and Contributions Welcome

Usage reports and contributions are both very welcome:

- **Tell us how you use it:** open an issue describing your setup and what
  worked or did not. Usage feedback shapes what gets improved.
- **Report bugs**, however small.
- **Contribute your own work:** new CLAs, LSAs, applications, examples, tests,
  and docs are welcome via pull request. Each sub-project is a directory under
  `<KIND>/<name>` with its own `README.md`.

## Building

Contributions are built against an **installed** ION-DTN.

On Debian/Ubuntu, install the build prerequisites first with `install-deps.sh`.
It installs the general toolchain and, optionally, each selected contribution's
own dependencies. Contributions are selected with `<KIND>_<NAME>` tokens that
map to the directory `<KIND>/<name>` (e.g. `CLA_MQTT` -> `CLA/mqtt`,
`APP_BPSH` -> `APP/bpsh`):

```bash
./install-deps.sh            # general build deps only
./install-deps.sh ALL        # general deps + every contribution
./install-deps.sh APP_BPSH   # general deps + the named contribution(s)
```

Runtime dependencies for the tests (brokers, servers, tools — see Testing) are
installed separately with a leading `test`:

```bash
./install-deps.sh test            # test deps for every contribution
./install-deps.sh test CLA_MYSQL  # test deps for the named contribution(s)
```

Then build (selecting which contributions to build — see below):

```bash
autoreconf -fi
./configure --enable-all
make
sudo make install
```

`configure` locates the installed ION headers and libraries (default prefix
`/usr/local`), passes ION's own platform macros (`-Dlinux -DSPACE_ORDER=3` on
64-bit Linux, which ION's `platform.h` needs to describe the installed
libraries correctly) and checks each contribution's own dependencies. Per-contribution
build notes and dependencies live in each sub-project's `README.md`.

The contributions build against every ION-DTN release from **4.0.0** (2020)
to **4.2.0**. The releases differ in the layout of one private header the
CLAs need (`bpP.h`, which ION does not install), in a few public calls that
arrived with 4.1.4, and in which headers the older releases install; verbatim
copies of `bpP.h` for each layout, the missing headers and a small shim for
the missing calls live under `include/`, and `include/bpP.h` picks the copy
matching the installed ION at compile time. `configure` reports the version it
found. See `include/README` for the details and for how to add a further
release.

`CLA/zcl` is the exception: it needs ION 4.1.4 or later, and configure
leaves it out on older releases.

Recent ION deprecates the `Object` and `Address` aliases of `SdrObject` and
`SdrAddress`, defining them only under `ION_USE_LEGACY_ALIASES`. The ION APIs
these contributions call still speak in `Object` - `bpP.h` itself is written in
it - so `configure` probes the installed headers and adds
`-DION_USE_LEGACY_ALIASES` when they no longer offer the aliases unasked.

Contributions are opt-in, the same way `install-deps.sh` and `test.sh` select
them: nothing is built by default, so enable each one you want (or all of
them). A contribution's dependency checks are skipped when it is not selected,
so e.g. a bpsh-only build needs no Paho MQTT library:

```bash
./configure --enable-all                  # build/install every contribution
./configure --enable-app-bpsh             # build/install only APP/bpsh
./configure --enable-cla-mqtt             # build/install only CLA/mqtt
./configure --enable-all --disable-cla-mqtt   # everything except CLA/mqtt
```

## Testing

`test.sh` exercises each selected contribution's `tests/` folder, using the
same `ALL` / `<KIND>_<NAME>` selection as `install-deps.sh`:

```bash
./test.sh                run every contribution's tests
./test.sh ALL            run every contribution's tests
./test.sh APP_BPSH       run only the named contribution(s)
```

Each test directory's `dotest` is run (exit 0 = pass) followed by its
`cleanup`. Tests marked `.optional` (e.g. ones needing an external broker) are
reported but never fail the run; any other failure makes `test.sh` exit
non-zero.
### Valgrind, sanitizers and ION's allocation trace

`make valgrind` builds every enabled contribution and runs its unit tests and
`tests/` folders under valgrind (memcheck, helgrind, drd) and, with
`VALGRIND_TOOLS`, under ThreadSanitizer and AddressSanitizer/UBSan builds,
with ION's own allocation trace (leaks of ION working memory and SDR space,
which no other tool sees), or with coverage measurement.
Each program a contribution builds runs under the tool however a test starts
it, including CLA daemons that ION spawns itself. The run fails if valgrind finds anything in the contributions'
own code; findings inside ION or other libraries are listed separately.
Where the kernel allows unprivileged user namespaces, each test runs in
namespaces of its own (network, IPC, `/tmp`, processes), several at once, and
without touching an ION node running on the host. See
`misc/valgrind/README.md`.

```bash
make valgrind                              # memcheck, every enabled contribution
make valgrind VALGRIND_TOOLS=all           # all of them
misc/valgrind/vgcheck -t all CLA_TCPV4     # one contribution, all of them
```

### Static checks

`make analyze` runs gcc's `-fanalyzer` and clang-tidy over every enabled
contribution and builds it with ION's own compiler flags, as a contribution
moved into ION would be built. It fails on findings not yet in
`misc/analyze/baseline.tsv`; see `misc/analyze/README.md`.

### On every change

Before a change to a contribution is committed, check that:

1. it builds without warnings (`CFLAGS='-g -O2 -Wall -Wextra'`);
2. `misc/analyze/analyze <KIND>_<NAME>` reports no new findings;
3. `make check` passes (unit tests and fuzz-corpus replays);
4. `./test.sh <KIND>_<NAME>` passes;
5. `make fuzz` in the contribution's directory runs clean, where it has that
   target (libFuzzer with AddressSanitizer and UBSan; needs clang);
6. `misc/valgrind/vgcheck -t all <KIND>_<NAME>` passes (memcheck, helgrind,
   drd, ThreadSanitizer, AddressSanitizer with UBSan, ION's allocation
   trace), and its coverage figures show the new code is tested.

A new contribution is covered by all of these when it follows the existing
ones. Its unit tests and corpus replays go in `check_PROGRAMS`. The codecs
get a `fuzz` target. Its `tests/*/dotest` find the contribution's programs on
`PATH`, or through a `$<PROGRAM>` variable (`BPTUN=${BPTUN:-bptun}`) when a
test needs a particular binary.

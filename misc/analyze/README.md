# Static checks

`analyze` checks the contributions' code without running it, and builds it
the way ION builds itself. It reports only findings in the contributions'
own files, and it fails only on findings that are not yet in
`baseline.tsv`.

```bash
make analyze                                   # every enabled contribution
misc/analyze/analyze CLA_TCPV4                 # one contribution
misc/analyze/analyze -t ionflags ALL           # one tool
misc/analyze/analyze --update-baseline ALL     # accept what is found now
```

| Tool | What it does |
|---|---|
| `fanalyzer` | gcc's static analyzer (`-fanalyzer`): leaks of memory and descriptors, double frees, use after free, NULL dereferences, out-of-bounds accesses, along paths the tests never take |
| `clang-tidy` | clang's static analyzer plus the bug-prone-pattern, CERT and thread-safety checks chosen in `clang-tidy.yaml` |
| `ionflags` | the code compiled with ION's own flags: `-std=iso9899:2018 -pedantic -Wall -Wextra -Wstrict-prototypes -Wshadow -Wpointer-arith -Wcast-qual -Wcast-align`. ION builds with `-Werror`, so each warning here would break a build of the contribution inside ION. |

**How it builds:** each component is built again in a copy of its build
directory under the output directory; the build tree is left alone.
- clang-tidy reads the compiler calls of a build made with the configured
  flags.
- Compiler warnings count only in the `ionflags` build.
- A run over every contribution takes about a minute and a half on 24 CPUs.

| Option | Meaning |
|---|---|
| `-t LIST` | `fanalyzer`, `clang-tidy`, `ionflags`, comma-separated, or `all` (default) |
| `-B DIR` | the configured build tree (default: the source tree) |
| `-o DIR` | where logs and `report.txt` go (default: a new directory under `$TMPDIR`) |
| `-j N` | parallel compiler runs (default: the CPUs) |
| `--update-baseline` | record what is found now as the baseline, for the contributions and tools checked |

Exit status:
- 0: no new findings;
- 1: new findings;
- 2: a usage or setup error.

## The baseline

`baseline.tsv` lists the findings that are known and accepted, and how many
of each.
- **Matching:** a finding is matched by tool, check, file, function and
  message, with numbers blanked, but not by line number. Edits elsewhere in
  a file therefore don't make known findings look new.
- **The report:** it lists each new finding with its line, and the baseline
  entries that no longer occur. Those vanish with the next
  `--update-baseline`.
- **What was baselined:** the first baseline recorded every finding there
  was when the tool was introduced. That includes some known small bugs,
  listed in the commit that introduced it, which are to be fixed.
- **Adding entries:** add a new finding only once it is understood to be a
  false positive, or a deliberate exception.

## What the checks cannot see

- **ION's allocator:** gcc's analyzer does not know that `MTAKE` allocates,
  so a descriptor or pointer stored in an `MTAKE`'d structure looks
  "leaked" to it. The sessions in bpshd and the engine in tcpv4 are in the
  baseline for that reason.
- **ION's idioms:** calling `bp_interrupt` or `ionPauseAttendant` from a
  signal handler is how ION's own tools stop. clang-tidy's signal-handler
  check flags it anyway.

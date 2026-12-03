#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""summarize.py - collect what analyze's tools reported about the
contributions' code, and compare it with the baseline.

usage: summarize.py --src DIR --out DIR --baseline FILE [--update-baseline]
                    --tool NAME... COMPONENT...

The logs are <out>/<tool>/<component>.log, as analyze writes them: compiler
diagnostics ("file:line:col: warning: message [flag]") and clang-tidy's,
which look the same.  Only diagnostics in the contributions' own files
count; those in ION's or the system's headers do not.

A finding is keyed by tool, check, file, function and message (with
numbers blanked), not by line, so that edits elsewhere in a file leave the
baseline valid; the baseline holds how many of each key are known.  Exit
status 1 if there are more of any key than the baseline allows.
"""

import collections
import os
import re
import sys

DIAG = re.compile(
    r"^(?P<file>[^\s:][^:]*):(?P<line>\d+):(?:(?P<col>\d+):)? "
    r"(?P<sev>warning|error|fatal error): (?P<msg>.*?)"
    r"(?: \[(?P<check>[^\]]+)\])?$"
)
FUNC = re.compile(r"^(?P<file>[^\s:][^:]*): In function '(?P<fn>[^']+)':$")


def parse_args(argv):
    opts = {"tools": [], "update": False}
    comps = []
    it = iter(argv)
    for a in it:
        if a == "--src":
            opts["src"] = next(it)
        elif a == "--out":
            opts["out"] = next(it)
        elif a == "--baseline":
            opts["baseline"] = next(it)
        elif a == "--update-baseline":
            opts["update"] = True
        elif a == "--tool":
            opts["tools"].append(next(it))
        else:
            comps.append(a)
    return opts, comps


def relative(path, comp, src, out, tool):
    """The diagnostic's file relative to the source tree, or None if it
    is not one of the contributions' files."""
    if not os.path.isabs(path):
        base = os.path.join(out, tool + "-build", comp)
        if tool == "clang-tidy":
            base = os.path.join(out, "plain-build", comp)
        path = os.path.normpath(os.path.join(base, path))
    path = os.path.normpath(path)
    for top in (
        os.path.join(out, "ionflags-build"),
        os.path.join(out, "fanalyzer-build"),
        os.path.join(out, "plain-build"),
        src,
    ):
        if path.startswith(top + os.sep):
            rel = os.path.relpath(path, top)
            if rel.split(os.sep)[0] in ("CLA", "APP", "include"):
                return rel
    return None


def collect(opts, comps):
    found = []  # (key, location)
    failed = []  # builds that failed
    for tool in opts["tools"]:
        for comp in comps:
            log = os.path.join(opts["out"], tool, comp.replace("/", "_") + ".log")
            if not os.path.exists(log):
                continue
            with open(log, errors="replace") as fh:
                lines = fh.readlines()
            func = {}
            for ln in lines:
                ln = ln.rstrip("\n")
                if ln.startswith("analyze: the ") and ln.endswith(" failed"):
                    failed.append(ln[len("analyze: ") :])
                    continue
                m = FUNC.match(ln)
                if m:
                    func[m.group("file")] = m.group("fn")
                    continue
                m = DIAG.match(ln)
                if not m:
                    continue
                rel = relative(m.group("file"), comp, opts["src"], opts["out"], tool)
                if rel is None:
                    continue
                check = m.group("check") or m.group("sev")
                if tool == "clang-tidy" and check.startswith("clang-diagnostic-"):
                    continue  # compiler warnings: the ionflags build
                msg = re.sub(r"\d+", "N", m.group("msg"))
                key = (tool, check, rel, func.get(m.group("file"), ""), msg)
                found.append((key, f"{rel}:{m.group('line')}", m.group("msg")))
    # One diagnostic can appear twice (a header seen from two files, or
    # a file built into two programs): count each location once.
    seen = set()
    unique = []
    for key, loc, msg in found:
        if (key, loc) not in seen:
            seen.add((key, loc))
            unique.append((key, loc, msg))
    return unique, failed


def load_baseline(path):
    base = collections.Counter()
    if os.path.exists(path):
        with open(path) as fh:
            for ln in fh:
                if not ln.strip() or ln.startswith("#"):
                    continue
                n, *key = ln.rstrip("\n").split("\t")
                base[tuple(key)] = int(n)
    return base


def main():
    opts, comps = parse_args(sys.argv[1:])
    found, failed = collect(opts, comps)
    counts = collections.Counter(key for key, _, _ in found)
    base = load_baseline(opts["baseline"])

    if opts["update"] and failed:
        print("baseline NOT updated: " + "; ".join(failed))
        return 1

    if opts["update"]:
        # Keep the entries of components and tools not checked this time.
        keep = {
            k: n
            for k, n in base.items()
            if k[0] not in opts["tools"]
            or not any(k[2].startswith(c + "/") for c in comps)
        }
        keep.update(counts)
        with open(opts["baseline"], "w") as fh:
            fh.write(
                "# Findings of misc/analyze/analyze that are known and "
                "accepted, as\n# count, tool, check, file, function, "
                'message.  Written by\n# "analyze --update-baseline"; '
                "see README.md.\n"
            )
            fh.writelines(
                "\t".join([str(keep[k])] + list(k)) + "\n" for k in sorted(keep)
            )
        print(
            f"baseline updated: {sum(counts.values())} finding(s) in "
            f"{len(counts)} kind(s) recorded"
        )
        return 0

    new = []
    left = dict(base)
    for key, loc, msg in sorted(found, key=lambda f: (f[0], f[1])):
        if left.get(key, 0) > 0:
            left[key] -= 1
        else:
            new.append((key, loc, msg))

    out = []
    w = out.append
    w(f"analyze report for {opts['out']}")
    w("")
    per_tool = collections.Counter(key[0] for key, _, _ in found)
    for tool in opts["tools"]:
        known = sum(min(base.get(k, 0), n) for k, n in counts.items() if k[0] == tool)
        w(
            f"  {tool:11} {per_tool.get(tool, 0):4} finding(s), "
            f"{known} of them in the baseline"
        )
    w("")
    for f in failed:
        w(f"BUILD FAILED: {f} (see its log); it was not fully analysed")
    if failed:
        w("")
    w(f"=== NEW FINDINGS: {len(new)} ===")
    for key, loc, msg in new:
        tool, check, _rel, fn, _ = key
        where = f"{loc}" + (f" (in {fn})" if fn else "")
        w(f"[{tool}] {where}: {msg} [{check}]")
    gone = [
        k
        for k, n in base.items()
        if k[0] in opts["tools"]
        and n > counts.get(k, 0)
        and any(k[2].startswith(c + "/") for c in comps)
    ]
    if gone:
        w("")
        w(
            f"=== Baseline entries no longer found: {len(gone)} "
            f"(run with --update-baseline to drop them) ==="
        )
        for k in sorted(gone):
            w(
                f"[{k[0]}] {k[2]}"
                + (f" (in {k[3]})" if k[3] else "")
                + f": {k[4]} [{k[1]}]"
            )
    w("")
    if failed:
        w(
            f"RESULT: FAIL, {len(failed)} build(s) failed"
            + (f", {len(new)} new finding(s)" if new else "")
        )
    else:
        w(
            "RESULT: "
            + (f"FAIL, {len(new)} new finding(s)" if new else "PASS, no new findings")
        )
    print("\n".join(out))
    return 1 if new or failed else 0


if __name__ == "__main__":
    sys.exit(main())

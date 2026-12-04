#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""vgreport.py - sort the findings of a vgcheck run by whose code they lie in.

usage: vgreport.py --root DIR [--root DIR ...] LOGDIR

LOGDIR is what vgcheck wrote: per tool, one directory per test (or "unit")
holding <program>.<pid>.xml and .log for every process valgrind ran.  The
roots are the contributions' source and build trees: a frame is the
contributions' own code when its object file lies under one of them.

Each finding is put down to one owner:

  contrib       the first frame that is not the C library or valgrind
                itself is the contributions' code.  For a leak or an
                uninitialised value, ION's allocators (MTAKE and the like)
                are skipped too, and it is the stack that allocated the
                block or created the value that counts.  For a helgrind
                race, either of the two conflicting accesses counts.
  unattributed  an uninitialised value used in the contributions' code,
                for which valgrind recorded no origin.  This is what ION's
                shared-memory allocator does to pointers it hands out (see
                README.md); it is listed for review but does not fail the
                run.
  unrooted      a source file of the program under test itself that lies
                under no root: the roots do not say where the tree was when
                the program was built (a tree bind-mounted elsewhere, say),
                so its findings cannot be told from the contributions'.
                These fail the run; give the root it was at.
  other         ION or another library.

Exit status: 1 if there is any "contrib" or "unrooted" finding, else 0.
"""

import collections
import glob
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

# Objects whose frames never decide who owns a finding.
SYSTEM_OBJ = re.compile(
    r"/vgpreload_|/usr/libexec/valgrind/"
    r"|/(libc|libm|libdl|librt|libpthread)\.so"
    r"|/ld-linux[^/]*\.so"
)

# ION functions that hand the memory they allocate to their caller.
ALLOCATORS = {
    "allocFromIonMemory",
    "bpGetAcqArea",
    "Psm_malloc",
    "Psm_zalloc",
    "psm_malloc",
    "psm_zalloc",
}

# ION headers vendored into include/: their code is ION's, not ours.
VENDORED = re.compile(r"/include/bpP[^/]*\.h$")

# Sanitizer report frames:
#   TSan: #0 func /path/file.c:12:3 (module+0x1234) (BuildId: ...)
#   ASan: #0 0x7f00 in func /path/file.c:12:3 (/path/module+0x1234)
TSAN_FRAME = re.compile(r"^\s+#\d+ (\S+)(?: (\S+))? \((\S+?)\+0x[0-9a-fA-F]+\)")
ASAN_FRAME = re.compile(
    r"^\s+#\d+ 0x[0-9a-fA-F]+(?: in (\S+))?(?: ([^ (]\S*))?"
    r"(?: \(([^)]+?)\+0x[0-9a-fA-F]+\))?"
)
SAN_SYSTEM = re.compile(
    r"^(libtsan|libasan|libubsan|liblsan|libc|libm"
    r"|libpthread|libdl|librt|ld-linux)[.-]"
)

LEAKS = {
    "Leak_DefinitelyLost",
    "Leak_IndirectlyLost",
    "Leak_PossiblyLost",
    "Leak_StillReachable",
}
UNINIT = {"UninitCondition", "UninitValue", "ClientCheck"}
FATAL = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGSYS"}

# Text-log frames (used only for open descriptors): C library functions
# that create descriptors, and glibc's own source directories.
FD_FNS = re.compile(
    r"^(__)?(GI_)?_*(libc_)?(open|open64|openat|openat64|creat"
    r"|socket|socketpair|accept4?|pipe2?|dup[23]?|fopen"
    r"|fopen64|fdopen|tmpfile|mkstemp|mkostemp|eventfd"
    r"|epoll_create1?|timerfd_create|signalfd|inotify_init1?"
    r"|memfd_create|syscall|shm_open|mq_open|opendir"
    r"|_IO_\w+|fopen_internal|open_nocancel|open64_nocancel"
    r"|\w+_nocancel)(@\S*)?$"
)
GLIBC_DIR = re.compile(
    r"^(\./)*(libio|io|socket|misc|nptl|sysdeps|stdio-common"
    r"|posix|login|inet|resolv|nss|stdlib|string|malloc"
    r"|time|signal|rt|elf|dlfcn|iconv|intl|locale|wcsmbs"
    r"|csu|dirent|debug)/"
)


# Where vgcheck's isolate() puts the real programs that an integration test's
# wrappers run: bind mounts of the contributions' own programs, which exist
# only inside the test's namespaces, so that afterwards no realpath leads
# from there back to the build tree.  Every object there is ours.
WRAPPED_PROGS = "/dev/shm/.vgcheck/real/"


class Owner:
    def __init__(self, roots):
        self.roots = [os.path.realpath(r).rstrip("/") + "/" for r in roots]
        # The executable of the process whose findings are being judged:
        # vgcheck runs only the contributions' own programs under
        # valgrind, so its frames are theirs, wherever it lies.
        self.exe = ""

    def mine(self, path):
        if path.startswith(WRAPPED_PROGS):
            return True
        path = os.path.realpath(path) if path.startswith("/") else path
        return any(path.startswith(r) for r in self.roots)

    def frame(self, f):
        """'system', 'contrib' or 'other' for one XML frame."""
        obj = f.get("obj", "")
        path = f.get("path", "")
        if not obj or SYSTEM_OBJ.search(obj):
            return "system"
        if path.startswith(("/usr/include/", "/usr/lib/gcc/")):
            return "system"  # C library code inlined from its headers
        exe = self.exe and os.path.basename(obj) == os.path.basename(self.exe)
        if not exe and not self.mine(obj):
            return "other"
        if path.startswith("/") and not self.mine(path):
            # Inlined from some other project's header; but a C file of the
            # program's own is its own, and lies where no root says.
            return "unrooted" if path.endswith(".c") else "other"
        if VENDORED.search(path):
            return "other"
        return "contrib"

    def stack(self, frames, skip_alloc=False):
        """The owner of the first frame that decides, and that frame.

        With skip_alloc, for an allocation stack, the frames up to and
        including the last of ION's allocators are skipped: whoever called
        that allocator received the memory (bpGetAcqArea, for one, makes
        further blocks of its own through MTAKE)."""
        start = 0
        if skip_alloc:
            for i, f in enumerate(frames):
                if f.get("fn", "") in ALLOCATORS:
                    start = i + 1
        for f in frames[start:]:
            c = self.frame(f)
            if c == "system":
                continue
            return c, f
        return "system", None

    def text_frame(self, fn, where):
        """Like frame(), for a frame of the text log."""
        if where.startswith("in "):
            obj = where[3:]
            if SYSTEM_OBJ.search(obj) or obj.startswith(("/lib", "/usr/lib")):
                return "system"
            return "contrib" if self.mine(obj) else "other"
        path = where.rsplit(":", 1)[0]
        if (
            FD_FNS.match(fn)
            or GLIBC_DIR.match(path)
            or path.startswith(("/usr/include/", "/usr/lib/gcc/"))
        ):
            return "system"
        if path.startswith("/") and self.mine(path) and not VENDORED.search(path):
            return "contrib"
        return "other"


def san_frame_class(own, f, modules, compdirs):
    """'system', 'contrib' or 'other' for a sanitizer report frame.

    The sanitizer builds compile with paths relative to the component's
    directory, so a frame is told by its module (one of the contributions'
    programs) where the report names one, and otherwise by whether its
    relative path is a file of the component."""
    path, mod = f.get("path", ""), os.path.basename(f.get("obj", ""))
    if (
        SAN_SYSTEM.match(mod)
        or "libsanitizer" in path
        or path.startswith(("/usr/include/", "/usr/lib/gcc/"))
    ):
        return "system"
    if VENDORED.search(path):
        return "other"
    if mod:
        if mod not in modules:
            return "other"
        # In one of our programs, but without a source line: the
        # sanitizer's runtime, which clang links into the program.
        return "contrib" if path else "system"
    if path.startswith("/"):
        return "contrib" if own.mine(path) else "other"
    if path:
        if any(os.path.isfile(os.path.join(d, path)) for d in compdirs):
            return "contrib"
        if GLIBC_DIR.match(path) or path.startswith("../"):
            return "system"
    return "other"


def san_decide(own, st, modules, skip_alloc=False):
    start = 0
    if skip_alloc:
        for i, f in enumerate(st):
            if f.get("fn", "") in ALLOCATORS:
                start = i + 1
    for f in st[start:]:
        c = san_frame_class(own, f, modules[0], modules[1])
        if c != "system":
            return c, f
    return "system", None


def san_frame(fn, where, mod):
    where = "" if where in (None, "<null>") else where
    fpath, _, line = where.partition(":")
    return {
        "fn": fn or "???",
        "path": fpath,
        "file": os.path.basename(fpath),
        "line": line.split(":")[0],
        "obj": mod or "",
    }


def parse_asan(path, own, modules):
    """Findings in one AddressSanitizer, LeakSanitizer or UBSan log."""
    out = []
    with open(path, errors="replace") as fh:
        lines = fh.read().splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        ub = re.match(r"^(\S+?):(\d+):\d+: runtime error: (.*)$", ln)
        er = re.search(r"ERROR: (AddressSanitizer|LeakSanitizer): (.*)$", ln)
        if not ub and not er:
            i += 1
            continue
        # Collect sections: (header, frames) until the report ends.
        sections = [(ln.strip(), [])]
        j = i + 1
        while j < len(lines):
            t = lines[j]
            if (
                t.startswith("SUMMARY:")
                or re.match(
                    r"^\S+?:\d+:\d+: runtime "
                    r"error: ",
                    t,
                )
                or "ERROR: AddressSanitizer" in t
                or "ERROR: LeakSanitizer" in t
            ):
                break
            fm = ASAN_FRAME.match(t)
            if fm:
                sections[-1][1].append(san_frame(*fm.groups()))
            elif t.strip() and not t.startswith("    "):
                sections.append((t.strip(), []))
            j += 1
        i = j
        if ub:
            kind = "UBSan: " + re.sub(r"'.*?'|\d+", "…", ub.group(3))[:60]
            f = {
                "fn": "",
                "path": ub.group(1),
                "file": os.path.basename(ub.group(1)),
                "line": ub.group(2),
            }
            o = san_frame_class(own, f, modules[0], modules[1])
            if o != "contrib" and sections[0][1]:
                o, f = san_decide(own, sections[0][1], modules)
            out.append(
                (
                    o,
                    kind,
                    ub.group(3),
                    (kind, short(f)),
                    [(sections[0][0], sections[0][1])],
                    None,
                    f,
                )
            )
            continue
        if er.group(1) == "LeakSanitizer":
            for head, st in sections[1:]:
                lk = re.match(r"(Direct|Indirect) leak of", head)
                if not lk or not st:
                    continue
                o, f = san_decide(own, st, modules, skip_alloc=True)
                out.append(
                    (
                        o,
                        f"{lk.group(1)} leak",
                        head,
                        (f"{lk.group(1)} leak", short(f)),
                        [("", st)],
                        None,
                        f,
                    )
                )
            continue
        kind = er.group(2).split(" on ")[0].split(" (")[0]
        secs = [(h, st) for h, st in sections if st]
        if not secs:
            continue
        o, f = san_decide(own, secs[0][1], modules)
        head = re.sub(r"0x[0-9a-fA-F]+", "0x…", er.group(2))
        out.append((o, kind, head, (kind, short(f)), secs, None, f))
    return out


def parse_tsan(path, own, modules):
    """Findings in one ThreadSanitizer log."""
    out = []
    with open(path, errors="replace") as fh:
        text = fh.read()
    for block in re.split(r"^={10,}$", text, flags=re.MULTILINE):
        m = re.search(r"WARNING: ThreadSanitizer: (.+?) \(pid=\d+\)", block)
        if not m:
            continue
        kind = m.group(1)
        sections = []
        for ln in block.splitlines():
            fm = TSAN_FRAME.match(ln)
            if fm:
                if not sections:
                    sections.append(("", []))
                fn, where, mod = fm.groups()
                where = "" if where in (None, "<null>") else where
                fpath, _, line = where.partition(":")
                sections[-1][1].append(
                    {
                        "fn": fn,
                        "path": fpath,
                        "file": os.path.basename(fpath),
                        "line": line.split(":")[0],
                        "obj": mod,
                    }
                )
            elif re.match(r"^  \S.*:$", ln):
                sections.append((ln.strip(), []))
        sections = [(h, st) for h, st in sections if st]
        if not sections:
            continue

        def decide(st):
            return san_decide(own, st, modules)

        if kind.startswith("data race") and len(sections) > 1:
            o1, f1 = decide(sections[0][1])
            o2, f2 = decide(sections[1][1])
            o = "contrib" if "contrib" in (o1, o2) else o1
            f = f1 if o1 == o else f2
            key = (kind,) + tuple(sorted((short(f1), short(f2))))
        else:
            o, f = decide(sections[0][1])
            key = (kind, short(f))
        head = re.sub(r"0x[0-9a-fA-F]+", "0x…", sections[0][0])
        head = re.sub(r"\bT\d+\b", "T", head)
        out.append(
            (
                o,
                kind,
                f"{kind}: {head}",
                key,
                sections,
                f"race:{f['fn']}" if f and kind.startswith("data race") else None,
                f,
            )
        )
    return out


# ION's trace report (sptrace_report), one line per unmatched operation.
IONMEM_LINE = re.compile(
    r"\(\s*\d+\) at line\s+(\d+) of\s+(.*?) \(pid\s+(\d+)\): "
    r"(?:allocated object\s+-?\d+ of size\s+(\d+), not yet "
    r"freed|(freed object\s+-?\d+, not currently allocated))"
)


def contrib_sources(roots):
    names = set()
    for root in roots:
        for top in ("APP", "CLA", "include"):
            for dp, _, fs in os.walk(os.path.join(root, top)):
                names.update(f for f in fs if f.endswith((".c", ".h")))
    return names


def parse_ionmem(path, sources, pids):
    """Findings in one saved ION trace.  pids maps the contributions'
    processes in the test that exited normally to their program names;
    one killed by a signal released nothing, so its allocations say
    nothing about its code."""
    out = []
    space = "working memory"
    running = set()
    with open(path, errors="replace") as fh:
        trace = fh.readlines()
    for ln in trace:
        if ln.startswith("== running:"):
            running = set(ln.split(":", 1)[1].split())
            continue
        if ln.startswith("== "):
            space = ln[3:].strip()
            continue
        m = IONMEM_LINE.search(ln)
        if not m:
            continue
        line, name, pid, _size, bad_free = m.groups()
        if pid not in pids or pid in running:
            continue
        base = os.path.basename(name.strip())
        ours = base in sources or (
            len(name.strip()) >= 32 and any(src.startswith(base) for src in sources)
        )
        prog = pids[pid]
        f = {"fn": "", "path": name.strip(), "file": base, "line": line}
        kind = "SdrLeak" if space == "sdr" else "IonMemLeak"
        if bad_free:
            out.append(
                (
                    "unattributed" if ours else "other",
                    kind + "Free",
                    (
                        f"{prog} freed, at {base}:{line}, {space} that was "
                        f"not allocated while the trace ran"
                    ),
                    (kind + "Free", short(f), prog),
                    [],
                    None,
                    f,
                )
            )
        elif ours and space != "sdr":
            out.append(
                (
                    "contrib",
                    kind,
                    (
                        f"{prog} allocated {space} at "
                        f"{base}:{line} and never released it"
                    ),
                    (kind, short(f), prog),
                    [],
                    None,
                    f,
                )
            )
        elif ours:
            # The SDR is persistent: records such as rules are meant to
            # stay, and only a reader of the code can tell them from
            # leaks.
            out.append(
                (
                    "unattributed",
                    kind,
                    (
                        f"{prog} allocated {space} "
                        f"at {base}:{line} that is still there (a record "
                        f"meant to stay, or a leak)"
                    ),
                    (kind, short(f), prog),
                    [],
                    None,
                    f,
                )
            )
        elif space != "sdr":
            out.append(
                (
                    "unattributed",
                    kind,
                    (
                        f"ION code ({base}:{line}) allocated {space} in "
                        f"{prog} that was never released"
                    ),
                    (kind, short(f), prog),
                    [],
                    None,
                    f,
                )
            )
        # ION's own SDR allocations in a CLA are bundles still in flight.
    return out


def coverage(logdir):
    """Lines run per source file of the coverage build, as
    {relative path: (lines run, lines)}, or None without one."""
    top = os.path.join(logdir, "coverage-build")
    if not os.path.isdir(top):
        return None
    lines = collections.defaultdict(dict)
    for gcda in glob.glob(os.path.join(top, "**", "*.gcda"), recursive=True):
        try:
            res = subprocess.run(
                ["gcov", "--json-format", "--stdout", gcda],
                cwd=os.path.dirname(gcda),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        for doc in res.stdout.splitlines():
            try:
                data = json.loads(doc)
            except ValueError:
                continue
            cwd = data.get("current_working_directory", "")
            for f in data.get("files", []):
                path = os.path.normpath(os.path.join(cwd, f["file"]))
                rel = os.path.relpath(path, top)
                if rel.startswith("..") or "/tests/" in "/" + rel:
                    continue
                for ln in f.get("lines", []):
                    n = ln["line_number"]
                    lines[rel][n] = lines[rel].get(n, 0) + ln["count"]
    return {
        rel: (sum(1 for c in ls.values() if c), len(ls))
        for rel, ls in lines.items()
        if ls
    }


def frames_of(stack_el):
    out = []
    if stack_el is None:
        return out
    for fr in stack_el.findall("frame"):
        d = {k: (fr.findtext(k) or "") for k in ("obj", "fn", "dir", "file", "line")}
        if d["file"]:
            d["path"] = os.path.join(d["dir"], d["file"]) if d["dir"] else d["file"]
        out.append(d)
    return out


def describe(f):
    if f is None:
        return "?"
    where = f.get("path") or f.get("obj", "?")
    if f.get("line"):
        where += ":" + f["line"]
    return f"{f.get('fn') or '???'} ({where})"


def short(f):
    """Frame text for a context key: function, file name and line."""
    if f is None:
        return "?"
    name = os.path.basename(f.get("file") or f.get("obj", "?"))
    return f"{f.get('fn') or '???'}@{name}:{f.get('line', '')}"


def parse_xml(path):
    """The tool, whether the process finished, the errors and fatal signals
    in one valgrind XML file, which may be cut short if the process was
    killed, and the executable the process ran."""
    with open(path, errors="replace") as fh:
        text = fh.read()
    finished = bool(re.search(r"<state>\s*FINISHED\s*</state>", text))
    tool = (re.search(r"<tool>(\w+)</tool>", text) or [None, "?"])[1]
    exe = (re.search(r"<argv>\s*<exe>(.*?)</exe>", text) or [None, ""])[1]
    items = []
    for m in re.finditer(r"<(error|fatal_signal)>.*?</\1>", text, re.DOTALL):
        try:
            el = ET.fromstring(m.group(0))
        except ET.ParseError:
            continue
        items.append(el)
    return tool, finished, items, exe


def analyse_error(el, own):
    """(owner, kind, headline, context key, stacks, suppression, the
    frame that decided the owner), or None for nothing to report."""
    if el.tag == "fatal_signal":
        sig = el.findtext("signame") or "?"
        if sig not in FATAL:
            return None
        st = frames_of(el.find("stack"))
        o, f = own.stack(st)
        return (
            o,
            "Crash",
            f"Process terminated by {sig}",
            ("Crash", sig, short(f)),
            [("", st)],
            None,
            f,
        )

    kind = el.findtext("kind") or "?"
    what = el.findtext("what") or el.findtext("xwhat/text") or ""
    stacks = []
    label = ""
    for ch in el:
        if ch.tag == "auxwhat":
            label = ch.text or ""
        elif ch.tag == "xauxwhat":
            label = ch.findtext("text") or ""
        elif ch.tag == "stack":
            stacks.append((label, frames_of(ch)))
            label = ""
        elif ch.tag == "origin":
            stacks.append(
                ("origin: " + (ch.findtext("what") or ""), frames_of(ch.find("stack")))
            )
    supp = el.findtext("suppression/rawtext")
    primary = stacks[0][1] if stacks else []
    origin = next(
        (st for lb, st in stacks if "Uninitialised value was created" in lb), None
    )

    if kind in LEAKS:
        o, f = own.stack(primary, skip_alloc=True)
        key = (kind, short(f))
    elif kind in UNINIT or (kind == "SyscallParam" and "uninitialised" in what):
        if origin:
            o, f = own.stack(origin, skip_alloc=True)
            key = (kind, "origin", short(f))
        else:
            o, f = own.stack(primary)
            if o == "contrib":
                o = "unattributed"
            key = (kind, short(f))
    elif kind == "Race" and len(stacks) > 1:
        o1, f1 = own.stack(primary)
        o2, f2 = own.stack(stacks[1][1])
        o = "contrib" if "contrib" in (o1, o2) else o1
        f = f1 if o1 == o else f2
        key = (kind,) + tuple(sorted((short(f1), short(f2))))
    else:
        o, f = own.stack(primary)
        key = (kind, short(f))
    headline = re.sub(r" in loss record \d+ of \d+", "", what)
    headline = re.sub(r"0x[0-9A-Fa-f]+", "0x…", headline)
    headline = re.sub(r"thread #?\d+", "thread N", headline)
    return o, kind, headline, key, stacks, supp, f


def parse_fds(path, own):
    """Descriptors left open at exit, from the text log."""
    with open(path, errors="replace") as fh:
        lines = [re.sub(r"^==\d+== ?", "", ln.rstrip("\n")) for ln in fh]
    out = []
    i = 0
    while i < len(lines):
        m = re.match(r"Open (.+?) (\d+): ?(.*)$", lines[i])
        if not m or not lines[i].startswith("Open "):
            i += 1
            continue
        frames = []
        j = i + 1
        while j < len(lines):
            fm = re.match(r"\s+(at|by) 0x[0-9A-Fa-f]+: (.*?)(?: \((.*)\))?$", lines[j])
            if not fm:
                break
            frames.append((fm.group(2), fm.group(3) or ""))
            j += 1
        decider = None
        o = "other"
        for fn, where in frames:
            c = own.text_frame(fn, where)
            if c == "system":
                continue
            o, decider = c, (fn, where)
            break
        if frames and decider is not None:
            fn, where = decider
            f = {
                "fn": fn,
                "file": where.rsplit(":", 1)[0],
                "line": where.rsplit(":", 1)[1] if ":" in where else "",
            }
            out.append(
                (
                    o,
                    "FdLeak",
                    f"Open {m.group(1)} at exit: {m.group(3)[:80]}",
                    ("FdLeak", short(f)),
                    [("", [{"fn": a, "path": b} for a, b in frames])],
                    None,
                    f,
                )
            )
        i = j
    return out


def main():
    args = sys.argv[1:]
    roots = []
    while args and args[0] == "--root":
        roots.append(args[1])
        args = args[2:]
    if len(args) != 1 or not roots:
        sys.exit(__doc__)
    logdir = args[0]
    # The sanitizer builds (vgcheck's <tool>-build directories) are ours too.
    roots += glob.glob(os.path.join(logdir, "*-build"))
    own = Owner(roots)

    status = []
    sp = os.path.join(logdir, "status.tsv")
    if os.path.exists(sp):
        with open(sp) as fh:
            for ln in fh:
                f = ln.rstrip("\n").split("\t")
                if len(f) >= 5:
                    status.append(f)

    runs = collections.Counter()  # (tool, test) -> processes
    unfinished = collections.Counter()
    ctx = collections.OrderedDict()
    other_by_lib = collections.Counter()

    def account(tooldir, test, prog, found):
        for o, kind, head, key, stacks, supp, f in found:
            if o in ("other", "system"):
                lib = os.path.basename(f.get("obj", "") if f else "") or o
                other_by_lib[(tooldir, re.sub(r"\.so.*", "", lib))] += 1
                continue
            k = (tooldir, o) + key
            c = ctx.setdefault(
                k,
                {"n": 0, "where": set(), "head": head, "stacks": stacks, "supp": supp},
            )
            c["n"] += 1
            c["where"].add(f"{test}:{prog}" if prog else test)

    sources = contrib_sources(roots)
    for testdir in sorted(glob.glob(os.path.join(logdir, "ionmem", "*"))):
        test = os.path.basename(testdir)
        pids = {}
        for marker in glob.glob(os.path.join(testdir, "*.ran")):
            prog, pid = os.path.basename(marker).rsplit(".", 2)[:2]
            pids[pid] = prog
        runs[("ionmem", test)] += len(pids)
        exited = {
            os.path.basename(m).split(".")[0]
            for m in glob.glob(os.path.join(testdir, "*.exited"))
        }
        killed = [p for p in pids if p not in exited]
        if killed:
            unfinished[("ionmem", test)] += len(killed)
        pids = {p: prog for p, prog in pids.items() if p in exited}
        for trace in sorted(glob.glob(os.path.join(testdir, "*.trace"))):
            account("ionmem", test, "", parse_ionmem(trace, sources, pids))

    for log in glob.glob(os.path.join(logdir, "coverage", "*", "*.ran")):
        runs[("coverage", log.split(os.sep)[-2])] += 1

    for san, parser in (("tsan", parse_tsan), ("asan", parse_asan)):
        for log in sorted(glob.glob(os.path.join(logdir, san, "*", "*"))):
            test = log.split(os.sep)[-2]
            m = re.match(r"^(.+?)(\.ubsan)?\.(\d+)(\.ran)?$", os.path.basename(log))
            if not m:
                continue
            prog = m.group(1)
            if test == "unit":
                test, prog = prog.split("__", 1)[0] + "__unit", prog.split("__")[-1]
            if m.group(4):
                runs[(san, test)] += 1
                continue
            comp = test.split("__")[0].replace("_", "/", 1)
            account(
                san,
                test,
                prog,
                parser(log, own, ({prog}, [os.path.join(r, comp) for r in roots])),
            )

    for xml in sorted(glob.glob(os.path.join(logdir, "*", "*", "*.xml"))):
        tooldir, test = xml.split(os.sep)[-3:-1]
        prog = os.path.basename(xml).split(".")[0]
        if test == "unit":
            test, prog = prog.split("__", 1)[0] + "__unit", prog.split("__")[-1]
        tool, finished, items, own.exe = parse_xml(xml)
        runs[(tooldir, test)] += 1
        if not finished:
            unfinished[(tooldir, test)] += 1
        found = []
        for el in items:
            r = analyse_error(el, own)
            if r:
                found.append(r)
        log = xml[:-4] + ".log"
        if finished and tooldir == "memcheck" and os.path.exists(log):
            found += parse_fds(log, own)
        account(tooldir, test, prog, found)
    own.exe = ""

    out = []
    w = out.append
    w(f"vgcheck report for {logdir}")
    w("")
    if status:
        w(
            f"{'tool':9} {'kind':5} {'test':46} {'result':10} {'secs':>5} "
            f"{'procs':>5} {'unfin':>5}"
        )
        for tool, kind, name, rc, secs, *_ in status:
            res = {"0": "pass", "2": "skip", "124": "TIMEOUT", "137": "TIMEOUT"}.get(
                rc, f"fail({rc})"
            )
            key = (tool, name if kind == "integ" else name.split("__")[0] + "__unit")
            w(
                f"{tool:9} {kind:5} {name[:46]:46} {res:10} {secs:>5} "
                f"{runs.get(key, 0) if kind == 'integ' else '':>5} "
                f"{unfinished.get(key, 0) if kind == 'integ' else '':>5}"
            )
        w("")

    fails = 0
    unrooted = 0
    for owner, title in (
        ("contrib", "FINDINGS IN CONTRIBUTION CODE"),
        (
            "unrooted",
            (
                "IN THE PROGRAMS' OWN SOURCE, UNDER NO --root "
                "(give the root their tree was at when they ran)"
            ),
        ),
        (
            "unattributed",
            (
                "For review (these do not fail the run): "
                "uninitialised values with no recorded origin, "
                "ION allocations left behind by a "
                "contribution's process"
            ),
        ),
    ):
        items = [(k, v) for k, v in ctx.items() if k[1] == owner]
        if owner == "contrib":
            fails = len(items)
        if owner == "unrooted":
            unrooted = len(items)
            if not items:
                continue
        w(f"=== {title}: {len(items)} ===")
        for k, v in sorted(items, key=lambda kv: (kv[0][0], -kv[1]["n"])):
            w("")
            w(f"[{k[0]}] {k[2]}: {v['head']}   ({v['n']}x)")
            w(f"  in: {', '.join(sorted(v['where']))[:400]}")
            for label, st in v["stacks"][:4]:
                if label:
                    w(f"  {label}")
                for f in st[:8]:
                    w(f"    {describe(f)}")
            if v["supp"] and owner in ("contrib", "unrooted"):
                w(
                    f"  suppression (in {k[0] + '.supp' if k[0] == 'tsan' else 'contrib.supp'}),"
                    " if this is verified to be a false positive:"
                )
                w("    " + v["supp"].strip().replace("\n", "\n    "))
        w("")

    if other_by_lib:
        w("=== Not in contribution code (ION, other libraries) ===")
        for (tool, lib), n in sorted(other_by_lib.items()):
            w(f"  [{tool}] {lib}: {n}")
        w("")

    cov = coverage(logdir)
    if cov:
        w("=== Coverage: lines the unit and integration tests run ===")
        bycomp = collections.defaultdict(lambda: [0, 0])
        for rel, (run, total) in cov.items():
            comp = "/".join(rel.split("/")[:2])
            bycomp[comp][0] += run
            bycomp[comp][1] += total
        for comp, (run, total) in sorted(bycomp.items()):
            w(f"  {100.0 * run / total:5.1f}%  {run:5}/{total:<5}  {comp}")
            for rel, (r, t) in sorted(
                ((k, v) for k, v in cov.items() if k.startswith(comp + "/")),
                key=lambda kv: kv[1][0] / kv[1][1],
            ):
                w(f"      {100.0 * r / t:5.1f}%  {r:5}/{t:<5}  {rel}")
        with open(os.path.join(logdir, "coverage.tsv"), "w") as fh:
            for rel, (r, t) in sorted(cov.items()):
                fh.write(f"{rel}\t{r}\t{t}\n")
        w("")

    notes = []
    skp = os.path.join(logdir, "skipped.tsv")
    if os.path.exists(skp):
        with open(skp) as fh:
            skipped = sorted(set(fh))
        for ln in skipped:
            tool, comp = ln.rstrip("\n").split("\t")
            notes.append(f"[{tool}] {comp}: not run, as its .vgcheck file asks")
    unp = os.path.join(logdir, "uninstrumented.tsv")
    if os.path.exists(unp):
        with open(unp) as fh:
            uninstrumented = sorted(set(fh))
        for ln in uninstrumented:
            tool, test, prog = ln.rstrip("\n").split("\t")
            notes.append(
                f"[{tool}] {test}: names {prog}, but it never ran "
                f"under {tool} (does the test start it by path "
                f"instead of PATH or ${prog.upper()}?)"
            )
    for (tool, test), n in sorted(unfinished.items()):
        what = (
            "ION memory they held is not judged"
            if tool == "ionmem"
            else "valgrind could not report leaks and descriptors"
        )
        notes.append(f"[{tool}] {test}: {n} process(es) ended by a signal; {what}")
    if notes:
        w("=== Notes ===")
        out.extend("  " + n for n in notes)
        w("")

    if unrooted:
        w(
            f"RESULT: FAIL, {fails} finding(s) in contribution code, and "
            f"{unrooted} in the programs' own source under no --root"
        )
    elif fails:
        w(f"RESULT: FAIL, {fails} finding(s) in contribution code")
    else:
        w("RESULT: PASS, nothing found in contribution code")
    print("\n".join(out))
    return 1 if fails or unrooted else 0


if __name__ == "__main__":
    sys.exit(main())

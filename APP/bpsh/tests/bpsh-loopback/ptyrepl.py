#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""Run bpsh's REPL on a pseudo-terminal, as a user at a terminal would.

Usage: ptyrepl.py COLUMNS COMMAND AHEAD PROGRAM [ARG]...

Starts PROGRAM on a terminal COLUMNS wide, types COMMAND at its first
prompt and, two seconds later, while COMMAND is still running, AHEAD.
Once both are done it ends the session with Ctrl+D.  All that the
terminal was sent goes to stdout.  Exits with PROGRAM's exit code, or 1
if a prompt did not come.
"""

import fcntl
import os
import pty
import select
import struct
import sys
import termios
import time

# The end of an empty prompt: nothing typed, the rest of the line erased.
PROMPT = b"> \x1b[K"
TIMEOUT = 120.0


def await_prompt(fd, sent, count):
    """Read the terminal until the count-th prompt; False if none comes."""
    deadline = time.monotonic() + TIMEOUT
    while sent.count(PROMPT) < count:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            return False
        try:
            data = os.read(fd, 65536)
        except OSError:  # The program has ended.
            return False
        if not data:
            return False
        sent.extend(data)
    return True


def converse(fd, command, ahead):
    """Type the commands at the prompts; return what the terminal got."""
    sent = bytearray()
    if await_prompt(fd, sent, 1):
        os.write(fd, command.encode() + b"\n")
        time.sleep(2)
        os.write(fd, ahead.encode() + b"\n")
        if await_prompt(fd, sent, 3):
            os.write(fd, b"\x04")
            return sent, True
    return sent, False


def main():
    columns = int(sys.argv[1])
    command, ahead = sys.argv[2:4]
    program = sys.argv[4:]
    pid, fd = pty.fork()
    if pid == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))
        os.environ["TERM"] = "xterm"
        os.execvp(program[0], program)

    sent, done = converse(fd, command, ahead)
    sys.stdout.buffer.write(sent)
    sys.stdout.flush()
    if not done:
        os.close(fd)  # Hangs up, which ends the program.
    status = os.waitpid(pid, 0)[1]
    return os.WEXITSTATUS(status) if done and os.WIFEXITED(status) else 1


if __name__ == "__main__":
    sys.exit(main())

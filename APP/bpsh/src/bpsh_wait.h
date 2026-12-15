// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * bpsh_wait.h: the line bpsh shows on the terminal from sending a
 * command until the first reply to it: when the contact plan has the
 * reply back at the earliest, and how far that is (see bpsh_eta.h).
 */

#ifndef BPSH_WAIT_H
#define BPSH_WAIT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * A command of 'cmdBytes' was just sent to 'remoteEid': estimate the
 * reply and start showing the line on stderr, which must be a terminal
 * that takes escape sequences, as must stdin.  Until bpshWaitEnd, the terminal
 * doesn't echo, so that what is typed ahead doesn't garble the line;
 * it is kept for the next prompt.
 */
extern void bpshWaitBegin(const char *remoteEid, size_t cmdBytes);

/* Whether a line is being shown, and so needs a bpshWaitTick a second. */
extern int bpshWaiting(void);

/* Bring the line up to date. */
extern void bpshWaitTick(void);

/* Erase the line and turn echo back on.  Does nothing if not waiting. */
extern void bpshWaitEnd(void);

/* Turn echo back on, if it is off; async-signal-safe. */
extern void bpshWaitRestoreEcho(void);

#ifdef __cplusplus
}
#endif

#endif /* BPSH_WAIT_H */

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * qbcla.h: common definitions for the Qubicle convergence-layer
 * adapter (draft-ek-dtn-qubicle).
 *
 * Each bundle travels on its own QUIC unidirectional stream and is
 * framed implicitly by the stream boundaries: the sender writes the
 * bundle and closes the stream with FIN, and the receiver delivers
 * everything it read when the FIN arrives.  There is no
 * application-layer framing, signalling or acknowledgement.
 */

#ifndef QBCLA_H
#define QBCLA_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The draft requests no UDP port from IANA; it recommends only that a
 * dedicated one be used.  4570 is this implementation's default and is
 * overridden by naming a port in the duct ("host:port").
 */
#define QBCL_DEFAULT_PORT     4570

#define QBCL_ALPN	      "qbcl" /* draft-ek-dtn-qubicle, section 8.1. */
#define QBCLA_BUFSZ	      (256 * 1024) /* Max bundle handled. */
#define QBCL_DEFAULT_IDLE_SEC 30

/* Qubicle application error codes, for QUIC CONNECTION_CLOSE. */
#define QBCL_NO_ERROR	      0x00
#define QBCL_PROTOCOL_ERROR   0x01

#define QBCL_MAX_HOST_LEN     256
#define QBCL_MAX_PATH_LEN     1024
#define QBCL_MAX_ALPN_LEN     64
#define QBCL_MAX_EID_LEN      64 /* Node ID from the peer certificate. */

/*
 * Configuration parsed from command-line arguments.  A certificate and key
 * are required (used when accepting connections); when opening a connection
 * the peer certificate is verified against caFile unless noVerify is set.
 */
typedef struct
{
	char host[QBCL_MAX_HOST_LEN];
	int  port;
	char certFile[QBCL_MAX_PATH_LEN]; /* server cert (PEM). */
	char keyFile[QBCL_MAX_PATH_LEN];  /* server key (PEM). */
	char caFile[QBCL_MAX_PATH_LEN];	  /* trust anchors (PEM). */
	int  noVerify;			  /* client: skip verify. */
	char alpn[QBCL_MAX_ALPN_LEN];
	int  idleSec;			  /* QUIC max_idle_timeout. */
	int  rcvBufSize; /* SO_RCVBUF, bytes; 0 = OS default. */
	int  sndBufSize; /* SO_SNDBUF, bytes; 0 = OS default. */
} QbclConfig;

/*
 * Parse the options in argv[1..argc-2]; ION appends the duct name as the final
 * argument, which the caller consumes.  Returns 0 on success, -1 on error.
 */
int parseQbclArgs(int argc, char *argv[], QbclConfig *cfg);

#ifdef __cplusplus
}
#endif

#endif /* QBCLA_H */

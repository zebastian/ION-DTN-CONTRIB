// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/* mailmsg_test.c: round-trip tests for the mail CLA core. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mailmsg.h"

static int failures;

#define CHECK(cond, msg)                           \
	do                                         \
	{                                          \
		if (!(cond))                       \
		{                                  \
			printf("FAIL: %s\n", msg); \
			failures++;                \
		}                                  \
	} while (0)

typedef struct
{
	unsigned char blob[8][4096];
	size_t	      len[8];
	int	      count;
} Collector;

static int collect(void *ctx, const unsigned char *bundle, size_t len)
{
	Collector *c = (Collector *) ctx;

	if (c->count >= 8 || len > sizeof(c->blob[0]))
	{
		return -1;
	}

	memcpy(c->blob[c->count], bundle, len);
	c->len[c->count] = len;
	c->count++;
	return 0;
}

static void roundTrip(const char *label, int encoding, const MailBundle *in,
		size_t count)
{
	char	 *msg = NULL;
	size_t	  msgLen = 0;
	Collector c;
	int	  n;
	size_t	  i;

	memset(&c, 0, sizeof(c));

	CHECK(mailBuildMessage("a@x", "b@y", NULL, encoding, in, count, &msg,
			      &msgLen) == 0,
			label);
	if (msg == NULL)
	{
		return;
	}

	n = mailParseMessage(msg, msgLen, encoding, collect, &c);
	CHECK(n == (int) count, label);
	CHECK(c.count == (int) count, label);

	for (i = 0; i < count && i < (size_t) c.count; i++)
	{
		CHECK(c.len[i] == in[i].len, label);
		CHECK(c.len[i] == in[i].len &&
						memcmp(c.blob[i], in[i].bytes,
								in[i].len) == 0,
				label);
	}

	free(msg);
}

/* The output capacity counts the terminating NUL. */
static void testB64EncodeCapacity(void)
{
	static const unsigned char raw[] = { 0x01, 0x02, 0x03 };
	char			   fit[5];
	char			   oneShort[4];

	CHECK(mailB64EncodedLen(sizeof(raw)) == sizeof(fit), "b64 enc len");
	CHECK(mailB64Encode(raw, sizeof(raw), fit, sizeof(fit)) == 0 &&
					strcmp(fit, "AQID") == 0,
			"b64 enc exact fit");
	CHECK(mailB64Encode(raw, sizeof(raw), oneShort, sizeof(oneShort)) == -1,
			"b64 enc one short");
}

/* Decoding fails rather than write past the output's capacity. */
static void testB64DecodeCapacity(void)
{
	unsigned char fit[3];
	unsigned char oneShort[2];
	size_t	      len = 0;

	CHECK(mailB64Decode("AQID", 4, fit, sizeof(fit), &len) == 0 &&
					len == 3 && fit[0] == 1 &&
					fit[1] == 2 && fit[2] == 3,
			"b64 dec exact fit");
	CHECK(mailB64Decode("AQID", 4, oneShort, sizeof(oneShort), &len) == -1,
			"b64 dec one short");
}

/* Parses a message written out in full, in the attach encoding. */
static int parseAttached(const char *msg, Collector *c)
{
	memset(c, 0, sizeof(*c));
	return mailParseMessage(msg, strlen(msg), MAIL_ENC_ATTACH, collect, c);
}

#define MULTIPART_HEAD "Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n"

/*
 * A text part is not a bundle, even though the lenient decoder would
 * turn "Hello world" into seven bytes.
 */
static void testAttachSkipsTextPart(void)
{
	static const char msg[] = MULTIPART_HEAD
			"--B\r\n"
			"Content-Type: text/plain\r\n\r\n"
			"Hello world\r\n"
			"--B\r\n"
			"Content-Transfer-Encoding: base64\r\n\r\n"
			"AQID\r\n"
			"--B--\r\n";
	Collector c;

	CHECK(parseAttached(msg, &c) == 1, "attach text part count");
	CHECK(c.count == 1 && c.len[0] == 3 && c.blob[0][0] == 1 &&
					c.blob[0][2] == 3,
			"attach text part skipped");
}

/*
 * RFC 2045 header names and the encoding are case-insensitive, and the
 * header need not be the part's last.
 */
static void testAttachHeaderCase(void)
{
	static const char msg[] = MULTIPART_HEAD
			"--B\r\n"
			"content-transfer-encoding: BASE64\r\n"
			"Content-Disposition: attachment\r\n\r\n"
			"AQID\r\n"
			"--B\r\n"
			"CONTENT-TRANSFER-ENCODING \t:\tBase64 \t\r\n\r\n"
			"BAUG\r\n"
			"--B--\r\n";
	Collector c;

	CHECK(parseAttached(msg, &c) == 2, "attach header case count");
	CHECK(c.count == 2 && c.len[0] == 3 && c.blob[0][0] == 1 &&
					c.len[1] == 3 && c.blob[1][0] == 4,
			"attach header case");
}

/*
 * Only the part's own header block counts: a body that looks like
 * base64 is not enough, nor is a header of a similar name, nor the
 * header of the part after it.
 */
static void testAttachHeaderNotBody(void)
{
	static const char msg[] = MULTIPART_HEAD
			"--B\r\n"
			"Content-Type: application/octet-stream\r\n"
			"X-Content-Transfer-Encode: base64\r\n\r\n"
			"AQID\r\n"
			"--B\r\n"
			"Content-Transfer-Encoding: base64\r\n\r\n"
			"BAUG\r\n"
			"--B--\r\n";
	Collector c;

	CHECK(parseAttached(msg, &c) == 1, "attach no header count");
	CHECK(c.count == 1 && c.len[0] == 3 && c.blob[0][0] == 4,
			"attach no header skipped");
}

/*
 * A part in another transfer encoding is skipped, and so is an empty
 * base64 part, without failing the message.
 */
static void testAttachOtherEncoding(void)
{
	static const char msg[] = MULTIPART_HEAD
			"--B\r\n"
			"Content-Transfer-Encoding: binary\r\n\r\n"
			"AQID\r\n"
			"--B\r\n"
			"Content-Transfer-Encoding: 7bit\r\n\r\n"
			"AQID\r\n"
			"--B\r\n"
			"Content-Transfer-Encoding: base64\r\n\r\n"
			"--B\r\n"
			"Content-Transfer-Encoding: base64\r\n\r\n"
			"BAUG\r\n"
			"--B--\r\n";
	Collector c;

	CHECK(parseAttached(msg, &c) == 1, "attach other encoding count");
	CHECK(c.count == 1 && c.len[0] == 3 && c.blob[0][0] == 4,
			"attach other encoding skipped");
}

/*
 * A message that passed through a local delivery agent or an mbox may
 * end its lines in a bare LF.  Its parts are found and judged as in
 * CRLF mail, a part without headers included, and so are those of a
 * message that mixes the two line endings.
 */
static void testAttachBareLf(void)
{
	static const char lf[] =
			"Content-Type: multipart/mixed; boundary=\"B\"\n\n"
			"--B\n"
			"Content-Type: text/plain\n\n"
			"Hello world\n"
			"--B\n\n"
			"AQID\n"
			"--B\n"
			"Content-Transfer-Encoding: base64\n\n"
			"AQID\n"
			"--B\n"
			"Content-Transfer-Encoding: base64\n\n"
			"BAUG\n"
			"--B--\n";
	static const char mixed[] = MULTIPART_HEAD
			"--B\n"
			"Content-Transfer-Encoding: base64\n\n"
			"AQID\n"
			"--B\r\n"
			"Content-Transfer-Encoding: base64\r\n\r\n"
			"BAUG\r\n"
			"--B--\r\n";
	Collector c;

	CHECK(parseAttached(lf, &c) == 2, "attach bare LF count");
	CHECK(c.count == 2 && c.len[0] == 3 && c.blob[0][0] == 1 &&
					c.len[1] == 3 && c.blob[1][0] == 4,
			"attach bare LF");
	CHECK(parseAttached(mixed, &c) == 2, "attach mixed line ends count");
	CHECK(c.count == 2 && c.len[0] == 3 && c.blob[0][0] == 1 &&
					c.len[1] == 3 && c.blob[1][0] == 4,
			"attach mixed line ends");
}

/*
 * The body starts after the first blank line, whichever line ending
 * the headers use, and not after a CRLF pair further on.
 */
static void testBodyAfterFirstBlankLine(void)
{
	static const char msg[] = "Subject: x\n\nAQID\r\n\r\nBAUG";
	Collector	  c;

	memset(&c, 0, sizeof(c));
	CHECK(mailParseMessage(msg, strlen(msg), MAIL_ENC_B64, collect, &c) == 1 &&
					c.count == 1 && c.len[0] == 6 &&
					c.blob[0][0] == 1 && c.blob[0][5] == 6,
			"body after the first blank line");
}

/*
 * A blank line at either end of the message.  One that ends it leaves
 * an empty body: the headers are not a bundle, whichever line ending
 * they use.  One that starts it leaves no headers, and finding it must
 * not read before the message, which is on the heap for ASan to see.
 */
static void testBlankLineEdges(void)
{
	static const char *headersOnly[] = { "Subject: x\r\n\r\n",
		"Subject: x\n\n" };
	static const char  noHeaders[] = "\n\nAQID";
	char		  *msg;
	Collector	   c;
	size_t		   i;

	for (i = 0; i < 2; i++)
	{
		memset(&c, 0, sizeof(c));
		CHECK(mailParseMessage(headersOnly[i], strlen(headersOnly[i]),
				      MAIL_ENC_RAW, collect, &c) == 0 &&
						c.count == 0,
				"headers only");
	}

	msg = malloc(sizeof(noHeaders) - 1);
	if (msg == NULL)
	{
		CHECK(0, "no headers: malloc");
		return;
	}

	memcpy(msg, noHeaders, sizeof(noHeaders) - 1);
	memset(&c, 0, sizeof(c));
	CHECK(mailParseMessage(msg, sizeof(noHeaders) - 1, MAIL_ENC_B64,
			      collect, &c) == 1 &&
					c.count == 1 && c.len[0] == 3 &&
					c.blob[0][0] == 1,
			"no headers");
	free(msg);
}

int main(void)
{
	static const unsigned char b0[] = { 0x9f, 0x00, 0x0d, 0x0a, 0xff, 0x2d,
		0x2d, 0x42, 0xdb };
	static const unsigned char b1[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x07, 0x08, 0x09, 0x0a };
	unsigned char		   big[3000];
	MailBundle		   one[1];
	MailBundle		   two[2];
	MailBundle		   bigb[1];
	unsigned char		   dec[8];
	char			   enc[32];
	size_t			   declen;
	size_t			   i;
	int			   e;

	/* base64 round-trip of a known value. */
	CHECK(mailB64Encode(b1, 3, enc, sizeof(enc)) == 0, "b64 enc");
	CHECK(strcmp(enc, "AQID") == 0, "b64 enc value");
	CHECK(mailB64Decode("AQID", 4, dec, sizeof(dec), &declen) == 0,
			"b64 dec");
	CHECK(declen == 3 && memcmp(dec, b1, 3) == 0, "b64 dec value");

	CHECK(mailEncodingFromName("attach") == MAIL_ENC_ATTACH, "name attach");
	CHECK(mailEncodingFromName("b64") == MAIL_ENC_B64, "name b64");
	CHECK(mailEncodingFromName("raw") == MAIL_ENC_RAW, "name raw");
	CHECK(mailEncodingFromName("bogus") == -1, "name bogus");

	for (i = 0; i < sizeof(big); i++)
	{
		big[i] = (unsigned char) (i * 7 + 1);
	}

	one[0].bytes = b0;
	one[0].len = sizeof(b0);
	two[0].bytes = b0;
	two[0].len = sizeof(b0);
	two[1].bytes = b1;
	two[1].len = sizeof(b1);
	bigb[0].bytes = big;
	bigb[0].len = sizeof(big);

	for (e = MAIL_ENC_ATTACH; e <= MAIL_ENC_RAW; e++)
	{
		roundTrip("single", e, one, 1);
		roundTrip("digest", e, two, 2);
		roundTrip("large", e, bigb, 1);
	}

	testB64EncodeCapacity();
	testB64DecodeCapacity();
	testAttachSkipsTextPart();
	testAttachHeaderCase();
	testAttachHeaderNotBody();
	testAttachOtherEncoding();
	testAttachBareLf();
	testBodyAfterFirstBlankLine();
	testBlankLineEdges();

	if (failures == 0)
	{
		printf("mailmsg_test: all checks passed\n");
		return 0;
	}

	printf("mailmsg_test: %d failure(s)\n", failures);
	return 1;
}

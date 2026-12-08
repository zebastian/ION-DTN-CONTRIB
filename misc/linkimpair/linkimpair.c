// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * linkimpair.c - NFQUEUE link impairment daemon for ION-DTN benchmarks.
 *
 * Holds packets that iptables has queued to NFQUEUE and releases them
 * one one-way delay later, dropping a configurable share of them on the
 * way.  That turns a loopback (or any) link into one with the round-trip
 * time and loss rate a deployment would actually see, which is what a
 * convergence layer's retransmission, flow control and congestion
 * control behaviour depends on.
 *
 * A space link loses data in fades.  Its coding hands up whole frames or
 * none, and what decides between the two (turbulence, pointing,
 * scintillation, rain) lasts a time of its own, from a millisecond to
 * minutes, whatever the packet rate.  -g models that: the channel
 * switches between a good state and a bad one, staying in each for an
 * exponentially distributed time, and a packet takes the loss of the
 * state the channel is in when it arrives.  -L makes the fades' lengths
 * lognormal instead, as measured fades are: many short ones and a few
 * far longer.  The fades depend on the seed and the time since
 * linkimpair started only, not on the traffic, so every convergence
 * layer run with the same seed meets the same fades at the same times.
 *
 * Every value may differ by direction, as VALUE/VALUE: the first applies
 * to packets towards -p's port (up), the second to the others (down).
 * To read the ports, -p has the kernel copy each packet's first bytes,
 * and it computes the checksums of loopback packets in software for
 * that.
 *
 * The delay is one-way: impairing both directions of a link (the usual
 * iptables rule pair) makes the round-trip time the sum of the two.
 *
 * Packets are released in the order they arrived, per direction, so
 * jitter spreads arrival times without reordering; a reordering link is
 * a different experiment and is deliberately not simulated here.
 *
 * Loss given as one whole percent, without -g, is drawn from random(),
 * as it always was, so a seed drops the same packets as before.
 * Everything else draws from streams of its own, one per direction and
 * use, so that one draw leaves the others alone.
 *
 * Modelled on owlt_delay.c from the ION-DTN simulator, which delays per
 * destination to model light time; this one impairs whatever the queue
 * is fed and adds loss, for benchmarking rather than for simulation.
 *
 * Needs CAP_NET_ADMIN (run as root), and an iptables rule feeding the
 * queue; see impair-link.
 *
 * Usage:
 *   linkimpair [-q queue] [-p port] [-d delay_ms] [-j jitter_ms]
 *              [-l loss_pct] [-g good_ms:bad_ms[:bad_loss_pct]]
 *              [-L sigma] [-s seed] [-S seconds] [-v]
 */

#define _DEFAULT_SOURCE /* clock_gettime() and random() under -std */

#include <arpa/inet.h>
#include <errno.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <libnetfilter_queue/linux_nfnetlink_queue.h>
#include <libnfnetlink/libnfnetlink.h>
#include <libnfnetlink/linux_nfnetlink.h>
#include <linux/netfilter.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define PKT_BUF_SIZE   (64 * 1024)
#define NL_RCVBUF_SIZE (4 * 1024 * 1024)
#define QUEUE_MAXLEN   65535
#define RING_SIZE      65536 /* more than the kernel's queue holds */
#define HEADER_BYTES   64    /* an IPv4 header with options, and ports */
#define VALUE_SIZE     64

enum
{
	UP,
	DOWN,
	WAYS
};

static const char *wayName[WAYS] = { "up", "down" };

/* One packet held until its delivery deadline. */
struct held
{
	uint32_t	id;
	struct timespec due;
};

/* The packets one direction holds, oldest first. */
struct ring
{
	struct held  slot[RING_SIZE];
	unsigned int first;
	unsigned int count;
};

/* The two-state channel of one direction (-g). */
struct fade
{
	int	 on;
	double	 goodMeanNs;
	double	 badMeanNs;
	double	 badLoss; /* probability */
	double	 sigma;	  /* of the log of a fade's length; 0: exponential */
	int	 bad;
	int64_t	 since;	  /* ns after the start, when this state began */
	int64_t	 next;	  /* and when it ends */
	int64_t	 badNs;	  /* the time in the bad states that have ended */
	uint64_t nFades;  /* bad states entered */
	uint64_t rng;
};

/* What happens to the packets going one way. */
struct way
{
	long		   delayMs;
	long		   jitterMs;
	double		   loss; /* probability, in the good state */
	struct fade	   fade;
	uint64_t	   rng;	 /* for loss */
	struct ring	   ring;
	unsigned long long nPassed;
	unsigned long long nDelayed;
	unsigned long long nDropped;
};

static struct way	    ways[WAYS];
static struct nfq_q_handle *qh = NULL;
static volatile int	    running = 1;
static struct timespec	    start;

static int  port = -1;
static long legacyPct = -1; /* -l as one whole percent, drawn by random() */
static int  perWay = 0;	    /* some value given as VALUE/VALUE */
static int  listFades = 0;
static int  verbose = 0;

static void sigHandler(int sig)
{
	(void) sig;
	running = 0;
}

static void nowMonotonic(struct timespec *ts)
{
	clock_gettime(CLOCK_MONOTONIC, ts);
}

static int64_t sinceStart(const struct timespec *ts)
{
	return (int64_t) (ts->tv_sec - start.tv_sec) * 1000000000 +
			(ts->tv_nsec - start.tv_nsec);
}

static int isDue(const struct timespec *due, const struct timespec *now)
{
	if (due->tv_sec != now->tv_sec)
	{
		return due->tv_sec < now->tv_sec;
	}

	return due->tv_nsec <= now->tv_nsec;
}

static void addMillis(struct timespec *ts, long ms)
{
	ts->tv_sec += ms / 1000;
	ts->tv_nsec += (ms % 1000) * 1000000L;
	if (ts->tv_nsec >= 1000000000L)
	{
		ts->tv_sec += 1;
		ts->tv_nsec -= 1000000000L;
	}
}

/* splitmix64: small, fast, and good enough for an impairment. */
static uint64_t next64(uint64_t *s)
{
	uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);

	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
	return z ^ (z >> 31);
}

/* A uniform draw in [0, 1). */
static double uniform(uint64_t *s)
{
	return (double) (next64(s) >> 11) * 0x1.0p-53;
}

/* The stream for use n of the seed. */
static uint64_t stream(unsigned int seed, unsigned int n)
{
	uint64_t s = ((uint64_t) seed << 8) | n;

	return next64(&s);
}

/* A standard normal draw (Box-Muller). */
static double normal(uint64_t *s)
{
	double r = sqrt(-2.0 * log(1.0 - uniform(s)));

	return r * cos(2.0 * M_PI * uniform(s));
}

/* How long the channel stays in the state it has just entered, in ns. */
static int64_t sojourn(struct fade *f)
{
	double mean = f->bad ? f->badMeanNs : f->goodMeanNs;
	double ns;

	if (f->bad && f->sigma > 0.0)
	{
		ns = exp(log(mean) - f->sigma * f->sigma / 2.0 +
				f->sigma * normal(&f->rng));
	}
	else
	{
		ns = -mean * log(1.0 - uniform(&f->rng));
	}

	return (int64_t) fmin(ns, 1e18);
}

/* Starts the channel in a state drawn as the long run has them. */
static void fadeStart(struct fade *f)
{
	f->bad = uniform(&f->rng) < f->badMeanNs / (f->goodMeanNs + f->badMeanNs);
	f->nFades = (uint64_t) f->bad;
	f->since = 0;
	f->next = sojourn(f);
}

/* Moves the channel on to t, in ns after the start. */
static void fadeAt(struct fade *f, const char *name, int64_t t)
{
	while (f->next <= t)
	{
		if (f->bad)
		{
			f->badNs += f->next - f->since;
			if (listFades)
			{
				printf("linkimpair: %s fade at %.3f s, %.1f ms\n",
						name, (double) f->since / 1e9,
						(double) (f->next - f->since) /
								1e6);
			}
		}
		else
		{
			f->nFades++;
		}

		f->bad = !f->bad;
		f->since = f->next;
		f->next += sojourn(f);
	}
}

/* The time the channel has spent faded by t. */
static int64_t fadedNs(const struct fade *f, int64_t t)
{
	return f->badNs + (f->bad ? t - f->since : 0);
}

/* Whether a packet going way w at t, ns after the start, is lost. */
static int lost(int w, int64_t t)
{
	struct way *wp = &ways[w];
	double	    p = wp->loss;

	if (legacyPct >= 0)
	{
		return legacyPct > 0 && (random() % 100) < legacyPct;
	}

	if (wp->fade.on)
	{
		fadeAt(&wp->fade, wayName[w], t);
		if (wp->fade.bad)
		{
			p = wp->fade.badLoss;
		}
	}

	if (p <= 0.0)
	{
		return 0;
	}

	return p >= 1.0 || uniform(&wp->rng) < p;
}

/* The delay this packet serves: -d, plus a uniform 0..-j of jitter. */
static long packetDelay(const struct way *wp)
{
	long ms = wp->delayMs;

	if (wp->jitterMs > 0)
	{
		ms += random() % (wp->jitterMs + 1);
	}

	return ms;
}

/* The way a packet goes: up if its destination port is -p's. */
static int wayOf(struct nfq_data *nfa)
{
	unsigned char *pkt;
	int	       len;
	int	       l4 = -1;
	int	       proto = -1;

	if (port < 0)
	{
		return UP;
	}

	len = nfq_get_payload(nfa, &pkt);
	if (len >= 20 && (pkt[0] >> 4) == 4)
	{
		/* A fragment after the first has no ports. */
		if (((pkt[6] & 0x1f) | pkt[7]) == 0)
		{
			proto = pkt[9];
			l4 = (pkt[0] & 0x0f) * 4;
		}
	}
	else if (len >= 40 && (pkt[0] >> 4) == 6)
	{
		proto = pkt[6]; /* extension headers are not looked into */
		l4 = 40;
	}

	if ((proto == IPPROTO_TCP || proto == IPPROTO_UDP) && len >= l4 + 4 &&
			((pkt[l4 + 2] << 8) | pkt[l4 + 3]) == port)
	{
		return UP;
	}

	return DOWN;
}

/*
 * Milliseconds until the first held packet is due, for the poll
 * timeout; -1 (wait indefinitely) when nothing is held.
 */
static int msUntilDue(void)
{
	struct timespec now;
	long		best = -1;
	int		w;

	nowMonotonic(&now);
	for (w = 0; w < WAYS; w++)
	{
		const struct ring *r = &ways[w].ring;
		const struct held *h;
		long		   ms;

		if (r->count == 0)
		{
			continue;
		}

		h = &r->slot[r->first];
		ms = (h->due.tv_sec - now.tv_sec) * 1000 +
				(h->due.tv_nsec - now.tv_nsec) / 1000000L;
		if (ms < 0)
		{
			ms = 0;
		}

		if (best < 0 || ms < best)
		{
			best = ms;
		}
	}

	return (int) best;
}

static int queueCb(struct nfq_q_handle *q, struct nfgenmsg *nfmsg,
		struct nfq_data *nfa, void *data)
{
	struct nfqnl_msg_packet_hdr *ph;
	struct timespec		     now;
	struct way		    *wp;
	struct held		    *h;
	uint32_t		     id;
	long			     ms;
	int			     w;

	(void) nfmsg;
	(void) data;

	ph = nfq_get_msg_packet_hdr(nfa);
	if (ph == NULL)
	{
		return 0;
	}

	id = ntohl(ph->packet_id);
	w = wayOf(nfa);
	wp = &ways[w];
	nowMonotonic(&now);
	if (lost(w, sinceStart(&now)))
	{
		wp->nDropped++;
		return nfq_set_verdict(q, id, NF_DROP, 0, NULL);
	}

	ms = packetDelay(wp);
	if (ms <= 0)
	{
		wp->nPassed++;
		return nfq_set_verdict(q, id, NF_ACCEPT, 0, NULL);
	}

	if (wp->ring.count == RING_SIZE)
	{
		/*
		 * The kernel holds no more than QUEUE_MAXLEN, so this
		 * cannot happen; pass the packet rather than lose it,
		 * and say so.
		 */

		wp->nPassed++;
		fprintf(stderr, "linkimpair: %s ring full, packet passed\n",
				wayName[w]);
		return nfq_set_verdict(q, id, NF_ACCEPT, 0, NULL);
	}

	h = &wp->ring.slot[(wp->ring.first + wp->ring.count) % RING_SIZE];
	h->id = id;
	h->due = now;
	addMillis(&h->due, ms);
	wp->ring.count++;
	wp->nDelayed++;
	return 0; /* Verdict comes later, when it falls due. */
}

/* Releases the oldest packet of a ring. */
static void release(struct ring *r)
{
	nfq_set_verdict(qh, r->slot[r->first].id, NF_ACCEPT, 0, NULL);
	r->first = (r->first + 1) % RING_SIZE;
	r->count--;
}

/* Release every packet whose deadline has passed, oldest first. */
static void releaseDue(void)
{
	struct timespec now;
	int		w;

	nowMonotonic(&now);
	for (w = 0; w < WAYS; w++)
	{
		struct ring *r = &ways[w].ring;

		while (r->count > 0 && isDue(&r->slot[r->first].due, &now))
		{
			release(r);
		}
	}
}

/*
 * Every queued packet must be given a verdict, or the kernel holds it
 * until the queue overflows, so release what is left on the way out.
 */
static void releaseAll(void)
{
	int w;

	for (w = 0; w < WAYS; w++)
	{
		while (ways[w].ring.count > 0)
		{
			release(&ways[w].ring);
		}
	}
}

/* Splits VALUE[/VALUE] into one text per way, up's for both if alone. */
static int splitWays(const char *arg, char text[WAYS][VALUE_SIZE])
{
	const char *slash = strchr(arg, '/');
	size_t	    n = slash ? (size_t) (slash - arg) : strlen(arg);

	if (n >= VALUE_SIZE || (slash && strlen(slash + 1) >= VALUE_SIZE))
	{
		return 0;
	}

	memcpy(text[UP], arg, n);
	text[UP][n] = '\0';
	if (slash)
	{
		perWay = 1;
		memcpy(text[DOWN], slash + 1, strlen(slash + 1) + 1);
	}
	else
	{
		memcpy(text[DOWN], text[UP], n + 1);
	}

	return 1;
}

static int parseMs(const char *s, long *ms)
{
	char *end;

	errno = 0;
	*ms = strtol(s, &end, 10);
	return errno == 0 && end != s && *end == '\0' && *ms >= 0;
}

static int parsePct(const char *s, double *p)
{
	char  *end;
	double pct = strtod(s, &end);

	if (end == s || *end != '\0' || !(pct >= 0.0 && pct <= 100.0))
	{
		return 0;
	}

	*p = pct / 100.0;
	return 1;
}

static int parseSigma(const char *s, double *sigma)
{
	char *end;

	*sigma = strtod(s, &end);
	return end != s && *end == '\0' && *sigma >= 0.0 && *sigma <= 10.0;
}

/* good_ms:bad_ms[:bad_loss_pct], or 0 for no fades. */
static int parseFade(const char *s, struct fade *f)
{
	double good;
	double bad;
	double loss = 100.0;
	char  *end;

	f->on = 0;
	if (strcmp(s, "0") == 0)
	{
		return 1;
	}

	good = strtod(s, &end);
	if (end == s || *end != ':')
	{
		return 0;
	}

	s = end + 1;
	bad = strtod(s, &end);
	if (end == s)
	{
		return 0;
	}

	if (*end == ':')
	{
		s = end + 1;
		loss = strtod(s, &end);
		if (end == s)
		{
			return 0;
		}
	}

	if (*end != '\0' || !(good > 0.0) || !(bad > 0.0) ||
			!(loss >= 0.0 && loss <= 100.0))
	{
		return 0;
	}

	f->on = 1;
	f->goodMeanNs = good * 1e6;
	f->badMeanNs = bad * 1e6;
	f->badLoss = loss / 100.0;
	return 1;
}

/* -l: one whole percent is drawn as it always was. */
static int parseLoss(const char *arg)
{
	char text[WAYS][VALUE_SIZE];

	if (arg[0] != '\0' && strspn(arg, "0123456789") == strlen(arg))
	{
		legacyPct = atol(arg);
		ways[UP].loss = ways[DOWN].loss = (double) legacyPct / 100.0;
		return legacyPct <= 100;
	}

	legacyPct = -1;
	return splitWays(arg, text) && parsePct(text[UP], &ways[UP].loss) &&
			parsePct(text[DOWN], &ways[DOWN].loss);
}

/* Reports how the channel went, the fades in [0, t]. */
static void reportFades(FILE *out, int w, const char *name, int64_t t)
{
	struct fade *f = &ways[w].fade;
	double	     faded;
	double	     n;

	fadeAt(f, wayName[w], t);
	faded = (double) fadedNs(f, t);
	n = f->nFades > 0 ? (double) f->nFades : 1.0;
	fprintf(out,
			"linkimpair: %s: %llu fades in %.1f s, %.1f ms long and "
			"%.1f ms apart on average, %.2f%% of the time "
			"(%.2f%% expected)\n",
			name, (unsigned long long) f->nFades, (double) t / 1e9,
			faded / n / 1e6, ((double) t - faded) / n / 1e6,
			100.0 * faded / (double) t,
			100.0 * f->badMeanNs / (f->goodMeanNs + f->badMeanNs));
}

/* The impairment of one way, as the start-up line gives it. */
static void describe(const struct way *wp)
{
	fprintf(stderr, "one-way delay %ld ms (+0..%ld jitter), loss %g%%",
			wp->delayMs, wp->jitterMs, 100.0 * wp->loss);
	if (wp->fade.on)
	{
		fprintf(stderr,
				", fades of %g ms every %g ms, "
				"%g%% lost in them",
				wp->fade.badMeanNs / 1e6,
				(wp->fade.goodMeanNs + wp->fade.badMeanNs) / 1e6,
				100.0 * wp->fade.badLoss);
		if (wp->fade.sigma > 0.0)
		{
			fprintf(stderr, ", fade lengths lognormal, sigma %g",
					wp->fade.sigma);
		}
	}
}

static void usage(void)
{
	fprintf(stderr,
			"Usage: linkimpair [-q queue] [-p port] [-d delay_ms] "
			"[-j jitter_ms]\n"
			"         [-l loss_pct] "
			"[-g good_ms:bad_ms[:bad_loss_pct]] [-L sigma]\n"
			"         [-s seed] [-S seconds] [-v]\n"
			"  -q  NFQUEUE number to bind (default 1)\n"
			"  -p  the port that makes a packet's direction: up "
			"towards it, down\n"
			"      otherwise; needed for values given as "
			"UP/DOWN\n"
			"  -d  one-way delay, milliseconds (default 0)\n"
			"  -j  extra uniform jitter, 0..j ms (default 0)\n"
			"  -l  packets dropped, percent, in the good state "
			"(default 0)\n"
			"  -g  fades: a good state of good_ms and a bad state "
			"of bad_ms on\n"
			"      average, bad_loss_pct (default 100) lost in "
			"the bad one; 0 for none\n"
			"  -L  fade lengths lognormal, of the same mean, sigma "
			"the standard\n"
			"      deviation of their log; 0 (default) for "
			"exponential\n"
			"  -s  seed for loss, fades and jitter (default 1)\n"
			"  -S  print the fades the seed gives in that many "
			"seconds, and exit\n"
			"  -v  report the packet counts on exit; with -S, "
			"list the fades\n"
			"  -d, -j, -l, -g and -L take a value for each "
			"direction as UP/DOWN.\n");
}

/* -S: the fades the seed gives, without a queue. */
static int preview(double seconds)
{
	int64_t t = (int64_t) (seconds * 1e9);
	int	w;

	listFades = verbose;
	for (w = 0; w < (port < 0 ? 1 : WAYS); w++)
	{
		const char *name = port < 0 ? "link" : wayName[w];

		if (ways[w].fade.on)
		{
			reportFades(stdout, w, name, t);
		}
		else
		{
			printf("linkimpair: %s: no fades\n", name);
		}
	}

	return 0;
}

int main(int argc, char **argv)
{
	struct nfq_handle *h;
	struct timespec	   now;
	char		   text[WAYS][VALUE_SIZE];
	int		   queueNum = 1;
	unsigned int	   seed = 1;
	double		   previewSeconds = 0.0;
	int		   ok = 1;
	int		   fd;
	int		   i;
	int		   w;
	char		   buf[PKT_BUF_SIZE] __attribute__((aligned));

	for (i = 1; i < argc && ok; i++)
	{
		if (strcmp(argv[i], "-q") == 0 && i + 1 < argc)
		{
			queueNum = atoi(argv[++i]);
		}
		else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc)
		{
			port = atoi(argv[++i]);
			ok = port > 0 && port < 65536;
		}
		else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc)
		{
			ok = splitWays(argv[++i], text) &&
					parseMs(text[UP], &ways[UP].delayMs) &&
					parseMs(text[DOWN], &ways[DOWN].delayMs);
		}
		else if (strcmp(argv[i], "-j") == 0 && i + 1 < argc)
		{
			ok = splitWays(argv[++i], text) &&
					parseMs(text[UP], &ways[UP].jitterMs) &&
					parseMs(text[DOWN], &ways[DOWN].jitterMs);
		}
		else if (strcmp(argv[i], "-l") == 0 && i + 1 < argc)
		{
			ok = parseLoss(argv[++i]);
		}
		else if (strcmp(argv[i], "-g") == 0 && i + 1 < argc)
		{
			ok = splitWays(argv[++i], text) &&
					parseFade(text[UP], &ways[UP].fade) &&
					parseFade(text[DOWN], &ways[DOWN].fade);
		}
		else if (strcmp(argv[i], "-L") == 0 && i + 1 < argc)
		{
			ok = splitWays(argv[++i], text) &&
					parseSigma(text[UP],
							&ways[UP].fade.sigma) &&
					parseSigma(text[DOWN],
							&ways[DOWN].fade.sigma);
		}
		else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc)
		{
			seed = (unsigned int) atoi(argv[++i]);
		}
		else if (strcmp(argv[i], "-S") == 0 && i + 1 < argc)
		{
			previewSeconds = atof(argv[++i]);
			ok = previewSeconds > 0.0;
		}
		else if (strcmp(argv[i], "-v") == 0)
		{
			verbose = 1;
		}
		else
		{
			ok = 0;
		}
	}

	if (!ok || (perWay && port < 0))
	{
		usage();
		return 1;
	}

	/* With fades, -l is the good state's loss, from a stream. */
	if (ways[UP].fade.on || ways[DOWN].fade.on)
	{
		legacyPct = -1;
	}

	srandom(seed);
	for (w = 0; w < WAYS; w++)
	{
		ways[w].rng = stream(seed, 2 * (unsigned int) w);
		ways[w].fade.rng = stream(seed, 2 * (unsigned int) w + 1);
		if (ways[w].fade.on)
		{
			fadeStart(&ways[w].fade);
		}
	}

	if (previewSeconds > 0.0)
	{
		return preview(previewSeconds);
	}

	signal(SIGTERM, sigHandler);
	signal(SIGINT, sigHandler);

	h = nfq_open();
	if (h == NULL)
	{
		perror("linkimpair: nfq_open (needs CAP_NET_ADMIN)");
		return 1;
	}

	qh = nfq_create_queue(h, queueNum, &queueCb, NULL);
	if (qh == NULL)
	{
		perror("linkimpair: nfq_create_queue");
		nfq_close(h);
		return 1;
	}

	/*
	 * The packet itself is never changed, only held, so ask the
	 * kernel for the metadata alone, or the headers for -p.
	 */

	if ((port < 0 ? nfq_set_mode(qh, NFQNL_COPY_META, 0) :
			nfq_set_mode(qh, NFQNL_COPY_PACKET, HEADER_BYTES)) < 0)
	{
		perror("linkimpair: nfq_set_mode");
		nfq_destroy_queue(qh);
		nfq_close(h);
		return 1;
	}

	if (nfq_set_queue_maxlen(qh, QUEUE_MAXLEN) < 0)
	{
		perror("linkimpair: nfq_set_queue_maxlen, the kernel's "
		       "default stays");
	}

	nfnl_rcvbufsiz(nfq_nfnlh(h), NL_RCVBUF_SIZE);

	if (port < 0)
	{
		fprintf(stderr, "linkimpair: queue %d, ", queueNum);
		describe(&ways[UP]);
		fprintf(stderr, "\n");
	}
	else
	{
		for (w = 0; w < WAYS; w++)
		{
			fprintf(stderr, "linkimpair: queue %d, %s port %d: ",
					queueNum, w == UP ? "to" : "not to",
					port);
			describe(&ways[w]);
			fprintf(stderr, "\n");
		}
	}

	nowMonotonic(&start);
	fd = nfq_fd(h);
	while (running)
	{
		struct pollfd pfd;
		int	      rv;

		pfd.fd = fd;
		pfd.events = POLLIN;
		pfd.revents = 0;

		/*
		 * Sleep no longer than the next packet is due, so it
		 * leaves on time.
		 */

		rv = poll(&pfd, 1, msUntilDue());
		if (rv < 0 && errno != EINTR)
		{
			perror("linkimpair: poll");
			break;
		}

		if (rv > 0 && (pfd.revents & POLLIN))
		{
			int n = recv(fd, buf, sizeof(buf), 0);

			if (n >= 0)
			{
				nfq_handle_packet(h, buf, n);
			}
			else if (errno == ENOBUFS)
			{
				/*
				 * The kernel outran us; packets were
				 * lost, which for a loss test merely
				 * adds to the loss.
				 */

				fprintf(stderr, "linkimpair: ENOBUFS\n");
			}
			else if (errno != EINTR)
			{
				perror("linkimpair: recv");
				break;
			}
		}

		releaseDue();
	}

	releaseAll();

	if (verbose)
	{
		unsigned long long passed = 0;
		unsigned long long delayed = 0;
		unsigned long long dropped = 0;

		nowMonotonic(&now);
		for (w = 0; w < WAYS; w++)
		{
			const struct way *wp = &ways[w];
			const char	 *name = port < 0 ? "link" : wayName[w];

			if (port >= 0)
			{
				fprintf(stderr,
						"linkimpair: %s: passed %llu, "
						"delayed %llu, lost %llu\n",
						name, wp->nPassed, wp->nDelayed,
						wp->nDropped);
			}

			if (wp->fade.on && (port >= 0 || w == UP))
			{
				reportFades(stderr, w, name, sinceStart(&now));
			}

			passed += wp->nPassed;
			delayed += wp->nDelayed;
			dropped += wp->nDropped;
		}

		/* Last, as scripts take the last line with "dropped". */
		fprintf(stderr,
				"linkimpair: passed %llu, delayed %llu, "
				"dropped %llu\n",
				passed, delayed, dropped);
	}

	nfq_destroy_queue(qh);
	nfq_close(h);
	return 0;
}

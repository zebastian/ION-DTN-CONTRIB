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
 * state the channel is in when it is sent.  -L makes the fades' lengths
 * lognormal instead, as measured fades are: many short ones and a few
 * far longer.  The fades depend on the seed and the time since
 * linkimpair started only, not on the traffic, so every convergence
 * layer run with the same seed meets the same fades at the same times.
 *
 * -r gives a way a rate: a packet waits in a queue of -Q packets until
 * those before it are sent, and is sent at the rate in force when its
 * turn comes.  In a fade that may be a lower one, as a link with adaptive
 * coding and modulation steps down rather than going dark.
 *
 * -c makes both ways meet the same fades, as a fade of pointing, a
 * handover or a reacquisition takes both at once, at one end of the
 * link: a packet going towards that end meets a fade as it arrives
 * there, one coming from it as it is sent.  Events are handled in time
 * order, so the channel is asked about times in order.
 *
 * Every value may differ by direction, as VALUE/VALUE: the first applies
 * to packets towards -p's port (up), the second to the others (down).
 * To read the ports and lengths, -p and -r have the kernel copy each
 * packet's first bytes, and it computes the checksums of loopback
 * packets in software for that.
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
 *              [-L sigma] [-r rate[:fade_rate]] [-Q packets]
 *              [-c to|from] [-s seed] [-S seconds] [-v]
 */

#define _GNU_SOURCE /* ppoll(), clock_gettime() and random() under -std */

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
#define DEFAULT_LIMIT  1000  /* -Q, as netem's */

enum
{
	UP,
	DOWN,
	WAYS
};

static const char *wayName[WAYS] = { "up", "down" };

/* One packet held: since when it waits to be sent, then when it is due. */
struct held
{
	uint32_t id;
	uint32_t len;	 /* octets */
	int64_t	 t;	 /* ns after the start */
	int	 passed; /* sent and due at once */
};

/* Packets one direction holds, oldest first. */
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
	double		   loss;     /* probability, in the good state */
	double		   rate;     /* bit/s, 0 for none */
	double		   fadeRate; /* bit/s, in the fades */
	long		   limit;    /* packets the queue holds */
	struct fade	   fade;
	uint64_t	   rng;	     /* for loss */
	struct ring	   queue;    /* waiting to be sent */
	struct ring	   flight;   /* sent, until due */
	int64_t		   sentAt;   /* when the first in the queue is sent */
	unsigned long long nPassed;
	unsigned long long nDelayed;
	unsigned long long nDropped;
	unsigned long long nOverflowed;
	unsigned long long nOctets;
};

static struct way	    ways[WAYS];
static struct nfq_q_handle *qh = NULL;
static volatile int	    running = 1;
static struct timespec	    start;

static int  port = -1;
static int  onArrival = -1; /* -c: the way a shared fade meets on arrival */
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

/* Now, in ns after the start. */
static int64_t nowNs(void)
{
	struct timespec ts;

	nowMonotonic(&ts);
	return sinceStart(&ts);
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

/* The channel way w goes through: up's for both ways with -c. */
static struct fade *channel(int w)
{
	return &ways[onArrival >= 0 ? UP : w].fade;
}

static const char *channelName(int w)
{
	return port < 0 || onArrival >= 0 ? "link" : wayName[w];
}

/* Whether way w's channel is faded at t, ns after the start. */
static int fadedAt(int w, int64_t t)
{
	struct fade *f = channel(w);

	if (!f->on)
	{
		return 0;
	}

	fadeAt(f, channelName(w), t);
	return f->bad;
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

	if (fadedAt(w, t))
	{
		p = channel(w)->badLoss;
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

/* The packet's length in octets, from its IP header. */
static uint32_t packetLen(struct nfq_data *nfa)
{
	unsigned char *pkt;
	int	       len = nfq_get_payload(nfa, &pkt);

	if (len >= 20 && (pkt[0] >> 4) == 4)
	{
		return (uint32_t) ((pkt[2] << 8) | pkt[3]);
	}

	if (len >= 40 && (pkt[0] >> 4) == 6)
	{
		return 40 + (uint32_t) ((pkt[4] << 8) | pkt[5]);
	}

	return len > 0 ? (uint32_t) len : 0;
}

static int push(struct ring *r, const struct held *h)
{
	if (r->count == RING_SIZE)
	{
		return 0;
	}

	r->slot[(r->first + r->count) % RING_SIZE] = *h;
	r->count++;
	return 1;
}

static struct held pop(struct ring *r)
{
	struct held h = r->slot[r->first];

	r->first = (r->first + 1) % RING_SIZE;
	r->count--;
	return h;
}

/*
 * Way w starts sending the first packet of its queue at t, at the rate
 * of the state its channel is in then; the packet is sent when its last
 * bit is.
 */
static void startSending(int w, int64_t t)
{
	struct way *wp = &ways[w];
	double	    bits = 8.0 * wp->queue.slot[wp->queue.first].len;
	double	    rate;

	wp->sentAt = t;
	if (wp->rate > 0.0)
	{
		rate = fadedAt(w, t) ? wp->fadeRate : wp->rate;
		wp->sentAt += (int64_t) (bits * 1e9 / rate + 0.5);
	}
}

/* Way w has sent the first packet of its queue, at t: lost, or flying. */
static void sent(int w, int64_t t)
{
	struct way *wp = &ways[w];
	struct held h = pop(&wp->queue);
	long	    ms;

	wp->nOctets += h.len;
	if (w != onArrival && lost(w, t))
	{
		wp->nDropped++;
		nfq_set_verdict(qh, h.id, NF_DROP, 0, NULL);
	}
	else
	{
		ms = packetDelay(wp);
		h.t = t + ms * 1000000;
		h.passed = ms <= 0 && wp->rate <= 0.0;
		if (!push(&wp->flight, &h))
		{
			/*
			 * The kernel holds no more than QUEUE_MAXLEN, so
			 * this cannot happen; pass the packet rather than
			 * lose it, and say so.
			 */

			fprintf(stderr,
					"linkimpair: %s ring full, packet "
					"passed\n",
					wayName[w]);
			nfq_set_verdict(qh, h.id, NF_ACCEPT, 0, NULL);
		}
	}

	if (wp->queue.count > 0)
	{
		startSending(w, t);
	}
}

/* Accepts a packet of way w, sent or held at the end. */
static void deliver(int w, const struct held *h)
{
	if (h->passed)
	{
		ways[w].nPassed++;
	}
	else
	{
		ways[w].nDelayed++;
	}

	nfq_set_verdict(qh, h->id, NF_ACCEPT, 0, NULL);
}

/* The first packet in way w's flight arrives, at t: lost, or released. */
static void arrived(int w, int64_t t)
{
	struct held h = pop(&ways[w].flight);

	if (w == onArrival && lost(w, t))
	{
		ways[w].nDropped++;
		nfq_set_verdict(qh, h.id, NF_DROP, 0, NULL);
		return;
	}

	deliver(w, &h);
}

/*
 * The time of the next event, a packet sent or one released, and its
 * way; INT64_MAX if there is none.
 */
static int64_t nextEvent(int *way, int *release)
{
	int64_t t = INT64_MAX;
	int	w;

	for (w = 0; w < WAYS; w++)
	{
		const struct way *wp = &ways[w];

		if (wp->flight.count > 0 &&
				wp->flight.slot[wp->flight.first].t < t)
		{
			t = wp->flight.slot[wp->flight.first].t;
			*way = w;
			*release = 1;
		}

		if (wp->queue.count > 0 && wp->sentAt < t)
		{
			t = wp->sentAt;
			*way = w;
			*release = 0;
		}
	}

	return t;
}

/*
 * Handles every event due by now, earliest first, so that each way's
 * channel is asked about times in order, and packets leave on time.
 */
static void advance(int64_t now)
{
	int64_t t;
	int	w = 0;
	int	release = 0;

	while ((t = nextEvent(&w, &release)) <= now)
	{
		if (release)
		{
			arrived(w, t);
		}
		else
		{
			sent(w, t);
		}
	}
}

static int queueCb(struct nfq_q_handle *q, struct nfgenmsg *nfmsg,
		struct nfq_data *nfa, void *data)
{
	struct nfqnl_msg_packet_hdr *ph;
	struct way		    *wp;
	struct held		     h;
	int64_t			     now;
	int			     w;

	(void) nfmsg;
	(void) data;

	ph = nfq_get_msg_packet_hdr(nfa);
	if (ph == NULL)
	{
		return 0;
	}

	w = wayOf(nfa);
	wp = &ways[w];
	now = nowNs();
	h.id = ntohl(ph->packet_id);
	h.len = packetLen(nfa);
	h.t = now;
	h.passed = 0;
	advance(now);
	if (wp->queue.count >= wp->limit)
	{
		wp->nOverflowed++;
		return nfq_set_verdict(q, h.id, NF_DROP, 0, NULL);
	}

	push(&wp->queue, &h);
	if (wp->queue.count == 1)
	{
		startSending(w, now);
	}

	advance(now);
	return 0; /* Verdict comes later, when it falls due. */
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
		while (ways[w].flight.count > 0)
		{
			struct held h = pop(&ways[w].flight);

			deliver(w, &h);
		}

		while (ways[w].queue.count > 0)
		{
			ways[w].nDelayed++;
			nfq_set_verdict(qh, pop(&ways[w].queue).id, NF_ACCEPT,
					0, NULL);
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

/* A rate in bit/s, as tc writes it (2mbit, 64kbit) or as 2m, 64k. */
static double bitRate(const char *s, char **end)
{
	double r = strtod(s, end);

	if (*end == s || !(r >= 0.0 && r < 1e15))
	{
		return -1.0;
	}

	switch (**end)
	{
	case 'k':
	case 'K':
		r *= 1e3;
		(*end)++;
		break;
	case 'm':
	case 'M':
		r *= 1e6;
		(*end)++;
		break;
	case 'g':
	case 'G':
		r *= 1e9;
		(*end)++;
		break;
	}

	if (strncmp(*end, "bit", 3) == 0)
	{
		*end += 3;
	}

	return r;
}

/* rate[:fade_rate], or 0 for none. */
static int parseRate(const char *s, struct way *wp)
{
	char *end;

	wp->rate = bitRate(s, &end);
	wp->fadeRate = wp->rate;
	if (wp->rate > 0.0 && *end == ':')
	{
		wp->fadeRate = bitRate(end + 1, &end);
	}

	return *end == '\0' && wp->rate >= 0.0 &&
			(wp->rate == 0.0 || wp->fadeRate > 0.0);
}

static int parseLimit(const char *s, long *limit)
{
	return parseMs(s, limit) && *limit > 0 && *limit < RING_SIZE;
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

/* Whether -g and -L give the ways one channel, as -c needs. */
static int oneChannel(void)
{
	const struct fade *u = &ways[UP].fade;
	const struct fade *d = &ways[DOWN].fade;

	return u->on && d->on && u->goodMeanNs == d->goodMeanNs &&
			u->badMeanNs == d->badMeanNs &&
			u->badLoss == d->badLoss && u->sigma == d->sigma;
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
static void reportFades(FILE *out, int w, int64_t t)
{
	struct fade *f = channel(w);
	const char  *name = channelName(w);
	double	     faded;
	double	     n;

	fadeAt(f, name, t);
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
static void describe(int w)
{
	const struct way  *wp = &ways[w];
	const struct fade *f = channel(w);

	fprintf(stderr, "one-way delay %ld ms (+0..%ld jitter), loss %g%%",
			wp->delayMs, wp->jitterMs, 100.0 * wp->loss);
	if (f->on)
	{
		fprintf(stderr,
				", fades of %g ms every %g ms, "
				"%g%% lost in them",
				f->badMeanNs / 1e6,
				(f->goodMeanNs + f->badMeanNs) / 1e6,
				100.0 * f->badLoss);
		if (f->sigma > 0.0)
		{
			fprintf(stderr, ", fade lengths lognormal, sigma %g",
					f->sigma);
		}

		if (onArrival >= 0)
		{
			fprintf(stderr, ", the same both ways, met %s",
					w == onArrival ? "on arrival" :
							 "on sending");
		}
	}

	if (wp->rate > 0.0)
	{
		fprintf(stderr, ", %g kbit/s", wp->rate / 1e3);
		if (f->on && wp->fadeRate != wp->rate)
		{
			fprintf(stderr, " (%g in fades)", wp->fadeRate / 1e3);
		}

		fprintf(stderr, " behind a queue of %ld packets", wp->limit);
	}
}

static void usage(void)
{
	fprintf(stderr,
			"Usage: linkimpair [-q queue] [-p port] [-d delay_ms] "
			"[-j jitter_ms]\n"
			"         [-l loss_pct] "
			"[-g good_ms:bad_ms[:bad_loss_pct]] [-L sigma]\n"
			"         [-r rate[:fade_rate]] [-Q packets] [-c to|from] "
			"[-s seed]\n"
			"         [-S seconds] [-v]\n"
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
			"  -r  bit/s a packet is sent at (k, m, g: 1e3, 1e6, "
			"1e9), fade_rate\n"
			"      in the fades; 0 (default) for no limit\n"
			"  -Q  packets the queue in front of -r holds "
			"(default 1000)\n"
			"  -c  both ways meet the same fades, at one end: "
			"the end -p's port\n"
			"      is on (to), or the other (from); -g and -L "
			"alike both ways\n"
			"  -s  seed for loss, fades and jitter (default 1)\n"
			"  -S  print the fades the seed gives in that many "
			"seconds, and exit\n"
			"  -v  report the packet counts on exit; with -S, "
			"list the fades\n"
			"  -d, -j, -l, -g, -L, -r and -Q take a value for "
			"each direction as\n"
			"      UP/DOWN.\n");
}

/* -S: the fades the seed gives, without a queue. */
static int preview(double seconds)
{
	int64_t t = (int64_t) (seconds * 1e9);
	int	w;

	listFades = verbose;
	for (w = 0; w < (port < 0 || onArrival >= 0 ? 1 : WAYS); w++)
	{
		if (channel(w)->on)
		{
			reportFades(stdout, w, t);
		}
		else
		{
			printf("linkimpair: %s: no fades\n", channelName(w));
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
	int		   meta;
	int		   fd;
	int		   i;
	int		   w;
	char		   buf[PKT_BUF_SIZE] __attribute__((aligned));

	ways[UP].limit = ways[DOWN].limit = DEFAULT_LIMIT;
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
		else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc)
		{
			ok = splitWays(argv[++i], text) &&
					parseRate(text[UP], &ways[UP]) &&
					parseRate(text[DOWN], &ways[DOWN]);
		}
		else if (strcmp(argv[i], "-Q") == 0 && i + 1 < argc)
		{
			ok = splitWays(argv[++i], text) &&
					parseLimit(text[UP], &ways[UP].limit) &&
					parseLimit(text[DOWN], &ways[DOWN].limit);
		}
		else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc)
		{
			i++;
			if (strcmp(argv[i], "to") == 0)
			{
				onArrival = UP;
			}
			else if (strcmp(argv[i], "from") == 0)
			{
				onArrival = DOWN;
			}
			else
			{
				ok = 0;
			}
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

	if (!ok || (perWay && port < 0) ||
			(onArrival >= 0 && (port < 0 || !oneChannel())))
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
	 * kernel for the metadata alone, or the headers for -p and -r.
	 */

	meta = port < 0 && ways[UP].rate <= 0.0 && ways[DOWN].rate <= 0.0;
	if ((meta ? nfq_set_mode(qh, NFQNL_COPY_META, 0) :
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
		describe(UP);
		fprintf(stderr, "\n");
	}
	else
	{
		for (w = 0; w < WAYS; w++)
		{
			fprintf(stderr, "linkimpair: queue %d, %s port %d: ",
					queueNum, w == UP ? "to" : "not to",
					port);
			describe(w);
			fprintf(stderr, "\n");
		}
	}

	nowMonotonic(&start);
	fd = nfq_fd(h);
	while (running)
	{
		struct pollfd	pfd;
		struct timespec wait;
		int64_t		next;
		int		w0;
		int		release;
		int		rv;

		pfd.fd = fd;
		pfd.events = POLLIN;
		pfd.revents = 0;

		/*
		 * Sleep no longer than until the next packet is sent or
		 * due, so it leaves on time.
		 */

		next = nextEvent(&w0, &release);
		if (next != INT64_MAX)
		{
			next -= nowNs();
			if (next < 0)
			{
				next = 0;
			}

			wait.tv_sec = next / 1000000000;
			wait.tv_nsec = next % 1000000000;
		}

		rv = ppoll(&pfd, 1, next == INT64_MAX ? NULL : &wait, NULL);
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

		advance(nowNs());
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
						"delayed %llu, lost %llu, "
						"overflowed %llu, %llu octets "
						"sent\n",
						name, wp->nPassed, wp->nDelayed,
						wp->nDropped, wp->nOverflowed,
						wp->nOctets);
			}

			if (channel(w)->on &&
					(w == UP || (port >= 0 && onArrival < 0)))
			{
				reportFades(stderr, w, sinceStart(&now));
			}

			passed += wp->nPassed;
			delayed += wp->nDelayed;
			dropped += wp->nDropped + wp->nOverflowed;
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

// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * mqttclo.c: BP MQTT-based convergence-layer output
 * daemon.  Publishes bundles to an MQTT broker
 * for delivery to remote nodes.
 */
// clang-format off
#include "platform.h" /* First: ION's feature-test macros. */
// clang-format on

#include <MQTTClient.h>
#include <MQTTClientPersistence.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include "bp.h"
#include "bpP.h"
#include "ion.h"
#include "mqttcla.h"
#include "platform_sm.h"
#include "psm.h"
#include "sdrlist.h"
#include "sdrxn.h"
#include "zco.h"

/* How long a publication may wait for the broker's PUBACK. */

#define MQTT_PUBACK_TIMEOUT_SEC 10

/*
 * The client runs in Paho's multi-threaded mode: a thread of Paho's
 * own reads the broker's acknowledgements and reports each one through
 * noteDelivery, which wakes the sender at once.  The synchronous
 * MQTTClient_waitForCompletion that this replaces waits in steps of
 * MQTTClient_yield, which runs for 100 ms whether or not the PUBACK
 * has come; that cost every bundle after the first 100 ms and held a
 * duct to about ten bundles a second.
 */

typedef struct
{
	pthread_mutex_t		 mutex;
	pthread_cond_t		 cond;
	MQTTClient_deliveryToken acked; /* Last token acked. */
	int			 lost;	/* Connection lost. */
} PubAcks;

static void noteDelivery(void *context, MQTTClient_deliveryToken dt)
{
	PubAcks *acks = (PubAcks *) context;

	pthread_mutex_lock(&acks->mutex);
	acks->acked = dt;
	pthread_cond_signal(&acks->cond);
	pthread_mutex_unlock(&acks->mutex);
}

static void noteConnectionLost(void *context, char *cause)
{
	PubAcks *acks = (PubAcks *) context;

	(void) cause;
	pthread_mutex_lock(&acks->mutex);
	acks->lost = 1;
	pthread_cond_signal(&acks->cond);
	pthread_mutex_unlock(&acks->mutex);
}

/*
 * mqttclo subscribes to nothing, but Paho's multi-threaded mode
 * insists on a handler for arriving messages.
 */

static int discardMessage(void *context, char *topicName, int topicLen,
		MQTTClient_message *message)
{
	(void) context;
	(void) topicLen;
	MQTTClient_freeMessage(&message);
	MQTTClient_free(topicName);
	return 1;
}

/*
 * Called before each publication, so that the acknowledgement it
 * waits for is one that came after it.  A PUBACK may arrive before
 * MQTTClient_publishMessage has even returned the token; it is then
 * already noted when awaitPuback looks.  A connection lost before the
 * client connected again is no reason to fail this publication.
 */

static void expectPuback(PubAcks *acks, int connected)
{
	pthread_mutex_lock(&acks->mutex);
	acks->acked = 0; /* MQTT packet IDs start at 1. */
	acks->lost = !connected;
	pthread_mutex_unlock(&acks->mutex);
}

/*
 * Waits for the broker's PUBACK of token, a second at a time so that
 * the end of the duct is noticed, until the connection is lost or
 * MQTT_PUBACK_TIMEOUT_SEC have passed.  Returns 0 if it came.
 */

static int awaitPuback(PubAcks *acks, MQTTClient_deliveryToken token,
		sm_SemId semaphore)
{
	struct timespec deadline;
	int		seconds;
	int		acked;

	pthread_mutex_lock(&acks->mutex);
	for (seconds = 0; seconds < MQTT_PUBACK_TIMEOUT_SEC; seconds++)
	{
		if (acks->acked == token || acks->lost || sm_SemEnded(semaphore))
		{
			break;
		}

		clock_gettime(CLOCK_REALTIME, &deadline);
		deadline.tv_sec += 1;
		while (acks->acked != token && !acks->lost &&
				pthread_cond_timedwait(&acks->cond, &acks->mutex,
						&deadline) != ETIMEDOUT)
		{
			; /* Woken: look again. */
		}
	}

	acked = (acks->acked == token);
	pthread_mutex_unlock(&acks->mutex);
	return acked ? 0 : -1;
}

static sm_SemId mqttcloSemaphore(sm_SemId *semid)
{
	static sm_SemId semaphore = -1;

	if (semid)
	{
		semaphore = *semid;
	}

	return semaphore;
}

static void shutDownClo(int signum)
{
	(void) signum;

	sm_SemEnd(mqttcloSemaphore(NULL));
}

/* Main thread functions */

#if defined(ION_LWT)
int mqttclo(saddr a1, saddr a2, saddr a3, saddr a4, saddr a5, saddr a6,
		saddr a7, saddr a8, saddr a9, saddr a10)
{
	char *ductName = (char *) a1;
	int   largc = 2;
	char *largv[2];

	largv[0] = "mqttclo";
	largv[1] = ductName;
#else
int main(int argc, char *argv[])
{
	char  *ductName = (argc > 1 ? argv[argc - 1] : NULL);
	int    largc = argc;
	char **largv = argv;
#endif
	unsigned char		 *buffer;
	VOutduct		 *vduct;
	PsmAddress		  vductElt;
	Sdr			  sdr;
	Outduct			  outduct;
	Object			  planDuctList;
	Object			  planObj = 0;
	BpPlan			  plan;
	Object			  bundleZco;
	BpAncillaryData		  ancillaryData;
	unsigned int		  bundleLength;
	int			  bytesSent;
	char			  hostName[MQTT_MAX_HOST_LEN];
	int			  portNbr;
	char			  topicSuffix[MQTT_MAX_TOPIC_LEN];
	char			  topic[MQTT_MAX_TOPIC_LEN];
	char			  serverURI[MQTT_MAX_HOST_LEN + 32];
	char			  clientId[256];
	MQTTClient		  client = NULL;
	MQTTClient_connectOptions connOpts =
			MQTTClient_connectOptions_initializer;
	MQTTClient_SSLOptions	 sslOpts;
	MQTTClient_message	 pubmsg = MQTTClient_message_initializer;
	MQTTClient_deliveryToken token;
	PubAcks			 acks;
	MqttClaConfig		 mqttCfg;
	int			 rc;
	int			 pause = 0;
	ZcoReader		 reader;
	int			 bytesToSend;

	if (ductName == NULL)
	{
		PUTS("Usage: mqttclo [-u user] [-p pass] [-t] "
		     "[-c cafile] [-C capath] "
		     "[-k keystore] [-K keypass] "
		     "<host:port/suffix>");
		return 0;
	}

	/*
	 * Attached first, so that an error in the arguments goes
	 * to ion.log rather than to the stdout of bpadmin.
	 */

	if (bpAttach() < 0)
	{
		putErrmsg("mqttclo can't attach to BP.", NULL);
		return -1;
	}

	if (parseMqttArgs(largc, largv, &mqttCfg) < 0)
	{
		putErrmsg("mqttclo: invalid arguments.", NULL);
		return -1;
	}

	if (parseMqttDuctName(ductName, hostName, &portNbr, topicSuffix) < 0)
	{
		putErrmsg("mqttclo: invalid duct name.", ductName);
		return -1;
	}

	if (buildMqttTopic(topicSuffix, topic, sizeof(topic)) < 0)
	{
		putErrmsg("mqttclo: can't build topic.", topicSuffix);
		return -1;
	}

	buffer = MTAKE(MQTTCLA_BUFSZ);
	if (buffer == NULL)
	{
		putErrmsg("No memory for MQTT buffer in mqttclo.", NULL);
		return -1;
	}

	findOutduct("mqtt", ductName, &vduct, &vductElt);
	if (vductElt == 0)
	{
		putErrmsg("No such mqtt duct.", ductName);
		MRELEASE(buffer);
		return -1;
	}

	if (vduct->cloPid != ERROR && vduct->cloPid != sm_TaskIdSelf())
	{
		putErrmsg("CLO task is already started for this duct.",
				itoa(vduct->cloPid));
		MRELEASE(buffer);
		return -1;
	}

	/* All command-line arguments are now validated. */

	sdr = getIonsdr();
	CHKZERO(sdr_begin_xn(sdr));
	sdr_read(sdr, (char *) &outduct, sdr_list_data(sdr, vduct->outductElt),
			sizeof(Outduct));
	if (outduct.planDuctListElt)
	{
		planDuctList = sdr_list_list(sdr, outduct.planDuctListElt);
		planObj = sdr_list_user_data(sdr, planDuctList);
		if (planObj)
		{
			sdr_read(sdr, (char *) &plan, planObj, sizeof(BpPlan));
		}
	}

	sdr_exit_xn(sdr);

	/* Connect to MQTT broker. */

	buildMqttServerURI(hostName, portNbr, mqttCfg.useTls, serverURI,
			sizeof(serverURI));
	isprintf(clientId, sizeof(clientId), "ion-clo-%d-%s",
			(int) sm_TaskIdSelf(), topicSuffix);

	rc = MQTTClient_create(&client, serverURI, clientId,
			MQTTCLIENT_PERSISTENCE_NONE, NULL);
	if (rc != MQTTCLIENT_SUCCESS)
	{
		putErrmsg("mqttclo: MQTTClient_create failed.", serverURI);
		MRELEASE(buffer);
		return -1;
	}

	/*
	 * The callbacks go in before the first connection, as Paho
	 * requires; they are what puts the client in its
	 * multi-threaded mode.
	 */

	memset(&acks, 0, sizeof acks);
	pthread_mutex_init(&acks.mutex, NULL);
	pthread_cond_init(&acks.cond, NULL);
	rc = MQTTClient_setCallbacks(client, &acks, noteConnectionLost,
			discardMessage, noteDelivery);
	if (rc != MQTTCLIENT_SUCCESS)
	{
		putErrmsg("mqttclo: can't set MQTT callbacks.", serverURI);
		MQTTClient_destroy(&client);
		pthread_cond_destroy(&acks.cond);
		pthread_mutex_destroy(&acks.mutex);
		MRELEASE(buffer);
		return -1;
	}

	connOpts.keepAliveInterval = MQTT_KEEPALIVE_SEC;
	connOpts.cleansession = 0;
	connOpts.connectTimeout = 10;
	applyMqttConfig(&mqttCfg, &connOpts, &sslOpts);

	rc = MQTTClient_connect(client, &connOpts);
	if (rc != MQTTCLIENT_SUCCESS)
	{
		putErrmsg("mqttclo: can't connect to MQTT broker.", serverURI);
		writeMemo("[?] mqttclo will attempt reconnect in main loop.");
	}

	/* Set up signal handling.  SIGTERM is shutdown signal. */

	oK(mqttcloSemaphore(&(vduct->semaphore)));
	isignal(SIGTERM, shutDownClo);

	/* Can now begin transmitting to MQTT broker. */

	{
		char memoBuf[1024];

		isprintf(memoBuf, sizeof(memoBuf),
				"[i] mqttclo is running, duct '%s', "
				"broker '%s', topic '%s'.",
				ductName, serverURI, topic);
		writeMemo(memoBuf);
	}

	while (!(sm_SemEnded(vduct->semaphore)))
	{
		if (bpDequeue(vduct, &bundleZco, &ancillaryData, -1) < 0)
		{
			putErrmsg("Can't dequeue bundle.", NULL);
			break;
		}

		if (bundleZco == 0) /* Outduct closed. */
		{
			writeMemo("[i] mqttclo outduct closed.");
			sm_SemEnd(mqttcloSemaphore(NULL));
			continue;
		}

		if (bundleZco == 1) /* Got a corrupt bundle. */
		{
			continue;
		}

		CHKZERO(sdr_begin_xn(sdr));
		bundleLength = zco_length(sdr, bundleZco);
		sdr_exit_xn(sdr);

		if (bundleLength > MQTTCLA_BUFSZ)
		{
			putErrmsg("Bundle too big for MQTT CLA buffer.",
					itoa(bundleLength));
			if (bpHandleXmitFailure(bundleZco) < 0)
			{
				putErrmsg("Can't handle xmit failure.", NULL);
				break;
			}

			continue;
		}

		/* Extract bundle bytes from ZCO. */

		zco_start_transmitting(bundleZco, &reader);
		zco_track_file_offset(&reader);
		CHKZERO(sdr_begin_xn(sdr));
		bytesToSend = zco_transmit(sdr, &reader, MQTTCLA_BUFSZ,
				(char *) buffer);
		if (sdr_end_xn(sdr) < 0 || bytesToSend < 0)
		{
			putErrmsg("Can't issue from ZCO.", NULL);
			break;
		}

		/* Publish bundle to MQTT broker. */

		if (!MQTTClient_isConnected(client))
		{
			rc = MQTTClient_connect(client, &connOpts);
			if (rc != MQTTCLIENT_SUCCESS)
			{
				writeMemo("[?] mqttclo: reconnect failed.");
				if (bpHandleXmitFailure(bundleZco) < 0)
				{
					putErrmsg("Can't handle xmit failure.",
							NULL);
					break;
				}

				if (pause == 0)
				{
					pause = 1;
				}
				else
				{
					pause <<= 1;
					if (pause > MQTT_MAX_RECONNECT_PAUSE)
					{
						pause = MQTT_MAX_RECONNECT_PAUSE;
					}
				}

				snooze(pause);
				continue;
			}

			pause = 0;
		}

		pubmsg.payload = buffer;
		pubmsg.payloadlen = bytesToSend;
		pubmsg.qos = MQTT_QOS;
		pubmsg.retained = 0;

		expectPuback(&acks, MQTTClient_isConnected(client));
		rc = MQTTClient_publishMessage(client, topic, &pubmsg, &token);
		if (rc != MQTTCLIENT_SUCCESS)
		{
			writeMemo("[?] mqttclo: publish failed.");
			bytesSent = -1;
		}
		else
		{
			if (awaitPuback(&acks, token, vduct->semaphore) < 0)
			{
				writeMemo("[?] mqttclo: publish delivery "
					  "not acknowledged.");
				bytesSent = -1;
			}
			else
			{
				bytesSent = bytesToSend;
			}
		}

		if (bytesSent < 0)
		{
			if (bpHandleXmitFailure(bundleZco) < 0)
			{
				putErrmsg("Can't handle xmit failure.", NULL);
				break;
			}

			if (pause == 0)
			{
				pause = 1;
			}
			else
			{
				pause <<= 1;
				if (pause > MQTT_MAX_RECONNECT_PAUSE)
				{
					pause = MQTT_MAX_RECONNECT_PAUSE;
				}
			}

			snooze(pause);
		}
		else
		{
			if (bpHandleXmitSuccess(bundleZco) < 0)
			{
				putErrmsg("Can't handle xmit success.", NULL);
				break;
			}

			pause = 0;
			sm_TaskYield();
		}
	}

	if (client != NULL)
	{
		if (MQTTClient_isConnected(client))
		{
			MQTTClient_disconnect(client, 5000);
		}

		MQTTClient_destroy(&client);
	}

	pthread_cond_destroy(&acks.cond);
	pthread_mutex_destroy(&acks.mutex);
	writeErrmsgMemos();
	writeMemo("[i] mqttclo duct has ended.");
	MRELEASE(buffer);
	ionDetach();
	return 0;
}

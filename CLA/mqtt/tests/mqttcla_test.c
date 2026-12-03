// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Sebastian Jennen

/*
 * mqttcla_test.c: tests of the MQTT CLA's command-line and duct
 * name handling (src/mqttcla.h).
 */

#include <MQTTClient.h>
#include <stdio.h>
#include <string.h>
#include "mqttcla.h"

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

#define ARGC(a) ((int) (sizeof(a) / sizeof((a)[0])))

/*
 * bpadmin starts a daemon as "<the duct's command> <duct name>",
 * so the options come first and the duct name last.
 */

static void testArgs(void)
{
	MqttClaConfig cfg;
	char	     *ductOnly[] = { "mqttcli", "broker:1883/node1" };
	char *all[] = { "mqttcli", "-u", "user", "-p", "secret", "-c", "ca.crt",
		"-C", "certs", "-k", "node1.pem", "-K", "keypass",
		"broker:8883/node1" };
	char *tlsOnly[] = { "mqttclo", "-t", "broker:8883/node2" };
	char *noValue[] = { "mqttcli", "-c", "broker:8883/node1" };
	char *unknown[] = { "mqttcli", "-x", "broker:1883/node1" };
	char *ductFirst[] = { "mqttcli", "broker:1883/node1", "-u", "user" };

	CHECK(parseMqttArgs(ARGC(ductOnly), ductOnly, &cfg) == 0,
			"duct name alone");
	CHECK(cfg.useTls == 0 && cfg.username[0] == '\0' && cfg.caFile[0] == '\0',
			"duct name alone: no options");

	CHECK(parseMqttArgs(ARGC(all), all, &cfg) == 0,
			"every option, then the duct name");
	CHECK(strcmp(cfg.username, "user") == 0, "-u");
	CHECK(strcmp(cfg.password, "secret") == 0, "-p");
	CHECK(strcmp(cfg.caFile, "ca.crt") == 0, "-c");
	CHECK(strcmp(cfg.caPath, "certs") == 0, "-C");
	CHECK(strcmp(cfg.keyStore, "node1.pem") == 0, "-k");
	CHECK(strcmp(cfg.keyPassword, "keypass") == 0, "-K");
	CHECK(cfg.useTls == 1, "-c, -C and -k imply TLS");

	CHECK(parseMqttArgs(ARGC(tlsOnly), tlsOnly, &cfg) == 0 && cfg.useTls == 1,
			"-t");

	/* The duct name is never taken for an option's value. */

	CHECK(parseMqttArgs(ARGC(noValue), noValue, &cfg) < 0 &&
					cfg.caFile[0] == '\0',
			"-c without its value");
	CHECK(parseMqttArgs(ARGC(unknown), unknown, &cfg) < 0, "unknown option");
	CHECK(parseMqttArgs(ARGC(ductFirst), ductFirst, &cfg) < 0,
			"duct name before the options");
}

static void testDuctName(void)
{
	char host[MQTT_MAX_HOST_LEN];
	char suffix[MQTT_MAX_TOPIC_LEN];
	int  port = 0;

	CHECK(parseMqttDuctName("broker.example.org:8883/node1", host, &port,
			      suffix) == 0,
			"duct name");
	CHECK(strcmp(host, "broker.example.org") == 0, "duct name: host");
	CHECK(port == 8883, "duct name: port");
	CHECK(strcmp(suffix, "node1") == 0, "duct name: suffix");

	CHECK(parseMqttDuctName("broker:1883", host, &port, suffix) < 0,
			"duct name without suffix");
	CHECK(parseMqttDuctName("broker/node1", host, &port, suffix) < 0,
			"duct name without port");
	CHECK(parseMqttDuctName(":1883/node1", host, &port, suffix) < 0,
			"duct name without host");
	CHECK(parseMqttDuctName("broker:1883/", host, &port, suffix) < 0,
			"duct name with empty suffix");
	CHECK(parseMqttDuctName("broker:0/node1", host, &port, suffix) < 0,
			"port 0");
	CHECK(parseMqttDuctName("broker:65536/node1", host, &port, suffix) < 0,
			"port above 65535");
}

static void testConnection(void)
{
	char			  topic[24];
	char			  uri[64];
	MqttClaConfig		  cfg;
	MQTTClient_connectOptions conn = MQTTClient_connectOptions_initializer;
	MQTTClient_SSLOptions	  ssl = MQTTClient_SSLOptions_initializer;
	char *tls[] = { "mqttclo", "-u", "node1", "-c", "ca.crt", "-k",
		"node1.pem", "broker:8883/node2" };

	CHECK(buildMqttTopic("node1", topic, sizeof topic) == 0 &&
					strcmp(topic, "ion/bundles/node1") == 0,
			"topic");
	CHECK(buildMqttTopic("a-suffix-too-long", topic, sizeof topic) < 0,
			"topic longer than its buffer");

	buildMqttServerURI("broker", 1883, 0, uri, sizeof uri);
	CHECK(strcmp(uri, "tcp://broker:1883") == 0, "plain URI");
	buildMqttServerURI("broker", 8883, 1, uri, sizeof uri);
	CHECK(strcmp(uri, "ssl://broker:8883") == 0, "TLS URI");

	CHECK(parseMqttArgs(ARGC(tls), tls, &cfg) == 0, "TLS options");
	applyMqttConfig(&cfg, &conn, &ssl);
	CHECK(conn.username != NULL && strcmp(conn.username, "node1") == 0,
			"username applied");
	CHECK(conn.password == NULL, "no password applied");
	CHECK(conn.ssl == &ssl, "TLS options applied");
	CHECK(ssl.trustStore != NULL && strcmp(ssl.trustStore, "ca.crt") == 0,
			"CA file applied");
	CHECK(ssl.keyStore != NULL && strcmp(ssl.keyStore, "node1.pem") == 0,
			"key store applied");
	CHECK(ssl.enableServerCertAuth == 1, "broker certificate checked");
}

int main(void)
{
	testArgs();
	testDuctName();
	testConnection();
	if (failures)
	{
		printf("%d check(s) failed.\n", failures);
		return 1;
	}

	printf("All checks passed.\n");
	return 0;
}

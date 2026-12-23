#!/bin/sh
# Create flapmon's topics on the broker in the flapmon-kafka container.
# Partitions: logs and events are keyed by node, so each node's lines stay
# in order; more partitions let more consumers share the load.
K="podman exec flapmon-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092"
$K --create --if-not-exists --topic logs.raw         --partitions 6 --replication-factor 1 --config retention.ms=259200000   # 3 days
$K --create --if-not-exists --topic flapmon.events   --partitions 6 --replication-factor 1 --config retention.ms=259200000   # 3 days
$K --create --if-not-exists --topic flapmon.alerts   --partitions 3 --replication-factor 1 --config retention.ms=604800000   # 7 days
$K --create --if-not-exists --topic flapmon.activity --partitions 3 --replication-factor 1 --config retention.ms=2592000000  # 30 days

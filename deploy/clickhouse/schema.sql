-- Flapmon's cold store in ClickHouse, fed straight from Kafka.
--
--   logs.raw          what the forwarders sent, before Flapmon   → raw_logs
--   flapmon.events    every processed event (parsed, named,      → events
--                     templated, tagged with actor/session/job)    → events_hourly (features)
--   flapmon.alerts    alert changes from the outbox              → alert_changes → alerts (latest)
--   flapmon.activity  sealed sessions and jobs                   → activity
--
-- Each topic has a Kafka-engine table (a consumer, not storage), a
-- materialized view that moves good rows into a MergeTree table, and a view
-- that moves rows ClickHouse couldn't parse into kafka_errors, so one bad
-- message never stops ingestion.
--
-- Replace KAFKA_BROKERS before running:  sed 's/KAFKA_BROKERS/192.168.1.9:9092/' schema.sql | clickhouse-client -n

CREATE DATABASE IF NOT EXISTS flapmon;

CREATE TABLE IF NOT EXISTS flapmon.kafka_errors
(
    at      DateTime64(3, 'UTC') DEFAULT now64(3),
    topic   LowCardinality(String),
    error   String,
    raw     String CODEC(ZSTD(3))
)
ENGINE = MergeTree ORDER BY (topic, at) TTL toDateTime(at) + INTERVAL 14 DAY;

-- ── raw logs ───────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS flapmon.raw_logs
(
    received  DateTime64(3, 'UTC'),
    node      LowCardinality(String),
    app       LowCardinality(String),
    message   String CODEC(ZSTD(3)),
    raw       String CODEC(ZSTD(3)),
    partition UInt16,
    offset    UInt64
)
ENGINE = MergeTree PARTITION BY toYYYYMMDD(received) ORDER BY (node, received)
TTL toDateTime(received) + INTERVAL 14 DAY;

CREATE TABLE IF NOT EXISTS flapmon.raw_logs_queue (raw String)
ENGINE = Kafka SETTINGS kafka_broker_list = 'KAFKA_BROKERS', kafka_topic_list = 'logs.raw',
    kafka_group_name = 'clickhouse-raw', kafka_format = 'RawBLOB', kafka_handle_error_mode = 'stream';

CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.raw_logs_mv TO flapmon.raw_logs AS
SELECT _timestamp_ms AS received,
       JSONExtractString(raw, 'host') AS node,
       JSONExtractString(raw, 'program') AS app,
       JSONExtractString(raw, 'MESSAGE') AS message,  -- the journal's key (rsyslog keeps its case)
       raw, _partition AS partition, _offset AS offset
FROM flapmon.raw_logs_queue WHERE length(_error) = 0;

-- ── processed events ───────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS flapmon.events
(
    event_id    String,
    schema      UInt8,
    cluster     LowCardinality(String),
    time        DateTime64(3, 'UTC'),
    received    DateTime64(3, 'UTC'),
    node        LowCardinality(String),
    source      LowCardinality(String),
    facility    LowCardinality(String),
    severity    LowCardinality(String),
    app         LowCardinality(String),
    pid         UInt32,
    message     String CODEC(ZSTD(3)),
    template    String CODEC(ZSTD(3)),
    template_id LowCardinality(String),
    actor       LowCardinality(String),
    session     String,
    job         String,
    rule        LowCardinality(String),
    labels      Map(LowCardinality(String), String),
    fields      Map(LowCardinality(String), String),
    INDEX message_tokens message TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX by_actor actor TYPE set(1000) GRANULARITY 4,
    INDEX by_session session TYPE bloom_filter GRANULARITY 4,
    INDEX by_job job TYPE bloom_filter GRANULARITY 4
)
-- A line delivered twice has the same event_id: merges keep one.
ENGINE = ReplacingMergeTree PARTITION BY toYYYYMMDD(time) ORDER BY (cluster, node, time, event_id)
TTL toDateTime(time) + INTERVAL 30 DAY;

CREATE TABLE IF NOT EXISTS flapmon.events_queue AS flapmon.events
ENGINE = Kafka SETTINGS kafka_broker_list = 'KAFKA_BROKERS', kafka_topic_list = 'flapmon.events',
    kafka_group_name = 'clickhouse-events', kafka_format = 'JSONEachRow', kafka_handle_error_mode = 'stream';

CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.events_mv TO flapmon.events AS
SELECT * EXCEPT (_error, _raw_message) FROM
  (SELECT *, _error, _raw_message FROM flapmon.events_queue) WHERE length(_error) = 0;

-- Features for tuning: lines per node, message type and hour.
CREATE TABLE IF NOT EXISTS flapmon.events_hourly
(
    cluster     LowCardinality(String),
    hour        DateTime('UTC'),
    node        LowCardinality(String),
    app         LowCardinality(String),
    template_id LowCardinality(String),
    severity    LowCardinality(String),
    lines       UInt64,
    actors      AggregateFunction(uniq, String),
    jobs        AggregateFunction(uniq, String)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(hour) ORDER BY (cluster, hour, node, app, template_id, severity)
TTL hour + INTERVAL 180 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.events_hourly_mv TO flapmon.events_hourly AS
SELECT cluster, toStartOfHour(time) AS hour, node, app, template_id, severity,
       count() AS lines, uniqState(actor) AS actors, uniqState(job) AS jobs
FROM flapmon.events GROUP BY cluster, hour, node, app, template_id, severity;

-- ── alerts ─────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS flapmon.alert_changes
(
    seq       Int64,
    op        LowCardinality(String),
    time      DateTime64(3, 'UTC'),
    alert_id  String,
    detector  LowCardinality(String),
    kind      LowCardinality(String),
    severity  LowCardinality(String),
    state     LowCardinality(String),
    nodes     Array(String),
    summary   String,
    incident  String,
    model_severity LowCardinality(String),
    false_positive Bool,
    alert     String CODEC(ZSTD(3))
)
ENGINE = ReplacingMergeTree ORDER BY (alert_id, seq) TTL toDateTime(time) + INTERVAL 180 DAY;

CREATE TABLE IF NOT EXISTS flapmon.alert_changes_queue (seq Int64, op String, time DateTime64(3, 'UTC'), alert_id String, alert String)
ENGINE = Kafka SETTINGS kafka_broker_list = 'KAFKA_BROKERS', kafka_topic_list = 'flapmon.alerts',
    kafka_group_name = 'clickhouse-alerts', kafka_format = 'JSONEachRow', kafka_handle_error_mode = 'stream',
    input_format_json_read_objects_as_strings = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.alert_changes_mv TO flapmon.alert_changes AS
SELECT seq, op, time, alert_id,
       JSONExtractString(alert, 'detector') AS detector, JSONExtractString(alert, 'kind') AS kind,
       JSONExtractString(alert, 'severity') AS severity, JSONExtractString(alert, 'state') AS state,
       JSONExtract(alert, 'nodes', 'Array(String)') AS nodes, JSONExtractString(alert, 'summary') AS summary,
       JSONExtractString(alert, 'incident') AS incident,
       JSONExtractString(alert, 'verdict', 'severity') AS model_severity,
       JSONExtractBool(alert, 'verdict', 'false_positive') AS false_positive, alert
FROM flapmon.alert_changes_queue WHERE length(_error) = 0;

-- Each alert as it stands now.
CREATE VIEW IF NOT EXISTS flapmon.alerts AS
SELECT alert_id, argMax(op, seq) AS last_op, min(time) AS first_change, max(time) AS last_change,
       argMax(detector, seq) AS detector, argMax(kind, seq) AS kind, argMax(severity, seq) AS severity,
       argMax(state, seq) AS state, argMax(nodes, seq) AS nodes, argMax(summary, seq) AS summary,
       argMax(incident, seq) AS incident, argMax(model_severity, seq) AS model_severity,
       argMax(false_positive, seq) AS false_positive
FROM flapmon.alert_changes GROUP BY alert_id;

-- ── activity: sealed sessions and jobs ─────────────────────────────────────
CREATE TABLE IF NOT EXISTS flapmon.activity
(
    schema    UInt8,
    cluster   LowCardinality(String),
    kind      LowCardinality(String),
    key       String,
    actor     LowCardinality(String),
    uid       String,
    nodes     Array(String),
    start     DateTime64(3, 'UTC'),
    `end`     DateTime64(3, 'UTC'),
    seconds   Float64,
    state     LowCardinality(String),
    exit_code String,
    `from`    String,
    events    UInt64,
    apps      Map(String, UInt32),
    severity  Map(String, UInt32),
    templates UInt32,
    privilege UInt32,
    commands  Array(String),
    rules     Map(String, UInt32)
)
ENGINE = MergeTree PARTITION BY toYYYYMM(start) ORDER BY (cluster, kind, actor, start)
TTL toDateTime(start) + INTERVAL 180 DAY;

CREATE TABLE IF NOT EXISTS flapmon.activity_queue AS flapmon.activity
ENGINE = Kafka SETTINGS kafka_broker_list = 'KAFKA_BROKERS', kafka_topic_list = 'flapmon.activity',
    kafka_group_name = 'clickhouse-activity', kafka_format = 'JSONEachRow', kafka_handle_error_mode = 'stream';

CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.activity_mv TO flapmon.activity AS
SELECT * EXCEPT (_error, _raw_message) FROM
  (SELECT *, _error, _raw_message FROM flapmon.activity_queue) WHERE length(_error) = 0;

-- ── parse errors, all topics ───────────────────────────────────────────────
CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.raw_logs_errors_mv TO flapmon.kafka_errors AS
SELECT 'logs.raw' AS topic, _error AS error, _raw_message AS raw FROM flapmon.raw_logs_queue WHERE length(_error) > 0;
CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.events_errors_mv TO flapmon.kafka_errors AS
SELECT 'flapmon.events' AS topic, _error AS error, _raw_message AS raw FROM flapmon.events_queue WHERE length(_error) > 0;
CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.alert_changes_errors_mv TO flapmon.kafka_errors AS
SELECT 'flapmon.alerts' AS topic, _error AS error, _raw_message AS raw FROM flapmon.alert_changes_queue WHERE length(_error) > 0;
CREATE MATERIALIZED VIEW IF NOT EXISTS flapmon.activity_errors_mv TO flapmon.kafka_errors AS
SELECT 'flapmon.activity' AS topic, _error AS error, _raw_message AS raw FROM flapmon.activity_queue WHERE length(_error) > 0;

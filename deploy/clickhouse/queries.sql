-- Useful queries over flapmon's ClickHouse tables (deploy/clickhouse/schema.sql).
-- Run with clickhouse-client --user flapmon --password ... --param_actor=alice -q "..."

-- ── Timelines: everything one user, session or job did ─────────────────────
-- A user's activity, sessions and jobs, newest first.
SELECT kind, key, nodes, start, `end`, round(seconds) AS s, state, exit_code, `from`, events, privilege, commands
FROM flapmon.activity WHERE actor = {actor:String} ORDER BY start DESC LIMIT 50;

-- Every line of one session (key "node:id") or one job, in order.
SELECT time, node, app, severity, message, rule
FROM flapmon.events WHERE session = {session:String} ORDER BY time;
SELECT time, node, app, severity, message, rule
FROM flapmon.events WHERE job = {job:String} ORDER BY time;

-- Sessions that used privilege (sudo, su, root actions under a user's login uid).
SELECT actor, key, nodes, start, privilege, commands FROM flapmon.activity
WHERE kind = 'session' AND privilege > 0 ORDER BY start DESC LIMIT 50;

-- Jobs that failed or were killed, by user.
SELECT actor, count() AS jobs, countIf(exit_code NOT IN ('', '0')) AS failed,
       groupUniqArray(exit_code) AS exits, round(avg(seconds)) AS avg_s
FROM flapmon.activity WHERE kind = 'job' GROUP BY actor ORDER BY failed DESC;

-- ── Hot set vs sealed ──────────────────────────────────────────────────────
-- What is open right now is in flapmon (GET /v1/stats "activity.hot"); what
-- ClickHouse has is sealed. Lines tagged with a session that hasn't sealed:
SELECT session, any(actor) AS actor, min(time) AS first, max(time) AS last, count() AS lines
FROM flapmon.events WHERE session != '' AND session NOT IN (SELECT key FROM flapmon.activity WHERE kind = 'session')
GROUP BY session ORDER BY last DESC LIMIT 50;

-- ── Features for tuning (events_hourly) ───────────────────────────────────
-- Lines per node and hour, and distinct message types: the baseline detectors learn.
SELECT hour, node, sum(lines) AS lines, uniqExact(template_id) AS templates,
       uniqMerge(actors) AS actors, uniqMerge(jobs) AS jobs
FROM flapmon.events_hourly WHERE hour > now() - INTERVAL 1 DAY
GROUP BY hour, node ORDER BY hour, node;

-- Message types only one node of its class logged in a day: what peer.outlier sees.
SELECT e.template_id, any(e.template) AS template, groupUniqArray(e.node) AS nodes, count() AS lines
FROM flapmon.events AS e WHERE e.time > now() - INTERVAL 1 DAY
GROUP BY e.labels['class'], e.template_id HAVING uniq(e.node) = 1 ORDER BY lines DESC LIMIT 50;

-- ── Pipeline health ────────────────────────────────────────────────────────
-- Raw lines vs processed events per node and hour: a gap means loss or lag.
SELECT r.hour, r.node, r.raw, e.events FROM
  (SELECT toStartOfHour(received) AS hour, node, count() AS raw FROM flapmon.raw_logs GROUP BY hour, node) AS r
LEFT JOIN
  (SELECT toStartOfHour(received) AS hour, node, count() AS events FROM flapmon.events GROUP BY hour, node) AS e
USING (hour, node) ORDER BY r.hour DESC, r.node LIMIT 100;

-- Lag from the line's own time to flapmon's processing.
SELECT node, quantiles(0.5, 0.9, 0.99)(dateDiff('millisecond', time, received)) AS lag_ms
FROM flapmon.events WHERE received > now() - INTERVAL 1 HOUR GROUP BY node;

-- Messages ClickHouse couldn't parse, by topic.
SELECT topic, count(), any(error), any(substring(raw, 1, 200)) FROM flapmon.kafka_errors GROUP BY topic;

-- Kafka consumers: lag per ClickHouse table.
SELECT database, table, consumer_id, assignments.topic, assignments.current_offset, last_poll_time, num_messages_read, last_exception
FROM system.kafka_consumers WHERE database = 'flapmon';

-- ── Alerts and the model ───────────────────────────────────────────────────
SELECT detector, count() AS alerts, countIf(false_positive) AS model_dismissed
FROM flapmon.alerts GROUP BY detector ORDER BY alerts DESC;

-- ── Risk heat map ──────────────────────────────────────────────────────────
-- Risk each user added per hour: flapmon's risk scorer writes the points on
-- the event that raised the finding (fields['flapmon.risk']) and whom it
-- charged them to (fields['flapmon.risk_actor']). One row per user, one
-- column per hour.
SELECT actor, round(total) AS total,
       arrayStringConcat(arrayMap(i -> multiIf(pts[i] = 0, '·', pts[i] < 3, '░', pts[i] < 10, '▒', pts[i] < 25, '▓', '█'),
         range(1, 25)), '') AS last_24h
FROM (
  SELECT actor, sum(s) AS total,
         arrayMap(i -> arraySum(arrayMap(p -> if(p.1 = toStartOfHour(now()) - toIntervalHour(24 - i), p.2, 0), groupArray((hour, s)))),
           range(1, 25)) AS pts
  FROM (SELECT fields['flapmon.risk_actor'] AS actor, toStartOfHour(received) AS hour, sum(toFloat64OrZero(fields['flapmon.risk'])) AS s
        FROM flapmon.events WHERE received > now() - INTERVAL 24 HOUR AND fields['flapmon.risk'] != ''
        GROUP BY actor, hour)
  GROUP BY actor)
ORDER BY total DESC;

-- The same as a matrix for a chart (Grafana heat map: x hour, y actor, value risk).
SELECT toStartOfHour(received) AS hour, fields['flapmon.risk_actor'] AS actor, sum(toFloat64OrZero(fields['flapmon.risk'])) AS risk
FROM flapmon.events WHERE received > now() - INTERVAL 7 DAY AND fields['flapmon.risk'] != ''
GROUP BY hour, actor ORDER BY hour, actor;

-- What a user did that counted, newest first.
SELECT received, node, rule, fields['flapmon.risk'] AS risk, substring(message, 1, 120) AS message
FROM flapmon.events WHERE fields['flapmon.risk_actor'] = 'alice' ORDER BY received DESC LIMIT 50;

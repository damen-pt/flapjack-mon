# Pipeline test: Flapjack lab → Kafka → flapmon → ClickHouse

A complete log pipeline on two machines: the Flapjack test cluster on a Mac
(a head node with Slurm, two racks of diskless nodes, a login node) sends
every node's journal to Kafka on a Linux box, where flapmon processes it and
ClickHouse keeps it.

```
 Mac: Flapjack lab (QEMU)                          gmk (EL9, podman)
 ┌──────────────────────────────────┐              ┌────────────────────────────────────────────┐
 │ r1n01 r1n02 r2n01 r2n02 login01  │              │ Kafka (KRaft, 1 broker)                    │
 │  rsyslog: journal → JSON         │              │   logs.raw ──► flapmon (kafka source)      │
 │        │ TCP 10514 (cluster net) │              │                  │ parse·name·mine·tag·    │
 │        ▼                         │   TCP 9092   │                  │ detect·review (GPU)     │
 │ fj-head rsyslog relay ───────────┼─────────────►│   flapmon.events ◄┤ export                  │
 │  (+ its own journal), omkafka    │  (NAT, Mac)  │   flapmon.activity◄┤ sealed sessions, jobs  │
 │  disk queue while Kafka is down  │              │   flapmon.alerts ◄─┘ outbox sink            │
 └──────────────────────────────────┘              │        │                                   │
   deploy/lab/workload.sh drives users             │        ▼ Kafka engine + materialized views │
   (ssh logins, sudo, Slurm jobs)                  │ ClickHouse: raw_logs events events_hourly  │
                                                   │             alert_changes alerts activity  │
                                                   └────────────────────────────────────────────┘
```

## Setup

**gmk (the processing box).**

1. Kafka: copy [../kafka/flapmon-kafka.container](../kafka/flapmon-kafka.container) to
   `/etc/containers/systemd/`, set `CLUSTER_ID` and the advertised address,
   `systemctl daemon-reload && systemctl start flapmon-kafka`, then
   [../kafka/topics.sh](../kafka/topics.sh). Open 9092 only to the forwarders
   (the lab's traffic leaves the Mac from the Mac's address):

   ```sh
   firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.1.185/32 port port=9092 protocol=tcp accept'
   firewall-cmd --reload
   ```
2. ClickHouse: [../clickhouse/flapmon-clickhouse.container](../clickhouse/flapmon-clickhouse.container)
   with `/etc/flapmon/clickhouse.env` (mode 0600) and
   [../clickhouse/listen.xml](../clickhouse/listen.xml) (loopback only), then load
   [../clickhouse/schema.sql](../clickhouse/schema.sql).
3. flapmon built with Kafka (`make dist TAGS=kafka`) and these blocks in its
   config ([examples/flapmon-kafka.json](../../examples/flapmon-kafka.json)):
   a `kafka` source on `logs.raw`, a `kafka` sink on `flapmon.alerts`, and
   `export` to `flapmon.events` and `flapmon.activity`. Give the lab's nodes
   classes in the labels file (`r1n*` → compute, `login*` → login, `fj-head`
   → head) so peer comparison and new-message learning are per class.

**The lab (the Mac).** `make lab-up` in the Flapjack repo, then on the head
(`flapjack lab ssh`):

1. The node image gets rsyslog: add `"rsyslog"` to `packages` and `services`
   in `/etc/flapjack/images/rocky9-aarch64.json`, then
   `flapjack image build rocky9-aarch64`.
2. The `logging` overlay ([overlay-logging/](overlay-logging/)) goes in
   `/etc/flapjack/overlays/logging`; add `"logging"` to both classes in
   `/etc/flapjack/lab-cluster.json`, `flapjack apply` it, and
   `flapjack switch --all`. Nodes boot the new image on their next power
   cycle (Redfish `ForceRestart`); the agent applies the overlay.
3. The relay: `dnf install rsyslog-kafka`, [rsyslog-head.conf](rsyslog-head.conf)
   as `/etc/rsyslog.d/flapmon.conf`, and let rsyslog reach Kafka's port
   under SELinux: `semanage port -a -t syslogd_port_t -p tcp 9092`.

Then drive activity from the Mac: `deploy/lab/workload.sh 60` logs in to
`login01` as alice, bob, carol and dave over real SSH and submits a mix of
Slurm jobs (short, two-node, four-node, failing, overrunning, cancelled,
memory-hungry, interactive) and the occasional refused `sudo`.

Queries to look at the result: [../clickhouse/queries.sql](../clickhouse/queries.sql).

## What the line looks like

Each node sends one flat JSON object per journal entry: the journal's own
fields plus `timestamp`, `host`, `program`, `pid`, `severity`, `facility`:

```json
{ "_UID": "0", "_GID": "0", "_BOOT_ID": "…", "_TRANSPORT": "syslog", "_AUDIT_SESSION": "4",
  "_AUDIT_LOGINUID": "2001", "_SYSTEMD_UNIT": "session-4.scope", "_SYSTEMD_CGROUP": "/user.slice/…",
  "_COMM": "sudo", "_EXE": "/usr/bin/sudo", "MESSAGE": "alice : TTY=pts/0 ; …",
  "timestamp": "2026-12-18T12:23:15.940695+00:00", "host": "login01", "program": "sudo",
  "pid": "812", "severity": "notice", "facility": "authpriv" }
```

flapmon's Kafka source reads it like any JSON input; the journal fields stay
in the event's `fields`, where the activity tracker finds the session
(`_AUDIT_SESSION`), the login user (`_AUDIT_LOGINUID`) and a Slurm job's
cgroup (`_SYSTEMD_CGROUP`).

## Boot baselines on the lab

What `flapmon learn` made of the lab's logs of 18 to 23 December 2026,
replayed (the alert counts are in
[DESIGN.md](../../docs/DESIGN.md#built-so-far)):

| Class | State | Boots | Nodes | Startup (median) |
|---|---|---|---|---|
| compute | ready | 16 | 4 | 2m46s, slowest 3m40s |
| login | ready | 6 | 1 | 3m05s |
| compute:shutdown | learning, 3 of 5 | 3 | 3 | |
| head | learning, 1 of 5 | 1 | 1 | 2m17s |
| head:shutdown | learning, 1 of 5 | 1 | 1 | |

What a compute boot does that deserves a mark or a look:

- **slurmd failed to start in 4 of 16 boots:** `_fetch_child: failed to
  fetch remote configs`, `failed to load configs`, `slurmd initialization
  failed`, and `rule:systemd.unit_failed`. All four were one power cycle, 18
  December 15:48 to 15:49 UTC, one boot per node; the 12 boots since were
  clean. But four boots are enough to make it "usual", so it wouldn't be
  reported as a difference again (the rule still alerts): mark it `watch`,
  or `exclude` those boots.
- **`rule:audit.setuid_exec` and `rule:audit.setuid_chmod` match in 10 of
  16 boots** on auditctl loading the audit rules, not on a setuid program:
  candidates for `expected`.
- **`rule:ssh.root_login` matches in 8 of 16 boots** (key logins during
  boot). Marking it `expected` would hide any root login to a booting
  compute node, so it's better left alone.

**On gmk** since 23 December 2026, 18:14 EST, as `bcaa08b-learn`, with the
defaults (no `learn` block in the config). It started with empty baselines
and learns from the boots it sees from then on: the replay's were not
copied. Down for 2 seconds; the Kafka source resumed from its offset.
Checked: the config, the new binary on a copy of the state before the
switch, a clean log, and the wrapper's `learn edit` against a throwaway
container. Not yet seen there: a boot.

To go back:

```sh
podman tag localhost/flapmon:completion localhost/flapmon:llama
install -m 755 /root/flapmon-backup-20261223-prelearn/flapmon-wrapper /usr/local/bin/flapmon
systemctl restart flapmon-llama
```

The old binary ignores `learn.db`, and `alerts.db` hasn't changed format.
`state.tar` in that directory is the state volume as it was before.

## Things this test found

- **rsyslog variable names ignore case.** `$!message` and the journal's
  `$!MESSAGE` are one variable, so `unset $!MESSAGE` after `set $!message`
  removed the message. The configs keep `MESSAGE`.
- **omkafka ignores the key for partitioning unless `partitions.auto="on"`.**
  Without it every line went to partition 0, whatever the node: one
  consumer could ever read the topic.
- **SELinux stops rsyslog connecting to Kafka** with no logged denial (a
  dontaudit rule); omkafka reports only "Broker transport failure". Label
  the port `syslogd_port_t`.
- **OpenSSH 9.8+ logs logins as `sshd-session`,** not `sshd`.
- **Short-lived processes lose journal metadata.** journald reads
  `_AUDIT_SESSION` and `_SYSTEMD_CGROUP` from `/proc` when a line arrives;
  for a process that has already exited (a quick `logger`), they're
  missing. Long-running daemons (sshd, sudo, slurmd) have them.
- **A class that joins late was all "new".** The new-message detector had
  one learning period for the whole daemon; three lab classes arriving days
  after it ended raised 180 alerts in 20 minutes. Learning is now per class.
- **A power cycle looks like hundreds of anomalies.** One morning's reboots
  raised 889 `template.new` alerts. Boots and shutdowns are now compared with
  a baseline learned per class (`flapmon learn`).
- **Diskless nodes' boots arrive without their beginning.** rsyslog starts
  late and sends no kernel lines, so boots are recognised by the journal's
  boot id. Audit lines don't carry one, and after an outage the relay
  delivers lines of the boot before along with the new one's.
- **Cleaning up test alerts with `resolve` taught the accuracy check that
  they were real.** A resolve counts as an admin confirming an alert;
  resolving 99 alerts the model had rightly dismissed made it look like it
  missed 68% of real problems, and raised `triage.accuracy`. Label test
  noise (`flapmon alerts label ID expected`) instead.
- **Lines of one job arrive out of order.** slurmd's "Launching batch job 3"
  (from r1n01, one partition) landed 140 ms after slurmctld's
  "_job_complete: JobId=3" (from the head, another partition) and reopened
  a job already sealed. Ends now start a 30-second grace period before
  sealing, and a line for something sealed is tagged but never reopens it.
- **Slurm doesn't log every job end.** At the default log level (22.05) a
  cancelled job logs only `REQUEST_KILL_JOB`, a job over its time limit
  logs nothing, and an impossible request logs "No nodes satisfy". The
  tracker reads the first two as ends (`cancelled`, `rejected`) and seals a
  silent job after `job_idle`. slurmrestd would give the real state.

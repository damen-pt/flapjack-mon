#!/usr/bin/env python3
"""Example exec detector: flags a node after 5 Slurm prolog/epilog failures.

Flapmon writes events to stdin as JSON lines and reads findings from stdout
as JSON lines. Configure with:
  {"type": "exec", "cmd": ["/etc/flapmon/detectors/failed_jobs.py"], "apps": ["slurmd"]}
"""
import json
import sys
from collections import defaultdict

counts = defaultdict(int)
for line in sys.stdin:
    e = json.loads(line)
    if "prolog failed" in e.get("message", "") or "epilog failed" in e.get("message", ""):
        node = e.get("node", "?")
        counts[node] += 1
        if counts[node] == 5:
            print(json.dumps({
                "kind": "anomaly",
                "severity": "medium",
                "fingerprint": "exec:failed_jobs|" + node,
                "nodes": [node],
                "summary": f"5 Slurm prolog/epilog failures on {node}; consider draining it",
                "evidence": [e],
            }), flush=True)
            counts[node] = 0

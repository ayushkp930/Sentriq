# KAVACH | Evidence-driven SOC lab

See [Windows monitoring and integration API](INTEGRATIONS.md) for live sources. Click a metric to open its underlying records. One critical case opens directly, multiple cases open a filtered queue.

Open **index.html** with its sibling files in a modern browser or run `python server.py` and visit http://127.0.0.1:8787. The local server gives browser storage a stable origin. No third-party packages required. Run `node test.js` with Node 20+ and `python -B test_server.py` with Python 3.11+. See [research and evaluation](RESEARCH.md).

For an optional read-only snapshot run `python server.py --feed path/to/alerts.json` and click **Refresh local feed**. The loopback server reads up to 10,000 complete newline-terminated rows within the last 9.5 MB. Use only on a trusted single-user machine. Other local processes can read this unauthenticated feed. Never expose it to a network.

## Investigate the demo

1. Select FIN-WS01. Expand the sign-in records and compare the record numbers with each contribution to the score.
2. Open Sensor coverage. DNS is missing on FIN-WS01. A stale heartbeat is also a reason to investigate collection.
3. In Replay lab choose process. EDGE-05 disappears because its remaining DNS evidence falls below threshold. Try auth to see a different lost case.
4. Request an isolation review and approve or reject the simulation. Export the report before changing datasets or closing the tab. It contains raw case records and should be kept private.

## Bring your own data

Import a JSON array or newline-delimited JSON, up to 10 MB and 50,000 records. Example NDJSON

```json
{"id":1,"timestamp":"2026-09-14T09:12:00Z","host":"lab","user":"jay","type":"login"}
{"id":2,"timestamp":"2026-09-14T09:13:00Z","host":"lab","user":"jay","type":"script"}
{"id":3,"timestamp":"2026-09-14T09:15:00Z","host":"lab","type":"heartbeat","source":"dns"}
```

Accepted types are failure, login, script, privilege, outbound, domain and heartbeat. Supply only pre-flagged unusual outbound connections and flagged domains for the two network indicators. Heartbeats take auth, process, audit, network or dns. Use timestamps with timezone. Record numbers are one-based input positions excluding blank lines. Unique IDs are scoped to host. With no ID, matching serialized records collapse.

Partial Wazuh Windows adapter reads timestamp, agent.name and data.win.system.eventID for 4624, 4625, 4104, 4728 and 4732. Provide user explicitly if data.win.eventdata lacks targetUserName, subjectUserName for group changes, or user. Normalize account names before import. Unsupported types are counted and skipped. Invalid supported records stop the import.

## Model and limits

Events are sorted by time and grouped by exact host and account in windows of 30 minutes from the first record. Each rule contributes once per window. Three failures in five minutes add 18, a subsequent success within the same five minutes adds 24, script activity adds 26, script after login adds 10, privilege change adds 32, outbound adds 24, outbound after script adds 12 and flagged DNS adds 16. Thresholds are 30 for review, 50 for high and 80 for critical. Scores indicate review priority, not probability. Legitimate administration can trigger these rules.

Coverage compares five expected sources on observed hosts to the newest supported timestamp in the file. Entirely absent hosts need an external inventory. Clock skew, quiet sources and window boundaries can distort conclusions. Replay rebuilds windows after source removal and matches cases by overlapping records.

New-host login after at least 10 earlier sign-ins spanning at least a day from the first observation to the new sign-in adds 14 points. Consecutive script, privilege, outbound or domain signals for an identical account on different hosts within 15 minutes link the two sessions and add 12 points per session once. Critical inventory adds 8 to a session with a scoring signal. To include silent endpoints use a JSON object with an events array and an inventory array, e.g.

```json
{"events":[{"host":"workstation","type":"heartbeat","source":"auth","timestamp":"2026-06-15T03:00:00Z"}],"inventory":[{"host":"vault","critical":true,"sources":["audit","auth"]}]}
```

Browser storage holds notes and simulated decisions in plain text keyed by a SHA-256 dataset fingerprint. Changed snapshots receive separate journals. Clear a journal from its tab before leaving a shared machine. The fingerprint separates datasets and is not an authenticity guarantee. This deterministic prototype has no trained model, rule deployment or endpoint control. The queue renders the first 300 matches, graph up to 80 accounts and 50 cases per account, and replay table up to 500 cases. Exports include all detected cases.

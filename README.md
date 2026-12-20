# KAVACH | Evidence-driven SOC lab

Open **index.html** in a modern browser. No build, network, credentials or installation required. Keep the CSS and both scripts beside it. To run the regression suite with Node 20+ use `node test.js`.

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

This is a deterministic offline prototype. No live SIEM polling, ML training, LLM, rule deployment or endpoint control. The audit trail lives in memory and provides no identity or tamper guarantees. Synthetic checks do not establish field recall or analyst time savings.

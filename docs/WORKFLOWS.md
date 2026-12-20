# Sentriq operator guide

[Home](../README.md) · [Data formats](../INTEGRATIONS.md) · [Detection model](MODEL.md) · [Research](../RESEARCH.md)

## 1. Reproduce the investigation

Start `python -B server.py` and visit http://127.0.0.1:8787. Choose **Restore demo**. Verify that the source says Synthetic demo before presenting.

| Overview card | Action | Expected demo result |
| --- | --- | --- |
| Unique events | Open Event explorer and filter by host, account or record ID | 2,459 records before filtering |
| Incidents | Inspect the queue, then change the severity filter | Seven cases |
| Critical | Open the single critical case directly | FIN-WS01, score 100 |
| Hosts with gaps | Inspect expected sources by endpoint | Four hosts with gaps, including silent VAULT-07 |

Open the score breakdown. Record numbers refer to input positions. Review #2401 through #2407 in time order. Compare the successful login with earlier failures. Check PowerShell activity and privilege changes against approved maintenance. In **Entity graph**, inspect a.shah on both FIN-WS01 and DEV-BOX02. A shared identity alone cannot establish lateral movement.

## 2. Test collection gaps

In **Replay lab**, select only auth and process. Seven cases become five. HR-LT04 and EDGE-05 fall below 30. Look up a.shah on DEV-BOX02. Its remaining network observation and cross-host link contribute 24 and 12 points respectively.

Choose **Compare 32 scenarios**. Start with single-source losses and inspect the exact cases before deciding which feed to restore. A score decrease can matter even if the case remains visible. A quiet source can mean inactivity. Check collector access separately.

## 3. Record a decision

```mermaid
flowchart LR
  A[Open case] --> B[Read source records]
  B --> C{Evidence sufficient?}
  C -->|No| D[Note missing data]
  C -->|Yes| E{Authorized activity?}
  E -->|Yes| F[Mark benign]
  E -->|Unclear| G[Request isolation review]
  G --> H[Approve dry run or reject]
  D --> I[Export case report]
  F --> I
  H --> I
```

Use **Save note** to record the reason. Inspect **Case journal**. Approval does not isolate an endpoint. Export before switching datasets. The JSON includes raw case evidence. Store it in a private location outside the repository.

## 4. Load your own records

Start with [the synthetic example](../examples/signins.json). Choose **Import logs**. Three failures followed by a successful login produce one case with 42 points. Use [the integration guide](../INTEGRATIONS.md) for the supported subsets, NDJSON file watcher and loopback API. A configured API can receive records without an open dashboard. Only one source supplies the displayed dataset at a time.

## 5. Check Windows collection

Choose **Integrations**, then **Monitor Windows**. Set the refresh interval to 5, 15, 30 or 60 seconds. Inspect channel cards for last read, newest event, skipped IDs and evictions. An unavailable channel is a visibility gap. Ask the system owner about authorized access. Do not disable security controls to collect records.

While reviewing a case, the dashboard holds the current evidence still. New critical cases can trigger an in-app notice. Return to Overview for the latest snapshot. **Stop live view** ends browser polling. For independent server polling, use `python -B server.py --monitor` and stop the server with Ctrl+C when done.

## 6. Recover from common problems

| Symptom | Check |
| --- | --- |
| Empty queue | Inspect sensor freshness, unsupported rows, timestamp zones and the 30-point cutoff. |
| No API data | Check SENTRIQ_TOKEN on the sender and server. Restart after changing the environment. A 202 only acknowledges queueing. |
| Old or incomplete snapshot | Check the reader status and backlog. The Windows buffer holds 1,200 records per channel. |
| Notes appear missing | Open the same dataset on the same browser origin. A changed snapshot uses a different journal. |
| Port busy | Run `python -B server.py --port 8788` and visit http://127.0.0.1:8788. Update the sender URL too. |

## 7. Test and release

Run `node test.js` and `python -B -m unittest test_monitor test_server test_docs`. The [checks workflow](../.github/workflows/checks.yml) runs these on push and pull request. The [release workflow](../.github/workflows/release.yml) reruns checks on a version tag matching v* and attaches a source archive and slide deck to a draft release. Review the draft for sensitive files before publishing. No tag is needed for normal development.

# Sentriq architecture

[Operator guide](WORKFLOWS.md) · [Detection model](MODEL.md) · [API contracts](../INTEGRATIONS.md)

```mermaid
flowchart TD
    W[Windows Event Log] --> C[Per-channel record cursors]
    C --> H[Loopback Python server]
    F[Local NDJSON file] --> H
    P[Authenticated local sender] --> B[Bounded memory queue]
    B --> H
    H --> I[Browser ingestion]
    D[Synthetic demo or local import] --> I
    I --> N[Normalize and deduplicate]
    N --> S[Score host and account sessions]
    N --> V[Compare expected and observed sources]
    S --> Q[Incident queue]
    V --> Q
    N --> R[Replay all source subsets]
    Q --> J[Analyst review and local journal]
    R --> J
    J --> E[Private JSON export]
```

| Module | Responsibility | Failure behavior |
| --- | --- | --- |
| monitor.py | Concurrent Windows channel collection | Retains earlier rows on failed read and exposes status |
| server.py | Loopback routes, optional file source, API inbox | Refuses invalid origins and unauthorized ingestion |
| engine.js | Vendor adapters, validation, session scoring and replay | Skips unsupported types and rejects conflicting IDs |
| app.js and console.js | Investigation, graph, coverage, decisions and export | Separates journals by dataset fingerprint |
| integrations.js and telemetry.js | Polling, event search, channel diagnostics and notices | Retries after failures and freezes investigations during refresh |

## Boundaries

The browser performs correlation. The Python process only serves the app and collects or queues data. The file watcher and API are separate inputs. Sentriq does not join them automatically. The optional background collector runs only while the server process lives. Restarting clears buffers and cursors.

Inventory entries let the coverage view include endpoints with no events. The 15-minute freshness rule uses the snapshot time. A successful reader can still return old events. Check both timestamps before attributing silence to a failure.

The session score is a deterministic sum capped at 100. Read [the model](MODEL.md) for exact windows and weights. Review real remediation in an authorized incident response system. Sentriq records simulations locally.

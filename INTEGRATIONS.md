# Local monitoring and integrations

Run `python -B server.py` on the Windows machine. Open http://127.0.0.1:8787 and choose **Integrations → Monitor Windows**. Monitoring is opt-in and stops on reload. **Restore demo** switches back to synthetic data.

The monitor reads the latest 100 records per accessible channel through Windows Event Log every 15 seconds while Overview is active. It pauses on other views and while reviewing a record. Browsers can throttle background tabs. This is a rolling snapshot. More than 100 events between refreshes can result in missed records. No Windows settings are changed.

| Channel | What is analyzed |
|---|---|
| Security | 4624 and 4625 sign-ins, 4728 and 4732 group changes |
| Defender Operational | 1116 threat detection, 85 review points |
| Sysmon Operational | 1 process, 3 connection, 22 DNS, with no threat points by default |
| PowerShell Operational | 4104 script block activity, 26 points once per session |
| System and other IDs | Metadata in Event explorer only |

A detection does not establish whether remediation was successful. A channel showing access denied contributes no evidence. The five coverage categories describe recent observations and differ from Windows channel permissions. Raw Windows messages, scripts and command lines are excluded. Computer and identity fields can still be sensitive. File/API records are kept as submitted. Do not publish reports or real telemetry.

## Connect a log forwarder

Run one trusted, single-user instance on loopback only. For a continuously updated local NDJSON file use `python -B server.py --feed path/to/alerts.json` and **Monitor File feed**. A running Wazuh agent does not imply the manager's alerts file exists on that PC.

For the ingestion API supply a randomly generated secret of at least 32 characters via the server process environment variable `KAVACH_TOKEN`. Without it, writes are disabled. Do not commit secrets. Start the server, configure the same secret on the local sender and choose **Monitor API inbox**. Example local Python sender

```python
import datetime, json, os, urllib.request
row = dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
           host="fixture", user="lab", type="login")
request = urllib.request.Request("http://127.0.0.1:8787/api/v1/events",
    data=json.dumps(row).encode(),
    headers={"Content-Type":"application/json",
             "Authorization":"Bearer "+os.environ["KAVACH_TOKEN"]})
with urllib.request.urlopen(request, timeout=5) as response:
    print(response.status)
```

POST accepts a JSON object or array of up to 500 objects and 500,000 bytes. HTTP 202 confirms queueing only. The browser validates fields on read. The in-memory inbox evicts oldest records beyond 10,000 rows or 9 MB and resets on server restart. GET endpoints /api/v1/status, /api/v1/windows, /api/v1/events and /feed require the custom header X-Kavach set to local. This header is a browser request guard, not read authentication. Local applications can read the data. No outbound cloud connection or multi-user isolation is provided.

## Adapter contracts

Use **Import logs** for a JSON array or NDJSON. Use the same row formats for the file feed and API. Flatten vendor envelopes such as Graph value arrays and CloudTrail Records before sending. Only the following subsets are recognized.

| Format | Required input shape |
|---|---|
| Wazuh | Windows subset in README or agent.name, timestamp and rule.level ≥ 7 on non-Windows rules |
| Suricata EVE | event_type alert, alert object, src_ip and timestamp |
| Zeek notice | note, ts in epoch seconds and id.orig_h |
| Elastic | Alert with kibana.alert.rule.name or event.kind alert, @timestamp and host.name. ECS authentication events also need user.name, event.action, category and outcome |
| Sentinel | AlertName, TimeGenerated and Computer or CompromisedEntity |
| Defender XDR | serviceSource, createdDateTime, title and deviceName or evidence deviceDnsName |
| Splunk | search_name, _time and dest or host, optionally under result |
| CloudTrail | ConsoleLogin with eventSource, eventTime, userIdentity.arn, responseElements.ConsoleLogin and recipientAccountId or sourceIPAddress |
| Kavach | Native rows documented in README |

External generic detections score 45 or 85 for critical. Network IDS detections score 55 or 85 for Suricata severity 1. These are triage defaults. Missing identities on generic alerts are grouped by source and host. Source IP represents a network observation and does not establish which machine is compromised. Test with sanitized samples before relying on any mapping.

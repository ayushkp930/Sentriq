<p align="center">
  <img src="docs/banner.svg" alt="Sentriq — Local security monitoring and incident analysis" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ayushkp930/Sentriq/actions/workflows/checks.yml"><img alt="Build and tests" src="https://github.com/ayushkp930/Sentriq/actions/workflows/checks.yml/badge.svg?branch=main"></a>
  <img alt="Python 3.11 or later" src="https://img.shields.io/badge/Python-3.11%2B-56e5ce?style=flat-square&amp;labelColor=102537">
  <img alt="Windows Event Log" src="https://img.shields.io/badge/Windows-Event%20Log-89bbff?style=flat-square&amp;labelColor=102537">
  <img alt="No runtime packages" src="https://img.shields.io/badge/Runtime%20packages-0-56e5ce?style=flat-square&amp;labelColor=102537">
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> &nbsp; · &nbsp;
  <a href="#investigate-the-demo">Demo</a> &nbsp; · &nbsp;
  <a href="#windows-live-monitoring">Live monitoring</a> &nbsp; · &nbsp;
  <a href="#integrations-and-api">API</a> &nbsp; · &nbsp;
  <a href="https://github.com/ayushkp930/Sentriq/raw/refs/heads/main/docs/Sentriq.pptx"><b>28-slide setup guide ↓</b></a>
</p>

# Sentriq

**Which incidents would disappear if a sensor went offline?** Sentriq helps security analysts answer that question with their own event records. Open a case, trace each contribution to its risk score, then remove selected sources and compare the results.

## From setup to first alert

[![Watch the 56-second Sentriq walkthrough with English narration and on-screen instructions](docs/watch.jpg)](https://raw.githubusercontent.com/ayushkp930/Sentriq/main/docs/sentriq-demo.mp4)

**[Watch the walkthrough](https://raw.githubusercontent.com/ayushkp930/Sentriq/main/docs/sentriq-demo.mp4)** · 56 seconds · [Download MP4](https://github.com/ayushkp930/Sentriq/raw/refs/heads/main/docs/sentriq-demo.mp4) · [English subtitles](docs/sentriq-demo.srt)

| Time | Follow along |
|---|---|
| 0:04 | [Download the ZIP and open the demo](#quick-start) without installing Python. |
| 0:15 | [Open Critical](#investigate-the-demo) and trace three failed sign-ins to a successful login. |
| 0:29 | [Simulate a sensor outage](#replay-a-sensor-outage) and see which two cases disappear. |
| 0:36 | [Start the local server](#windows-powershell) and [connect Windows logs](#windows-live-monitoring). |

<details>
<summary>View the full demo dashboard</summary>

![Sentriq dashboard showing a synthetic critical case, recent event activity and sensor coverage](docs/overview.jpg)

</details>

| Demo events | Cases for review | Critical cases | Hosts with gaps | Replay scenarios |
|:---:|:---:|:---:|:---:|:---:|
| **2,459** | **7** | **1** | **4 of 7** | **32** |

*These figures come from the built-in synthetic dataset. Events include routine logins and sensor heartbeats. The counts do not measure real-world detection accuracy.*

## Quick start

**Try it without installing anything.** [Download the source ZIP](https://github.com/ayushkp930/Sentriq/archive/refs/heads/main.zip), extract the entire folder and open `index.html` in a modern browser. Choose **Critical** to inspect the first case.

**Run the local server** for Windows monitoring, file feeds and the ingestion API. Use Python 3.11 or later. The server uses the standard library. Node.js is only needed to run the JavaScript tests.

### Windows PowerShell

```powershell
git clone https://github.com/ayushkp930/Sentriq.git
cd Sentriq
python --version
python -B server.py
```

If you downloaded the ZIP, open PowerShell inside the extracted folder containing `server.py` and run the last two commands. If Windows uses the Python launcher, run `py -3 -B server.py`.

### macOS and Linux

```bash
git clone https://github.com/ayushkp930/Sentriq.git
cd Sentriq
python3 --version
python3 -B server.py
```

Open **[http://127.0.0.1:8787](http://127.0.0.1:8787/)**. Keep the terminal open. The dashboard starts in **Synthetic demo** mode. Press **Ctrl+C** in the terminal to stop the server. Use `python3` in the examples below if that is your interpreter.

> [!IMPORTANT]
> Use a trusted, single-user machine. Keep the server on loopback. The API token protects writes only. Local applications can read telemetry. Reports can contain raw records and notes. Keep them out of public repositories.

## Investigate the demo

1. **Open Critical.** One critical case opens directly. With several critical cases, the card filters the queue.
2. **Check FIN-WS01.** Expand records #2401–2407. Three failed sign-ins precede a success, PowerShell activity, a privilege change and unusual outbound traffic.
3. **Follow the account.** In **Entity graph**, find `a.shah` on both FIN-WS01 and DEV-BOX02. Verify whether the activity matches approved work.
4. **Check missing evidence.** FIN-WS01 lacks recent DNS data. In **Sensor coverage**, select **Only hosts with gaps** to include silent inventory entries such as VAULT-07.
5. **Record the decision.** Save a note, mark the case benign or request an isolation review. Approval records a simulation. Sentriq never isolates a device. Export the report before changing datasets.

| Incident evidence | Linked hosts |
|---|---|
| [![Critical case and score breakdown](docs/case.jpg)](docs/case.jpg) | [![An account linked to multiple endpoints](docs/entities.jpg)](docs/entities.jpg) |
| **Event explorer** | **Sensor coverage** |
| [![Searchable input records](docs/events.jpg)](docs/events.jpg) | [![Missing or stale sources for each endpoint](docs/coverage.jpg)](docs/coverage.jpg) |

### Replay a sensor outage

In **Replay lab**, check only **auth** and **process** to simulate losing both sources. The queue drops from **7 cases to 5**. HR-LT04 and EDGE-05 disappear. The case for `a.shah` on DEV-BOX02 still has 36 points from an outbound event and a related observation on another host.

![Replay comparison showing the original score and the surviving score for each case](docs/replay.jpg)

Choose **Compare 32 scenarios** to test all combinations of the five sources. The results show lost cases, critical downgrades and decreases in risk scores. A case survives if a new case shares an original record. The result applies to the current snapshot.

## Windows live monitoring

On the Windows PC you want to observe, open **Integrations → Monitor Windows**. The source indicator changes from the demo to Windows. Choose a refresh interval of **5, 15, 30 or 60 seconds**.

![Sentriq integrations screen with Windows, local file and API source options](docs/integrations.jpg)

| Channel | Examples | What to check |
|---|---|---|
| Security | 4624, 4625, 4728, 4732, 1102 | Sign-ins, group changes and audit clears |
| Defender Operational | 1116, 1118, 5001 | Detections, remediation errors and disabled real-time protection |
| Sysmon Operational | 1, 3, 22, 16, 25 | Process, network and DNS records, configuration changes and process tampering |
| PowerShell Operational | 4104 | Script block activity |
| System | Event metadata | Recent activity and reader health |

**Read channel health first.** Compare the last successful read with the newest event. An accessible channel can be quiet. A denied channel leaves a gap. A jump in record IDs warrants review but cannot establish exactly how many security events were lost.

The collector starts with up to 100 records per readable channel. Each later read collects up to 500 new records after the last record ID. It retains the latest 1,200 per channel in memory.

<details>
<summary><b>Keep collecting while the browser is closed</b></summary>

Stop the normal server with Ctrl+C, then restart it in background collection mode.

```sh
python -B server.py --monitor
```

The server polls Windows about every five seconds while the process runs. **Stop live view** stops browser polling only. Stop the server to end independent collection. Restarting clears the in-memory buffers and cursors.

While an investigation is open, Sentriq keeps the displayed evidence stable. Return to **Overview** to apply the latest snapshot. A new critical case can trigger a clickable in-app notice.

</details>

## Integrations and API

### Verify the setup with four synthetic records

Choose **one** exercise at a time. Both use [the same sign-in sample](examples/signins.json). No cloud account or real logs are required.

| Exercise | Command | Next step |
|---|---|---|
| Manual import | Open the dashboard | **Import logs** and choose `examples/signins.json` |
| File feed | `python -B examples/lab.py file` | Open [port 8790](http://127.0.0.1:8790/) and choose **Integrations → Monitor File feed** |
| API inbox | `python -B examples/lab.py api` | Open [port 8790](http://127.0.0.1:8790/) and choose **Integrations → Monitor API inbox** |

**LAB-01 should have one case worth 42 points.** Three failures in five minutes contribute 18 points. The subsequent successful login adds 24. The API exercise generates a temporary token, submits the sample and verifies the returned records. Press Ctrl+C before switching exercises.

### Connect an existing source

<details>
<summary><b>Wazuh or another NDJSON file</b></summary>

Use a local file containing one JSON object per line. Replace the example path with a readable export. Run this instead of the default server command.

```powershell
python -B server.py --feed "C:\Logs\alerts.json"
```

Choose **Integrations → Monitor File feed**. The server reads up to 10,000 newline-terminated records from the last 9.5 MB. A Wazuh endpoint agent alone does not provide the manager’s alerts file. A JSON array belongs in **Import logs**.

</details>

<details>
<summary><b>Configure the local ingestion API</b></summary>

Set `SENTRIQ_TOKEN` to a random secret of at least 32 characters in the server and sender environments. Without it, writes stay disabled. Keep the secret out of shell history and version control.

```powershell
$env:SENTRIQ_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
python -B server.py
```

This example sets the token only in that PowerShell session. A separate sender must receive the same token through a secure environment. For a self-contained test, use the API exercise above.

| Method and path | Purpose |
|---|---|
| `POST /api/v1/events` | Send JSON with `Authorization: Bearer <token>`. Up to 500 objects and 500,000 bytes per request. |
| `GET /api/v1/status` | Check enabled sources and queue depth. |
| `GET /api/v1/events` | Read the queued records. |
| `GET /api/v1/windows` | Read the Windows snapshot and channel health. |
| `GET /feed` | Read the configured NDJSON snapshot. |

GET requests above require `X-Sentriq: local`. An HTTP 202 means the server queued the input. The browser validates event fields when it reads the queue. Choose **Monitor API inbox** to inspect the result.

[Python sender example and full integration contracts](INTEGRATIONS.md)

</details>

Sentriq recognizes selected records from **Wazuh, Suricata EVE, Zeek, Elastic/ECS, Microsoft Sentinel, Defender XDR, Splunk and AWS CloudTrail**. These adapters parse supplied records. They do not sign in to cloud services. The dashboard displays one dataset at a time.

## How Sentriq makes a decision

```mermaid
flowchart LR
  A[Windows, file, API or demo] --> B[Validate and deduplicate]
  B --> C[Group by host and account]
  B --> D[Check expected sources]
  C --> E[Score and rank cases]
  D --> F[Review evidence and gaps]
  E --> F
  F --> G[Replay source loss]
  F --> H[Journal and export]
```

The engine groups events into 30-minute sessions per host and account. Each rule contributes once per session. Risk scores indicate investigation priority and stop at 100. A score of 80 does not imply an 80% probability of compromise.

| Score | Queue status |
|---:|---|
| 0–29 | Records remain available in Event explorer |
| 30–49 | Review |
| 50–79 | High |
| 80–100 | Critical |

[Full scoring rules](docs/MODEL.md) · [Architecture and data flow](docs/ARCHITECTURE.md) · [Evaluation and limitations](RESEARCH.md)

## Troubleshooting

| Symptom | What to do |
|---|---|
| Console will not open | Run the server from the folder containing `server.py`. Use `127.0.0.1` rather than a network address. |
| Port 8787 is busy | Run `python -B server.py --port 8788` and open [port 8788](http://127.0.0.1:8788/). Update your sender too. |
| Access denied or unavailable channel | Check whether the channel exists and ask the system owner about authorized read access. |
| No cases after import | Check unsupported rows, time zones and the 30-point minimum. Try the four-record sample. |
| API returns 401 | Check the token length and matching sender and server environments. Restart the server after changing the token. |
| Notes seem missing | Reopen the same dataset on the same browser origin. A changed snapshot or port uses a separate journal. |
| File feed misses the final row | End the last JSON record with a newline. |

## Tests and documentation

Run from the project root with Python 3.11+ and Node.js 20+.

```sh
node test.js
python -B -m unittest test_monitor test_server test_docs
python -B examples/lab.py file --check
python -B examples/lab.py api --check
```

The two delivery checks use temporary loopback ports and exit automatically. The test suite also covers duplicate handling, replay, collector recovery and document integrity.

| Resource | Use it for |
|---|---|
| [PowerPoint walkthrough](docs/Sentriq.pptx) | Presenting setup and the investigation with speaker notes |
| [Operator guide](docs/WORKFLOWS.md) | Case review, approval simulation and export |
| [Integration guide](INTEGRATIONS.md) | Supported fields, limits and sample requests |
| [Security and privacy](SECURITY.md) | Handling reports and local access |
| [Contributing](CONTRIBUTING.md) | Development checks and pull requests |
| [Automated checks](.github/workflows/checks.yml) · [Release workflow](.github/workflows/release.yml) | Windows and Ubuntu verification, tagged draft releases |

<p align="center"><a href="#sentriq">Back to top ↑</a></p>

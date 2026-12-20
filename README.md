<p align="center"><img src="docs/banner.svg" width="100%" alt="Sentriq. Local security monitoring and incident analysis"></p>

<p align="center">
  <a href="docs/Sentriq.pptx"><b>PowerPoint walkthrough</b></a> &nbsp; · &nbsp;
  <a href="docs/WORKFLOWS.md">Operator guide</a> &nbsp; · &nbsp;
  <a href="docs/ARCHITECTURE.md">Architecture</a> &nbsp; · &nbsp;
  <a href="INTEGRATIONS.md">Integration API</a> &nbsp; · &nbsp;
  <a href="RESEARCH.md">Research</a>
</p>

# Sentriq

**Which incidents would you miss if a log source went offline?** Sentriq groups related activity into cases, shows the records behind each score and lets you replay the same investigation with selected sources removed.

The dashboard runs locally in a browser. A Python server adds Windows Event Log monitoring, a file feed and an optional ingestion API. The application has no third-party runtime dependencies.

## Try the investigation

Open **index.html** for the synthetic demo or run the local server with Python 3.11 or later.

```sh
python -B server.py
```

Open [the local console](http://127.0.0.1:8787/). Start with **Critical**. Follow records #2401–2407 on FIN-WS01, then inspect the same account on DEV-BOX02 in **Entity graph**.

| Synthetic demo | What to look for |
| --- | --- |
| **2,459 events** | The input includes routine activity and heartbeats. |
| **7 cases** | One reaches the critical threshold of 80. |
| **4 hosts with gaps** | The inventory includes a silent endpoint. |
| **32 replay scenarios** | Removing auth and process together leaves five cases. |

These figures describe the bundled example. Field accuracy and analyst time savings still need independent evaluation.

## Choose a data source

| Goal | Start here |
| --- | --- |
| Learn the scoring rules | Import [four synthetic sign-ins](examples/signins.json) and check the [42-point result](docs/MODEL.md). |
| Monitor this Windows PC | Choose **Integrations → Monitor Windows** and inspect channel access. |
| Watch a Wazuh export | Run `python -B server.py --feed path/to/alerts.json` and select **Monitor File feed**. |
| Use a local forwarder | Configure [the bearer-protected ingestion endpoint](INTEGRATIONS.md). |

> [!IMPORTANT]
> Use a trusted single-user machine. Local readers can access telemetry. Keep reports private. Isolation approval is a dry run and never changes endpoint state. Read [Security and privacy](SECURITY.md) before importing logs.

## How it works

```mermaid
flowchart LR
  A[Events] --> B[Validate and deduplicate]
  B --> C[Correlate by account and host]
  B --> D[Check sensor freshness]
  C --> E[Review evidence]
  D --> E
  E --> F[Replay missing sources]
```

## Verify a build

Use Node.js 20+ for the engine tests and Python 3.11+ for the collector, local API and document checks.

```sh
node test.js
python -B -m unittest test_monitor test_server test_docs
```

See [contributing](CONTRIBUTING.md), [continuous integration](.github/workflows/checks.yml) and [draft releases](.github/workflows/release.yml).

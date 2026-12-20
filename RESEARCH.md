# SENTRIQ | SOC research and evaluation

## Collector design

The Windows reader uses [Microsoft's event query model](https://learn.microsoft.com/windows/win32/wes/consuming-events) for forward reads after a per-channel ID. Separating read time from newest event time distinguishes a quiet source from a failed reader. [Elastic's delayed-data discussion](https://www.elastic.co/docs/explore-analyze/machine-learning/anomaly-detection/ml-delayed-data-detection) motivated tracking collection gaps and recalculating the retained window. SENTRIQ does not reconstruct evicted history.

New review signals use [Security 1102](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102), [Defender events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) and [Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events). Weights are local heuristics. Audit clears, configuration changes and protection changes require checking approved maintenance. Test coverage includes a synthetic 1,400-event burst, read denial and recovery, log reset, ID gaps and field minimization. Run `python -B -m unittest test_server test_monitor` and `node test.js`.

## What is the gap?

This compares documented capabilities with the local implementation. No vendor product ran against this dataset. A percentage lead, accuracy comparison or time-to-investigate claim would require a common workload, matched configurations and analyst trials.

| Reference | What the vendor documents | SENTRIQ 3 | Remaining gap |
|---|---|---|---|
| [Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/autoad-results) | Incident graph, affected assets and disruption history | Identity-to-host links and simulated decisions | No managed devices, remediation or rollback |
| [Elastic Security](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics) | Entity risk, asset importance, behavioral ML | First-seen host heuristic and inventory importance | No trained anomaly model, peer groups or drift checks |
| [Splunk ES](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.2/best-practices/update-assets-and-identities-to-add-context-for-risk-based-alerting) | Risk factors informed by identity and asset data | Bounded session scores, source records and cross-host references | No identity directory, aliases or long-term risk store |
| [Google SecOps](https://docs.cloud.google.com/chronicle/docs/secops/triage-investigation-agent) | AI-supported investigation planning and evidence gathering | Deterministic score explanation with record references | No external enrichment, generative reasoning or agent |

The [USENIX Security 2024 SOC study](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin) examined 115 million alerts in one operational setting. Its findings motivate preserving evidence and measuring investigation effort. That population is different from this demo.

## Reproducible experiment

Open Replay lab, select auth and process, then compare all scenarios. The 2,459-record demo yields seven cases. Removing those two sources leaves five. HR-LT04 and EDGE-05 disappear. The DEV-BOX02 case for a.shah survives at 36 because the remaining outbound observation still links to another host. This tests whether a missing feed can hide a case even when the queue looks quiet.

The matrix measures 32 subsets at fixed snapshot time. Match each baseline case to the highest scoring surviving case sharing an original record. A lost match counts as zero. Sum positive score decreases without crediting increases. Critical downgrades include lost critical cases. Rebuilding windows can split or merge sessions. Matches need not be one-to-one. No result establishes sensor redundancy outside this sample.

The engine suite checks 50,000 generated routine sign-ins for a single identity. This measures one low-diversity workload, excluding rendering and disk I/O. There is no labeled production evaluation. Event counts include routine records and heartbeats, so incident counts cannot be used to claim alert reduction.

## Next engineering milestones

1. **Ground truth.** Reserve a later time period and separate host group for evaluation. Have two reviewers independently label incidents and reconcile disagreements. Report precision, recall, time to first detection, missed cases by data source and median triage time against the existing workflow.
2. **Reliable intake.** Add durable checkpoints, parser versioning, clock-skew alerts and dead-letter review for unsupported events. Measure ingest lag and event loss under restart, rotation and bursts.
3. **Behavior models.** Compare per-user and peer-group baselines with the deterministic rules. Require a minimum history, track drift and abstain on sparse data. Promote only on improved held-out metrics.
4. **Evidence-grounded assistance.** Restrict a local model to read-only case records, treat logs as untrusted, require record IDs for each claim, validate citations and surface unsupported conclusions. Test misleading log text and missing evidence.
5. **Operational controls.** Add authenticated case ownership, role checks, independent approval, tamper-evident history and reversible response simulations. Measure analyst agreement and unintended actions before considering a managed pilot.

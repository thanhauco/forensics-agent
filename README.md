# forensics-agent

[![CI](https://github.com/thanhauco/forensics-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhauco/forensics-agent/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Works a ransomware or intrusion case from log evidence to a draft report: point of compromise, timeline,
data exfiltration, IOCs and attacker techniques. Fixed rules do the parsing and scoring. Claude can then
investigate on top of that with read-only tools, and every claim it makes must cite real events.

It drafts; an analyst decides. Reports stay marked DRAFT until someone signs them.

## Architecture

```mermaid
flowchart LR
    E["Raw Evidence (12 formats)"] --> C["Intake & Custody Chain (SHA-256)"]
    C --> P["Parsers (UTC normalised)"]
    P --> DB["SQLite Event Store"]
    DB --> D["Detections (Rules, Custom JSON, Beacons, Travel)"]
    D --> A["Analysis (Entry Score, Exfil, IOCs, Gaps)"]
    A --> G["Attack Graph & Host Risk Scores"]
    DB --> AI["Optional Claude Investigator (read-only + redaction)"]
    A --> AI
    AI --> V{"Citation Check"}
    V -->|"rejected"| AI
    V -->|"accepted"| R["Reports & Exports"]
    G --> R
    R --> O1["report.html / .docx / .md"]
    R --> O2["attack_navigator.json / attack_graph.mmd"]
    R --> O3["iocs.csv / iocs.stix.json / timeline.csv"]
```

## Try it

```bash
pip install -e ".[all,dev]"
pytest
forensics-agent demo ./demo      # made-up case with a known answer
```

## Work a case

```bash
forensics-agent init case1 --id IR-2026-014 --customer "Acme" --analyst "J. Smith" \
    --known-good "198.51.100.200/32=Off-site backup, confirmed by IT"
forensics-agent add case1 Security.evtx  --kind windows    --host FS01
forensics-agent add case1 fortigate.log  --kind fortigate  --host FW1   --tz=-06:00
forensics-agent add case1 auth.log       --kind linux      --host web01 --tz=-06:00 --year 2026
forensics-agent add case1 shell.log      --kind esxi       --host esx01
forensics-agent add case1 trail.json.gz  --kind cloudtrail --host aws-prod
forensics-agent analyze case1                    # stays on this machine
forensics-agent analyze case1 --rules rules.json # add custom JSON detection rules
forensics-agent search case1 --ip 203.0.113.45   # query normalised events locally
forensics-agent pivot case1 svc-backup           # cross-host pivot on any indicator
forensics-agent graph case1 --mermaid            # export attack graph as Mermaid
forensics-agent diff old/analysis.json case1/analysis.json
forensics-agent investigate case1 --allow-api    # optional; needs ANTHROPIC_API_KEY
forensics-agent report case1
forensics-agent verify case1
forensics-agent package case1 IR-2026-014.zip    # for customer retention
```

Results are in `case1/output`: `report.html` (offline interactive report with SVG attack graph and filterable
timeline), `report.docx`, `report.md`, `iocs.csv`, `iocs.stix.json`, `attack_navigator.json` (ATT&CK Navigator v4.5
layer), `attack_graph.json`, `attack_graph.mmd`, `timeline.csv`, and `agent_audit.jsonl` with every step Claude took.

Recovery helpers, for use on image copies only:

```bash
forensics-agent carve disk.raw recovered/     # jpg, png, pdf, zip/Office, evtx, sqlite
forensics-agent entropy server-flat.vmdk      # which regions are encrypted, which are still readable
forensics-agent strings memory.raw --limit 50 # extract IOC strings (URLs, IPs, emails, hashes, paths)
```

## Demo Case Analytics (`IR-DEMO-001`)

Running `forensics-agent demo ./demo` builds and analyses a synthetic ransomware intrusion across 6 evidence sources (Windows, FortiGate, Linux, ESXi, and AWS CloudTrail) with known ground truth:

| Metric | Value | Notes |
|---|---|---|
| Normalised events | **905** | `FGT-EDGE` 534, `aws-prod` 184, `web01` 144, `FS01` 29, `DC01` 7, `esx01` 7 |
| Rule & correlation findings | **31** | **18** high, **10** medium, **3** low across 11 ATT&CK tactics |
| Indicators of compromise | **16** | **7** high, **8** medium, **1** low (`file` 7, `ip` 3, `used_account` 3, `cloud_key` 2, `account` 1) |
| Entry point | `203.0.113.45` | `svc-backup` on `FGT-EDGE` at `2026-11-14 02:41:12 UTC` (high confidence) |
| Exfiltration verdict | **likely** | `46.5 GB` to `198.51.100.77` + `3.1 GB` from S3 to `203.0.113.45` |
| Excluded known-good volume | **378.0 GB** | Nightly backup `10.20.1.12` -> `198.51.100.200` (confirmed by IT) |
| Beaconing candidates | **1** | `10.20.1.15` -> `198.51.100.77` (16 flows, 660s interval, jitter CV `0.0`) |
| Coverage gaps flagged | **4** | Cleared logs and late-starting sources surfaced automatically |

### Demo Attack Graph

Generated directly from `forensics-agent graph demo/case --mermaid`:

```mermaid
flowchart LR
    n_s3___example_hr_archive[("s3://example-hr-archive")]
    n_198_51_100_77(["198.51.100.77"])
    n_203_0_113_45(["203.0.113.45"])
    n_10_20_1_15["10.20.1.15"]
    n_DC01["DC01"]
    n_FGT_EDGE["FGT-EDGE"]
    n_FS01["FS01"]
    n_aws_prod["aws-prod"]
    n_esx01["esx01"]
    n_web01["web01"]
    n_10_99_0_23["10.99.0.23"]
    n_203_0_113_45 -->|"0101039426"| n_FGT_EDGE
    n_203_0_113_45 ==>|"login (svc-backup)"| n_FGT_EDGE
    n_10_99_0_23 -->|"T1021.001 (svc-backup)"| n_FS01
    n_10_20_1_15 -->|"T1021.001 (adm-hale)"| n_DC01
    n_10_20_1_15 -->|"T1021.004 (adm-hale)"| n_web01
    n_203_0_113_45 -->|"CreateAccessKey"| n_aws_prod
    n_s3___example_hr_archive ==>|"exfil 3.1 GB"| n_203_0_113_45
    n_10_20_1_15 -->|"beacon C2"| n_198_51_100_77
    n_10_20_1_15 ==>|"exfil 46.5 GB"| n_198_51_100_77
    n_10_20_1_15 -->|"T1021.004 (root)"| n_esx01
```

### Event Distribution by Source

```mermaid
pie showData
    title Normalised Events by Host (IR-DEMO-001)
    "FGT-EDGE (firewall)" : 534
    "aws-prod (aws)" : 184
    "web01 (linux)" : 144
    "FS01 (windows)" : 29
    "DC01 (windows)" : 7
    "esx01 (esxi)" : 7
```

### Host Risk Scores (0–100)

```mermaid
xychart-beta
    title "Host Risk Score (IR-DEMO-001)"
    x-axis ["FS01", "esx01", "DC01", "web01", "10.20.1.15", "FGT-EDGE", "aws-prod"]
    y-axis "Risk Score" 0 --> 100
    bar [100, 88, 58, 45, 31, 25, 24]
```

| Host | Score | Level | Findings |
|---|---|---|---|
| `FS01` | 100 / 100 | critical | 10 |
| `esx01` | 88 / 100 | critical | 7 |
| `DC01` | 58 / 100 | high | 6 |
| `web01` | 45 / 100 | high | 4 |
| `10.20.1.15` | 31 / 100 | medium | 1 |
| `FGT-EDGE` | 25 / 100 | medium | 1 |
| `aws-prod` | 24 / 100 | medium | 2 |

### Findings by ATT&CK Tactic

```mermaid
xychart-beta
    title "Findings per Tactic (IR-DEMO-001)"
    x-axis ["Def Imp", "Lat Mov", "Cred Acc", "Persist", "Impact", "C2", "Discov", "Exec", "Priv Esc", "Collect", "Exfil"]
    y-axis "Findings" 0 --> 8
    bar [7, 5, 4, 4, 4, 2, 1, 1, 1, 1, 1]
```

## Evidence it reads

| Kind | Source |
|---|---|
| `windows` | `.evtx`, or JSON from evtx_dump. Security, System, Sysmon, PowerShell, Defender, RDP |
| `linux`, `esxi` | auth.log, secure, shell.log, hostd.log |
| `fortigate` | FortiGate key=value logs |
| `paloalto` | Palo Alto PAN-OS CSV logs (traffic, threat, system, GlobalProtect) |
| `web_access` | Apache or Nginx combined/common HTTP access logs |
| `cloudtrail` | AWS CloudTrail JSON, plain or gzipped |
| `gcp_audit` | GCP Cloud Audit Logs JSON or JSONL |
| `entra_signin`, `azure_activity`, `m365_audit` | JSON exports |
| `timeline` | Plaso or Timesketch CSV or JSONL. This is how disk artefacts get in |
| `disk_image`, `memory_image`, `other` | Hashed and logged, not examined |

To add a source, write one function in `parsers.py` that yields `Event` objects and list it in `PARSERS`.

## How it guards against wrong answers

- **Custody.** Originals are only read. Copies are hashed on intake and re-checked before analysis, and the custody
  log is hash-chained. Record the head hash from `verify` outside the case folder; the chain alone cannot expose
  someone who rewrites the whole file.
- **Citations.** Claude's conclusions are rejected if an event does not exist, if a stated IPv4 address or time is not in
  the cited events, or if high confidence rests on one source. This does not prove the reasoning is right.
- **Hostile logs.** Attackers can write to logs. Claude is told to treat log text as data, and its tools cannot
  change evidence or contact anything.
- **Gaps.** Cleared logs, late-starting sources and missing firewall data are listed in the report. Without network logs,
  exfiltration is reported as undetermined, never as absent.

```mermaid
sequenceDiagram
    participant A as Analyst
    participant CLI as forensics-agent
    participant DB as SQLite Store & Custody
    participant LLM as Claude (optional)
    participant CHK as Citation Verifier

    A->>CLI: investigate case1 --allow-api
    CLI->>DB: verify hashes & custody chain
    CLI->>LLM: overview prompt (no write tools)
    loop Read-only investigation
        LLM->>CLI: search_events / pivot / event_window / attack_paths
        CLI->>DB: SELECT (read-only) + redact credentials
        CLI-->>LLM: redacted event excerpts
    end
    LLM->>CHK: submit_conclusions(claims, event_ids)
    alt Missing event, mismatched IP/time, or single-source high confidence
        CHK-->>LLM: Rejected with reasons
    else All checks pass
        CHK-->>CLI: Accepted -> conclusions.json
        CLI->>A: Draft report.html / .docx / .md + agent_audit.jsonl
    end
```

## Limits

- Entry-point scoring looks at external logins and web shells. Phishing, exploited appliances and supplier access will
  show as "not determined" or a weak candidate, and need manual work.
- Rules catch common commands. Renamed tools and custom malware can pass. No findings does not mean no intrusion.
- Confirm time zones and clock drift per host before relying on event order.
- Not built in: memory analysis (use Volatility), disk parsing (use Plaso, then `timeline`).
- Carving assumes files are not fragmented. Entropy cannot tell encryption from compression.
- `investigate` sends log excerpts to the Claude API. Masking of credentials is best effort. Check the engagement terms first.
- Events are analysed in memory. Filter very large exports to the period of interest.

ATT&CK IDs match Enterprise v20.2, where T1562 and T1070.001 were replaced by T1685 and its sub-techniques.

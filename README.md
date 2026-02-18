# forensics-agent

Works a ransomware or intrusion case from log evidence to a draft report: point of compromise, timeline,
data exfiltration, IOCs and attacker techniques. Fixed rules do the parsing and scoring. Claude can then
investigate on top of that with read-only tools, and every claim it makes must cite real events.

It drafts; an analyst decides. Reports stay marked DRAFT until someone signs them.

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
forensics-agent investigate case1 --allow-api    # optional; needs ANTHROPIC_API_KEY
forensics-agent report case1
forensics-agent verify case1
forensics-agent package case1 IR-2026-014.zip    # for customer retention
```

Results are in `case1/output`: `report.docx`, `report.md`, `iocs.csv`, `iocs.stix.json`, and
`agent_audit.jsonl` with every step Claude took.

Recovery helpers, for use on image copies only:

```bash
forensics-agent carve disk.raw recovered/     # jpg, png, pdf, zip/Office, evtx, sqlite
forensics-agent entropy server-flat.vmdk      # which regions are encrypted, which are still readable
```

## Evidence it reads

| Kind | Source |
|---|---|
| `windows` | `.evtx`, or JSON from evtx_dump. Security, System, Sysmon, PowerShell, Defender, RDP |
| `linux`, `esxi` | auth.log, secure, shell.log, hostd.log |
| `fortigate` | FortiGate key=value logs |
| `cloudtrail` | AWS CloudTrail JSON, plain or gzipped |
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

## Limits

- Entry-point scoring looks at external logins and web shells. Phishing, exploited appliances and supplier access will
  show as "not determined" or a weak candidate, and need manual work.
- Rules catch common commands. Renamed tools and custom malware can pass. No findings does not mean no intrusion.
- Confirm time zones and clock drift per host before relying on event order.
- Not built in: memory analysis (use Volatility), disk parsing (use Plaso, then `timeline`), GCP, and firewalls other
  than FortiGate.
- Carving assumes files are not fragmented. Entropy cannot tell encryption from compression.
- `investigate` sends log excerpts to the Claude API. Masking of credentials is best effort. Check the engagement terms first.
- Events are analysed in memory. Filter very large exports to the period of interest.

ATT&CK IDs match Enterprise v20.2, where T1562 and T1070.001 were replaced by T1685 and its sub-techniques.

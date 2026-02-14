import json
import os
import random
import re
import sqlite3
from types import SimpleNamespace as NS

import pytest

from forensics_agent import demo
from forensics_agent.agent import investigate
from forensics_agent.analysis import iocs_csv, iocs_stix
from forensics_agent.cli import main, run_analysis
from forensics_agent.evidence import Case
from forensics_agent.recover import carve, entropy_map
from forensics_agent.report import write
from forensics_agent.tools import Toolbox, check, redact

T = demo.TRUTH


@pytest.fixture
def built(tmp_path):
    case = demo.make_case(tmp_path)
    store, a = run_analysis(case, say=lambda *_: None)
    return case, store, a


def test_finds_planted_entry_point_and_exfil(built):
    _, _, a = built
    top = a["entry_points"][0]
    assert (top["src_ip"], top["user"], top["host"]) == (T["entry_ip"], T["entry_user"], T["entry_host"])
    assert top["time"].startswith(T["entry_time"])          # proves -06:00 logs were converted
    assert T["exfil_ip"] in {t["to"] for t in a["exfiltration"]["transfers"]}


def test_innocent_addresses_are_not_iocs(built):
    _, _, a = built
    values = {r["value"] for r in a["iocs"]}
    assert not values & set(T["innocent"])
    assert next(r for r in a["iocs"] if r["value"] == demo.NOISE)["confidence"] == "low"


def test_routine_admin_login_stays_out_of_findings(built):
    _, _, a = built
    assert min(f["first"] for f in a["findings"] if f["severity"] != "low") >= "2026-11-14T02:10"


def test_iocs_include_stolen_accounts_and_keys(built):
    _, _, a = built
    values = {(r["type"], r["value"]) for r in a["iocs"]}
    assert {("used_account", "svc-backup"), ("used_account", "adm-hale"), ("account", "helpdesk2"),
            ("cloud_key", "AKIAEXAMPLEOLD000001"), ("cloud_key", "AKIAEXAMPLENEW000002")} <= values
    assert ("used_account", "backup") not in values      # guessed at, never logged in


def test_every_cited_event_exists(built):
    _, store, a = built
    ids = {i for f in a["findings"] for i in f["events"]} | {i for r in a["iocs"] for i in r["events"]}
    assert ids and all(store.get(i) for i in ids)


def test_without_firewall_logs_exfil_is_not_ruled_out(tmp_path):
    demo.make_logs(tmp_path / "l")
    case = Case.create(tmp_path / "c", "X", "Y", "Z")
    case.add_evidence(tmp_path / "l/DC01.jsonl", "windows", "DC01")
    _, a = run_analysis(case, say=lambda *_: None)
    assert a["exfiltration"]["verdict"] == "undetermined"
    assert a["entry_points"] == []
    assert any("firewall" in g for g in a["gaps"])


def test_tampering_is_detected(built):
    case, _, _ = built
    assert case.verify()[0] == []
    p = case.root / case.meta["evidence"][1]["path"]
    os.chmod(p, 0o644)
    p.write_text(p.read_text() + "x")
    assert "EV002" in case.verify()[0][0]
    lines = case.custody_path.read_text().splitlines()
    case.custody_path.write_text("\n".join([lines[0], *lines[2:]]) + "\n")
    assert any("custody log" in x for x in case.verify()[0])


def test_ioc_exports(built):
    case, _, a = built
    stix2 = pytest.importorskip("stix2")
    assert len(stix2.parse(iocs_stix(a["iocs"], case)).objects) == len(a["iocs"]) + 1
    row = {**a["iocs"][0], "value": "=cmd|'/c calc'!A1"}
    assert "'=cmd" in iocs_csv([row])


def claims(store, a, **over):
    login = a["entry_points"][0]["events"]
    c = {"statement": f"Login from {T['entry_ip']} at 2026-11-14T02:41", "confidence": "high", "events": login}
    base = {"summary": c, "entry_point": c, "root_cause": c, "exfiltration": {**c, "statement": "Unknown", "confidence": "low"},
            "narrative": [{"time": "2026-11-14T02:41:12Z", "statement": "VPN login", "events": login[:1]}],
            "alternatives": ["Employee VPN login, set aside"], "open_questions": ["None"], "recommendations": ["Reset svc-backup"]}
    return {**base, **over}


def test_conclusions_must_match_cited_events(built):
    _, store, a = built
    assert check(claims(store, a), store) == []
    login = a["entry_points"][0]["events"]
    bad = lambda **k: "\n".join(check(claims(store, a, entry_point={"confidence": "medium", "events": login, "statement": "x", **k}), store))  # noqa: E731
    assert "does not exist" in bad(events=["ev-0000000000"])
    assert "203.0.113.99 is not in" in bad(statement="Login from 203.0.113.99")
    assert "203.0.113.4 is not in" in bad(statement="Login from 203.0.113.4")     # not a prefix match
    assert "does not match" in bad(statement="Login at 2026-11-14T09:00")
    assert "at least one event" in bad(events=[])
    assert "two evidence items" in bad(events=login[:1], confidence="high")


class FakeClient:
    """Plays back a script, so the loop is tested without the network."""

    def __init__(self, steps):
        self.steps, self.seen, self.messages = iter(steps), [], self

    def create(self, **kw):
        self.seen.append(json.loads(json.dumps(kw["messages"], default=str)))
        stop, blocks = next(self.steps)
        return NS(stop_reason=stop, content=blocks, usage=NS(input_tokens=1, output_tokens=1))


def use(name, **inp):
    return NS(type="tool_use", id=f"t{random.random()}", name=name, input=inp)


def test_agent_loop_rejects_then_accepts_and_reports(built):
    case, store, a = built
    good = claims(store, a)
    wrong = {**good, "entry_point": {**good["entry_point"], "events": ["ev-0000000000"]}}
    client = FakeClient([
        ("tool_use", [use("overview"), use("findings"), use("entry_candidates"), use("exfiltration")]),
        ("tool_use", [use("pivot", value=T["entry_ip"]), use("search_events", text="rclone"), use("search_events", nonsense=1),
                      use("get_event", id=a["entry_points"][0]["events"][0]), use("delete_evidence")]),
        ("max_tokens", [use("submit_conclusions")]),
        ("end_turn", [NS(type="text", text="thinking aloud")]),
        ("tool_use", [use("submit_conclusions", **wrong)]),
        ("tool_use", [use("submit_conclusions", **good)])])
    investigate(case, store, a, client=client, say=lambda *_: None)
    log = [json.loads(x) for x in (case.out / "agent_audit.jsonl").read_text().splitlines()]
    assert [x["error"] for x in log] == [False] * 6 + [True, False, True] + [True, True, False]
    md, docx = write(case, store, a)
    assert "Employee VPN login, set aside" in md.read_text() and docx.stat().st_size > 10_000
    assert case.verify()[0] == []


def test_tools_cannot_change_evidence_or_events(built):
    case, store, a = built
    before = store.search()[0]
    box = Toolbox(case, store, a)
    box.call("search_events", {"text": "'; DROP TABLE events;--", "host": "' OR 1=1"})
    assert store.search()[0] == before


def test_investigate_needs_explicit_consent(built):
    with pytest.raises(SystemExit, match="allow-api"):
        main(["investigate", str(built[0].root)])


def test_redaction():
    s = redact('net user bob Hunter2024! /add; password="s3cretpw"; PWD=/root ; {"secretAccessKey": "abcd1234efgh"}')
    assert not re.search("Hunter2024|s3cretpw|abcd1234", s) and "PWD=/root" in s


def test_denied_cloud_calls_are_reported_as_attempts(built):
    f = [f for f in built[2]["findings"] if f["rule"] == "cloud-log-off-denied"]
    assert f and "denied" in f[0]["title"] and not any("Cloud audit" in g for g in built[2]["gaps"])


def test_syslog_rolls_over_new_year(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text("Dec 31 23:59:00 h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2\n"
                 "Jan  1 00:01:00 h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2\n")
    case = Case.create(tmp_path / "c", "X", "Y", "Z")
    case.add_evidence(p, "linux", "h", year=2025)
    store, _ = run_analysis(case, say=lambda *_: None)
    assert [e.ts[:10] for e in store.all()] == ["2025-12-31", "2026-01-01"]


def test_carving_and_entropy(tmp_path):
    db = tmp_path / "a.db"
    c = sqlite3.connect(db)
    c.execute("create table t(x)")
    c.commit()
    c.close()
    rnd = random.Random(1)
    pdf = b"%PDF-1.4 hello %%EOF\r\n"
    img = tmp_path / "disk.raw"
    img.write_bytes(b"\0" * 5000 + db.read_bytes() + b"\0" * 777 + pdf + b"\0" * 99)
    rows = carve(img, tmp_path / "out")
    assert {r["file"].split(".")[1] for r in rows} == {"sqlite", "pdf"}
    got = next((tmp_path / "out").glob("*.sqlite"))
    assert got.read_bytes() == db.read_bytes()
    part = tmp_path / "vm.vmdk"
    part.write_bytes(rnd.randbytes(65536 * 2) + b"plain text " * 60000)
    r = entropy_map(part)
    assert [x["kind"] for x in r["regions"]] == ["random", "readable"] and "remain" in r["reading"]


def test_package_has_manifest(built, tmp_path):
    import zipfile
    names = zipfile.ZipFile(built[0].package(tmp_path / "out.zip")).namelist()
    assert "SHA256SUMS" in names and "custody.jsonl" in names and any(n.startswith("evidence/") for n in names)

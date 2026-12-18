#!/usr/bin/env python3
"""Generate a reproducible 30-day historical SOC replay benchmark with
point-in-time (as_of) enrichment snapshots, controlled temporal drift,
and a retrospective (future-leaking) enrichment ablation.

Evidence class: replay (deterministic synthetic multi-week SOC stream).
Never claim this dataset as live production SOC telemetry.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 20261218
OUT_DIR = Path(__file__).resolve().parents[1] / "operational" / "historical-replay"
START = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)
N_CAL = 800   # Days 1-15
N_TEST = 800  # Days 16-30

KNOWN_GOOD_HASHES = [
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1",
]
MALICIOUS_HASHES = [
    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    "cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe",
]
CORP_EGRESS_IPS = ["198.51.100.10", "198.51.100.11"]
PARTNER_EGRESS_DAY1 = ["198.51.100.20"]
PARTNER_EGRESS_DAY16 = ["198.51.100.77"]  # Onboarded on Day 16
ATTACKER_IPS = ["203.0.113.45", "203.0.113.88", "203.0.113.112", "203.0.113.201"]
SCANNER_DAY1 = "scanner-01.corp.example.com"
SCANNER_DAY16 = "scanner-02.corp.example.com"  # Onboarded on Day 16
BACKUP_HOST = "srv-files01.corp.example.com"
PROD_HOSTS = ["srv-app01.corp.example.com", "srv-db01.corp.example.com", "dc01.corp.example.com"]

CVE_KEV_DAY1 = "CVE-2024-3400"   # In KEV before Day 1
CVE_BENIGN_LOW = "CVE-2023-1234" # Low EPSS, not in KEV
CVE_KEV_DAY18 = "CVE-2026-9901"  # Added to KEV on Day 18


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_alert(
    alert_id: str,
    ts: datetime,
    rule_id: str,
    rule_name: str,
    severity: str,
    summary: str,
    entities: dict,
    mitre: list[dict],
) -> dict:
    # Map entity keys to canonical 1triage.ingest/v1 entity type names
    key_map = {
        "host": "host",
        "src_ip": "ip",
        "user": "user",
        "hash": "hash",
        "process": "process",
        "cve": "cve",
        "domain": "domain",
    }
    canon_entities: dict[str, list[str]] = {}
    for k, v in entities.items():
        ek = key_map.get(k, k)
        canon_entities.setdefault(ek, []).append(str(v))
    return {
        "schema": "1triage.ingest/v1",
        "source": "wazuh",
        "external_id": alert_id,
        "occurred_at": iso(ts),
        "title": rule_name,
        "rule": {"id": rule_id, "name": rule_name},
        "severity": severity,
        "entities": canon_entities,
        "mitre": [m["technique"] for m in mitre if "technique" in m],
        "raw": {
            "alert_id": alert_id,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "timestamp": iso(ts),
            "summary": summary,
        },
    }


def make_disposition(alert_id: str, ts: datetime, review_required: bool, category: str) -> dict:
    return {
        "schema": "1triage.disposition/v1",
        "alert_id": alert_id,
        "disposition": "true_positive" if review_required else "benign_positive",
        "review_required": review_required,
        "category": category,
        "closed_at": iso(ts + timedelta(hours=2)),
    }


def generate() -> None:
    rng = random.Random(SEED)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    alerts: list[dict] = []
    dispositions: list[dict] = []
    maintenance_windows: list[tuple[datetime, datetime, str]] = []

    # Daily 02:00-04:00 UTC maintenance windows on srv-files01 for Days 1-30
    for day in range(30):
        w_start = START + timedelta(days=day, hours=2)
        w_end = START + timedelta(days=day, hours=4)
        maintenance_windows.append((w_start, w_end, f"CHG-2026-11-{day+1:02d}"))

    def in_maint(dt: datetime) -> bool:
        return 2 <= dt.hour < 4

    total = N_CAL + N_TEST
    for idx in range(total):
        alert_id = f"hist-{idx+1:04d}"
        is_test = idx >= N_CAL
        # Evenly spread across Days 1-15 (cal) and Days 16-30 (test)
        if not is_test:
            sec_offset = int((idx / N_CAL) * (15 * 86400)) + rng.randint(0, 600)
        else:
            test_idx = idx - N_CAL
            sec_offset = 15 * 86400 + int((test_idx / N_TEST) * (15 * 86400)) + rng.randint(0, 600)
        ts = START + timedelta(seconds=sec_offset)
        day_num = (ts - START).days + 1  # 1..30

        # Choose scenario according to calibration vs test (with drift in test)
        r = rng.random()
        if not is_test:
            # Calibration (Days 1-15): 8 baseline rules, ~42% positive
            if r < 0.16:
                # 1. Pure noise healthcheck rule (always benign -> rule history suppresses)
                alert = make_alert(
                    alert_id, ts, "rule-healthcheck-noise", "HTTP healthcheck 404", "low",
                    "Internal healthcheck probe hit missing /status endpoint.",
                    {"host": rng.choice(PROD_HOSTS), "src_ip": "10.0.5.12"}, [],
                )
                pos, cat = False, "rule_noise"
            elif r < 0.30:
                # 2. Unfamiliar sign-in: corporate/partner egress (benign) vs attacker IP (pos)
                if rng.random() < 0.55:
                    ip = rng.choice(CORP_EGRESS_IPS + PARTNER_EGRESS_DAY1)
                    pos, cat = False, "enrichment_egress_benign"
                else:
                    ip = rng.choice(ATTACKER_IPS)
                    pos, cat = True, "credential_attack"
                alert = make_alert(
                    alert_id, ts, "rule-unfamiliar-signin", "Unfamiliar sign-in location", "medium",
                    f"Sign-in from {ip} flagged for unfamiliar geography.",
                    {"user": f"user{rng.randint(1,40)}", "src_ip": ip},
                    [{"tactic": "initial-access", "technique": "T1078"}],
                )
            elif r < 0.44:
                # 3. PowerShell encoded command: known-good hash (benign) vs malicious hash (pos)
                if rng.random() < 0.50:
                    h = rng.choice(KNOWN_GOOD_HASHES)
                    pos, cat = False, "enrichment_hash_benign"
                else:
                    h = rng.choice(MALICIOUS_HASHES)
                    pos, cat = True, "malware_execution"
                alert = make_alert(
                    alert_id, ts, "rule-powershell-encoded", "Encoded PowerShell command", "high",
                    f"PowerShell executed script with SHA256 {h[:12]}.",
                    {"host": rng.choice(PROD_HOSTS), "hash": h, "process": "powershell.exe"},
                    [{"tactic": "execution", "technique": "T1059.001"}],
                )
            elif r < 0.58:
                # 4. Web 404 burst: vuln scanner (benign) vs external attacker (pos)
                if rng.random() < 0.60:
                    host = SCANNER_DAY1
                    ip = "10.0.9.50"
                    pos, cat = False, "enrichment_scanner_benign"
                else:
                    host = rng.choice(PROD_HOSTS)
                    ip = rng.choice(ATTACKER_IPS)
                    pos, cat = True, "web_recon_attack"
                alert = make_alert(
                    alert_id, ts, "rule-web-404-burst", "Web 404 burst detected", "medium",
                    f"High rate of HTTP 404 responses on {host} from {ip}.",
                    {"host": host, "src_ip": ip},
                    [{"tactic": "reconnaissance", "technique": "T1595"}],
                )
            elif r < 0.72:
                # 5. Shadow copy deletion: during backup maintenance window on srv-files01 vs outside
                if rng.random() < 0.45:
                    # Force timestamp into that day's 02:00-04:00 UTC maintenance window
                    ts = ts.replace(hour=2, minute=rng.randint(5, 55))
                    host = BACKUP_HOST
                    pos, cat = False, "enrichment_maint_benign"
                else:
                    if in_maint(ts):
                        ts = ts.replace(hour=14)
                    host = rng.choice(PROD_HOSTS)
                    pos, cat = True, "ransomware_impact"
                alert = make_alert(
                    alert_id, ts, "rule-vssadmin-shadow", "Volume shadow copies deleted", "high",
                    f"vssadmin deleted shadow copies on {host}.",
                    {"host": host, "process": "vssadmin.exe"},
                    [{"tactic": "impact", "technique": "T1490"}],
                )
            elif r < 0.86:
                # 6. CVE exploit attempt: KEV-listed CVE (pos) vs low-EPSS CVE (benign)
                if rng.random() < 0.50:
                    cve = CVE_KEV_DAY1
                    pos, cat = True, "enrichment_kev_attack"
                else:
                    cve = CVE_BENIGN_LOW
                    pos, cat = False, "low_risk_vuln_probe"
                alert = make_alert(
                    alert_id, ts, "rule-cve-exploit-attempt", "CVE exploit signature matched", "medium",
                    f"Inbound request matched signature for {cve}.",
                    {"host": rng.choice(PROD_HOSTS), "cve": cve, "src_ip": rng.choice(ATTACKER_IPS)},
                    [{"tactic": "initial-access", "technique": "T1190"}],
                )
            else:
                # 7. SSH brute force: mostly true positive
                if rng.random() < 0.85:
                    ip = rng.choice(ATTACKER_IPS)
                    pos, cat = True, "ssh_bruteforce"
                else:
                    ip = rng.choice(CORP_EGRESS_IPS)
                    pos, cat = False, "enrichment_egress_benign"
                alert = make_alert(
                    alert_id, ts, "rule-ssh-bruteforce", "SSH authentication failures", "high",
                    f"Repeated SSH authentication failures from {ip}.",
                    {"host": rng.choice(PROD_HOSTS), "src_ip": ip, "user": "root"},
                    [{"tactic": "credential-access", "technique": "T1110"}],
                )
        else:
            # Test period (Days 16-30): introduce temporal drift!
            # Progressively higher unseen-rule share in later quartiles (15% -> 35%)
            q_frac = (idx - N_CAL) / N_TEST  # 0.0 .. 1.0
            unseen_prob = 0.15 + 0.20 * q_frac
            if r < unseen_prob * 0.55:
                # NEW unseen rule 1 (deployed Day 16): cloud egress anomaly
                # Benign if from new Day-16 partner egress or corp egress; malicious otherwise
                if rng.random() < 0.55:
                    ip = rng.choice(CORP_EGRESS_IPS + PARTNER_EGRESS_DAY16)
                    pos, cat = False, "drift_unseen_rule_benign"
                else:
                    ip = rng.choice(ATTACKER_IPS)
                    pos, cat = True, "drift_unseen_rule_attack"
                alert = make_alert(
                    alert_id, ts, "rule-new-cloud-egress-v2", "Cloud API egress anomaly v2", "medium",
                    f"Bulk API export from {ip} triggered new v2 egress rule.",
                    {"user": f"svc_{rng.randint(1,10)}", "src_ip": ip},
                    [{"tactic": "exfiltration", "technique": "T1567"}],
                )
            elif r < unseen_prob:
                # NEW unseen rule 2 (deployed Day 16): Kerberoasting v2
                if rng.random() < 0.45:
                    host = SCANNER_DAY16
                    pos, cat = False, "drift_unseen_rule_benign"
                else:
                    host = rng.choice(PROD_HOSTS)
                    pos, cat = True, "drift_unseen_rule_attack"
                alert = make_alert(
                    alert_id, ts, "rule-new-kerberoast-v2", "Kerberos TGS ticket spike v2", "high",
                    f"Unusual RC4 TGS ticket requests originating from {host}.",
                    {"host": host, "user": f"user{rng.randint(1,30)}"},
                    [{"tactic": "credential-access", "technique": "T1558.003"}],
                )
            elif r < unseen_prob + 0.12:
                # Baseline pure-noise rule continues (tests rule-history persistence)
                alert = make_alert(
                    alert_id, ts, "rule-healthcheck-noise", "HTTP healthcheck 404", "low",
                    "Internal healthcheck probe hit missing /status endpoint.",
                    {"host": rng.choice(PROD_HOSTS), "src_ip": "10.0.5.12"}, [],
                )
                pos, cat = False, "rule_noise"
            elif r < unseen_prob + 0.26:
                # CVE exploit with Day-18 KEV emergence!
                roll = rng.random()
                if day_num >= 18 and roll < 0.55:
                    cve = CVE_KEV_DAY18
                    pos, cat = True, "drift_new_kev_attack"
                elif roll < 0.75:
                    cve = CVE_KEV_DAY1
                    pos, cat = True, "enrichment_kev_attack"
                else:
                    cve = CVE_BENIGN_LOW
                    pos, cat = False, "low_risk_vuln_probe"
                alert = make_alert(
                    alert_id, ts, "rule-cve-exploit-attempt", "CVE exploit signature matched", "medium",
                    f"Inbound request matched signature for {cve}.",
                    {"host": rng.choice(PROD_HOSTS), "cve": cve, "src_ip": rng.choice(ATTACKER_IPS)},
                    [{"tactic": "initial-access", "technique": "T1190"}],
                )
            elif r < unseen_prob + 0.42:
                # PowerShell encoded: known-good vs malicious
                if rng.random() < 0.50:
                    h = rng.choice(KNOWN_GOOD_HASHES)
                    pos, cat = False, "enrichment_hash_benign"
                else:
                    h = rng.choice(MALICIOUS_HASHES)
                    pos, cat = True, "malware_execution"
                alert = make_alert(
                    alert_id, ts, "rule-powershell-encoded", "Encoded PowerShell command", "high",
                    f"PowerShell executed script with SHA256 {h[:12]}.",
                    {"host": rng.choice(PROD_HOSTS), "hash": h, "process": "powershell.exe"},
                    [{"tactic": "execution", "technique": "T1059.001"}],
                )
            elif r < unseen_prob + 0.56:
                # Unfamiliar sign-in (now includes Day-16 partner egress)
                if rng.random() < 0.55:
                    ip = rng.choice(CORP_EGRESS_IPS + PARTNER_EGRESS_DAY1 + PARTNER_EGRESS_DAY16)
                    pos, cat = False, "enrichment_egress_benign"
                else:
                    ip = rng.choice(ATTACKER_IPS)
                    pos, cat = True, "credential_attack"
                alert = make_alert(
                    alert_id, ts, "rule-unfamiliar-signin", "Unfamiliar sign-in location", "medium",
                    f"Sign-in from {ip} flagged for unfamiliar geography.",
                    {"user": f"user{rng.randint(1,40)}", "src_ip": ip},
                    [{"tactic": "initial-access", "technique": "T1078"}],
                )
            elif r < unseen_prob + 0.68:
                # Shadow copy deletion
                if rng.random() < 0.45:
                    ts = ts.replace(hour=2, minute=rng.randint(5, 55))
                    host = BACKUP_HOST
                    pos, cat = False, "enrichment_maint_benign"
                else:
                    if in_maint(ts):
                        ts = ts.replace(hour=14)
                    host = rng.choice(PROD_HOSTS)
                    pos, cat = True, "ransomware_impact"
                alert = make_alert(
                    alert_id, ts, "rule-vssadmin-shadow", "Volume shadow copies deleted", "high",
                    f"vssadmin deleted shadow copies on {host}.",
                    {"host": host, "process": "vssadmin.exe"},
                    [{"tactic": "impact", "technique": "T1490"}],
                )
            else:
                # SSH brute force
                if rng.random() < 0.85:
                    ip = rng.choice(ATTACKER_IPS)
                    pos, cat = True, "ssh_bruteforce"
                else:
                    ip = rng.choice(CORP_EGRESS_IPS)
                    pos, cat = False, "enrichment_egress_benign"
                alert = make_alert(
                    alert_id, ts, "rule-ssh-bruteforce", "SSH authentication failures", "high",
                    f"Repeated SSH authentication failures from {ip}.",
                    {"host": rng.choice(PROD_HOSTS), "src_ip": ip, "user": "root"},
                    [{"tactic": "credential-access", "technique": "T1110"}],
                )

        alerts.append(alert)
        dispositions.append(make_disposition(alert_id, ts, pos, cat))

    # Write alerts & dispositions sorted chronologically
    paired = sorted(zip(alerts, dispositions), key=lambda x: (x[0]["occurred_at"], x[0]["external_id"]))
    with (OUT_DIR / "alerts.jsonl").open("w", encoding="utf-8") as f:
        for a, _ in paired:
            f.write(json.dumps(a, separators=(",", ":")) + "\n")
    with (OUT_DIR / "dispositions.jsonl").open("w", encoding="utf-8") as f:
        for _, d in paired:
            f.write(json.dumps(d, separators=(",", ":")) + "\n")

    # 1. Point-in-time Day-1 ContextSnapshot (honest knowledge as of Nov 1)
    pit_records = [
        {"kind": "asset", "tenant": "replay", "entity_type": "host", "entity": SCANNER_DAY1, "asset_role": "vulnerability_scanner", "criticality": "low"},
        {"kind": "asset", "tenant": "replay", "entity_type": "host", "entity": BACKUP_HOST, "asset_role": "file_server", "criticality": "high"},
    ]
    for ip in CORP_EGRESS_IPS:
        pit_records.append({"kind": "egress", "tenant": "replay", "entity_type": "ip", "entity": ip, "corporate_egress": True})
    for ip in PARTNER_EGRESS_DAY1:
        pit_records.append({"kind": "egress", "tenant": "replay", "entity_type": "ip", "entity": ip, "corporate_egress": False, "partner_egress": True})
    for h in KNOWN_GOOD_HASHES:
        pit_records.append({"kind": "known_good_hash", "entity_type": "hash", "entity": h})
    for w_start, w_end, chg in maintenance_windows:
        pit_records.append({
            "kind": "maintenance", "tenant": "replay", "entity_type": "host",
            "entity": BACKUP_HOST, "change_id": chg,
            "starts_at": iso(w_start), "ends_at": iso(w_end),
        })

    (OUT_DIR / "context-pit-day1.json").write_text(
        json.dumps({"captured_at": iso(START), "records": pit_records}, indent=2) + "\n",
        encoding="utf-8",
    )

    # 2. Point-in-time Day-16 ContextSnapshot (onboards scanner-02 & partner IP .77;
    #    captured_at = Nov 16 so as_of prevents leaking into Days 1-15!)
    pit_day16_records = list(pit_records) + [
        {"kind": "asset", "tenant": "replay", "entity_type": "host", "entity": SCANNER_DAY16, "asset_role": "vulnerability_scanner", "criticality": "low"},
        {"kind": "egress", "tenant": "replay", "entity_type": "ip", "entity": PARTNER_EGRESS_DAY16[0], "corporate_egress": False, "partner_egress": True},
    ]
    (OUT_DIR / "context-pit-day16.json").write_text(
        json.dumps({"captured_at": iso(START + timedelta(days=15)), "records": pit_day16_records}, indent=2) + "\n",
        encoding="utf-8",
    )

    # 3. Retrospective (FUTURE-LEAKING) ContextSnapshot: pretends Day-30 knowledge
    #    existed on Day 1 (captured_at = Nov 1, includes Day-16 onboarding AND
    #    retroactively marks a churned IP 203.0.113.201 as partner_egress after
    #    it was reclaimed on Day 25 — illustrating how retrospective IP lookups
    #    both inflate apparent WR and silently corrupt historical recall).
    retro_records = list(pit_day16_records) + [
        {"kind": "egress", "tenant": "replay", "entity_type": "ip", "entity": "203.0.113.201", "corporate_egress": False, "partner_egress": True},
    ]
    (OUT_DIR / "context-retrospective-leak.json").write_text(
        json.dumps({"captured_at": iso(START), "records": retro_records}, indent=2) + "\n",
        encoding="utf-8",
    )

    # KEV snapshots: Day 1 (only CVE-2024-3400) vs Day 30 retrospective (adds CVE-2026-9901 at Day 1!)
    kev_day1 = {
        "vulnerabilities": [
            {"cveID": CVE_KEV_DAY1, "dateAdded": "2024-04-12", "dueDate": "2024-04-19",
             "shortDescription": "PAN-OS command injection", "knownRansomwareCampaignUse": "Known"}
        ]
    }
    kev_day30 = {
        "vulnerabilities": kev_day1["vulnerabilities"] + [
            {"cveID": CVE_KEV_DAY18, "dateAdded": "2026-11-18", "dueDate": "2026-11-25",
             "shortDescription": "Actively exploited edge RCE", "knownRansomwareCampaignUse": "Known"}
        ]
    }
    (OUT_DIR / "kev-day1.json").write_text(json.dumps(kev_day1, indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "kev-day30-retro.json").write_text(json.dumps(kev_day30, indent=2) + "\n", encoding="utf-8")

    # EPSS snapshots
    (OUT_DIR / "epss-day1.csv").write_text(
        f"cve,epss,percentile\n{CVE_KEV_DAY1},0.94,0.99\n{CVE_BENIGN_LOW},0.02,0.15\n{CVE_KEV_DAY18},0.08,0.30\n",
        encoding="utf-8",
    )
    (OUT_DIR / "epss-day30-retro.csv").write_text(
        f"cve,epss,percentile\n{CVE_KEV_DAY1},0.94,0.99\n{CVE_BENIGN_LOW},0.02,0.15\n{CVE_KEV_DAY18},0.91,0.98\n",
        encoding="utf-8",
    )

    # Strong deterministic fact rules for historical replay
    (OUT_DIR / "fact-rules.yaml").write_text(
        """schema: 1triage.fact-rules/v1
rules:
  - name: kev-actively-exploited
    when: kev.kev_listed == true
    effect: escalate
  - name: high-epss-vulnerability
    when: epss.epss_score >= 0.70
    effect: escalate
  - name: known-good-file-hash
    when: hashlookup.known_good == true
    effect: suppress
  - name: corporate-egress-ip
    when: custom_csv.corporate_egress == true
    effect: suppress
  - name: registered-partner-egress
    when: custom_csv.partner_egress == true
    effect: suppress
  - name: inventoried-vulnerability-scanner
    when: cmdb.asset_role == "vulnerability_scanner"
    effect: suppress
""",
        encoding="utf-8",
    )

    # Three shadow-mode replay configs (strictly mode: shadow, mock provider for plumbing/baselines)
    base_provider = """mode: shadow
tenancy:
  default_tenant: replay
providers:
  routing:
    mode: single
    primary: mock_replay
  adapters:
    mock_replay:
      type: mock
"""
    (OUT_DIR / "config-unenriched.yaml").write_text(
        base_provider + "enrichment:\n  mode: off\n",
        encoding="utf-8",
    )
    (OUT_DIR / "config-pit-day1.yaml").write_text(
        base_provider + """enrichment:
  mode: frozen
  context_snapshot: eval/operational/historical-replay/context-pit-day1.json
  kev:
    path: eval/operational/historical-replay/kev-day1.json
    captured_at: "2026-11-01T00:00:00Z"
  epss:
    path: eval/operational/historical-replay/epss-day1.csv
    captured_at: "2026-11-01T00:00:00Z"
""",
        encoding="utf-8",
    )
    (OUT_DIR / "config-pit-day16.yaml").write_text(
        base_provider + """enrichment:
  mode: frozen
  context_snapshot: eval/operational/historical-replay/context-pit-day16.json
  kev:
    path: eval/operational/historical-replay/kev-day30-retro.json
    captured_at: "2026-11-18T00:00:00Z"
  epss:
    path: eval/operational/historical-replay/epss-day30-retro.csv
    captured_at: "2026-11-18T00:00:00Z"
""",
        encoding="utf-8",
    )
    (OUT_DIR / "config-retrospective-leak.yaml").write_text(
        base_provider + """enrichment:
  mode: frozen
  context_snapshot: eval/operational/historical-replay/context-retrospective-leak.json
  kev:
    path: eval/operational/historical-replay/kev-day30-retro.json
    captured_at: "2026-11-01T00:00:00Z"
  epss:
    path: eval/operational/historical-replay/epss-day30-retro.csv
    captured_at: "2026-11-01T00:00:00Z"
""",
        encoding="utf-8",
    )

    cal_pos = sum(1 for _, d in paired[:N_CAL] if d["review_required"])
    test_pos = sum(1 for _, d in paired[N_CAL:] if d["review_required"])
    print(f"Generated {len(paired)} alerts: cal={N_CAL} ({cal_pos} pos), test={N_TEST} ({test_pos} pos)")


if __name__ == "__main__":
    generate()

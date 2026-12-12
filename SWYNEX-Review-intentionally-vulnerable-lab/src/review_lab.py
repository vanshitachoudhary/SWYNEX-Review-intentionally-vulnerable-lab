#!/usr/bin/env python3
"""Task 3: review supplied configuration observations (fictional lab log) and
produce DEFENSIVE findings with remediation recommendations.

Offline, read-only analysis of a local CSV. No network access, no scanning,
no exploitation; it only reads the supplied file.

Usage:
  python src/review_lab.py --input input/practice-data.csv \
      --baseline input/log_analysis_task2.csv --out-dir output

Finding rules (first match wins). Alerts that Task 2 treats as likely false
positives (low severity + allow) are excluded, unless D1 applies first.
  D1 access_denied event but decision=allow        -> medium  (control inconsistency)
  XX severity=low AND decision=allow               -> no finding (Task 2 likely false positive)
  D2 severity=high AND decision=allow AND event_type=configuration_change -> high
  D4 severity=high AND decision=allow (other event types)                 -> high
  D3 severity=medium AND decision=allow AND event_type=configuration_change -> medium
  D5 severity=high AND decision=review             -> medium  (high-severity alert still unresolved)
Anything else produces no finding.

Exit codes: 0 = ran, 2 = unusable input.
"""
import argparse
import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

REQUIRED = ["event_id", "asset", "service", "severity", "event_type", "decision"]
EVENT_PATTERN = re.compile(r"^EVENT-\d{4}$")
ASSET_PATTERN = re.compile(r"^LAB-\d{2}$")
SEVERITIES = {"low", "medium", "high"}
DECISIONS = {"allow", "deny", "review"}
SEV_RANK = {"high": 0, "medium": 1, "low": 2}
SEV_WEIGHT = {"high": 3, "medium": 2, "low": 1}

RULES = {
    "D1": ("Access denied event was allowed (control inconsistency)", "medium",
           "Review the access-control logic and logging for this asset so an access_denied event is always enforced as a block; confirm whether the decision was recorded or applied incorrectly."),
    "D2": ("High-severity configuration change was allowed", "high",
           "Require approval and change control for high-severity configuration changes; apply deny-by-default and alert on unapproved changes."),
    "D3": ("Medium-severity configuration change allowed without review", "medium",
           "Require a ticket or review step for configuration changes, even at medium severity; keep a change log."),
    "D4": ("High-severity activity was allowed", "high",
           "Add a step-up control for high-severity activity (for example review, MFA or lockout) instead of allowing it outright."),
    "D5": ("High-severity alert left in review (unresolved)", "medium",
           "Set a triage deadline (SLA) for high-severity alerts and clear the review backlog so decisions are not left open."),
}


def find(r):
    """Return rule id, 'EXCLUDED_FP', or None."""
    s, d, t = r["severity"], r["decision"], r["event_type"]
    if t == "access_denied" and d == "allow":
        return "D1"
    if s == "low" and d == "allow":
        return "EXCLUDED_FP"
    if s == "high" and d == "allow":
        return "D2" if t == "configuration_change" else "D4"
    if s == "medium" and d == "allow" and t == "configuration_change":
        return "D3"
    if s == "high" and d == "review":
        return "D5"
    return None


def load_baseline(path):
    if path and Path(path).is_file():
        with Path(path).open(newline="", encoding="utf-8") as f:
            b = {r["asset_id"]: int(r["analyzed_alerts"]) for r in csv.DictReader(f)}
        return b, f"baseline loaded from {path} ({len(b)} assets)"
    return None, "baseline file not found; reconstructed from supplied input"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--baseline", default=None)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    src, out = Path(a.input), Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if not src.is_file():
        print(f"ERROR: input file not found: {src}")
        return 2
    with src.open(newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        miss = [c for c in REQUIRED if c not in (rd.fieldnames or [])]
        if miss:
            print(f"ERROR: missing required column(s): {', '.join(miss)}")
            return 2
        rows = list(rd)
    print(f"Input: {src}  rows read: {len(rows)}")

    baseline, note = load_baseline(a.baseline)
    if baseline is None:  # learning guide step 3: reconstruct from the supplied input
        baseline = Counter((r.get("asset") or "").strip() for r in rows if ASSET_PATTERN.match((r.get("asset") or "").strip()))
    print("Baseline:", note)

    seen, valid, rejected = set(), [], []
    for ln, r in enumerate(rows, start=2):
        why = [f"empty {c}" for c in REQUIRED if (r.get(c) or "").strip() == ""]
        if not why:
            v = {c: r[c].strip() for c in REQUIRED}
            if not EVENT_PATTERN.match(v["event_id"]):
                why.append("event_id does not match EVENT-NNNN")
            if v["asset"] not in baseline:
                why.append("asset not in baseline")
            if v["severity"] not in SEVERITIES:
                why.append("severity not in {low, medium, high}")
            if v["decision"] not in DECISIONS:
                why.append("decision not in {allow, deny, review}")
            if v["event_id"] in seen:
                why.append("duplicate event_id")
        if why:
            rejected.append({"line": ln, **{c: r.get(c, "") for c in REQUIRED}, "reason": "; ".join(why)})
        else:
            seen.add(v["event_id"])
            valid.append(v)

    findings, excluded, nofinding = [], [], 0
    for v in valid:
        rule = find(v)
        if rule is None:
            nofinding += 1
        elif rule == "EXCLUDED_FP":
            excluded.append(v["event_id"])
        else:
            title, sev, rec = RULES[rule]
            findings.append({
                "rule_id": rule, "finding_severity": sev, "asset": v["asset"], "event_id": v["event_id"],
                "service": v["service"], "event_type": v["event_type"], "event_severity": v["severity"],
                "decision": v["decision"], "title": title,
                "evidence": f"{v['event_id']}: severity={v['severity']}, event_type={v['event_type']}, decision={v['decision']}",
                "recommendation": rec})
    findings.sort(key=lambda f: (SEV_RANK[f["finding_severity"]], f["asset"], f["event_id"]))
    for i, f in enumerate(findings, start=1):
        f["finding_id"] = f"F-{i:03d}"

    by_alerts = Counter(v["asset"] for v in valid)
    by_find = defaultdict(list)
    for f in findings:
        by_find[f["asset"]].append(f)
    summary = []
    for asset in sorted(by_alerts):
        fs = by_find[asset]
        sc = Counter(f["finding_severity"] for f in fs)
        summary.append({
            "asset_id": asset, "task2_alert_count": baseline[asset], "analyzed_alerts": by_alerts[asset],
            "reconciles_with_task2": "yes" if baseline[asset] == by_alerts[asset] else "NO",
            "findings_total": len(fs), "findings_high": sc["high"], "findings_medium": sc["medium"], "findings_low": sc["low"],
            "risk_score": sum(SEV_WEIGHT[f["finding_severity"]] for f in fs),
            "finding_ids": "; ".join(f["finding_id"] for f in fs) or "none"})
    for rank, s in enumerate(sorted(summary, key=lambda s: -s["risk_score"]), start=1):
        s["priority_rank"] = rank

    FC = ["finding_id", "rule_id", "finding_severity", "asset", "event_id", "service", "event_type",
          "event_severity", "decision", "title", "evidence", "recommendation"]
    SC = ["asset_id", "task2_alert_count", "analyzed_alerts", "reconciles_with_task2", "findings_total",
          "findings_high", "findings_medium", "findings_low", "risk_score", "priority_rank", "finding_ids"]

    def write(name, cols, data):
        with (out / name).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(data)

    write("defensive_findings.csv", FC, findings)
    write("findings_by_asset.csv", SC, summary)
    write("rejected_rows.csv", ["line"] + REQUIRED + ["reason"], rejected)

    L = ["# Defensive findings report (generated)", "",
         "_Fictional practice data, local offline review. Findings are rule-based and recommendations are generic best practice._", "",
         f"- Input: `{src.name}`; rows read: {len(rows)}; valid: {len(valid)}; rejected: {len(rejected)}",
         f"- Baseline: {note}",
         f"- Findings: {len(findings)}; no-finding alerts: {nofinding}; excluded as Task 2 likely false positives: {len(excluded)}", ""]
    if not valid:
        L += ["**WARNING: no valid records; no findings.**", ""]
    else:
        L += ["## Assets by priority", "", "| Rank | Asset | Findings | High | Medium | Risk score | Matches Task 2 |", "|---|---|---|---|---|---|---|"]
        for s in sorted(summary, key=lambda s: s["priority_rank"]):
            L.append(f"| {s['priority_rank']} | {s['asset_id']} | {s['findings_total']} | {s['findings_high']} | {s['findings_medium']} | {s['risk_score']} | {s['reconciles_with_task2']} |")
        L += ["", "## Findings", "", "| ID | Severity | Asset | Event | Finding |", "|---|---|---|---|---|"]
        for f in findings:
            L.append(f"| {f['finding_id']} | {f['finding_severity']} | {f['asset']} | {f['event_id']} | {f['title']} |")
        L += ["", "## Recommendations by rule", ""]
        for rid in sorted({f["rule_id"] for f in findings}):
            L.append(f"- **{rid}** ({RULES[rid][0]}): {RULES[rid][2]}")
    (out / "defensive_findings_report.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    print(f"Valid: {len(valid)}  Rejected: {len(rejected)}  Findings: {len(findings)}  "
          f"No-finding: {nofinding}  Excluded (Task 2 FP): {len(excluded)}")
    print("Findings by rule:", dict(sorted(Counter(f['rule_id'] for f in findings).items())))
    for s in summary:
        print(f"  {s['asset_id']}: findings={s['findings_total']} score={s['risk_score']} rank={s['priority_rank']} matches Task 2: {s['reconciles_with_task2']}")
    for r in rejected:
        print(f"  REJECTED line {r['line']} ({r['event_id'] or 'no id'}): {r['reason']}")
    if not valid:
        print("WARNING: no valid records; outputs are header-only.")
    print(f"Wrote outputs to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

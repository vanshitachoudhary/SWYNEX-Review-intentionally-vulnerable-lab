#!/usr/bin/env python3
"""Run validation cases against src/review_lab.py -> validation/validation-results.csv.
pass_fail is computed from observed output. Test inputs are SYNTHETIC, created here."""
import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TI, EV = ROOT / "validation/test-inputs", ROOT / "validation/evidence"
BASE = "input/log_analysis_task2.csv"
HDR = "event_id,asset,service,severity,event_type,decision\n"
TI.mkdir(parents=True, exist_ok=True)
EV.mkdir(parents=True, exist_ok=True)


def run(tid, rel_input, baseline=BASE):
    out = f"validation/test-output/{tid}"
    cmd = [sys.executable, "src/review_lab.py", "--input", rel_input, "--out-dir", out]
    if baseline:
        cmd += ["--baseline", baseline]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    (EV / f"{tid}.log").write_text(f"$ review_lab.py {' '.join(cmd[2:])}\nexit code: {p.returncode}\n--- stdout ---\n{p.stdout}--- stderr ---\n{p.stderr}")
    def rd(n):
        f = ROOT / out / n
        return list(csv.DictReader(f.open())) if f.exists() else []
    return p, rd("defensive_findings.csv"), rd("findings_by_asset.csv"), rd("rejected_rows.csv"), f"validation/evidence/{tid}.log"


def synth(name, body):
    f = TI / name
    f.write_text(HDR + body)
    return f.relative_to(ROOT).as_posix()


res = []

# T01 normal. Expected numbers from an INDEPENDENT awk count (validation/evidence/T01_independent_count.txt)
p, fi, by, rej, ev = run("T01", "input/practice-data.csv")
rules = {}
for f in fi:
    rules.setdefault(f["rule_id"], []).append(f["event_id"])
per_asset = {r["asset_id"]: (int(r["findings_total"]), int(r["risk_score"]), r["reconciles_with_task2"]) for r in by}
want_rules = {"D1": ["EVENT-0001", "EVENT-0024"], "D2": ["EVENT-0022"], "D3": ["EVENT-0007"], "D4": ["EVENT-0004"],
              "D5": ["EVENT-0008", "EVENT-0012", "EVENT-0013", "EVENT-0014", "EVENT-0017", "EVENT-0020"]}
want_assets = {"LAB-01": (3, 6, "yes"), "LAB-02": (5, 12, "yes"), "LAB-03": (3, 6, "yes")}
ok = (p.returncode == 0 and len(fi) == 11 and {k: sorted(v) for k, v in rules.items()} == want_rules
      and per_asset == want_assets and not rej)
res.append(("T01", "Normal input (supplied practice-data.csv, Task 2 baseline)",
            "exit 0; 11 findings (D1=2, D2=1, D3=1, D4=1, D5=6); per asset LAB-01=3, LAB-02=5, LAB-03=3; all reconcile with Task 2; 0 rejected",
            f"exit {p.returncode}; {len(fi)} findings ({', '.join(f'{k}={len(v)}' for k, v in sorted(rules.items()))}); per asset "
            + ", ".join(f"{k}={v[0]}" for k, v in sorted(per_asset.items())) + f"; reconcile={sorted({v[2] for v in per_asset.values()})}; {len(rej)} rejected", ok, ev))

# T02 empty
p, fi, by, rej, ev = run("T02", synth("T02_empty_header_only.csv", ""))
ok = p.returncode == 0 and not fi and not by and "WARNING" in p.stdout
res.append(("T02", "Missing or empty input (header-only file)", "exit 0, no crash; 0 findings; 0 asset rows; warning printed",
            f"exit {p.returncode}; {len(fi)} findings; {len(by)} asset rows; warning printed: {'WARNING' in p.stdout}", ok, ev))

# T02b blank value
p, fi, by, rej, ev = run("T02b", synth("T02b_blank_event_type.csv",
    "EVENT-9001,LAB-01,Repair,high,login,review\nEVENT-9002,LAB-01,Repair,high,,review\n"))
ok = [r["event_id"] for r in rej] == ["EVENT-9002"] and "empty event_type" in rej[0]["reason"] and [f["event_id"] for f in fi] == ["EVENT-9001"]
res.append(("T02b", "Missing value inside a row (blank event_type)", "blank not filled in; EVENT-9002 rejected ('empty event_type'); EVENT-9001 still reviewed (D5)",
            f"rejected={[(r['event_id'], r['reason']) for r in rej]}; findings={[(f['event_id'], f['rule_id']) for f in fi]}", ok, ev))

# T03 constraint violation
p, fi, by, rej, ev = run("T03", synth("T03_invalid_decision.csv",
    "EVENT-9101,LAB-01,Repair,high,login,review\nEVENT-9102,LAB-01,Repair,high,login,maybe\n"))
ok = [r["event_id"] for r in rej] == ["EVENT-9102"] and "decision" in rej[0]["reason"] and [f["event_id"] for f in fi] == ["EVENT-9101"]
res.append(("T03", "Constraint violation (decision 'maybe' not in allow/deny/review)", "EVENT-9102 rejected with decision reason; no finding raised from it",
            f"rejected={[(r['event_id'], r['reason']) for r in rej]}; findings={[f['event_id'] for f in fi]}", ok, ev))

# T04 unknown asset
p, fi, by, rej, ev = run("T04", synth("T04_unknown_asset.csv",
    "EVENT-9201,LAB-01,Repair,high,login,review\nEVENT-9202,LAB-09,Repair,high,login,allow\n"))
ok = [r["event_id"] for r in rej] == ["EVENT-9202"] and "baseline" in rej[0]["reason"] and [r["asset_id"] for r in by] == ["LAB-01"]
res.append(("T04", "Constraint violation (asset LAB-09 not in Task 2 baseline)", "EVENT-9202 rejected ('asset not in baseline'); only LAB-01 reviewed",
            f"rejected={[(r['event_id'], r['reason']) for r in rej]}; assets={[r['asset_id'] for r in by]}", ok, ev))

# T05 Task 2 false positives are excluded, contradictions are not
p, fi, by, rej, ev = run("T05", synth("T05_fp_excluded_contradiction_kept.csv",
    "EVENT-9301,LAB-02,Repair,low,login,allow\nEVENT-9302,LAB-02,Repair,low,access_denied,allow\n"))
got = [(f["event_id"], f["rule_id"]) for f in fi]
ok = got == [("EVENT-9302", "D1")] and "Excluded (Task 2 FP): 1" in p.stdout
res.append(("T05", "Task 2 false positive excluded; contradiction kept",
            "EVENT-9301 (low+login+allow) -> no finding (excluded as Task 2 likely FP); EVENT-9302 (low+access_denied+allow) -> D1",
            f"findings={got}; excluded count line present: {'Excluded (Task 2 FP): 1' in p.stdout}", ok, ev))

# T06 rule precedence: one event, one finding
p, fi, by, rej, ev = run("T06", synth("T06_precedence.csv", "EVENT-9401,LAB-03,Repair,high,configuration_change,allow\n"))
got = [(f["event_id"], f["rule_id"], f["finding_severity"]) for f in fi]
ok = got == [("EVENT-9401", "D2", "high")]
res.append(("T06", "Rule precedence (high + configuration_change + allow matches D2 and D4)", "exactly one finding: D2, severity high (no duplicate D4)", f"findings={got}", ok, ev))

# T07 duplicate event_id
p, fi, by, rej, ev = run("T07", synth("T07_duplicate_event_id.csv",
    "EVENT-9501,LAB-03,Repair,high,login,review\nEVENT-9501,LAB-03,Repair,high,login,review\n"))
ok = len(rej) == 1 and "duplicate" in rej[0]["reason"] and len(fi) == 1
res.append(("T07", "Duplicate event_id", "second EVENT-9501 rejected as duplicate; 1 finding (no double counting)",
            f"rejected={[r['reason'] for r in rej]}; findings={len(fi)}", ok, ev))

# T08 missing column
mc = TI / "T08_missing_column.csv"
mc.write_text("event_id,asset,service,severity,event_type\nEVENT-9601,LAB-01,Repair,high,login\n")
p, fi, by, rej, ev = run("T08", mc.relative_to(ROOT).as_posix())
ok = p.returncode == 2 and "decision" in p.stdout and not fi
res.append(("T08", "Required column missing (decision)", "exit 2 with 'missing required column(s): decision'; no findings",
            f"exit {p.returncode}; message: {p.stdout.strip()}", ok, ev))

# T09 baseline unavailable
p, fi, by, rej, ev = run("T09", "input/practice-data.csv", baseline="input/does_not_exist.csv")
ok = p.returncode == 0 and "reconstructed" in p.stdout and len(fi) == 11 and len(by) == 3
res.append(("T09", "Task 2 baseline unavailable (reconstruct from supplied input)", "exit 0; message says baseline reconstructed; still 11 findings across 3 assets",
            f"exit {p.returncode}; reconstructed note printed: {'reconstructed' in p.stdout}; {len(fi)} findings; {len(by)} assets", ok, ev))

with (ROOT / "validation/validation-results.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["test_id", "test_case", "expected", "observed", "pass_fail", "evidence"])
    for t in res:
        w.writerow([t[0], t[1], t[2], t[3], "PASS" if t[4] else "FAIL", t[5]])
for t in res:
    print("PASS" if t[4] else "FAIL", t[0], t[1])
sys.exit(0 if all(t[4] for t in res) else 1)

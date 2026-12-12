# SWYNEX Task 3: Review Intentionally Vulnerable Lab

**Project:** Authorized practice lab audit (simulated) | **Program:** SWYNEX Cyber Security Internship
**Author:** Vanshita Choudhary

> All data is **fictional/synthetic**, supplied by SWYNEX. This is a **local, offline, read-only review of a supplied CSV**: no network access, no scanning, no exploitation, no real systems, accounts or credentials.

## What this does
Reviews the supplied configuration/event observations (24 records) and produces **defensive findings**: what looks like a control weakness, how serious it is, and what to fix. It builds on Task 2 by using the Task 2 per-asset results as its baseline and by leaving out the alerts Task 2 judged to be likely false positives.

## Finding rules
Applied in order, first match wins. Everything else raises no finding.

| Rule | Condition | Finding | Severity |
|---|---|---|---|
| D1 | `event_type = access_denied` AND `decision = allow` | Access denied event was allowed (control inconsistency) | medium |
| (excluded) | `severity = low` AND `decision = allow` | Not reported: Task 2 likely false positive | none |
| D2 | `severity = high` AND `decision = allow` AND `event_type = configuration_change` | High-severity configuration change was allowed | high |
| D4 | `severity = high` AND `decision = allow` (other event types) | High-severity activity was allowed | high |
| D3 | `severity = medium` AND `decision = allow` AND `event_type = configuration_change` | Medium-severity change allowed without review | medium |
| D5 | `severity = high` AND `decision = review` | High-severity alert left unresolved | medium |

Each finding includes a generic, defensive recommendation (change control, deny-by-default, review SLA, and so on).

## Workflow (original to output)
```
input/log_analysis_task2.csv   (Task 2 output = baseline of alerts per asset)
input/practice-data.csv        (original records, unmodified)
        |
        v   src/review_lab.py   (validate rows -> apply rules D1-D5 -> group by asset -> reconcile with Task 2)
        |
        +--> output/defensive_findings.csv         <- main deliverable (findings + recommendations)
        +--> output/findings_by_asset.csv          (findings per asset, risk score, priority rank)
        +--> output/defensive_findings_report.md   (readable report, generated from the data)
        +--> output/rejected_rows.csv              (rows that failed a check, with reason)
```

## Result (supplied data)
**11 findings** from 24 records (11 records raised no finding, 2 were excluded as Task 2 false positives).

| Priority | Asset | Findings | High | Medium | Risk score |
|---|---|---|---|---|---|
| 1 | LAB-02 | 5 | 2 | 3 | 12 |
| 2 | LAB-01 | 3 | 0 | 3 | 6 |
| 3 | LAB-03 | 3 | 0 | 3 | 6 |

The two **high** findings are both on LAB-02: EVENT-0004 (high-severity login allowed) and EVENT-0022 (high-severity configuration change allowed). Six findings are high-severity alerts still in "review" (D5). LAB-01 and LAB-03 tie on score; the tie is broken by asset ID. Full detail is in `output/defensive_findings_report.md`.

## How to reproduce
Python 3.8+, no extra packages.
```bash
python3 src/review_lab.py --input input/practice-data.csv --baseline input/log_analysis_task2.csv --out-dir output
python3 src/run_validation.py     # runs all validation cases, rewrites validation/validation-results.csv
```
(On Windows use `python` or `py` instead of `python3`.)

## Assumptions and decisions
1. Each row is one observation. "Allowed" and "review" are the recorded decisions; no timestamps exist, so nothing is inferred about order.
2. Finding severity comes from the rule table above, not from a standard such as CVSS. The risk score (high=3, medium=2, low=1, summed per asset) is only a prioritisation aid.
3. Assets must exist in the Task 2 baseline; unknown assets are rejected. If the baseline is missing, it is reconstructed from the input and a message says so (learning guide step 3).
4. `severity` must be low/medium/high and `decision` allow/deny/review (documented assumption; the dictionary only says "fictional practice value").
5. Empty values are never filled in; those rows are rejected. Duplicate `event_id`s are rejected.
6. Low-severity allowed events are excluded because Task 2 treated them as likely false positives, but an access_denied event that was allowed is always reported (D1 runs first).
7. Recommendations are generic best practice for a fictional lab, not tailored to a real environment.

## Validation
Ten cases in `validation/validation-results.csv` (expected / observed / pass_fail / evidence), all PASS. `pass_fail` is computed by `src/run_validation.py` from observed output. Evidence logs are in `validation/evidence/`; synthetic test inputs (labelled as such) are in `validation/test-inputs/`.

| ID | Case | Result |
|---|---|---|
| T01 | Normal input (supplied data + Task 2 baseline) | PASS |
| T02 | Empty input (header only) | PASS |
| T02b | Blank value in a row | PASS |
| T03 | Constraint violation: decision "maybe" | PASS |
| T04 | Constraint violation: asset not in baseline | PASS |
| T05 | Task 2 false positive excluded, contradiction kept | PASS |
| T06 | Rule precedence (one event, one finding) | PASS |
| T07 | Duplicate event_id | PASS |
| T08 | Required column missing | PASS |
| T09 | Task 2 baseline unavailable | PASS |

T01's expected counts come from an **independent awk count** (`validation/evidence/T01_independent_count.txt`), not from the script being tested.

## Limitations
- The input is an event log with severity/decision labels, not real configuration settings (no ports, versions, or settings), so findings are about how events were handled, not about specific software vulnerabilities.
- Rules are simple and rule-based; they can miss issues and cannot prove an event was actually malicious or harmless.
- No timestamps, so no trend or sequence analysis.
- The `LAB-NN` and severity/decision value sets are specific to this practice dataset.
- Validation covers the cases listed, not every possible malformed input.

## Files
`input/` original data, dictionary, Task 2 baseline | `src/` code | `output/` findings | `validation/` results, evidence, synthetic test inputs

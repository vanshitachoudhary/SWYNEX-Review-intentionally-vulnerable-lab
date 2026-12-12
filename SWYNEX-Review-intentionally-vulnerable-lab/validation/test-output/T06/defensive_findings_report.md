# Defensive findings report (generated)

_Fictional practice data, local offline review. Findings are rule-based and recommendations are generic best practice._

- Input: `T06_precedence.csv`; rows read: 1; valid: 1; rejected: 0
- Baseline: baseline loaded from input/log_analysis_task2.csv (3 assets)
- Findings: 1; no-finding alerts: 0; excluded as Task 2 likely false positives: 0

## Assets by priority

| Rank | Asset | Findings | High | Medium | Risk score | Matches Task 2 |
|---|---|---|---|---|---|---|
| 1 | LAB-03 | 1 | 1 | 0 | 3 | NO |

## Findings

| ID | Severity | Asset | Event | Finding |
|---|---|---|---|---|
| F-001 | high | LAB-03 | EVENT-9401 | High-severity configuration change was allowed |

## Recommendations by rule

- **D2** (High-severity configuration change was allowed): Require approval and change control for high-severity configuration changes; apply deny-by-default and alert on unapproved changes.

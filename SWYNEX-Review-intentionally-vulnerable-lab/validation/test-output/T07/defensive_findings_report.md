# Defensive findings report (generated)

_Fictional practice data, local offline review. Findings are rule-based and recommendations are generic best practice._

- Input: `T07_duplicate_event_id.csv`; rows read: 2; valid: 1; rejected: 1
- Baseline: baseline loaded from input/log_analysis_task2.csv (3 assets)
- Findings: 1; no-finding alerts: 0; excluded as Task 2 likely false positives: 0

## Assets by priority

| Rank | Asset | Findings | High | Medium | Risk score | Matches Task 2 |
|---|---|---|---|---|---|---|
| 1 | LAB-03 | 1 | 0 | 1 | 2 | NO |

## Findings

| ID | Severity | Asset | Event | Finding |
|---|---|---|---|---|
| F-001 | medium | LAB-03 | EVENT-9501 | High-severity alert left in review (unresolved) |

## Recommendations by rule

- **D5** (High-severity alert left in review (unresolved)): Set a triage deadline (SLA) for high-severity alerts and clear the review backlog so decisions are not left open.

# Defensive findings report (generated)

_Fictional practice data, local offline review. Findings are rule-based and recommendations are generic best practice._

- Input: `practice-data.csv`; rows read: 24; valid: 24; rejected: 0
- Baseline: baseline loaded from input/log_analysis_task2.csv (3 assets)
- Findings: 11; no-finding alerts: 11; excluded as Task 2 likely false positives: 2

## Assets by priority

| Rank | Asset | Findings | High | Medium | Risk score | Matches Task 2 |
|---|---|---|---|---|---|---|
| 1 | LAB-02 | 5 | 2 | 3 | 12 | yes |
| 2 | LAB-01 | 3 | 0 | 3 | 6 | yes |
| 3 | LAB-03 | 3 | 0 | 3 | 6 | yes |

## Findings

| ID | Severity | Asset | Event | Finding |
|---|---|---|---|---|
| F-001 | high | LAB-02 | EVENT-0004 | High-severity activity was allowed |
| F-002 | high | LAB-02 | EVENT-0022 | High-severity configuration change was allowed |
| F-003 | medium | LAB-01 | EVENT-0014 | High-severity alert left in review (unresolved) |
| F-004 | medium | LAB-01 | EVENT-0017 | High-severity alert left in review (unresolved) |
| F-005 | medium | LAB-01 | EVENT-0024 | Access denied event was allowed (control inconsistency) |
| F-006 | medium | LAB-02 | EVENT-0001 | Access denied event was allowed (control inconsistency) |
| F-007 | medium | LAB-02 | EVENT-0013 | High-severity alert left in review (unresolved) |
| F-008 | medium | LAB-02 | EVENT-0020 | High-severity alert left in review (unresolved) |
| F-009 | medium | LAB-03 | EVENT-0007 | Medium-severity configuration change allowed without review |
| F-010 | medium | LAB-03 | EVENT-0008 | High-severity alert left in review (unresolved) |
| F-011 | medium | LAB-03 | EVENT-0012 | High-severity alert left in review (unresolved) |

## Recommendations by rule

- **D1** (Access denied event was allowed (control inconsistency)): Review the access-control logic and logging for this asset so an access_denied event is always enforced as a block; confirm whether the decision was recorded or applied incorrectly.
- **D2** (High-severity configuration change was allowed): Require approval and change control for high-severity configuration changes; apply deny-by-default and alert on unapproved changes.
- **D3** (Medium-severity configuration change allowed without review): Require a ticket or review step for configuration changes, even at medium severity; keep a change log.
- **D4** (High-severity activity was allowed): Add a step-up control for high-severity activity (for example review, MFA or lockout) instead of allowing it outright.
- **D5** (High-severity alert left in review (unresolved)): Set a triage deadline (SLA) for high-severity alerts and clear the review backlog so decisions are not left open.

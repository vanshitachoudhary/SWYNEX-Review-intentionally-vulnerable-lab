# Defensive findings report (generated)

_Fictional practice data, local offline review. Findings are rule-based and recommendations are generic best practice._

- Input: `T05_fp_excluded_contradiction_kept.csv`; rows read: 2; valid: 2; rejected: 0
- Baseline: baseline loaded from input/log_analysis_task2.csv (3 assets)
- Findings: 1; no-finding alerts: 0; excluded as Task 2 likely false positives: 1

## Assets by priority

| Rank | Asset | Findings | High | Medium | Risk score | Matches Task 2 |
|---|---|---|---|---|---|---|
| 1 | LAB-02 | 1 | 0 | 1 | 2 | NO |

## Findings

| ID | Severity | Asset | Event | Finding |
|---|---|---|---|---|
| F-001 | medium | LAB-02 | EVENT-9302 | Access denied event was allowed (control inconsistency) |

## Recommendations by rule

- **D1** (Access denied event was allowed (control inconsistency)): Review the access-control logic and logging for this asset so an access_denied event is always enforced as a block; confirm whether the decision was recorded or applied incorrectly.

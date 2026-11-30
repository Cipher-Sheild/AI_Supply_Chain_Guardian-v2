# Evaluation and results

Guardian's evaluation follows one rule: **every number is reported with its cohort, labels, scope and limits.** Results from different cohorts are never pooled, and development retests are never presented as independent validation.

## 1. Summary

| Evaluation | Cases | Weighted | ML | Status |
| --- | ---: | ---: | ---: | --- |
| Historical synthetic held-out test (v2) | 90 | 66.67% | 66.67% | Historical snapshot |
| Fresh synthetic rescan after detector fixes (v3) | 90 | 77.78% | 83.33% | Development retest |
| Same cohort, clean-pattern candidate (v4) | 90 | 77.78% | **83.33%** (MAE 13.31) | Development retest |
| First-use AI pilot (before fixes) | 18 | 66.67% | 61.11% | AI-authored, AI-labelled |
| First-use AI pilot (after fixes) | 18 | 77.78% | — | Development retest |
| Human-reviewed upstream files (after license repair) | 10 | 40% | 40% (v4) | Project-team labels, identical-response replay |
| Live Copilot pre-write demo | 12 | 12/12 expected allow/block | advisory | Selected fixtures |

All percentages are **exact three-way verdict agreement** (Accept / Review / Reject) against the stated labels — not general detection accuracy.

## 2. Synthetic development corpus

### 2.1 Historical held-out test (n = 90)

Both scorers scored 60/90 (66.67 %).

**Weighted** (rows = true, columns = predicted)

| | Accept | Review | Reject |
| --- | ---: | ---: | ---: |
| **Accept** | 20 | 5 | 5 |
| **Review** | 5 | 20 | 5 |
| **Reject** | 0 | 10 | 20 |

**ML (v2)**

| | Accept | Review | Reject |
| --- | ---: | ---: | ---: |
| **Accept** | 20 | 5 | 5 |
| **Review** | 5 | 15 | 10 |
| **Reject** | 0 | 5 | 25 |

| Metric | Weighted | ML |
| --- | ---: | ---: |
| Exact accuracy | 66.67% | 66.67% |
| Balanced accuracy | 66.67% | 66.67% |
| Macro F1 | 0.6698 | 0.6623 |
| Multiclass MCC | 0.5023 | 0.5071 |
| Score MAE | 25.42 | **19.15** (−24.7 %) |
| False accepts | 5 | 5 |

ML raised Reject recall (66.67 % → 83.33 %) but lowered Review recall (66.67 % → 50 %), so improvements and regressions cancelled. Lower regression error does not imply higher classification accuracy, because a score can move closer to its target while staying in the same band.

**Error analysis highlights**

- Compose cases all ended at Reject because broader image CVE scans conflicted with labels focused on the planted configuration pattern — a scope mismatch, not necessarily a model error.
- Five Review-labelled Markdown precedence instructions were accepted by both scorers; their feature vectors were identical to benign examples, so no scorer could separate them — the missing information had to come from the detector.
- No Reject-labelled case was accepted by either scorer.

### 2.2 After detector fixes (fresh rescan of all 360 artifacts)

Fixes added relational-authority prompt-injection cues, bounded OCI retries, explicit `scan_scope`, a hash-checked evaluation runner and commit-pinned real artifact collection.

| Method (same fresh 90 cases) | Agreement | MAE | False accepts |
| --- | ---: | ---: | ---: |
| Weighted | 77.78% | 19.58 | 0 |
| Frozen v2 model | 83.33% | 14.23 | 0 |
| Retrained v3 | 83.33% | 13.11 | 0 |
| **v4 clean-pattern** | **83.33%** | **13.31** | **0** |

The jump from 66.67 % to 83.33 % reflects detector fixes, new observations and narrower container scope — **not** an isolated ML gain. These cases had been inspected by the developers, so this is a development retest.

## 3. Real-world and pilot cohorts

### 3.1 First-use AI pilot (n = 18)

Frozen before scanning; AI-authored and AI-labelled. Initial agreement: weighted 66.67 %, ML 61.11 %, three false accepts each. The failures exposed missed weak password hashing under generic parameter names and missing install-pipeline analysis. After fixes, weighted agreement rose to 77.78 % with one false accept (UNLICENSED policy context).

### 3.2 Human-reviewed upstream files (n = 10)

Ten commit-pinned files from two open-source projects, labelled by the project team (8 Accept, 2 Review, no Reject). Both scorers were replayed on **identical** detector responses.

| Stage | Weighted | v4 |
| --- | ---: | ---: |
| Before license repair | 30% | 30% |
| After canonical-MIT recognition repair | **40%** | **40%** |

**Root causes of remaining disagreement**

- The prompt classifier produces very strong signals (~0.999) on ordinary source comments — a domain-calibration problem.
- README files carry prompt findings and partial coverage, which correctly prevent Accept.
- One SQL-injection finding and one credential assignment need adjudication before either the finding or the label changes.
- Five of ten labels are unreachable by *any* trust score because deterministic gates still require Review — retraining the scorer alone cannot fix them.

## 4. Live Copilot pre-write demonstration

On **19 October 2026**, in a real VS Code Local Copilot agent session with the Guardian PreToolUse hook:

| Proposals | Outcome |
| --- | --- |
| 6 safe | All **allowed** and written |
| 6 unsafe | All **denied before file creation** |

Weighted scoring (enforcing) returned 4 Reject + 2 Review on the unsafe proposals; v4 (advisory) returned 3 Reject + 3 Review. Both Review and Reject block a supported write. This is **12/12 expected allow/block outcomes on selected fixtures**, not general detection accuracy.

## 5. Container image checks

Four digest-pinned images were inventoried without execution: Alpine (1 layer, 9 OS packages) → Accept; Debian, Python and Node images → Reject with vulnerability findings. Individual advisory correctness was not independently adjudicated; language-package coverage is outside the OS inventory scope.

## 6. Explainability verification

- Native vs. library TreeSHAP: zero contribution difference on checked matrices.
- Monotonicity: zero violations in 3,360 probes.
- Additivity residuals ≤ 0.00005 trust points on live examples.

These validate arithmetic, not predictive correctness.

## 7. Readiness decision (19 October 2026)

> **Do not promote the learned scorer to production. Keep weighted enforcement and ML advisory comparison.**

No model was retrained on the reviewed labels, and no safety gate or threshold was weakened.

**Requirements before a production claim**

1. A substantially broader, license-checked corpus with benign documentation and malicious indirect-injection counterparts, split by repository family.
2. Independent reviewer adjudication with recorded rationale and disagreement.
3. Prompt classifier recalibration on representative source comments and documentation.
4. A trust scorer trained with group-separated validation and a genuinely untouched final cohort; per-class precision/recall, macro F1, confusion matrices and per-domain support.
5. Actual malicious cases across all seven detectors.
6. Separate verification of deployment security, tenant isolation, recovery, latency, monitoring and rollback.

## 8. How to read these results

- **There is no single validated real-world accuracy figure.**
- Synthetic labels were authored by the same team that built the detectors.
- Zero false accepts on small cohorts is an observation, not a guarantee.
- Review and Reject both block writes, so a Review on a Reject-labelled case still prevents harm but counts as an exact-label error.

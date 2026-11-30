# Machine learning and explainability

Guardian's default scorer is deterministic and weighted. An **optional learned scorer** — a monotonic-constrained XGBoost regressor with exact TreeSHAP explanations — was added behind a clean seam so its value could be *measured* rather than assumed. It remains an **advisory candidate**; it has not been promoted to default.

## 1. Design goals

1. **Never weaken safety.** Hard overrides bypass the model; coverage, status and severity gates stay outside it.
2. **Fail visibly.** A missing, corrupt or incompatible model falls back to weighted scoring *and* floors the decision at Review.
3. **No raw content.** The model sees structured detector observations only — never source code, package names or snippets.
4. **Monotonic.** More observed risk must never raise trust.
5. **Explain exactly.** Use exact TreeSHAP, check additivity, and keep the model's explanation separate from the policy's decision.
6. **Reproducible.** Fixed seed and parameters, schema/version/checksum validation, native JSON model format (no pickle).

## 2. Where the model sits

```mermaid
flowchart TD
    A[Proposed artifact] --> B[Route relevant detectors]
    B --> C[Normalised findings and coverage]
    C --> D{Hard override?}
    D -->|Yes| E[Reject, score 0 — model bypassed]
    D -->|No| F{TRUST_SCORER}
    F -->|weighted| G[Severity-weighted score]
    F -->|ml| H[98-feature vector]
    H --> I[XGBoost prediction + TreeSHAP]
    I -->|failure| G2[weighted_fallback + Review floor]
    G --> J[Score bands + authoritative policy gates]
    I --> J
    G2 --> J
    E --> K[Persisted report and audit PDF]
    J --> K
```

| Component | Role |
| --- | --- |
| `Scorer` protocol | `score(state, total_risk) → float` |
| `WeightedSumScorer` | Original deterministic formula |
| `ConfiguredScorer` | Reads `TRUST_SCORER`, loads and caches the model, records scoring metadata, falls back on error |
| `Predictor` | Builds the fixed vector, runs XGBoost, computes TreeSHAP, validates outputs |
| `fuse()` | Uses the chosen score but keeps every gate and override |

## 3. Feature vector — `guardian-risk-v2`

The model receives **7 detector groups × 14 measurements = 98 features**.

| Per-detector measurement | Meaning |
| --- | --- |
| `critical`, `high`, `medium`, `low`, `info` | Counts of findings at each severity |
| `max_confidence` | Highest finding confidence |
| `hard_blocks` | Number of hard-block findings |
| `score_max` | Maximum finding / evidence score |
| `unavailable` | Selected observations that did not run, are pending, errored, unresolved or lacked full coverage |
| `execution_risk` | Findings in execution-related categories |
| `data_access_risk` | Findings in data-access categories |
| `credential_risk` | Findings in credential categories |
| `privilege_risk` | Findings in privilege categories |
| `policy_risk` | Findings in policy categories |

**Missingness is not cleanliness.** For a detector that was not selected, risk measurements are `NaN` and the model follows learned missing-value branches. Selected-but-incomplete observations are counted explicitly in `unavailable`.

**Leakage and privacy boundary.** Excluded from the vector: final score, recommendation, labels, targets, sample and request IDs, raw content, package names, snippets, timestamps and latency.

## 4. Dataset

### 4.1 Synthetic development corpus

A corpus builder creates controlled artifacts with labels assigned **before scanning**:

```text
6 artifact types × 4 construction families × 3 labels × 5 variants = 360 artifacts
```

Artifact types: Python code, GitHub Actions workflows, Compose files, Dockerfiles, dependency manifests and Markdown.

| Split | Artifacts | Families | Purpose |
| --- | ---: | ---: | --- |
| Training | 180 | 12 | Fit trees |
| Validation | 90 | 6 | Select candidate depth |
| Test | 90 | 6 | Report held-out outcomes (30 Accept · 30 Review · 30 Reject) |

Variants of the same family never cross splits.

| Label | Target score | Meaning |
| --- | ---: | --- |
| Accept | 100 | No intentionally planted defect within the stated scope |
| Review | 65 | Ambiguous, policy-sensitive or unresolved |
| Reject | 0 | Planted injection/execution, credential exposure, privileged configuration or fictional dependency |

Targets are engineering anchors: 65 does **not** mean "65 % safe". Every manifest entry records sample ID, type, group, split, rationale, target and SHA-256.

**Why synthetic?** Controlled, reproducible labels across all mixed artifact types, and the ability to exercise rare unsafe cases without real leaked credentials or executing malicious workloads.

**Limits.** Labels and artifacts were authored by the same team; variants are similar; distributions do not represent real repositories or attack prevalence. This is a pilot, not a production accuracy benchmark.

### 4.2 Additional cohorts

- **v4 clean-pattern anchors:** 127 training-only synthetic anchors (one per non-empty detector-selection mask) with zero risk, full coverage and target 100, added to correct a learned bias against clean routes.
- **First-use pilot:** 18 AI-authored, AI-labelled supplied-text cases, frozen before scanning.
- **Human-reviewed upstream files:** 10 commit-pinned files from two open-source projects with project-team labels (8 Accept, 2 Review). **Never used for training.**

## 5. Training procedure

1. Load the corpus manifest and collected detector responses.
2. Reject duplicate IDs, missing responses, changed hashes and provisional responses.
3. Reconstruct normalised detector state from final responses (one artifact per request).
4. Build the same fixed vectors used online.
5. Verify family groups do not overlap across splits.
6. Fit candidates on the training split only.
7. Select by **validation false accepts first**, then validation MAE, then smaller depth.
8. Save the native JSON model and provenance metadata.
9. Evaluate on the held-out split and compare with the weighted baseline through the same policy fusion.
10. Check SHAP agreement and monotonicity.

| Setting | Value |
| --- | --- |
| Model | `XGBRegressor` (continuous trust score, not a classifier) |
| Objective | `reg:squarederror` |
| Trees | 100 |
| Candidate depths | 2, 3, 4 |
| Learning rate | 0.05 |
| Seed | 56 |
| Tree method | Histogram, CPU, 1 job |
| Subsampling | 1.0 / 1.0 |
| Monotonic constraints | −1 on all 98 features |

The predictor validates feature names, order and version, constraints, target type, provenance, SHA-256 and feature count before use. The checksum detects disagreement with metadata; it is not a signature.

### Model versions

| Version | Role |
| --- | --- |
| `synthetic-pilot-v1` | Original bundled pilot (depth 3) |
| `native-detectors-synthetic-pilot-v2` | Historical research candidate (depth 4) |
| `scope-explicit-development-v3-ready` | Retrained after detector fixes |
| `clean-pattern-calibrated-development-v4` | Current advisory candidate with clean-pattern anchors |

## 6. Runtime behaviour

| Setting | Effect |
| --- | --- |
| `TRUST_SCORER=weighted` | Default deterministic formula |
| `TRUST_SCORER=ml` | Configured XGBoost candidate, if valid |
| `TRUST_MODEL_PATH` | Explicit path to `guardian.json` (with adjacent metadata) |

On success the raw prediction is checked for finiteness, clipped to [0, 100] and rounded to two decimals. On failure the method is recorded as `weighted_fallback`. On a hard override the method is `hard_override`, the score is 0 and no model explanation exists. There is **no online learning** — scanning never updates the model.

## 7. TreeSHAP explanations

```python
raw_score     = booster.predict(matrix)[0]
contributions = booster.predict(matrix, pred_contribs=True)[0]   # 98 values + baseline
```

```text
raw_model_score ≈ baseline + Σ (98 feature contributions)
                ≈ baseline + Σ (7 per-detector grouped contributions)
```

- Exact native TreeSHAP; training cross-checks against `shap.TreeExplainer`.
- Additivity discrepancy above **0.01 trust points**, or any non-finite output, is rejected.
- Contributions are grouped per detector for display. Positive values raise trust relative to the baseline; negative values lower it.
- The response includes `_baseline` and `_score_adjustment` so displayed contributions reconcile with the final clipped and rounded score.
- `agent_selected` marks detectors that did not run: their contribution reflects **missingness**, not evidence.

**Model explanation vs. final verdict.** SHAP explains the raw numerical prediction **before** clipping and policy gates. If a coverage gate turns an Accept-band score into Review, the policy explanation — not SHAP — accounts for that.

**What SHAP does not establish.** It is not a second detector, does not improve accuracy, does not certify safety and is not causal. It explains *this model's* number for *this* feature vector.

Explanations are persisted with each scan, returned through the API, rendered in the dashboard and included in audit PDFs.

## 8. Verification of the ML path

- Native vs. library SHAP contributions: zero difference on the checked test matrix.
- Monotonicity: zero violations across 3,360 probes.
- Live additivity residuals below 0.00005 trust points on checked examples.
- Regression tests prove that overrides, uncertainty gates, finite bounds and per-file/callback behaviour stay intact when ML is enabled.
- CI retrains a candidate from recorded responses and runs the ML scoring test suite on every push.

These checks validate arithmetic and integration — **not** predictive correctness.

## 9. Why the model is not promoted

See [Evaluation](EVALUATION.md) for full numbers. In short: the v4 candidate improves verdict agreement on the inspected synthetic development set (77.78 % → 83.33 %) and reduces MAE, but on ten human-reviewed real files it matches the weighted scorer at 40 %, five of the ten labels are unreachable because deterministic gates still require Review, and there is no untouched independent hold-out set. The readiness audit therefore keeps **weighted enforcement with ML as advisory comparison**.

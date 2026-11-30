# Trust Engine and policy

The Trust Engine turns several detectors' evidence into one decision a developer can act on. Its fusion step is a **pure function**: no HTTP, database, clock or randomness. Given the same state it always produces the same result, so it can be re-run safely after a callback resolves and tested with hand-built inputs.

## 1. Fusion order

| Step | Rule | Effect |
| --- | --- | --- |
| 1. **Coverage gate** | Worst coverage across files is `none` or `partial` | Floor at **Review** |
| 2. **Status gate** | Any expected detector returned `error`, or any result is `pending`, missing or unresolved | Floor at **Review**; pending marks the explanation **PROVISIONAL** |
| 3. **Hard overrides** | Any authoritative rejection rule fires | **Reject**, trust score reported as **0** |
| 4. **Score** | Weighted (default) or ML scorer | Numerical trust score 0–100 |
| 5. **Decision bands** | ≥ 80 Accept · 50–79.99 Review · < 50 Reject | Initial band from the score |
| 6. **Severity floor** | Any high or critical finding from a detector that returned a result | Floor at **Review** |

Gates from steps 1, 2 and 6 **only ever add caution**: they never move Reject to Review and never change the numerical score. The final recommendation is the most cautious of all applicable outcomes.

When an override fires, the score is reported as **0.0** — showing "92/100" next to "Reject" would mislead. Per-detector risk contributions are still reported so the user can see what else was found.

## 2. Weighted scoring formula

```text
finding_risk   = severity_weight × confidence
aggregate_risk = Σ finding_risk over relevant findings
trust_score    = round(clamp(100 − aggregate_risk, 0, 100), 2)
```

| Severity | Weight |
| --- | ---: |
| Critical | 40 |
| High | 25 |
| Medium | 10 |
| Low | 3 |
| Info | 0 |

These weights are **explicit policy choices**, not learned coefficients or calibrated probabilities.

## 3. Hard overrides

Any one of these forces **Reject** before the scorer is consulted:

- A detector explicitly requires rejection.
- Any finding marked `hard_block`.
- A CipherGuard finding with score ≥ 90.
- A critical secret, or a high-severity secret with confidence ≥ 0.85.
- A critical prompt-injection finding.
- A critical code-security finding.
- A critical workflow finding (reject floor).
- An explicit organisation license-denylist match.

## 4. Worked examples

| Scenario | Calculation | Outcome |
| --- | --- | --- |
| Clean Python file, all checks complete | risk 0 → score 100 | **Accept** |
| One medium finding, confidence 0.9 | 10 × 0.9 = 9 → score 91 | **Accept** |
| One high finding, confidence 0.85 | 25 × 0.85 = 21.25 → score 78.75 | **Review** (band; severity floor also applies) |
| One high finding, confidence 0.4 | 25 × 0.4 = 10 → score 90 | **Review** — severity floor prevents Accept |
| Two critical findings, confidence 0.7 | 2 × 40 × 0.7 = 56 → score 44 | **Reject** (band) |
| No findings, but the prompt judge timed out | score 100 | **Review** — status gate |
| `eval(input())` flagged critical | override | **Reject**, score 0 |
| Dependency that does not exist on PyPI | CipherGuard score ≥ 90 → override | **Reject**, score 0 |
| MIT-licensed project adds a GPL dependency (no-copyleft policy) | license conflict | **Review** floor |

> A score of **100 with Review** is possible and intentional: findings contributed no risk, but evidence was incomplete.

## 5. Scorer seam

```mermaid
classDiagram
    class Scorer {
        <<protocol>>
        +score(state, total_risk) float
    }
    class WeightedSumScorer {
        +score(state, total_risk) float
    }
    class ConfiguredScorer {
        -predictor
        +load_model()
        +score(state, total_risk) float
    }
    Scorer <|.. WeightedSumScorer
    Scorer <|.. ConfiguredScorer
    ConfiguredScorer ..> WeightedSumScorer : fallback
```

| `TRUST_SCORER` | Behaviour |
| --- | --- |
| `weighted` (default) | Weighted formula above |
| `ml` | Loads the configured XGBoost model (`TRUST_MODEL_PATH`), validates schema and checksum, predicts and explains |
| missing / corrupt model | Records `weighted_fallback`; fusion adds the caveat *"configured ML scorer unavailable"* and floors at **Review** |
| unsupported value | Weighted score with `weighted_fallback` metadata |

Policy never moves into the ML package: the model only supplies a number; fusion still applies every gate and override. See [ML & Explainability](ML_AND_EXPLAINABILITY.md).

## 6. Explanations

Every scan response carries:

- **Agent breakdown** — weighted risk contributed by each detector.
- **Caveats** — for example provisional status, incomplete coverage or scorer fallback.
- **Scoring metadata** — `method` (`weighted`, `ml`, `weighted_fallback`, `hard_override`), model and feature versions and, for ML, the TreeSHAP baseline and per-detector contributions plus the final policy outcome.
- **Per-file outcomes** for batch scans — decision, evidence and coverage per file.

Scoring metadata is persisted with the scan, so re-opening a historical scan shows exactly the explanation that applied at the time.

## 7. Lifecycle guarantees

- Each scan is retrievable by `request_id`, whether final or pending.
- Callback updates are atomic and idempotent, applied under a row lock.
- Overdue pending scans become final uncertainty errors that retain Review or stricter.
- Historical outcomes are never recalculated on read.
- Storage errors return HTTP 503 rather than an unpersisted verdict.

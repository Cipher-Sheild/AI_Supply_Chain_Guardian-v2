# Testing and quality

## 1. Test inventory

| Suite | Scope |
| --- | --- |
| **Per-service unit and contract tests** | Each of the eight services has its own `tests/` folder: rules, parsers, scoring, contract compliance, readiness, timeouts |
| **Trust Engine fusion tests** | Gates, overrides, bands, severity floor, per-file outcomes, callbacks, overdue finalisation |
| **ML scoring tests** | Schema/checksum validation, fallback, monotonicity, SHAP additivity, override bypass |
| **PostgreSQL integration** | Migrations, row locks, atomic callback lifecycle against a real PostgreSQL 16 |
| **Script tests** | CLI, pre-write adapter, launcher and tooling |
| **Browser tests (Playwright)** | Dashboard submission, history, evidence views, PDF export |
| **VS Code extension-host tests** | Command activation, diagnostic locations, scan-on-save, unavailable-service handling |
| **Schema audit** | Recursive field checks of every detector's HTTP output against contract v1.0 |

## 2. Latest recorded results (19 October 2026 audit)

| Check | Result |
| --- | --- |
| Isolated Python regression tests | **752 passed** (1 PostgreSQL test skipped in that run) |
| PostgreSQL integration (disposable PostgreSQL 16) | **1 passed** separately → 753 across runs |
| Playwright browser tests | **9 passed** |
| VS Code extension-host tests | Passed (exit 0) |
| Frontend and extension builds | Passed |
| Contract / runtime drift checks | Passed |
| `pip check`, Compose config validation | Passed |
| Runtime dependency advisories (116 packages) | No known advisories at audit time |
| npm advisories (both projects) | Zero |

> Test passes measure correctness of implemented behaviour, **not** detection accuracy. These counts come from separate runs, not one unified command.

## 3. Continuous integration

GitHub Actions runs on every push:

```mermaid
flowchart LR
    P[push] --> S[services matrix<br/>8 services × pytest<br/>+ engine warm-up]
    P --> I[interfaces<br/>script tests · frontend build · VS Code build]
    P --> M[ML<br/>retrain from recorded responses · ML scoring tests]
    P --> G[postgres<br/>Alembic upgrade · seed · integration test]
    S --> D[contract & runtime drift checks]
```

| Job | What it proves |
| --- | --- |
| `services` | Every service installs from its own pinned requirements and its tests pass in isolation |
| `interfaces` | CLI/adapter tests pass; dashboard and extension build |
| `ml` | A model can be trained reproducibly from recorded responses and the ML scoring path is safe |
| `postgres` | Migrations and the atomic scan lifecycle work on a real PostgreSQL service |

## 4. Verification scopes

Different kinds of evidence are kept separate:

| Scope | Example |
| --- | --- |
| Unit / contract | Rule and fusion correctness |
| Integration | PostgreSQL lifecycle, HTTP detector schema audits |
| Live model inference | Real MiniLM and judge generation on the CPU stack |
| Interface | Browser and extension-host tests |
| End-to-end | Authenticated scan → persisted retrieval → PDF; hook allow/deny without creating files |
| Deployment | Image builds, Compose validation (a fresh full Compose deployment is a separate step) |
| Accuracy | Evaluation cohorts — see [Evaluation](EVALUATION.md) |

## 5. Quality practices

- Pinned dependencies and model revisions with recorded checksums.
- One canonical contract and runtime, drift-checked in CI.
- Regression tests accompany every audit fix.
- Hash-checked evaluation runner that rejects label/scope mismatches and unready services.
- Static-analysis findings triaged individually; intentionally vulnerable fixtures are clearly separated.
- Evidence is dated and retained; newer results supersede rather than overwrite older ones.

<div align="center">

# 🛡️ AI Supply Chain Guardian

**Pre-acceptance security and trust assessment for AI-generated code, dependencies and configuration.**

Inspect what an AI coding assistant proposes — *before* it is written to disk — and receive an evidence-backed **Accept / Review / Reject** decision.

![Status](https://img.shields.io/badge/status-research%20prototype-orange)
![Detectors](https://img.shields.io/badge/detectors-7-blue)
![Services](https://img.shields.io/badge/services-8%20FastAPI-009688)
![Python](https://img.shields.io/badge/python-3.12-3776AB)
![Node](https://img.shields.io/badge/node-22.12%2B-339933)
![ML](https://img.shields.io/badge/ML-XGBoost%20%2B%20TreeSHAP-FF6F00)
![Source](https://img.shields.io/badge/source-private-lightgrey)

</div>

---

> [!NOTE]
> **This repository is documentation-only.** It describes the design, behaviour, interfaces and measured results of AI Supply Chain Guardian. The source code, models, datasets and evaluation corpora are maintained privately while the project is reviewed and enhanced. Commands shown in these documents describe how the system is operated; they require the private source tree.

![Guardian dashboard](docs/assets/dashboard.jpg)

## Table of contents

- [Why Guardian exists](#why-guardian-exists)
- [What it does](#what-it-does)
- [Key capabilities](#key-capabilities)
- [System at a glance](#system-at-a-glance)
- [How a decision is made](#how-a-decision-is-made)
- [The seven detectors](#the-seven-detectors)
- [Ways to use Guardian](#ways-to-use-guardian)
- [Machine learning and explainability](#machine-learning-and-explainability)
- [Results and evidence](#results-and-evidence)
- [Technology stack](#technology-stack)
- [Documentation map](#documentation-map)
- [Scope and honest limits](#scope-and-honest-limits)
- [Roadmap](#roadmap)
- [Team](#team)
- [License and usage](#license-and-usage)

---

## Why Guardian exists

AI coding assistants now write a large share of new code. They also introduce a new class of software-supply-chain risk:

| Risk | Example |
| --- | --- |
| **Hallucinated or look-alike packages** | An assistant suggests `reqeusts` or a package that does not exist — an opening for "slopsquatting". |
| **Insecure code patterns** | `eval(input())`, SQL built by string concatenation, unsafe deserialisation. |
| **Leaked credentials** | A realistic API key pasted into a sample config. |
| **Unsafe containers and pipelines** | Privileged Compose services, `curl \| sh` in a Dockerfile, mutable GitHub Action references. |
| **License conflicts** | A copyleft dependency proposed into a project with a no-copyleft policy. |
| **Indirect prompt injection** | Instructions hidden in README files or code comments that try to steer the next agent action. |

Traditional scanners usually run **after** code is committed, in CI. Guardian moves the check to the **moment of acceptance** — when a developer or an agent is about to accept a proposal — and explains its verdict so a human can decide quickly.

## What it does

Guardian receives a proposed artifact (a source file, manifest, Dockerfile, Compose file, CI workflow, license or Markdown document), routes it to the detectors that are relevant to that artifact type, fuses their evidence through a policy-controlled **Trust Engine**, and returns:

- a **recommendation**: `accept`, `review` or `reject`;
- a **trust score** from 0 to 100;
- **findings** with severity, confidence, location, reason and remediation;
- **coverage** — which checks ran, which did not, and why;
- **explanations** — a weighted risk breakdown and, when the learned scorer is enabled, exact TreeSHAP contributions;
- a persisted, re-openable **scan record** and a downloadable **audit PDF**.

## Key capabilities

- 🔎 **Seven specialist detectors** — code, dependencies, secrets, Docker/Compose, CI workflows, licenses and prompt injection.
- 🧭 **Capability routing** — only detectors that apply to an artifact type run; nothing is "clean" just because it was never checked.
- ⚖️ **Policy-first fusion** — hard overrides, coverage gates, uncertainty gates and severity floors are authoritative over any score.
- 🔒 **Fail-closed by design** — errors, timeouts, missing evidence and pending checks can never produce *Accept*.
- 🤖 **Pre-write enforcement** — a GitHub Copilot **PreToolUse** hook blocks supported agent file writes unless the final verdict is *Accept*.
- 🧠 **Optional learned scorer** — a monotonic-constrained **98-feature XGBoost** regressor with **exact TreeSHAP** explanations (advisory; not promoted to default).
- 🖥️ **Four interfaces** — web dashboard, CLI / pre-commit hook, REST API and VS Code extension.
- 🗃️ **Durable history** — SQL scan snapshots (PostgreSQL or SQLite), atomic callbacks, tenant-scoped history and audit PDFs.
- 📏 **Honest evidence** — every reported metric carries its cohort, scope and limitations.

## System at a glance

```mermaid
flowchart LR
    subgraph Clients
        W[Web dashboard]
        C[CLI / pre-commit]
        V[VS Code extension]
        H[Copilot PreToolUse hook]
    end

    subgraph Guardian["Trust Engine (FastAPI + LangGraph)"]
        R[Capability router]
        F[Policy fusion & scoring]
        S[(Scan store<br/>PostgreSQL / SQLite)]
        P[Audit PDF]
    end

    subgraph Detectors["Detector services (FastAPI)"]
        D1[CipherGuard<br/>dependencies]
        D2[Code Security]
        D3[Secret Detection]
        D4[Docker Security]
        D5[Workflow / CI-CD]
        D6[License Compliance]
        D7[Prompt Injection]
    end

    W & C & V & H -->|HTTPS + API key| R
    R --> D1 & D2 & D3 & D4 & D5 & D6 & D7
    D1 & D2 & D3 & D4 & D5 & D6 --> F
    D7 -.->|async callback| F
    F --> S --> P
    F -->|verdict, score,<br/>findings, coverage| W & C & V & H
    Redis[(Redis cache)] --- D1 & D4 & D6 & D7
```

Eight independently deployable services (seven detectors + Trust Engine), backed by PostgreSQL (Compose) or SQLite (native), Redis for caching, and a React dashboard served by Nginx. See **[Architecture](docs/ARCHITECTURE.md)**.

## How a decision is made

```mermaid
flowchart TD
    A[Proposed artifact] --> B[Route to relevant detectors]
    B --> C[Collect normalised findings,<br/>status and coverage]
    C --> G1{Coverage none / partial?}
    G1 -->|yes| FR[Floor at Review]
    C --> G2{Error / pending /<br/>missing result?}
    G2 -->|yes| FR
    C --> O{Hard override?}
    O -->|yes| REJ[Reject, score 0]
    O -->|no| SC[Compute trust score<br/>weighted default · optional ML]
    SC --> BAND["Bands: ≥80 Accept · 50–79.99 Review · <50 Reject"]
    BAND --> SF{High / critical finding?}
    SF -->|yes| FR2[Floor at Review]
    FR & FR2 & BAND --> OUT[Most cautious outcome wins]
    REJ --> OUT
    OUT --> PERSIST[Persist scan · explain · audit PDF]
```

The weighted score is `100 − Σ(severity_weight × confidence)` with weights **critical 40 · high 25 · medium 10 · low 3 · info 0**. Gates only ever add caution — a score can never promote an uncertain or overridden scan to *Accept*. Full details in **[Trust Engine & Policy](docs/TRUST_ENGINE.md)**.

## The seven detectors

| Detector | Inspects | Highlights |
| --- | --- | --- |
| **CipherGuard** | `package.json`, `requirements.txt`, lockfiles, `pyproject.toml`, `go.mod`, … | Package existence on PyPI/npm, typosquat / look-alike names, advisories, risky lifecycle hooks |
| **Code Security** | `.py .js .ts .jsx .tsx .mjs .cjs .php .java .go` | Native AST analysis plus a bundled 37-rule pattern set with severity and remediation mapping |
| **Secret Detection** | Every artifact | Vendor signatures, entropy and structural context; distinguishes real keys from placeholders; masks output |
| **Docker Security** | Dockerfile, Compose files, OCI images (on request) | Privilege escalation, escape patterns, unpinned bases, `curl \| sh`; hardening suggestions |
| **Workflow / CI-CD** | GitHub Actions, GitLab CI | Mutable action refs, dangerous permissions and triggers, shell-download execution |
| **License Compliance** | License files, dependency metadata | SPDX expression parsing (AND / OR / WITH), policy conflicts, organisation denylists |
| **Prompt Injection** | Code, Markdown | Heuristics → MiniLM similarity → classifier → bounded LLM judge for uncertain spans |

Routing matrix and per-detector behaviour: **[Detectors](docs/DETECTORS.md)**.

## Ways to use Guardian

| Interface | Best for | Gate behaviour |
| --- | --- | --- |
| **Web dashboard** | Paste or upload artifacts, browse history, read evidence, download audit PDFs | Advisory |
| **CLI / pre-commit** | Scanning files or directories locally and in commit hooks | Exit `0` Accept · `2` Review · `3` Reject · `4` error/incomplete |
| **REST API** | Integrations — single and batch analysis, history, PDFs | Returns structured verdict |
| **VS Code extension** | On-demand scan of the active buffer, diagnostics, optional scan-on-save | Advisory |
| **Copilot PreToolUse hook** | Blocking supported Local Copilot agent file writes | **Enforcing** — only final *Accept* allows the write |

See **[Interfaces](docs/INTERFACES.md)** and **[API Reference](docs/API_REFERENCE.md)**.

## Machine learning and explainability

The default scorer is deterministic and weighted. An **optional** learned scorer is available for comparison:

- **Model:** `XGBRegressor` predicting a continuous 0–100 trust score (not a classifier).
- **Features:** 7 detectors × 14 measurements = **98 features** (`guardian-risk-v2`), built from detector *observations* — never raw artifact content.
- **Constraints:** monotonic `−1` on all 98 features — more observed risk can never raise trust.
- **Explanations:** exact native **TreeSHAP**, additivity-checked to within 0.01 points, grouped per detector.
- **Safety:** hard overrides bypass the model; any model failure falls back to weighted scoring *and* floors the decision at Review.
- **Status:** the v4 candidate is **advisory only** and has **not** been promoted to default.

Full write-up: **[ML & Explainability](docs/ML_AND_EXPLAINABILITY.md)**.

## Results and evidence

| Evaluation | Weighted | ML (v4) | Notes |
| --- | ---: | ---: | --- |
| 90 synthetic development cases (previously inspected) | 77.78% | **83.33%** | v4 MAE 13.31, zero false accepts; development retest, not independent validation |
| 18 AI-labelled first-use cases (historical v3) | 66.67% | 61.11% | Before targeted fixes |
| 10 upstream open-source files, identical-response replay | 40% | 40% | Project-team labels; 8 Accept / 2 Review, no Reject cases |
| **Live Copilot pre-write demo (19 Oct 2026)** | — | — | **12 / 12** expected allow/block outcomes: 6 safe allowed, 6 unsafe denied before file creation |

- **753 Python regression cases** passed across separately recorded suites (752 isolated + 1 PostgreSQL integration), plus **9 Playwright browser tests** and VS Code extension-host tests.
- Agreement percentages are **verdict agreement** on the stated cohorts — they are not general detection accuracy, and there is **no single validated real-world accuracy figure**.

Methodology and caveats: **[Evaluation & Results](docs/EVALUATION.md)** and **[Testing & Quality](docs/TESTING.md)**.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Services | Python 3.12, FastAPI, Uvicorn, Pydantic, LangGraph, httpx |
| Persistence | PostgreSQL 16 + Alembic migrations, SQLite (local), Redis 7, bounded SQLite journals |
| Detection | Python AST, Semgrep-format rules, Hadolint, Trivy, SPDX tooling, MiniLM (sentence-transformers), local/hosted LLM judge |
| Machine learning | XGBoost, SHAP / TreeSHAP, scikit-learn, NumPy, PyTorch (CPU) |
| Frontend | React, TypeScript, Vite, Nginx, Playwright |
| Editor | VS Code extension (TypeScript), Copilot PreToolUse hooks |
| Reporting | ReportLab audit PDFs |
| Delivery | Docker, Docker Compose, GitHub Actions CI, pre-commit hooks |

## Documentation map

| Document | Contents |
| --- | --- |
| [📘 Documentation index](docs/README.md) | Start here — reading paths for different audiences |
| [🏛️ Architecture](docs/ARCHITECTURE.md) | Services, data flow, async lifecycle, storage model |
| [🔎 Detectors](docs/DETECTORS.md) | Each detector's scope, techniques and limits; routing matrix |
| [⚖️ Trust Engine & Policy](docs/TRUST_ENGINE.md) | Fusion order, scoring formula, overrides, gates, worked examples |
| [🧠 ML & Explainability](docs/ML_AND_EXPLAINABILITY.md) | Features, dataset, training, TreeSHAP, safety design |
| [🔌 API Reference](docs/API_REFERENCE.md) | Endpoints, request/response shapes, detector contract v1.0 |
| [🖥️ Interfaces](docs/INTERFACES.md) | Dashboard, CLI, VS Code, Copilot pre-write hook |
| [🔐 Security Model](docs/SECURITY_MODEL.md) | Threat model, authentication, data handling, audit findings |
| [🚀 Deployment & Operations](docs/DEPLOYMENT.md) | Compose and native topologies, configuration reference |
| [📊 Evaluation & Results](docs/EVALUATION.md) | Cohorts, metrics, readiness audit, limitations |
| [🧪 Testing & Quality](docs/TESTING.md) | Test suites, CI pipeline, verification scopes |
| [🗺️ Roadmap](docs/ROADMAP.md) | Planned enhancements and production prerequisites |
| [❓ FAQ & Glossary](docs/FAQ.md) | Common questions and terminology |
| [📄 Reports](docs/reports/README.md) | Black Book, results report, demo script, setup guide (PDF/DOCX) |

## Scope and honest limits

Guardian is a **research prototype**. It is deliberately conservative and explicit about what it does not know:

- A clean result means *no supported finding within the reported scope* — not proof that an application is secure.
- Detection is bounded by supported languages, file types, rule sets and external data sources.
- The Copilot hook enforces only **supported Local Copilot agent file tools**; inline completions, manual edits, arbitrary tools and other assistants are outside the enforcement boundary.
- Configuration-only container scans do not inspect image contents; suggested fixes are not build-verified.
- Public TLS, multi-tenant account management, backup/restore and load validation are deployment responsibilities not yet completed.

See **[Security Model](docs/SECURITY_MODEL.md)** and **[Roadmap](docs/ROADMAP.md)**.

## Roadmap

- Broader language and ecosystem coverage (deeper Go, Rust/Cargo, full lockfile graphs).
- Larger, independently reviewed real-world evaluation datasets with untouched hold-out sets.
- Prompt-classifier recalibration for source-code comments and documentation.
- Production hardening: ingress TLS, tenant isolation, backup/restore, monitoring, load and recovery testing.
- Wider pre-write enforcement across assistants and tools.

Details in **[Roadmap](docs/ROADMAP.md)**.

## Team

Developed as a B.Tech final-year project.

| Member | Role |
| --- | --- |
| **Abdulelah Alolofi** | Project lead |
| **Ahmed Mohammed** | Team member |
| **Ali Altam** | Team member |

Detailed contributions are recorded in the project Black Book ([docs/reports](docs/reports/README.md)).

## License and usage

© 2026 The AI Supply Chain Guardian team. All rights reserved.

*Documentation last updated: December 2026.*

This repository publishes documentation only. No license is granted to reproduce the system or its source code. Third-party tools, models and libraries referenced here remain under their own licenses. For academic review or collaboration enquiries, please open an issue.

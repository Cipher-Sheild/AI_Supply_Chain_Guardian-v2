# Architecture

AI Supply Chain Guardian is a set of **eight independently deployable FastAPI services** — seven specialist detectors and one orchestrating **Trust Engine** — plus a web dashboard, a CLI, a VS Code extension and a Copilot pre-write adapter.

## 1. Design principles

1. **Inspect before acceptance.** The best moment to stop a risky artifact is before it is written or committed.
2. **Specialists, not a generalist.** Each detector owns one domain and can be built, tested and deployed alone.
3. **Policy over score.** A number never overrides a safety rule. Overrides, coverage and uncertainty gates are authoritative.
4. **Missing evidence is not clean evidence.** A check that did not run, timed out or is still pending can never contribute to *Accept*.
5. **One shared contract.** All detectors speak a single versioned result schema (contract v1.0).
6. **Reproducible history.** Every scan is persisted as a snapshot; re-opening a scan shows the outcome as recorded, never a recalculation with a newer model.
7. **Honest reporting.** Coverage, caveats and provisional states are shown to the user, not hidden.

## 2. Component overview

```mermaid
flowchart TB
    subgraph Clients
        WEB[Web dashboard<br/>React + Vite / Nginx]
        CLI[CLI & pre-commit hook]
        VSC[VS Code extension]
        HOOK[Copilot PreToolUse adapter]
    end

    subgraph TE[Trust Engine]
        API[FastAPI public API<br/>auth · limits · tenancy]
        ROUTE[Capability router]
        ORCH[LangGraph orchestration<br/>bounded parallel dispatch]
        FUSE[Fusion<br/>gates · overrides · scorer]
        ML[ML predictor<br/>XGBoost + TreeSHAP]
        STORE[Scan store & lifecycle]
        PDF[Audit PDF renderer]
    end

    subgraph DET[Detector services]
        CG[CipherGuard]
        CS[Code Security]
        SD[Secret Detection]
        DS[Docker Security]
        WF[Workflow / CI-CD]
        LC[License Compliance]
        PI[Prompt Injection]
    end

    DB[(PostgreSQL 16 / SQLite)]
    REDIS[(Redis 7)]
    JOURNAL[(Prompt job journal<br/>SQLite)]
    REG[(PyPI · npm · OCI registries<br/>advisory feeds)]
    LLM[(LLM judge<br/>Ollama / local / hosted)]

    WEB & CLI & VSC & HOOK --> API
    API --> ROUTE --> ORCH
    ORCH --> CG & CS & SD & DS & WF & LC & PI
    ORCH --> FUSE
    FUSE <--> ML
    FUSE --> STORE --> DB
    STORE --> PDF
    CG & DS & LC & PI --> REDIS
    CG & DS & LC --> REG
    PI --> JOURNAL
    PI --> LLM
    PI -. authenticated callback .-> API
```

| Component | Responsibility |
| --- | --- |
| **Trust Engine** | Public entry point. Authenticates, validates and bounds requests; routes artifacts; dispatches detectors in parallel; fuses results; persists scans; serves history, callbacks and audit PDFs. Does **not** duplicate detection. |
| **Detectors (×7)** | Analyse one artifact domain each and return a contract-v1.0 `AgentResult`. Stateless apart from caches and, for Prompt Injection, a durable job journal. |
| **PostgreSQL / SQLite** | Scan history. PostgreSQL with Alembic migrations in Compose; SQLite for native local use. Only the Trust Engine writes history. |
| **Redis** | Expendable TTL caches for registry, advisory and license lookups. A cache failure never certifies a result. |
| **Prompt journal** | Bounded SQLite outbox with leased job/result phases, restart replay and retry. Callback tokens are never persisted. |
| **Clients** | Web, CLI, VS Code and Copilot hook all consume the same API. |

## 3. Request lifecycle

### 3.1 Synchronous path

1. A client sends `POST /analyze` (one artifact) or `POST /analyze/batch` (several files) with its API key.
2. The API enforces body size (default 2 MiB stream cap, 256 KiB per-file work limit), admission and deadline bounds.
3. The **capability router** resolves the canonical artifact type (code, dependency, dockerfile, compose, workflow, license, markdown, unknown) and selects only relevant detectors.
4. **LangGraph orchestration** dispatches selected detectors concurrently with per-detector timeouts (default 8 s) inside an overall scan deadline (maximum 9 s).
5. Results are validated against the shared contract. Unknown keys, mismatched agent names or invalid values fail validation and are treated as errors.
6. **Fusion** applies gates and overrides, computes the score and produces the recommendation and explanation.
7. The scan snapshot is written atomically; the response is returned with `request_id`, `status`, per-file outcomes and scoring metadata.

### 3.2 Asynchronous prompt-injection path

Uncertain prompt-injection spans need an LLM judge, which can take longer than the synchronous deadline.

```mermaid
sequenceDiagram
    participant Client
    participant TE as Trust Engine
    participant PI as Prompt detector
    participant DB as SQL store
    Client->>TE: POST /analyze
    TE->>PI: relevant artifact
    PI->>PI: persist leased judge job
    PI-->>TE: status=pending, callback_id
    TE->>DB: atomic initial snapshot
    TE-->>Client: provisional (Review or stricter)
    PI->>PI: judge, journal resolved result
    PI->>TE: authenticated POST /callback/{id} (retries if unavailable)
    TE->>DB: row lock · validate · re-fuse · persist
    Client->>TE: GET /scans/{request_id}
    TE-->>Client: final outcome and explanation
```

- A provisional result is always **Review or stricter** and is clearly labelled provisional.
- Callbacks are authenticated with a dedicated token, separate from client API keys, and applied atomically under a row lock; repeated delivery is idempotent.
- If a callback does not arrive within `PENDING_TIMEOUT_SECONDS` (default 180 s), the Trust Engine finalises the scan as an uncertainty error that retains Review or stricter. A late "clean" callback cannot undo that.
- A batch may have several pending callbacks; no intermediate observation is treated as final.

## 4. Capability routing

Routing is driven by a single shared matrix (`capabilities.json`, contract v1.0):

| Artifact type | Detectors selected |
| --- | --- |
| `code` | Code Security · Secret Detection · Prompt Injection |
| `dependency` | CipherGuard · License Compliance · Secret Detection |
| `dockerfile` | Docker Security · Secret Detection |
| `compose` | Docker Security · Secret Detection |
| `workflow` | Workflow / CI-CD · Secret Detection |
| `license` | License Compliance · Secret Detection |
| `markdown` | Prompt Injection · Secret Detection |
| `unknown` | Secret Detection |

Recognised inputs include code extensions `.py .js .ts .jsx .tsx .mjs .cjs .php .java .go`; dependency files `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `requirements.txt`, `pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, `Cargo.toml`, `Cargo.lock`, `go.mod`, `go.sum`; Compose files `docker-compose.yml/.yaml`, `compose.yml/.yaml`; Markdown `.md .markdown`; and license files such as `LICENSE`, `LICENCE`, `COPYING` (with `.txt`/`.md` variants).

A detector that was not selected is **absent** from call records and `null` in feature logs — distinct from a detector that ran and found nothing.

## 5. Storage model

```mermaid
erDiagram
    ARTIFACT ||--o{ SCAN : scanned_as
    SCAN ||--o{ AGENT_EXECUTION : records
    SCAN ||--o{ FINDING : retains
    SCAN ||--o{ TRUST_SCORE : scored_as
    SCAN ||--|| SCAN_SNAPSHOT : restores
```

- **Snapshots** are the operational source of truth. They hold request identity, inputs, routing, detector results, pending timestamps, per-file outcomes and model metadata.
- **Normalised rows** (agent executions, findings, trust scores) support audit queries.
- History is **tenant-scoped**; retrieval never re-runs a newer model.
- Snapshots retain submitted content, so storage and backups must be protected. A retention sweep purges scans older than `SCAN_RETENTION_DAYS` (default 30).

## 6. Shared code and drift control

- `contracts/` holds the canonical detector schema (`v1.py`) and routing matrix (`capabilities.json`).
- `runtime/` holds shared operational helpers (readiness, redaction, caches, bounded YAML parsing, dependency manifests, private state).
- Because every service is an independent Docker build context, each receives a generated copy. CI runs `sync_contracts --check` and `sync_runtime --check` to guarantee the copies never drift.

## 7. Resource bounds

| Bound | Default |
| --- | --- |
| Request body stream cap | 2 MiB |
| Per-file work limit | 256 KiB |
| Scanner workers per process | 4 |
| Outgoing detector calls per process | 12 |
| Per-detector timeout | 8 s |
| Scan dispatch deadline | 9 s (absolute POST budget ≈ 9.8 s) |
| Pending callback timeout | 180 s |
| Prompt judge workers | 1 (maximum 2) |
| History page size | 20 (maximum 100) |

Timed-out scanner processes are terminated as whole process groups. PDF rendering runs on a bounded worker pool and returns HTTP 503 when capacity is exhausted.

## 8. Repository layout (private source)

| Path | Contents |
| --- | --- |
| `services/<name>/` | One build context per service: `app/`, `tests/`, `Dockerfile`, `requirements.txt` |
| `contracts/` | Canonical schema and capability matrix |
| `runtime/` | Canonical shared operational modules |
| `frontend/` | React/TypeScript dashboard, Nginx config, Playwright tests |
| `integrations/vscode/` | VS Code extension and pre-acceptance guide |
| `scripts/` | Setup, launcher, CLI, pre-write adapter, verification and training tooling |
| `evaluation/` | Corpora, labels, model provenance, recorded observations |
| `demo/` | Demonstration fixtures and Copilot prompts |
| `docs/` | Design documents, audits, reports |

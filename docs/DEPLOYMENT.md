# Deployment and operations

> The source code is private. This document describes how Guardian is deployed and operated so reviewers can understand its operational design.

## 1. Topologies

| Topology | Use | Database | Ports |
| --- | --- | --- | --- |
| **Docker Compose** | Full stack, team/demo deployments | PostgreSQL 16 (migrated) | API `8000`, dashboard `3000` |
| **Native launcher** | Local development | SQLite (or a supplied PostgreSQL URL) | API `18108`, dashboard `3000` |
| **Standalone service** | Developing one detector | — | One service per port |

### 1.1 Compose stack

```mermaid
flowchart LR
    U[Browser / CLI / VS Code] --> N[dashboard<br/>Nginx :3000]
    U --> TE[trust_engine :8000]
    N --> TE
    TE --> CG[cipherguard] & CS[code_security] & SD[secret_detection] & DS[docker_security] & WF[workflow_cicd] & LC[license_compliance] & PI[prompt_injection]
    TE --> PG[(postgres:16)]
    MIG[migrate<br/>Alembic + seed] --> PG
    TE & CG & DS & LC & PI --> RD[(redis:7)]
    PI -.-> OL[(External Ollama /<br/>hosted LLM)]
```

Services: `trust_engine`, seven detectors, `postgres`, `redis`, a one-shot `migrate` job (Alembic upgrade + seed) and `dashboard`. Health checks gate startup order. Only the API and dashboard publish ports, and both bind to loopback (`127.0.0.1`) by default. A TLS overlay (`docker-compose.tls.yml`) and an Nginx TLS configuration are provided for local HTTPS demonstrations.

**Typical operation**

```bash
cp .env.example .env          # then set private values
docker compose up --build -d
docker compose ps
curl --fail http://127.0.0.1:8000/health
```

Website at `http://127.0.0.1:3000`, OpenAPI docs at `http://127.0.0.1:8000/docs`. `docker compose down` stops the stack; volumes retain history.

### 1.2 Native launcher

A setup script creates an isolated Python 3.12 environment, installs pinned dependencies, downloads pinned model assets (MiniLM, optional local judge) and native tools (Hadolint, Trivy), and builds the VS Code extension. The launcher starts all services on loopback, keeps state in a private directory, generates a fresh callback token without printing it, and stops everything on Ctrl-C. Options include `--dashboard`, `--scorer ml`, `--judge-provider local|groq|…`, `--database-url`, `--redis-url` and `--state-dir`.

## 2. Prerequisites

| Requirement | Version |
| --- | --- |
| Python | 3.12 |
| Node.js / npm | 22.12+ |
| Docker Engine / Desktop | Compose v2 (for Compose topology) |
| Hadolint / Trivy | 2.15.1 / 0.74.0 (fetched by setup) |
| LLM judge | External Ollama, in-process local model, or hosted provider |
| Host OS | Linux demonstrated; native setup assumes a Unix-like shell |

## 3. Configuration reference

### 3.1 Required secrets

| Variable | Purpose |
| --- | --- |
| `POSTGRES_PASSWORD` | Database password |
| `CALLBACK_TOKEN` | Detector → engine callback authentication |
| `GUARDIAN_API_KEY` | Client key (≥ 32 bytes), distinct from the callback token |

Generate each separately, e.g. `openssl rand -hex 32`. Never commit `.env`.

### 3.2 Prompt judge

| Variable | Purpose |
| --- | --- |
| `LLM_PROVIDER` | `ollama` (default), `local`, `groq`, `grok` (xAI), `openai` |
| `OLLAMA_HOST`, `OLLAMA_MODEL` | External Ollama endpoint and model |
| `GROQ_API_KEY`, `GROQ_MODEL` / `XAI_API_KEY`, `XAI_MODEL` / `OPENAI_API_KEY`, `OPENAI_MODEL` | Hosted providers |
| `PROMPT_JUDGE_WORKERS` | Default 1, maximum 2 |
| `EMBEDDING_MODEL_PATH`, `EMBEDDING_MODEL_REVISION` | Local MiniLM snapshot / pinned revision |

A missing judge leaves uncertain artifacts at Review — never weaken this to get a green demo.

### 3.3 Scoring and data

| Variable | Default | Purpose |
| --- | --- | --- |
| `TRUST_SCORER` | `weighted` | `weighted` or `ml` |
| `TRUST_MODEL_PATH` | bundled model | Model JSON with adjacent metadata |
| `FEATURE_LOG_PATH` | empty | Privacy-safe JSONL feature observations (v2.0) |
| `DATABASE_URL` | SQLite (native) | PostgreSQL in Compose; no silent outage fallback |
| `REDIS_URL` | — | Detector caches |
| `CALLBACK_OUTBOX_PATH` | private dir | Prompt job journal |
| `SCAN_RETENTION_DAYS` | 30 | History retention |

### 3.4 Limits

| Variable | Default |
| --- | --- |
| `MAX_BODY_BYTES` | 2 097 152 (2 MiB) |
| `SCAN_WORKERS` | 4 |
| `GLOBAL_AGENT_WORKERS` | 12 |
| `SCAN_DEADLINE_SECONDS` | 9 (maximum) |
| `<DETECTOR>_TIMEOUT_SECONDS` | 8 |
| `SEMGREP_TIMEOUT_SECONDS` | 7 |
| `PENDING_TIMEOUT_SECONDS` | 180 |
| `TRUST_ENGINE_PORT` / `DASHBOARD_PORT` | 8000 / 3000 |

## 4. Operations

| Task | Approach |
| --- | --- |
| Health | `GET /health` on the engine; each detector also exposes `/health` |
| Logs | `docker compose logs <service>`; native logs in the private state directory |
| Migrations | Alembic (`upgrade head`) then seed, via the `migrate` job |
| Model change | Set `TRUST_SCORER`/`TRUST_MODEL_PATH` and restart; historical scans keep their original scoring |
| Retention | Background sweep purges scans older than `SCAN_RETENTION_DAYS` |

## 5. Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Connection refused | Backend not running, or wrong port |
| Port already in use | Another stack on 8000/18108/3000 — change ports consistently |
| 401 / 403 | Missing or wrong client key; keyless request from a non-local origin |
| Health 503 | A required tool, model, registry or database is unavailable — inspect check fields |
| Repeated Review on clean files | Degraded detector, registry outage or missing judge — uncertainty is intentional |

## 6. Production checklist (not yet complete)

- [ ] Ingress TLS and network isolation
- [ ] Account management and tenant onboarding
- [ ] Backup and restore of database and journals
- [ ] Monitoring and alerting
- [ ] Load, concurrency and failure-recovery testing
- [ ] Retention and data-protection review
- [ ] OS / base-image advisory audit

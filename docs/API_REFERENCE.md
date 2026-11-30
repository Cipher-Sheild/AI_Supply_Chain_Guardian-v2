# API reference

The **Trust Engine** is the only public API. Detector services are internal and are reached only through it. Interactive OpenAPI documentation is served at `/docs` on a running deployment.

- **Base URL (Compose):** `http://127.0.0.1:8000`
- **Base URL (native launcher):** `http://127.0.0.1:18108`
- **Format:** JSON (UTF-8); audit reports as `application/pdf`

## 1. Authentication

| Caller | Mechanism |
| --- | --- |
| Clients (web, CLI, VS Code, hook, integrations) | `Authorization: Bearer <GUARDIAN_API_KEY>` — at least 32 bytes; compared in constant time. Multiple tenant keys are supported. |
| Detector callbacks | Dedicated callback-token header, separate from client keys. No token configured → all callbacks refused with 503. |
| Health | Unauthenticated |

Keyless access is allowed **only** in local (non-production) mode, from loopback peers, with a local `Host` and `Origin` and no cross-site fetch — this blocks DNS-rebinding attacks. Production mode refuses to start without strong credentials.

| Response | Meaning |
| --- | --- |
| `401` | Missing or invalid key (`WWW-Authenticate: Bearer`) |
| `403` | Keyless request from a non-local host or origin |
| `503` | Authentication configuration invalid |

## 2. Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Readiness of the engine, detectors, database, callback auth and scorer |
| `POST` | `/analyze` | Scan one artifact |
| `POST` | `/analyze/batch` | Scan 1–50 files in one request with per-file outcomes |
| `GET` | `/scans/{request_id}` | Retrieve a final or pending scan |
| `GET` | `/scans?limit=20&offset=0` | Tenant-scoped, paginated history (`limit` 1–100) |
| `GET` | `/scans/{request_id}/audit.pdf` | Download an audit report |
| `POST` | `/callback/{callback_id}` | Internal: authenticated asynchronous detector result |

### 2.1 `POST /analyze`

```json
{
  "content": "import os\nos.system(input())\n",
  "filename": "app.py",
  "type": "code",
  "language": "python",
  "ai_tool_source": "copilot",
  "options": { "scan_scope": "supplied_text" }
}
```

| Field | Required | Notes |
| --- | :-: | --- |
| `content` | ✓ | Artifact text, ≤ 256 KiB |
| `filename` / `file_path` | | Used for type detection and finding locations |
| `type` / `artifact_type` | | `code`, `dependency`, `dockerfile`, `compose`, `workflow`, `license`, `markdown`, `unknown`, or `auto`. If both given they must agree. |
| `format`, `ecosystem`, `language` | | Optional hints |
| `ai_tool_source` | | Which assistant proposed the artifact |
| `options.scan_scope` | | `supplied_text` (text only) or `resolved_images` (also inspect referenced container images) |

Unknown fields are rejected. Errors: `413` file too large, `422` invalid or unsupported type, `503` storage unavailable.

### 2.2 `POST /analyze/batch`

```json
{
  "files": [
    { "filename": "requirements.txt", "content": "reqeusts==2.31.0\n" },
    { "filename": "Dockerfile",       "content": "FROM python:latest\n" }
  ]
}
```

Constraints: 1–50 files; every file needs a unique filename (≤ 512 characters); ≤ 256 KiB per file and ≤ 1 MiB total.

### 2.3 Scan response

Illustrative shape (fields abbreviated):

```json
{
  "request_id": "9f2c…",
  "status": "final",
  "trust_score": 0.0,
  "recommendation": "reject",
  "explanation": "Hard override: code_security critical finding in app.py:2 …",
  "agent_breakdown": { "code_security": 40.0, "secret_detection": 0.0, "prompt_injection": 0.0 },
  "routing": { "app.py": ["code_security", "secret_detection", "prompt_injection"] },
  "detector_results": [ { "agent_name": "code_security", "status": "fail", "coverage": "full", "findings": [ … ] } ],
  "per_file": [
    {
      "index": 0,
      "filename": "app.py",
      "recommendation": "reject",
      "trust_score": 0.0,
      "coverage": "full",
      "scan_status": "final",
      "scoring": { "method": "hard_override" }
    }
  ],
  "scoring": { "method": "hard_override" }
}
```

| Field | Meaning |
| --- | --- |
| `status` | `final` or `provisional` (a detector result is still pending) |
| `recommendation` | `accept`, `review` or `reject` |
| `trust_score` | 0–100; reported as 0 when a hard override fires |
| `agent_breakdown` | Weighted risk contributed per detector |
| `detector_results` | Contract-v1.0 results (credentials masked) |
| `per_file` | Per-file decision, score, coverage, status and scoring |
| `scoring.method` | `weighted`, `ml`, `weighted_fallback` or `hard_override` |
| `scoring` (ML) | Model and feature version, SHAP `_baseline`, per-detector contributions, `_score_adjustment`, `agent_selected` |

### 2.4 History and reports

- `GET /scans/{id}` returns the recorded outcome. Historical scans are never re-scored with a newer model.
- `GET /scans` returns newest-first, tenant-scoped pages.
- `GET /scans/{id}/audit.pdf` renders on a bounded worker pool; `503` when export capacity is exhausted. Browsers save it as `guardian-<request_id>.pdf`.

### 2.5 Health

`GET /health` returns `200` with per-check details when ready, `503` when a required dependency (database, model in ML mode, detector, callback authentication) is unavailable. Detectors expose their own `/health` with tool, model and registry readiness.

## 3. Detector contract v1.0

Every detector returns an `AgentResult`. The canonical schema lives in `contracts/v1.py` and is copied, drift-checked, into every service.

```text
AgentResult
├── contract_version   "1.0"
├── agent_name         must match the called detector
├── status             pass | warn | fail | error | stub | pending
├── coverage           full | partial | none
├── unresolved         bool
├── decision_floor     accept | review | reject
├── findings[]         Finding
├── evidence           optional object
└── callback_id        required when status = pending

Finding
├── category           string
├── severity           info | low | medium | high | critical
├── confidence         finite, 0–1
├── location           "original_filename:line"
├── reason             string
├── remediation        string
├── hard_block         strict bool
├── score              optional, finite, 0–100
└── details            extensible object (detector_id, preview, signals, …)
```

**Validation rules**

- Unknown keys fail validation (`extra = forbid`).
- `pending` requires a non-empty `callback_id`.
- `error`, `stub`, `pending`, or `fail` with no findings → automatically `unresolved`, coverage downgraded, decision floor raised to at least `review`.
- The responding `agent_name` must match the detector that was called.

## 4. Exit codes (CLI)

| Code | Meaning |
| ---: | --- |
| `0` | Final Accept at or above the threshold (default 80) |
| `2` | Review, or score below threshold |
| `3` | Reject |
| `4` | Error, unavailable service or incomplete result |

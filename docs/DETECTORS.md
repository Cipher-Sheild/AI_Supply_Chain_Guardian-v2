# Detectors

Guardian has seven specialist detector services. Each is an independent FastAPI application exposing `POST /analyze` and `GET /health`, and each returns the shared **contract v1.0** `AgentResult` (see [API Reference](API_REFERENCE.md#3-detector-contract-v10)).

All detectors share these rules:

- **Status is explicit** — `pass`, `warn`, `fail`, `error`, `stub` or `pending`; a failure is never reported as "no findings". The contract itself enforces this: `error`, `stub`, `pending` or a `fail` with no findings are automatically marked unresolved, have their coverage downgraded and get at least a Review floor.
- **Coverage is explicit** — `full`, `partial` or `none`. Unsupported formats cannot claim full coverage.
- **Findings are portable** — category, severity, confidence (0–1), location (`file:line`), reason, remediation, `hard_block`, optional score (0–100) and an extensible `details` object.
- **Credentials are masked** in returned evidence while preserving field structure.
- **Readiness is honest** — `/health` returns 503 when a required tool, model, registry or database is unavailable.

---

## 1. CipherGuard — dependency and package risk

**Inspects:** `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `requirements.txt`, `pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, `go.mod`, `go.sum`, `Cargo.toml`, `Cargo.lock`.

**Pipeline:** extraction → registry clients → detection → scoring.

| Check | What it detects |
| --- | --- |
| **Existence** | Packages that do not exist on PyPI / npm — the signature of an AI "hallucinated" dependency. A registry 404 can block. |
| **Typosquatting** | Look-alike names compared against curated lists of top PyPI and npm packages (e.g. `lodahs` vs `lodash`). |
| **Metadata risk** | Suspicious registry metadata and risky install-time lifecycle hooks (`preinstall`, `postinstall`, …). |
| **Advisories** | Known advisories for supported resolved versions. |

**Design notes**

- Strict manifest parsing distinguishes malformed or unsupported entries from a valid empty manifest.
- A registry **outage** has no risk score and cannot be cached as "exists" — it reduces coverage instead of silently passing.
- A finding score of **90 or higher** is a hard override to Reject.

**Limits:** no full lockfile dependency graph; Go and Cargo coverage is partial; no independently calibrated probability.

---

## 2. Code Security — insecure source patterns

**Inspects:** `.py .js .ts .jsx .tsx .mjs .cjs .php .java .go`.

**Techniques:** native static analysis (Python AST; Tree-sitter grammars for other languages) plus a bundled set of **37 Semgrep-format rules** with severity and remediation mapping. Submitted programs are never compiled, imported or executed. A pinned Semgrep OSS engine provides a fallback path; a startup warm-up absorbs cold-start cost outside request latency.

**Rule coverage** — ten vulnerability classes, implemented for Python, JavaScript/TypeScript, PHP and Java:

| Class | Python | JS / TS | PHP | Java |
| --- | :-: | :-: | :-: | :-: |
| SQL injection via string concatenation | ✓ | ✓ | ✓ | ✓ |
| Command injection | ✓ | ✓ | ✓ | ✓ |
| `eval` / script-engine evaluation of input | ✓ | ✓ | ✓ | ✓ |
| Cross-site scripting (unescaped output) | ✓ | ✓ | ✓ | ✓ |
| Insecure deserialisation | ✓ | ✓ | ✓ | ✓ |
| Server-side request forgery (user-controlled URL) | ✓ | ✓ | ✓ | ✓ |
| TLS verification disabled | ✓ | ✓ | ✓ | ✓ |
| Plaintext password comparison | ✓ | ✓ | ✓ | ✓ |
| Weak password hashing | ✓ | ✓ | ✓ | ✓ |
| Unsafe YAML loading | ✓ | | | |

**Design notes**

- Partial parsing is reported as partial / unresolved coverage — never as clean.
- Scanner timeouts kill the whole process group.
- **Critical** code-security findings are a hard override to Reject.

**Limits:** Go coverage is partial; no whole-program data-flow proof; no CodeQL-style inter-procedural analysis.

---

## 3. Secret Detection — credentials and keys

**Inspects:** every artifact type (it is selected for all routes, including `unknown`).

**Techniques:**

| Layer | Purpose |
| --- | --- |
| **Vendor signatures** | Known key formats (cloud providers, VCS tokens, payment and messaging APIs, private keys). |
| **Entropy scoring** | High-entropy strings that look like generated secrets. |
| **Structural context** | Assignment context, variable names and file type raise or lower confidence. |
| **Suppression** | Allowlist of placeholders, examples and environment-variable references (`${API_KEY}`, `os.environ[...]`). |

**Design notes**

- Distinguishes a confirmed credential from a placeholder or reference.
- Returned evidence is masked.
- A **critical** secret, or a **high** secret with confidence ≥ 0.85, is a hard override to Reject.

**Limits:** not an exhaustive catalogue of every secret format; no claim of independent corpus accuracy.

---

## 4. Docker Security — Dockerfiles, Compose and images

**Inspects:** Dockerfiles and Compose files; supported OCI image inventories when separately requested.

**Engines:** native Dockerfile and Compose rule sets, Hadolint and Trivy configuration scanning, a registry image check, and optional image-inventory / OS-advisory analysis.

The native engine has **14 Dockerfile rules (`DSG-D001`–`D014`)** and **11 Compose rules (`DSG-C001`–`C011`)**.

| Area | Example findings |
| --- | --- |
| Base images | Unpinned `latest` tags, typosquatted standard images, non-allowlisted registries, non-existent images |
| Supply-chain (Dockerfile) | `ADD` from remote URLs, `ONBUILD` triggers, disabled TLS verification, credential files copied into layers |
| Attack surface (Dockerfile) | Exposed Docker daemon port (escape risk), sensitive ports, `chmod 777`, SSH/sudo or build tools in final image |
| Privilege (Compose) | `privileged: true`, `cap_add`, weakened `security_opt`, device access, running as root |
| Host isolation (Compose) | `network_mode`/`pid`/`ipc: host`, sensitive host volume mounts, Docker socket mounts |
| Exposure (Compose) | Sensitive ports published on non-loopback interfaces, missing resource limits, inline secrets |
| Build hygiene (Dockerfile) | Running as root, `curl … \| sh`, secrets in `ENV`/`ARG`, missing health checks |
| Escape patterns | Container-escape constructs can **hard-block** |

**Design notes**

- Engine completion metadata distinguishes an unavailable engine from a clean scan.
- Stage aliases and `scratch` do not trigger external image checks; digest references are marked unverified until a manifest verifier exists.
- A hardening module suggests a safer Dockerfile, always marked `verification_passed=false` — re-linting is not build verification.

**Limits:** configuration-only scans do not inspect image contents or CVEs; image inventories do not cover every platform or language package.

---

## 5. Workflow / CI-CD Security

**Inspects:** GitHub Actions workflows and GitLab CI configuration (`.yml`, `.yaml`).

| Risk | Example |
| --- | --- |
| Mutable action references (`unpinned-action`, `unpinned-action-no-ref`) | `uses: some/action@main` instead of a pinned commit SHA |
| Missing permissions block (`missing-permissions-block`) | No explicit least-privilege `permissions:` declaration |
| Dangerous trigger + permissions (`broad-permissions-plus-pull-request-target`) | `pull_request_target` with broad write permissions |
| Shell-download execution (`curl-pipe-bash`) | `curl … \| bash` inside a step |

**Design notes:** malformed YAML or scanner errors are reported as unknown, never clean. **Critical** workflow findings carry a Reject decision floor.

**Limits:** GitLab coverage is partial; no OPA policy integration.

---

## 6. License Compliance

**Inspects:** license files and dependency manifests.

**Pipeline:** extraction → license lookup (registry metadata, native license-text recognition, optional ScanCode fallback) → policy → conflict engine.

**Design notes**

- **SPDX expression structure is preserved** — `AND`, `OR`, `WITH` and unknown nodes remain explicit.
- **Ordinary conflicts** (for example GPL/AGPL under a no-copyleft policy) impose a **Review** floor.
- Only an explicit organisation `denied_licenses` match carries a **Reject** override. The denylist is empty by default.
- Canonical license bodies (for example the full MIT text without its heading) are recognised, but substantive clause comparison remains mandatory: added restrictions, altered permissions or missing disclaimers keep Review.
- One-level transitive checks are best effort.

---

## 7. Prompt Injection — instructions hidden in content

**Inspects:** source code (comments and strings) and Markdown.

**Layered pipeline:**

```mermaid
flowchart LR
    A[Extraction<br/>comments, strings, prose] --> B[Heuristics<br/>authority & action cues]
    B --> C[MiniLM embedding<br/>similarity to injection anchors]
    C --> D[Semantic classifier]
    D --> E{Uncertain?}
    E -->|no| R[Result]
    E -->|yes| J[Typed LLM judge<br/>voting / quorum]
    J --> R
```

| Stage | Detail |
| --- | --- |
| Heuristics | Fast rules for instruction-like spans, authority claims and action requests |
| Embeddings | `all-MiniLM` sentence embeddings at a pinned revision; safetensors-only loading, remote code disabled |
| Classifier | Lightweight semantic classifier over embeddings |
| Judge | Strict typed verdict from Ollama, an in-process local model, or a hosted provider (Groq, OpenAI, xAI). Deterministic temperature, bounded context, concurrency 1 (max 2) |

**Design notes**

- Uncertain spans make the result **pending**; the judge runs asynchronously and the result is delivered by authenticated callback (see [Architecture](ARCHITECTURE.md#32-asynchronous-prompt-injection-path)).
- Jobs and results use a durable, leased SQLite journal with restart replay and retries.
- Exact single-vote verdicts are cached (512 entries, 10 minutes); failed or invalid replies are never cached, and quorum votes bypass the cache.
- A missing or failed judge leaves the result uncertain (Review) — it is never converted into a pass.
- **Critical** prompt injection is a hard override to Reject.

**Limits:** the classifier was trained on direct prompts and can over-signal on ordinary source comments; live judge quality is not independently established. Recalibration is on the [Roadmap](ROADMAP.md).

---

## Summary of authoritative rules by detector

| Detector | Forces Reject | Forces at least Review |
| --- | --- | --- |
| Any | Agent requests rejection; any `hard_block` finding | Error, pending, missing result, partial/none coverage, unresolved, any high/critical finding |
| CipherGuard | Finding score ≥ 90 | — |
| Code Security | Critical finding | — |
| Secret Detection | Critical, or high with confidence ≥ 0.85 | — |
| Prompt Injection | Critical finding | — |
| Workflow / CI-CD | Critical finding (reject floor) | — |
| License Compliance | Explicit organisation denylist match | Ordinary license conflict or unknown license |
| Docker Security | Escape patterns (hard block) | — |

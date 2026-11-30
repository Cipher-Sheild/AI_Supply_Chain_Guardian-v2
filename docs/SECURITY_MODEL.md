# Security model

Guardian is a security tool, so it must itself be designed to fail safely. This document describes what it protects against, the boundaries it trusts, and the controls built into the system.

## 1. Threats Guardian addresses

| Threat | Detector(s) |
| --- | --- |
| Hallucinated, typosquatted or malicious packages ("slopsquatting") | CipherGuard |
| Insecure code (injection, `eval`, unsafe deserialisation, SSRF, weak hashing) | Code Security |
| Hard-coded credentials | Secret Detection (all artifacts) |
| Container escape, privilege and exposure risks | Docker Security |
| CI/CD supply-chain compromise (mutable actions, dangerous triggers) | Workflow / CI-CD |
| License conflicts and policy violations | License Compliance |
| Indirect prompt injection in docs and comments | Prompt Injection |

## 2. Core safety properties

1. **Fail closed.** Error, timeout, stub, pending, missing, unresolved or partial evidence can never yield Accept.
2. **Policy precedes score.** Hard overrides force Reject before any scorer runs; gates only add caution.
3. **Model containment.** The ML scorer cannot override a Reject, cannot promote uncertainty to Accept, and failure triggers a visible Review floor.
4. **Late evidence cannot weaken a decision.** A clean callback arriving after timeout cannot undo the recorded uncertainty.
5. **Historical integrity.** Persisted outcomes are never silently recalculated.

## 3. Trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted
        A[Artifact content]
        R[Registry / advisory responses]
        L[LLM judge output]
    end
    subgraph Guardian
        TE[Trust Engine]
        D[Detectors]
    end
    C[Authenticated clients] -->|Bearer key| TE
    A --> TE --> D
    R --> D
    L -->|typed verdict only| D
    D -->|contract-validated| TE
```

- **Artifacts are hostile input.** They are parsed with bounded parsers and never compiled, imported or executed. Container images are inventoried, never run.
- **External data is untrusted.** Registry outages reduce coverage rather than implying existence or safety; responses are bounded and retried only on transient failures.
- **LLM output is untrusted.** The judge must return a strictly typed verdict; invalid or failed replies are treated as uncertainty and never cached.
- **Detector output is validated.** Every result must satisfy contract v1.0; unknown keys or mismatched agent names fail.

## 4. Controls

### Authentication and access
- Client Bearer keys (≥ 32 bytes, constant-time comparison), with multi-tenant key support and tenant-scoped history.
- Separate callback token for detector-to-engine callbacks; never persisted to the job journal; no token configured → callbacks refused.
- Production mode refuses to start without strong credentials.
- Keyless mode is loopback-only and validates `Host`, `Origin` and fetch-site headers to defeat DNS rebinding.

### Resource exhaustion
- Streaming body cap, per-file and batch work limits, admission control, bounded worker pools and deadlines.
- Timed-out scanner process groups are killed.
- PDF rendering on a bounded pool with explicit 503 on saturation.

### Data handling
- Credential-shaped values are masked in all returned evidence.
- ML features exclude raw content, package names, snippets and identifiers.
- Default local state lives in an owner-only per-user directory; symlinked or foreign-owned state targets are refused; feature logs are mode 0600.
- Scans are retained for 30 days by default, then purged.

### Supply chain of Guardian itself
- Pinned direct dependencies and a captured platform lock.
- Pinned model revisions with recorded checksums; safetensors-only loading with remote code disabled.
- Native JSON model format (no pickle) with schema and SHA-256 validation.
- Contract and runtime drift checks in CI.
- Services run as non-root in containers, with per-service scoped secrets.

## 5. Security audit — 19 October 2026

An engineering audit reviewed API boundaries, authentication and tenancy, callbacks, limits, parsers, OCI downloads, client HTTP handling, the pre-write adapter, the dev proxy, the editor integration, setup scripts, Compose and CI.

| # | Issue found | Resolution |
| --- | --- | --- |
| 1 | Keyless loopback access did not validate Host/Origin (DNS-rebinding risk) | Keyless requests now require local hosts/origins and reject cross-site requests; regression tests added |
| 2 | Predictable shared `/tmp` state paths | Owner-only per-user state directory; symlink and ownership checks; mode 0600 feature logs |
| 3 | Vulnerable ML dependency pins | Upgraded sentence-transformers and Transformers with compatible tokenizers and CPU PyTorch; safetensors-only, local-only loading |
| 4 | Cold-start model import race | Sequential warm-up in one background worker; regression test |
| 5 | Smoke-test logs in shared temp names | Moved into private temporary directories |
| 6 | Synchronous PDF rendering blocked the event loop | Bounded worker pool with explicit 503 |
| 7 | Stale developer documentation | Replaced with a current developer guide |

**Post-audit verification:** 752 isolated Python tests + 1 PostgreSQL integration test, 9 Playwright tests and VS Code extension-host tests passed; the 116-package runtime dependency closure and both npm projects reported no known advisories at audit time. Static-analysis warnings were triaged individually rather than dismissed in bulk.

## 6. Known limitations

- Detection has false positives and false negatives; nothing here establishes general accuracy or malicious-input recall.
- Pre-write enforcement covers supported Copilot Local agent file tools only.
- Public deployment still requires ingress TLS, network isolation, backup/restore, monitoring, retention review and load/recovery testing.
- Advisory results are time-bound and do not cover every OS or base-image package.
- Snapshots retain submitted content; protect database volumes and backups accordingly.

## 7. Responsible disclosure

If you believe you have found a security issue in Guardian, please contact the maintainers privately via a GitHub issue requesting a private contact channel, without including exploit details publicly.

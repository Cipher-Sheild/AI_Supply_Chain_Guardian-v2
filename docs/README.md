# Documentation index

Welcome to the AI Supply Chain Guardian documentation. This repository is documentation-only; the source code is maintained privately.

## Reading paths

| If you are… | Read in this order |
| --- | --- |
| **Evaluating the project** (examiner, reviewer) | [Root README](../README.md) → [Architecture](ARCHITECTURE.md) → [Trust Engine](TRUST_ENGINE.md) → [Evaluation](EVALUATION.md) → [Reports](reports/README.md) |
| **Interested in the security design** | [Security Model](SECURITY_MODEL.md) → [Detectors](DETECTORS.md) → [Trust Engine](TRUST_ENGINE.md) |
| **Interested in the ML work** | [ML & Explainability](ML_AND_EXPLAINABILITY.md) → [Evaluation](EVALUATION.md) |
| **Integrating with Guardian** | [API Reference](API_REFERENCE.md) → [Interfaces](INTERFACES.md) → [Deployment](DEPLOYMENT.md) |
| **Looking for quick answers** | [FAQ & Glossary](FAQ.md) |

## All documents

| Document | Summary |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Service topology, request lifecycle, asynchronous callbacks, storage model, design principles |
| [DETECTORS.md](DETECTORS.md) | The seven detectors: purpose, techniques, outputs and limits; capability routing matrix |
| [TRUST_ENGINE.md](TRUST_ENGINE.md) | Fusion order, weighted scoring, hard overrides, gates, decision bands, worked examples |
| [ML_AND_EXPLAINABILITY.md](ML_AND_EXPLAINABILITY.md) | 98-feature vector, dataset construction, XGBoost training, TreeSHAP, failure behaviour |
| [API_REFERENCE.md](API_REFERENCE.md) | Public endpoints, payloads, scan response, detector contract v1.0 |
| [INTERFACES.md](INTERFACES.md) | Web dashboard, CLI and pre-commit, VS Code extension, Copilot PreToolUse adapter |
| [SECURITY_MODEL.md](SECURITY_MODEL.md) | Threat model, trust boundaries, authentication, privacy, audit outcomes |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Docker Compose and native topologies, configuration reference, operations |
| [EVALUATION.md](EVALUATION.md) | Evaluation cohorts, metrics, live demonstration, readiness decision |
| [TESTING.md](TESTING.md) | Test suites, continuous integration, verification scopes |
| [ROADMAP.md](ROADMAP.md) | Planned enhancements and production prerequisites |
| [FAQ.md](FAQ.md) | Frequently asked questions and glossary |
| [reports/](reports/README.md) | Black Book, results report, demo script and developer setup guide |

## Conventions

- **Accept / Review / Reject** are the three possible recommendations. *Review* blocks an enforced write just like *Reject*.
- **Coverage** is `full`, `partial` or `none`, and describes how much of an artifact a detector could actually inspect.
- Dates are in 2026 unless stated otherwise. Dated evidence describes the revision current at that date.
- Every numerical result is quoted with its cohort and scope. Please do not quote a percentage without its context.

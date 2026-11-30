# Roadmap

Guardian is a working research prototype. The next phase focuses on accuracy evidence, broader coverage and production readiness.

## Near term — detection quality

- [ ] Recalibrate the prompt-injection classifier for source comments and documentation (largest source of excessive Review).
- [ ] Adjudicate disputed findings (SQL injection, credential assignment) against a written scope.
- [ ] Extend weak-crypto and password-handling context analysis across languages.
- [ ] Improve lifecycle-script and install-pipeline analysis in dependency manifests.

## Coverage

- [ ] Deeper Go module and code analysis.
- [ ] Rust / Cargo dependency checks and OSV advisory integration.
- [ ] Full lockfile dependency graphs and SBOM output.
- [ ] Fuller GitLab CI coverage and policy-as-code (OPA) support.
- [ ] Digest verification through registry manifest APIs; language-package inventories in images.
- [ ] Build-verified remediation suggestions.

## Evaluation

- [ ] A substantially larger, license-checked, repository-family-split real-world corpus.
- [ ] Independent reviewers with recorded rationale and disagreement.
- [ ] A genuinely untouched final hold-out cohort.
- [ ] Malicious cases across all seven detector domains.
- [ ] Per-class precision/recall, macro F1, calibration and per-domain support.

## Machine learning

- [ ] Retrain the trust scorer on the expanded, independently reviewed data.
- [ ] Calibrated uncertainty for the score.
- [ ] Richer feature representations where detectors currently lose information.
- [ ] Promotion criteria and a staged rollout with rollback.

## Integration

- [ ] Wider pre-write enforcement across assistants, tools and harnesses.
- [ ] GitHub App / pull-request integration.
- [ ] JetBrains and other editor plugins.

## Production readiness

- [ ] Ingress TLS, network isolation and account management.
- [ ] Backup/restore, monitoring and alerting.
- [ ] Load, concurrency and failure-recovery testing.
- [ ] Retention and data-protection review.
- [ ] Native Windows and macOS support.

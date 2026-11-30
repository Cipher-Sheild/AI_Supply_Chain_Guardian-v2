# FAQ and glossary

## Frequently asked questions

**Why is the source code not in this repository?**
The project is being reviewed and enhanced. This repository publishes the full design and results; the code is maintained privately.

**Is Guardian an AI that decides whether code is safe?**
No. Seven deterministic and ML-assisted specialist detectors produce evidence; a policy-controlled Trust Engine fuses it. An LLM is used only as a bounded judge for uncertain prompt-injection spans, and its output must match a strict typed verdict.

**Why did my clean file get Review?**
Guardian is fail-closed. If any relevant check was incomplete — a registry was unreachable, the prompt judge timed out, a parser only partially succeeded — the result is at least Review. A score of 100 with Review is possible and intentional.

**Why is the score 0 on a Reject?**
When a hard override fires, the score did not decide the outcome. Showing a high score next to Reject would be misleading, so it is reported as 0; per-detector risk is still shown.

**Does the ML model make decisions?**
Only if explicitly enabled, and even then it only supplies the number. Hard overrides bypass it, gates still apply, and any model failure forces Review. The default deployment uses the weighted scorer.

**What does SHAP tell me?**
How each detector's observations pushed *the model's* numerical prediction up or down relative to its baseline. It does not explain policy gates and is not a causal claim.

**Does Guardian intercept everything an AI assistant does?**
No. The enforcing hook covers supported GitHub Copilot Local agent file-write tools. Inline completions, manual edits, other tools and other assistants are outside that boundary.

**What is the accuracy?**
There is no single validated real-world figure. See [Evaluation](EVALUATION.md) for cohort-specific results, such as 83.33 % verdict agreement on an inspected synthetic development set and 12/12 expected outcomes in the live Copilot demo.

**Is my code stored?**
Scan snapshots retain submitted content so results can be audited and reopened. They are tenant-scoped and purged after 30 days by default. Returned evidence masks credential-shaped values.

## Glossary

| Term | Meaning |
| --- | --- |
| **Artifact** | Any proposed file: source code, manifest, Dockerfile, Compose file, workflow, license or Markdown |
| **Detector / agent** | A specialist service that analyses one domain and returns an `AgentResult` |
| **Trust Engine** | The orchestrating service that routes, fuses, scores, explains and persists |
| **Capability routing** | Selecting only the detectors that apply to an artifact type |
| **Coverage** | `full`, `partial` or `none` — how much of an artifact a detector could inspect |
| **Hard override** | A rule that forces Reject regardless of score |
| **Decision floor** | The minimum severity of outcome a result imposes (e.g. "at least Review") |
| **Severity floor** | Any high/critical finding prevents Accept |
| **Provisional** | A scan with a pending asynchronous result; always Review or stricter |
| **Callback** | Authenticated delivery of a pending detector result to the Trust Engine |
| **Weighted scorer** | `100 − Σ(severity weight × confidence)` |
| **Weighted fallback** | Use of the weighted score when the ML model is unavailable; forces Review |
| **TreeSHAP** | Exact Shapley-value attribution for tree models |
| **PreToolUse hook** | A VS Code agent hook that runs before a tool executes; Guardian uses it to gate file writes |
| **Slopsquatting** | Registering package names that AI assistants tend to hallucinate |
| **Typosquatting** | Registering names that resemble popular packages |
| **Contract v1.0** | The shared, versioned schema all detectors must return |

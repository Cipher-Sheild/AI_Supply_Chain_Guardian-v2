# Interfaces

All interfaces talk to the same Trust Engine API and therefore show the same verdicts, evidence and explanations.

| Interface | Audience | Enforcing? |
| --- | --- | :-: |
| Web dashboard | Analysts and reviewers | No |
| CLI / pre-commit | Developers, commit hooks, scripts | Yes, via exit codes |
| VS Code extension | Developers in the editor | No |
| Copilot PreToolUse adapter | AI agent sessions | **Yes, before the write** |

---

## 1. Web dashboard

A React + TypeScript single-page app (Vite build, served by Nginx in Compose).

**Features**

- Paste content with a meaningful filename, or select one or more bounded files.
- Verdict card: recommendation, trust score, final/provisional label, caveats.
- Findings grouped by detector with severity, confidence, location, reason and remediation.
- Coverage view: which detectors ran, which were skipped and why.
- Score explanation: weighted risk breakdown and, in ML mode, TreeSHAP contributions per detector.
- History: paginated, auto-refreshing every five seconds on page one while visible; click a row to reopen its evidence.
- **Download PDF** per scan without opening it.

**Access.** The dashboard asks for the deployment client key when required. For local development, a Vite proxy can read the key from a private mode-600 file so it never reaches the browser; that mode rejects foreign-origin requests and is loopback-only.

> A provisional report can change. Check the final/provisional label before sharing it.

---

## 2. CLI and pre-commit

```bash
python3 scripts/guardian_cli.py path/to/app.py src/ \
  --url http://127.0.0.1:8000 \
  --deployment-config "$HOME/.config/guardian/client.env"
```

| Option | Default | Purpose |
| --- | --- | --- |
| `files…` | — | Files and/or directories (supported files are discovered) |
| `--url` | `$GUARDIAN_URL` or `http://localhost:8000` | API base URL |
| `--threshold` | 80 | Minimum trust score for exit 0 |
| `--wait-seconds` | 240 | How long to wait for pending results to finalise |
| `--deployment-config` | — | Private client file containing `GUARDIAN_API_KEY` (read, never executed) |
| `--tenant` | — | Select a tenant key |
| `--ca-file` | — | Extra trusted certificate for local HTTPS |
| `--batch-size` | 4 | Files per request (1–50) |

**Exit codes:** `0` Accept · `2` Review / below threshold · `3` Reject · `4` error or incomplete. Review and Reject are expected gate outcomes, not scanner failures.

A **pre-commit hook** definition is provided so repositories can gate commits on Guardian. Intentionally vulnerable test fixtures should be excluded from the hook in your own repository.

> Directory scans cover supported source and configuration files. They do not execute the program or build a complete dependency graph.

---

## 3. VS Code extension

| Command | Purpose |
| --- | --- |
| **Guardian: Scan Active Artifact** | Scan the current (even unsaved) buffer |
| **Guardian: Set API Key** | Enter the deployment client key |
| **Guardian: Import Client Key from Deployment Configuration** | Read the key from a private deployment file |
| **Guardian: Show Live Comparison** | Compare weighted and ML decisions (trusted workspaces, development) |

**Settings:** `guardian.serverUrl` and optional **scan-on-save**.

Findings appear as editor **diagnostics** at their reported lines after finalisation and are invalidated when the document changes. Scan-on-save is *post-save inspection* — distinct from pre-write enforcement.

---

## 4. Copilot PreToolUse adapter — pre-write enforcement

This is Guardian's enforcing integration. It uses VS Code's agent **hooks** feature to inspect a GitHub Copilot **Local** agent's proposed file change *before* the file tool runs.

```mermaid
sequenceDiagram
    participant Dev as Developer
    participant Agent as Copilot Local agent
    participant Hook as Guardian PreToolUse adapter
    participant TE as Trust Engine
    participant FS as Workspace files

    Dev->>Agent: "Create a config loader…"
    Agent->>Hook: PreToolUse(create/edit/patch proposal)
    Hook->>Hook: Reconstruct proposed file content in memory
    Hook->>TE: POST /analyze (wait for final)
    TE-->>Hook: recommendation
    alt final Accept
        Hook-->>Agent: allow
        Agent->>FS: write file
    else Review / Reject / error / unsupported tool
        Hook-->>Agent: deny with reason
        Note over FS: file is never created
    end
```

**Rules**

- Supported create, edit and restricted patch proposals are reconstructed **in memory**; nothing is written while inspecting.
- Only a **final Accept** allows the tool. Review, Reject, service failure, invalid results and unsupported write tools all **deny**.
- The installer writes `.github/hooks/guardian-preaccept.json` into a separate trusted workspace; it never overwrites an existing hook and stores only the path to a private key file, not the key.
- Verify real executions in **Output → GitHub Copilot Chat Hooks**.

**Enforcement boundary** — outside the hook's scope:

- Inline Tab completions and manual edits.
- Arbitrary tools and terminal commands.
- Other assistants and harnesses.

Normal tool-approval prompts should stay enabled.

**Demonstrated result (19 October 2026):** six safe proposals allowed and six unsafe proposals denied before file creation — 12/12 expected outcomes on selected fixtures. See [Evaluation](EVALUATION.md#4-live-copilot-pre-write-demonstration).

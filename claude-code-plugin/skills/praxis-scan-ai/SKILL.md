---
name: praxis-scan-ai
description: Run the static AI/LLM/ML & agentic scanner pack (`praxis scan ai`) and review findings and standard coverage.
argument-hint: "[path] [--agents <list>]"
---

# praxis-scan-ai

Use a preinstalled Praxis CLI 3.0.0 or newer; check `praxis --version`.
Resolve the requested directory and pass arguments literally. `$ARGUMENTS`
below is a placeholder for user-selected arguments, not shell code to evaluate.
Keep stdout, stderr, and exit status separate. Never display credential values.

For a local codebase use the static command:

```bash
praxis scan ai . --json --no-ai
praxis scan ai . --agents injection,auth,ssrf --json --no-ai
```

Replace the directory and agent selection with the user's request. Preserve
agent failure/skipped information and disclose excluded checks. Do not label
failed or unexecuted agents clean. Execution time depends on the project.

Present critical/high findings with file, line, rule, evidence, confidence and
suggested remediation. Review source before making authorized changes and
re-run the selected checks afterward. Live runtime pentesting/red-teaming belongs
in RedStrike (the deprecated `praxis redteam` endpoint prober was removed in v2.0.0).

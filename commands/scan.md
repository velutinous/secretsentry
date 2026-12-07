---
description: Scan files (or the staged diff) for hard-coded secrets
argument-hint: "[file ... | --staged]"
allowed-tools: Bash(node "${CLAUDE_PLUGIN_ROOT}/scripts/secretsentry.mjs" *)
---

Scan for hard-coded secrets.

!`node "${CLAUDE_PLUGIN_ROOT}/scripts/secretsentry.mjs" --exit-zero $ARGUMENTS`

Report what was found. For each BLOCK-level secret, tell the user to remove it
and load the value from an environment variable instead; never print the full
secret back. A `warn` is a heads-up, not a certainty.

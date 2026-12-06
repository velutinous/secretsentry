#!/usr/bin/env node
// secretsentry PreToolUse hook.
//
// Runs before every Write/Edit. It scans ONLY the new content Claude is about to
// write. If that content contains a real credential (an API key, token, or
// private key), the edit is DENIED before it ever lands. Likely-but-uncertain
// secrets are surfaced as a warning without blocking. Anything else proceeds.
//
// Escape hatch: put `secretsentry:allow` on a line (e.g. a test fixture) to skip
// it, or list rule ids under "disableRules" in .secretsentry.json.

import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { newContent } from "../lib/payload.js";
import { scanText, summarize } from "../lib/scan.js";
import { RULES } from "../lib/patterns.js";

function readStdin() {
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function allow() {
  process.exit(0); // say nothing → tool proceeds
}

let payload = null;
try {
  payload = JSON.parse(readStdin());
} catch {
  allow();
}

const { filePath, text } = newContent(payload);
if (!text) allow();

// Optional project config: { "disableRules": ["generic-assignment"], "ignore": ["glob"] }
let rules = RULES;
let ignoreGlobs = [];
try {
  const projectDir = process.env.CLAUDE_PROJECT_DIR || process.cwd();
  const cfgPath = path.join(projectDir, ".secretsentry.json");
  if (existsSync(cfgPath)) {
    const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
    if (Array.isArray(cfg.disableRules)) {
      const off = new Set(cfg.disableRules);
      rules = RULES.filter((r) => !off.has(r.id));
    }
    if (Array.isArray(cfg.ignore)) ignoreGlobs = cfg.ignore.map(String);
  }
} catch {
  // ignore a malformed config; scan with defaults
}

// Honor an ignore glob on the file path (simple * / ** matching).
function globToRe(g) {
  const esc = g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "\u0000").replace(/\*/g, "[^/]*").replace(/\u0000/g, ".*");
  return new RegExp("(^|/)" + esc + "$");
}
if (filePath && ignoreGlobs.some((g) => globToRe(g).test(filePath))) allow();

const findings = scanText(text, { rules });
if (findings.length === 0) allow();

const sum = summarize(findings);
const where = filePath ? path.basename(filePath) : "this file";

if (sum.shouldBlock) {
  const blockers = findings.filter((f) => f.severity === "block");
  const lines = blockers.map((f) => `  • ${f.name} (${f.preview}) at line ${f.line}`);
  const reason =
    `secretsentry blocked this write to ${where}: it contains ${blockers.length === 1 ? "a secret" : "secrets"} that must not be committed.\n` +
    lines.join("\n") +
    `\nRemove the credential and load it from an environment variable instead. If this is a deliberate non-secret (e.g. a test fixture), add \`secretsentry:allow\` on that line or disable the rule in .secretsentry.json.`;

  // Modern JSON deny (exit 0 honors it) PLUS exit 2 (blocks on every version;
  // Claude receives the stderr as the tool error).
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reason,
      },
    }) + "\n",
  );
  process.stderr.write(reason + "\n");
  process.exit(2);
}

// Warnings only — let it through but surface a note to Claude.
const warns = findings.filter((f) => f.severity === "warn");
const note =
  `secretsentry: ${warns.length} possible secret${warns.length === 1 ? "" : "s"} in ${where} — ` +
  warns.map((f) => `line ${f.line} (${f.preview})`).join(", ") +
  `. If real, load it from an environment variable; if not, this is just a heads-up.`;
process.stdout.write(
  JSON.stringify({
    hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" },
    systemMessage: note,
  }) + "\n",
);
process.exit(0);

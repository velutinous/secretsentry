// Scan text for secrets using the rules in patterns.js.
// Pure — no fs, no node built-ins. Returns findings; the caller decides policy.
//
//   scanText(text, { rules?, allowInline? }) -> [ finding ]
//   finding = { ruleId, name, severity, line, column, preview }
//
// An inline marker `secretsentry:allow` or `pragma: allowlist secret` on a line
// suppresses findings on that line.

import { RULES, PLACEHOLDERS } from "./patterns.js";

const ALLOW_INLINE = /secretsentry:\s*allow|pragma:\s*allowlist\s+secret/i;

// Redact a matched secret for safe display: keep a short prefix, mask the rest.
export function redact(s) {
  if (typeof s !== "string") return "";
  if (s.length <= 8) return "*".repeat(s.length);
  return s.slice(0, 4) + "…" + "*".repeat(6);
}

function isPlaceholderValue(value) {
  return PLACEHOLDERS.some((re) => re.test(value.trim()));
}

// Pull the quoted value out of a generic key = "value" assignment match.
function assignedValue(matchText) {
  const m = matchText.match(/[:=]\s*["']([^"'\n]+)["']/);
  return m ? m[1] : null;
}

export function scanText(text, opts = {}) {
  if (!text || typeof text !== "string") return [];
  const rules = opts.rules || RULES;
  const allowInline = opts.allowInline !== false;
  const findings = [];
  const lines = text.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (allowInline && ALLOW_INLINE.test(line)) continue;

    for (const rule of rules) {
      const re = new RegExp(rule.regex.source, rule.regex.flags.includes("g") ? rule.regex.flags : rule.regex.flags + "g");
      let m;
      while ((m = re.exec(line)) !== null) {
        const matchText = m[0];
        if (rule.id === "generic-assignment") {
          const val = assignedValue(matchText);
          if (!val || isPlaceholderValue(val)) {
            if (m.index === re.lastIndex) re.lastIndex++;
            continue;
          }
        }
        findings.push({
          ruleId: rule.id,
          name: rule.name,
          severity: rule.severity,
          line: i + 1,
          column: m.index + 1,
          preview: redact(matchText.trim()),
        });
        if (m.index === re.lastIndex) re.lastIndex++; // guard against zero-width
      }
    }
  }
  return findings;
}

export function summarize(findings) {
  return {
    total: findings.length,
    block: findings.filter((f) => f.severity === "block").length,
    warn: findings.filter((f) => f.severity === "warn").length,
    shouldBlock: findings.some((f) => f.severity === "block"),
  };
}

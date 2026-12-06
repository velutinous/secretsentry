import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const HOOK = path.join(here, "..", "hooks", "scan.mjs");

function runHook(payload) {
  const res = spawnSync("node", [HOOK], {
    input: typeof payload === "string" ? payload : JSON.stringify(payload),
    encoding: "utf8",
    env: { ...process.env, CLAUDE_PROJECT_DIR: "/nonexistent-dir-xyz" },
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

test("blocks a Write that contains a secret (exit 2 + deny JSON)", () => {
  const r = runHook({ tool_input: { file_path: "/x/config.js", content: 'const k = "AKIAIOSFODNN7EXAMPLE";' } });
  assert.equal(r.status, 2);
  const out = JSON.parse(r.stdout);
  assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
  assert.match(out.hookSpecificOutput.permissionDecisionReason, /blocked this write/);
  assert.ok(!r.stdout.includes("IOSFODNN7EXAMPLE")); // redacted, never echoed
});

test("allows a clean Write (exit 0, no output)", () => {
  const r = runHook({ tool_input: { file_path: "/x/app.js", content: "export const n = 1;" } });
  assert.equal(r.status, 0);
  assert.equal(r.stdout, "");
});

test("allows but warns on a generic secret (exit 0, systemMessage)", () => {
  const r = runHook({ tool_input: { file_path: "/x/app.js", content: 'const password = "realpassword123";' } });
  assert.equal(r.status, 0);
  const out = JSON.parse(r.stdout);
  assert.equal(out.hookSpecificOutput.permissionDecision, "allow");
  assert.match(out.systemMessage, /possible secret/);
});

test("respects an inline secretsentry:allow", () => {
  const r = runHook({
    tool_input: { file_path: "/x/fixture.js", content: 'const k = "AKIAIOSFODNN7EXAMPLE"; // secretsentry:allow' },
  });
  assert.equal(r.status, 0);
  assert.equal(r.stdout, "");
});

test("blocks an Edit whose new_string adds a token", () => {
  const r = runHook({
    tool_input: { file_path: "/x/app.js", old_string: "const t =", new_string: 'const t = "ghp_' + "c".repeat(36) + '";' },
  });
  assert.equal(r.status, 2);
});

test("malformed JSON on stdin allows (exit 0)", () => {
  const r = runHook("not json");
  assert.equal(r.status, 0);
  assert.equal(r.stdout, "");
});

test("empty new content allows (exit 0)", () => {
  const r = runHook({ tool_input: { file_path: "/x/a.js" } });
  assert.equal(r.status, 0);
});

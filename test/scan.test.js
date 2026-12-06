import { test } from "node:test";
import assert from "node:assert/strict";
import { scanText, summarize, redact } from "../lib/scan.js";
import { RULES } from "../lib/patterns.js";

// All tokens below are synthetic, non-working values that merely match a shape.

test("detects an AWS access key id (block)", () => {
  const f = scanText('const k = "AKIAIOSFODNN7EXAMPLE";');
  assert.equal(f.length, 1);
  assert.equal(f[0].ruleId, "aws-access-key-id");
  assert.equal(f[0].severity, "block");
});

test("detects a GitHub token (block)", () => {
  const f = scanText("token: ghp_" + "a".repeat(36));
  assert.ok(f.some((x) => x.ruleId === "github-token" && x.severity === "block"));
});

test("detects an Anthropic key (block)", () => {
  const f = scanText("ANTHROPIC_API_KEY=sk-ant-" + "A1b2C3d4E5f6G7h8I9j0K1l2");
  assert.ok(f.some((x) => x.ruleId === "anthropic-key"));
});

test("detects a private key block (block)", () => {
  const f = scanText("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----");
  assert.ok(f.some((x) => x.ruleId === "private-key"));
});

test("detects a Stripe live key (block)", () => {
  const f = scanText('key = "sk_live_' + "0123456789abcdefABCDEF99" + '"');
  assert.ok(f.some((x) => x.ruleId === "stripe-secret-key"));
});

test("detects a Google API key (block)", () => {
  const f = scanText("AIza" + "A".repeat(35));
  assert.ok(f.some((x) => x.ruleId === "gcp-api-key"));
});

test("flags a generic secret assignment (warn)", () => {
  const f = scanText('const password = "hunter2hunter2";');
  assert.ok(f.some((x) => x.ruleId === "generic-assignment" && x.severity === "warn"));
});

test("does NOT flag an env-var reference", () => {
  const f = scanText('const apiKey = process.env.API_KEY;');
  assert.equal(f.length, 0);
});

test("does NOT flag a placeholder value", () => {
  assert.equal(scanText('password = "changeme"').length, 0);
  assert.equal(scanText('token = "<your-token-here>"').length, 0);
  assert.equal(scanText('secret = "xxxxxxxx"').length, 0);
});

test("does NOT flag ordinary prose or code", () => {
  assert.equal(scanText("function login(user) { return user.token; }").length, 0);
  assert.equal(scanText("The secret to good code is tests.").length, 0);
});

test("inline secretsentry:allow suppresses a line", () => {
  const f = scanText('const k = "AKIAIOSFODNN7EXAMPLE"; // secretsentry:allow');
  assert.equal(f.length, 0);
});

test("reports the correct 1-based line number", () => {
  const text = "line one\nline two\nkey = ghp_" + "b".repeat(36);
  const f = scanText(text);
  assert.equal(f[0].line, 3);
});

test("summarize counts block vs warn and shouldBlock", () => {
  const f = scanText('k="AKIAIOSFODNN7EXAMPLE"\npassword="realpassword123"');
  const s = summarize(f);
  assert.equal(s.block, 1);
  assert.equal(s.warn, 1);
  assert.equal(s.shouldBlock, true);
});

test("redact masks the secret, keeping a short prefix", () => {
  const r = redact("AKIAIOSFODNN7EXAMPLE");
  assert.ok(r.startsWith("AKIA"));
  assert.ok(!r.includes("IOSFODNN7EXAMPLE"));
});

test("empty / non-string input yields no findings", () => {
  assert.deepEqual(scanText(""), []);
  assert.deepEqual(scanText(null), []);
});

test("a disabled rule is not applied", () => {
  const rules = RULES.filter((r) => r.id !== "generic-assignment");
  assert.equal(scanText('password = "realpassword123"', { rules }).length, 0);
});

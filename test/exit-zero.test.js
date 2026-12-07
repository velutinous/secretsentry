import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "scripts", "secretsentry.mjs");
const run = (args, cwd) =>
  spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd, env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(cwd) } });

// The token is assembled at run time so that this file never holds one.
const fakeToken = "ghp_" + "a".repeat(36);

function leakyFile() {
  const dir = mkdtempSync(path.join(tmpdir(), "secretsentry-exit-"));
  const file = path.join(dir, "config.js");
  writeFileSync(file, `export const token = "${fakeToken}";\n`);
  return { dir, file };
}

function git(dir, args) {
  const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
}

test("a blocking secret exits 1, for scripts and CI", () => {
  const { dir, file } = leakyFile();
  const r = run([file], dir);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /BLOCK/);
});

test("--exit-zero reports the same finding and exits 0, for the slash command", () => {
  const { dir, file } = leakyFile();
  const r = run(["--exit-zero", file], dir);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /BLOCK .*config\.js:1/);
  assert.ok(!r.stdout.includes(fakeToken), "the report never prints the whole secret");
});

test("with no files named it scans what is staged", () => {
  const { dir } = leakyFile();
  git(dir, ["init", "-q"]);
  git(dir, ["add", "config.js"]);
  const r = run(["--exit-zero"], dir);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /BLOCK .*config\.js:1/);
});

test("with no files named and nothing staged it finds nothing", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "secretsentry-exit-"));
  git(dir, ["init", "-q"]);
  const r = run([], dir);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /No secrets found in 0 file/);
});

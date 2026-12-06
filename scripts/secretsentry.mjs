#!/usr/bin/env node
// secretsentry CLI — scan files for secrets. Useful as a pre-commit / CI gate,
// independent of the Claude Code hook.
//
//   secretsentry <file ...>   scan the given files
//   secretsentry --staged     scan git-staged files
//   secretsentry --json
//   secretsentry --help
//
// Exit 1 if any BLOCK-level secret is found, else 0.

import { readFileSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { scanText, summarize } from "../lib/scan.js";

function usage() {
  process.stdout.write(
    [
      "secretsentry — scan files for hard-coded secrets",
      "",
      "Usage:",
      "  secretsentry <file ...>   scan the given files",
      "  secretsentry --staged     scan git-staged files",
      "  secretsentry --json       machine-readable output",
      "",
      "Exit code 1 if any blocking secret is found.",
      "",
    ].join("\n"),
  );
}

function stagedFiles() {
  const res = spawnSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACM"], { encoding: "utf8" });
  if (res.status !== 0 || !res.stdout) return [];
  return res.stdout.split("\n").map((s) => s.trim()).filter(Boolean);
}

const argv = process.argv.slice(2);
if (argv.includes("-h") || argv.includes("--help")) {
  usage();
  process.exit(0);
}
const json = argv.includes("--json");
let files = argv.filter((a) => !a.startsWith("-"));
if (argv.includes("--staged")) files = stagedFiles();

const all = [];
for (const file of files) {
  if (!existsSync(file)) continue;
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    continue;
  }
  for (const f of scanText(text)) all.push({ file, ...f });
}

if (json) {
  process.stdout.write(JSON.stringify({ findings: all, ...summarize(all) }, null, 2) + "\n");
  process.exit(summarize(all).shouldBlock ? 1 : 0);
}

if (all.length === 0) {
  process.stdout.write(`No secrets found in ${files.length} file(s).\n`);
  process.exit(0);
}
for (const f of all) {
  const tag = f.severity === "block" ? "BLOCK" : "warn ";
  process.stdout.write(`${tag} ${f.file}:${f.line}  ${f.name} (${f.preview})\n`);
}
const sum = summarize(all);
process.stdout.write(`\n${sum.block} blocking, ${sum.warn} warning(s)\n`);
process.exit(sum.shouldBlock ? 1 : 0);

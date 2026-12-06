import { test } from "node:test";
import assert from "node:assert/strict";
import { newContent } from "../lib/payload.js";

test("Write payload -> content", () => {
  const r = newContent({ tool_input: { file_path: "/a.js", content: "hello" } });
  assert.equal(r.filePath, "/a.js");
  assert.equal(r.text, "hello");
});

test("Edit payload -> new_string", () => {
  const r = newContent({ tool_input: { file_path: "/a.js", old_string: "x", new_string: "y" } });
  assert.equal(r.text, "y");
});

test("MultiEdit payload -> joined new_strings", () => {
  const r = newContent({
    tool_input: { file_path: "/a.js", edits: [{ new_string: "a" }, { new_string: "b" }] },
  });
  assert.equal(r.text, "a\nb");
});

test("missing tool_input -> empty", () => {
  assert.deepEqual(newContent({}), { filePath: null, text: "" });
  assert.deepEqual(newContent(null), { filePath: null, text: "" });
});

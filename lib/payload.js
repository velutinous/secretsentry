// Extract the NEW content a tool call would write, from a PreToolUse payload.
// Pure — scanning only what Claude is about to add, not pre-existing content.
//
//   newContent(payload) -> { filePath, text }
//
// Write      -> tool_input.content (whole new file)
// Edit       -> tool_input.new_string
// MultiEdit  -> every edit's new_string, joined

export function newContent(payload) {
  const input = payload && payload.tool_input;
  if (!input || typeof input !== "object") return { filePath: null, text: "" };
  const filePath = typeof input.file_path === "string" ? input.file_path : null;

  if (typeof input.content === "string") {
    return { filePath, text: input.content };
  }
  if (Array.isArray(input.edits)) {
    const text = input.edits
      .map((e) => (e && typeof e.new_string === "string" ? e.new_string : ""))
      .join("\n");
    return { filePath, text };
  }
  if (typeof input.new_string === "string") {
    return { filePath, text: input.new_string };
  }
  return { filePath, text: "" };
}

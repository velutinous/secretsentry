// Secret-detection rules. Each rule is high-precision: it matches a token shape
// that is a credential and little else, so false positives stay rare.
//
// severity "block": a real, provider-issued credential — deny the edit.
// severity "warn":  a likely secret that needs human eyes — allow but flag.
//
// Keep every regex linear (bounded quantifiers, no nested + over the same
// class) so scanning can never hang.

export const RULES = [
  // --- Private keys -------------------------------------------------------
  {
    id: "private-key",
    name: "Private key block",
    severity: "block",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
  },

  // --- Cloud providers ----------------------------------------------------
  { id: "aws-access-key-id", name: "AWS access key ID", severity: "block", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  {
    id: "aws-secret-access-key",
    name: "AWS secret access key",
    severity: "block",
    // Only when assigned to an aws-secret-ish key, to avoid flagging any base64.
    regex: /aws_?secret_?access_?key["'\s:=]{1,4}[A-Za-z0-9/+]{40}\b/i,
  },
  { id: "gcp-api-key", name: "Google API key", severity: "block", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },

  // --- GitHub -------------------------------------------------------------
  { id: "github-token", name: "GitHub token", severity: "block", regex: /\bgh[pousr]_[A-Za-z0-9]{36}\b/ },
  { id: "github-pat", name: "GitHub fine-grained PAT", severity: "block", regex: /\bgithub_pat_[A-Za-z0-9_]{82}\b/ },

  // --- AI providers -------------------------------------------------------
  { id: "anthropic-key", name: "Anthropic API key", severity: "block", regex: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/ },
  { id: "openai-key", name: "OpenAI API key", severity: "block", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },

  // --- SaaS ---------------------------------------------------------------
  { id: "slack-token", name: "Slack token", severity: "block", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: "stripe-secret-key", name: "Stripe live secret key", severity: "block", regex: /\b[rs]k_live_[0-9a-zA-Z]{24,}\b/ },
  { id: "sendgrid-key", name: "SendGrid API key", severity: "block", regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/ },
  { id: "twilio-key", name: "Twilio API key", severity: "block", regex: /\bSK[0-9a-fA-F]{32}\b/ },
  { id: "npm-token", name: "npm access token", severity: "block", regex: /\bnpm_[A-Za-z0-9]{36}\b/ },

  // --- Generic (lower confidence → warn) ----------------------------------
  {
    id: "generic-assignment",
    name: "Hard-coded secret assignment",
    severity: "warn",
    // key named secret/token/apikey/password = "longish value"
    regex:
      /\b(?:api[_-]?key|secret|token|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)["'\s]{0,3}[:=]\s*["'][^"'\n]{8,}["']/i,
  },
];

// Values that look like secrets but are obviously not — skip the generic rule
// when the captured value is one of these.
export const PLACEHOLDERS = [
  /^x+$/i,
  /^<.*>$/,
  /^\$\{?[A-Za-z_]/, // ${VAR} or $VAR
  /process\.env/i,
  /os\.environ/i,
  /^(your|my|the|a)[-_ ]?(api|secret|token|key|password)/i,
  /^(changeme|change-me|example|placeholder|dummy|test|sample|redacted|none|null|undefined|todo|fixme)$/i,
  /^\*+$/,
  /^\.+$/,
];

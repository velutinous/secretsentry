# secretsentry

A Claude Code **hook** that stops a secret from ever being written to a file. Before each `Write`/`Edit`, it scans the content Claude is about to add — and if it finds an API key, token, or private key, it **denies the edit** with a clear reason.

```
✗ secretsentry blocked this write to config.js: it contains a secret that must not be committed.
  • AWS access key ID (AKIA…******) at line 2
  Remove the credential and load it from an environment variable instead.
```

## Install

```
/plugin marketplace add velutinous/claude-plugins
/plugin install secretsentry@velutinous
```

The first line adds [one marketplace](https://github.com/velutinous/claude-plugins) that holds all of my Claude Code plugins; you only need it once.

Active immediately — the hook runs on every edit, in every session.

## What it catches

High-precision rules for real, provider-issued credentials (these **block** the edit):

- Private key blocks (`-----BEGIN … PRIVATE KEY-----`)
- AWS access keys, Google API keys
- GitHub tokens and fine-grained PATs
- Anthropic & OpenAI API keys
- Slack, Stripe (live), SendGrid, Twilio, npm tokens

It also **warns** (without blocking) on a hard-coded `password`/`secret`/`token = "…"` assignment, so you can decide. It scans **only the new content** Claude is adding — not pre-existing code — and it **never prints the secret back**; findings are always redacted.

Placeholders and env-var references are ignored, so `process.env.API_KEY`, `"<your-token>"`, and `"changeme"` don't trip it.

## Escape hatch

Secrets in test fixtures are legitimate. Two ways to allow them:

- Put `secretsentry:allow` on the line.
- Add a `.secretsentry.json` at the project root:

  ```json
  {
    "disableRules": ["generic-assignment"],
    "ignore": ["test/fixtures/**", "*.example"]
  }
  ```

## Use it in CI too

The bundled CLI is a standalone pre-commit / CI gate (exit 1 on a blocking secret):

```
npx -y github:velutinous/secretsentry --staged        # scan git-staged files
npx -y github:velutinous/secretsentry src/**/*.js      # scan specific files
```

Inside Claude Code the same scan is the `/secretsentry:scan` command. With no files named it scans what is staged. A plugin's command carries the plugin's name as a prefix; typing `/scan` finds it in the menu.

## What it is not

Not a full secret-scanning suite and not a guarantee — it matches known credential shapes, so a bespoke or obfuscated secret can slip past. It's a fast, high-signal guardrail against the common mistake of hard-coding a key, not a replacement for a secrets manager.

## Development

```
node --test
```

Zero runtime dependencies. The patterns, scanner, and payload parser (`lib/`) are pure and fully unit-tested; the hook is tested end to end (27 tests).

## License

MIT

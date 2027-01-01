# har-kit

Zero-dependency **W3C HAR 1.2** strict validator, deterministic secret and OPSEC redactor, and browser trace analyzer for **Node 20–24+, Bun, Deno, and Web-Standards runtimes**.

Built as a modern, pure-ESM, zero-dependency replacement for the deprecated `har-validator` package, adding structure-preserving credential and local-OPSEC sanitization for Playwright, Cypress, and MCP HTTP wire traces before uploading CI artifacts.

## Highlights

- **Drop-in Zero-Dep HAR 1.2 Validation:** `validateHar`, `assertValidHar`, `validateEntry`, `validateRequest`, and `validateResponse` report exact RFC 6901 JSON Pointer `instancePath` diagnostics without pulling `ajv` or `har-schema`.
- **Structure-Preserving Secret Redaction (`redactHar`):**
  - Scrubs `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Cookie`, and `Set-Cookie` values while preserving cookie names and security attributes (`HttpOnly`, `Secure`, `SameSite`).
  - Synchronizes sensitive query parameter scrubbing across both `request.url` and `request.queryString[]`.
  - Decodes, scrubs, and re-encodes `base64`-encoded JSON/text response bodies while updating byte lengths so the sanitized output remains a 100% valid HAR 1.2 file.
  - Detects inline JWTs, Anthropic (`sk-ant-`), OpenAI (`sk-proj-`), GitHub (`ghp_`, `github_pat_`), AWS (`AKIA`/`ASIA`), Stripe, Slack, and PEM private keys.
- **Deterministic Pseudonymization:** Replaces secrets with `[REDACTED:<kind>:<12-hex-fnv1a>]` by default so multi-request token correlation remains debuggable across traces without exposing raw credentials.
- **OPSEC Hygiene:** Scrubs personal OS home directory usernames (`/Users/<name>`, `/home/<name>`) and private RFC1918 / Tailscale CGNAT (`100.64.0.0/10`) IPv4 addresses.

## Installation

```bash
npm install har-kit
```

## Programmatic Usage

```ts
import { assertValidHar, redactHarWithReport, scanHarLeaks } from 'har-kit';

assertValidHar(rawJson);

const { har: cleanHar, findings } = redactHarWithReport(rawJson, {
  mode: 'pseudonym',
  scrubOpsec: true,
  scrubEmails: true,
});

console.log(`Scrubbed ${findings.length} sensitive values; remaining leaks:`, scanHarLeaks(cleanHar).length);
```

## CLI & GitHub Action

```bash
# Validate HAR 1.2 structure
npx har-kit validate playwright-trace.har

# Fail CI if an unredacted HAR contains secrets or OPSEC leaks
npx har-kit audit fixtures/recorded-api.har

# Sanitize a HAR artifact in-place before uploading in CI
npx har-kit redact artifacts/network.har --in-place
```

```yaml
- uses: vovanmix-oss/har-kit@v1
  with:
    command: redact
    file: test-results/network.har
```

## Real-World Browser HAR Corpus & Benchmark Proof (`npm run verify:real`)

Reproduce strict W3C HAR 1.2 validation, base64 payload decoding/re-encoding, cookie attribute preservation, and zero-leak verification across a 250-entry Playwright Chromium session in one command:

```bash
npm run build && npm run verify:real
```

## Ecosystem (`vovanmix-oss`)

- [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) — Zero-dep OASIS SARIF 2.1.0 & JUnit XML engine
- [`har-kit`](https://github.com/vovanmix-oss/har-kit) — Zero-dep HAR 1.2 validator & deterministic secret/OPSEC redactor
- [`mcp-schema-budget`](https://github.com/vovanmix-oss/mcp-schema-budget) — Cross-client MCP tool-schema validator & token-budget CI gate
- [`agent-config-guard`](https://github.com/vovanmix-oss/agent-config-guard) — Static security & OPSEC scanner for `.claude/`, `.codex/`, `.cursor/`, `AGENTS.md`, and `.mcp.json`
- [`vitest-mcp-conformance`](https://github.com/vovanmix-oss/vitest-mcp-conformance) — Dual-revision (`2025-11-25` & `2026-07-28`) MCP protocol conformance runner

## License

MIT

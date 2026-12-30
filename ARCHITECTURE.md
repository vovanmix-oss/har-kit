# Architecture — `har-kit`

## Design Invariants

1. **Zero-`ajv` Recursive HAR 1.2 Validator (`src/validate.ts`):**
   Validates every required W3C HAR 1.2 record (`log`, `creator`, `browser`, `pages`, `entries`, `request`, `response`, `cache`, `timings`, ISO-8601 timestamps) and reports exact RFC 6901 JSON Pointer `instancePath` errors without runtime `eval` or `new Function` code generation (safe under strict CSP and Cloudflare Workers).
2. **Validity-Preserving Redaction (`src/redact.ts`):**
   Redaction never breaks HAR 1.2 invariants: URL query redactions stay synchronized with `request.queryString[]`, `Cookie`/`Set-Cookie` headers retain cookie names and security flags (`HttpOnly`, `Secure`, `SameSite`), and `base64`-encoded UTF-8 JSON/text bodies are decoded, scrubbed, and re-encoded with updated `content.size`.
3. **Keyed Pseudonymization:**
   In default `pseudonym` mode, sensitive values map deterministically via salted 32-bit FNV-1a to `[REDACTED:<kind>:<8-hex>]`, preserving multi-request session/token correlation while stripping raw secrets and OPSEC leaks.

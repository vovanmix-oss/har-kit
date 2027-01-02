# Architecture — `har-kit`

## Design Invariants

1. **Zero-`ajv` Recursive HAR 1.1/1.2 Validator (`src/validate.ts`):**
   Validates every required W3C HAR 1.2 record (`log`, `creator`, `browser`, `pages`, `entries`, `request`, `response`, `cache`, `timings`, `_webSocketMessages`, strict calendar ISO-8601 timestamps) using `Object.hasOwn` own-property checks and reports exact RFC 6901 JSON Pointer `instancePath` errors without runtime `eval` or `new Function` code generation (safe under strict CSP and Cloudflare Workers).
2. **Validity-Preserving Redaction (`src/redact.ts`):**
   Redaction never breaks HAR 1.2 invariants: URL query redactions stay synchronized with `request.queryString[]`, `Cookie`/`Set-Cookie` headers retain cookie names and security flags (`HttpOnly`, `Secure`, `SameSite`), and `base64`-encoded UTF-8 JSON/text bodies are decoded, scrubbed, and re-encoded with updated `content.size`.
3. **Keyed 64-Bit Pseudonymization & Non-Colliding Network Sentinels:**
   In default `pseudonym` mode, sensitive values map deterministically via salted 64-bit FNV-1a to `[REDACTED:<kind>:<12-hex>]`, private/IMDS IPv4 addresses map to RFC 5737 documentation blocks (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), private/ULA/mapped IPv6 addresses map to RFC 3849 (`2001:db8::xxxx:yyyy`), and private `.local`/`.ts.net`/`.internal`/`.lan` hostnames map to `redacted-host-<12-hex>.<suffix>`.

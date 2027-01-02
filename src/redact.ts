import type { Har, HarCookie, HarHeader, HarLeakFinding, LeakCategory, RedactHarOptions } from './types.js';
import { HarValidationError, isObj, validateHar } from './validate.js';

export const HAR_KIT_VERSION = '0.1.4';

const DEFAULT_SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-amz-security-token',
  'x-csrf-token',
  'x-xsrf-token',
  'api-key',
  'apikey',
  'x-goog-api-key',
  'x-anthropic-api-key',
  'anthropic-api-key',
  'openai-api-key',
  'x-openai-api-key',
  'private-token',
  'x-gitlab-token',
  'x-session-id',
  'x-session-token',
  'x-refresh-token',
  'x-hub-signature-256',
]);

const DEFAULT_SENSITIVE_PARAMS_RAW = [
  'access_token',
  'refresh_token',
  'id_token',
  'api_key',
  'apikey',
  'x_api_key',
  'api_token',
  'client_secret',
  'client_token',
  'password',
  'db_password',
  'user_password',
  'passwd',
  'pwd',
  'secret',
  'secret_key',
  'access_key',
  'aws_access_key_id',
  'aws_secret_access_key',
  'secret_access_key',
  'token',
  'auth_token',
  'bearer_token',
  'session_token',
  'session_id',
  'private_key',
  'private_token',
  'code',
  'code_verifier',
  'sig',
  'signature',
  'x_amz_signature',
  'x_amz_credential',
  'x_amz_security_token',
  'x_goog_signature',
];

const SAFE_TOKEN_COUNTER_KEYS = new Set([
  'max_tokens',
  'min_tokens',
  'total_tokens',
  'input_tokens',
  'output_tokens',
  'prompt_tokens',
  'completion_tokens',
  'reasoning_tokens',
  'cached_tokens',
  'cache_read_input_tokens',
  'cache_creation_input_tokens',
  'token_count',
  'tokens_used',
  'num_tokens',
  'page_token',
  'next_page_token',
  'prev_page_token',
  'continuation_token',
  'sync_token',
  'cancel_token',
  'cancellation_token',
]);

const COMPOUND_SECRET_KEY_RE =
  /(?:^|_)(?:password|passwd|pwd|secret|secret_key|api_key|apikey|access_key|private_key|client_secret|token|auth_token|access_token|refresh_token|id_token|session_token|private_token|client_token|bearer_token)$/i;

const SAFE_HOME_FIXTURES = new Set([
  'runner',
  'root',
  'ubuntu',
  'debian',
  'node',
  'app',
  'user',
  'example',
]);

const REDACTED_SENTINEL_RE =
  /^(?:(?:Bearer|Basic|Digest|Token|ApiKey)\s+)?\[REDACTED(?::[A-Za-z0-9_-]+:[0-9a-f]{8,16})?\]$/i;

const REDACTED_HOST_LABEL_RE = /^redacted-host(?:-[0-9a-f]{12})?$/i;

const RFC5737_TEST_NETS = ['192.0.2', '198.51.100', '203.0.113'] as const;

function isAlreadyRedacted(val: string): boolean {
  return REDACTED_SENTINEL_RE.test(val.trim());
}

export function normalizeParamKey(key: string): string {
  return key
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-\s.]+/g, '_')
    .toLowerCase();
}

const DEFAULT_SENSITIVE_PARAMS = new Set(DEFAULT_SENSITIVE_PARAMS_RAW.map(normalizeParamKey));

function isSensitiveParamKey(rawKey: string, normKey: string, sensitiveParams: Set<string>): boolean {
  if (sensitiveParams.has(normKey) || sensitiveParams.has(rawKey.toLowerCase())) {
    return true;
  }
  if (SAFE_TOKEN_COUNTER_KEYS.has(normKey) || normKey.endsWith('_tokens') || normKey.endsWith('_token_count')) {
    return false;
  }
  return COMPOUND_SECRET_KEY_RE.test(normKey);
}

interface InlineDetector {
  name: string;
  category: LeakCategory;
  regex: RegExp;
}

const INLINE_DETECTORS: InlineDetector[] = [
  {
    name: 'jwt',
    category: 'jwt',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    name: 'anthropic-key',
    category: 'api-key',
    regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    name: 'openai-key',
    category: 'api-key',
    regex: /\bsk-(?:(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|[A-Za-z0-9]{32,64})\b/g,
  },
  {
    name: 'github-token',
    category: 'api-key',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
  },
  {
    name: 'gitlab-token',
    category: 'api-key',
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'aws-access-key',
    category: 'api-key',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    name: 'stripe-key',
    category: 'api-key',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    name: 'slack-token',
    category: 'api-key',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  },
  {
    name: 'bearer-inline',
    category: 'auth-header',
    regex: /\bBearer(?:\s+|\+|%20)([A-Za-z0-9._~+/-]{16,}=*)/gi,
  },
  {
    name: 'basic-inline',
    category: 'auth-header',
    regex: /\bBasic(?:\s+|\+|%20)([A-Za-z0-9+/_-]{12,}={0,2})/gi,
  },
];

const HOME_PATH_RE = /(?:\b[A-Za-z]:\\Users\\|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/"'\s`,;:\])}]|$)/g;
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const PRIVATE_IPV4_BODY = `(?:127\\.${OCTET}\\.${OCTET}\\.${OCTET}|10\\.${OCTET}\\.${OCTET}\\.${OCTET}|192\\.168\\.${OCTET}\\.${OCTET}|172\\.(?:1[6-9]|2\\d|3[01])\\.${OCTET}\\.${OCTET}|100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.${OCTET}\\.${OCTET}|169\\.254\\.${OCTET}\\.${OCTET})`;
const PRIVATE_IPV4_RE = new RegExp(`\\b${PRIVATE_IPV4_BODY}\\b`, 'g');
const PRIVATE_IPV4_EXACT_RE = new RegExp(`^${PRIVATE_IPV4_BODY}$`);

const PRIVATE_IPV6_ULA_RE =
  /\[\s*(?:::1|::ffff:(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-f]{1,4}:[0-9a-f]{1,4})|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4})(?:%[A-Za-z0-9._-]+)?\s*\]|(?:^|(?<=[^0-9a-f:]))::ffff:(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-f]{1,4}:[0-9a-f]{1,4})(?=$|[^0-9a-f:.])|\b(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?\b|(?:^|(?<=[^0-9a-f:]))::1(?=$|[^0-9a-f:])/gi;

const PRIVATE_IPV6_ULA_CORE_EXACT_RE =
  /^(?:::1|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?)$/i;

function isPrivateOrLoopbackIpv6(rawInner: string): boolean {
  const trimmed = rawInner.trim();
  const unbracketed = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1).trim() : trimmed;
  const noZone = unbracketed.split('%')[0]!.toLowerCase();
  if (PRIVATE_IPV6_ULA_CORE_EXACT_RE.test(unbracketed.toLowerCase())) return true;
  const dottedMapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(noZone);
  if (dottedMapped) {
    return PRIVATE_IPV4_EXACT_RE.test(dottedMapped[1]!);
  }
  const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(noZone);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1]!, 16);
    const lo = parseInt(hexMapped[2]!, 16);
    const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return PRIVATE_IPV4_EXACT_RE.test(ipv4);
  }
  return false;
}

function isLikelyBasicAuthToken(token: string): boolean {
  const decoded = tryDecodeBase64Utf8(token);
  if (!decoded || !decoded.text.includes(':')) return false;
  for (let i = 0; i < decoded.text.length; i++) {
    const code = decoded.text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0xfffd) return false;
  }
  return true;
}

const PRIVATE_HOST_RE = /\b([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\.(ts\.net|local|internal|lan)(\.)?(?=$|[^A-Za-z0-9_-])/gi;
const PRIVATE_HOST_EXACT_RE = /^([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\.(ts\.net|local|internal|lan)(\.)?$/i;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b/g;
const EMBEDDED_URL_RE = /\b(?:https?|wss?):\/\/[^\s"'<>]+/gi;
const PERCENT_SPAN_RE = /(?:^|(?<=[\s"'<>]))[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*/g;

const FNV_OFFSET_64 = 0xcbf29ce484222325n;
const FNV_PRIME_64 = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

function keyedFnv64Hex(salt: string, domain: string, raw: string): string {
  const bytes = new TextEncoder().encode(`${salt}\0${domain}\0${raw}`);
  let hash = FNV_OFFSET_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]!);
    hash = (hash * FNV_PRIME_64) & MASK_64;
  }
  return hash.toString(16).padStart(16, '0').slice(0, 12);
}

/**
 * Linear O(N) PEM private key scanner preventing quadratic regex backtracking when
 * multiple unmatched `-----BEGIN ... PRIVATE KEY-----` headers precede `-----END CERTIFICATE-----`.
 */
function scrubPemPrivateKeys(
  input: string,
  onMatch: (pemBlock: string) => string,
): string {
  if (!input.includes('-----BEGIN ') || !input.includes('PRIVATE KEY-----')) {
    return input;
  }
  const BEGIN_MARKER = '-----BEGIN ';
  const END_MARKER = '-----END ';
  const KEY_SUFFIX = 'PRIVATE KEY-----';
  let cursor = 0;
  let out = '';

  while (cursor < input.length) {
    const bIdx = input.indexOf(BEGIN_MARKER, cursor);
    if (bIdx === -1) {
      out += input.slice(cursor);
      break;
    }
    const labelStart = bIdx + BEGIN_MARKER.length;
    const keySuffixIdx = input.indexOf(KEY_SUFFIX, labelStart);
    if (keySuffixIdx === -1) {
      out += input.slice(cursor);
      break;
    }
    const beginLabel = input.slice(labelStart, keySuffixIdx);
    if (beginLabel.length > 32 || !/^[A-Z0-9 ]*$/.test(beginLabel)) {
      out += input.slice(cursor, labelStart);
      cursor = labelStart;
      continue;
    }
    const bodyStart = keySuffixIdx + KEY_SUFFIX.length;
    const expectedEnd = `${END_MARKER}${beginLabel}${KEY_SUFFIX}`;
    const eIdx = input.indexOf(expectedEnd, bodyStart);
    if (eIdx === -1) {
      out += input.slice(cursor, bodyStart);
      cursor = bodyStart;
      continue;
    }
    // Check if there is a closer valid `-----BEGIN <label>PRIVATE KEY-----` inside `[bodyStart, eIdx)`
    // so unmatched leading headers don't swallow valid blocks after them.
    let actualBeginIdx = bIdx;
    let searchInner = bodyStart;
    while (searchInner < eIdx) {
      const nextB = input.indexOf(`${BEGIN_MARKER}${beginLabel}${KEY_SUFFIX}`, searchInner);
      if (nextB === -1 || nextB >= eIdx) break;
      actualBeginIdx = nextB;
      searchInner = nextB + BEGIN_MARKER.length + beginLabel.length + KEY_SUFFIX.length;
    }

    out += input.slice(cursor, actualBeginIdx);
    const fullBlock = input.slice(actualBeginIdx, eIdx + expectedEnd.length);
    out += onMatch(fullBlock);
    cursor = eIdx + expectedEnd.length;
  }

  return out;
}

export interface RedactHarResult {
  har: Har;
  findings: HarLeakFinding[];
}

export function scanHarLeaks(har: Har, options?: RedactHarOptions): HarLeakFinding[] {
  return redactHarWithReport(har, options).findings;
}

export function redactHar(har: Har, options?: RedactHarOptions): Har {
  return redactHarWithReport(har, options).har;
}

export function redactHarWithReport(har: Har, options?: RedactHarOptions): RedactHarResult {
  const mode = options?.mode ?? 'pseudonym';
  if (mode !== 'pseudonym' && mode !== 'static') {
    throw new RangeError(`Invalid redaction mode "${String(mode)}"; expected "pseudonym" or "static"`);
  }

  if (!isObj(har) || !isObj(har['log']) || !Array.isArray(har['log']['entries'])) {
    const check = validateHar(har);
    throw new HarValidationError(
      check.errors.length > 0
        ? check.errors
        : [{ instancePath: '/log/entries', keyword: 'required', message: 'entries must be an array' }],
    );
  }

  const cloned = structuredClone(har);
  const findings: HarLeakFinding[] = [];
  const salt = options?.salt ?? '';
  const scrubOpsec = options?.scrubOpsec ?? true;
  const scrubEmails = options?.scrubEmails ?? false;

  const sensitiveHeaders = new Set(DEFAULT_SENSITIVE_HEADERS);
  for (const h of options?.extraHeaders ?? []) sensitiveHeaders.add(h.toLowerCase());

  const sensitiveParams = new Set(DEFAULT_SENSITIVE_PARAMS);
  for (const p of options?.extraParams ?? []) {
    sensitiveParams.add(normalizeParamKey(p));
    sensitiveParams.add(p.toLowerCase());
  }

  const maskValue = (raw: string, tag: string): string => {
    if (!raw) return raw;
    if (mode === 'static') return '[REDACTED]';
    return `[REDACTED:${tag}:${keyedFnv64Hex(salt, tag, raw)}]`;
  };

  const maskPrivateIpv4 = (ip: string): string => {
    if (mode === 'static') return '0.0.0.0';
    const digest = keyedFnv64Hex(salt, 'ipv4', ip);
    const netIdx = Number.parseInt(digest.slice(0, 2), 16) % RFC5737_TEST_NETS.length;
    const oct4 = (Number.parseInt(digest.slice(2, 4), 16) % 254) + 1;
    return `${RFC5737_TEST_NETS[netIdx]!}.${oct4}`;
  };

  const maskPrivateIpv6 = (ip: string): string => {
    if (mode === 'static') return '2001:db8::';
    const digest = keyedFnv64Hex(salt, 'ipv6', ip.toLowerCase());
    return `2001:db8::${digest.slice(0, 4)}:${digest.slice(4, 8)}`;
  };

  const maskPrivateHost = (fullHostNoDot: string, suffix: string): string => {
    return mode === 'static'
      ? `redacted-host.${suffix}`
      : `redacted-host-${keyedFnv64Hex(salt, 'host', fullHostNoDot.toLowerCase())}.${suffix}`;
  };

  const record = (
    category: LeakCategory,
    entryIndex: number,
    location: string,
    url: string,
    detector: string,
    raw: string,
  ): void => {
    const preview = `[REDACTED:${category}:${raw.length}chars]`;
    findings.push({ category, entryIndex, location, url, detector, preview });
  };

  const scrubUrlHostOpsec = (parsed: URL, entryIndex: number, location: string, entryUrl: string): boolean => {
    if (!scrubOpsec) return false;
    const host = parsed.hostname;
    if (PRIVATE_IPV4_EXACT_RE.test(host)) {
      record('opsec-private-ip', entryIndex, location, entryUrl, 'private-ipv4', host);
      parsed.hostname = maskPrivateIpv4(host);
      return true;
    }
    if (host.startsWith('[') && host.endsWith(']')) {
      const inner = host.slice(1, -1);
      if (isPrivateOrLoopbackIpv6(inner)) {
        record('opsec-private-ip', entryIndex, location, entryUrl, 'private-ipv6-ula', inner);
        parsed.hostname = `[${maskPrivateIpv6(inner)}]`;
        return true;
      }
      return false;
    }
    const hm = PRIVATE_HOST_EXACT_RE.exec(host);
    if (hm) {
      const hostLabel = hm[1]!;
      const suffix = hm[2]!.toLowerCase();
      const trailingDot = hm[3] ?? '';
      if (!REDACTED_HOST_LABEL_RE.test(hostLabel)) {
        const cleanHost = trailingDot ? host.slice(0, -1) : host;
        record('opsec-private-ip', entryIndex, location, entryUrl, `private-hostname:${suffix}`, host);
        parsed.hostname = `${maskPrivateHost(cleanHost, suffix)}${trailingDot}`;
        return true;
      }
    }
    return false;
  };

  const MAX_RECURSION_DEPTH = 4;
  const MAX_NESTED_JSON_STRING_BYTES = 512 * 1024;

  const tryParseAndScrubSingleJson = (
    jsonStr: string,
    entryIndex: number,
    location: string,
    entryUrl: string,
    depth: number,
  ): string | null => {
    if (depth > 0 && jsonStr.length > MAX_NESTED_JSON_STRING_BYTES) {
      return null;
    }
    const t = jsonStr.trim();
    if (!((t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']')))) {
      return null;
    }
    try {
      const parsed: unknown = JSON.parse(jsonStr);
      const mutated = scrubJsonNode(
        parsed,
        sensitiveParams,
        maskValue,
        (strVal, subPath) => scrubText(strVal, entryIndex, `${location}${subPath}`, entryUrl, depth + 1),
        (key, rawVal) => {
          record('body-secret-field', entryIndex, `${location}.${key}`, entryUrl, `json-key:${key}`, rawVal);
        },
        0,
      );
      return JSON.stringify(mutated);
    } catch {
      return null;
    }
  };

  const scrubText = (text: string, entryIndex: number, location: string, entryUrl: string, depth = 0): string => {
    if (!text || isAlreadyRedacted(text) || depth > MAX_RECURSION_DEPTH) return text;
    let current = text;

    // 1. Scrub JSON object/array (or multi-line NDJSON objects/arrays)
    const wholeJson = tryParseAndScrubSingleJson(current, entryIndex, location, entryUrl, depth);
    if (wholeJson !== null) {
      current = wholeJson;
    } else if (current.includes('\n')) {
      const lines = current.split('\n');
      let anyJsonLine = false;
      const scrubbedLines = lines.map((ln, lnIdx) => {
        const hasCr = ln.endsWith('\r');
        const body = hasCr ? ln.slice(0, -1) : ln;
        const scrubbedJsonLine = tryParseAndScrubSingleJson(
          body,
          entryIndex,
          `${location}[line:${lnIdx}]`,
          entryUrl,
          depth,
        );
        if (scrubbedJsonLine !== null) {
          anyJsonLine = true;
          return hasCr ? `${scrubbedJsonLine}\r` : scrubbedJsonLine;
        }
        const sseMatch = /^(\s*data:\s*)(.+)$/.exec(body);
        if (sseMatch) {
          const scrubbedSseJson = tryParseAndScrubSingleJson(
            sseMatch[2]!,
            entryIndex,
            `${location}[sse:${lnIdx}]`,
            entryUrl,
            depth,
          );
          if (scrubbedSseJson !== null) {
            anyJsonLine = true;
            const rebuilt = `${sseMatch[1]!}${scrubbedSseJson}`;
            return hasCr ? `${rebuilt}\r` : rebuilt;
          }
        }
        return ln;
      });
      if (anyJsonLine) {
        current = scrubbedLines.join('\n');
      }
    }

    // 1b. Nested base64-encoded JSON/secret strings inside JSON fields or headers
    if (wholeJson === null && depth < MAX_RECURSION_DEPTH) {
      const nestedB64 = tryDecodeBase64TextPayload(current);
      if (nestedB64 !== null) {
        const scrubbedDecoded = scrubText(nestedB64.text, entryIndex, `${location}(base64)`, entryUrl, depth + 1);
        if (scrubbedDecoded !== nestedB64.text) {
          return encodeBase64Utf8(scrubbedDecoded, nestedB64.urlSafe, nestedB64.padded);
        }
      }
    }

    // 2. Scrub embedded URLs cleanly via URL AST (preserving valid URL syntax!)
    EMBEDDED_URL_RE.lastIndex = 0;
    current = current.replace(EMBEDDED_URL_RE, (embeddedUrl) =>
      scrubRequestUrl(
        embeddedUrl,
        sensitiveParams,
        maskValue,
        (v, loc) => scrubText(v, entryIndex, `${location}.${loc}`, entryUrl, depth + 1),
        (parsed) => scrubUrlHostOpsec(parsed, entryIndex, `${location}.host`, entryUrl),
        (param, rawVal) => {
          record('query-secret', entryIndex, `${location}?${param}`, entryUrl, `embedded-url:${param}`, rawVal);
        },
      ),
    );

    // 3. Token-scoped percent-encoded span decoding (skips http/https/ws/wss URLs and pure sentinels)
    if (depth < MAX_RECURSION_DEPTH && /%[0-9A-Fa-f]{2}/.test(current)) {
      PERCENT_SPAN_RE.lastIndex = 0;
      current = current.replace(PERCENT_SPAN_RE, (span) => {
        if (/^(?:https?|wss?):\/\//i.test(span) || isAlreadyRedacted(span)) return span;
        try {
          const decoded = decodeURIComponent(span);
          if (decoded !== span) {
            const scrubbedDecoded = scrubText(decoded, entryIndex, `${location}(decoded)`, entryUrl, depth + 1);
            if (scrubbedDecoded !== decoded) {
              return encodeURIComponent(scrubbedDecoded);
            }
          }
        } catch {
          // keep original malformed percent sequence
        }
        return span;
      });
    }

    // 4a. Linear O(N) PEM private key detector
    current = scrubPemPrivateKeys(current, (pemBlock) => {
      if (isAlreadyRedacted(pemBlock)) return pemBlock;
      record('private-key', entryIndex, location, entryUrl, 'pem-private-key', pemBlock);
      return maskValue(pemBlock, 'pem-private-key');
    });

    // 4b. Remaining inline credential detectors
    for (const det of INLINE_DETECTORS) {
      det.regex.lastIndex = 0;
      current = current.replace(det.regex, (match, group1?: string) => {
        if ((det.name === 'bearer-inline' || det.name === 'basic-inline') && group1) {
          if (isAlreadyRedacted(group1)) return match;
          if (det.name === 'basic-inline' && !isLikelyBasicAuthToken(group1)) return match;
          const scheme = det.name === 'basic-inline' ? 'Basic' : 'Bearer';
          const tag = det.name === 'basic-inline' ? 'basic' : 'bearer';
          record(det.category, entryIndex, location, entryUrl, det.name, group1);
          return `${scheme} ${maskValue(group1, tag)}`;
        }
        if (isAlreadyRedacted(match)) return match;
        record(det.category, entryIndex, location, entryUrl, det.name, match);
        return maskValue(match, det.name);
      });
    }

    // 5. OPSEC paths, private IPv6 (including ::ffff: mapped IPv4), private IPv4, and .local/.ts.net/.internal/.lan hostnames
    if (scrubOpsec) {
      HOME_PATH_RE.lastIndex = 0;
      current = current.replace(HOME_PATH_RE, (full, username: string) => {
        if (SAFE_HOME_FIXTURES.has(username.toLowerCase()) || username.toLowerCase() === 'redacted-user') {
          return full;
        }
        record('opsec-local-path', entryIndex, location, entryUrl, 'home-dir-username', full);
        return full.slice(0, full.length - username.length) + 'redacted-user';
      });

      // Run IPv6 BEFORE IPv4 so `::ffff:169.254.169.254` is redacted atomically as IPv6
      PRIVATE_IPV6_ULA_RE.lastIndex = 0;
      current = current.replace(PRIVATE_IPV6_ULA_RE, (ip) => {
        const bracketed = ip.startsWith('[') && ip.endsWith(']');
        const rawIp = bracketed ? ip.slice(1, -1).trim() : ip;
        if (!isPrivateOrLoopbackIpv6(rawIp)) return ip;
        record('opsec-private-ip', entryIndex, location, entryUrl, 'private-ipv6', rawIp);
        const masked = maskPrivateIpv6(rawIp);
        return bracketed ? `[${masked}]` : masked;
      });

      PRIVATE_IPV4_RE.lastIndex = 0;
      current = current.replace(PRIVATE_IPV4_RE, (ip) => {
        record('opsec-private-ip', entryIndex, location, entryUrl, 'private-ipv4', ip);
        return maskPrivateIpv4(ip);
      });

      PRIVATE_HOST_RE.lastIndex = 0;
      current = current.replace(PRIVATE_HOST_RE, (full, hostLabel: string, suffix: string, trailingDot?: string) => {
        if (REDACTED_HOST_LABEL_RE.test(hostLabel)) return full;
        const dot = trailingDot ?? '';
        const cleanFull = dot ? full.slice(0, -1) : full;
        record('opsec-private-ip', entryIndex, location, entryUrl, `private-hostname:${suffix}`, full);
        return `${maskPrivateHost(cleanFull, suffix.toLowerCase())}${dot}`;
      });
    }

    if (scrubEmails) {
      EMAIL_RE.lastIndex = 0;
      current = current.replace(EMAIL_RE, (email) => {
        if (email.endsWith('@example.com') || email.endsWith('@localhost')) return email;
        record('pii-email', entryIndex, location, entryUrl, 'email', email);
        return maskValue(email, 'email');
      });
    }

    return current;
  };

  cloned.log.entries.forEach((entry, entryIdx) => {
    const entryFindingsStart = findings.length;
    let originalUrl = entry.request.url;

    // 1. Scrub serverIPAddress if private IPv4 or IPv6 (including ::ffff: mapped IMDS/private IPv4)
    if (scrubOpsec && entry.serverIPAddress) {
      const rawServerIp = entry.serverIPAddress.trim();
      const bracketed = rawServerIp.startsWith('[') && rawServerIp.endsWith(']');
      const innerServerIp = bracketed ? rawServerIp.slice(1, -1).trim() : rawServerIp;
      if (PRIVATE_IPV4_EXACT_RE.test(innerServerIp)) {
        record('opsec-private-ip', entryIdx, 'serverIPAddress', originalUrl, 'private-ipv4', entry.serverIPAddress);
        entry.serverIPAddress = maskPrivateIpv4(innerServerIp);
      } else if (isPrivateOrLoopbackIpv6(innerServerIp)) {
        record('opsec-private-ip', entryIdx, 'serverIPAddress', originalUrl, 'private-ipv6-ula', entry.serverIPAddress);
        const masked = maskPrivateIpv6(innerServerIp);
        entry.serverIPAddress = bracketed ? `[${masked}]` : masked;
      }
    }

    // 2. Scrub URL credentials + private host/IP + query params + #fragment tokens directly on URL AST
    entry.request.url = scrubRequestUrl(
      entry.request.url,
      sensitiveParams,
      maskValue,
      (v, loc) => scrubText(v, entryIdx, `request.url.${loc}`, originalUrl),
      (parsed) => scrubUrlHostOpsec(parsed, entryIdx, 'request.url.host', originalUrl),
      (param, rawVal) => {
        record('query-secret', entryIdx, `request.url?${param}`, originalUrl, `url-param:${param}`, rawVal);
      },
    );
    originalUrl = entry.request.url;
    for (let fi = entryFindingsStart; fi < findings.length; fi++) {
      findings[fi]!.url = originalUrl;
    }

    for (const qs of entry.request.queryString) {
      const normKey = normalizeParamKey(qs.name);
      if (isSensitiveParamKey(qs.name, normKey, sensitiveParams) && qs.value && !isAlreadyRedacted(qs.value)) {
        record('query-secret', entryIdx, `request.queryString[${qs.name}]`, originalUrl, `query:${qs.name}`, qs.value);
        qs.value = maskValue(qs.value, 'query');
      } else if (qs.value) {
        qs.value = scrubText(qs.value, entryIdx, `request.queryString[${qs.name}]`, originalUrl);
      }
    }

    // 3. Scrub request & response cookies and headers
    scrubCookieArray(entry.request.cookies, entryIdx, 'request.cookies', originalUrl, maskValue, record);
    scrubCookieArray(entry.response.cookies, entryIdx, 'response.cookies', originalUrl, maskValue, record);
    scrubHeaderArray(
      entry.request.headers,
      sensitiveHeaders,
      entryIdx,
      'request.headers',
      originalUrl,
      maskValue,
      scrubText,
      record,
      (rawPath, hdrName) =>
        scrubRequestUrl(
          rawPath,
          sensitiveParams,
          maskValue,
          (v, loc) => scrubText(v, entryIdx, `request.headers[${hdrName}].${loc}`, originalUrl),
          (parsed) => scrubUrlHostOpsec(parsed, entryIdx, `request.headers[${hdrName}].host`, originalUrl),
          (param, rawVal) => {
            record('query-secret', entryIdx, `request.headers[${hdrName}]?${param}`, originalUrl, `h2-path:${param}`, rawVal);
          },
        ),
    );
    scrubHeaderArray(
      entry.response.headers,
      sensitiveHeaders,
      entryIdx,
      'response.headers',
      originalUrl,
      maskValue,
      scrubText,
      record,
    );

    if (entry.response.redirectURL) {
      entry.response.redirectURL = scrubRequestUrl(
        entry.response.redirectURL,
        sensitiveParams,
        maskValue,
        (v, loc) => scrubText(v, entryIdx, `response.redirectURL.${loc}`, originalUrl),
        (parsed) => scrubUrlHostOpsec(parsed, entryIdx, 'response.redirectURL.host', originalUrl),
        (param, rawVal) => {
          record('query-secret', entryIdx, `response.redirectURL?${param}`, originalUrl, `redirect:${param}`, rawVal);
        },
      );
    }

    // 4. Scrub request postData
    if (entry.request.postData) {
      const pd = entry.request.postData;
      for (const param of pd.params ?? []) {
        if (param.value) {
          const normKey = normalizeParamKey(param.name);
          if (isSensitiveParamKey(param.name, normKey, sensitiveParams) && !isAlreadyRedacted(param.value)) {
            record(
              'body-secret-field',
              entryIdx,
              `request.postData.params[${param.name}]`,
              originalUrl,
              `form-param:${param.name}`,
              param.value,
            );
            param.value = maskValue(param.value, 'param');
          } else {
            param.value = scrubText(param.value, entryIdx, `request.postData.params[${param.name}]`, originalUrl);
          }
        }
      }
      if (pd.text) {
        const beforePdText = pd.text;
        const mime = pd.mimeType.toLowerCase();
        if (mime.includes('application/x-www-form-urlencoded')) {
          pd.text = scrubFormUrlEncoded(
            pd.text,
            sensitiveParams,
            maskValue,
            (v, k) => scrubText(v, entryIdx, `request.postData.text[${k}]`, originalUrl),
            (param, rawVal) => {
              record('body-secret-field', entryIdx, `request.postData.text[${param}]`, originalUrl, `urlencoded:${param}`, rawVal);
            },
          );
        } else if (mime.includes('multipart/form-data')) {
          pd.text = scrubMultipartFormData(
            pd.text,
            pd.mimeType,
            sensitiveParams,
            maskValue,
            (v, field) => scrubText(v, entryIdx, `request.postData.multipart[${field}]`, originalUrl),
            (field, rawVal) => {
              record('body-secret-field', entryIdx, `request.postData.multipart[${field}]`, originalUrl, `multipart:${field}`, rawVal);
            },
          );
        } else {
          const b64Decoded = tryDecodeBase64TextPayload(pd.text);
          if (b64Decoded) {
            const scrubbed = scrubText(b64Decoded.text, entryIdx, 'request.postData.text(base64)', originalUrl);
            if (scrubbed !== b64Decoded.text) {
              pd.text = encodeBase64Utf8(scrubbed, b64Decoded.urlSafe, b64Decoded.padded);
            }
          } else {
            pd.text = scrubText(pd.text, entryIdx, 'request.postData.text', originalUrl);
          }
        }
        if (pd.text !== beforePdText) {
          entry.request.bodySize = new TextEncoder().encode(pd.text).byteLength;
        }
      }
    }

    // 5. Scrub response content (consistent decoded UTF-8 byte size across base64 branches)
    const content = entry.response.content;
    if (content.text) {
      if (content.encoding?.toLowerCase() === 'base64') {
        const b64 = tryDecodeBase64Utf8(content.text);
        if (b64 !== null) {
          const scrubbed = scrubText(b64.text, entryIdx, 'response.content.text(base64)', originalUrl);
          if (scrubbed !== b64.text) {
            content.text = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        }
      } else {
        const b64 = tryDecodeBase64TextPayload(content.text);
        if (b64 !== null) {
          const scrubbed = scrubText(b64.text, entryIdx, 'response.content.text(base64)', originalUrl);
          if (scrubbed !== b64.text) {
            content.text = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        } else {
          const scrubbed = scrubText(content.text, entryIdx, 'response.content.text', originalUrl);
          if (scrubbed !== content.text) {
            content.text = scrubbed;
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        }
      }
    }

    // 6. Scrub _webSocketMessages extension frames if present
    if (Array.isArray(entry._webSocketMessages)) {
      entry._webSocketMessages.forEach((wsMsg, wsIdx) => {
        if (wsMsg && typeof wsMsg.data === 'string' && wsMsg.data.length > 0) {
          const b64 = wsMsg.opcode === 2 ? tryDecodeBase64Utf8(wsMsg.data) : tryDecodeBase64TextPayload(wsMsg.data);
          if (b64) {
            const scrubbed = scrubText(b64.text, entryIdx, `_webSocketMessages[${wsIdx}].data(base64)`, originalUrl);
            if (scrubbed !== b64.text) {
              wsMsg.data = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            }
          } else {
            wsMsg.data = scrubText(wsMsg.data, entryIdx, `_webSocketMessages[${wsIdx}].data`, originalUrl);
          }
        }
      });
    }
  });

  return { har: cloned, findings };
}

function scrubCookieArray(
  cookies: HarCookie[],
  entryIdx: number,
  locPrefix: string,
  url: string,
  maskValue: (raw: string, tag: string) => string,
  record: (cat: LeakCategory, idx: number, loc: string, u: string, det: string, raw: string) => void,
): void {
  for (const c of cookies) {
    if (c.value && !isAlreadyRedacted(c.value)) {
      record('cookie', entryIdx, `${locPrefix}[${c.name}]`, url, `cookie:${c.name}`, c.value);
      c.value = maskValue(c.value, 'cookie');
    }
  }
}

function scrubHeaderArray(
  headers: HarHeader[],
  sensitiveHeaders: Set<string>,
  entryIdx: number,
  locPrefix: string,
  url: string,
  maskValue: (raw: string, tag: string) => string,
  scrubText: (text: string, idx: number, loc: string, u: string) => string,
  record: (cat: LeakCategory, idx: number, loc: string, u: string, det: string, raw: string) => void,
  scrubPathPseudoHeader?: (rawPath: string, headerName: string) => string,
): void {
  for (const h of headers) {
    const lower = h.name.toLowerCase();
    if (!h.value) continue;

    if (lower === ':path' && scrubPathPseudoHeader) {
      h.value = scrubPathPseudoHeader(h.value, h.name);
      continue;
    }

    if (lower === 'cookie') {
      h.value = h.value
        .split(';')
        .map((pair) => {
          const eq = pair.indexOf('=');
          if (eq === -1) return pair;
          const k = pair.slice(0, eq).trim();
          const v = pair.slice(eq + 1).trim();
          if (!v || isAlreadyRedacted(v)) return pair;
          record('cookie', entryIdx, `${locPrefix}[Cookie:${k}]`, url, `cookie-header:${k}`, v);
          return `${k}=${maskValue(v, 'cookie')}`;
        })
        .join('; ');
      continue;
    }

    if (lower === 'set-cookie') {
      const lines = h.value.split(/\r?\n/);
      h.value = lines
        .map((cookieLine) => {
          const segments = cookieLine.split(';');
          const first = segments[0] ?? '';
          const eq = first.indexOf('=');
          if (eq === -1) return cookieLine;
          const k = first.slice(0, eq).trim();
          const v = first.slice(eq + 1).trim();
          if (!v || isAlreadyRedacted(v)) return cookieLine;
          record('cookie', entryIdx, `${locPrefix}[Set-Cookie:${k}]`, url, `set-cookie:${k}`, v);
          return [`${k}=${maskValue(v, 'cookie')}`, ...segments.slice(1)].join(';');
        })
        .join('\n');
      continue;
    }

    if (sensitiveHeaders.has(lower)) {
      if (isAlreadyRedacted(h.value)) continue;
      const schemeMatch = /^(Bearer|Basic|Digest|Token|ApiKey)\s+(.+)$/i.exec(h.value.trim());
      if (schemeMatch) {
        const scheme = schemeMatch[1]!;
        const secret = schemeMatch[2]!;
        if (isAlreadyRedacted(secret)) continue;
        record('auth-header', entryIdx, `${locPrefix}[${h.name}]`, url, `header:${lower}`, secret);
        h.value = `${scheme} ${maskValue(secret, lower)}`;
      } else {
        record('auth-header', entryIdx, `${locPrefix}[${h.name}]`, url, `header:${lower}`, h.value);
        h.value = maskValue(h.value, lower);
      }
      continue;
    }

    h.value = scrubText(h.value, entryIdx, `${locPrefix}[${h.name}]`, url);
  }
}

function scrubRequestUrl(
  rawUrl: string,
  sensitiveParams: Set<string>,
  maskValue: (raw: string, tag: string) => string,
  scrubNonSensitiveVal: (val: string, key: string) => string,
  scrubHostOpsec: (parsed: URL) => boolean,
  onParamRedacted: (param: string, rawVal: string) => void,
): string {
  const RELATIVE_PLACEHOLDER_ORIGIN = 'http://har-kit.invalid';
  const isRelative = !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawUrl) && rawUrl.startsWith('/');
  try {
    const parsed = isRelative ? new URL(rawUrl, RELATIVE_PLACEHOLDER_ORIGIN) : new URL(rawUrl);
    let changed = scrubHostOpsec(parsed);

    if (parsed.username && parsed.username !== 'REDACTED') {
      onParamRedacted('url-username', decodeURIComponent(parsed.username));
      parsed.username = 'REDACTED';
      changed = true;
    }
    if (parsed.password && parsed.password !== 'REDACTED') {
      onParamRedacted('url-password', decodeURIComponent(parsed.password));
      parsed.password = 'REDACTED';
      changed = true;
    }

    if (parsed.pathname && parsed.pathname !== '/') {
      const decodedPath = (() => {
        try {
          return decodeURIComponent(parsed.pathname);
        } catch {
          return parsed.pathname;
        }
      })();
      const scrubbedPath = scrubNonSensitiveVal(decodedPath, 'pathname');
      if (scrubbedPath !== decodedPath) {
        parsed.pathname = scrubbedPath;
        changed = true;
      }
    }

    const entries = Array.from(parsed.searchParams.entries());
    if (entries.length > 0) {
      let queryChanged = false;
      const updated: Array<[string, string]> = [];
      for (const [key, val] of entries) {
        const normKey = normalizeParamKey(key);
        if (isSensitiveParamKey(key, normKey, sensitiveParams)) {
          if (val && !isAlreadyRedacted(val)) {
            onParamRedacted(key, val);
            updated.push([key, maskValue(val, 'query')]);
            queryChanged = true;
          } else {
            updated.push([key, val]);
          }
        } else if (val) {
          const scrubbedVal = scrubNonSensitiveVal(val, key);
          if (scrubbedVal !== val) queryChanged = true;
          updated.push([key, scrubbedVal]);
        } else {
          updated.push([key, val]);
        }
      }
      if (queryChanged) {
        for (const k of Array.from(new Set(entries.map(([key]) => key)))) {
          parsed.searchParams.delete(k);
        }
        for (const [k, v] of updated) {
          parsed.searchParams.append(k, v);
        }
        changed = true;
      }
    }

    if (parsed.hash && parsed.hash.length > 1) {
      const rawHash = parsed.hash.slice(1);
      let scrubbedHash = rawHash;
      if (rawHash.includes('=')) {
        scrubbedHash = scrubFormUrlEncoded(
          rawHash,
          sensitiveParams,
          maskValue,
          (v, k) => scrubNonSensitiveVal(v, `hash.${k}`),
          (param, rawVal) => onParamRedacted(`#${param}`, rawVal),
          'fragment',
        );
      } else {
        scrubbedHash = scrubNonSensitiveVal(rawHash, 'hash');
      }
      if (scrubbedHash !== rawHash) {
        parsed.hash = `#${scrubbedHash}`;
        changed = true;
      }
    }

    if (!changed) return rawUrl;
    const rendered = parsed.toString();
    return isRelative && rendered.startsWith(RELATIVE_PLACEHOLDER_ORIGIN)
      ? rendered.slice(RELATIVE_PLACEHOLDER_ORIGIN.length)
      : rendered;
  } catch {
    return rawUrl;
  }
}

function scrubFormUrlEncoded(
  body: string,
  sensitiveParams: Set<string>,
  maskValue: (raw: string, tag: string) => string,
  scrubNonSensitiveVal: (val: string, key: string) => string,
  onParamRedacted: (param: string, rawVal: string) => void,
  maskTag = 'form',
): string {
  const params = new URLSearchParams(body);
  const entries = Array.from(params.entries());
  let changed = false;
  const updated: Array<[string, string]> = [];

  for (const [key, val] of entries) {
    const normKey = normalizeParamKey(key);
    if (isSensitiveParamKey(key, normKey, sensitiveParams)) {
      if (val && !isAlreadyRedacted(val)) {
        onParamRedacted(key, val);
        updated.push([key, maskValue(val, maskTag)]);
        changed = true;
      } else {
        updated.push([key, val]);
      }
    } else if (val) {
      const scrubbed = scrubNonSensitiveVal(val, key);
      if (scrubbed !== val) changed = true;
      updated.push([key, scrubbed]);
    } else {
      updated.push([key, val]);
    }
  }

  if (!changed) return body;
  const out = new URLSearchParams();
  for (const [k, v] of updated) out.append(k, v);
  return out.toString();
}

function scrubMultipartFormData(
  body: string,
  mimeType: string,
  sensitiveParams: Set<string>,
  maskValue: (raw: string, tag: string) => string,
  scrubNonSensitiveVal: (val: string, field: string) => string,
  onFieldRedacted: (field: string, rawVal: string) => void,
): string {
  const bMatch = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(mimeType);
  const boundary = bMatch?.[1] ?? bMatch?.[2];
  if (!boundary) {
    return scrubNonSensitiveVal(body, 'raw');
  }
  const delim = `--${boundary}`;
  const parts = body.split(delim);
  if (parts.length < 3) return scrubNonSensitiveVal(body, 'raw');

  const rebuilt = parts.map((part, idx) => {
    if (idx === 0 || part.startsWith('--')) return part;
    const sepMatch = /\r?\n\r?\n/.exec(part);
    if (!sepMatch) return part;
    const headerBlock = part.slice(0, sepMatch.index);
    const sep = sepMatch[0];
    let rest = part.slice(sepMatch.index + sep.length);
    const trailingNl = /\r?\n$/.exec(rest)?.[0] ?? '';
    if (trailingNl) rest = rest.slice(0, -trailingNl.length);

    const nameMatch = /\bname=(?:"([^"]+)"|'([^']+)'|([^;\r\n\s]+))/i.exec(headerBlock);
    const fieldName = nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? `part_${idx}`;
    const normKey = normalizeParamKey(fieldName);

    let newVal = rest;
    if (isSensitiveParamKey(fieldName, normKey, sensitiveParams) && rest && !isAlreadyRedacted(rest)) {
      onFieldRedacted(fieldName, rest);
      newVal = maskValue(rest, 'multipart');
    } else if (rest) {
      newVal = scrubNonSensitiveVal(rest, fieldName);
    }
    return `${headerBlock}${sep}${newVal}${trailingNl}`;
  });

  return rebuilt.join(delim);
}

const MAX_JSON_TREE_DEPTH = 64;

function scrubJsonNode(
  node: unknown,
  sensitiveKeys: Set<string>,
  maskValue: (raw: string, tag: string) => string,
  scrubStringVal: (val: string, subPath: string) => string,
  onRedacted: (key: string, rawVal: string) => void,
  treeDepth: number,
): unknown {
  if (treeDepth > MAX_JSON_TREE_DEPTH) {
    return node;
  }
  if (typeof node === 'string') {
    return scrubStringVal(node, '');
  }
  if (Array.isArray(node)) {
    return node.map((item) => scrubJsonNode(item, sensitiveKeys, maskValue, scrubStringVal, onRedacted, treeDepth + 1));
  }
  if (typeof node === 'object' && node !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node)) {
      const normalizedKey = normalizeParamKey(k);
      let newVal: unknown;
      if (
        isSensitiveParamKey(k, normalizedKey, sensitiveKeys) &&
        typeof v === 'string' &&
        v.length > 0 &&
        !isAlreadyRedacted(v)
      ) {
        onRedacted(k, v);
        newVal = maskValue(v, 'json');
      } else if (typeof v === 'string' && v.length > 0) {
        newVal = scrubStringVal(v, `.${k}`);
      } else {
        newVal = scrubJsonNode(v, sensitiveKeys, maskValue, scrubStringVal, onRedacted, treeDepth + 1);
      }
      Object.defineProperty(out, k, {
        value: newVal,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return out;
  }
  return node;
}

interface DecodedBase64 {
  text: string;
  urlSafe: boolean;
  padded: boolean;
}

function tryDecodeBase64Utf8(b64: string): DecodedBase64 | null {
  try {
    const clean = b64.replace(/\s+/g, '');
    if (clean.length < 4) return null;
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(clean)) return null;
    const urlSafe = clean.includes('-') || clean.includes('_');
    const padded = clean.endsWith('=');
    const std = clean.replace(/-/g, '+').replace(/_/g, '/');
    const unpadded = std.replace(/=+$/, '');
    if (unpadded.length % 4 === 1) return null;
    const padLen = (4 - (unpadded.length % 4)) % 4;
    const ready = unpadded + '='.repeat(padLen);

    let bytes: Uint8Array;
    if (typeof Buffer !== 'undefined') {
      bytes = new Uint8Array(Buffer.from(ready, 'base64'));
    } else {
      const bin = atob(ready);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
    }
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return { text: decoded, urlSafe, padded: padded || padLen === 0 };
  } catch {
    return null;
  }
}

function tryDecodeBase64TextPayload(candidate: string): DecodedBase64 | null {
  const trimmed = candidate.trim();
  if (trimmed.length < 16 || /\s/.test(trimmed)) return null;
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.includes('&') || trimmed.startsWith('http')) {
    return null;
  }
  const decoded = tryDecodeBase64Utf8(trimmed);
  if (!decoded) return null;
  for (let i = 0; i < decoded.text.length; i++) {
    const c = decoded.text.charCodeAt(i);
    if ((c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) || c === 0x7f) {
      return null;
    }
  }
  return decoded;
}

function encodeBase64Utf8(text: string, urlSafe = false, padded = true): string {
  const bytes = new TextEncoder().encode(text);
  let out: string;
  if (typeof Buffer !== 'undefined') {
    out = Buffer.from(bytes).toString('base64');
  } else {
    const CHUNK = 0x8000;
    const parts: string[] = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      const slice = bytes.subarray(i, i + CHUNK);
      parts.push(String.fromCharCode(...slice));
    }
    out = btoa(parts.join(''));
  }
  if (urlSafe) {
    out = out.replace(/\+/g, '-').replace(/\//g, '_');
  }
  if (!padded) {
    out = out.replace(/=+$/, '');
  }
  return out;
}

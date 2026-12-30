import type { Har, HarCookie, HarHeader, HarLeakFinding, LeakCategory, RedactHarOptions } from './types.js';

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
]);

const DEFAULT_SENSITIVE_PARAMS = new Set([
  'access_token',
  'refresh_token',
  'id_token',
  'api_key',
  'apikey',
  'client_secret',
  'password',
  'passwd',
  'secret',
  'token',
  'auth_token',
  'session_token',
  'private_key',
  'code',
  'sig',
  'signature',
  'x-amz-signature',
  'x-amz-credential',
  'x-amz-security-token',
  'x-goog-signature',
]);

const COOKIE_ATTR_FLAGS = new Set([
  'path',
  'domain',
  'expires',
  'max-age',
  'secure',
  'httponly',
  'samesite',
  'priority',
  'partitioned',
]);

const SAFE_HOME_FIXTURES = new Set(['runner', 'root', 'ubuntu', 'debian', 'node', 'app', 'user', 'alice', 'bob', 'example']);

interface InlineDetector {
  name: string;
  category: LeakCategory;
  regex: RegExp;
}

const INLINE_DETECTORS: InlineDetector[] = [
  {
    name: 'pem-private-key',
    category: 'private-key',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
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
    regex: /\bsk-(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    name: 'github-token',
    category: 'api-key',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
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
    regex: /\bBearer\s+([A-Za-z0-9._~+/-]{16,}=*)/gi,
  },
];

const HOME_PATH_RE = /(?:\b[A-Za-z]:\\Users\\|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/]|$)/g;
const PRIVATE_IP_RE =
  /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b/g;

const FNV_OFFSET_32 = 0x811c9dc5;

function fnv1a32Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_32;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i]!;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

export interface RedactHarResult {
  har: Har;
  findings: HarLeakFinding[];
}

/**
 * Audits an unredacted HAR 1.2 archive for secrets, tokens, cookies, and OPSEC leaks
 * without mutating the input object.
 */
export function scanHarLeaks(har: Har, options?: RedactHarOptions): HarLeakFinding[] {
  return redactHarWithReport(har, options).findings;
}

/**
 * Returns a deep-cloned, deterministically sanitized HAR 1.2 archive that remains
 * 100% structurally valid (preserving cookie names/flags, URL + queryString parity,
 * and base64-encoded body framing).
 */
export function redactHar(har: Har, options?: RedactHarOptions): Har {
  return redactHarWithReport(har, options).har;
}

export function redactHarWithReport(har: Har, options?: RedactHarOptions): RedactHarResult {
  const cloned = structuredClone(har);
  const findings: HarLeakFinding[] = [];
  const mode = options?.mode ?? 'pseudonym';
  const salt = options?.salt ?? '';
  const scrubOpsec = options?.scrubOpsec ?? true;
  const scrubEmails = options?.scrubEmails ?? false;

  const sensitiveHeaders = new Set(DEFAULT_SENSITIVE_HEADERS);
  for (const h of options?.extraHeaders ?? []) sensitiveHeaders.add(h.toLowerCase());

  const sensitiveParams = new Set(DEFAULT_SENSITIVE_PARAMS);
  for (const p of options?.extraParams ?? []) sensitiveParams.add(p.toLowerCase());

  const maskValue = (raw: string, tag: string): string => {
    if (!raw) return raw;
    if (mode === 'static') return '[REDACTED]';
    return `[REDACTED:${tag}:${fnv1a32Hex(`${salt}\0${tag}\0${raw}`)}]`;
  };

  const record = (
    category: LeakCategory,
    entryIndex: number,
    location: string,
    url: string,
    detector: string,
    raw: string,
  ): void => {
    const preview = raw.length <= 8 ? '***' : `${raw.slice(0, 4)}…(${raw.length} chars)`;
    findings.push({ category, entryIndex, location, url, detector, preview });
  };

  const scrubText = (text: string, entryIndex: number, location: string, entryUrl: string): string => {
    let current = text;

    // If valid JSON object/array, recursively scrub sensitive keys first
    const trimmed = current.trim();
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try {
        const parsed: unknown = JSON.parse(current);
        const mutated = scrubJsonNode(parsed, sensitiveParams, maskValue, (key, rawVal) => {
          record('body-secret-field', entryIndex, `${location}.${key}`, entryUrl, `json-key:${key}`, rawVal);
        });
        current = JSON.stringify(mutated);
      } catch {
        // Fall through to inline pattern scrubbing
      }
    }

    for (const det of INLINE_DETECTORS) {
      det.regex.lastIndex = 0;
      current = current.replace(det.regex, (match, group1?: string) => {
        if (det.name === 'bearer-inline' && group1) {
          if (group1.startsWith('[REDACTED')) return match;
          record(det.category, entryIndex, location, entryUrl, det.name, group1);
          return `Bearer ${maskValue(group1, 'bearer')}`;
        }
        if (match.includes('[REDACTED')) return match;
        record(det.category, entryIndex, location, entryUrl, det.name, match);
        return maskValue(match, det.name);
      });
    }

    if (scrubOpsec) {
      HOME_PATH_RE.lastIndex = 0;
      current = current.replace(HOME_PATH_RE, (full, username: string) => {
        if (SAFE_HOME_FIXTURES.has(username.toLowerCase()) || username.toLowerCase().startsWith('redacted')) {
          return full;
        }
        record('opsec-local-path', entryIndex, location, entryUrl, 'home-dir-username', full);
        return full.slice(0, full.length - username.length) + 'redacted-user';
      });

      PRIVATE_IP_RE.lastIndex = 0;
      current = current.replace(PRIVATE_IP_RE, (ip) => {
        record('opsec-private-ip', entryIndex, location, entryUrl, 'private-ipv4', ip);
        return mode === 'static' ? '0.0.0.0' : `10.255.255.${Number.parseInt(fnv1a32Hex(ip).slice(0, 2), 16) % 254 + 1}`;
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
    const originalUrl = entry.request.url;

    // 1. Scrub serverIPAddress if private IP
    if (scrubOpsec && entry.serverIPAddress) {
      PRIVATE_IP_RE.lastIndex = 0;
      if (PRIVATE_IP_RE.test(entry.serverIPAddress)) {
        record('opsec-private-ip', entryIdx, 'serverIPAddress', originalUrl, 'private-ipv4', entry.serverIPAddress);
        entry.serverIPAddress = '0.0.0.0';
      }
    }

    // 2. Scrub URL credentials + sensitive query params while keeping request.queryString synchronized
    entry.request.url = scrubRequestUrl(entry.request.url, sensitiveParams, maskValue, (param, rawVal) => {
      record('query-secret', entryIdx, `request.url?${param}`, originalUrl, `url-param:${param}`, rawVal);
    });

    for (const qs of entry.request.queryString) {
      if (sensitiveParams.has(qs.name.toLowerCase()) && qs.value && !qs.value.startsWith('[REDACTED')) {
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
        (param, rawVal) => {
          record('query-secret', entryIdx, `response.redirectURL?${param}`, originalUrl, `redirect:${param}`, rawVal);
        },
      );
    }

    // 4. Scrub request postData (params & text, including application/x-www-form-urlencoded)
    if (entry.request.postData) {
      const pd = entry.request.postData;
      for (const param of pd.params ?? []) {
        if (param.value) {
          if (sensitiveParams.has(param.name.toLowerCase()) && !param.value.startsWith('[REDACTED')) {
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
        if (pd.mimeType.toLowerCase().includes('application/x-www-form-urlencoded')) {
          pd.text = scrubFormUrlEncoded(pd.text, sensitiveParams, maskValue, (param, rawVal) => {
            record('body-secret-field', entryIdx, `request.postData.text[${param}]`, originalUrl, `urlencoded:${param}`, rawVal);
          });
        }
        pd.text = scrubText(pd.text, entryIdx, 'request.postData.text', originalUrl);
        entry.request.bodySize = new TextEncoder().encode(pd.text).byteLength;
      }
    }

    // 5. Scrub response content (plain text/JSON and base64-encoded JSON/text)
    const content = entry.response.content;
    if (content.text) {
      if (content.encoding?.toLowerCase() === 'base64') {
        const decoded = tryDecodeBase64Utf8(content.text);
        if (decoded !== null) {
          const scrubbed = scrubText(decoded, entryIdx, 'response.content.text(base64)', originalUrl);
          if (scrubbed !== decoded) {
            content.text = encodeBase64Utf8(scrubbed);
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        }
      } else {
        const scrubbed = scrubText(content.text, entryIdx, 'response.content.text', originalUrl);
        if (scrubbed !== content.text) {
          content.text = scrubbed;
          content.size = new TextEncoder().encode(scrubbed).byteLength;
        }
      }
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
    if (c.value && !c.value.startsWith('[REDACTED')) {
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
): void {
  for (const h of headers) {
    const lower = h.name.toLowerCase();
    if (!h.value) continue;

    if (lower === 'cookie') {
      h.value = h.value
        .split(';')
        .map((pair) => {
          const eq = pair.indexOf('=');
          if (eq === -1) return pair;
          const k = pair.slice(0, eq).trim();
          const v = pair.slice(eq + 1).trim();
          if (!v || v.startsWith('[REDACTED')) return pair;
          record('cookie', entryIdx, `${locPrefix}[Cookie:${k}]`, url, `cookie-header:${k}`, v);
          return `${k}=${maskValue(v, 'cookie')}`;
        })
        .join('; ');
      continue;
    }

    if (lower === 'set-cookie') {
      const segments = h.value.split(';');
      const first = segments[0] ?? '';
      const eq = first.indexOf('=');
      if (eq !== -1) {
        const k = first.slice(0, eq).trim();
        const v = first.slice(eq + 1).trim();
        if (v && !v.startsWith('[REDACTED')) {
          record('cookie', entryIdx, `${locPrefix}[Set-Cookie:${k}]`, url, `set-cookie:${k}`, v);
          const preservedAttrs = segments.slice(1).map((seg) => {
            const attrEq = seg.indexOf('=');
            const attrName = (attrEq === -1 ? seg : seg.slice(0, attrEq)).trim().toLowerCase();
            return COOKIE_ATTR_FLAGS.has(attrName) ? seg : seg;
          });
          h.value = [`${k}=${maskValue(v, 'cookie')}`, ...preservedAttrs].join(';');
        }
      }
      continue;
    }

    if (sensitiveHeaders.has(lower)) {
      if (h.value.includes('[REDACTED')) continue;
      const schemeMatch = /^(Bearer|Basic|Digest|Token|ApiKey)\s+(.+)$/i.exec(h.value.trim());
      if (schemeMatch) {
        const scheme = schemeMatch[1]!;
        const secret = schemeMatch[2]!;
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
  onParamRedacted: (param: string, rawVal: string) => void,
): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.password) {
      onParamRedacted('url-password', parsed.password);
      parsed.password = 'REDACTED';
    }
    let changed = false;
    const keys = Array.from(new Set(Array.from(parsed.searchParams.keys())));
    for (const key of keys) {
      if (sensitiveParams.has(key.toLowerCase())) {
        const vals = parsed.searchParams.getAll(key);
        parsed.searchParams.delete(key);
        for (const v of vals) {
          if (v && !v.startsWith('[REDACTED')) {
            onParamRedacted(key, v);
            parsed.searchParams.append(key, maskValue(v, 'query'));
            changed = true;
          } else {
            parsed.searchParams.append(key, v);
          }
        }
      }
    }
    return changed || parsed.password === 'REDACTED' ? parsed.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

function scrubFormUrlEncoded(
  body: string,
  sensitiveParams: Set<string>,
  maskValue: (raw: string, tag: string) => string,
  onParamRedacted: (param: string, rawVal: string) => void,
): string {
  const params = new URLSearchParams(body);
  let changed = false;
  const keys = Array.from(new Set(Array.from(params.keys())));
  for (const key of keys) {
    if (sensitiveParams.has(key.toLowerCase())) {
      const vals = params.getAll(key);
      params.delete(key);
      for (const v of vals) {
        if (v && !v.startsWith('[REDACTED')) {
          onParamRedacted(key, v);
          params.append(key, maskValue(v, 'form'));
          changed = true;
        } else {
          params.append(key, v);
        }
      }
    }
  }
  return changed ? params.toString() : body;
}

function scrubJsonNode(
  node: unknown,
  sensitiveKeys: Set<string>,
  maskValue: (raw: string, tag: string) => string,
  onRedacted: (key: string, rawVal: string) => void,
): unknown {
  if (Array.isArray(node)) {
    return node.map((item) => scrubJsonNode(item, sensitiveKeys, maskValue, onRedacted));
  }
  if (typeof node === 'object' && node !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node)) {
      const normalizedKey = k.toLowerCase().replace(/-/g, '_');
      if (sensitiveKeys.has(normalizedKey) || sensitiveKeys.has(k.toLowerCase())) {
        if (typeof v === 'string' && v.length > 0 && !v.startsWith('[REDACTED')) {
          onRedacted(k, v);
          out[k] = maskValue(v, 'json');
          continue;
        }
      }
      out[k] = scrubJsonNode(v, sensitiveKeys, maskValue, onRedacted);
    }
    return out;
  }
  return node;
}

function tryDecodeBase64Utf8(b64: string): string | null {
  try {
    const clean = b64.replace(/\s+/g, '');
    if (clean.length === 0 || clean.length % 4 !== 0) return null;
    const bin = atob(clean);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return decoded;
  } catch {
    return null;
  }
}

function encodeBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

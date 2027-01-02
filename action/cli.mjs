#!/usr/bin/env node

// src/cli.ts
import { randomBytes } from "node:crypto";
import { realpathSync } from "node:fs";
import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// src/validate.ts
var ISO_8601_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):?(\d{2}))$/;
var SUPPORTED_HAR_VERSIONS = /* @__PURE__ */ new Set(["1.1", "1.2"]);
function own(obj, key) {
  return Object.hasOwn(obj, key) ? obj[key] : void 0;
}
var HarValidationError = class extends Error {
  errors;
  constructor(errors) {
    const first = errors[0];
    super(
      first ? `Invalid HAR 1.2 (${first.instancePath || "/"}: ${first.message})` : "Invalid HAR 1.2 document"
    );
    this.name = "HarValidationError";
    this.errors = errors;
  }
};
function validateHar(input) {
  const errors = [];
  if (!isObj(input)) {
    return {
      valid: false,
      errors: [{ instancePath: "", keyword: "type", message: "HAR root must be an object" }]
    };
  }
  const log = own(input, "log");
  if (!isObj(log)) {
    errors.push({ instancePath: "/log", keyword: "required", message: 'Missing required "log" object' });
    return { valid: false, errors };
  }
  validateLogInternal(log, "/log", errors);
  return { valid: errors.length === 0, errors };
}
function validateLogInternal(log, basePath, errors) {
  if (!isObj(log)) {
    errors.push({ instancePath: basePath, keyword: "type", message: "log must be an object" });
    return;
  }
  const ver = reqString(log, "version", basePath, errors, true);
  if (ver !== void 0 && !SUPPORTED_HAR_VERSIONS.has(ver)) {
    errors.push({
      instancePath: `${basePath}/version`,
      keyword: "enum",
      message: `Unsupported HAR version "${ver}"; expected "1.2" or "1.1"`
    });
  }
  validateCreatorInternal(own(log, "creator"), `${basePath}/creator`, errors, true);
  const browserVal = own(log, "browser");
  if (browserVal !== void 0) {
    validateCreatorInternal(browserVal, `${basePath}/browser`, errors, false);
  }
  optString(log, "comment", basePath, errors);
  const pagesVal = own(log, "pages");
  const hasPages = pagesVal !== void 0;
  const pageIds = /* @__PURE__ */ new Set();
  if (hasPages) {
    if (!Array.isArray(pagesVal)) {
      errors.push({ instancePath: `${basePath}/pages`, keyword: "type", message: "pages must be an array" });
    } else {
      pagesVal.forEach((page, idx) => {
        const pPath = `${basePath}/pages/${idx}`;
        const id = validatePageInternal(page, pPath, errors);
        if (id) pageIds.add(id);
      });
    }
  }
  const entriesVal = own(log, "entries");
  if (!Array.isArray(entriesVal)) {
    errors.push({ instancePath: `${basePath}/entries`, keyword: "required", message: "entries must be an array" });
  } else {
    entriesVal.forEach((entry, idx) => {
      const entryPath = `${basePath}/entries/${idx}`;
      validateEntryInternal(entry, entryPath, errors);
      if (isObj(entry)) {
        const pageref = own(entry, "pageref");
        if (pageref !== void 0) {
          if (typeof pageref !== "string" || pageref.trim().length === 0) {
            errors.push({
              instancePath: `${entryPath}/pageref`,
              keyword: "type",
              message: "pageref must be a non-empty string when present"
            });
          } else if (hasPages && Array.isArray(pagesVal) && !pageIds.has(pageref)) {
            errors.push({
              instancePath: `${entryPath}/pageref`,
              keyword: "reference",
              message: `pageref "${pageref}" does not match any id in log.pages`
            });
          }
        }
      }
    });
  }
}
function validatePageInternal(page, pPath, errors) {
  if (!isObj(page)) {
    errors.push({ instancePath: pPath, keyword: "type", message: "page must be an object" });
    return void 0;
  }
  validateIsoDate(own(page, "startedDateTime"), `${pPath}/startedDateTime`, errors);
  const id = reqString(page, "id", pPath, errors, true);
  reqString(page, "title", pPath, errors, false);
  validatePageTimingsInternal(own(page, "pageTimings"), `${pPath}/pageTimings`, errors);
  optString(page, "comment", pPath, errors);
  return id;
}
function validatePageTimingsInternal(pt, ptPath, errors) {
  if (!isObj(pt)) {
    errors.push({
      instancePath: ptPath,
      keyword: "required",
      message: "pageTimings must be an object"
    });
    return;
  }
  optNullableMinNumber(pt, "onContentLoad", -1, ptPath, errors);
  optNullableMinNumber(pt, "onLoad", -1, ptPath, errors);
  optString(pt, "comment", ptPath, errors);
}
function validateCreatorInternal(val, path, errors, required) {
  if (!isObj(val)) {
    if (required || val !== void 0) {
      errors.push({ instancePath: path, keyword: "type", message: "Expected creator/browser object" });
    }
    return;
  }
  reqString(val, "name", path, errors, true);
  reqString(val, "version", path, errors, true);
  optString(val, "comment", path, errors);
}
function validateCacheInternal(cache, cPath, errors) {
  if (!isObj(cache)) {
    errors.push({ instancePath: cPath, keyword: "required", message: "cache must be an object" });
    return;
  }
  validateCacheState(own(cache, "beforeRequest"), `${cPath}/beforeRequest`, errors);
  validateCacheState(own(cache, "afterRequest"), `${cPath}/afterRequest`, errors);
  optString(cache, "comment", cPath, errors);
}
function validateTimingsInternal(t, tPath, errors) {
  if (!isObj(t)) {
    errors.push({ instancePath: tPath, keyword: "required", message: "timings must be an object" });
    return;
  }
  optNullableMinNumber(t, "blocked", -1, tPath, errors);
  optNullableMinNumber(t, "dns", -1, tPath, errors);
  optNullableMinNumber(t, "connect", -1, tPath, errors);
  reqMinNumber(t, "send", -1, tPath, errors);
  reqMinNumber(t, "wait", -1, tPath, errors);
  reqMinNumber(t, "receive", -1, tPath, errors);
  optNullableMinNumber(t, "ssl", -1, tPath, errors);
  optString(t, "comment", tPath, errors);
}
function validateEntryInternal(val, path, errors) {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "entry must be an object" });
    return;
  }
  validateIsoDate(own(val, "startedDateTime"), `${path}/startedDateTime`, errors);
  reqMinNumber(val, "time", 0, path, errors);
  validateRequestInternal(own(val, "request"), `${path}/request`, errors);
  validateResponseInternal(own(val, "response"), `${path}/response`, errors);
  validateCacheInternal(own(val, "cache"), `${path}/cache`, errors);
  validateTimingsInternal(own(val, "timings"), `${path}/timings`, errors);
  optString(val, "serverIPAddress", path, errors);
  optString(val, "connection", path, errors);
  optString(val, "comment", path, errors);
  const wsMsgs = own(val, "_webSocketMessages");
  if (wsMsgs !== void 0) {
    const wsPath = `${path}/_webSocketMessages`;
    if (!Array.isArray(wsMsgs)) {
      errors.push({ instancePath: wsPath, keyword: "type", message: "_webSocketMessages must be an array" });
    } else {
      wsMsgs.forEach((m, idx) => {
        const mPath = `${wsPath}/${idx}`;
        if (!isObj(m)) {
          errors.push({ instancePath: mPath, keyword: "type", message: "WebSocket message must be an object" });
          return;
        }
        reqString(m, "type", mPath, errors, true);
        reqMinNumber(m, "time", 0, mPath, errors);
        const op = own(m, "opcode");
        if (typeof op !== "number" || !Number.isInteger(op)) {
          errors.push({ instancePath: `${mPath}/opcode`, keyword: "type", message: "opcode must be an integer" });
        }
        reqString(m, "data", mPath, errors, false);
      });
    }
  }
}
function validatePostDataInternal(pd, pdPath, errors) {
  if (!isObj(pd)) {
    errors.push({ instancePath: pdPath, keyword: "type", message: "postData must be an object" });
    return;
  }
  reqString(pd, "mimeType", pdPath, errors, false);
  optString(pd, "text", pdPath, errors);
  optString(pd, "comment", pdPath, errors);
  const params = own(pd, "params");
  if (params !== void 0) {
    if (!Array.isArray(params)) {
      errors.push({ instancePath: `${pdPath}/params`, keyword: "type", message: "postData.params must be an array" });
    } else {
      params.forEach((p, idx) => {
        const pPath = `${pdPath}/params/${idx}`;
        if (!isObj(p)) {
          errors.push({ instancePath: pPath, keyword: "type", message: "param must be an object" });
          return;
        }
        reqString(p, "name", pPath, errors, false);
        optString(p, "value", pPath, errors);
        optString(p, "fileName", pPath, errors);
        optString(p, "contentType", pPath, errors);
        optString(p, "comment", pPath, errors);
      });
    }
  }
}
function validateRequestInternal(val, path, errors) {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "request must be an object" });
    return;
  }
  reqString(val, "method", path, errors, true);
  reqString(val, "url", path, errors, true);
  reqString(val, "httpVersion", path, errors, false);
  validateCookies(own(val, "cookies"), `${path}/cookies`, errors);
  validateNameValues(own(val, "headers"), `${path}/headers`, errors, true);
  validateNameValues(own(val, "queryString"), `${path}/queryString`, errors, false);
  const pd = own(val, "postData");
  if (pd !== void 0) {
    validatePostDataInternal(pd, `${path}/postData`, errors);
  }
  reqMinNumber(val, "headersSize", -1, path, errors);
  reqMinNumber(val, "bodySize", -1, path, errors);
  optString(val, "comment", path, errors);
}
function validateContentInternal(content, cPath, errors) {
  if (!isObj(content)) {
    errors.push({ instancePath: cPath, keyword: "required", message: "content must be an object" });
    return;
  }
  reqMinNumber(content, "size", -1, cPath, errors);
  const comp = own(content, "compression");
  if (comp !== void 0 && (typeof comp !== "number" || !Number.isFinite(comp))) {
    errors.push({ instancePath: `${cPath}/compression`, keyword: "type", message: "compression must be a number" });
  }
  reqString(content, "mimeType", cPath, errors, false);
  optString(content, "text", cPath, errors);
  optString(content, "encoding", cPath, errors);
  optString(content, "comment", cPath, errors);
}
function validateResponseInternal(val, path, errors) {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "response must be an object" });
    return;
  }
  const status = own(val, "status");
  if (typeof status !== "number" || !Number.isInteger(status)) {
    errors.push({ instancePath: `${path}/status`, keyword: "type", message: "status must be an integer" });
  } else if (status < 0 || status > 599) {
    errors.push({
      instancePath: `${path}/status`,
      keyword: "range",
      message: "status must be between 0 and 599"
    });
  }
  reqString(val, "statusText", path, errors, false);
  reqString(val, "httpVersion", path, errors, false);
  validateCookies(own(val, "cookies"), `${path}/cookies`, errors);
  validateNameValues(own(val, "headers"), `${path}/headers`, errors, true);
  reqString(val, "redirectURL", path, errors, false);
  reqMinNumber(val, "headersSize", -1, path, errors);
  reqMinNumber(val, "bodySize", -1, path, errors);
  validateContentInternal(own(val, "content"), `${path}/content`, errors);
  optString(val, "comment", path, errors);
}
function validateCookieItem(c, cPath, errors) {
  if (!isObj(c)) {
    errors.push({ instancePath: cPath, keyword: "type", message: "cookie must be an object" });
    return;
  }
  reqString(c, "name", cPath, errors, true);
  reqString(c, "value", cPath, errors, false);
  optString(c, "path", cPath, errors);
  optString(c, "domain", cPath, errors);
  optString(c, "sameSite", cPath, errors);
  optString(c, "comment", cPath, errors);
  const expires = own(c, "expires");
  if (expires !== void 0 && expires !== null && typeof expires !== "string") {
    errors.push({ instancePath: `${cPath}/expires`, keyword: "type", message: "cookie.expires must be a string or null" });
  }
  const httpOnly = own(c, "httpOnly");
  if (httpOnly !== void 0 && typeof httpOnly !== "boolean") {
    errors.push({ instancePath: `${cPath}/httpOnly`, keyword: "type", message: "cookie.httpOnly must be a boolean" });
  }
  const secure = own(c, "secure");
  if (secure !== void 0 && typeof secure !== "boolean") {
    errors.push({ instancePath: `${cPath}/secure`, keyword: "type", message: "cookie.secure must be a boolean" });
  }
}
function validateCookies(val, path, errors) {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "cookies must be an array" });
    return;
  }
  val.forEach((c, idx) => {
    validateCookieItem(c, `${path}/${idx}`, errors);
  });
}
function validateNameValueItem(nv, nvPath, errors, nonEmptyName) {
  if (!isObj(nv)) {
    errors.push({ instancePath: nvPath, keyword: "type", message: "Entry must be an object" });
    return;
  }
  reqString(nv, "name", nvPath, errors, nonEmptyName);
  reqString(nv, "value", nvPath, errors, false);
  optString(nv, "comment", nvPath, errors);
}
function validateNameValues(val, path, errors, nonEmptyName) {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "Expected array of { name, value } pairs" });
    return;
  }
  val.forEach((nv, idx) => {
    validateNameValueItem(nv, `${path}/${idx}`, errors, nonEmptyName);
  });
}
function validateCacheState(val, path, errors) {
  if (val === void 0 || val === null) return;
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "cache entry must be an object or null" });
    return;
  }
  const expires = own(val, "expires");
  if (expires !== void 0) {
    validateIsoDate(expires, `${path}/expires`, errors);
  }
  validateIsoDate(own(val, "lastAccess"), `${path}/lastAccess`, errors);
  reqString(val, "eTag", path, errors, false);
  reqMinNumber(val, "hitCount", 0, path, errors);
  optString(val, "comment", path, errors);
}
function isValidCalendarDateTime(val) {
  const m = ISO_8601_RE.exec(val);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour > 23 || minute > 59 || second > 60) return false;
  if (m[8] !== void 0) {
    const tzH = Number(m[9]);
    const tzM = Number(m[10]);
    if (tzH > 23 || tzM > 59) return false;
  }
  const probe = new Date(Date.UTC(year, month - 1, day));
  return probe.getUTCFullYear() === year && probe.getUTCMonth() === month - 1 && probe.getUTCDate() === day;
}
function validateIsoDate(val, path, errors) {
  if (typeof val !== "string" || !isValidCalendarDateTime(val)) {
    errors.push({
      instancePath: path,
      keyword: "format",
      message: "Expected valid ISO-8601 date-time string"
    });
  }
}
function reqString(obj, key, basePath, errors, nonEmpty) {
  const val = own(obj, key);
  if (typeof val !== "string") {
    errors.push({ instancePath: `${basePath}/${key}`, keyword: "type", message: `"${key}" must be a string` });
    return void 0;
  }
  if (nonEmpty && val.trim().length === 0) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: "minLength",
      message: `"${key}" must not be empty`
    });
    return void 0;
  }
  return val;
}
function optString(obj, key, basePath, errors) {
  const val = own(obj, key);
  if (val !== void 0 && typeof val !== "string") {
    errors.push({ instancePath: `${basePath}/${key}`, keyword: "type", message: `"${key}" must be a string` });
  }
}
function reqMinNumber(obj, key, min, basePath, errors) {
  const val = own(obj, key);
  if (typeof val !== "number" || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: "minimum",
      message: `"${key}" must be a number >= ${min}`
    });
  }
}
function optNullableMinNumber(obj, key, min, basePath, errors) {
  const val = own(obj, key);
  if (val === void 0 || val === null) return;
  if (typeof val !== "number" || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: "minimum",
      message: `"${key}" must be a number >= ${min}`
    });
  }
}
function isObj(val) {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

// src/redact.ts
var HAR_KIT_VERSION = "0.1.4";
var DEFAULT_SENSITIVE_HEADERS = /* @__PURE__ */ new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-amz-security-token",
  "x-csrf-token",
  "x-xsrf-token",
  "api-key",
  "apikey",
  "x-goog-api-key",
  "x-anthropic-api-key",
  "anthropic-api-key",
  "openai-api-key",
  "x-openai-api-key",
  "private-token",
  "x-gitlab-token",
  "x-session-id",
  "x-session-token",
  "x-refresh-token",
  "x-hub-signature-256"
]);
var DEFAULT_SENSITIVE_PARAMS_RAW = [
  "access_token",
  "refresh_token",
  "id_token",
  "api_key",
  "apikey",
  "x_api_key",
  "api_token",
  "client_secret",
  "client_token",
  "password",
  "db_password",
  "user_password",
  "passwd",
  "pwd",
  "secret",
  "secret_key",
  "access_key",
  "aws_access_key_id",
  "aws_secret_access_key",
  "secret_access_key",
  "token",
  "auth_token",
  "bearer_token",
  "session_token",
  "session_id",
  "private_key",
  "private_token",
  "code",
  "code_verifier",
  "sig",
  "signature",
  "x_amz_signature",
  "x_amz_credential",
  "x_amz_security_token",
  "x_goog_signature"
];
var SAFE_TOKEN_COUNTER_KEYS = /* @__PURE__ */ new Set([
  "max_tokens",
  "min_tokens",
  "total_tokens",
  "input_tokens",
  "output_tokens",
  "prompt_tokens",
  "completion_tokens",
  "reasoning_tokens",
  "cached_tokens",
  "cache_read_input_tokens",
  "cache_creation_input_tokens",
  "token_count",
  "tokens_used",
  "num_tokens",
  "page_token",
  "next_page_token",
  "prev_page_token",
  "continuation_token",
  "sync_token",
  "cancel_token",
  "cancellation_token"
]);
var COMPOUND_SECRET_KEY_RE = /(?:^|_)(?:password|passwd|pwd|secret|secret_key|api_key|apikey|access_key|private_key|client_secret|token|auth_token|access_token|refresh_token|id_token|session_token|private_token|client_token|bearer_token)$/i;
var SAFE_HOME_FIXTURES = /* @__PURE__ */ new Set([
  "runner",
  "root",
  "ubuntu",
  "debian",
  "node",
  "app",
  "user",
  "example"
]);
var REDACTED_SENTINEL_RE = /^(?:(?:Bearer|Basic|Digest|Token|ApiKey)\s+)?\[REDACTED(?::[A-Za-z0-9_-]+:[0-9a-f]{8,16})?\]$/i;
var REDACTED_HOST_LABEL_RE = /^redacted-host(?:-[0-9a-f]{12})?$/i;
var RFC5737_TEST_NETS = ["192.0.2", "198.51.100", "203.0.113"];
function isAlreadyRedacted(val) {
  return REDACTED_SENTINEL_RE.test(val.trim());
}
function normalizeParamKey(key) {
  return key.replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2").replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[-\s.]+/g, "_").toLowerCase();
}
var DEFAULT_SENSITIVE_PARAMS = new Set(DEFAULT_SENSITIVE_PARAMS_RAW.map(normalizeParamKey));
function isSensitiveParamKey(rawKey, normKey, sensitiveParams) {
  if (sensitiveParams.has(normKey) || sensitiveParams.has(rawKey.toLowerCase())) {
    return true;
  }
  if (SAFE_TOKEN_COUNTER_KEYS.has(normKey) || normKey.endsWith("_tokens") || normKey.endsWith("_token_count")) {
    return false;
  }
  return COMPOUND_SECRET_KEY_RE.test(normKey);
}
var INLINE_DETECTORS = [
  {
    name: "jwt",
    category: "jwt",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
  },
  {
    name: "anthropic-key",
    category: "api-key",
    regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g
  },
  {
    name: "openai-key",
    category: "api-key",
    regex: /\bsk-(?:(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|[A-Za-z0-9]{32,64})\b/g
  },
  {
    name: "github-token",
    category: "api-key",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g
  },
  {
    name: "gitlab-token",
    category: "api-key",
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g
  },
  {
    name: "aws-access-key",
    category: "api-key",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  {
    name: "stripe-key",
    category: "api-key",
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g
  },
  {
    name: "slack-token",
    category: "api-key",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g
  },
  {
    name: "bearer-inline",
    category: "auth-header",
    regex: /\bBearer(?:\s+|\+|%20)([A-Za-z0-9._~+/-]{16,}=*)/gi
  },
  {
    name: "basic-inline",
    category: "auth-header",
    regex: /\bBasic(?:\s+|\+|%20)([A-Za-z0-9+/_-]{12,}={0,2})/gi
  }
];
var HOME_PATH_RE = /(?:\b[A-Za-z]:\\Users\\|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/"'\s`,;:\])}]|$)/g;
var OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
var PRIVATE_IPV4_BODY = `(?:127\\.${OCTET}\\.${OCTET}\\.${OCTET}|10\\.${OCTET}\\.${OCTET}\\.${OCTET}|192\\.168\\.${OCTET}\\.${OCTET}|172\\.(?:1[6-9]|2\\d|3[01])\\.${OCTET}\\.${OCTET}|100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.${OCTET}\\.${OCTET}|169\\.254\\.${OCTET}\\.${OCTET})`;
var PRIVATE_IPV4_RE = new RegExp(`\\b${PRIVATE_IPV4_BODY}\\b`, "g");
var PRIVATE_IPV4_EXACT_RE = new RegExp(`^${PRIVATE_IPV4_BODY}$`);
var PRIVATE_IPV6_ULA_RE = /\[\s*(?:::1|::ffff:(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-f]{1,4}:[0-9a-f]{1,4})|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4})(?:%[A-Za-z0-9._-]+)?\s*\]|(?:^|(?<=[^0-9a-f:]))::ffff:(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-f]{1,4}:[0-9a-f]{1,4})(?=$|[^0-9a-f:.])|\b(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?\b|(?:^|(?<=[^0-9a-f:]))::1(?=$|[^0-9a-f:])/gi;
var PRIVATE_IPV6_ULA_CORE_EXACT_RE = /^(?:::1|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?)$/i;
function isPrivateOrLoopbackIpv6(rawInner) {
  const trimmed = rawInner.trim();
  const unbracketed = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1).trim() : trimmed;
  const noZone = unbracketed.split("%")[0].toLowerCase();
  if (PRIVATE_IPV6_ULA_CORE_EXACT_RE.test(unbracketed.toLowerCase())) return true;
  const dottedMapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(noZone);
  if (dottedMapped) {
    return PRIVATE_IPV4_EXACT_RE.test(dottedMapped[1]);
  }
  const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(noZone);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1], 16);
    const lo = parseInt(hexMapped[2], 16);
    const ipv4 = `${hi >> 8 & 255}.${hi & 255}.${lo >> 8 & 255}.${lo & 255}`;
    return PRIVATE_IPV4_EXACT_RE.test(ipv4);
  }
  return false;
}
function isLikelyBasicAuthToken(token) {
  const decoded = tryDecodeBase64Utf8(token);
  if (!decoded || !decoded.text.includes(":")) return false;
  for (let i = 0; i < decoded.text.length; i++) {
    const code = decoded.text.charCodeAt(i);
    if (code < 32 || code === 127 || code === 65533) return false;
  }
  return true;
}
var PRIVATE_HOST_RE = /\b([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\.(ts\.net|local|internal|lan)(\.)?(?=$|[^A-Za-z0-9_-])/gi;
var PRIVATE_HOST_EXACT_RE = /^([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\.(ts\.net|local|internal|lan)(\.)?$/i;
var EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b/g;
var EMBEDDED_URL_RE = /\b(?:https?|wss?):\/\/[^\s"'<>]+/gi;
var PERCENT_SPAN_RE = /(?:^|(?<=[\s"'<>]))[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*/g;
var FNV_OFFSET_64 = 0xcbf29ce484222325n;
var FNV_PRIME_64 = 0x100000001b3n;
var MASK_64 = 0xffffffffffffffffn;
function keyedFnv64Hex(salt, domain, raw) {
  const bytes = new TextEncoder().encode(`${salt}\0${domain}\0${raw}`);
  let hash = FNV_OFFSET_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_64 & MASK_64;
  }
  return hash.toString(16).padStart(16, "0").slice(0, 12);
}
function scrubPemPrivateKeys(input, onMatch) {
  if (!input.includes("-----BEGIN ") || !input.includes("PRIVATE KEY-----")) {
    return input;
  }
  const BEGIN_MARKER = "-----BEGIN ";
  const END_MARKER = "-----END ";
  const KEY_SUFFIX = "PRIVATE KEY-----";
  let cursor = 0;
  let out = "";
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
function scanHarLeaks(har, options) {
  return redactHarWithReport(har, options).findings;
}
function redactHar(har, options) {
  return redactHarWithReport(har, options).har;
}
function redactHarWithReport(har, options) {
  const mode = options?.mode ?? "pseudonym";
  if (mode !== "pseudonym" && mode !== "static") {
    throw new RangeError(`Invalid redaction mode "${String(mode)}"; expected "pseudonym" or "static"`);
  }
  if (!isObj(har) || !isObj(har["log"]) || !Array.isArray(har["log"]["entries"])) {
    const check = validateHar(har);
    throw new HarValidationError(
      check.errors.length > 0 ? check.errors : [{ instancePath: "/log/entries", keyword: "required", message: "entries must be an array" }]
    );
  }
  const cloned = structuredClone(har);
  const findings = [];
  const salt = options?.salt ?? "";
  const scrubOpsec = options?.scrubOpsec ?? true;
  const scrubEmails = options?.scrubEmails ?? false;
  const sensitiveHeaders = new Set(DEFAULT_SENSITIVE_HEADERS);
  for (const h of options?.extraHeaders ?? []) sensitiveHeaders.add(h.toLowerCase());
  const sensitiveParams = new Set(DEFAULT_SENSITIVE_PARAMS);
  for (const p of options?.extraParams ?? []) {
    sensitiveParams.add(normalizeParamKey(p));
    sensitiveParams.add(p.toLowerCase());
  }
  const maskValue = (raw, tag) => {
    if (!raw) return raw;
    if (mode === "static") return "[REDACTED]";
    return `[REDACTED:${tag}:${keyedFnv64Hex(salt, tag, raw)}]`;
  };
  const maskPrivateIpv4 = (ip) => {
    if (mode === "static") return "0.0.0.0";
    const digest = keyedFnv64Hex(salt, "ipv4", ip);
    const netIdx = Number.parseInt(digest.slice(0, 2), 16) % RFC5737_TEST_NETS.length;
    const oct4 = Number.parseInt(digest.slice(2, 4), 16) % 254 + 1;
    return `${RFC5737_TEST_NETS[netIdx]}.${oct4}`;
  };
  const maskPrivateIpv6 = (ip) => {
    if (mode === "static") return "2001:db8::";
    const digest = keyedFnv64Hex(salt, "ipv6", ip.toLowerCase());
    return `2001:db8::${digest.slice(0, 4)}:${digest.slice(4, 8)}`;
  };
  const maskPrivateHost = (fullHostNoDot, suffix) => {
    return mode === "static" ? `redacted-host.${suffix}` : `redacted-host-${keyedFnv64Hex(salt, "host", fullHostNoDot.toLowerCase())}.${suffix}`;
  };
  const record = (category, entryIndex, location, url, detector, raw) => {
    const preview = `[REDACTED:${category}:${raw.length}chars]`;
    findings.push({ category, entryIndex, location, url, detector, preview });
  };
  const scrubUrlHostOpsec = (parsed, entryIndex, location, entryUrl) => {
    if (!scrubOpsec) return false;
    const host = parsed.hostname;
    if (PRIVATE_IPV4_EXACT_RE.test(host)) {
      record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv4", host);
      parsed.hostname = maskPrivateIpv4(host);
      return true;
    }
    if (host.startsWith("[") && host.endsWith("]")) {
      const inner = host.slice(1, -1);
      if (isPrivateOrLoopbackIpv6(inner)) {
        record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv6-ula", inner);
        parsed.hostname = `[${maskPrivateIpv6(inner)}]`;
        return true;
      }
      return false;
    }
    const hm = PRIVATE_HOST_EXACT_RE.exec(host);
    if (hm) {
      const hostLabel = hm[1];
      const suffix = hm[2].toLowerCase();
      const trailingDot = hm[3] ?? "";
      if (!REDACTED_HOST_LABEL_RE.test(hostLabel)) {
        const cleanHost = trailingDot ? host.slice(0, -1) : host;
        record("opsec-private-ip", entryIndex, location, entryUrl, `private-hostname:${suffix}`, host);
        parsed.hostname = `${maskPrivateHost(cleanHost, suffix)}${trailingDot}`;
        return true;
      }
    }
    return false;
  };
  const MAX_RECURSION_DEPTH = 4;
  const MAX_NESTED_JSON_STRING_BYTES = 512 * 1024;
  const tryParseAndScrubSingleJson = (jsonStr, entryIndex, location, entryUrl, depth) => {
    if (depth > 0 && jsonStr.length > MAX_NESTED_JSON_STRING_BYTES) {
      return null;
    }
    const t = jsonStr.trim();
    if (!(t.startsWith("{") && t.endsWith("}") || t.startsWith("[") && t.endsWith("]"))) {
      return null;
    }
    try {
      const parsed = JSON.parse(jsonStr);
      const mutated = scrubJsonNode(
        parsed,
        sensitiveParams,
        maskValue,
        (strVal, subPath) => scrubText(strVal, entryIndex, `${location}${subPath}`, entryUrl, depth + 1),
        (key, rawVal) => {
          record("body-secret-field", entryIndex, `${location}.${key}`, entryUrl, `json-key:${key}`, rawVal);
        },
        0
      );
      return JSON.stringify(mutated);
    } catch {
      return null;
    }
  };
  const scrubText = (text, entryIndex, location, entryUrl, depth = 0) => {
    if (!text || isAlreadyRedacted(text) || depth > MAX_RECURSION_DEPTH) return text;
    let current = text;
    const wholeJson = tryParseAndScrubSingleJson(current, entryIndex, location, entryUrl, depth);
    if (wholeJson !== null) {
      current = wholeJson;
    } else if (current.includes("\n")) {
      const lines = current.split("\n");
      let anyJsonLine = false;
      const scrubbedLines = lines.map((ln, lnIdx) => {
        const hasCr = ln.endsWith("\r");
        const body = hasCr ? ln.slice(0, -1) : ln;
        const scrubbedJsonLine = tryParseAndScrubSingleJson(
          body,
          entryIndex,
          `${location}[line:${lnIdx}]`,
          entryUrl,
          depth
        );
        if (scrubbedJsonLine !== null) {
          anyJsonLine = true;
          return hasCr ? `${scrubbedJsonLine}\r` : scrubbedJsonLine;
        }
        const sseMatch = /^(\s*data:\s*)(.+)$/.exec(body);
        if (sseMatch) {
          const scrubbedSseJson = tryParseAndScrubSingleJson(
            sseMatch[2],
            entryIndex,
            `${location}[sse:${lnIdx}]`,
            entryUrl,
            depth
          );
          if (scrubbedSseJson !== null) {
            anyJsonLine = true;
            const rebuilt = `${sseMatch[1]}${scrubbedSseJson}`;
            return hasCr ? `${rebuilt}\r` : rebuilt;
          }
        }
        return ln;
      });
      if (anyJsonLine) {
        current = scrubbedLines.join("\n");
      }
    }
    if (wholeJson === null && depth < MAX_RECURSION_DEPTH) {
      const nestedB64 = tryDecodeBase64TextPayload(current);
      if (nestedB64 !== null) {
        const scrubbedDecoded = scrubText(nestedB64.text, entryIndex, `${location}(base64)`, entryUrl, depth + 1);
        if (scrubbedDecoded !== nestedB64.text) {
          return encodeBase64Utf8(scrubbedDecoded, nestedB64.urlSafe, nestedB64.padded);
        }
      }
    }
    EMBEDDED_URL_RE.lastIndex = 0;
    current = current.replace(
      EMBEDDED_URL_RE,
      (embeddedUrl) => scrubRequestUrl(
        embeddedUrl,
        sensitiveParams,
        maskValue,
        (v, loc) => scrubText(v, entryIndex, `${location}.${loc}`, entryUrl, depth + 1),
        (parsed) => scrubUrlHostOpsec(parsed, entryIndex, `${location}.host`, entryUrl),
        (param, rawVal) => {
          record("query-secret", entryIndex, `${location}?${param}`, entryUrl, `embedded-url:${param}`, rawVal);
        }
      )
    );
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
        }
        return span;
      });
    }
    current = scrubPemPrivateKeys(current, (pemBlock) => {
      if (isAlreadyRedacted(pemBlock)) return pemBlock;
      record("private-key", entryIndex, location, entryUrl, "pem-private-key", pemBlock);
      return maskValue(pemBlock, "pem-private-key");
    });
    for (const det of INLINE_DETECTORS) {
      det.regex.lastIndex = 0;
      current = current.replace(det.regex, (match, group1) => {
        if ((det.name === "bearer-inline" || det.name === "basic-inline") && group1) {
          if (isAlreadyRedacted(group1)) return match;
          if (det.name === "basic-inline" && !isLikelyBasicAuthToken(group1)) return match;
          const scheme = det.name === "basic-inline" ? "Basic" : "Bearer";
          const tag = det.name === "basic-inline" ? "basic" : "bearer";
          record(det.category, entryIndex, location, entryUrl, det.name, group1);
          return `${scheme} ${maskValue(group1, tag)}`;
        }
        if (isAlreadyRedacted(match)) return match;
        record(det.category, entryIndex, location, entryUrl, det.name, match);
        return maskValue(match, det.name);
      });
    }
    if (scrubOpsec) {
      HOME_PATH_RE.lastIndex = 0;
      current = current.replace(HOME_PATH_RE, (full, username) => {
        if (SAFE_HOME_FIXTURES.has(username.toLowerCase()) || username.toLowerCase() === "redacted-user") {
          return full;
        }
        record("opsec-local-path", entryIndex, location, entryUrl, "home-dir-username", full);
        return full.slice(0, full.length - username.length) + "redacted-user";
      });
      PRIVATE_IPV6_ULA_RE.lastIndex = 0;
      current = current.replace(PRIVATE_IPV6_ULA_RE, (ip) => {
        const bracketed = ip.startsWith("[") && ip.endsWith("]");
        const rawIp = bracketed ? ip.slice(1, -1).trim() : ip;
        if (!isPrivateOrLoopbackIpv6(rawIp)) return ip;
        record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv6", rawIp);
        const masked = maskPrivateIpv6(rawIp);
        return bracketed ? `[${masked}]` : masked;
      });
      PRIVATE_IPV4_RE.lastIndex = 0;
      current = current.replace(PRIVATE_IPV4_RE, (ip) => {
        record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv4", ip);
        return maskPrivateIpv4(ip);
      });
      PRIVATE_HOST_RE.lastIndex = 0;
      current = current.replace(PRIVATE_HOST_RE, (full, hostLabel, suffix, trailingDot) => {
        if (REDACTED_HOST_LABEL_RE.test(hostLabel)) return full;
        const dot = trailingDot ?? "";
        const cleanFull = dot ? full.slice(0, -1) : full;
        record("opsec-private-ip", entryIndex, location, entryUrl, `private-hostname:${suffix}`, full);
        return `${maskPrivateHost(cleanFull, suffix.toLowerCase())}${dot}`;
      });
    }
    if (scrubEmails) {
      EMAIL_RE.lastIndex = 0;
      current = current.replace(EMAIL_RE, (email) => {
        if (email.endsWith("@example.com") || email.endsWith("@localhost")) return email;
        record("pii-email", entryIndex, location, entryUrl, "email", email);
        return maskValue(email, "email");
      });
    }
    return current;
  };
  cloned.log.entries.forEach((entry, entryIdx) => {
    const entryFindingsStart = findings.length;
    let originalUrl = entry.request.url;
    if (scrubOpsec && entry.serverIPAddress) {
      const rawServerIp = entry.serverIPAddress.trim();
      const bracketed = rawServerIp.startsWith("[") && rawServerIp.endsWith("]");
      const innerServerIp = bracketed ? rawServerIp.slice(1, -1).trim() : rawServerIp;
      if (PRIVATE_IPV4_EXACT_RE.test(innerServerIp)) {
        record("opsec-private-ip", entryIdx, "serverIPAddress", originalUrl, "private-ipv4", entry.serverIPAddress);
        entry.serverIPAddress = maskPrivateIpv4(innerServerIp);
      } else if (isPrivateOrLoopbackIpv6(innerServerIp)) {
        record("opsec-private-ip", entryIdx, "serverIPAddress", originalUrl, "private-ipv6-ula", entry.serverIPAddress);
        const masked = maskPrivateIpv6(innerServerIp);
        entry.serverIPAddress = bracketed ? `[${masked}]` : masked;
      }
    }
    entry.request.url = scrubRequestUrl(
      entry.request.url,
      sensitiveParams,
      maskValue,
      (v, loc) => scrubText(v, entryIdx, `request.url.${loc}`, originalUrl),
      (parsed) => scrubUrlHostOpsec(parsed, entryIdx, "request.url.host", originalUrl),
      (param, rawVal) => {
        record("query-secret", entryIdx, `request.url?${param}`, originalUrl, `url-param:${param}`, rawVal);
      }
    );
    originalUrl = entry.request.url;
    for (let fi = entryFindingsStart; fi < findings.length; fi++) {
      findings[fi].url = originalUrl;
    }
    for (const qs of entry.request.queryString) {
      const normKey = normalizeParamKey(qs.name);
      if (isSensitiveParamKey(qs.name, normKey, sensitiveParams) && qs.value && !isAlreadyRedacted(qs.value)) {
        record("query-secret", entryIdx, `request.queryString[${qs.name}]`, originalUrl, `query:${qs.name}`, qs.value);
        qs.value = maskValue(qs.value, "query");
      } else if (qs.value) {
        qs.value = scrubText(qs.value, entryIdx, `request.queryString[${qs.name}]`, originalUrl);
      }
    }
    scrubCookieArray(entry.request.cookies, entryIdx, "request.cookies", originalUrl, maskValue, record);
    scrubCookieArray(entry.response.cookies, entryIdx, "response.cookies", originalUrl, maskValue, record);
    scrubHeaderArray(
      entry.request.headers,
      sensitiveHeaders,
      entryIdx,
      "request.headers",
      originalUrl,
      maskValue,
      scrubText,
      record,
      (rawPath, hdrName) => scrubRequestUrl(
        rawPath,
        sensitiveParams,
        maskValue,
        (v, loc) => scrubText(v, entryIdx, `request.headers[${hdrName}].${loc}`, originalUrl),
        (parsed) => scrubUrlHostOpsec(parsed, entryIdx, `request.headers[${hdrName}].host`, originalUrl),
        (param, rawVal) => {
          record("query-secret", entryIdx, `request.headers[${hdrName}]?${param}`, originalUrl, `h2-path:${param}`, rawVal);
        }
      )
    );
    scrubHeaderArray(
      entry.response.headers,
      sensitiveHeaders,
      entryIdx,
      "response.headers",
      originalUrl,
      maskValue,
      scrubText,
      record
    );
    if (entry.response.redirectURL) {
      entry.response.redirectURL = scrubRequestUrl(
        entry.response.redirectURL,
        sensitiveParams,
        maskValue,
        (v, loc) => scrubText(v, entryIdx, `response.redirectURL.${loc}`, originalUrl),
        (parsed) => scrubUrlHostOpsec(parsed, entryIdx, "response.redirectURL.host", originalUrl),
        (param, rawVal) => {
          record("query-secret", entryIdx, `response.redirectURL?${param}`, originalUrl, `redirect:${param}`, rawVal);
        }
      );
    }
    if (entry.request.postData) {
      const pd = entry.request.postData;
      for (const param of pd.params ?? []) {
        if (param.value) {
          const normKey = normalizeParamKey(param.name);
          if (isSensitiveParamKey(param.name, normKey, sensitiveParams) && !isAlreadyRedacted(param.value)) {
            record(
              "body-secret-field",
              entryIdx,
              `request.postData.params[${param.name}]`,
              originalUrl,
              `form-param:${param.name}`,
              param.value
            );
            param.value = maskValue(param.value, "param");
          } else {
            param.value = scrubText(param.value, entryIdx, `request.postData.params[${param.name}]`, originalUrl);
          }
        }
      }
      if (pd.text) {
        const beforePdText = pd.text;
        const mime = pd.mimeType.toLowerCase();
        if (mime.includes("application/x-www-form-urlencoded")) {
          pd.text = scrubFormUrlEncoded(
            pd.text,
            sensitiveParams,
            maskValue,
            (v, k) => scrubText(v, entryIdx, `request.postData.text[${k}]`, originalUrl),
            (param, rawVal) => {
              record("body-secret-field", entryIdx, `request.postData.text[${param}]`, originalUrl, `urlencoded:${param}`, rawVal);
            }
          );
        } else if (mime.includes("multipart/form-data")) {
          pd.text = scrubMultipartFormData(
            pd.text,
            pd.mimeType,
            sensitiveParams,
            maskValue,
            (v, field) => scrubText(v, entryIdx, `request.postData.multipart[${field}]`, originalUrl),
            (field, rawVal) => {
              record("body-secret-field", entryIdx, `request.postData.multipart[${field}]`, originalUrl, `multipart:${field}`, rawVal);
            }
          );
        } else {
          const b64Decoded = tryDecodeBase64TextPayload(pd.text);
          if (b64Decoded) {
            const scrubbed = scrubText(b64Decoded.text, entryIdx, "request.postData.text(base64)", originalUrl);
            if (scrubbed !== b64Decoded.text) {
              pd.text = encodeBase64Utf8(scrubbed, b64Decoded.urlSafe, b64Decoded.padded);
            }
          } else {
            pd.text = scrubText(pd.text, entryIdx, "request.postData.text", originalUrl);
          }
        }
        if (pd.text !== beforePdText) {
          entry.request.bodySize = new TextEncoder().encode(pd.text).byteLength;
        }
      }
    }
    const content = entry.response.content;
    if (content.text) {
      if (content.encoding?.toLowerCase() === "base64") {
        const b64 = tryDecodeBase64Utf8(content.text);
        if (b64 !== null) {
          const scrubbed = scrubText(b64.text, entryIdx, "response.content.text(base64)", originalUrl);
          if (scrubbed !== b64.text) {
            content.text = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        }
      } else {
        const b64 = tryDecodeBase64TextPayload(content.text);
        if (b64 !== null) {
          const scrubbed = scrubText(b64.text, entryIdx, "response.content.text(base64)", originalUrl);
          if (scrubbed !== b64.text) {
            content.text = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        } else {
          const scrubbed = scrubText(content.text, entryIdx, "response.content.text", originalUrl);
          if (scrubbed !== content.text) {
            content.text = scrubbed;
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        }
      }
    }
    if (Array.isArray(entry._webSocketMessages)) {
      entry._webSocketMessages.forEach((wsMsg, wsIdx) => {
        if (wsMsg && typeof wsMsg.data === "string" && wsMsg.data.length > 0) {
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
function scrubCookieArray(cookies, entryIdx, locPrefix, url, maskValue, record) {
  for (const c of cookies) {
    if (c.value && !isAlreadyRedacted(c.value)) {
      record("cookie", entryIdx, `${locPrefix}[${c.name}]`, url, `cookie:${c.name}`, c.value);
      c.value = maskValue(c.value, "cookie");
    }
  }
}
function scrubHeaderArray(headers, sensitiveHeaders, entryIdx, locPrefix, url, maskValue, scrubText, record, scrubPathPseudoHeader) {
  for (const h of headers) {
    const lower = h.name.toLowerCase();
    if (!h.value) continue;
    if (lower === ":path" && scrubPathPseudoHeader) {
      h.value = scrubPathPseudoHeader(h.value, h.name);
      continue;
    }
    if (lower === "cookie") {
      h.value = h.value.split(";").map((pair) => {
        const eq = pair.indexOf("=");
        if (eq === -1) return pair;
        const k = pair.slice(0, eq).trim();
        const v = pair.slice(eq + 1).trim();
        if (!v || isAlreadyRedacted(v)) return pair;
        record("cookie", entryIdx, `${locPrefix}[Cookie:${k}]`, url, `cookie-header:${k}`, v);
        return `${k}=${maskValue(v, "cookie")}`;
      }).join("; ");
      continue;
    }
    if (lower === "set-cookie") {
      const lines = h.value.split(/\r?\n/);
      h.value = lines.map((cookieLine) => {
        const segments = cookieLine.split(";");
        const first = segments[0] ?? "";
        const eq = first.indexOf("=");
        if (eq === -1) return cookieLine;
        const k = first.slice(0, eq).trim();
        const v = first.slice(eq + 1).trim();
        if (!v || isAlreadyRedacted(v)) return cookieLine;
        record("cookie", entryIdx, `${locPrefix}[Set-Cookie:${k}]`, url, `set-cookie:${k}`, v);
        return [`${k}=${maskValue(v, "cookie")}`, ...segments.slice(1)].join(";");
      }).join("\n");
      continue;
    }
    if (sensitiveHeaders.has(lower)) {
      if (isAlreadyRedacted(h.value)) continue;
      const schemeMatch = /^(Bearer|Basic|Digest|Token|ApiKey)\s+(.+)$/i.exec(h.value.trim());
      if (schemeMatch) {
        const scheme = schemeMatch[1];
        const secret = schemeMatch[2];
        if (isAlreadyRedacted(secret)) continue;
        record("auth-header", entryIdx, `${locPrefix}[${h.name}]`, url, `header:${lower}`, secret);
        h.value = `${scheme} ${maskValue(secret, lower)}`;
      } else {
        record("auth-header", entryIdx, `${locPrefix}[${h.name}]`, url, `header:${lower}`, h.value);
        h.value = maskValue(h.value, lower);
      }
      continue;
    }
    h.value = scrubText(h.value, entryIdx, `${locPrefix}[${h.name}]`, url);
  }
}
function scrubRequestUrl(rawUrl, sensitiveParams, maskValue, scrubNonSensitiveVal, scrubHostOpsec, onParamRedacted) {
  const RELATIVE_PLACEHOLDER_ORIGIN = "http://har-kit.invalid";
  const isRelative = !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawUrl) && rawUrl.startsWith("/");
  try {
    const parsed = isRelative ? new URL(rawUrl, RELATIVE_PLACEHOLDER_ORIGIN) : new URL(rawUrl);
    let changed = scrubHostOpsec(parsed);
    if (parsed.username && parsed.username !== "REDACTED") {
      onParamRedacted("url-username", decodeURIComponent(parsed.username));
      parsed.username = "REDACTED";
      changed = true;
    }
    if (parsed.password && parsed.password !== "REDACTED") {
      onParamRedacted("url-password", decodeURIComponent(parsed.password));
      parsed.password = "REDACTED";
      changed = true;
    }
    if (parsed.pathname && parsed.pathname !== "/") {
      const decodedPath = (() => {
        try {
          return decodeURIComponent(parsed.pathname);
        } catch {
          return parsed.pathname;
        }
      })();
      const scrubbedPath = scrubNonSensitiveVal(decodedPath, "pathname");
      if (scrubbedPath !== decodedPath) {
        parsed.pathname = scrubbedPath;
        changed = true;
      }
    }
    const entries = Array.from(parsed.searchParams.entries());
    if (entries.length > 0) {
      let queryChanged = false;
      const updated = [];
      for (const [key, val] of entries) {
        const normKey = normalizeParamKey(key);
        if (isSensitiveParamKey(key, normKey, sensitiveParams)) {
          if (val && !isAlreadyRedacted(val)) {
            onParamRedacted(key, val);
            updated.push([key, maskValue(val, "query")]);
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
      if (rawHash.includes("=")) {
        scrubbedHash = scrubFormUrlEncoded(
          rawHash,
          sensitiveParams,
          maskValue,
          (v, k) => scrubNonSensitiveVal(v, `hash.${k}`),
          (param, rawVal) => onParamRedacted(`#${param}`, rawVal),
          "fragment"
        );
      } else {
        scrubbedHash = scrubNonSensitiveVal(rawHash, "hash");
      }
      if (scrubbedHash !== rawHash) {
        parsed.hash = `#${scrubbedHash}`;
        changed = true;
      }
    }
    if (!changed) return rawUrl;
    const rendered = parsed.toString();
    return isRelative && rendered.startsWith(RELATIVE_PLACEHOLDER_ORIGIN) ? rendered.slice(RELATIVE_PLACEHOLDER_ORIGIN.length) : rendered;
  } catch {
    return rawUrl;
  }
}
function scrubFormUrlEncoded(body, sensitiveParams, maskValue, scrubNonSensitiveVal, onParamRedacted, maskTag = "form") {
  const params = new URLSearchParams(body);
  const entries = Array.from(params.entries());
  let changed = false;
  const updated = [];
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
function scrubMultipartFormData(body, mimeType, sensitiveParams, maskValue, scrubNonSensitiveVal, onFieldRedacted) {
  const bMatch = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(mimeType);
  const boundary = bMatch?.[1] ?? bMatch?.[2];
  if (!boundary) {
    return scrubNonSensitiveVal(body, "raw");
  }
  const delim = `--${boundary}`;
  const parts = body.split(delim);
  if (parts.length < 3) return scrubNonSensitiveVal(body, "raw");
  const rebuilt = parts.map((part, idx) => {
    if (idx === 0 || part.startsWith("--")) return part;
    const sepMatch = /\r?\n\r?\n/.exec(part);
    if (!sepMatch) return part;
    const headerBlock = part.slice(0, sepMatch.index);
    const sep = sepMatch[0];
    let rest = part.slice(sepMatch.index + sep.length);
    const trailingNl = /\r?\n$/.exec(rest)?.[0] ?? "";
    if (trailingNl) rest = rest.slice(0, -trailingNl.length);
    const nameMatch = /\bname=(?:"([^"]+)"|'([^']+)'|([^;\r\n\s]+))/i.exec(headerBlock);
    const fieldName = nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? `part_${idx}`;
    const normKey = normalizeParamKey(fieldName);
    let newVal = rest;
    if (isSensitiveParamKey(fieldName, normKey, sensitiveParams) && rest && !isAlreadyRedacted(rest)) {
      onFieldRedacted(fieldName, rest);
      newVal = maskValue(rest, "multipart");
    } else if (rest) {
      newVal = scrubNonSensitiveVal(rest, fieldName);
    }
    return `${headerBlock}${sep}${newVal}${trailingNl}`;
  });
  return rebuilt.join(delim);
}
var MAX_JSON_TREE_DEPTH = 64;
function scrubJsonNode(node, sensitiveKeys, maskValue, scrubStringVal, onRedacted, treeDepth) {
  if (treeDepth > MAX_JSON_TREE_DEPTH) {
    return node;
  }
  if (typeof node === "string") {
    return scrubStringVal(node, "");
  }
  if (Array.isArray(node)) {
    return node.map((item) => scrubJsonNode(item, sensitiveKeys, maskValue, scrubStringVal, onRedacted, treeDepth + 1));
  }
  if (typeof node === "object" && node !== null) {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      const normalizedKey = normalizeParamKey(k);
      let newVal;
      if (isSensitiveParamKey(k, normalizedKey, sensitiveKeys) && typeof v === "string" && v.length > 0 && !isAlreadyRedacted(v)) {
        onRedacted(k, v);
        newVal = maskValue(v, "json");
      } else if (typeof v === "string" && v.length > 0) {
        newVal = scrubStringVal(v, `.${k}`);
      } else {
        newVal = scrubJsonNode(v, sensitiveKeys, maskValue, scrubStringVal, onRedacted, treeDepth + 1);
      }
      Object.defineProperty(out, k, {
        value: newVal,
        enumerable: true,
        configurable: true,
        writable: true
      });
    }
    return out;
  }
  return node;
}
function tryDecodeBase64Utf8(b64) {
  try {
    const clean = b64.replace(/\s+/g, "");
    if (clean.length < 4) return null;
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(clean)) return null;
    const urlSafe = clean.includes("-") || clean.includes("_");
    const padded = clean.endsWith("=");
    const std = clean.replace(/-/g, "+").replace(/_/g, "/");
    const unpadded = std.replace(/=+$/, "");
    if (unpadded.length % 4 === 1) return null;
    const padLen = (4 - unpadded.length % 4) % 4;
    const ready = unpadded + "=".repeat(padLen);
    let bytes;
    if (typeof Buffer !== "undefined") {
      bytes = new Uint8Array(Buffer.from(ready, "base64"));
    } else {
      const bin = atob(ready);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
    }
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { text: decoded, urlSafe, padded: padded || padLen === 0 };
  } catch {
    return null;
  }
}
function tryDecodeBase64TextPayload(candidate) {
  const trimmed = candidate.trim();
  if (trimmed.length < 16 || /\s/.test(trimmed)) return null;
  if (trimmed.startsWith("{") || trimmed.startsWith("[") || trimmed.includes("&") || trimmed.startsWith("http")) {
    return null;
  }
  const decoded = tryDecodeBase64Utf8(trimmed);
  if (!decoded) return null;
  for (let i = 0; i < decoded.text.length; i++) {
    const c = decoded.text.charCodeAt(i);
    if (c < 32 && c !== 9 && c !== 10 && c !== 13 || c === 127) {
      return null;
    }
  }
  return decoded;
}
function encodeBase64Utf8(text, urlSafe = false, padded = true) {
  const bytes = new TextEncoder().encode(text);
  let out;
  if (typeof Buffer !== "undefined") {
    out = Buffer.from(bytes).toString("base64");
  } else {
    const CHUNK = 32768;
    const parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      const slice = bytes.subarray(i, i + CHUNK);
      parts.push(String.fromCharCode(...slice));
    }
    out = btoa(parts.join(""));
  }
  if (urlSafe) {
    out = out.replace(/\+/g, "-").replace(/\//g, "_");
  }
  if (!padded) {
    out = out.replace(/=+$/, "");
  }
  return out;
}

// src/analyze.ts
function summarizeHar(har, topSlowCount = 5) {
  const safeHar = redactHar(har, { mode: "static", scrubOpsec: true, scrubEmails: true });
  const hostsSet = /* @__PURE__ */ new Set();
  const buckets = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, other: 0 };
  let totalBytes = 0;
  const ranked = safeHar.log.entries.map((entry, index) => {
    try {
      hostsSet.add(new URL(entry.request.url).host);
    } catch {
    }
    const s = entry.response.status;
    if (s >= 200 && s < 300) buckets["2xx"]++;
    else if (s >= 300 && s < 400) buckets["3xx"]++;
    else if (s >= 400 && s < 500) buckets["4xx"]++;
    else if (s >= 500 && s < 600) buckets["5xx"]++;
    else buckets.other++;
    if (entry.response.bodySize > 0) {
      totalBytes += entry.response.bodySize;
    } else if (entry.response.content.size > 0) {
      totalBytes += entry.response.content.size;
    }
    return {
      index,
      method: entry.request.method,
      url: entry.request.url,
      status: entry.response.status,
      timeMs: entry.time
    };
  });
  ranked.sort((a, b) => b.timeMs - a.timeMs);
  return {
    version: safeHar.log.version,
    creator: `${safeHar.log.creator.name}/${safeHar.log.creator.version}`,
    totalEntries: safeHar.log.entries.length,
    hosts: Array.from(hostsSet).sort(),
    statusBuckets: buckets,
    totalTransferBytes: totalBytes,
    slowestEntries: ranked.slice(0, Math.max(0, topSlowCount))
  };
}

// src/cli.ts
var HELP = `har-kit \u2014 Zero-dependency HAR 1.2 validator, deterministic secret redactor & analyzer

Usage:
  har-kit validate <trace.har> [--json]
  har-kit audit <trace.har> [--scrub-emails] [--json]
  har-kit redact <trace.har> [-o <clean.har> | --in-place] [--mode pseudonym|static] [--scrub-emails] [--json]
  har-kit summary <trace.har> [--json]
  har-kit --version
`;
var COMMAND_VALUE_FLAGS = {
  validate: /* @__PURE__ */ new Set(),
  audit: /* @__PURE__ */ new Set(),
  redact: /* @__PURE__ */ new Set(["-o", "--output", "--mode"]),
  summary: /* @__PURE__ */ new Set()
};
var COMMAND_BOOL_FLAGS = {
  validate: /* @__PURE__ */ new Set(["--json"]),
  audit: /* @__PURE__ */ new Set(["--scrub-emails", "--json"]),
  redact: /* @__PURE__ */ new Set(["--scrub-emails", "--in-place", "--json"]),
  summary: /* @__PURE__ */ new Set(["--json"])
};
function normalizeArgv(raw) {
  const out = [];
  for (const tok of raw) {
    if (tok.startsWith("-") && tok !== "--" && tok.includes("=")) {
      const eq = tok.indexOf("=");
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}
async function writeAtomicUtf8(targetPath, content) {
  const resolved = resolve(targetPath);
  const dir = dirname(resolved);
  await mkdir(dir, { recursive: true });
  const tmpPath = join(dir, `.har-kit-${process.pid}-${randomBytes(6).toString("hex")}.tmp`);
  try {
    await writeFile(tmpPath, content, "utf8");
    await rename(tmpPath, resolved);
  } catch (err) {
    try {
      await unlink(tmpPath);
    } catch {
    }
    throw err;
  }
}
async function runCli(rawArgv) {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${HAR_KIT_VERSION}
`);
    return 0;
  }
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(HELP);
    return 0;
  }
  const wantsJson = argv.includes("--json");
  const cmd = argv[0];
  try {
    if (!cmd || !Object.hasOwn(COMMAND_VALUE_FLAGS, cmd)) {
      throw new Error(`Unknown command "${String(cmd)}". Run with --help for usage.`);
    }
    const valueFlags = COMMAND_VALUE_FLAGS[cmd];
    const boolFlags = COMMAND_BOOL_FLAGS[cmd];
    const args = argv.slice(1);
    const positional = [];
    const flags = /* @__PURE__ */ new Map();
    const bools = /* @__PURE__ */ new Set();
    for (let i = 0; i < args.length; i++) {
      const tok = args[i];
      if (valueFlags.has(tok)) {
        if (i + 1 >= args.length) {
          throw new Error(`Flag ${tok} requires a non-empty value`);
        }
        const val = args[++i];
        if (!val || val.startsWith("-")) {
          throw new Error(`Flag ${tok} requires a non-empty value (received "${val}")`);
        }
        flags.set(tok, val);
      } else if (boolFlags.has(tok)) {
        bools.add(tok);
      } else if (tok.startsWith("-")) {
        throw new Error(`Unknown or unsupported flag "${tok}" for "${cmd}". Run with --help for usage.`);
      } else {
        positional.push(tok);
      }
    }
    const target = positional[0];
    if (!target) throw new Error(`${cmd} requires an input .har file path`);
    if (positional.length > 1) {
      throw new Error(`Unexpected extra positional argument "${positional[1]}"`);
    }
    const raw = await readFile(target, "utf8");
    const parsed = JSON.parse(raw);
    if (cmd === "validate") {
      const res = validateHar(parsed);
      const asJsonVal = bools.has("--json");
      if (!res.valid) {
        if (asJsonVal) {
          process.stdout.write(JSON.stringify({ valid: false, errors: res.errors }, null, 2) + "\n");
        } else {
          for (const err of res.errors) {
            process.stderr.write(`ERROR ${err.instancePath || "/"}: ${err.message}
`);
          }
        }
        return 1;
      }
      const har2 = parsed;
      if (asJsonVal) {
        process.stdout.write(
          JSON.stringify(
            { valid: true, version: har2.log.version, entryCount: har2.log.entries.length, errors: [] },
            null,
            2
          ) + "\n"
        );
      } else {
        process.stdout.write(`Valid HAR ${har2.log.version} (${har2.log.entries.length} entries)
`);
      }
      return 0;
    }
    const validCheck = validateHar(parsed);
    if (!validCheck.valid) {
      throw new Error(
        `Input is not a valid HAR 1.2 document (${validCheck.errors[0]?.instancePath}: ${validCheck.errors[0]?.message})`
      );
    }
    const har = parsed;
    const scrubEmails = bools.has("--scrub-emails");
    const asJson = bools.has("--json");
    if (cmd === "audit") {
      const leaks = scanHarLeaks(har, { scrubEmails });
      if (asJson) {
        process.stdout.write(JSON.stringify({ leaksCount: leaks.length, findings: leaks }, null, 2) + "\n");
      } else if (leaks.length === 0) {
        process.stdout.write("0 secrets or OPSEC leaks detected\n");
      } else {
        for (const f of leaks) {
          process.stderr.write(`[${f.category}] entry#${f.entryIndex} ${f.location} (${f.detector}): ${f.preview}
`);
        }
      }
      return leaks.length > 0 ? 1 : 0;
    }
    if (cmd === "redact") {
      if (bools.has("--in-place") && (flags.has("-o") || flags.has("--output"))) {
        throw new Error("Specify either -o/--output or --in-place, not both");
      }
      const outPath = flags.get("-o") ?? flags.get("--output") ?? (bools.has("--in-place") ? target : void 0);
      if (asJson && !outPath) {
        throw new Error("redact --json requires -o <clean.har> or --in-place so stdout is not mixed with raw HAR JSON");
      }
      const rawMode = flags.get("--mode") ?? "pseudonym";
      if (rawMode !== "pseudonym" && rawMode !== "static") {
        throw new Error(`Invalid --mode "${rawMode}"; expected pseudonym or static`);
      }
      const { har: clean, findings } = redactHarWithReport(har, { mode: rawMode, scrubEmails });
      const serialized = JSON.stringify(clean, null, 2) + "\n";
      if (outPath) {
        await writeAtomicUtf8(outPath, serialized);
        if (asJson) {
          process.stdout.write(
            JSON.stringify({ outputPath: outPath, mode: rawMode, redactedCount: findings.length, findings }, null, 2) + "\n"
          );
        } else {
          process.stdout.write(`Redacted ${findings.length} sensitive item(s) -> ${outPath}
`);
        }
      } else {
        process.stdout.write(serialized);
      }
      return 0;
    }
    process.stdout.write(JSON.stringify(summarizeHar(har), null, 2) + "\n");
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (wantsJson) {
      process.stdout.write(JSON.stringify({ ok: false, valid: false, error: msg, code: 2 }, null, 2) + "\n");
    } else {
      process.stderr.write(`har-kit error: ${msg}
`);
    }
    return 2;
  }
}
function isDirectCliExecution(metaUrl, argv1) {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}
if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
export {
  runCli
};

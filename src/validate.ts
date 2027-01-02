import type {
  Har,
  HarCache,
  HarCacheEntry,
  HarContent,
  HarCookie,
  HarCreator,
  HarEntry,
  HarHeader,
  HarLog,
  HarPage,
  HarPageTimings,
  HarPostData,
  HarQueryString,
  HarRequest,
  HarResponse,
  HarTimings,
  HarValidationIssue,
  HarValidationResult,
} from './types.js';

const ISO_8601_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):?(\d{2}))$/;

const SUPPORTED_HAR_VERSIONS = new Set(['1.1', '1.2']);

function own(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

export class HarValidationError extends Error {
  readonly errors: HarValidationIssue[];

  constructor(errors: HarValidationIssue[]) {
    const first = errors[0];
    super(
      first
        ? `Invalid HAR 1.2 (${first.instancePath || '/'}: ${first.message})`
        : 'Invalid HAR 1.2 document',
    );
    this.name = 'HarValidationError';
    this.errors = errors;
  }
}

/**
 * Drop-in zero-dependency validator for full HAR 1.1/1.2 archives (`{ log: ... }`).
 */
export function validateHar(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  if (!isObj(input)) {
    return {
      valid: false,
      errors: [{ instancePath: '', keyword: 'type', message: 'HAR root must be an object' }],
    };
  }
  const log = own(input, 'log');
  if (!isObj(log)) {
    errors.push({ instancePath: '/log', keyword: 'required', message: 'Missing required "log" object' });
    return { valid: false, errors };
  }
  validateLogInternal(log, '/log', errors);
  return { valid: errors.length === 0, errors };
}

export function validateLog(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateLogInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

function validateLogInternal(log: unknown, basePath: string, errors: HarValidationIssue[]): void {
  if (!isObj(log)) {
    errors.push({ instancePath: basePath, keyword: 'type', message: 'log must be an object' });
    return;
  }
  const ver = reqString(log, 'version', basePath, errors, true);
  if (ver !== undefined && !SUPPORTED_HAR_VERSIONS.has(ver)) {
    errors.push({
      instancePath: `${basePath}/version`,
      keyword: 'enum',
      message: `Unsupported HAR version "${ver}"; expected "1.2" or "1.1"`,
    });
  }
  validateCreatorInternal(own(log, 'creator'), `${basePath}/creator`, errors, true);
  const browserVal = own(log, 'browser');
  if (browserVal !== undefined) {
    validateCreatorInternal(browserVal, `${basePath}/browser`, errors, false);
  }
  optString(log, 'comment', basePath, errors);

  const pagesVal = own(log, 'pages');
  const hasPages = pagesVal !== undefined;
  const pageIds = new Set<string>();
  if (hasPages) {
    if (!Array.isArray(pagesVal)) {
      errors.push({ instancePath: `${basePath}/pages`, keyword: 'type', message: 'pages must be an array' });
    } else {
      pagesVal.forEach((page, idx) => {
        const pPath = `${basePath}/pages/${idx}`;
        const id = validatePageInternal(page, pPath, errors);
        if (id) pageIds.add(id);
      });
    }
  }

  const entriesVal = own(log, 'entries');
  if (!Array.isArray(entriesVal)) {
    errors.push({ instancePath: `${basePath}/entries`, keyword: 'required', message: 'entries must be an array' });
  } else {
    entriesVal.forEach((entry, idx) => {
      const entryPath = `${basePath}/entries/${idx}`;
      validateEntryInternal(entry, entryPath, errors);
      if (isObj(entry)) {
        const pageref = own(entry, 'pageref');
        if (pageref !== undefined) {
          if (typeof pageref !== 'string' || pageref.trim().length === 0) {
            errors.push({
              instancePath: `${entryPath}/pageref`,
              keyword: 'type',
              message: 'pageref must be a non-empty string when present',
            });
          } else if (hasPages && Array.isArray(pagesVal) && !pageIds.has(pageref)) {
            errors.push({
              instancePath: `${entryPath}/pageref`,
              keyword: 'reference',
              message: `pageref "${pageref}" does not match any id in log.pages`,
            });
          }
        }
      }
    });
  }
}

export function assertValidHar(input: unknown): asserts input is Har {
  const res = validateHar(input);
  if (!res.valid) {
    throw new HarValidationError(res.errors);
  }
}

export function assertValidLog(input: unknown): asserts input is HarLog {
  const res = validateLog(input);
  if (!res.valid) throw new HarValidationError(res.errors);
}

export function validateEntry(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateEntryInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function assertValidEntry(input: unknown): asserts input is HarEntry {
  const res = validateEntry(input);
  if (!res.valid) throw new HarValidationError(res.errors);
}

export function validateRequest(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateRequestInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function assertValidRequest(input: unknown): asserts input is HarRequest {
  const res = validateRequest(input);
  if (!res.valid) throw new HarValidationError(res.errors);
}

export function validateResponse(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateResponseInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function assertValidResponse(input: unknown): asserts input is HarResponse {
  const res = validateResponse(input);
  if (!res.valid) throw new HarValidationError(res.errors);
}

export function validateCreator(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateCreatorInternal(input, '', errors, true);
  return { valid: errors.length === 0, errors };
}

export function validatePage(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validatePageInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function validatePageTimings(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validatePageTimingsInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function validateCache(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateCacheInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function validateCacheEntry(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  if (!isObj(input)) {
    errors.push({ instancePath: '', keyword: 'type', message: 'cache entry must be an object' });
  } else {
    validateCacheState(input, '', errors);
  }
  return { valid: errors.length === 0, errors };
}

export function validateContent(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateContentInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function validateCookie(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateCookieItem(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function validateHeader(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateNameValueItem(input, '', errors, true);
  return { valid: errors.length === 0, errors };
}

export function validateQuery(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateNameValueItem(input, '', errors, false);
  return { valid: errors.length === 0, errors };
}

export function validatePostData(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validatePostDataInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export function validateTimings(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  validateTimingsInternal(input, '', errors);
  return { valid: errors.length === 0, errors };
}

export type {
  HarCache,
  HarCacheEntry,
  HarContent,
  HarCookie,
  HarCreator,
  HarHeader,
  HarPage,
  HarPageTimings,
  HarPostData,
  HarQueryString,
  HarTimings,
};

function validatePageInternal(page: unknown, pPath: string, errors: HarValidationIssue[]): string | undefined {
  if (!isObj(page)) {
    errors.push({ instancePath: pPath, keyword: 'type', message: 'page must be an object' });
    return undefined;
  }
  validateIsoDate(own(page, 'startedDateTime'), `${pPath}/startedDateTime`, errors);
  const id = reqString(page, 'id', pPath, errors, true);
  reqString(page, 'title', pPath, errors, false);
  validatePageTimingsInternal(own(page, 'pageTimings'), `${pPath}/pageTimings`, errors);
  optString(page, 'comment', pPath, errors);
  return id;
}

function validatePageTimingsInternal(pt: unknown, ptPath: string, errors: HarValidationIssue[]): void {
  if (!isObj(pt)) {
    errors.push({
      instancePath: ptPath,
      keyword: 'required',
      message: 'pageTimings must be an object',
    });
    return;
  }
  optNullableMinNumber(pt, 'onContentLoad', -1, ptPath, errors);
  optNullableMinNumber(pt, 'onLoad', -1, ptPath, errors);
  optString(pt, 'comment', ptPath, errors);
}

function validateCreatorInternal(val: unknown, path: string, errors: HarValidationIssue[], required: boolean): void {
  if (!isObj(val)) {
    if (required || val !== undefined) {
      errors.push({ instancePath: path, keyword: 'type', message: 'Expected creator/browser object' });
    }
    return;
  }
  reqString(val, 'name', path, errors, true);
  reqString(val, 'version', path, errors, true);
  optString(val, 'comment', path, errors);
}

function validateCacheInternal(cache: unknown, cPath: string, errors: HarValidationIssue[]): void {
  if (!isObj(cache)) {
    errors.push({ instancePath: cPath, keyword: 'required', message: 'cache must be an object' });
    return;
  }
  validateCacheState(own(cache, 'beforeRequest'), `${cPath}/beforeRequest`, errors);
  validateCacheState(own(cache, 'afterRequest'), `${cPath}/afterRequest`, errors);
  optString(cache, 'comment', cPath, errors);
}

function validateTimingsInternal(t: unknown, tPath: string, errors: HarValidationIssue[]): void {
  if (!isObj(t)) {
    errors.push({ instancePath: tPath, keyword: 'required', message: 'timings must be an object' });
    return;
  }
  optNullableMinNumber(t, 'blocked', -1, tPath, errors);
  optNullableMinNumber(t, 'dns', -1, tPath, errors);
  optNullableMinNumber(t, 'connect', -1, tPath, errors);
  reqMinNumber(t, 'send', -1, tPath, errors);
  reqMinNumber(t, 'wait', -1, tPath, errors);
  reqMinNumber(t, 'receive', -1, tPath, errors);
  optNullableMinNumber(t, 'ssl', -1, tPath, errors);
  optString(t, 'comment', tPath, errors);
}

function validateEntryInternal(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'entry must be an object' });
    return;
  }
  validateIsoDate(own(val, 'startedDateTime'), `${path}/startedDateTime`, errors);
  reqMinNumber(val, 'time', 0, path, errors);
  validateRequestInternal(own(val, 'request'), `${path}/request`, errors);
  validateResponseInternal(own(val, 'response'), `${path}/response`, errors);
  validateCacheInternal(own(val, 'cache'), `${path}/cache`, errors);
  validateTimingsInternal(own(val, 'timings'), `${path}/timings`, errors);
  optString(val, 'serverIPAddress', path, errors);
  optString(val, 'connection', path, errors);
  optString(val, 'comment', path, errors);

  const wsMsgs = own(val, '_webSocketMessages');
  if (wsMsgs !== undefined) {
    const wsPath = `${path}/_webSocketMessages`;
    if (!Array.isArray(wsMsgs)) {
      errors.push({ instancePath: wsPath, keyword: 'type', message: '_webSocketMessages must be an array' });
    } else {
      wsMsgs.forEach((m, idx) => {
        const mPath = `${wsPath}/${idx}`;
        if (!isObj(m)) {
          errors.push({ instancePath: mPath, keyword: 'type', message: 'WebSocket message must be an object' });
          return;
        }
        reqString(m, 'type', mPath, errors, true);
        reqMinNumber(m, 'time', 0, mPath, errors);
        const op = own(m, 'opcode');
        if (typeof op !== 'number' || !Number.isInteger(op)) {
          errors.push({ instancePath: `${mPath}/opcode`, keyword: 'type', message: 'opcode must be an integer' });
        }
        reqString(m, 'data', mPath, errors, false);
      });
    }
  }
}

function validatePostDataInternal(pd: unknown, pdPath: string, errors: HarValidationIssue[]): void {
  if (!isObj(pd)) {
    errors.push({ instancePath: pdPath, keyword: 'type', message: 'postData must be an object' });
    return;
  }
  reqString(pd, 'mimeType', pdPath, errors, false);
  optString(pd, 'text', pdPath, errors);
  optString(pd, 'comment', pdPath, errors);
  const params = own(pd, 'params');
  if (params !== undefined) {
    if (!Array.isArray(params)) {
      errors.push({ instancePath: `${pdPath}/params`, keyword: 'type', message: 'postData.params must be an array' });
    } else {
      params.forEach((p, idx) => {
        const pPath = `${pdPath}/params/${idx}`;
        if (!isObj(p)) {
          errors.push({ instancePath: pPath, keyword: 'type', message: 'param must be an object' });
          return;
        }
        reqString(p, 'name', pPath, errors, false);
        optString(p, 'value', pPath, errors);
        optString(p, 'fileName', pPath, errors);
        optString(p, 'contentType', pPath, errors);
        optString(p, 'comment', pPath, errors);
      });
    }
  }
}

function validateRequestInternal(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'request must be an object' });
    return;
  }
  reqString(val, 'method', path, errors, true);
  reqString(val, 'url', path, errors, true);
  reqString(val, 'httpVersion', path, errors, false);
  validateCookies(own(val, 'cookies'), `${path}/cookies`, errors);
  validateNameValues(own(val, 'headers'), `${path}/headers`, errors, true);
  validateNameValues(own(val, 'queryString'), `${path}/queryString`, errors, false);

  const pd = own(val, 'postData');
  if (pd !== undefined) {
    validatePostDataInternal(pd, `${path}/postData`, errors);
  }

  reqMinNumber(val, 'headersSize', -1, path, errors);
  reqMinNumber(val, 'bodySize', -1, path, errors);
  optString(val, 'comment', path, errors);
}

function validateContentInternal(content: unknown, cPath: string, errors: HarValidationIssue[]): void {
  if (!isObj(content)) {
    errors.push({ instancePath: cPath, keyword: 'required', message: 'content must be an object' });
    return;
  }
  reqMinNumber(content, 'size', -1, cPath, errors);
  const comp = own(content, 'compression');
  if (comp !== undefined && (typeof comp !== 'number' || !Number.isFinite(comp))) {
    errors.push({ instancePath: `${cPath}/compression`, keyword: 'type', message: 'compression must be a number' });
  }
  reqString(content, 'mimeType', cPath, errors, false);
  optString(content, 'text', cPath, errors);
  optString(content, 'encoding', cPath, errors);
  optString(content, 'comment', cPath, errors);
}

function validateResponseInternal(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'response must be an object' });
    return;
  }
  const status = own(val, 'status');
  if (typeof status !== 'number' || !Number.isInteger(status)) {
    errors.push({ instancePath: `${path}/status`, keyword: 'type', message: 'status must be an integer' });
  } else if (status < 0 || status > 599) {
    errors.push({
      instancePath: `${path}/status`,
      keyword: 'range',
      message: 'status must be between 0 and 599',
    });
  }
  reqString(val, 'statusText', path, errors, false);
  reqString(val, 'httpVersion', path, errors, false);
  validateCookies(own(val, 'cookies'), `${path}/cookies`, errors);
  validateNameValues(own(val, 'headers'), `${path}/headers`, errors, true);
  reqString(val, 'redirectURL', path, errors, false);
  reqMinNumber(val, 'headersSize', -1, path, errors);
  reqMinNumber(val, 'bodySize', -1, path, errors);
  validateContentInternal(own(val, 'content'), `${path}/content`, errors);
  optString(val, 'comment', path, errors);
}

function validateCookieItem(c: unknown, cPath: string, errors: HarValidationIssue[]): void {
  if (!isObj(c)) {
    errors.push({ instancePath: cPath, keyword: 'type', message: 'cookie must be an object' });
    return;
  }
  reqString(c, 'name', cPath, errors, true);
  reqString(c, 'value', cPath, errors, false);
  optString(c, 'path', cPath, errors);
  optString(c, 'domain', cPath, errors);
  optString(c, 'sameSite', cPath, errors);
  optString(c, 'comment', cPath, errors);
  const expires = own(c, 'expires');
  if (expires !== undefined && expires !== null && typeof expires !== 'string') {
    errors.push({ instancePath: `${cPath}/expires`, keyword: 'type', message: 'cookie.expires must be a string or null' });
  }
  const httpOnly = own(c, 'httpOnly');
  if (httpOnly !== undefined && typeof httpOnly !== 'boolean') {
    errors.push({ instancePath: `${cPath}/httpOnly`, keyword: 'type', message: 'cookie.httpOnly must be a boolean' });
  }
  const secure = own(c, 'secure');
  if (secure !== undefined && typeof secure !== 'boolean') {
    errors.push({ instancePath: `${cPath}/secure`, keyword: 'type', message: 'cookie.secure must be a boolean' });
  }
}

function validateCookies(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'cookies must be an array' });
    return;
  }
  val.forEach((c, idx) => {
    validateCookieItem(c, `${path}/${idx}`, errors);
  });
}

function validateNameValueItem(nv: unknown, nvPath: string, errors: HarValidationIssue[], nonEmptyName: boolean): void {
  if (!isObj(nv)) {
    errors.push({ instancePath: nvPath, keyword: 'type', message: 'Entry must be an object' });
    return;
  }
  reqString(nv, 'name', nvPath, errors, nonEmptyName);
  reqString(nv, 'value', nvPath, errors, false);
  optString(nv, 'comment', nvPath, errors);
}

function validateNameValues(val: unknown, path: string, errors: HarValidationIssue[], nonEmptyName: boolean): void {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'Expected array of { name, value } pairs' });
    return;
  }
  val.forEach((nv, idx) => {
    validateNameValueItem(nv, `${path}/${idx}`, errors, nonEmptyName);
  });
}

function validateCacheState(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (val === undefined || val === null) return;
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'cache entry must be an object or null' });
    return;
  }
  const expires = own(val, 'expires');
  if (expires !== undefined) {
    validateIsoDate(expires, `${path}/expires`, errors);
  }
  validateIsoDate(own(val, 'lastAccess'), `${path}/lastAccess`, errors);
  reqString(val, 'eTag', path, errors, false);
  reqMinNumber(val, 'hitCount', 0, path, errors);
  optString(val, 'comment', path, errors);
}

function isValidCalendarDateTime(val: string): boolean {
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
  if (m[8] !== undefined) {
    const tzH = Number(m[9]);
    const tzM = Number(m[10]);
    if (tzH > 23 || tzM > 59) return false;
  }
  const probe = new Date(Date.UTC(year, month - 1, day));
  return (
    probe.getUTCFullYear() === year &&
    probe.getUTCMonth() === month - 1 &&
    probe.getUTCDate() === day
  );
}

function validateIsoDate(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (typeof val !== 'string' || !isValidCalendarDateTime(val)) {
    errors.push({
      instancePath: path,
      keyword: 'format',
      message: 'Expected valid ISO-8601 date-time string',
    });
  }
}

function reqString(
  obj: Record<string, unknown>,
  key: string,
  basePath: string,
  errors: HarValidationIssue[],
  nonEmpty: boolean,
): string | undefined {
  const val = own(obj, key);
  if (typeof val !== 'string') {
    errors.push({ instancePath: `${basePath}/${key}`, keyword: 'type', message: `"${key}" must be a string` });
    return undefined;
  }
  if (nonEmpty && val.trim().length === 0) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: 'minLength',
      message: `"${key}" must not be empty`,
    });
    return undefined;
  }
  return val;
}

function optString(
  obj: Record<string, unknown>,
  key: string,
  basePath: string,
  errors: HarValidationIssue[],
): void {
  const val = own(obj, key);
  if (val !== undefined && typeof val !== 'string') {
    errors.push({ instancePath: `${basePath}/${key}`, keyword: 'type', message: `"${key}" must be a string` });
  }
}

function reqMinNumber(
  obj: Record<string, unknown>,
  key: string,
  min: number,
  basePath: string,
  errors: HarValidationIssue[],
): void {
  const val = own(obj, key);
  if (typeof val !== 'number' || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: 'minimum',
      message: `"${key}" must be a number >= ${min}`,
    });
  }
}

function optNullableMinNumber(
  obj: Record<string, unknown>,
  key: string,
  min: number,
  basePath: string,
  errors: HarValidationIssue[],
): void {
  const val = own(obj, key);
  if (val === undefined || val === null) return;
  if (typeof val !== 'number' || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: 'minimum',
      message: `"${key}" must be a number >= ${min}`,
    });
  }
}

export function isObj(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

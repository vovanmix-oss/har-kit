import type {
  Har,
  HarEntry,
  HarRequest,
  HarResponse,
  HarValidationIssue,
  HarValidationResult,
} from './types.js';

const ISO_8601_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/;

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
 * Drop-in zero-dependency validator for full HAR 1.2 archives (`{ log: ... }`).
 */
export function validateHar(input: unknown): HarValidationResult {
  const errors: HarValidationIssue[] = [];
  if (!isObj(input)) {
    return {
      valid: false,
      errors: [{ instancePath: '', keyword: 'type', message: 'HAR root must be an object' }],
    };
  }
  const log = input['log'];
  if (!isObj(log)) {
    errors.push({ instancePath: '/log', keyword: 'required', message: 'Missing required "log" object' });
    return { valid: false, errors };
  }

  reqString(log, 'version', '/log', errors, true);
  validateCreator(log['creator'], '/log/creator', errors, true);
  if (log['browser'] !== undefined) {
    validateCreator(log['browser'], '/log/browser', errors, false);
  }

  const pageIds = new Set<string>();
  if (log['pages'] !== undefined) {
    if (!Array.isArray(log['pages'])) {
      errors.push({ instancePath: '/log/pages', keyword: 'type', message: 'pages must be an array' });
    } else {
      log['pages'].forEach((page, idx) => {
        const pPath = `/log/pages/${idx}`;
        if (!isObj(page)) {
          errors.push({ instancePath: pPath, keyword: 'type', message: 'page must be an object' });
          return;
        }
        validateIsoDate(page['startedDateTime'], `${pPath}/startedDateTime`, errors);
        const id = reqString(page, 'id', pPath, errors, true);
        if (id) pageIds.add(id);
        reqString(page, 'title', pPath, errors, false);
        if (!isObj(page['pageTimings'])) {
          errors.push({
            instancePath: `${pPath}/pageTimings`,
            keyword: 'required',
            message: 'pageTimings must be an object',
          });
        } else {
          optMinNumber(page['pageTimings'], 'onContentLoad', -1, `${pPath}/pageTimings`, errors);
          optMinNumber(page['pageTimings'], 'onLoad', -1, `${pPath}/pageTimings`, errors);
        }
      });
    }
  }

  if (!Array.isArray(log['entries'])) {
    errors.push({ instancePath: '/log/entries', keyword: 'required', message: 'entries must be an array' });
  } else {
    log['entries'].forEach((entry, idx) => {
      validateEntryInternal(entry, `/log/entries/${idx}`, errors);
    });
  }

  return { valid: errors.length === 0, errors };
}

export function assertValidHar(input: unknown): asserts input is Har {
  const res = validateHar(input);
  if (!res.valid) {
    throw new HarValidationError(res.errors);
  }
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

function validateCreator(val: unknown, path: string, errors: HarValidationIssue[], required: boolean): void {
  if (!isObj(val)) {
    if (required || val !== undefined) {
      errors.push({ instancePath: path, keyword: 'type', message: 'Expected creator/browser object' });
    }
    return;
  }
  reqString(val, 'name', path, errors, true);
  reqString(val, 'version', path, errors, true);
}

function validateEntryInternal(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'entry must be an object' });
    return;
  }
  validateIsoDate(val['startedDateTime'], `${path}/startedDateTime`, errors);
  reqMinNumber(val, 'time', -1, path, errors);
  validateRequestInternal(val['request'], `${path}/request`, errors);
  validateResponseInternal(val['response'], `${path}/response`, errors);

  if (!isObj(val['cache'])) {
    errors.push({ instancePath: `${path}/cache`, keyword: 'required', message: 'cache must be an object' });
  } else {
    validateCacheState(val['cache']['beforeRequest'], `${path}/cache/beforeRequest`, errors);
    validateCacheState(val['cache']['afterRequest'], `${path}/cache/afterRequest`, errors);
  }

  if (!isObj(val['timings'])) {
    errors.push({ instancePath: `${path}/timings`, keyword: 'required', message: 'timings must be an object' });
  } else {
    const t = val['timings'];
    optMinNumber(t, 'blocked', -1, `${path}/timings`, errors);
    optMinNumber(t, 'dns', -1, `${path}/timings`, errors);
    optMinNumber(t, 'connect', -1, `${path}/timings`, errors);
    reqMinNumber(t, 'send', -1, `${path}/timings`, errors);
    reqMinNumber(t, 'wait', -1, `${path}/timings`, errors);
    reqMinNumber(t, 'receive', -1, `${path}/timings`, errors);
    optMinNumber(t, 'ssl', -1, `${path}/timings`, errors);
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
  validateCookies(val['cookies'], `${path}/cookies`, errors);
  validateNameValues(val['headers'], `${path}/headers`, errors);
  validateNameValues(val['queryString'], `${path}/queryString`, errors);

  if (val['postData'] !== undefined) {
    const pdPath = `${path}/postData`;
    if (!isObj(val['postData'])) {
      errors.push({ instancePath: pdPath, keyword: 'type', message: 'postData must be an object' });
    } else {
      reqString(val['postData'], 'mimeType', pdPath, errors, false);
      if (val['postData']['text'] !== undefined && typeof val['postData']['text'] !== 'string') {
        errors.push({ instancePath: `${pdPath}/text`, keyword: 'type', message: 'postData.text must be a string' });
      }
      if (val['postData']['params'] !== undefined) {
        if (!Array.isArray(val['postData']['params'])) {
          errors.push({ instancePath: `${pdPath}/params`, keyword: 'type', message: 'postData.params must be an array' });
        } else {
          val['postData']['params'].forEach((p, idx) => {
            if (!isObj(p)) {
              errors.push({ instancePath: `${pdPath}/params/${idx}`, keyword: 'type', message: 'param must be an object' });
              return;
            }
            reqString(p, 'name', `${pdPath}/params/${idx}`, errors, false);
          });
        }
      }
    }
  }

  reqNumber(val, 'headersSize', path, errors);
  reqNumber(val, 'bodySize', path, errors);
}

function validateResponseInternal(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'response must be an object' });
    return;
  }
  if (typeof val['status'] !== 'number' || !Number.isInteger(val['status'])) {
    errors.push({ instancePath: `${path}/status`, keyword: 'type', message: 'status must be an integer' });
  }
  reqString(val, 'statusText', path, errors, false);
  reqString(val, 'httpVersion', path, errors, false);
  validateCookies(val['cookies'], `${path}/cookies`, errors);
  validateNameValues(val['headers'], `${path}/headers`, errors);
  reqString(val, 'redirectURL', path, errors, false);
  reqNumber(val, 'headersSize', path, errors);
  reqNumber(val, 'bodySize', path, errors);

  const cPath = `${path}/content`;
  if (!isObj(val['content'])) {
    errors.push({ instancePath: cPath, keyword: 'required', message: 'content must be an object' });
  } else {
    reqNumber(val['content'], 'size', cPath, errors);
    reqString(val['content'], 'mimeType', cPath, errors, false);
    if (val['content']['text'] !== undefined && typeof val['content']['text'] !== 'string') {
      errors.push({ instancePath: `${cPath}/text`, keyword: 'type', message: 'content.text must be a string' });
    }
  }
}

function validateCookies(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'cookies must be an array' });
    return;
  }
  val.forEach((c, idx) => {
    const cPath = `${path}/${idx}`;
    if (!isObj(c)) {
      errors.push({ instancePath: cPath, keyword: 'type', message: 'cookie must be an object' });
      return;
    }
    reqString(c, 'name', cPath, errors, true);
    reqString(c, 'value', cPath, errors, false);
  });
}

function validateNameValues(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'Expected array of { name, value } pairs' });
    return;
  }
  val.forEach((nv, idx) => {
    const nvPath = `${path}/${idx}`;
    if (!isObj(nv)) {
      errors.push({ instancePath: nvPath, keyword: 'type', message: 'Entry must be an object' });
      return;
    }
    reqString(nv, 'name', nvPath, errors, false);
    reqString(nv, 'value', nvPath, errors, false);
  });
}

function validateCacheState(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (val === undefined || val === null) return;
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: 'type', message: 'cache entry must be an object or null' });
    return;
  }
  validateIsoDate(val['lastAccess'], `${path}/lastAccess`, errors);
  reqString(val, 'eTag', path, errors, false);
  reqNumber(val, 'hitCount', path, errors);
}

function validateIsoDate(val: unknown, path: string, errors: HarValidationIssue[]): void {
  if (typeof val !== 'string' || !ISO_8601_RE.test(val) || Number.isNaN(Date.parse(val))) {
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
  const val = obj[key];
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

function reqNumber(obj: Record<string, unknown>, key: string, basePath: string, errors: HarValidationIssue[]): void {
  const val = obj[key];
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    errors.push({ instancePath: `${basePath}/${key}`, keyword: 'type', message: `"${key}" must be a finite number` });
  }
}

function reqMinNumber(
  obj: Record<string, unknown>,
  key: string,
  min: number,
  basePath: string,
  errors: HarValidationIssue[],
): void {
  const val = obj[key];
  if (typeof val !== 'number' || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: 'minimum',
      message: `"${key}" must be a number >= ${min}`,
    });
  }
}

function optMinNumber(
  obj: Record<string, unknown>,
  key: string,
  min: number,
  basePath: string,
  errors: HarValidationIssue[],
): void {
  const val = obj[key];
  if (val === undefined) return;
  if (typeof val !== 'number' || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: 'minimum',
      message: `"${key}" must be a number >= ${min}`,
    });
  }
}

function isObj(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

import type {
  Har,
  HarBrowser,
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
import {
  validateCache,
  validateCacheEntry,
  validateContent,
  validateCookie,
  validateCreator,
  validateEntry,
  validateHar,
  validateHeader,
  validateLog,
  validatePage,
  validatePageTimings,
  validatePostData,
  validateQuery,
  validateRequest,
  validateResponse,
  validateTimings,
} from './validate.js';

export interface HARErrorDetail {
  field: string;
  dataPath: string;
  instancePath: string;
  keyword: string;
  message: string;
}

/**
 * Drop-in Error class compatible with deprecated `har-validator@5.1.5` (`HARError`).
 */
export class HARError extends Error {
  readonly errors: HARErrorDetail[];

  constructor(issues: readonly HarValidationIssue[]) {
    super('validation failed');
    this.name = 'HARError';
    this.errors = issues.map((i) => {
      const dotPath = i.instancePath ? i.instancePath.replace(/\//g, '.') : '';
      return {
        field: dotPath ? `data${dotPath}` : 'data',
        dataPath: dotPath,
        instancePath: i.instancePath,
        keyword: i.keyword,
        message: i.message,
      };
    });
  }
}

function wrapValidator<T>(fn: (data: unknown) => HarValidationResult): (data: unknown) => Promise<T> {
  return async (data: unknown): Promise<T> => {
    const res = fn(data);
    if (!res.valid) throw new HARError(res.errors);
    return data as T;
  };
}

export const har = wrapValidator<Har>(validateHar);
export const log = wrapValidator<HarLog>(validateLog);
export const entry = wrapValidator<HarEntry>(validateEntry);
export const request = wrapValidator<HarRequest>(validateRequest);
export const response = wrapValidator<HarResponse>(validateResponse);
export const cache = wrapValidator<HarCache>(validateCache);
export const beforeRequest = wrapValidator<HarCacheEntry>(validateCacheEntry);
export const afterRequest = wrapValidator<HarCacheEntry>(validateCacheEntry);
export const content = wrapValidator<HarContent>(validateContent);
export const cookie = wrapValidator<HarCookie>(validateCookie);
export const creator = wrapValidator<HarCreator>(validateCreator);
export const browser = wrapValidator<HarBrowser>(validateCreator);
export const header = wrapValidator<HarHeader>(validateHeader);
export const page = wrapValidator<HarPage>(validatePage);
export const pageTimings = wrapValidator<HarPageTimings>(validatePageTimings);
export const postData = wrapValidator<HarPostData>(validatePostData);
export const query = wrapValidator<HarQueryString>(validateQuery);
export const queryString = wrapValidator<HarQueryString>(validateQuery);
export const timings = wrapValidator<HarTimings>(validateTimings);

export const harValidator = {
  afterRequest,
  beforeRequest,
  browser,
  cache,
  content,
  cookie,
  creator,
  entry,
  har,
  header,
  log,
  page,
  pageTimings,
  postData,
  query,
  queryString,
  request,
  response,
  timings,
  HARError,
};

export default harValidator;

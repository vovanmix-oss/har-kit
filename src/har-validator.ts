import type { Har, HarEntry, HarRequest, HarResponse, HarValidationIssue } from './types.js';
import { validateEntry, validateHar, validateRequest, validateResponse } from './validate.js';

/**
 * Drop-in Error class compatible with deprecated `har-validator@5.1.5` (`HARError`).
 */
export class HARError extends Error {
  readonly errors: Array<{ field: string; message: string; keyword: string }>;

  constructor(issues: readonly HarValidationIssue[]) {
    super('validation failed');
    this.name = 'HARError';
    this.errors = issues.map((i) => ({
      field: i.instancePath ? `data${i.instancePath.replace(/\//g, '.')}` : 'data',
      message: i.message,
      keyword: i.keyword,
    }));
  }
}

export async function har(data: unknown): Promise<Har> {
  const res = validateHar(data);
  if (!res.valid) throw new HARError(res.errors);
  return data as Har;
}

export async function log(data: unknown): Promise<Har['log']> {
  const res = validateHar({ log: data });
  if (!res.valid) throw new HARError(res.errors);
  return data as Har['log'];
}

export async function entry(data: unknown): Promise<HarEntry> {
  const res = validateEntry(data);
  if (!res.valid) throw new HARError(res.errors);
  return data as HarEntry;
}

export async function request(data: unknown): Promise<HarRequest> {
  const res = validateRequest(data);
  if (!res.valid) throw new HARError(res.errors);
  return data as HarRequest;
}

export async function response(data: unknown): Promise<HarResponse> {
  const res = validateResponse(data);
  if (!res.valid) throw new HARError(res.errors);
  return data as HarResponse;
}

export const harValidator = { har, log, entry, request, response, HARError };
export default harValidator;

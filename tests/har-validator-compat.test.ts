import { describe, expect, it } from 'vitest';
import harValidatorDefault, {
  afterRequest,
  beforeRequest,
  browser,
  cache,
  content,
  cookie,
  creator,
  entry,
  har,
  HARError,
  harValidator,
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
} from '../src/har-validator.js';

describe('har-validator drop-in compatibility shim (all 19 validators + HARError)', () => {
  const validCreator = { name: 'har-kit', version: '0.1.4', comment: 'ok' };
  const validPageTimings = { onContentLoad: 12, onLoad: 25 };
  const validPage = {
    startedDateTime: '2026-12-30T10:00:00.000Z',
    id: 'page_1',
    title: 'Home',
    pageTimings: validPageTimings,
  };
  const validCookie = {
    name: 'sid',
    value: 'abc',
    path: '/',
    domain: 'example.com',
    expires: '2026-12-31T10:00:00.000Z',
    httpOnly: true,
    secure: true,
  };
  const validHeader = { name: 'Accept', value: 'application/json' };
  const validQuery = { name: 'q', value: 'search' };
  const validPostData = {
    mimeType: 'application/x-www-form-urlencoded',
    params: [{ name: 'field', value: 'v', fileName: 'f.txt', contentType: 'text/plain' }],
    text: 'field=v',
  };
  const validRequest = {
    method: 'POST',
    url: 'https://example.com/api?q=search',
    httpVersion: 'HTTP/1.1',
    cookies: [validCookie],
    headers: [validHeader],
    queryString: [validQuery],
    postData: validPostData,
    headersSize: 120,
    bodySize: 7,
  };
  const validContent = { size: 2, compression: 0, mimeType: 'application/json', text: '{}' };
  const validResponse = {
    status: 200,
    statusText: 'OK',
    httpVersion: 'HTTP/1.1',
    cookies: [validCookie],
    headers: [validHeader],
    content: validContent,
    redirectURL: '',
    headersSize: 80,
    bodySize: 2,
  };
  const validCacheEntry = {
    expires: '2026-12-31T00:00:00.000Z',
    lastAccess: '2026-12-30T00:00:00.000Z',
    eTag: '"etag-1"',
    hitCount: 3,
  };
  const validCache = { beforeRequest: validCacheEntry, afterRequest: null };
  const validTimings = { blocked: 1, dns: 1, connect: 2, send: 1, wait: 10, receive: 2, ssl: 1 };
  const validEntry = {
    pageref: 'page_1',
    startedDateTime: '2026-12-30T10:00:01.000Z',
    time: 17,
    request: validRequest,
    response: validResponse,
    cache: validCache,
    timings: validTimings,
    serverIPAddress: '93.184.216.34',
    connection: '443',
  };
  const validLog = {
    version: '1.2',
    creator: validCreator,
    browser: validCreator,
    pages: [validPage],
    entries: [validEntry],
  };
  const validHar = { log: validLog };

  it('resolves valid payloads across all 19 validators and exports default + named bindings', async () => {
    expect(harValidatorDefault).toBe(harValidator);
    await expect(har(validHar)).resolves.toEqual(validHar);
    await expect(log(validLog)).resolves.toEqual(validLog);
    await expect(entry(validEntry)).resolves.toEqual(validEntry);
    await expect(request(validRequest)).resolves.toEqual(validRequest);
    await expect(response(validResponse)).resolves.toEqual(validResponse);
    await expect(cache(validCache)).resolves.toEqual(validCache);
    await expect(beforeRequest(validCacheEntry)).resolves.toEqual(validCacheEntry);
    await expect(afterRequest(validCacheEntry)).resolves.toEqual(validCacheEntry);
    await expect(content(validContent)).resolves.toEqual(validContent);
    await expect(cookie(validCookie)).resolves.toEqual(validCookie);
    await expect(creator(validCreator)).resolves.toEqual(validCreator);
    await expect(browser(validCreator)).resolves.toEqual(validCreator);
    await expect(header(validHeader)).resolves.toEqual(validHeader);
    await expect(page(validPage)).resolves.toEqual(validPage);
    await expect(pageTimings(validPageTimings)).resolves.toEqual(validPageTimings);
    await expect(postData(validPostData)).resolves.toEqual(validPostData);
    await expect(query(validQuery)).resolves.toEqual(validQuery);
    await expect(queryString(validQuery)).resolves.toEqual(validQuery);
    await expect(timings(validTimings)).resolves.toEqual(validTimings);
  });

  it('rejects invalid payloads across sub-validators with HARError and clean data.* paths', async () => {
    await expect(har({ log: { version: '9.9' } })).rejects.toBeInstanceOf(HARError);

    let logErr: HARError | undefined;
    try {
      await log({ version: '9.9', creator: validCreator, entries: [] });
    } catch (e) {
      logErr = e as HARError;
    }
    expect(logErr).toBeInstanceOf(HARError);
    expect(logErr!.errors[0]?.field).toBe('data.version');
    expect(logErr!.errors[0]?.dataPath).toBe('.version');

    await expect(entry('bad')).rejects.toBeInstanceOf(HARError);
    await expect(request(null)).rejects.toBeInstanceOf(HARError);
    await expect(response({ status: 999 })).rejects.toBeInstanceOf(HARError);
    await expect(cache('bad')).rejects.toBeInstanceOf(HARError);
    await expect(beforeRequest(null)).rejects.toBeInstanceOf(HARError);
    await expect(afterRequest({ lastAccess: 'bad-date' })).rejects.toBeInstanceOf(HARError);
    await expect(content({ size: -5, mimeType: 'text/plain' })).rejects.toBeInstanceOf(HARError);
    await expect(cookie({ name: 'c', value: 'v', httpOnly: 'yes' })).rejects.toBeInstanceOf(HARError);
    await expect(creator({ name: '', version: '1' })).rejects.toBeInstanceOf(HARError);
    await expect(header({ name: '', value: 'x' })).rejects.toBeInstanceOf(HARError);
    await expect(page({ startedDateTime: '2026-02-30T00:00:00Z' })).rejects.toBeInstanceOf(HARError);
    await expect(pageTimings(null)).rejects.toBeInstanceOf(HARError);
    await expect(postData({ mimeType: 123 })).rejects.toBeInstanceOf(HARError);
    await expect(query({ name: 123, value: 'v' })).rejects.toBeInstanceOf(HARError);
    await expect(timings({ send: -5, wait: 0, receive: 0 })).rejects.toBeInstanceOf(HARError);
  });
});

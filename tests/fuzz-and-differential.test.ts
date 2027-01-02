import { createRequire } from 'node:module';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import {
  assertValidEntry,
  assertValidHar,
  assertValidLog,
  assertValidRequest,
  assertValidResponse,
  HAR_KIT_VERSION,
  HarValidationError,
  redactHar,
  redactHarWithReport,
  scanHarLeaks,
  summarizeHar,
  validateHar,
  type Har,
} from '../src/index.js';

const require = createRequire(import.meta.url);
const harSchema = require('har-schema') as Record<string, object>;
const AjvCtor = (require('ajv').default ?? require('ajv')) as new (opts: Record<string, unknown>) => {
  addMetaSchema(s: object): void;
  addSchema(s: object): void;
  getSchema(id: string): ((data: unknown) => boolean) | undefined;
};
const addFormats = (require('ajv-formats').default ?? require('ajv-formats')) as (ajv: unknown) => void;

function createCanonicalHarAjvValidator(): (data: unknown) => boolean {
  const ajv = new AjvCtor({ strict: false, allErrors: true });
  ajv.addMetaSchema(require('ajv/dist/refs/json-schema-draft-06.json'));
  addFormats(ajv);
  for (const schemaObj of Object.values(harSchema)) {
    ajv.addSchema(schemaObj);
  }
  const validate = ajv.getSchema('har.json#');
  if (!validate) throw new Error('Failed to compile har.json#');
  return validate;
}

function captureIo<T>(fn: () => Promise<T>): Promise<{ result: T; stdout: string; stderr: string }> {
  const outChunks: string[] = [];
  const errChunks: string[] = [];
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    outChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    errChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  }) as typeof process.stderr.write;
  return fn()
    .then((result) => ({ result, stdout: outChunks.join(''), stderr: errChunks.join('') }))
    .finally(() => {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
    });
}

function makeBaseEntry(overrides: Record<string, unknown> = {}) {
  return {
    startedDateTime: '2026-12-30T10:00:00.000Z',
    time: 12.5,
    request: {
      method: 'GET',
      url: 'https://api.example.com/v1/items',
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: [],
      queryString: [],
      headersSize: -1,
      bodySize: 0,
    },
    response: {
      status: 200,
      statusText: 'OK',
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: [],
      content: { size: 2, mimeType: 'application/json', text: '{}' },
      redirectURL: '',
      headersSize: -1,
      bodySize: 2,
    },
    cache: {},
    timings: { send: 1, wait: 10, receive: 1.5 },
    ...overrides,
  };
}

describe('har-kit L3/L5 hardening: regressions, har-schema differential fuzzing, scaling, and CLI branches', () => {
  it('closes all P0/P1 IMDS, FQDN trailing-dot, RFC1918 10.255.x.x / ULA fdff:: sentinel, compound secret key, and summarizeHar email leaks', () => {
    const har: Har = {
      log: {
        version: '1.2',
        creator: { name: 'AuditSuite', version: HAR_KIT_VERSION },
        entries: [
          makeBaseEntry({
            serverIPAddress: '::ffff:169.254.169.254',
            request: {
              method: 'POST',
              url: 'http://metadata.google.internal./computeMetadata/v1/instance/service-accounts/default/token?api_token=gcp_q_tok_123',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [{ name: 'Metadata-Flavor', value: 'Google' }],
              queryString: [{ name: 'api_token', value: 'gcp_q_tok_123' }],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  db_password: 'my_db_pw_value_123',
                  api_token: 'my_api_tok_value_456',
                  user: {
                    userPassword: 'user_pw_value_789',
                    auth: { mySecret: 'nested_secret_value_000' },
                  },
                  usage: {
                    input_tokens: 512,
                    output_tokens: 128,
                    max_tokens: 4096,
                    next_page_token: 'cursor_page_2',
                  },
                  real_10_255: '10.255.12.34',
                  real_fdff: 'fdff::1234:5678',
                  real_redacted_host: 'redacted-host-prod.internal',
                  mapped_dotted: 'server=::ffff:169.254.169.254',
                  mapped_hex: 'server=::ffff:a9fe:a9fe',
                }),
              },
              headersSize: -1,
              bodySize: 100,
            },
            response: {
              status: 302,
              statusText: 'Found',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              content: {
                size: 50,
                mimeType: 'text/plain',
                text: 'wss://user:pw@box.ts.net./ws?client_token=ws_secret_999 Bearer%20eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig123456789012',
              },
              redirectURL: 'https://api.example.com/users/alice.smith@corp.io/profile',
              headersSize: -1,
              bodySize: 50,
            },
            _webSocketMessages: [
              {
                type: 'receive',
                time: 2,
                opcode: 2,
                data: Buffer.from(JSON.stringify({ db_password: 'binary_ws_password_999' }), 'utf8').toString('base64'),
              },
            ],
          }) as Har['log']['entries'][number],
          makeBaseEntry({
            serverIPAddress: '[::ffff:a9fe:a9fe]',
            request: {
              method: 'GET',
              url: 'https://api.example.com/users/ceo.private@corp.io/billing',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              queryString: [],
              headersSize: -1,
              bodySize: 0,
            },
            response: {
              status: 503,
              statusText: 'Unavailable',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              content: { size: 0, mimeType: 'text/plain', text: '' },
              redirectURL: '',
              headersSize: -1,
              bodySize: -1,
            },
          }) as Har['log']['entries'][number],
        ],
      },
    };

    const { har: clean, findings } = redactHarWithReport(har, { salt: 'r4-salt', scrubEmails: true });
    expect(findings.length).toBeGreaterThanOrEqual(12);
    expect(validateHar(clean).valid).toBe(true);

    const dump = JSON.stringify(clean);
    for (const secret of [
      '169.254.169.254',
      'a9fe:a9fe',
      'metadata.google.internal',
      'gcp_q_tok_123',
      'my_db_pw_value_123',
      'my_api_tok_value_456',
      'user_pw_value_789',
      'nested_secret_value_000',
      '10.255.12.34',
      'fdff::1234:5678',
      'redacted-host-prod.internal',
      'box.ts.net',
      'ws_secret_999',
      'binary_ws_password_999',
      'alice.smith@corp.io',
      'ceo.private@corp.io',
    ]) {
      expect(dump).not.toContain(secret);
    }

    expect(clean.log.entries[0]!.request.url).toMatch(/^http:\/\/redacted-host-[0-9a-f]{12}\.internal\.\//);
    const bodyJson = JSON.parse(clean.log.entries[0]!.request.postData!.text!);
    expect(bodyJson.usage.input_tokens).toBe(512);
    expect(bodyJson.usage.max_tokens).toBe(4096);
    expect(bodyJson.usage.next_page_token).toBe('cursor_page_2');

    const secondPass = redactHar(clean, { salt: 'r4-salt', scrubEmails: true });
    expect(secondPass).toEqual(clean);
    expect(scanHarLeaks(clean, { salt: 'r4-salt', scrubEmails: true })).toHaveLength(0);

    har.log.entries.push(
      makeBaseEntry({
        request: { ...makeBaseEntry().request, url: '/relative/path' },
        response: { ...makeBaseEntry().response, status: 404, bodySize: -1, content: { size: 42, mimeType: 'text/plain', text: 'nf' } },
      }) as Har['log']['entries'][number],
      makeBaseEntry({
        response: { ...makeBaseEntry().response, status: 101, bodySize: 0, content: { size: 0, mimeType: 'text/plain', text: '' } },
      }) as Har['log']['entries'][number],
    );
    const summary = summarizeHar(har, 2);
    expect(JSON.stringify(summary)).not.toContain('ceo.private@corp.io');
    expect(summary.statusBuckets['3xx']).toBe(1);
    expect(summary.statusBuckets['4xx']).toBe(1);
    expect(summary.statusBuckets['5xx']).toBe(1);
    expect(summary.statusBuckets.other).toBe(1);
    expect(summary.slowestEntries).toHaveLength(2);
  });

  it('enforces Object.hasOwn, calendar ISO-8601 dates, HTTP status/WebSocket/cookie bounds, invalid mode/shape guards, and linear O(N) PEM scanning', () => {
    const protoInherited = Object.create({
      log: Object.create({
        version: '1.2',
        creator: Object.create({ name: 'x', version: '1' }),
        entries: [],
      }),
    });
    expect(validateHar(protoInherited).valid).toBe(false);
    expect(validateHar(null).valid).toBe(false);
    expect(validateHar({ log: null }).valid).toBe(false);

    for (const badDate of [
      '2026-02-30T00:00:00.000Z',
      '2026-02-29T00:00:00.000Z',
      '2026-04-31T12:00:00.000Z',
      '2026-01-15T25:00:00.000Z',
      '2026-01-15T12:00:00+29:00',
    ]) {
      const e = makeBaseEntry({ startedDateTime: badDate });
      expect(validateHar({ log: { version: '1.2', creator: { name: 'a', version: '1' }, entries: [e] } }).valid).toBe(
        false,
      );
    }
    const leapEntry = makeBaseEntry({ startedDateTime: '2024-02-29T23:59:59.123+05:30' });
    expect(
      validateHar({ log: { version: '1.2', creator: { name: 'a', version: '1' }, entries: [leapEntry] } }).valid,
    ).toBe(true);

    const badEntry = makeBaseEntry({
      time: -1,
      _webSocketMessages: ['bad-ws', { type: 'send', time: -1, opcode: 1.5, data: 123 }],
      request: {
        method: 'POST',
        url: 'https://example.com',
        httpVersion: 'HTTP/1.1',
        cookies: ['not-obj', { name: 'c', value: 'v', httpOnly: 'yes', secure: 1, expires: 123 }],
        headers: ['not-obj', { name: '', value: 'v' }],
        queryString: [{ name: 'k', value: 'v' }],
        postData: { mimeType: 'multipart/form-data', params: ['bad', { name: 'p', value: 123 }] },
        headersSize: -1,
        bodySize: 0,
      },
      response: {
        status: 700,
        statusText: 'Bad',
        httpVersion: 'HTTP/1.1',
        cookies: [],
        headers: [],
        content: { size: 0, compression: 'bad', mimeType: 'text/plain', encoding: 123 },
        redirectURL: '',
        headersSize: -1,
        bodySize: 0,
      },
      cache: { beforeRequest: 'bad', afterRequest: { lastAccess: 'bad', eTag: 'e', hitCount: -1 } },
      timings: 'bad',
    });
    const badHarRes = validateHar({
      log: {
        version: '1.2',
        creator: 'bad',
        browser: 123,
        pages: ['bad', { startedDateTime: '2026-01-01T00:00:00Z', id: 'p1', title: 't', pageTimings: 'bad' }],
        entries: [badEntry],
      },
    });
    expect(badHarRes.valid).toBe(false);
    expect(badHarRes.errors.length).toBeGreaterThanOrEqual(10);

    expect(() => assertValidHar(null)).toThrow(HarValidationError);
    expect(() => assertValidLog('bad')).toThrow(HarValidationError);
    expect(() => assertValidEntry('bad')).toThrow(HarValidationError);
    expect(() => assertValidRequest('bad')).toThrow(HarValidationError);
    expect(() => assertValidResponse('bad')).toThrow(HarValidationError);

    expect(() => redactHar({ log: {} } as unknown as Har)).toThrow(HarValidationError);
    expect(() =>
      redactHar(
        { log: { version: '1.2', creator: { name: 'a', version: '1' }, entries: [] } },
        { mode: 'bogus' as 'static' },
      ),
    ).toThrow(RangeError);

    let deepObj: unknown = { password: 'deep_secret_value' };
    for (let i = 0; i < 80; i++) deepObj = { inner: deepObj };
    const deepHar: Har = {
      log: {
        version: '1.2',
        creator: { name: 'DeepTest', version: '1.0' },
        entries: [
          makeBaseEntry({
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              content: { size: 100, mimeType: 'application/json', text: JSON.stringify(deepObj) },
              redirectURL: '',
              headersSize: -1,
              bodySize: 100,
            },
          }) as Har['log']['entries'][number],
        ],
      },
    };
    expect(() => redactHar(deepHar)).not.toThrow();

    const realPem = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAL7+secretkeymaterial==\n-----END RSA PRIVATE KEY-----';
    const hostilePemText =
      '-----BEGIN PRIVATE KEY-----'.repeat(2000) +
      'x'.repeat(10000) +
      '-----END CERTIFICATE----- ' +
      realPem;
    const pemHar: Har = {
      log: {
        version: '1.2',
        creator: { name: 'PemScale', version: '1.0' },
        entries: [
          makeBaseEntry({
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              content: { size: hostilePemText.length, mimeType: 'text/plain', text: hostilePemText },
              redirectURL: '',
              headersSize: -1,
              bodySize: hostilePemText.length,
            },
          }) as Har['log']['entries'][number],
        ],
      },
    };
    const t0 = performance.now();
    const scrubbedPem = redactHar(pemHar);
    const dt = performance.now() - t0;
    expect(dt).toBeLessThan(150);
    expect(scrubbedPem.log.entries[0]!.response.content.text).not.toContain('MIIBOgIBAAJBAL7');
  });

  it('agrees with canonical ajv + har-schema and satisfies fast-check idempotence, non-mutation, and zero-leak laws (120 runs)', () => {
    const ajvValidateHar = createCanonicalHarAjvValidator();

    const safeTokenArb = fc.stringMatching(/^[a-zA-Z0-9_-]{18,32}$/);
    const harArb = fc
      .tuple(safeTokenArb, safeTokenArb, fc.integer({ min: 1, max: 254 }), fc.boolean())
      .map(([qSecret, cookieSecret, hostOctet, useStatic]) => {
        const har: Har = {
          log: {
            version: '1.2',
            creator: { name: 'FastCheck', version: '1.0.0' },
            entries: [
              {
                startedDateTime: '2026-11-15T08:30:00.000Z',
                time: 25,
                serverIPAddress: `10.255.1.${hostOctet}`,
                request: {
                  method: 'POST',
                  url: `https://api.example.com/v1/login?access_token=${qSecret}`,
                  httpVersion: 'HTTP/1.1',
                  cookies: [{ name: 'session', value: cookieSecret, httpOnly: true, secure: true }],
                  headers: [
                    { name: 'Authorization', value: `Bearer ${qSecret}` },
                    { name: 'Content-Type', value: 'application/json' },
                  ],
                  queryString: [{ name: 'access_token', value: qSecret }],
                  postData: {
                    mimeType: 'application/json',
                    text: JSON.stringify({ db_password: cookieSecret, total_tokens: 42 }),
                  },
                  headersSize: -1,
                  bodySize: 40,
                },
                response: {
                  status: 200,
                  statusText: 'OK',
                  httpVersion: 'HTTP/1.1',
                  cookies: [],
                  headers: [{ name: 'Content-Type', value: 'application/json' }],
                  content: {
                    size: 32,
                    mimeType: 'application/json',
                    text: JSON.stringify({ api_token: qSecret, host: 'worker.internal.' }),
                  },
                  redirectURL: '',
                  headersSize: -1,
                  bodySize: 32,
                },
                cache: {},
                timings: { send: 1, wait: 20, receive: 4 },
              },
            ],
          },
        };
        return { har, qSecret, cookieSecret, hostOctet, mode: (useStatic ? 'static' : 'pseudonym') as 'static' | 'pseudonym' };
      });

    fc.assert(
      fc.property(harArb, ({ har, qSecret, cookieSecret, hostOctet, mode }) => {
        const beforeSnap = JSON.stringify(har);
        Object.freeze(har);
        Object.freeze(har.log);

        expect(validateHar(har).valid).toBe(true);
        expect(ajvValidateHar(har)).toBe(true);

        const once = redactHar(har, { mode, salt: 'fc-salt' });
        expect(JSON.stringify(har)).toBe(beforeSnap);
        expect(validateHar(once).valid).toBe(true);
        expect(ajvValidateHar(once)).toBe(true);

        const serialized = JSON.stringify(once);
        expect(serialized).not.toContain(qSecret);
        expect(serialized).not.toContain(cookieSecret);
        expect(serialized).not.toContain(`10.255.1.${hostOctet}`);
        expect(serialized).not.toContain('worker.internal');
        expect(scanHarLeaks(once, { mode, salt: 'fc-salt' })).toHaveLength(0);

        const twice = redactHar(once, { mode, salt: 'fc-salt' });
        expect(twice).toEqual(once);
      }),
      { numRuns: 120 },
    );
  });

  it('covers all CLI commands, --json success & exit-2 structured error paths, --version, --help, and conflict flags', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'har-kit-cli-full-'));
    try {
      const validHarPath = join(dir, 'valid.har');
      const invalidHarPath = join(dir, 'invalid.har');
      const outHarPath = join(dir, 'nested', 'clean.har');
      const validHar: Har = {
        log: {
          version: '1.2',
          creator: { name: 'CliSuite', version: '1.0' },
          entries: [
            makeBaseEntry({
              request: {
                method: 'GET',
                url: 'https://api.example.com/u?api_key=cli_secret_value_12345',
                httpVersion: 'HTTP/1.1',
                cookies: [],
                headers: [],
                queryString: [{ name: 'api_key', value: 'cli_secret_value_12345' }],
                headersSize: -1,
                bodySize: 0,
              },
            }) as Har['log']['entries'][number],
          ],
        },
      };
      await writeFile(validHarPath, JSON.stringify(validHar), 'utf8');
      await writeFile(invalidHarPath, JSON.stringify({ log: { version: '9.9' } }), 'utf8');

      const helpRes = await captureIo(() => runCli(['--help']));
      expect(helpRes.result).toBe(0);
      expect(helpRes.stdout).toContain('Usage:');

      const verRes = await captureIo(() => runCli(['--version']));
      expect(verRes.result).toBe(0);
      expect(verRes.stdout.trim()).toBe(HAR_KIT_VERSION);

      const valOkJson = await captureIo(() => runCli(['validate', validHarPath, '--json']));
      expect(valOkJson.result).toBe(0);
      expect(JSON.parse(valOkJson.stdout).valid).toBe(true);

      const valBadJson = await captureIo(() => runCli(['validate', invalidHarPath, '--json']));
      expect(valBadJson.result).toBe(1);
      expect(JSON.parse(valBadJson.stdout).valid).toBe(false);

      const valBadPlain = await captureIo(() => runCli(['validate', invalidHarPath]));
      expect(valBadPlain.result).toBe(1);
      expect(valBadPlain.stderr).toContain('ERROR');

      const auditLeakJson = await captureIo(() => runCli(['audit', validHarPath, '--json']));
      expect(auditLeakJson.result).toBe(1);
      expect(JSON.parse(auditLeakJson.stdout).leaksCount).toBeGreaterThan(0);

      const redactJson = await captureIo(() => runCli(['redact', validHarPath, '-o', outHarPath, '--json']));
      expect(redactJson.result).toBe(0);
      expect(JSON.parse(redactJson.stdout).redactedCount).toBeGreaterThan(0);
      const writtenClean = await readFile(outHarPath, 'utf8');
      expect(writtenClean).not.toContain('cli_secret_value_12345');

      const redactStdout = await captureIo(() => runCli(['redact', outHarPath]));
      expect(redactStdout.result).toBe(0);
      expect(JSON.parse(redactStdout.stdout).log.version).toBe('1.2');

      const inPlaceCopy = join(dir, 'inplace.har');
      await writeFile(inPlaceCopy, JSON.stringify(validHar), 'utf8');
      const redactInPlace = await captureIo(() => runCli(['redact', inPlaceCopy, '--in-place']));
      expect(redactInPlace.result).toBe(0);

      const sumRes = await captureIo(() => runCli(['summary', outHarPath, '--json']));
      expect(sumRes.result).toBe(0);
      expect(JSON.parse(sumRes.stdout).totalEntries).toBe(1);

      const errMissingJson = await captureIo(() => runCli(['validate', join(dir, 'nope.har'), '--json']));
      expect(errMissingJson.result).toBe(2);
      const parsedErr = JSON.parse(errMissingJson.stdout);
      expect(parsedErr.ok).toBe(false);
      expect(parsedErr.code).toBe(2);

      expect((await captureIo(() => runCli(['redact', validHarPath, '--json']))).result).toBe(2);
      expect((await captureIo(() => runCli(['redact', validHarPath, '--in-place', '-o', outHarPath]))).result).toBe(2);
      expect((await captureIo(() => runCli(['redact', validHarPath, '--mode', 'bad', '-o', outHarPath]))).result).toBe(2);
      expect((await captureIo(() => runCli(['redact', validHarPath, '-o']))).result).toBe(2);
      expect((await captureIo(() => runCli(['redact', validHarPath, '-o', '--in-place']))).result).toBe(2);
      expect((await captureIo(() => runCli(['validate']))).result).toBe(2);
      expect((await captureIo(() => runCli(['validate', validHarPath, validHarPath]))).result).toBe(2);
      expect((await captureIo(() => runCli(['audit', invalidHarPath]))).result).toBe(2);
      expect((await captureIo(() => runCli(['constructor', validHarPath]))).result).toBe(2);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

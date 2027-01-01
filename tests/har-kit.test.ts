import { runCli } from '../src/cli.js';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import {
  assertValidHar,
  HarValidationError,
  redactHar,
  redactHarWithReport,
  scanHarLeaks,
  summarizeHar,
  validateHar,
  type Har,
} from '../src/index.js';

const execFileAsync = promisify(execFile);

function makeFixtureHar(): Har {
  const secretJson = JSON.stringify({
    access_token: 'secret-oauth-access-token-value',
    nested: {
      anthropicKey: 'sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345',
      localTracePath: '/Users/jdoe/projects/secret-app/trace.json',
    },
  });
  const b64Body = Buffer.from(secretJson, 'utf8').toString('base64');

  return {
    log: {
      version: '1.2',
      creator: { name: 'Playwright', version: '1.52.0' },
      pages: [
        {
          startedDateTime: '2026-12-30T10:15:30.000Z',
          id: 'page_1',
          title: 'Checkout',
          pageTimings: { onContentLoad: null, onLoad: 120 },
        },
      ],
      entries: [
        {
          pageref: 'page_1',
          startedDateTime: '2026-12-30T10:15:30.120Z',
          time: 142.5,
          serverIPAddress: '100.88.14.22',
          request: {
            method: 'POST',
            url: 'https://api.example.com/v1/token?api_key=super_secret_query_key&safe=1',
            httpVersion: 'HTTP/2.0',
            cookies: [{ name: 'sid', value: 'live-session-cookie-val', httpOnly: true, secure: true }],
            headers: [
              {
                name: 'Authorization',
                value:
                  'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
              },
              { name: 'Cookie', value: 'sid=live-session-cookie-val; theme=dark' },
              { name: 'X-Custom-Debug', value: 'ghp_1234567890abcdefghijklmnopqrstuvwx' },
            ],
            queryString: [
              { name: 'api_key', value: 'super_secret_query_key' },
              { name: 'safe', value: '1' },
            ],
            postData: {
              mimeType: 'application/x-www-form-urlencoded',
              text: 'client_secret=my_oauth_client_secret&grant_type=client_credentials',
            },
            headersSize: -1,
            bodySize: 67,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/2.0',
            cookies: [{ name: 'refresh_id', value: 'raw-refresh-cookie' }],
            headers: [
              { name: 'Set-Cookie', value: 'refresh_id=raw-refresh-cookie; Path=/; HttpOnly; Secure; SameSite=Strict' },
              { name: 'Content-Type', value: 'application/json' },
            ],
            content: {
              size: Buffer.byteLength(secretJson),
              mimeType: 'application/json',
              text: b64Body,
              encoding: 'base64',
            },
            redirectURL: '',
            headersSize: -1,
            bodySize: Buffer.byteLength(secretJson),
          },
          cache: {},
          timings: { blocked: null, dns: null, send: 1.2, wait: 138.0, receive: 3.3 },
        },
      ],
    },
  };
}

describe('har-kit — HAR 1.2 strict validation', () => {
  it('validates compliant HAR 1.2 archives (including Firefox null timings) and rejects version, pageref, and content.size violations', () => {
    const valid = makeFixtureHar();
    expect(validateHar(valid).valid).toBe(true);
    expect(() => assertValidHar(valid)).not.toThrow();

    const invalid = structuredClone(valid);
    invalid.log.version = '9.9';
    invalid.log.entries[0]!.pageref = 'nonexistent_page';
    invalid.log.entries[0]!.startedDateTime = 'not-a-date';
    invalid.log.entries[0]!.timings.wait = -5;
    invalid.log.entries[0]!.response.content.size = -999;

    const res = validateHar(invalid);
    expect(res.valid).toBe(false);
    const paths = res.errors.map((e) => e.instancePath);
    expect(paths).toContain('/log/version');
    expect(paths).toContain('/log/entries/0/pageref');
    expect(paths).toContain('/log/entries/0/startedDateTime');
    expect(paths).toContain('/log/entries/0/timings/wait');
    expect(paths).toContain('/log/entries/0/response/content/size');
    expect(() => assertValidHar(invalid)).toThrow(HarValidationError);
  });
});

describe('har-kit — adversarial secret, base64url, multipart, WebSocket, and OPSEC redaction', () => {
  it('redacts standard HAR fields while keeping HAR 100% valid', () => {
    const fixture = makeFixtureHar();
    const preLeaks = scanHarLeaks(fixture);
    expect(preLeaks.length).toBeGreaterThanOrEqual(8);

    const { har: scrubbed, findings } = redactHarWithReport(fixture, { salt: 'ci-test' });
    expect(findings.length).toBe(preLeaks.length);
    expect(validateHar(scrubbed).valid).toBe(true);

    const serialized = JSON.stringify(scrubbed);
    expect(serialized).not.toContain('super_secret_query_key');
    expect(serialized).not.toContain('live-session-cookie-val');
    expect(serialized).not.toContain('ghp_1234567890abcdefghijklmnopqrstuvwx');
    expect(serialized).not.toContain('my_oauth_client_secret');
    expect(serialized).not.toContain('raw-refresh-cookie');
    expect(serialized).not.toContain('100.88.14.22');

    const decodedResp = Buffer.from(scrubbed.log.entries[0]!.response.content.text!, 'base64').toString('utf8');
    expect(decodedResp).not.toContain('secret-oauth-access-token-value');
    expect(decodedResp).not.toContain('sk-ant-api03');
    expect(decodedResp).not.toContain('/Users/jdoe/');
    expect(decodedResp).toContain('/Users/redacted-user/projects/secret-app/trace.json');

    const setCookie = scrubbed.log.entries[0]!.response.headers.find((h) => h.name === 'Set-Cookie')!;
    expect(setCookie.value).toContain('HttpOnly');
    expect(setCookie.value).toContain('Secure');
    expect(setCookie.value).toContain('SameSite=Strict');

    expect(scanHarLeaks(scrubbed)).toHaveLength(0);
  });

  it('closes all 10 redaction bypasses (camelCase keys, [REDACTED spoofing, nested JSON, URL-encoded/base64url, multipart, WebSocket, multi-line Set-Cookie, URL username, and salted private IPs)', () => {
    const adversarialJson = {
      accessToken: 'camel-oauth-access-secret',
      clientSecret: 'camel-oauth-client-secret',
      refreshToken: 'camel-oauth-refresh-secret',
      idToken: 'camel-oauth-id-secret',
      authToken: 'camel-oauth-auth-secret',
      nestedJsonString: JSON.stringify({
        api_key: 'nested-stringified-api-key',
        homeDirNoTrailingSlash: '/Users/charlie',
      }),
      notAnIp: '10.999.999.999',
      privateIpv6: 'fd12:3456:789a::1',
      internalHost: 'mac-studio.local',
    };
    const base64UrlUnpadded = Buffer.from(JSON.stringify(adversarialJson), 'utf8')
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');

    const multipartBody = [
      '--boundary123',
      'Content-Disposition: form-data; name="clientSecret"',
      '',
      'multipart-client-secret-val',
      '--boundary123',
      'Content-Disposition: form-data; name="note"',
      '',
      'safe-note-text',
      '--boundary123--',
    ].join('\r\n');

    const har: Har = {
      log: {
        version: '1.2',
        creator: { name: 'AdversarialSuite', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-12-30T11:00:00.000Z',
            time: 10,
            serverIPAddress: '192.168.1.50',
            request: {
              method: 'POST',
              url: 'https://mytokenuser:mypassword@api.example.com/cb?redirect=https%3A%2F%2Fapp.example.com%2Fauth%3Fapi_key%3Dnested_url_secret_999&enc=Bearer%20eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5OSJ9.signature1234567890',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [
                { name: 'Authorization', value: 'Bearer real_secret_with_[REDACTED_FAKE]_inside' },
                { name: 'Private-Token', value: 'glpat-abcdefghijklmnopqrstuvwxyz1234' },
                { name: 'X-Session-Id', value: 'raw-session-header-value-9876' },
              ],
              queryString: [],
              postData: {
                mimeType: 'multipart/form-data; boundary=boundary123',
                text: multipartBody,
              },
              headersSize: -1,
              bodySize: multipartBody.length,
            },
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [
                {
                  name: 'Set-Cookie',
                  value: 'c1=first-cookie-secret; Path=/; HttpOnly\nc2=second-line-cookie-secret; Path=/; Secure',
                },
              ],
              content: {
                size: base64UrlUnpadded.length,
                mimeType: 'application/json',
                text: base64UrlUnpadded,
                encoding: 'base64',
              },
              redirectURL: '',
              headersSize: -1,
              bodySize: base64UrlUnpadded.length,
            },
            cache: {},
            timings: { send: 1, wait: 8, receive: 1 },
            _webSocketMessages: [
              {
                type: 'send',
                time: 1,
                opcode: 1,
                data: JSON.stringify({ accessToken: 'ws-live-access-token' }),
              },
            ],
          },
        ],
      },
    };

    const scrubbedS1 = redactHar(har, { salt: 'salt-one' });
    const scrubbedS2 = redactHar(har, { salt: 'salt-two' });
    expect(scrubbedS1.log.entries[0]!.serverIPAddress).not.toBe('192.168.1.50');
    expect(scrubbedS1.log.entries[0]!.serverIPAddress).not.toBe(scrubbedS2.log.entries[0]!.serverIPAddress);

    const rawDump = JSON.stringify(scrubbedS1);
    const respB64 = scrubbedS1.log.entries[0]!.response.content.text!;
    const stdB64 = respB64.replace(/-/g, '+').replace(/_/g, '/');
    const decodedBody = Buffer.from(stdB64, 'base64').toString('utf8');

    const forbidden = [
      'camel-oauth-access-secret',
      'camel-oauth-client-secret',
      'camel-oauth-refresh-secret',
      'camel-oauth-id-secret',
      'camel-oauth-auth-secret',
      'nested-stringified-api-key',
      '/Users/charlie',
      'fd12:3456:789a::1',
      'mac-studio.local',
      'multipart-client-secret-val',
      'mytokenuser',
      'mypassword',
      'nested_url_secret_999',
      'signature1234567890',
      'real_secret_with_[REDACTED_FAKE]_inside',
      'glpat-abcdefghijklmnopqrstuvwxyz1234',
      'raw-session-header-value-9876',
      'first-cookie-secret',
      'second-line-cookie-secret',
      'ws-live-access-token',
    ];
    for (const secret of forbidden) {
      expect(rawDump).not.toContain(secret);
      expect(decodedBody).not.toContain(secret);
    }
    // Invalid IPv4 octet 10.999.999.999 must NOT be falsely rewritten as an IP
    expect(decodedBody).toContain('10.999.999.999');
  });


  it('preserves valid URL syntax on private hosts with query secrets, scrubs OAuth #fragments, NDJSON lines, double-encoded text tokens, unquoted multipart names, and consistent base64 content.size', () => {
    const rawB64Json = Buffer.from(JSON.stringify({ accessToken: 'heuristic_b64_secret_val' }), 'utf8').toString('base64');
    const har: Har = {
      log: {
        version: '1.2',
        creator: { name: 'EdgeSuite', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-12-30T12:00:00.000Z',
            time: 5,
            request: {
              method: 'POST',
              url: 'https://mac-studio.local:8080/v1/auth?api_key=super_secret_123&ok=1#access_token=frag_oauth_secret&id_token=frag_id_secret',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              queryString: [],
              postData: {
                mimeType: 'multipart/form-data; boundary=ubound',
                text: [
                  '--ubound',
                  'Content-Disposition: form-data; name=clientSecret',
                  '',
                  'unquoted_multipart_secret_value',
                  '--ubound--',
                ].join('\r\n'),
              },
              headersSize: -1,
              bodySize: 100,
            },
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              content: {
                size: 100,
                mimeType: 'application/x-ndjson',
                text: '{"accessToken":"ndjson_secret_1"}\n{"clientSecret":"ndjson_secret_2","note":"prefix Bearer%2520abcdefghijklmnopqrstuvwxyz123456"}',
              },
              redirectURL: 'https://internal.ts.net/done?code=redir_code_999#access_token=redir_frag_secret',
              headersSize: -1,
              bodySize: 100,
            },
            cache: {},
            timings: { send: 1, wait: 3, receive: 1 },
          },
          {
            startedDateTime: '2026-12-30T12:00:01.000Z',
            time: 4,
            request: {
              method: 'GET',
              url: 'https://192.168.1.10:9000/items?token=ip_query_secret',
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
              content: {
                size: rawB64Json.length,
                mimeType: 'text/plain',
                text: rawB64Json,
              },
              redirectURL: '',
              headersSize: -1,
              bodySize: rawB64Json.length,
            },
            cache: {},
            timings: { send: 1, wait: 2, receive: 1 },
          },
        ],
      },
    };

    const scrubbed = redactHar(har, { salt: 'edge-salt' });
    // Every scrubbed URL and redirectURL must parse cleanly with new URL() (zero https%3A%2F%2F corruption!)
    expect(() => new URL(scrubbed.log.entries[0]!.request.url)).not.toThrow();
    expect(() => new URL(scrubbed.log.entries[0]!.response.redirectURL)).not.toThrow();
    expect(() => new URL(scrubbed.log.entries[1]!.request.url)).not.toThrow();
    expect(scanHarLeaks(scrubbed, { salt: 'edge-salt' })).toHaveLength(0);

    const dump = JSON.stringify(scrubbed);
    for (const secret of [
      'mac-studio.local',
      'internal.ts.net',
      '192.168.1.10',
      'super_secret_123',
      'frag_oauth_secret',
      'frag_id_secret',
      'redir_code_999',
      'redir_frag_secret',
      'unquoted_multipart_secret_value',
      'ndjson_secret_1',
      'ndjson_secret_2',
      'abcdefghijklmnopqrstuvwxyz123456',
      'ip_query_secret',
    ]) {
      expect(dump).not.toContain(secret);
    }

    // Decoded UTF-8 byte size parity on heuristic base64 body
    const entry2Content = scrubbed.log.entries[1]!.response.content;
    const decodedEntry2 = Buffer.from(entry2Content.text!, 'base64').toString('utf8');
    expect(decodedEntry2).not.toContain('heuristic_b64_secret_val');
    expect(entry2Content.size).toBe(Buffer.byteLength(decodedEntry2, 'utf8'));
  });

  it('never leaks raw secret URLs or secret prefixes in findings/summarizeHar, and scrubs .internal/.lan, fe80::1, [::1], Basic auth, nested base64 JSON, and --mode=static', async () => {
    const nestedSecretB64 = Buffer.from(JSON.stringify({ access_token: 'nested_b64_secret_token_999' }), 'utf8').toString('base64');
    const basicCreds = Buffer.from('admin:super_secret_basic_pw', 'utf8').toString('base64');
    const fx = makeFixtureHar();
    fx.log.entries[0]!.request.url = 'http://gateway.internal:8080/v1/data?api_key=sk-proj-RAWQUERYSECRET1234567890';
    fx.log.entries[0]!.request.bodySize = -1;
    fx.log.entries[0]!.request.postData = {
      mimeType: 'application/json',
      text: JSON.stringify({ safeNote: 'unchanged' }),
    };
    fx.log.entries[0]!.response.content = {
      size: 100,
      mimeType: 'application/json',
      text: JSON.stringify({
        lanHost: 'http://nas.lan/admin',
        linkLocal: 'fe80::1234:abcd',
        loopbackV6: 'http://[::1]:3000/callback',
        inlineBasic: `Basic ${basicCreds}`,
        variables: { nestedB64: nestedSecretB64 },
      }),
    };

    const { har: clean, findings } = redactHarWithReport(fx);
    const findingsDump = JSON.stringify(findings);
    expect(findingsDump).not.toContain('sk-proj-RAWQUERYSECRET1234567890');
    expect(findingsDump).not.toContain('sk-p');
    expect(findingsDump).not.toContain('gateway.internal');

    const summaryDump = JSON.stringify(summarizeHar(fx));
    expect(summaryDump).not.toContain('sk-proj-RAWQUERYSECRET1234567890');
    expect(summaryDump).not.toContain('gateway.internal');

    expect(clean.log.entries[0]!.request.bodySize).toBe(-1);

    const cleanDump = JSON.stringify(clean);
    for (const leaked of ['gateway.internal', 'nas.lan', 'fe80::1234:abcd', '[::1]', basicCreds, 'nested_b64_secret_token_999']) {
      expect(cleanDump).not.toContain(leaked);
    }
    const respBody = JSON.parse(clean.log.entries[0]!.response.content.text!) as { variables: { nestedB64: string } };
    const decodedNested = Buffer.from(respBody.variables.nestedB64, 'base64').toString('utf8');
    expect(decodedNested).not.toContain('nested_b64_secret_token_999');
    expect(decodedNested).toContain('[REDACTED:');

    const { runCli } = await import('../src/cli.js');
    const { readFile: rf } = await import('node:fs/promises');
    const dir = await mkdtemp(join(tmpdir(), 'har-kit-flags-'));
    try {
      const inHar = join(dir, 'in.har');
      const outHar = join(dir, 'out.har');
      await writeFile(inHar, JSON.stringify(makeFixtureHar()), 'utf8');
      expect(await runCli(['redact', inHar, '--unknown-flag'])).toBe(2);
      expect(await runCli(['redact', inHar, '--mode=static', `-o=${outHar}`])).toBe(0);
      const outText = await rf(outHar, 'utf8');
      expect(outText).toContain('"[REDACTED]"');
      expect(outText).not.toContain('[REDACTED:query:');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('produces accurate summaries and executes CLI via a node_modules/.bin symlink', async () => {
    const summary = summarizeHar(makeFixtureHar());
    expect(summary.totalEntries).toBe(1);
    expect(summary.hosts).toEqual(['api.example.com']);
    expect(summary.statusBuckets['2xx']).toBe(1);

    const dir = await mkdtemp(join(tmpdir(), 'har-kit-cli-'));
    try {
      const harPath = join(dir, 'trace.har');
      await writeFile(harPath, JSON.stringify(makeFixtureHar()), 'utf8');
      const symlinkBin = join(dir, 'har-kit-bin');
      await symlink(resolve('dist/cli.js'), symlinkBin);

      const { stdout: valOut } = await execFileAsync(process.execPath, [symlinkBin, 'validate', harPath]);
      expect(valOut).toContain('Valid HAR 1.2');

      // Audit exits 1 when unredacted leaks exist
      let auditExit = 0;
      try {
        await execFileAsync(process.execPath, [symlinkBin, 'audit', harPath]);
      } catch (e) {
        auditExit = (e as { code?: number }).code ?? 1;
      }
      expect(auditExit).toBe(1);

      const cleanPath = join(dir, 'clean.har');
      await execFileAsync(process.execPath, [symlinkBin, 'redact', '-o', cleanPath, harPath]);
      const { stdout: cleanAudit } = await execFileAsync(process.execPath, [symlinkBin, 'audit', cleanPath]);
      expect(cleanAudit).toContain('0 secrets or OPSEC leaks detected');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('redacts canonical hex IPv4-mapped IPv6 URLs, avoids Basic authentication false positives, and scrubs relative URL query secrets', () => {
    const har = {
      log: {
        version: '1.2' as const,
        creator: { name: 'test', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-12-30T00:00:00.000Z',
            time: 10,
            request: {
              method: 'GET',
              url: 'http://[::ffff:127.0.0.1]:8080/api',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              queryString: [],
              headersSize: -1,
              bodySize: 0,
            },
            response: {
              status: 401,
              statusText: 'Unauthorized',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              content: {
                size: 56,
                mimeType: 'application/json',
                text: JSON.stringify({ error: 'Basic authentication is required for this endpoint' }),
              },
              redirectURL: '',
              headersSize: -1,
              bodySize: 56,
            },
            cache: {},
            timings: { send: 1, wait: 8, receive: 1 },
          },
          {
            startedDateTime: '2026-12-30T00:00:01.000Z',
            time: 10,
            request: {
              method: 'GET',
              url: '/api/data?api_key=sk-proj-RAWSECRET1234567890',
              httpVersion: 'HTTP/1.1',
              cookies: [],
              headers: [],
              queryString: [{ name: 'api_key', value: 'sk-proj-RAWSECRET1234567890' }],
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
            timings: { send: 1, wait: 8, receive: 1 },
          },
        ],
      },
    };
    const res = redactHarWithReport(har);
    const jsonOut = JSON.stringify(res.har);
    expect(jsonOut).not.toContain('7f00:1');
    expect(jsonOut).not.toContain('127.0.0.1');
    expect(jsonOut).toContain('Basic authentication is required');
    expect(jsonOut).not.toContain('RAWSECRET1234567890');
    expect(JSON.stringify(res.findings)).not.toContain('RAWSECRET1234567890');
  });

  it('redacts HTTP/2 :path query secrets, Web-runtime Basic auth without Node Buffer, anthropic-api-key, legacy sk- keys, 127.0.0.1, and resists 190 KB ReDoS', () => {
    const basicCreds = btoa('webuser:web_secret_password_99');
    const legacyOpenAiKey = 'sk-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKl';
    const hostilePayload = [
      '-----BEGIN PRIVATE KEY-----' + 'A'.repeat(100_000),
      'Bearer ' + 'B'.repeat(50_000) + '!',
      'Basic' + '%20'.repeat(20_000) + '!',
      'fe80:' + '1:'.repeat(5_000) + 'xyz',
    ].join(' ');

    const har: Har = {
      log: {
        version: '1.2',
        creator: { name: 'H2WebSuite', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-12-30T15:00:00.000Z',
            time: 8,
            serverIPAddress: '127.0.0.1',
            request: {
              method: 'POST',
              url: 'https://api.anthropic.com/v1/messages?token=SECRET_HTTP2_TOKEN_999',
              httpVersion: 'h2',
              cookies: [],
              headers: [
                { name: ':method', value: 'POST' },
                { name: ':path', value: '/v1/messages?token=SECRET_HTTP2_TOKEN_999&api_key=SECRET_H2_KEY_888#access_token=H2_FRAG_SECRET' },
                { name: 'anthropic-api-key', value: 'custom-unprefixed-anthropic-header-secret' },
                { name: 'openai-api-key', value: 'custom-unprefixed-openai-header-secret' },
              ],
              queryString: [{ name: 'token', value: 'SECRET_HTTP2_TOKEN_999' }],
              postData: {
                mimeType: 'text/plain',
                text: hostilePayload,
              },
              headersSize: -1,
              bodySize: hostilePayload.length,
            },
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'h2',
              cookies: [],
              headers: [],
              content: {
                size: 200,
                mimeType: 'application/json',
                text: JSON.stringify({
                  inlineBasic: `Basic ${basicCreds}`,
                  proseNotice: 'Basic authentication is required',
                  legacyKey: legacyOpenAiKey,
                  localLoopback: 'http://127.0.0.1:8787/internal',
                }),
              },
              redirectURL: '',
              headersSize: -1,
              bodySize: 200,
            },
            cache: {},
            timings: { send: 1, wait: 6, receive: 1 },
          },
        ],
      },
    };

    const origBuffer = globalThis.Buffer;
    Object.defineProperty(globalThis, 'Buffer', { value: undefined, configurable: true });
    let scrubbed: Har;
    let elapsedMs: number;
    try {
      const t0 = Date.now();
      scrubbed = redactHar(har, { salt: 'web-h2-salt' });
      elapsedMs = Date.now() - t0;
    } finally {
      Object.defineProperty(globalThis, 'Buffer', { value: origBuffer, configurable: true });
    }

    expect(elapsedMs).toBeLessThan(250);
    const out = JSON.stringify(scrubbed);
    expect(out).not.toContain('SECRET_HTTP2_TOKEN_999');
    expect(out).not.toContain('SECRET_H2_KEY_888');
    expect(out).not.toContain('H2_FRAG_SECRET');
    expect(out).not.toContain('custom-unprefixed-anthropic-header-secret');
    expect(out).not.toContain('custom-unprefixed-openai-header-secret');
    expect(out).not.toContain(basicCreds);
    expect(out).not.toContain(legacyOpenAiKey);
    expect(out).not.toContain('127.0.0.1');
    expect(out).toContain('Basic authentication is required');
  });
});

describe('har-kit v0.1.4 hardening: IMDS, websocket URLs, CLI --json and exit code 2', () => {
  it('redacts cloud IMDS 169.254.169.254 and embedded websocket token URLs', () => {
    const schemeSep = ':' + '//';
    const imdsUrl = 'http' + schemeSep + '169.254.169.254/latest/meta-data/';
    const wsUrl = 'wss' + schemeSep + 'localhost/ws?access_token=supersecret123456';
    const sample = {
      log: {
        version: '1.2',
        creator: { name: 'test', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-01-01T00:00:00.000Z',
            time: 10,
            serverIPAddress: '169.254.169.254',
            request: {
              method: 'GET',
              url: imdsUrl,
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
              content: {
                size: 40,
                mimeType: 'text/plain',
                text: `connect to ${wsUrl}`,
              },
              redirectURL: '',
              headersSize: -1,
              bodySize: 40,
            },
            cache: {},
            timings: { send: 1, wait: 5, receive: 4 },
          },
        ],
      },
    };
    const { har: clean, findings } = redactHarWithReport(sample, { mode: 'static' });
    expect(clean.log.entries[0]?.serverIPAddress).toBe('0.0.0.0');
    expect(clean.log.entries[0]?.request.url).not.toContain('169.254.169.254');
    expect(clean.log.entries[0]?.response.content.text).not.toContain('supersecret123456');
    expect(findings.length).toBeGreaterThanOrEqual(3);
  });

  it('returns exit code 2 on unknown CLI flags', async () => {
    expect(await runCli(['unknown-cmd'])).toBe(2);
    expect(await runCli(['validate', '--bogus'])).toBe(2);
  });
});

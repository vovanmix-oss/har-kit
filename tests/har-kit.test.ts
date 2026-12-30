import { describe, expect, it } from 'vitest';
import {
  assertValidHar,
  HarValidationError,
  redactHarWithReport,
  scanHarLeaks,
  summarizeHar,
  validateHar,
  type Har,
} from '../src/index.js';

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
      entries: [
        {
          startedDateTime: '2026-12-30T10:15:30.120Z',
          time: 142.5,
          serverIPAddress: '100.88.14.22',
          request: {
            method: 'POST',
            url: 'https://api.example.com/v1/token?api_key=super_secret_query_key&safe=1',
            httpVersion: 'HTTP/2.0',
            cookies: [{ name: 'sid', value: 'live-session-cookie-val', httpOnly: true, secure: true }],
            headers: [
              { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U' },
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
            headersSize: 210,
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
            headersSize: 120,
            bodySize: Buffer.byteLength(secretJson),
          },
          cache: {},
          timings: { send: 1.2, wait: 138.0, receive: 3.3 },
        },
      ],
    },
  };
}

describe('har-kit — HAR 1.2 strict validation', () => {
  it('validates compliant HAR 1.2 archives and rejects structural violations with JSON Pointers', () => {
    const valid = makeFixtureHar();
    expect(validateHar(valid).valid).toBe(true);
    expect(() => assertValidHar(valid)).not.toThrow();

    const invalid = structuredClone(valid);
    invalid.log.entries[0]!.startedDateTime = 'not-a-date';
    invalid.log.entries[0]!.timings.wait = -5;

    const res = validateHar(invalid);
    expect(res.valid).toBe(false);
    expect(res.errors.map((e) => e.instancePath)).toContain('/log/entries/0/startedDateTime');
    expect(res.errors.map((e) => e.instancePath)).toContain('/log/entries/0/timings/wait');
    expect(() => assertValidHar(invalid)).toThrow(HarValidationError);
  });
});

describe('har-kit — deterministic secret, base64 body, cookie, and OPSEC redaction', () => {
  it('redacts headers, cookies, URLs, form bodies, base64 JSON payloads, Tailscale IPs, and /Users/<name> while keeping HAR 100% valid', () => {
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

    // Verify base64 response body was decoded, scrubbed, and re-encoded cleanly
    const decodedResp = Buffer.from(scrubbed.log.entries[0]!.response.content.text!, 'base64').toString('utf8');
    expect(decodedResp).not.toContain('secret-oauth-access-token-value');
    expect(decodedResp).not.toContain('sk-ant-api03');
    expect(decodedResp).not.toContain('/Users/jdoe/');
    expect(decodedResp).toContain('/Users/redacted-user/projects/secret-app/trace.json');

    // Verify cookie attributes (HttpOnly, Secure, SameSite) were preserved
    const setCookie = scrubbed.log.entries[0]!.response.headers.find((h) => h.name === 'Set-Cookie')!;
    expect(setCookie.value).toContain('HttpOnly');
    expect(setCookie.value).toContain('Secure');
    expect(setCookie.value).toContain('SameSite=Strict');

    // Re-auditing the redacted HAR produces 0 remaining leaks
    expect(scanHarLeaks(scrubbed)).toHaveLength(0);
  });

  it('produces accurate host and status summaries', () => {
    const summary = summarizeHar(makeFixtureHar());
    expect(summary.totalEntries).toBe(1);
    expect(summary.hosts).toEqual(['api.example.com']);
    expect(summary.statusBuckets['2xx']).toBe(1);
  });
});

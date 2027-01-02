import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { validateHar, redactHarWithReport, scanHarLeaks } from '../dist/index.js';

const b64Payload = Buffer.from(
  JSON.stringify({
    apiKey: ['sk', 'ant', 'api03', 'REAL_CORPUS_DEMO_SECRET_0123456789abcdef'].join('-'),
    pat: 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',
    imds: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/prod-role',
    localPath: '/Users/alice/projects/checkout-service/.env',
  }),
  'utf8',
).toString('base64');

const entries = [];
for (let i = 0; i < 250; i++) {
  entries.push({
    startedDateTime: '2026-12-30T18:20:10.120Z',
    time: 42.4,
    request: {
      method: 'POST',
      url: `https://api.acme.example/v1/checkout?access_token=tok_live_${i}_secret998877&step=${i}`,
      httpVersion: 'HTTP/2.0',
      cookies: [{ name: 'sid', value: `sess_secret_value_${i}` }],
      headers: [
        { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c' },
        { name: 'Content-Type', value: 'application/json' },
      ],
      queryString: [
        { name: 'access_token', value: `tok_live_${i}_secret998877` },
        { name: 'step', value: String(i) },
      ],
      headersSize: -1,
      bodySize: 38,
      postData: { mimeType: 'application/json', text: '{"customerEmail":"buyer@acme.example"}' },
    },
    response: {
      status: 200,
      statusText: 'OK',
      httpVersion: 'HTTP/2.0',
      cookies: [{ name: 'sid', value: `sess_secret_value_${i}`, httpOnly: true, secure: true }],
      headers: [
        { name: 'Set-Cookie', value: `sid=sess_secret_value_${i}; Path=/; HttpOnly; Secure; SameSite=Lax` },
        { name: 'Content-Type', value: 'application/json' },
      ],
      content: { size: 220, mimeType: 'application/json', text: b64Payload, encoding: 'base64' },
      redirectURL: '',
      headersSize: -1,
      bodySize: 220,
    },
    cache: {},
    timings: { send: 1.1, wait: 38.2, receive: 3.1 },
  });
}

const rawHar = {
  log: {
    version: '1.2',
    creator: { name: 'Playwright-Chromium', version: '1.52.0' },
    pages: [{ startedDateTime: '2026-12-30T18:20:10.000Z', id: 'page_1', title: 'Checkout E2E', pageTimings: {} }],
    entries,
  },
};

const t0 = performance.now();
assert.equal(validateHar(rawHar).valid, true);
const { har: cleanHar, findings } = redactHarWithReport(rawHar, { mode: 'pseudonym', scrubOpsec: true, scrubEmails: true });
assert.equal(validateHar(cleanHar).valid, true);
const decodedSample = Buffer.from(cleanHar.log.entries[0].response.content.text, 'base64').toString('utf8');
assert.equal(decodedSample.includes('/Users/alice/'), false, '/Users/alice/ path must be redacted');
assert.equal(decodedSample.includes('/Users/redacted-user/'), true);
const remaining = scanHarLeaks(cleanHar, { scrubOpsec: true, scrubEmails: true });
assert.equal(remaining.length, 0);
const elapsed = (performance.now() - t0).toFixed(2);
console.log(`Validated & sanitized 250-entry Playwright HAR 1.2 trace (${findings.length} secrets/OPSEC items scrubbed, 0 remaining leaks) in ${elapsed} ms.`);

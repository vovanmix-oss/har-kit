import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { redactHarWithReport, scanHarLeaks, summarizeHar, validateHar } from '../dist/index.js';
import { harValidator, HARError } from '../dist/har-validator.js';

function baseEntry(overrides = {}) {
  return {
    startedDateTime: '2026-12-30T10:00:00.000Z',
    time: 15,
    request: {
      method: 'GET',
      url: 'https://api.example.com/v1/ping',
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
    timings: { send: 1, wait: 12, receive: 2 },
    ...overrides,
  };
}

function wrapHar(entries, extraLog = {}) {
  return {
    log: {
      version: '1.2',
      creator: { name: 'WildCorpus', version: '1.0.0' },
      entries,
      ...extraLog,
    },
  };
}

const scenarios = [
  // 1-6: Browser & proxy dialects (Chrome, Playwright, Firefox null timings, Safari, Charles, mitmproxy)
  { name: 'chrome-devtools-h2', har: wrapHar([baseEntry({ request: { ...baseEntry().request, httpVersion: 'h2', headers: [{ name: ':path', value: '/v1/ping?api_key=chr_secret_123' }] } })]), mustScrub: ['chr_secret_123'] },
  { name: 'playwright-chromium-trace', har: wrapHar([baseEntry({ pageref: 'p1' })], { pages: [{ startedDateTime: '2026-12-30T10:00:00.000Z', id: 'p1', title: 'App', pageTimings: { onContentLoad: 45, onLoad: 90 } }] }), mustScrub: [] },
  { name: 'firefox-null-timings', har: wrapHar([baseEntry({ timings: { blocked: null, dns: null, connect: null, ssl: null, send: 0, wait: 5, receive: 1 } })]), mustScrub: [] },
  { name: 'safari-har-1.1', har: wrapHar([baseEntry()], { version: '1.1' }), mustScrub: [] },
  { name: 'charles-aborted-status-0', har: wrapHar([baseEntry({ response: { ...baseEntry().response, status: 0, statusText: '' }, timings: { send: -1, wait: -1, receive: -1 } })]), mustScrub: [] },
  { name: 'mitmproxy-http3-quic', har: wrapHar([baseEntry({ request: { ...baseEntry().request, httpVersion: 'h3' }, response: { ...baseEntry().response, httpVersion: 'h3' } })]), mustScrub: [] },

  // 7-12: Cloud IMDS & private network variants
  { name: 'aws-imds-v4', har: wrapHar([baseEntry({ serverIPAddress: '169.254.169.254', request: { ...baseEntry().request, url: 'http://169.254.169.254/latest/meta-data/iam/' } })]), mustScrub: ['169.254.169.254'] },
  { name: 'aws-imds-ipv6-fd00', har: wrapHar([baseEntry({ serverIPAddress: 'fd00:ec2::254', request: { ...baseEntry().request, url: 'http://[fd00:ec2::254]/latest/api/token' } })]), mustScrub: ['fd00:ec2::254'] },
  { name: 'aws-imds-ipv4-mapped-dotted', har: wrapHar([baseEntry({ serverIPAddress: '::ffff:169.254.169.254' })]), mustScrub: ['169.254.169.254'] },
  { name: 'aws-imds-ipv4-mapped-hex', har: wrapHar([baseEntry({ serverIPAddress: '::ffff:a9fe:a9fe' })]), mustScrub: ['a9fe:a9fe'] },
  { name: 'gcp-metadata-trailing-dot', har: wrapHar([baseEntry({ request: { ...baseEntry().request, url: 'http://metadata.google.internal./computeMetadata/v1/' } })]), mustScrub: ['metadata.google.internal'] },
  { name: 'tailscale-cgnat-and-10-255', har: wrapHar([baseEntry({ serverIPAddress: '10.255.88.99', request: { ...baseEntry().request, url: 'https://build-node.ts.net./status' }, response: { ...baseEntry().response, content: { size: 30, mimeType: 'text/plain', text: 'peer=100.101.102.103 ula=fdff::99' } } })]), mustScrub: ['10.255.88.99', 'build-node.ts.net', '100.101.102.103', 'fdff::99'] },

  // 13-20: Auth headers, cookies, URL userinfo, WebSockets, fragments
  { name: 'url-basic-credentials', har: wrapHar([baseEntry({ request: { ...baseEntry().request, url: 'https://deploy_user:deploy_pass_99@registry.example.com/v2/' } })]), mustScrub: ['deploy_user', 'deploy_pass_99'] },
  { name: 'wss-credentials-and-query', har: wrapHar([baseEntry({ request: { ...baseEntry().request, url: 'wss://wsuser:wspass@chat.example.com/socket?auth_token=ws_tok_777' } })]), mustScrub: ['wsuser', 'wspass', 'ws_tok_777'] },
  { name: 'websocket-text-and-binary-frames', har: wrapHar([baseEntry({ _webSocketMessages: [{ type: 'send', time: 1, opcode: 1, data: '{"api_token":"ws_frame_tok_1"}' }, { type: 'receive', time: 2, opcode: 2, data: Buffer.from('{"db_password":"ws_bin_pw_2"}').toString('base64') }] })]), mustScrub: ['ws_frame_tok_1', 'ws_bin_pw_2'] },
  { name: 'cookie-base64-padding-and-flags', har: wrapHar([baseEntry({ request: { ...baseEntry().request, headers: [{ name: 'Cookie', value: 'jwt_cookie=eyJhbGciOiJIUzI1NiJ9==; theme=light' }] }, response: { ...baseEntry().response, headers: [{ name: 'Set-Cookie', value: 'sid=raw_sid_val==; Path=/; HttpOnly; Secure; SameSite=None; Partitioned' }] } })]), mustScrub: ['eyJhbGciOiJIUzI1NiJ9==', 'raw_sid_val=='] },
  { name: 'oauth-redirect-fragment', har: wrapHar([baseEntry({ response: { ...baseEntry().response, status: 302, redirectURL: 'https://app.example.com/cb#access_token=oauth_frag_tok_123&token_type=bearer' } })]), mustScrub: ['oauth_frag_tok_123'] },
  { name: 'relative-url-query-secret', har: wrapHar([baseEntry({ request: { ...baseEntry().request, url: '/api/v2/items?client_secret=rel_csec_888' } })]), mustScrub: ['rel_csec_888'] },
  { name: 'proxy-and-vendor-api-headers', har: wrapHar([baseEntry({ request: { ...baseEntry().request, headers: [{ name: 'Proxy-Authorization', value: 'Basic ' + Buffer.from('puser:ppass').toString('base64') }, { name: 'X-Goog-Api-Key', value: 'AIzaSyFakeKeyValue123456789' }] } })]), mustScrub: ['AIzaSyFakeKeyValue123456789'] },
  { name: 'inline-jwt-anthropic-openai-gh-aws-stripe-slack', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 300, mimeType: 'text/plain', text: [
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    'sk-' + 'ant-api03-abcdefghijklmnopqrstuvwx',
    'sk-' + 'proj-abcdefghijklmnopqrstuvwx',
    'ghp_' + '1234567890abcdefghijklmnopqrstuv',
    'AKIA' + 'IOSFODNN7EXAMPLE',
    'sk_' + 'live_1234567890abcdefghijklmn',
    'xoxb-' + '123456789012-abcdef1234567890',
  ].join(' ') } } })]), mustScrub: ['SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', 'AKIAIOSFODNN7EXAMPLE'] },

  // 21-29: Body encodings & structured formats
  { name: 'multipart-quoted-and-single-quoted', har: wrapHar([baseEntry({ request: { ...baseEntry().request, method: 'POST', postData: { mimeType: 'multipart/form-data; boundary="b-99"', text: '--b-99\r\nContent-Disposition: form-data; name=\'userPassword\'\r\n\r\nmp_single_quote_pw\r\n--b-99--\r\n' } } })]), mustScrub: ['mp_single_quote_pw'] },
  { name: 'urlencoded-plus-and-percent', har: wrapHar([baseEntry({ request: { ...baseEntry().request, method: 'POST', postData: { mimeType: 'application/x-www-form-urlencoded; charset=UTF-8', text: 'db_password=my+url+encoded+pw%21&safe=hello+world' } } })]), mustScrub: ['my+url+encoded+pw'] },
  { name: 'graphql-persisted-variables', har: wrapHar([baseEntry({ request: { ...baseEntry().request, method: 'POST', postData: { mimeType: 'application/json', text: JSON.stringify({ operationName: 'Login', variables: { input: { mySecret: 'gql_var_secret_321' } } }) } } })]), mustScrub: ['gql_var_secret_321'] },
  { name: 'sse-event-stream-tokens', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 120, mimeType: 'text/event-stream', text: 'event: message\ndata: {"api_token":"sse_chunk_secret","usage":{"input_tokens":19}}\n\n' } } })]), mustScrub: ['sse_chunk_secret'] },
  { name: 'ndjson-streaming-lines', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 120, mimeType: 'application/x-ndjson', text: '{"step":1,"client_token":"nd_tok_1"}\r\n{"step":2," local ":"/Users/vlad/dev/app"}\r\n' } } })]), mustScrub: ['nd_tok_1', '/Users/vlad/'] },
  { name: 'base64-response-content', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 60, mimeType: 'application/json', encoding: 'base64', text: Buffer.from('{"access_key":"b64_ak_999"}').toString('base64') } } })]), mustScrub: ['b64_ak_999'] },
  { name: 'base64url-unpadded-heuristic', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 60, mimeType: 'text/plain', text: Buffer.from('{"private_token":"b64url_pt_777"}').toString('base64url') } } })]), mustScrub: ['b64url_pt_777'] },
  { name: 'prototype-keys-json-body', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 80, mimeType: 'application/json', text: '{"__proto__":{"api_key":"proto_secret_111"},"constructor":"safe","toString":"safe"}' } } })]), mustScrub: ['proto_secret_111'] },
  { name: 'unicode-and-emoji-json', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 80, mimeType: 'application/json', text: JSON.stringify({ greeting: 'Привет 🚀 café', password: 'unicode_pw_secret_🔒' }) } } })]), mustScrub: ['unicode_pw_secret_'] },

  // 30-34: PEM, Windows home paths, emails, empty 204/304, CORS OPTIONS
  { name: 'pem-ec-private-key', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 120, mimeType: 'text/plain', text: '-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIFakeEcKeyMaterial1234567890==\n-----END EC PRIVATE KEY-----' } } })]), mustScrub: ['MHcCAQEEIFakeEcKeyMaterial1234567890'] },
  { name: 'windows-home-directory', har: wrapHar([baseEntry({ response: { ...baseEntry().response, content: { size: 60, mimeType: 'text/plain', text: 'Error at C:\\Users\\devperson\\AppData\\Local\\secret.txt' } } })]), mustScrub: ['devperson'] },
  { name: 'pii-email-in-url-and-body', har: wrapHar([baseEntry({ request: { ...baseEntry().request, url: 'https://api.example.com/v1/customers/jane.doe@company.org' }, response: { ...baseEntry().response, content: { size: 40, mimeType: 'application/json', text: '{"contact":"john.roe@company.org"}' } } })]), mustScrub: ['jane.doe@company.org', 'john.roe@company.org'] },
  { name: 'http-204-empty-content', har: wrapHar([baseEntry({ response: { ...baseEntry().response, status: 204, statusText: 'No Content', content: { size: 0, mimeType: 'x-unknown' }, bodySize: 0 } })]), mustScrub: [] },
  { name: 'cors-options-preflight', har: wrapHar([baseEntry({ request: { ...baseEntry().request, method: 'OPTIONS', headers: [{ name: 'Origin', value: 'http://devbox.local:5173' }] } })]), mustScrub: ['devbox.local'] },
];

for (const sc of scenarios) {
  const vBefore = validateHar(sc.har);
  assert.equal(vBefore.valid, true, `Scenario ${sc.name} failed initial validation: ${JSON.stringify(vBefore.errors)}`);
  await harValidator.har(sc.har);

  const { har: clean } = redactHarWithReport(sc.har, { scrubOpsec: true, scrubEmails: true, salt: 'wild' });
  const vAfter = validateHar(clean);
  assert.equal(vAfter.valid, true, `Scenario ${sc.name} invalid after redaction: ${JSON.stringify(vAfter.errors)}`);

  const serialized = JSON.stringify(clean);
  for (const needle of sc.mustScrub) {
    assert.equal(serialized.includes(needle), false, `Scenario ${sc.name} leaked "${needle}"`);
  }
  assert.equal(scanHarLeaks(clean, { scrubOpsec: true, scrubEmails: true, salt: 'wild' }).length, 0, `Scenario ${sc.name} left residual leaks`);
  const summary = summarizeHar(sc.har);
  for (const needle of sc.mustScrub) {
    assert.equal(JSON.stringify(summary).includes(needle), false, `Scenario ${sc.name} summarizeHar leaked "${needle}"`);
  }
}

// 35-38: Negative validation corpus + bundled action/cli.mjs end-to-end execution
const negativeCases = [
  { name: 'invalid-leap-date-2026-02-29', har: wrapHar([baseEntry({ startedDateTime: '2026-02-29T00:00:00.000Z' })]) },
  { name: 'out-of-range-status-999', har: wrapHar([baseEntry({ response: { ...baseEntry().response, status: 999 } })]) },
  { name: 'negative-entry-time', har: wrapHar([baseEntry({ time: -0.5 })]) },
  { name: 'empty-header-name', har: wrapHar([baseEntry({ request: { ...baseEntry().request, headers: [{ name: '', value: 'x' }] } })]) },
];

for (const neg of negativeCases) {
  assert.equal(validateHar(neg.har).valid, false, `Negative case ${neg.name} unexpectedly passed`);
  let threw = false;
  try {
    await harValidator.har(neg.har);
  } catch (e) {
    threw = e instanceof HARError;
  }
  assert.equal(threw, true, `Negative case ${neg.name} did not throw HARError`);
}

// Bundled action/cli.mjs verification
const tmp = mkdtempSync(join(tmpdir(), 'harkit-wild-'));
try {
  const inFile = join(tmp, 'wild.har');
  const outFile = join(tmp, 'clean.har');
  writeFileSync(inFile, JSON.stringify(scenarios[6].har), 'utf8');
  const cliOut = execFileSync(process.execPath, [resolve('action/cli.mjs'), 'redact', inFile, '-o', outFile, '--json'], {
    encoding: 'utf8',
  });
  const parsedCli = JSON.parse(cliOut);
  assert.equal(parsedCli.redactedCount >= 2, true);
  const valOut = execFileSync(process.execPath, [resolve('action/cli.mjs'), 'validate', outFile, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(JSON.parse(valOut).valid, true);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`Verified wild corpus: ${scenarios.length + negativeCases.length} W3C HAR 1.2 scenarios (browsers, IMDS IPv4/IPv6/FQDN, WebSockets, multipart, har-validator shim, and action/cli.mjs) passed 100%.`);

export interface HarNameValue {
  name: string;
  value: string;
  comment?: string;
}

export type HarHeader = HarNameValue;
export type HarQueryString = HarNameValue;

export interface HarCookie {
  name: string;
  value: string;
  path?: string;
  domain?: string;
  expires?: string | null;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: string;
  comment?: string;
}

export interface HarParam {
  name: string;
  value?: string;
  fileName?: string;
  contentType?: string;
  comment?: string;
}

export interface HarPostData {
  mimeType: string;
  params?: HarParam[];
  text?: string;
  comment?: string;
}

export interface HarContent {
  size: number;
  compression?: number;
  mimeType: string;
  text?: string;
  encoding?: string;
  comment?: string;
}

export interface HarRequest {
  method: string;
  url: string;
  httpVersion: string;
  cookies: HarCookie[];
  headers: HarHeader[];
  queryString: HarQueryString[];
  postData?: HarPostData;
  headersSize: number;
  bodySize: number;
  comment?: string;
}

export interface HarResponse {
  status: number;
  statusText: string;
  httpVersion: string;
  cookies: HarCookie[];
  headers: HarHeader[];
  content: HarContent;
  redirectURL: string;
  headersSize: number;
  bodySize: number;
  comment?: string;
}

export interface HarCacheEntry {
  expires?: string;
  lastAccess: string;
  eTag: string;
  hitCount: number;
  comment?: string;
}

export interface HarCache {
  beforeRequest?: HarCacheEntry | null;
  afterRequest?: HarCacheEntry | null;
  comment?: string;
}

export interface HarTimings {
  blocked?: number | null;
  dns?: number | null;
  connect?: number | null;
  send: number;
  wait: number;
  receive: number;
  ssl?: number | null;
  comment?: string;
}

export interface HarWebSocketMessage {
  type: string;
  time: number;
  opcode: number;
  data: string;
}

export interface HarEntry {
  pageref?: string;
  startedDateTime: string;
  time: number;
  request: HarRequest;
  response: HarResponse;
  cache: HarCache;
  timings: HarTimings;
  serverIPAddress?: string;
  connection?: string;
  comment?: string;
  _webSocketMessages?: HarWebSocketMessage[];
}

export interface HarPageTimings {
  onContentLoad?: number | null;
  onLoad?: number | null;
  comment?: string;
}

export interface HarPage {
  startedDateTime: string;
  id: string;
  title: string;
  pageTimings: HarPageTimings;
  comment?: string;
}

export interface HarCreator {
  name: string;
  version: string;
  comment?: string;
}

export type HarBrowser = HarCreator;

export interface HarLog {
  version: string;
  creator: HarCreator;
  browser?: HarBrowser;
  pages?: HarPage[];
  entries: HarEntry[];
  comment?: string;
}

export interface Har {
  log: HarLog;
}

export interface HarValidationIssue {
  instancePath: string;
  keyword: string;
  message: string;
}

export interface HarValidationResult {
  valid: boolean;
  errors: HarValidationIssue[];
}

export type LeakCategory =
  | 'auth-header'
  | 'cookie'
  | 'query-secret'
  | 'jwt'
  | 'api-key'
  | 'private-key'
  | 'body-secret-field'
  | 'opsec-local-path'
  | 'opsec-private-ip'
  | 'pii-email';

export interface HarLeakFinding {
  category: LeakCategory;
  entryIndex: number;
  location: string;
  url: string;
  detector: string;
  preview: string;
}

export interface RedactHarOptions {
  /**
   * Deterministic correlation mode:
   * - 'pseudonym' (default): replaces secrets with `[REDACTED:<kind>:<12-hex-hash>]`
   *   so multi-request auth flows remain debuggable without exposing raw values.
   * - 'static': replaces secrets with `[REDACTED]`.
   */
  mode?: 'pseudonym' | 'static';
  /** Optional salt mixed into pseudonym hashes (including private IP pseudonyms). */
  salt?: string;
  /** Redact private RFC1918/Tailscale/ULA IPs, .local/.ts.net hosts, and /Users/<name> or /home/<name> paths. Default: true. */
  scrubOpsec?: boolean;
  /** Redact email addresses inside headers, URLs, and JSON/text payloads. Default: false. */
  scrubEmails?: boolean;
  /** Additional case-insensitive header names to redact. */
  extraHeaders?: string[];
  /** Additional case-insensitive query/body parameter names to redact. */
  extraParams?: string[];
}

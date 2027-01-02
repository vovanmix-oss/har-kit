import { redactHar } from './redact.js';
import type { Har } from './types.js';

export interface HarSummary {
  version: string;
  creator: string;
  totalEntries: number;
  hosts: string[];
  statusBuckets: Record<'2xx' | '3xx' | '4xx' | '5xx' | 'other', number>;
  totalTransferBytes: number;
  slowestEntries: Array<{ index: number; method: string; url: string; status: number; timeMs: number }>;
}

/**
 * Produces a deterministic, secret- and PII-scrubbed structural summary of a HAR 1.2 archive for CI logs and PR reports.
 */
export function summarizeHar(har: Har, topSlowCount = 5): HarSummary {
  const safeHar = redactHar(har, { mode: 'static', scrubOpsec: true, scrubEmails: true });
  const hostsSet = new Set<string>();
  const buckets: HarSummary['statusBuckets'] = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, other: 0 };
  let totalBytes = 0;

  const ranked = safeHar.log.entries.map((entry, index) => {
    try {
      hostsSet.add(new URL(entry.request.url).host);
    } catch {
      // relative or non-URL string
    }
    const s = entry.response.status;
    if (s >= 200 && s < 300) buckets['2xx']++;
    else if (s >= 300 && s < 400) buckets['3xx']++;
    else if (s >= 400 && s < 500) buckets['4xx']++;
    else if (s >= 500 && s < 600) buckets['5xx']++;
    else buckets.other++;

    if (entry.response.bodySize > 0) {
      totalBytes += entry.response.bodySize;
    } else if (entry.response.content.size > 0) {
      totalBytes += entry.response.content.size;
    }

    return {
      index,
      method: entry.request.method,
      url: entry.request.url,
      status: entry.response.status,
      timeMs: entry.time,
    };
  });

  ranked.sort((a, b) => b.timeMs - a.timeMs);

  return {
    version: safeHar.log.version,
    creator: `${safeHar.log.creator.name}/${safeHar.log.creator.version}`,
    totalEntries: safeHar.log.entries.length,
    hosts: Array.from(hostsSet).sort(),
    statusBuckets: buckets,
    totalTransferBytes: totalBytes,
    slowestEntries: ranked.slice(0, Math.max(0, topSlowCount)),
  };
}

#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { summarizeHar } from './analyze.js';
import { redactHarWithReport, scanHarLeaks } from './redact.js';
import type { Har } from './types.js';
import { validateHar } from './validate.js';

const HELP = `har-kit — Zero-dependency HAR 1.2 validator, deterministic secret redactor & analyzer

Usage:
  har-kit validate <trace.har>
  har-kit audit <trace.har> [--scrub-emails] [--json]
  har-kit redact <trace.har> [-o <clean.har> | --in-place] [--mode pseudonym|static] [--scrub-emails]
  har-kit summary <trace.har>
`;

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const cmd = argv[0];
  const args = argv.slice(1);
  const positional = args.filter((a, idx) => {
    if (a.startsWith('-')) return false;
    const prev = idx > 0 ? args[idx - 1] : '';
    return prev !== '-o' && prev !== '--output' && prev !== '--mode';
  });
  const target = positional[0];

  try {
    if (!target) throw new Error(`${cmd} requires an input .har file path`);
    const raw = await readFile(target, 'utf8');
    const parsed: unknown = JSON.parse(raw);

    if (cmd === 'validate') {
      const res = validateHar(parsed);
      if (!res.valid) {
        for (const err of res.errors) {
          process.stderr.write(`ERROR ${err.instancePath || '/'}: ${err.message}\n`);
        }
        return 1;
      }
      const har = parsed as Har;
      process.stdout.write(`Valid HAR ${har.log.version} (${har.log.entries.length} entries)\n`);
      return 0;
    }

    const validCheck = validateHar(parsed);
    if (!validCheck.valid) {
      throw new Error(
        `Input is not a valid HAR 1.2 document (${validCheck.errors[0]?.instancePath}: ${validCheck.errors[0]?.message})`,
      );
    }
    const har = parsed as Har;
    const scrubEmails = args.includes('--scrub-emails');
    const asJson = args.includes('--json');

    if (cmd === 'audit') {
      const leaks = scanHarLeaks(har, { scrubEmails });
      if (asJson) {
        process.stdout.write(JSON.stringify({ leaksCount: leaks.length, findings: leaks }, null, 2) + '\n');
      } else if (leaks.length === 0) {
        process.stdout.write('0 secrets or OPSEC leaks detected\n');
      } else {
        for (const f of leaks) {
          process.stderr.write(`[${f.category}] entry#${f.entryIndex} ${f.location} (${f.detector}): ${f.preview}\n`);
        }
      }
      return leaks.length > 0 ? 1 : 0;
    }

    if (cmd === 'redact') {
      const outIdx = args.findIndex((a) => a === '-o' || a === '--output');
      const outPath = outIdx !== -1 ? args[outIdx + 1] : args.includes('--in-place') ? target : undefined;
      const modeIdx = args.findIndex((a) => a === '--mode');
      const rawMode = modeIdx !== -1 ? args[modeIdx + 1] : 'pseudonym';
      if (rawMode !== 'pseudonym' && rawMode !== 'static') {
        throw new Error(`Invalid --mode "${String(rawMode)}"; expected pseudonym or static`);
      }

      const { har: clean, findings } = redactHarWithReport(har, { mode: rawMode, scrubEmails });
      const serialized = JSON.stringify(clean, null, 2) + '\n';
      if (outPath) {
        await mkdir(dirname(outPath), { recursive: true });
        await writeFile(outPath, serialized, 'utf8');
        process.stdout.write(`Redacted ${findings.length} sensitive item(s) -> ${outPath}\n`);
      } else {
        process.stdout.write(serialized);
      }
      return 0;
    }

    if (cmd === 'summary') {
      process.stdout.write(JSON.stringify(summarizeHar(har), null, 2) + '\n');
      return 0;
    }

    throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`har-kit error: ${msg}\n`);
    return 1;
  }
}

function isDirectCliExecution(metaUrl: string, argv1: string | undefined): boolean {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}

if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}

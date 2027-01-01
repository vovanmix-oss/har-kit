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

const COMMAND_VALUE_FLAGS: Record<string, ReadonlySet<string>> = {
  validate: new Set(),
  audit: new Set(),
  redact: new Set(['-o', '--output', '--mode']),
  summary: new Set(),
};

const COMMAND_BOOL_FLAGS: Record<string, ReadonlySet<string>> = {
  validate: new Set(['--json']),
  audit: new Set(['--scrub-emails', '--json']),
  redact: new Set(['--scrub-emails', '--in-place', '--json']),
  summary: new Set(),
};

function normalizeArgv(raw: readonly string[]): string[] {
  const out: string[] = [];
  for (const tok of raw) {
    if (tok.startsWith('-') && tok !== '--' && tok.includes('=')) {
      const eq = tok.indexOf('=');
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}

export async function runCli(rawArgv: string[]): Promise<number> {
  const argv = normalizeArgv(rawArgv);
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const cmd = argv[0];

  try {
    if (!cmd || !(cmd in COMMAND_VALUE_FLAGS)) {
      throw new Error(`Unknown command "${String(cmd)}". Run with --help for usage.`);
    }

    const valueFlags = COMMAND_VALUE_FLAGS[cmd]!;
    const boolFlags = COMMAND_BOOL_FLAGS[cmd]!;
    const args = argv.slice(1);
    const positional: string[] = [];
    const flags = new Map<string, string>();
    const bools = new Set<string>();

    for (let i = 0; i < args.length; i++) {
      const tok = args[i]!;
      if (valueFlags.has(tok)) {
        if (i + 1 >= args.length) {
          throw new Error(`Flag ${tok} requires a non-empty value`);
        }
        const val = args[++i]!;
        if (!val || val.startsWith('-')) {
          throw new Error(`Flag ${tok} requires a non-empty value (received "${val}")`);
        }
        flags.set(tok, val);
      } else if (boolFlags.has(tok)) {
        bools.add(tok);
      } else if (tok.startsWith('-')) {
        throw new Error(`Unknown or unsupported flag "${tok}" for "${cmd}". Run with --help for usage.`);
      } else {
        positional.push(tok);
      }
    }

    const target = positional[0];
    if (!target) throw new Error(`${cmd} requires an input .har file path`);
    if (positional.length > 1) {
      throw new Error(`Unexpected extra positional argument "${positional[1]}"`);
    }

    const raw = await readFile(target, 'utf8');
    const parsed: unknown = JSON.parse(raw);

    if (cmd === 'validate') {
      const res = validateHar(parsed);
      const asJsonVal = bools.has('--json');
      if (!res.valid) {
        if (asJsonVal) {
          process.stdout.write(JSON.stringify({ valid: false, errors: res.errors }, null, 2) + '\n');
        } else {
          for (const err of res.errors) {
            process.stderr.write(`ERROR ${err.instancePath || '/'}:` + ` ${err.message}\n`);
          }
        }
        return 1;
      }
      const har = parsed as Har;
      if (asJsonVal) {
        process.stdout.write(
          JSON.stringify(
            { valid: true, version: har.log.version, entryCount: har.log.entries.length, errors: [] },
            null,
            2,
          ) + '\n',
        );
      } else {
        process.stdout.write(`Valid HAR ${har.log.version} (${har.log.entries.length} entries)\n`);
      }
      return 0;
    }

    const validCheck = validateHar(parsed);
    if (!validCheck.valid) {
      throw new Error(
        `Input is not a valid HAR 1.2 document (${validCheck.errors[0]?.instancePath}: ${validCheck.errors[0]?.message})`,
      );
    }
    const har = parsed as Har;
    const scrubEmails = bools.has('--scrub-emails');
    const asJson = bools.has('--json');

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
      if (bools.has('--in-place') && (flags.has('-o') || flags.has('--output'))) {
        throw new Error('Specify either -o/--output or --in-place, not both');
      }
      const outPath = flags.get('-o') ?? flags.get('--output') ?? (bools.has('--in-place') ? target : undefined);
      const rawMode = flags.get('--mode') ?? 'pseudonym';
      if (rawMode !== 'pseudonym' && rawMode !== 'static') {
        throw new Error(`Invalid --mode "${rawMode}"; expected pseudonym or static`);
      }

      const { har: clean, findings } = redactHarWithReport(har, { mode: rawMode, scrubEmails });
      const serialized = JSON.stringify(clean, null, 2) + '\n';
      if (outPath) {
        await mkdir(dirname(outPath), { recursive: true });
        await writeFile(outPath, serialized, 'utf8');
        if (asJson) {
          process.stdout.write(
            JSON.stringify({ outputPath: outPath, mode: rawMode, redactedCount: findings.length, findings }, null, 2) +
              '\n',
          );
        } else {
          process.stdout.write(`Redacted ${findings.length} sensitive item(s) -> ${outPath}\n`);
        }
      } else {
        process.stdout.write(serialized);
      }
      return 0;
    }

    process.stdout.write(JSON.stringify(summarizeHar(har), null, 2) + '\n');
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`har-kit error: ${msg}\n`);
    return 2;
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

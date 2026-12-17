#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  CLI_VERSION,
  auditUrl,
  clearCachedLicense,
  formatHtmlReport,
  formatJsonReport,
  formatSarifReport,
  formatTextReport,
  generateSupabaseRlsFixSql,
  resolveLicense,
  scanDirectory,
  validatePolarLicenseKey,
  saveCachedLicense,
} from '../src/index.js';

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  const booleanFlags = new Set(['help', 'version']);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v') {
      flags.version = true;
    } else if (arg.startsWith('--')) {
      const raw = arg.slice(2);
      const eqIdx = raw.indexOf('=');
      if (eqIdx !== -1) {
        flags[raw.slice(0, eqIdx)] = raw.slice(eqIdx + 1);
      } else {
        const next = argv[i + 1];
        if (!booleanFlags.has(raw) && next !== undefined && !next.startsWith('-')) {
          flags[raw] = next;
          i += 1;
        } else {
          flags[raw] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function printHelp() {
  console.log(`VibePreflight v${CLI_VERSION} — Local-First Pre-Launch Security & Supabase RLS Scanner

Usage:
  vibepreflight scan [path] [options]
  vibepreflight audit-url <https://your-app.com> [options]
  vibepreflight license activate <KEY> [--org-id <UUID>]
  vibepreflight license status
  vibepreflight license clear

Options:
  --format <text|json|sarif|html>   Output format (sarif & html require Pro license)
  --out <file>                      Write report output to file
  --fix-sql <file>                  [Pro] Generate idempotent Supabase RLS migration patch
  --license-key <key>               Pass Polar.sh Pro license key inline
  --org-id <uuid>                   Polar organization UUID override
  --fail-on <critical|high|medium|none>  Exit code 1 threshold (default: critical)
`);
}

function shouldFail(result, failOn) {
  const threshold = String(failOn || 'critical').toLowerCase();
  if (threshold === 'none') return false;
  const c = result.summary.counts;
  if (threshold === 'critical') return c.CRITICAL > 0;
  if (threshold === 'high') return c.CRITICAL > 0 || c.HIGH > 0;
  if (threshold === 'medium') return c.CRITICAL > 0 || c.HIGH > 0 || c.MEDIUM > 0;
  return result.summary.total > 0;
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const cmd = positional[0];

  if (flags.version) {
    console.log(`vibepreflight ${CLI_VERSION}`);
    process.exit(0);
  }

  if (!cmd || cmd === 'help' || flags.help) {
    printHelp();
    process.exit(0);
  }

  const licenseKeyFlag = typeof flags['license-key'] === 'string' ? flags['license-key'] : undefined;
  const orgIdFlag = typeof flags['org-id'] === 'string' ? flags['org-id'] : undefined;

  if (cmd === 'license') {
    const sub = positional[1];
    if (sub === 'activate') {
      const key = positional[2] || licenseKeyFlag;
      if (!key) {
        console.error('Error: Provide a Polar license key: vibepreflight license activate <KEY>');
        process.exit(2);
      }
      const res = await validatePolarLicenseKey(key, { organizationId: orgIdFlag });
      if (!res.valid) {
        console.error(`License activation failed: ${res.reason}`);
        process.exit(1);
      }
      saveCachedLicense({ ...res, key });
      console.log(`Pro license activated (${res.displayKey}). Validated at ${res.validatedAtUtc}.`);
      process.exit(0);
    }
    if (sub === 'status') {
      const res = await resolveLicense({ organizationId: orgIdFlag });
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    }
    if (sub === 'clear') {
      const cleared = clearCachedLicense();
      console.log(cleared ? 'Cached license cleared.' : 'No cached license found.');
      process.exit(0);
    }
    console.error(`Unknown license subcommand: ${sub || ''}`);
    process.exit(2);
  }

  if (cmd !== 'scan' && cmd !== 'audit-url') {
    console.error(`Unknown command: ${cmd}`);
    printHelp();
    process.exit(2);
  }

  const format = String(flags.format || 'text').toLowerCase();
  const validFormats = new Set(['text', 'json', 'sarif', 'html']);
  if (!validFormats.has(format)) {
    console.error(`Unsupported --format value: '${format}'. Allowed: text, json, sarif, html.`);
    process.exit(2);
  }
  const needsPro = format === 'sarif' || format === 'html' || Boolean(flags['fix-sql']);
  const hasExplicitKey = Boolean(licenseKeyFlag || process.env.VIBEPREFLIGHT_LICENSE_KEY);
  let licenseState = { valid: false, tier: 'free' };
  if (needsPro || format === 'text') {
    licenseState = await resolveLicense({
      licenseKey: licenseKeyFlag,
      organizationId: orgIdFlag,
      persist: false,
      allowNetwork: needsPro || hasExplicitKey,
    });
  }
  if (needsPro && !licenseState.valid) {
    console.error(
      `Pro feature requested (${flags['fix-sql'] ? '--fix-sql' : `--format ${format}`}), but no valid Polar.sh Pro license was found.\n` +
        `Reason: ${licenseState.reason}\n` +
        'Run `vibepreflight license activate <KEY>` or pass `--license-key <KEY>`.\n' +
        'Get a Pro license: https://vibepreflight-c5i.pages.dev/#pricing'
    );
    process.exit(3);
  }

  let result;
  if (cmd === 'scan') {
    const target = positional[1] || '.';
    result = scanDirectory(target);
  } else {
    const targetUrl = positional[1];
    if (!targetUrl) {
      console.error('Error: Provide an opt-in URL you own: vibepreflight audit-url https://your-app.com');
      process.exit(2);
    }
    result = await auditUrl(targetUrl);
  }

  let output;
  if (format === 'json') output = formatJsonReport(result);
  else if (format === 'sarif') output = formatSarifReport(result);
  else if (format === 'html') output = formatHtmlReport(result);
  else output = formatTextReport(result, { tier: licenseState.tier });

  if (flags.out) {
    const outPath = path.resolve(String(flags.out));
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, output, 'utf8');
    console.log(`Report written to ${outPath}`);
  } else {
    console.log(output);
  }

  if (flags['fix-sql']) {
    const sqlFix = generateSupabaseRlsFixSql(result);
    const fixPath = path.resolve(String(flags['fix-sql']));
    fs.mkdirSync(path.dirname(fixPath), { recursive: true });
    fs.writeFileSync(fixPath, sqlFix, 'utf8');
    console.log(`Supabase RLS SQL patch written to ${fixPath}`);
  }

  if (shouldFail(result, flags['fail-on'])) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`VibePreflight error: ${err.message}`);
  process.exit(2);
});

/**
 * Formatters:
 * - Free: text, json
 * - Pro: sarif (SARIF 2.1.0), html (Standalone Executive Audit Report)
 */

import fs from 'node:fs';

export const CLI_VERSION = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version;

const PRO_PRICING_URL = 'https://vibepreflight-c5i.pages.dev/#pricing';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function formatTextReport(result, options = {}) {
  const { summary, findings, target, filesScanned } = result;
  const tier = String(options?.tier || 'free').toLowerCase();
  const lines = [
    '============================================================',
    `VibePreflight Security Report | Score: ${summary.score}/100`,
    `Target: ${target} (${filesScanned} file(s) checked)`,
    `Findings: ${summary.total} (CRITICAL: ${summary.counts.CRITICAL}, HIGH: ${summary.counts.HIGH}, MEDIUM: ${summary.counts.MEDIUM}, LOW: ${summary.counts.LOW})`,
    '============================================================',
  ];

  if (findings.length === 0) {
    lines.push('[PASS] No pre-flight security issues detected.');
    return lines.join('\n');
  }

  for (const f of findings) {
    lines.push(`[${f.severity}] ${f.ruleId} — ${f.title}`);
    lines.push(`  Location: ${f.file}:${f.line}`);
    lines.push(`  Detail:   ${f.message}`);
    lines.push(`  Fix:      ${f.remediation}`);
    lines.push('');
  }

  if (tier !== 'pro') {
    const hasSupabaseFindings = findings.some((f) => String(f.ruleId || '').startsWith('VP-SUPA-'));
    if (hasSupabaseFindings) {
      lines.push(
        'Pro tip: Auto-generate an idempotent Supabase RLS patch with --fix-sql patch.sql,',
        `         or export --format sarif (GitHub Code Scanning) & --format html -> ${PRO_PRICING_URL}`
      );
    } else {
      lines.push(
        'Pro tip: Unlock --format sarif (GitHub Code Scanning CI), --format html (Executive Audit Report),',
        `         & --fix-sql Supabase RLS patches -> ${PRO_PRICING_URL}`
      );
    }
  }

  return lines.join('\n');
}

export function formatJsonReport(result) {
  return JSON.stringify(result, null, 2);
}

export function formatSarifReport(result) {
  const levelMap = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note',
  };

  const uniqueRules = new Map();
  for (const f of result.findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        help: { text: f.remediation },
        defaultConfiguration: { level: levelMap[f.severity] || 'warning' },
      });
    }
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'VibePreflight',
            version: CLI_VERSION,
            informationUri: 'https://vibepreflight-c5i.pages.dev',
            rules: [...uniqueRules.values()],
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity] || 'warning',
          message: { text: `${f.message} Fix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, Number(f.line) || 1) },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function formatHtmlReport(result) {
  const { summary, findings, target, scannedAtUtc, filesScanned } = result;
  const badgeColor = (sev) =>
    sev === 'CRITICAL' ? '#ef4444' : sev === 'HIGH' ? '#f97316' : sev === 'MEDIUM' ? '#eab308' : '#38bdf8';

  const rows = findings.length
    ? findings
        .map(
          (f) => `
      <tr>
        <td><span class="badge" style="background:${badgeColor(f.severity)}22;color:${badgeColor(f.severity)};border:1px solid ${badgeColor(f.severity)}66">${escapeHtml(f.severity)}</span></td>
        <td><code>${escapeHtml(f.ruleId)}</code></td>
        <td><code>${escapeHtml(f.file)}:${escapeHtml(f.line)}</code></td>
        <td><strong>${escapeHtml(f.title)}</strong><br/><span class="muted">${escapeHtml(f.message)}</span></td>
        <td>${escapeHtml(f.remediation)}</td>
      </tr>`
        )
        .join('')
    : '<tr><td colspan="5" style="text-align:center;color:#34d399;padding:28px;">No security issues detected. Ready for launch!</td></tr>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>VibePreflight Pro — Executive Security Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 20px; margin-bottom: 24px; }
  .score { font-size: 42px; font-weight: 800; color: ${summary.score >= 80 ? '#34d399' : summary.score >= 50 ? '#f59e0b' : '#ef4444'}; }
  .meta { color: #94a3b8; font-size: 14px; }
  .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .card { background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; }
  .card strong { display: block; font-size: 28px; margin-top: 6px; }
  table { width: 100%; border-collapse: collapse; background: #111827; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid #1e293b; vertical-align: top; font-size: 14px; }
  th { background: #0f172a; color: #94a3b8; text-transform: uppercase; font-size: 12px; letter-spacing: 0.06em; }
  .badge { padding: 3px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }
  .muted { color: #94a3b8; font-size: 13px; }
  code { font-family: Consolas, monospace; font-size: 12px; color: #93c5fd; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1 style="margin:0 0 6px 0;">VibePreflight Pro — Executive Security Report</h1>
        <div class="meta">Target: ${escapeHtml(target)} &middot; Files Checked: ${filesScanned} &middot; Scanned: ${escapeHtml(scannedAtUtc)}</div>
      </div>
      <div class="score">${summary.score}/100</div>
    </div>
    <div class="cards">
      <div class="card"><span class="meta">CRITICAL</span><strong style="color:#ef4444">${summary.counts.CRITICAL}</strong></div>
      <div class="card"><span class="meta">HIGH</span><strong style="color:#f97316">${summary.counts.HIGH}</strong></div>
      <div class="card"><span class="meta">MEDIUM</span><strong style="color:#eab308">${summary.counts.MEDIUM}</strong></div>
      <div class="card"><span class="meta">LOW</span><strong style="color:#38bdf8">${summary.counts.LOW}</strong></div>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th><th>Remediation</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>
</body>
</html>`;
}

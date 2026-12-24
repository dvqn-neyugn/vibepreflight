import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

import {
  CLI_VERSION,
  auditUrl,
  clearCachedLicense,
  formatHtmlReport,
  formatJsonReport,
  formatSarifReport,
  formatTextReport,
  generateSupabaseRlsFixSql,
  loadCachedLicense,
  resolveLicense,
  saveCachedLicense,
  scanDirectory,
  scanSqlDocuments,
  validatePolarLicenseKey,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.resolve(__dirname, '..', 'bin', 'vibepreflight.js');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'vp-test-'));
}

test('scanDirectory detects secrets, client-exposed env, Supabase RLS flaws, CORS, and sourcemaps', () => {
  const dir = makeTempDir();
  try {
    fs.writeFileSync(
      path.join(dir, '.env'),
      'STRIPE_SECRET_KEY=sk_live_51RealLookingKey998877665544\nNEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signature12345\n'
    );
    fs.writeFileSync(
      path.join(dir, 'schema.sql'),
      `
      CREATE TABLE public.customers (id uuid PRIMARY KEY, user_id uuid, email text);
      CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid, amount int);
      ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "open_all" ON public.invoices FOR ALL USING (true);
      GRANT ALL ON TABLE public.customers TO anon;
      CREATE FUNCTION public.do_admin() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM 1; END; $$;
      `
    );
    fs.writeFileSync(
      path.join(dir, 'server.js'),
      `app.use(cors({ origin: '*', credentials: true }));\n`
    );
    fs.writeFileSync(
      path.join(dir, 'next.config.mjs'),
      `export default { productionBrowserSourceMaps: true };\n`
    );
    fs.mkdirSync(path.join(dir, 'public'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'public', 'app.js.map'), '{"version":3}');

    const result = scanDirectory(dir);
    const rules = new Set(result.findings.map((f) => f.ruleId));

    assert.ok(rules.has('VP-ENV-001'), 'Expected .env exposure finding');
    assert.ok(rules.has('VP-ENV-002'), 'Expected NEXT_PUBLIC_ secret finding');
    assert.ok(rules.has('VP-SECRET-STRIPE'), 'Expected Stripe live key finding');
    assert.ok(rules.has('VP-SUPA-001'), 'Expected missing RLS on public.customers');
    assert.ok(rules.has('VP-SUPA-002'), 'Expected USING (true) policy finding');
    assert.ok(rules.has('VP-SUPA-003'), 'Expected GRANT ALL TO anon finding');
    assert.ok(rules.has('VP-SUPA-004'), 'Expected SECURITY DEFINER search_path finding');
    assert.ok(rules.has('VP-CORS-001'), 'Expected CORS wildcard + credentials finding');
    assert.ok(rules.has('VP-SOURCEMAP-001'), 'Expected Next.js sourcemap finding');
    assert.ok(rules.has('VP-SOURCEMAP-002'), 'Expected public/*.js.map finding');
    assert.equal(result.summary.score, 0);

    // Pro formatters produce valid outputs
    const sarif = JSON.parse(formatSarifReport(result));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.version, '1.0.1');
    assert.equal(sarif.runs[0].tool.driver.informationUri, 'https://vibepreflight-c5i.pages.dev');
    assert.equal(sarif.runs[0].results.length, result.findings.length);

    const html = formatHtmlReport(result);
    assert.ok(html.includes('VibePreflight Pro'));
    assert.ok(html.includes('VP-SUPA-001'));

    const sqlFix = generateSupabaseRlsFixSql(result);
    assert.ok(sqlFix.includes('ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY;'));
    assert.ok(sqlFix.includes('REVOKE ALL ON TABLE public.customers FROM anon;'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('multi-file Supabase migrations (001_init.sql + 002_rls.sql) and .env.example yield zero false positives', () => {
  const dir = makeTempDir();
  try {
    fs.writeFileSync(path.join(dir, '.env.example'), 'STRIPE_SECRET_KEY=your_stripe_key_here\n');
    fs.mkdirSync(path.join(dir, 'migrations'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'migrations', '001_init.sql'),
      'CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid NOT NULL, body text);\n'
    );
    fs.writeFileSync(
      path.join(dir, 'migrations', '002_rls.sql'),
      `
      ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "notes_own" ON public.notes FOR ALL TO authenticated USING ((SELECT auth.uid()) = user_id) WITH CHECK ((SELECT auth.uid()) = user_id);
      `
    );

    const result = scanDirectory(dir);
    assert.equal(result.findings.length, 0);
    assert.equal(result.summary.score, 100);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('empty directory scans cleanly with score 100', () => {
  const dir = makeTempDir();
  try {
    const result = scanDirectory(dir);
    assert.equal(result.filesScanned, 0);
    assert.equal(result.summary.score, 100);
    assert.deepEqual(result.findings, []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('auditUrl checks live local HTTP server headers, robots, sitemap, llms.txt, and OG tags', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('User-agent: *\nAllow: /\n');
      return;
    }
    if (req.url === '/sitemap.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml' });
      res.end('<?xml version="1.0"?><urlset></urlset>');
      return;
    }
    if (req.url === '/llms.txt') {
      res.writeHead(200, { 'Content-Type': 'text/markdown' });
      res.end('# Demo Product\n> Docs');
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'Strict-Transport-Security': 'max-age=31536000',
      'Content-Security-Policy': "default-src 'self'",
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
    });
    res.end('<html><head><meta property="og:title" content="Demo"><meta property="og:description" content="Desc"></head><body>ok</body></html>');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const res = await auditUrl(`http://127.0.0.1:${port}/`);
    assert.equal(res.httpStatus, 200);
    assert.equal(res.checks.hasRobotsTxt, true);
    assert.equal(res.checks.hasSitemapXml, true);
    assert.equal(res.checks.hasLlmsTxt, true);
    assert.equal(res.checks.hasOpenGraph, true);
    assert.equal(res.summary.score, 100);
    assert.equal(res.findings.length, 0);
  } finally {
    server.close();
  }
});

test('Polar.sh license validation handles granted, revoked, expired, 404, caching, and CLI Pro gating', async () => {
  const server = http.createServer((req, res) => {
    if (req.method !== 'POST' || req.url !== '/v1/customer-portal/license-keys/validate') {
      res.writeHead(404);
      res.end();
      return;
    }
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const parsed = JSON.parse(body);
      if (parsed.key === 'VALID-PRO-KEY-2026') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          id: 'act-1',
          license_key: {
            key: parsed.key,
            display_key: '****-2026',
            status: 'granted',
            organization_id: parsed.organization_id,
            expires_at: '2099-01-01T00:00:00Z',
          },
        }));
      } else if (parsed.key === 'REVOKED-KEY') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'revoked', display_key: '****-REV' }));
      } else if (parsed.key === 'EXPIRED-KEY') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'granted', expires_at: '2020-01-01T00:00:00Z' }));
      } else {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ detail: 'Not found' }));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const apiBase = `http://127.0.0.1:${port}`;
  const tmp = makeTempDir();
  const cachePath = path.join(tmp, 'license.json');

  try {
    const valid = await validatePolarLicenseKey('VALID-PRO-KEY-2026', { apiBase });
    assert.equal(valid.valid, true);
    assert.equal(valid.tier, 'pro');

    const revoked = await validatePolarLicenseKey('REVOKED-KEY', { apiBase });
    assert.equal(revoked.valid, false);

    const expired = await validatePolarLicenseKey('EXPIRED-KEY', { apiBase });
    assert.equal(expired.valid, false);

    const missing = await validatePolarLicenseKey('UNKNOWN-KEY', { apiBase });
    assert.equal(missing.valid, false);
    assert.equal(missing.statusCode, 404);

    // Cache + offline grace
    saveCachedLicense({ ...valid, key: 'VALID-PRO-KEY-2026' }, cachePath);
    assert.equal(loadCachedLicense(cachePath).valid, true);
    const cachedResolved = await resolveLicense({ cachePath, apiBase });
    assert.equal(cachedResolved.valid, true);
    assert.equal(cachedResolved.fromCache, true);
    assert.equal(clearCachedLicense(cachePath), true);

    // Subprocess CLI gating check
    const projDir = path.join(tmp, 'sample-proj');
    fs.mkdirSync(projDir, { recursive: true });
    fs.writeFileSync(path.join(projDir, 'init.sql'), 'CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid);\n');

    // Unlicensed --format sarif MUST fail with exit code 3
    let unlicensedCode = 0;
    try {
      await execFileAsync(process.execPath, [CLI_BIN, 'scan', projDir, '--format', 'sarif'], {
        env: { ...process.env, HOME: tmp, USERPROFILE: tmp, VIBEPREFLIGHT_LICENSE_KEY: '' },
      });
    } catch (err) {
      unlicensedCode = err.code;
    }
    assert.equal(unlicensedCode, 3);

    // Licensed --format sarif + --fix-sql succeeds (using --fail-on none so exit code is 0)
    const sarifOut = path.join(tmp, 'out.sarif');
    const fixSqlOut = path.join(tmp, 'fix.sql');
    await execFileAsync(
      process.execPath,
      [CLI_BIN, 'scan', projDir, '--format', 'sarif', '--out', sarifOut, '--fix-sql', fixSqlOut, '--license-key', 'VALID-PRO-KEY-2026', '--fail-on', 'none'],
      {
        env: { ...process.env, VIBEPREFLIGHT_POLAR_API_BASE: apiBase },
      }
    );
    assert.equal(JSON.parse(fs.readFileSync(sarifOut, 'utf8')).version, '2.1.0');
    const fixSql = fs.readFileSync(fixSqlOut, 'utf8');
    // Verify applying generated fix SQL alongside init.sql clears all RLS findings!
    const postFixFindings = scanSqlDocuments([
      { file: 'init.sql', content: fs.readFileSync(path.join(projDir, 'init.sql'), 'utf8') },
      { file: 'fix.sql', content: fixSql },
    ]);
    assert.equal(postFixFindings.length, 0);
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('SQL edge cases (DISABLE RLS, IF EXISTS, policy name with ON, DROP POLICY fix, binary file, CRLF .env, --format=json)', async () => {
  const dir = makeTempDir();
  try {
    // 1. DISABLE ROW LEVEL SECURITY after ENABLE must still be flagged; IF EXISTS + policy containing "on" must pass
    const disableSql = `
      CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid);
      ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "read on own" ON public.orders FOR SELECT USING ((SELECT auth.uid()) = user_id);
      ALTER TABLE public.orders DISABLE ROW LEVEL SECURITY;
    `;
    const disableFindings = scanSqlDocuments([{ file: '001.sql', content: disableSql }]);
    assert.deepEqual(disableFindings.map((f) => [f.ruleId, f.table]), [['VP-SUPA-001', 'public.orders']]);

    const ifExistsSql = `
      CREATE TABLE public.items (id uuid PRIMARY KEY, user_id uuid);
      ALTER TABLE IF EXISTS public.items ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "read on items" ON public.items FOR SELECT USING ((SELECT auth.uid()) = user_id);
    `;
    assert.equal(scanSqlDocuments([{ file: '002.sql', content: ifExistsSql }]).length, 0);

    // 2. Permissive policy fix generates exact DROP POLICY IF EXISTS and applying it clears all findings
    const permSql = `
      CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid);
      ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "Allow all on invoices" ON public.invoices FOR ALL USING (true);
      GRANT ALL ON TABLE public.invoices TO anon;
    `;
    const permFindings = scanSqlDocuments([{ file: '001.sql', content: permSql }]);
    assert.deepEqual(permFindings.map((f) => f.ruleId).sort(), ['VP-SUPA-002', 'VP-SUPA-003']);
    const patch = generateSupabaseRlsFixSql({ findings: permFindings });
    assert.ok(patch.includes('DROP POLICY IF EXISTS "Allow all on invoices" ON public.invoices;'));
    const afterPatch = scanSqlDocuments([
      { file: '001.sql', content: permSql },
      { file: '002_fix.sql', content: patch },
    ]);
    assert.equal(afterPatch.length, 0);

    // 3. Binary file with .js extension + CRLF .env
    fs.writeFileSync(path.join(dir, 'binary.js'), Buffer.from([0x00, 0x01, 0x02, 0x73, 0x6b, 0x5f]));
    fs.writeFileSync(path.join(dir, '.env'), 'DATABASE_URL=postgres://app_prod:9fK2mP8qR4vW7xZ@db.acme-cloud.io:5432/app\r\n');
    const dirScan = scanDirectory(dir);
    assert.ok(dirScan.findings.some((f) => f.ruleId === 'VP-ENV-001'));

    // 4. CLI --format=json & --fail-on=none & --version & invalid --format=xml & file:// URL rejection
    const { stdout: jsonOut } = await execFileAsync(process.execPath, [
      CLI_BIN,
      'scan',
      dir,
      '--format=json',
      '--fail-on=none',
    ]);
    const parsedOut = JSON.parse(jsonOut);
    assert.ok(parsedOut.summary);

    const { stdout: verOut } = await execFileAsync(process.execPath, [CLI_BIN, '--version']);
    assert.match(verOut, /vibepreflight 1\.0\.1/);
    assert.equal(CLI_VERSION, '1.0.1');

    let badFmtCode = 0;
    try {
      await execFileAsync(process.execPath, [CLI_BIN, 'scan', dir, '--format=xml']);
    } catch (err) {
      badFmtCode = err.code;
    }
    assert.equal(badFmtCode, 2);

    await assert.rejects(() => auditUrl('file:///etc/passwd'), /Unsupported URL protocol/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Pro hint footer renders only for free text reports with findings and never pollutes pro/clean/JSON/SARIF/HTML outputs', async () => {
  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/v1/customer-portal/license-keys/validate') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          license_key: {
            key: 'PRO-KEY-OK',
            display_key: '****-OK',
            status: 'granted',
            expires_at: '2099-01-01T00:00:00Z',
          },
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const apiBase = `http://127.0.0.1:${port}`;
  const tmp = makeTempDir();
  const supaDir = path.join(tmp, 'supa-proj');
  const corsDir = path.join(tmp, 'cors-proj');
  const cleanDir = path.join(tmp, 'clean-proj');
  const pricingUrl = 'https://vibepreflight-c5i.pages.dev/#pricing';

  try {
    fs.mkdirSync(supaDir, { recursive: true });
    fs.writeFileSync(path.join(supaDir, 'init.sql'), 'CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid);\n');

    fs.mkdirSync(corsDir, { recursive: true });
    fs.writeFileSync(path.join(corsDir, 'server.js'), "app.use(cors({ origin: '*', credentials: true }));\n");

    fs.mkdirSync(cleanDir, { recursive: true });

    const supaRes = scanDirectory(supaDir);
    const corsRes = scanDirectory(corsDir);
    const cleanRes = scanDirectory(cleanDir);

    // 1. Free w/ findings (default & explicit free) shows concise 2-line Pro hint
    const freeSupaText = formatTextReport(supaRes);
    assert.ok(freeSupaText.includes('--fix-sql'));
    assert.ok(freeSupaText.includes('--format sarif'));
    assert.ok(freeSupaText.includes('--format html'));
    assert.ok(freeSupaText.includes(pricingUrl));
    assert.equal(formatTextReport(supaRes, { tier: 'free' }), freeSupaText);

    const freeCorsText = formatTextReport(corsRes, { tier: 'free' });
    assert.ok(freeCorsText.includes('--format sarif'));
    assert.ok(freeCorsText.includes('--format html'));
    assert.ok(freeCorsText.includes('--fix-sql'));
    assert.ok(freeCorsText.includes(pricingUrl));

    // 2. Free w/ 0 findings hides Pro hint
    const freeCleanText = formatTextReport(cleanRes, { tier: 'free' });
    assert.ok(!freeCleanText.includes(pricingUrl));
    assert.ok(!freeCleanText.includes('Pro tip:'));

    // 3. Pro w/ findings hides Pro hint
    const proSupaText = formatTextReport(supaRes, { tier: 'pro' });
    assert.ok(!proSupaText.includes(pricingUrl));
    assert.ok(!proSupaText.includes('Pro tip:'));

    // 4. Non-text formatters (json, sarif, html) stay completely free of the text Pro hint
    assert.ok(!formatJsonReport(supaRes).includes(pricingUrl));
    assert.ok(!formatSarifReport(supaRes).includes(pricingUrl));
    assert.ok(!formatHtmlReport(supaRes).includes(pricingUrl));

    // 5. CLI subprocess E2E checks across all 4 conditions
    const freeEnv = { ...process.env, HOME: tmp, USERPROFILE: tmp, VIBEPREFLIGHT_LICENSE_KEY: '' };

    const { stdout: cliFreeFindings } = await execFileAsync(
      process.execPath,
      [CLI_BIN, 'scan', supaDir, '--fail-on', 'none'],
      { env: freeEnv }
    );
    assert.ok(cliFreeFindings.includes('--fix-sql'));
    assert.ok(cliFreeFindings.includes(pricingUrl));

    const { stdout: cliFreeClean } = await execFileAsync(
      process.execPath,
      [CLI_BIN, 'scan', cleanDir, '--fail-on', 'none'],
      { env: freeEnv }
    );
    assert.ok(!cliFreeClean.includes(pricingUrl));

    const { stdout: cliProFindings } = await execFileAsync(
      process.execPath,
      [CLI_BIN, 'scan', supaDir, '--license-key', 'PRO-KEY-OK', '--fail-on', 'none'],
      { env: { ...freeEnv, VIBEPREFLIGHT_POLAR_API_BASE: apiBase } }
    );
    assert.ok(!cliProFindings.includes(pricingUrl));
    assert.ok(!cliProFindings.includes('Pro tip:'));

    const { stdout: cliJsonOut } = await execFileAsync(
      process.execPath,
      [CLI_BIN, 'scan', supaDir, '--format', 'json', '--fail-on', 'none'],
      { env: freeEnv }
    );
    const parsedJson = JSON.parse(cliJsonOut);
    assert.equal(parsedJson.findings.length, supaRes.findings.length);
    assert.ok(!cliJsonOut.includes(pricingUrl));

    // 6. Unlicensed Pro flag (--fix-sql) exits 3 and includes direct pricing URL in stderr
    let fixSqlErr = null;
    try {
      await execFileAsync(
        process.execPath,
        [CLI_BIN, 'scan', supaDir, '--fix-sql', path.join(tmp, 'denied.sql')],
        { env: freeEnv }
      );
    } catch (err) {
      fixSqlErr = err;
    }
    assert.equal(fixSqlErr?.code, 3);
    assert.ok(String(fixSqlErr?.stderr || '').includes(pricingUrl));

    // 7. Cached Pro license (>7 days old) on FREE text scan makes ZERO network calls,
    //    never hangs offline, never mutates license.json, and still suppresses the Pro tip!
    const cacheDir = path.join(tmp, '.vibepreflight');
    fs.mkdirSync(cacheDir, { recursive: true });
    const cacheFile = path.join(cacheDir, 'license.json');
    const staleDate = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
    fs.writeFileSync(
      cacheFile,
      JSON.stringify({
        valid: true,
        tier: 'pro',
        status: 'granted',
        key: 'PRO-KEY-OK',
        displayKey: '****-OK',
        expiresAt: '2099-01-01T00:00:00Z',
        validatedAtUtc: staleDate,
      })
    );

    let hangingHits = 0;
    const hangingServer = http.createServer(() => {
      hangingHits += 1;
    });
    await new Promise((resolve) => hangingServer.listen(0, '127.0.0.1', resolve));
    const hangingPort = hangingServer.address().port;
    try {
      const t0 = Date.now();
      const { stdout: cliStaleCachedPro } = await execFileAsync(
        process.execPath,
        [CLI_BIN, 'scan', supaDir, '--fail-on', 'none'],
        {
          env: { ...freeEnv, VIBEPREFLIGHT_POLAR_API_BASE: `http://127.0.0.1:${hangingPort}` },
          timeout: 3000,
        }
      );
      assert.ok(Date.now() - t0 < 2500, 'Free scan with stale cache must not block on network');
      assert.equal(hangingHits, 0, 'Free text scan must not hit Polar API for cached license');
      assert.ok(!cliStaleCachedPro.includes(pricingUrl));
      assert.ok(!cliStaleCachedPro.includes('Pro tip:'));
      assert.equal(JSON.parse(fs.readFileSync(cacheFile, 'utf8')).validatedAtUtc, staleDate);

      // Online resolveLicense({ persist: false }) on stale cache must also NOT overwrite license.json
      const refreshedNoPersist = await resolveLicense({
        cachePath: cacheFile,
        apiBase,
        persist: false,
      });
      assert.equal(refreshedNoPersist.valid, true);
      assert.equal(JSON.parse(fs.readFileSync(cacheFile, 'utf8')).validatedAtUtc, staleDate);
    } finally {
      hangingServer.closeAllConnections?.();
      hangingServer.close();
    }

    // 8. Bare --license-key (boolean flag without value) falls back cleanly to free tier without crashing
    const { stdout: cliBareKey } = await execFileAsync(
      process.execPath,
      [CLI_BIN, 'scan', supaDir, '--license-key', '--fail-on', 'none'],
      { env: { ...process.env, HOME: path.join(tmp, 'empty-home'), USERPROFILE: path.join(tmp, 'empty-home'), VIBEPREFLIGHT_LICENSE_KEY: '' } }
    );
    assert.ok(cliBareKey.includes(pricingUrl));
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('composite GitHub Action (action.yml) validates metadata and executes locally for free fail, clean pass, and Pro SARIF', async () => {
  const actionPath = path.resolve(__dirname, '..', '..', 'action.yml');
  const rawAction = fs.readFileSync(actionPath, 'utf8');

  // 1. Structural & security invariants for GitHub Composite Action YAML
  assert.match(rawAction, /^name:\s/m);
  assert.match(rawAction, /^description:\s/m);
  assert.match(rawAction, /using:\s*'composite'/);
  assert.match(rawAction, /shell:\s*bash/);
  assert.ok(
    rawAction.includes('${{ github.action_path }}/cli/bin/vibepreflight.js'),
    'action.yml must execute local cli/bin/vibepreflight.js via github.action_path'
  );
  assert.ok(rawAction.includes('value: ${{ steps.scan.outputs.score }}'));
  assert.ok(rawAction.includes('value: ${{ steps.scan.outputs.findings-count }}'));
  assert.ok(rawAction.includes('value: ${{ steps.scan.outputs.sarif-file }}'));

  // Extract the exact `run: |` script block from action.yml and verify zero direct `${{ inputs.* }}` shell injection
  const runMatch = rawAction.match(/\n(\s+)run:\s*\|\r?\n([\s\S]+)$/);
  assert.ok(runMatch, 'Expected run: | block in action.yml');
  const baseIndent = runMatch[1].length + 2;
  const scriptLines = runMatch[2]
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((line) => (line.startsWith(' '.repeat(baseIndent)) ? line.slice(baseIndent) : line));
  const actionScript = scriptLines.join('\n');
  assert.ok(!actionScript.includes('${{'), 'run: shell body must not directly interpolate ${{ ... }} expressions');

  // Resolve bash binary (prefer Git Bash on Windows over WSL system32\bash.exe)
  const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
  const bashBin = process.platform === 'win32' && fs.existsSync(gitBash) ? gitBash : 'bash';

  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/v1/customer-portal/license-keys/validate') {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        const parsed = JSON.parse(body);
        if (parsed.key === 'VALID-ACTION-PRO-KEY') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              license_key: {
                key: parsed.key,
                display_key: '****-ACT',
                status: 'granted',
                expires_at: '2099-01-01T00:00:00Z',
              },
            })
          );
          return;
        }
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ detail: 'Not found' }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const apiBase = `http://127.0.0.1:${server.address().port}`;
  const tmp = makeTempDir();

  try {
    const vulnDir = path.join(tmp, 'vuln-esm-repo');
    fs.mkdirSync(vulnDir, { recursive: true });
    fs.writeFileSync(path.join(vulnDir, 'package.json'), '{"name":"esm-fixture","type":"module"}\n');
    fs.writeFileSync(
      path.join(vulnDir, 'schema.sql'),
      'CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid);\nGRANT ALL ON TABLE public.orders TO anon;\n'
    );

    const cleanDir = path.join(tmp, 'clean-repo');
    fs.mkdirSync(cleanDir, { recursive: true });
    fs.writeFileSync(
      path.join(cleanDir, 'schema.sql'),
      'CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "notes_own" ON public.notes FOR ALL TO authenticated USING ((SELECT auth.uid()) = user_id) WITH CHECK ((SELECT auth.uid()) = user_id);\n'
    );

    const runAction = async (envOverrides, cwd) => {
      const ghOut = path.join(tmp, `gh-out-${Math.random().toString(16).slice(2)}.txt`);
      const ghSum = path.join(tmp, `gh-sum-${Math.random().toString(16).slice(2)}.md`);
      fs.writeFileSync(ghOut, '', 'utf8');
      fs.writeFileSync(ghSum, '', 'utf8');
      const env = {
        ...process.env,
        HOME: path.join(tmp, 'clean-home'),
        USERPROFILE: path.join(tmp, 'clean-home'),
        VIBEPREFLIGHT_LICENSE_KEY: '',
        VIBEPREFLIGHT_POLAR_API_BASE: apiBase,
        VP_CLI: CLI_BIN,
        INPUT_PATH: '.',
        INPUT_FAIL_ON: 'critical',
        INPUT_LICENSE_KEY: '',
        INPUT_SARIF_FILE: 'vibepreflight.sarif',
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: ghSum,
        ...envOverrides,
      };
      let code = 0;
      let stdout = '';
      let stderr = '';
      try {
        const res = await execFileAsync(bashBin, ['-c', actionScript], { cwd, env });
        stdout = res.stdout;
        stderr = res.stderr;
      } catch (err) {
        code = err.code;
        stdout = err.stdout || '';
        stderr = err.stderr || '';
      }
      const outputs = Object.fromEntries(
        fs
          .readFileSync(ghOut, 'utf8')
          .trim()
          .split(/\r?\n/)
          .filter(Boolean)
          .map((line) => {
            const idx = line.indexOf('=');
            return [line.slice(0, idx), line.slice(idx + 1)];
          })
      );
      const summary = fs.readFileSync(ghSum, 'utf8');
      return { code, stdout, stderr, outputs, summary };
    };

    // Scenario A: Vulnerable ESM repo, Free tier, fail-on: critical -> exits 1, exports score & findings-count
    const vulnRun = await runAction({ INPUT_PATH: vulnDir, INPUT_FAIL_ON: 'critical' }, vulnDir);
    assert.equal(vulnRun.code, 1, `Expected exit code 1, got ${vulnRun.code}\nstderr: ${vulnRun.stderr}`);
    assert.equal(Number(vulnRun.outputs.score) < 100, true);
    assert.equal(Number(vulnRun.outputs['findings-count']), 2);
    assert.equal(vulnRun.outputs['sarif-file'], '');
    assert.ok(vulnRun.summary.includes('VibePreflight Security Scan'));
    assert.ok(vulnRun.stdout.includes('VP-SUPA-001'));

    // Scenario B: Clean repo, Free tier -> exits 0, score=100, findings-count=0
    const cleanRun = await runAction({ INPUT_PATH: cleanDir, INPUT_FAIL_ON: 'critical' }, cleanDir);
    assert.equal(cleanRun.code, 0, `Expected exit code 0, got ${cleanRun.code}\nstderr: ${cleanRun.stderr}`);
    assert.equal(cleanRun.outputs.score, '100');
    assert.equal(cleanRun.outputs['findings-count'], '0');
    assert.equal(cleanRun.outputs['sarif-file'], '');

    // Scenario C: Pro tier with valid Polar license key on vulnerable repo -> generates SARIF BEFORE failing with exit 1!
    const sarifOutPath = path.join(tmp, 'ci-report.sarif');
    const proRun = await runAction(
      {
        INPUT_PATH: vulnDir,
        INPUT_FAIL_ON: 'critical',
        INPUT_LICENSE_KEY: 'VALID-ACTION-PRO-KEY',
        INPUT_SARIF_FILE: sarifOutPath,
      },
      vulnDir
    );
    assert.equal(proRun.code, 1, `Expected exit code 1 on critical findings, got ${proRun.code}\nstderr: ${proRun.stderr}`);
    assert.equal(proRun.outputs['sarif-file'], sarifOutPath);
    assert.equal(Number(proRun.outputs['findings-count']), 2);
    const sarif = JSON.parse(fs.readFileSync(sarifOutPath, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 2);
    assert.ok(!proRun.stdout.includes('Pro tip:'), 'Pro action run should not print free-tier Pro tip');
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

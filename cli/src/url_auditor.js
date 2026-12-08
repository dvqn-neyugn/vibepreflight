import { summarizeFindings } from './rules.js';

const EXPECTED_SECURITY_HEADERS = [
  { key: 'strict-transport-security', ruleId: 'VP-URL-HDR-001', severity: 'HIGH', title: 'Missing Strict-Transport-Security (HSTS) header' },
  { key: 'content-security-policy', ruleId: 'VP-URL-HDR-002', severity: 'HIGH', title: 'Missing Content-Security-Policy (CSP) header' },
  { key: 'x-content-type-options', ruleId: 'VP-URL-HDR-003', severity: 'MEDIUM', title: 'Missing X-Content-Type-Options: nosniff header' },
  { key: 'x-frame-options', ruleId: 'VP-URL-HDR-004', severity: 'MEDIUM', title: 'Missing X-Frame-Options header' },
  { key: 'referrer-policy', ruleId: 'VP-URL-HDR-005', severity: 'LOW', title: 'Missing Referrer-Policy header' },
];

export async function auditUrl(rawUrl, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs || 10000;

  let parsed;
  try {
    parsed = new URL(rawUrl.includes('://') ? rawUrl : `https://${rawUrl}`);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }

  const origin = parsed.origin;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let mainResp;
  let html = '';
  try {
    mainResp = await fetchImpl(parsed.toString(), {
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'VibePreflight/1.0 (opt-in URL preflight audit)' },
    });
    html = await mainResp.text();
  } finally {
    clearTimeout(timer);
  }

  const findings = [];
  const presentHeaders = {};
  for (const h of EXPECTED_SECURITY_HEADERS) {
    const val = mainResp.headers.get(h.key);
    if (val) {
      presentHeaders[h.key] = val;
    } else {
      findings.push({
        ruleId: h.ruleId,
        severity: h.severity,
        file: parsed.toString(),
        line: 1,
        title: h.title,
        message: `Response from ${parsed.toString()} did not include \`${h.key}\`.`,
        remediation: `Configure \`${h.key}\` in your hosting/edge headers (next.config.js, Cloudflare, or Nginx).`,
      });
    }
  }

  async function probe(pathname) {
    const probeCtrl = new AbortController();
    const probeTimer = setTimeout(() => probeCtrl.abort(), timeoutMs);
    try {
      const r = await fetchImpl(`${origin}${pathname}`, {
        redirect: 'follow',
        signal: probeCtrl.signal,
        headers: { 'User-Agent': 'VibePreflight/1.0' },
      });
      if (!r.ok) return { exists: false, status: r.status, body: '' };
      const body = await r.text();
      return { exists: body.trim().length > 0, status: r.status, body };
    } catch {
      return { exists: false, status: 0, body: '' };
    } finally {
      clearTimeout(probeTimer);
    }
  }

  const [robots, sitemap, llms] = await Promise.all([
    probe('/robots.txt'),
    probe('/sitemap.xml'),
    probe('/llms.txt'),
  ]);

  const hasRobots = robots.exists && !/<html/i.test(robots.body.slice(0, 200));
  const hasSitemap = sitemap.exists && !/<html/i.test(sitemap.body.slice(0, 200));
  const hasLlms = llms.exists && !/<html|<!doctype html/i.test(llms.body.slice(0, 200));
  const hasOgTitle = /<meta[^>]+property=["']og:title["'][^>]*>/i.test(html);
  const hasOgDesc = /<meta[^>]+property=["']og:description["'][^>]*>/i.test(html);

  if (!hasRobots) {
    findings.push({
      ruleId: 'VP-URL-GEO-001',
      severity: 'LOW',
      file: `${origin}/robots.txt`,
      line: 1,
      title: 'Missing robots.txt',
      message: 'No valid /robots.txt found.',
      remediation: 'Add a `/robots.txt` file declaring crawl rules and sitemap location.',
    });
  }
  if (!hasSitemap) {
    findings.push({
      ruleId: 'VP-URL-GEO-002',
      severity: 'LOW',
      file: `${origin}/sitemap.xml`,
      line: 1,
      title: 'Missing sitemap.xml',
      message: 'No valid XML /sitemap.xml found.',
      remediation: 'Publish `/sitemap.xml` so search engines and AI indexers discover all public routes.',
    });
  }
  if (!hasLlms) {
    findings.push({
      ruleId: 'VP-URL-GEO-003',
      severity: 'LOW',
      file: `${origin}/llms.txt`,
      line: 1,
      title: 'Missing /llms.txt (AI search readiness)',
      message: 'No `/llms.txt` markdown index found for LLM agents.',
      remediation: 'Publish a concise `/llms.txt` summarizing your product and docs links.',
    });
  }
  if (!hasOgTitle || !hasOgDesc) {
    findings.push({
      ruleId: 'VP-URL-GEO-004',
      severity: 'LOW',
      file: parsed.toString(),
      line: 1,
      title: 'Incomplete OpenGraph metadata',
      message: 'Missing `og:title` and/or `og:description` meta tags.',
      remediation: 'Add OpenGraph meta tags so shared links preview cleanly on X, Slack, Discord, and LinkedIn.',
    });
  }

  return {
    target: parsed.toString(),
    httpStatus: mainResp.status,
    scannedAtUtc: new Date().toISOString(),
    filesScanned: 1,
    checks: {
      securityHeadersPresent: presentHeaders,
      hasRobotsTxt: hasRobots,
      hasSitemapXml: hasSitemap,
      hasLlmsTxt: hasLlms,
      hasOpenGraph: hasOgTitle && hasOgDesc,
    },
    summary: summarizeFindings(findings),
    findings,
  };
}

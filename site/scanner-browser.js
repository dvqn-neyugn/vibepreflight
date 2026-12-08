/**
 * 100% Client-Side Pre-Flight Security Scanner for the VibePreflight Interactive Demo.
 * Runs entirely in the visitor's browser — zero code ever leaves the device.
 * Full dollar-quote-aware SQL statement parsing & rule parity with the VibePreflight CLI.
 */
(function (global) {
  'use strict';

  const WEIGHTS = { CRITICAL: 25, HIGH: 15, MEDIUM: 7, LOW: 3 };

  const SECRET_RULES = [
    {
      ruleId: 'VP-SECRET-STRIPE',
      severity: 'CRITICAL',
      title: 'Hardcoded Stripe Live Secret Key',
      regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g,
      remediation: 'Rotate the live Stripe key immediately and store only in server-side env vars.',
    },
    {
      ruleId: 'VP-SECRET-OPENAI',
      severity: 'CRITICAL',
      title: 'Hardcoded OpenAI API Key',
      regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g,
      remediation: 'Revoke the key in OpenAI settings and move to server-side secrets.',
    },
    {
      ruleId: 'VP-SECRET-AWS',
      severity: 'CRITICAL',
      title: 'Hardcoded AWS Access Key ID',
      regex: /\bAKIA[0-9A-Z]{16}\b/g,
      remediation: 'Disable the IAM access key and use temporary IAM roles.',
    },
    {
      ruleId: 'VP-SECRET-GITHUB',
      severity: 'CRITICAL',
      title: 'Hardcoded GitHub Personal Access Token',
      regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
      remediation: 'Revoke the GitHub token and store credentials in encrypted CI secrets.',
    },
    {
      ruleId: 'VP-SECRET-SLACK',
      severity: 'CRITICAL',
      title: 'Hardcoded Slack Bot/User Token',
      regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
      remediation: 'Revoke the Slack token and move to server-only environment configuration.',
    },
    {
      ruleId: 'VP-SECRET-PRIVATE-KEY',
      severity: 'CRITICAL',
      title: 'Embedded Private Key Material',
      regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
      remediation: 'Remove private keys from source control and mount via secure secret store.',
    },
    {
      ruleId: 'VP-SECRET-SUPABASE-SERVICE',
      severity: 'CRITICAL',
      title: 'Hardcoded Supabase Service Role JWT',
      regex: /SUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*['"]?eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}['"]?/g,
      remediation: 'Rotate service_role key in Supabase Project Settings -> API and keep strictly server-side.',
    },
  ];

  function lineOf(text, idx) {
    let ln = 1;
    for (let i = 0; i < idx && i < text.length; i += 1) {
      if (text.charCodeAt(i) === 10) ln += 1;
    }
    return ln;
  }

  function stripComments(sql) {
    return sql
      .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
      .replace(/--[^\r\n]*/g, (m) => ' '.repeat(m.length));
  }

  function splitSqlStatements(sql) {
    const statements = [];
    let buf = '';
    let i = 0;
    let inDollar = null;
    let inSingle = false;
    let stmtStart = 0;

    while (i < sql.length) {
      const ch = sql[i];
      if (inDollar !== null) {
        if (sql.startsWith(inDollar, i)) {
          buf += inDollar;
          i += inDollar.length;
          inDollar = null;
          continue;
        }
        buf += ch;
        i += 1;
        continue;
      }
      if (inSingle) {
        buf += ch;
        if (ch === "'" && sql[i + 1] === "'") {
          buf += "'";
          i += 2;
          continue;
        }
        if (ch === "'") inSingle = false;
        i += 1;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        buf += ch;
        i += 1;
        continue;
      }
      if (ch === '$') {
        const tagMatch = sql.slice(i).match(/^\$[a-zA-Z0-9_]*\$/);
        if (tagMatch) {
          inDollar = tagMatch[0];
          buf += inDollar;
          i += inDollar.length;
          continue;
        }
      }
      if (ch === ';') {
        const trimmed = buf.trim();
        if (trimmed) {
          const leadingWs = buf.length - buf.trimStart().length;
          statements.push({ text: trimmed, offset: stmtStart + leadingWs });
        }
        buf = '';
        i += 1;
        stmtStart = i;
        continue;
      }
      buf += ch;
      i += 1;
    }
    const tail = buf.trim();
    if (tail) {
      const leadingWs = buf.length - buf.trimStart().length;
      statements.push({ text: tail, offset: stmtStart + leadingWs });
    }
    return statements;
  }

  function normTable(raw) {
    const c = raw.replace(/"/g, '').trim().toLowerCase();
    return c.includes('.') ? c : `public.${c}`;
  }

  function scanBrowserSnippet(mode, content) {
    const text = String(content || '');
    const findings = [];
    if (!text.trim()) {
      return { score: 100, counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, findings: [], fixSql: '' };
    }

    // 1. Client-exposed secret env vars
    const envRe = /\b((?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|DATABASE_URL|POSTGRES|STRIPE_SECRET|OPENAI_API_KEY|API_SECRET)[A-Z0-9_]*)\b/g;
    let m;
    while ((m = envRe.exec(text)) !== null) {
      findings.push({
        ruleId: 'VP-ENV-002',
        severity: 'CRITICAL',
        line: lineOf(text, m.index),
        title: 'Server secret exposed via client-bundled env prefix',
        message: `\`${m[1]}\` uses NEXT_PUBLIC_/VITE_ and will be bundled into public browser JavaScript.`,
        remediation: 'Strip the NEXT_PUBLIC_/VITE_ prefix and call secrets only inside server routes.',
      });
    }

    // 2. Hardcoded secrets
    for (const pat of SECRET_RULES) {
      pat.regex.lastIndex = 0;
      while ((m = pat.regex.exec(text)) !== null) {
        if (/example|placeholder|dummy|1234567890abcdef/i.test(m[0])) continue;
        findings.push({
          ruleId: pat.ruleId,
          severity: pat.severity,
          line: lineOf(text, m.index),
          title: pat.title,
          message: `Detected potential ${pat.title.toLowerCase()} on line ${lineOf(text, m.index)}.`,
          remediation: pat.remediation,
        });
      }
    }

    // 3. Wildcard CORS + credentials
    const hasWild =
      /origin\s*:\s*(?:['"]\*['"]|true)/i.test(text) ||
      /Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]/i.test(text) ||
      /allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/i.test(text);
    const hasCreds =
      /credentials\s*:\s*true/i.test(text) ||
      /allow_credentials\s*=\s*True/i.test(text) ||
      /Access-Control-Allow-Credentials['"]?\s*[:,]\s*['"]true['"]/i.test(text);
    if (hasWild && hasCreds) {
      const idx = text.search(/origin\s*:|allow_origins|Access-Control-Allow-Origin/i);
      findings.push({
        ruleId: 'VP-CORS-001',
        severity: 'HIGH',
        line: idx >= 0 ? lineOf(text, idx) : 1,
        title: 'Wildcard CORS combined with credentials',
        message: 'Wildcard origin with credentials enabled allows cross-origin session leakage.',
        remediation: 'Specify an explicit allowlist of trusted production origins.',
      });
    }

    // 4. Sourcemaps
    const sm = text.match(/productionBrowserSourceMaps\s*:\s*true|sourcemap\s*:\s*true/);
    if (sm) {
      findings.push({
        ruleId: 'VP-SOURCEMAP-001',
        severity: 'MEDIUM',
        line: lineOf(text, sm.index),
        title: 'Public production sourcemaps enabled',
        message: 'Public sourcemaps reveal full original frontend source code to anyone.',
        remediation: 'Disable public sourcemaps or set `sourcemap: "hidden"` for private error reporting.',
      });
    }

    // 5. Dollar-quote-aware Supabase / Postgres SQL checks (parity with CLI)
    const cleaned = stripComments(text);
    const statements = splitSqlStatements(cleaned);
    const tables = new Map();
    const rlsEnabled = new Set();
    const policyTables = new Set();
    const activePermissive = new Map();
    const activeAnonGrants = new Map();

    for (const stmt of statements) {
      const ln = lineOf(text, stmt.offset);

      const createMatch = stmt.text.match(/^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/i);
      if (createMatch) {
        const tbl = normTable(createMatch[1]);
        if (tbl.startsWith('public.') && !tables.has(tbl)) {
          tables.set(tbl, ln);
        }
        continue;
      }

      const rlsMatch = stmt.text.match(
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY\b/i
      );
      if (rlsMatch) {
        const tbl = normTable(rlsMatch[1]);
        if (rlsMatch[2].toUpperCase() === 'ENABLE') rlsEnabled.add(tbl);
        else rlsEnabled.delete(tbl);
        continue;
      }

      const dropPol = stmt.text.match(
        /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)/i
      );
      if (dropPol) {
        const pName = (dropPol[1] || dropPol[2] || '').toLowerCase();
        const tbl = normTable(dropPol[3]);
        activePermissive.delete(`${tbl}::${pName}`);
        continue;
      }

      if (/^CREATE\s+POLICY\b/i.test(stmt.text)) {
        const polMatch = stmt.text.match(
          /^CREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)/i
        );
        const policyName = polMatch ? (polMatch[1] || polMatch[2] || '') : '';
        const tbl = polMatch ? normTable(polMatch[3]) : 'unknown';
        policyTables.add(tbl);
        if (/\b(?:USING|WITH\s+CHECK)\s*\(\s*\(?\s*(?:true|1\s*=\s*1)\s*\)?\s*\)/i.test(stmt.text)) {
          activePermissive.set(`${tbl}::${policyName.toLowerCase()}`, {
            ruleId: 'VP-SUPA-002',
            severity: 'CRITICAL',
            table: tbl,
            policyName,
            line: ln,
            title: 'Overly permissive RLS policy (USING true)',
            message: `Policy \`${policyName || 'unnamed'}\` on \`${tbl}\` grants unconditional access via USING (true) / WITH CHECK (true).`,
            remediation: `Drop \`${policyName || 'the permissive policy'}\` and restrict access on \`${tbl}\` via \`(SELECT auth.uid()) = user_id\`.`,
          });
        }
        continue;
      }

      const revokeMatch = stmt.text.match(/^REVOKE\b[\s\S]*?\bON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)[\s\S]*?\bFROM\s+[^;]*\banon\b/i);
      if (revokeMatch) {
        activeAnonGrants.delete(normTable(revokeMatch[1]));
        continue;
      }

      if (/^GRANT\b/i.test(stmt.text)) {
        if (/\bTO\s+[^;]*\banon\b/i.test(stmt.text) && /\b(ALL|INSERT|UPDATE|DELETE|TRUNCATE)\b/i.test(stmt.text)) {
          const tblMatch = stmt.text.match(/\bON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)/i);
          const tbl = tblMatch ? normTable(tblMatch[1]) : 'unknown';
          activeAnonGrants.set(tbl, {
            ruleId: 'VP-SUPA-003',
            severity: 'CRITICAL',
            table: tbl,
            line: ln,
            title: 'Dangerous GRANT to anon role',
            message: `Unauthenticated \`anon\` role was granted write/ALL permissions on \`${tbl}\`.`,
            remediation: `Execute \`REVOKE ALL ON TABLE ${tbl} FROM anon;\`.`,
          });
        }
        continue;
      }

      if (/^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b/i.test(stmt.text)) {
        if (/\bSECURITY\s+DEFINER\b/i.test(stmt.text) && !/\bSET\s+search_path\s*=/i.test(stmt.text)) {
          const fnMatch = stmt.text.match(/FUNCTION\s+([a-zA-Z0-9_."]+)/i);
          const fnName = fnMatch ? fnMatch[1] : 'unknown_function';
          findings.push({
            ruleId: 'VP-SUPA-004',
            severity: 'HIGH',
            line: ln,
            title: 'SECURITY DEFINER function missing SET search_path',
            message: `Function \`${fnName}\` runs as SECURITY DEFINER without pinning search_path.`,
            remediation: 'Add `SET search_path = public, pg_temp` to prevent search_path hijacking.',
          });
        }
      }
    }

    for (const f of activePermissive.values()) findings.push(f);
    for (const f of activeAnonGrants.values()) findings.push(f);

    for (const [tbl, ln] of tables.entries()) {
      if (!rlsEnabled.has(tbl)) {
        findings.push({
          ruleId: 'VP-SUPA-001',
          severity: 'CRITICAL',
          table: tbl,
          line: ln,
          title: 'Supabase table missing ENABLE ROW LEVEL SECURITY',
          message: `Table \`${tbl}\` is publicly exposed via PostgREST without Row Level Security enabled.`,
          remediation: `Run \`ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;\` and create owner-scoped policies.`,
        });
      } else if (!policyTables.has(tbl)) {
        findings.push({
          ruleId: 'VP-SUPA-005',
          severity: 'MEDIUM',
          table: tbl,
          line: ln,
          title: 'RLS enabled without explicit policies',
          message: `Table \`${tbl}\` enables RLS but defines no policies.`,
          remediation: `Define SELECT/INSERT/UPDATE/DELETE policies bound to \`(SELECT auth.uid())\`.`,
        });
      }
    }

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    let penalty = 0;
    for (const f of findings) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      penalty += WEIGHTS[f.severity] || 5;
    }
    const score = Math.max(0, 100 - penalty);

    const fixTables = [...new Set(findings.filter((f) => f.table && f.table !== 'unknown').map((f) => f.table))].sort();
    const permByTable = new Map();
    for (const f of findings) {
      if (f.ruleId === 'VP-SUPA-002' && f.table && f.policyName) {
        if (!permByTable.has(f.table)) permByTable.set(f.table, new Set());
        permByTable.get(f.table).add(f.policyName);
      }
    }

    let fixSql = '-- No Supabase RLS table patches required for this snippet.';
    if (fixTables.length > 0) {
      const lines = ['-- VibePreflight Pro Auto-Generated Safe RLS Migration', 'BEGIN;', ''];
      for (const tbl of fixTables) {
        const short = tbl.split('.').pop();
        const col = short === 'profiles' || short === 'users' ? 'id' : 'user_id';
        lines.push(`ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;`);
        lines.push(`REVOKE ALL ON TABLE ${tbl} FROM anon;`);
        if (permByTable.has(tbl)) {
          for (const pName of permByTable.get(tbl)) {
            lines.push(`DROP POLICY IF EXISTS "${pName.replace(/"/g, '""')}" ON ${tbl};`);
          }
        }
        lines.push(`DROP POLICY IF EXISTS "${short}_owner_all" ON ${tbl};`);
        lines.push(`CREATE POLICY "${short}_owner_all" ON ${tbl} FOR ALL TO authenticated`);
        lines.push(`  USING ((SELECT auth.uid()) = ${col})`);
        lines.push(`  WITH CHECK ((SELECT auth.uid()) = ${col});`);
        lines.push('');
      }
      lines.push('COMMIT;');
      fixSql = lines.join('\n');
    }

    return { score, counts, findings, fixSql, mode };
  }

  global.VibePreflightBrowser = { scanBrowserSnippet };
})(window);

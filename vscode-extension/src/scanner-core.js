'use strict';

/**
 * Self-contained CJS diagnostic scanner core for the VibePreflight VS Code extension.
 * Full SQL statement-splitting & rule parity with the VibePreflight CLI.
 */

const SECRET_RULES = [
  { id: 'VP-SECRET-STRIPE', severity: 'CRITICAL', title: 'Hardcoded Stripe Live Secret Key', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g },
  { id: 'VP-SECRET-OPENAI', severity: 'CRITICAL', title: 'Hardcoded OpenAI API Key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g },
  { id: 'VP-SECRET-AWS', severity: 'CRITICAL', title: 'Hardcoded AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: 'VP-SECRET-GITHUB', severity: 'CRITICAL', title: 'Hardcoded GitHub Token', regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { id: 'VP-SECRET-SLACK', severity: 'CRITICAL', title: 'Hardcoded Slack Bot/User Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g },
  { id: 'VP-SECRET-PRIVATE-KEY', severity: 'CRITICAL', title: 'Embedded Private Key', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  {
    id: 'VP-SECRET-SUPABASE-SERVICE',
    severity: 'CRITICAL',
    title: 'Hardcoded Supabase Service Role Key',
    regex: /SUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*['"]?eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}['"]?/g,
  },
];

const PLACEHOLDER_RE = /(?:^$|\b(?:your[-_][a-z0-9_-]*|example[-_][a-z0-9_-]*|changeme|placeholder|dummy|fake|test[-_]?key|replace[-_]?me)\b|xxx+|\*\*\*+)/i;

function lineIndexAt(text, offset) {
  let line = 0;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function normalizeTable(raw) {
  const cleaned = raw.replace(/"/g, '').trim().toLowerCase();
  return cleaned.includes('.') ? cleaned : `public.${cleaned}`;
}

function stripSqlComments(sql) {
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

function scanSqlDocuments(sqlDocs) {
  const findings = [];
  const created = new Map(); // table -> { file, line }
  const rlsEnabled = new Set();
  const policyTables = new Set();
  const activePermissive = new Map();
  const activeAnonGrants = new Map();

  for (const doc of sqlDocs) {
    const cleaned = stripSqlComments(doc.content);
    const statements = splitSqlStatements(cleaned);

    for (const stmt of statements) {
      const line = lineIndexAt(doc.content, stmt.offset);

      const createMatch = stmt.text.match(/^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/i);
      if (createMatch) {
        const table = normalizeTable(createMatch[1]);
        if (table.startsWith('public.') && !created.has(table)) {
          created.set(table, { file: doc.file, line });
        }
        continue;
      }

      const rlsMatch = stmt.text.match(
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY\b/i
      );
      if (rlsMatch) {
        const table = normalizeTable(rlsMatch[1]);
        if (rlsMatch[2].toUpperCase() === 'ENABLE') rlsEnabled.add(table);
        else rlsEnabled.delete(table);
        continue;
      }

      const dropPol = stmt.text.match(
        /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)/i
      );
      if (dropPol) {
        const polName = (dropPol[1] || dropPol[2] || '').toLowerCase();
        const table = normalizeTable(dropPol[3]);
        activePermissive.delete(`${table}::${polName}`);
        continue;
      }

      if (/^CREATE\s+POLICY\b/i.test(stmt.text)) {
        const polMatch = stmt.text.match(
          /^CREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)/i
        );
        const policyName = polMatch ? (polMatch[1] || polMatch[2] || '') : '';
        const table = polMatch ? normalizeTable(polMatch[3]) : 'unknown';
        policyTables.add(table);
        const usingTrue = /\bUSING\s*\(\s*\(?\s*(?:true|1\s*=\s*1)\s*\)?\s*\)/i.test(stmt.text);
        const checkTrue = /\bWITH\s+CHECK\s*\(\s*\(?\s*(?:true|1\s*=\s*1)\s*\)?\s*\)/i.test(stmt.text);
        if (usingTrue || checkTrue) {
          activePermissive.set(`${table}::${policyName.toLowerCase()}`, {
            ruleId: 'VP-SUPA-002',
            severity: 'CRITICAL',
            file: doc.file,
            table,
            policyName,
            line,
            message: `Overly permissive RLS policy (${policyName || 'unnamed'}) using USING (true) / WITH CHECK (true) on ${table}.`,
          });
        }
        continue;
      }

      const revokeMatch = stmt.text.match(/^REVOKE\b[\s\S]*?\bON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)[\s\S]*?\bFROM\s+[^;]*\banon\b/i);
      if (revokeMatch) {
        activeAnonGrants.delete(normalizeTable(revokeMatch[1]));
        continue;
      }

      if (/^GRANT\b/i.test(stmt.text)) {
        if (/\bTO\s+[^;]*\banon\b/i.test(stmt.text) && /\b(ALL|INSERT|UPDATE|DELETE|TRUNCATE)\b/i.test(stmt.text)) {
          const tbl = stmt.text.match(/\bON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)/i);
          const table = tbl ? normalizeTable(tbl[1]) : 'unknown';
          activeAnonGrants.set(table, {
            ruleId: 'VP-SUPA-003',
            severity: 'CRITICAL',
            file: doc.file,
            table,
            line,
            message: `Dangerous GRANT to anon role on ${table}. Revoke anon privileges.`,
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
            file: doc.file,
            line,
            message: `SECURITY DEFINER function ${fnName} is missing SET search_path = public, pg_temp.`,
          });
        }
      }
    }
  }

  for (const f of activePermissive.values()) findings.push(f);
  for (const f of activeAnonGrants.values()) findings.push(f);

  for (const [table, loc] of created.entries()) {
    if (!rlsEnabled.has(table)) {
      findings.push({
        ruleId: 'VP-SUPA-001',
        severity: 'CRITICAL',
        file: loc.file,
        table,
        line: loc.line,
        message: `Table ${table} is missing ENABLE ROW LEVEL SECURITY.`,
      });
    } else if (!policyTables.has(table)) {
      findings.push({
        ruleId: 'VP-SUPA-005',
        severity: 'MEDIUM',
        file: loc.file,
        table,
        line: loc.line,
        message: `Table ${table} enables RLS without explicit policies.`,
      });
    }
  }

  return findings;
}

function scanDocumentText(fileName, content, options = {}) {
  const findings = [];
  const baseName = fileName.split(/[\\/]/).pop() || fileName;
  const lower = baseName.toLowerCase();
  const lowerPath = fileName.toLowerCase();

  // Committed .env with real secrets (exclude .env.example / .sample / .template / .dist)
  if (/^\.env(\.[a-z0-9_-]+)?$/i.test(baseName) && !/\.(example|sample|template|dist)$/i.test(baseName)) {
    const lines = content.split(/\r?\n/);
    let sensitive = 0;
    for (const raw of lines) {
      const ln = raw.trim();
      if (!ln || ln.startsWith('#') || !ln.includes('=')) continue;
      const eq = ln.indexOf('=');
      const key = ln.slice(0, eq).trim();
      const val = ln.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
      if (/(SECRET|KEY|TOKEN|PASSWORD|DATABASE_URL|POSTGRES_URL|SERVICE_ROLE)/i.test(key) && val.length >= 8 && !PLACEHOLDER_RE.test(val)) {
        sensitive += 1;
      }
    }
    if (sensitive > 0) {
      findings.push({
        ruleId: 'VP-ENV-001',
        severity: 'HIGH',
        file: fileName,
        line: 0,
        message: `${baseName} contains ${sensitive} non-placeholder sensitive env var(s). Ensure it is in .gitignore.`,
      });
    }
  }

  // Client-exposed secret env vars
  const envLeakRe = /\b((?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|DATABASE_URL|POSTGRES|STRIPE_SECRET|OPENAI_API_KEY|API_SECRET)[A-Z0-9_]*)\b/g;
  let m;
  while ((m = envLeakRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'VP-ENV-002',
      severity: 'CRITICAL',
      file: fileName,
      line: lineIndexAt(content, m.index),
      message: `Client-bundled env var ${m[1]} exposes a server secret to the browser.`,
    });
  }

  // Hardcoded secrets
  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    while ((m = rule.regex.exec(content)) !== null) {
      if (/example|placeholder|dummy|1234567890abcdef/i.test(m[0])) continue;
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        file: fileName,
        line: lineIndexAt(content, m.index),
        message: `${rule.title} detected. Move to server-only environment variable and rotate key.`,
      });
    }
  }

  // Wildcard CORS + credentials
  if (/\.(js|mjs|cjs|ts|tsx|jsx|py)$/i.test(lower)) {
    const hasWild = /origin\s*:\s*(?:['"]\*['"]|true)/i.test(content) || /allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/i.test(content);
    const hasCreds = /credentials\s*:\s*true/i.test(content) || /allow_credentials\s*=\s*True/i.test(content);
    if (hasWild && hasCreds) {
      const idx = content.search(/origin\s*:|allow_origins/i);
      findings.push({
        ruleId: 'VP-CORS-001',
        severity: 'HIGH',
        file: fileName,
        line: idx >= 0 ? lineIndexAt(content, idx) : 0,
        message: 'Wildcard CORS combined with credentials: true risks cross-origin session hijacking.',
      });
    }
  }

  // Sourcemaps
  if (/next\.config\.(js|mjs|cjs|ts)$/i.test(lower)) {
    const sm = content.match(/productionBrowserSourceMaps\s*:\s*true/);
    if (sm) {
      findings.push({
        ruleId: 'VP-SOURCEMAP-001',
        severity: 'MEDIUM',
        file: fileName,
        line: lineIndexAt(content, sm.index),
        message: 'productionBrowserSourceMaps: true exposes client source code publicly.',
      });
    }
  }
  if (/vite\.config\.(js|mjs|cjs|ts)$/i.test(lower)) {
    const sm = content.match(/sourcemap\s*:\s*true/);
    if (sm) {
      findings.push({
        ruleId: 'VP-SOURCEMAP-001',
        severity: 'MEDIUM',
        file: fileName,
        line: lineIndexAt(content, sm.index),
        message: 'sourcemap: true exposes TypeScript/JavaScript source maps publicly.',
      });
    }
  }
  if (/\.js\.map$/i.test(lower) && /(^|[\\/])public[\\/]/i.test(lowerPath)) {
    findings.push({
      ruleId: 'VP-SOURCEMAP-002',
      severity: 'MEDIUM',
      file: fileName,
      line: 0,
      message: `Public sourcemap ${baseName} inside public/ exposes original client source.`,
    });
  }

  // SQL RLS rules (can be deferred to cross-file scanSqlDocuments during workspace scans)
  if (lower.endsWith('.sql') && !options.skipSql) {
    findings.push(...scanSqlDocuments([{ file: fileName, content }]));
  }

  return findings;
}

function buildRlsFixPatch(findings) {
  const tables = [...new Set(findings.filter((f) => f.table && f.table !== 'unknown').map((f) => f.table))].sort();
  if (tables.length === 0) {
    return '-- VibePreflight: No missing Supabase RLS table rules found in the current scan.\n';
  }
  const permissiveByTable = new Map();
  for (const f of findings) {
    if (f.ruleId === 'VP-SUPA-002' && f.table && f.policyName) {
      if (!permissiveByTable.has(f.table)) permissiveByTable.set(f.table, new Set());
      permissiveByTable.get(f.table).add(f.policyName);
    }
  }
  const lines = [
    '-- Auto-generated by VibePreflight VS Code Extension',
    'BEGIN;',
    '',
  ];
  for (const table of tables) {
    const short = table.split('.').pop();
    const col = short === 'profiles' || short === 'users' ? 'id' : 'user_id';
    lines.push(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;`);
    lines.push(`REVOKE ALL ON TABLE ${table} FROM anon;`);
    if (permissiveByTable.has(table)) {
      for (const pName of permissiveByTable.get(table)) {
        lines.push(`DROP POLICY IF EXISTS "${pName.replace(/"/g, '""')}" ON ${table};`);
      }
    }
    lines.push(`DROP POLICY IF EXISTS "${short}_owner_all" ON ${table};`);
    lines.push(`CREATE POLICY "${short}_owner_all" ON ${table} FOR ALL TO authenticated USING ((SELECT auth.uid()) = ${col}) WITH CHECK ((SELECT auth.uid()) = ${col});`);
    lines.push('');
  }
  lines.push('COMMIT;');
  return `${lines.join('\n')}\n`;
}

module.exports = { scanDocumentText, scanSqlDocuments, buildRlsFixPatch };

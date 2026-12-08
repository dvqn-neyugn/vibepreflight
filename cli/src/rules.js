/**
 * VibePreflight shared rule definitions & deterministic line/SQL/config scanners.
 */

export const SEVERITY_WEIGHTS = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 7,
  LOW: 3,
};

export const SECRET_PATTERNS = [
  {
    id: 'VP-SECRET-STRIPE',
    name: 'Hardcoded Stripe Live Secret Key',
    severity: 'CRITICAL',
    regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g,
    remediation: 'Remove the hardcoded Stripe live key immediately, rotate it in Stripe Dashboard, and load via server-only environment variable.',
  },
  {
    id: 'VP-SECRET-OPENAI',
    name: 'Hardcoded OpenAI API Key',
    severity: 'CRITICAL',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g,
    remediation: 'Revoke the exposed OpenAI key and move it to server-side secrets management.',
  },
  {
    id: 'VP-SECRET-AWS',
    name: 'Hardcoded AWS Access Key ID',
    severity: 'CRITICAL',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    remediation: 'Deactivate and rotate the AWS IAM key; prefer short-lived IAM roles.',
  },
  {
    id: 'VP-SECRET-GITHUB',
    name: 'Hardcoded GitHub Personal Access Token',
    severity: 'CRITICAL',
    regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
    remediation: 'Revoke the GitHub token and store credentials in encrypted CI secrets.',
  },
  {
    id: 'VP-SECRET-SLACK',
    name: 'Hardcoded Slack Bot/User Token',
    severity: 'CRITICAL',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    remediation: 'Revoke the Slack token and move to server-only environment configuration.',
  },
  {
    id: 'VP-SECRET-PRIVATE-KEY',
    name: 'Embedded Private Key Material',
    severity: 'CRITICAL',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    remediation: 'Remove private keys from source control and mount via secure secret store.',
  },
  {
    id: 'VP-SECRET-SUPABASE-SERVICE',
    name: 'Hardcoded Supabase Service Role Assignment',
    severity: 'CRITICAL',
    regex: /SUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*['"]?eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}['"]?/g,
    remediation: 'Never commit SUPABASE_SERVICE_ROLE_KEY; rotate the key in Supabase Project Settings -> API.',
  },
];

const PLACEHOLDER_RE = /(?:^$|\b(?:your[-_][a-z0-9_-]*|example[-_][a-z0-9_-]*|changeme|placeholder|dummy|fake|test[-_]?key|replace[-_]?me)\b|xxx+|\*\*\*+)/i;

export function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function stripSqlComments(sql) {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/--[^\r\n]*/g, (m) => ' '.repeat(m.length));
}

export function splitSqlStatements(sql) {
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
        statements.push({ text: trimmed, offset: stmtStart });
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
    statements.push({ text: tail, offset: stmtStart });
  }
  return statements;
}

export function normalizeTableName(raw) {
  const cleaned = raw.replace(/"/g, '').trim().toLowerCase();
  return cleaned.includes('.') ? cleaned : `public.${cleaned}`;
}

export function scanFileContent(filePath, content) {
  const findings = [];
  const baseName = filePath.split(/[\\/]/).pop() || filePath;
  const lowerPath = filePath.toLowerCase();

  // 1. Committed .env check (exclude .env.example / .env.sample / .env.template)
  if (/^\.env(\.[a-z0-9_-]+)?$/i.test(baseName) && !/\.(example|sample|template|dist)$/i.test(baseName)) {
    const lines = content.split(/\r?\n/);
    let sensitiveVars = 0;
    for (let idx = 0; idx < lines.length; idx += 1) {
      const ln = lines[idx].trim();
      if (!ln || ln.startsWith('#') || !ln.includes('=')) continue;
      const eq = ln.indexOf('=');
      const key = ln.slice(0, eq).trim();
      const val = ln.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
      if (/(SECRET|KEY|TOKEN|PASSWORD|DATABASE_URL|POSTGRES_URL|SERVICE_ROLE)/i.test(key) && val.length >= 8 && !PLACEHOLDER_RE.test(val)) {
        sensitiveVars += 1;
      }
    }
    if (sensitiveVars > 0) {
      findings.push({
        ruleId: 'VP-ENV-001',
        severity: 'HIGH',
        file: filePath,
        line: 1,
        title: 'Sensitive .env file present in repository',
        message: `${baseName} contains ${sensitiveVars} non-placeholder sensitive environment variable(s). Ensure it is listed in .gitignore and never committed.`,
        remediation: 'Add `.env*` (except `.env.example`) to `.gitignore` and rotate any leaked values.',
      });
    }
  }

  // 2. Client-exposed NEXT_PUBLIC_ / VITE_ secret variable leaks
  const clientSecretRe = /\b((?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|DATABASE_URL|POSTGRES|STRIPE_SECRET|OPENAI_API_KEY|API_SECRET)[A-Z0-9_]*)\b/g;
  let cm;
  while ((cm = clientSecretRe.exec(content)) !== null) {
    findings.push({
      ruleId: 'VP-ENV-002',
      severity: 'CRITICAL',
      file: filePath,
      line: lineNumberAt(content, cm.index),
      title: 'Server secret exposed via client-bundled env prefix',
      message: `Environment variable \`${cm[1]}\` uses a browser-exposed prefix (NEXT_PUBLIC_/VITE_) for a sensitive secret name.`,
      remediation: 'Remove NEXT_PUBLIC_/VITE_ prefix so this credential is only accessible in server-side routes/functions.',
    });
  }

  // 3. Hardcoded secrets (skip obvious test/example placeholders)
  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    let m;
    while ((m = pat.regex.exec(content)) !== null) {
      const matchStr = m[0];
      if (/example|placeholder|dummy|1234567890abcdef/i.test(matchStr)) continue;
      findings.push({
        ruleId: pat.id,
        severity: pat.severity,
        file: filePath,
        line: lineNumberAt(content, m.index),
        title: pat.name,
        message: `Detected potential ${pat.name.toLowerCase()} in ${baseName}.`,
        remediation: pat.remediation,
      });
    }
  }

  // 4. Insecure CORS (wildcard origin + credentials: true)
  const isCodeFile = /\.(js|mjs|cjs|ts|tsx|jsx|py)$/i.test(lowerPath);
  if (isCodeFile) {
    const hasWildcardOrigin =
      /origin\s*:\s*(?:['"]\*['"]|true)/i.test(content) ||
      /Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]/i.test(content) ||
      /allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/i.test(content);
    const hasCredentials =
      /credentials\s*:\s*true/i.test(content) ||
      /allow_credentials\s*=\s*True/i.test(content) ||
      /Access-Control-Allow-Credentials['"]?\s*[:,]\s*['"]true['"]/i.test(content);
    if (hasWildcardOrigin && hasCredentials) {
      const idx = content.search(/origin\s*:|allow_origins|Access-Control-Allow-Origin/i);
      findings.push({
        ruleId: 'VP-CORS-001',
        severity: 'HIGH',
        file: filePath,
        line: idx >= 0 ? lineNumberAt(content, idx) : 1,
        title: 'Wildcard CORS combined with credentials enabled',
        message: 'CORS configuration allows wildcard/reflected origin together with credentials, risking cross-origin session leakage.',
        remediation: 'Replace wildcard origin with an explicit allowlist of trusted frontend origins.',
      });
    }
  }

  // 5. Exposed production sourcemaps
  if (/next\.config\.(js|mjs|cjs|ts)$/i.test(baseName)) {
    const smMatch = content.match(/productionBrowserSourceMaps\s*:\s*true/);
    if (smMatch) {
      findings.push({
        ruleId: 'VP-SOURCEMAP-001',
        severity: 'MEDIUM',
        file: filePath,
        line: lineNumberAt(content, smMatch.index),
        title: 'Production browser sourcemaps enabled in Next.js',
        message: '`productionBrowserSourceMaps: true` publishes full client source code maps publicly.',
        remediation: 'Set `productionBrowserSourceMaps: false` or upload sourcemaps privately to error tracking.',
      });
    }
  }
  if (/vite\.config\.(js|mjs|cjs|ts)$/i.test(baseName)) {
    const smMatch = content.match(/sourcemap\s*:\s*true/);
    if (smMatch) {
      findings.push({
        ruleId: 'VP-SOURCEMAP-001',
        severity: 'MEDIUM',
        file: filePath,
        line: lineNumberAt(content, smMatch.index),
        title: 'Public sourcemaps enabled in Vite build',
        message: '`sourcemap: true` exposes full TypeScript/JavaScript source maps in production bundles.',
        remediation: 'Use `sourcemap: "hidden"` in production builds.',
      });
    }
  }
  if (/\.js\.map$/i.test(baseName) && /(^|[\\/])public[\\/]/i.test(lowerPath)) {
    findings.push({
      ruleId: 'VP-SOURCEMAP-002',
      severity: 'MEDIUM',
      file: filePath,
      line: 1,
      title: 'Public JavaScript sourcemap found in public/ directory',
      message: `Public sourcemap file ${baseName} can expose original client logic and internal comments.`,
      remediation: 'Remove `.js.map` files from `public/` before deployment.',
    });
  }

  return findings;
}

/**
 * Scan one or more SQL files collectively so migrations split across files
 * (e.g. 001_tables.sql + 002_rls.sql) don't produce false positives.
 */
export function scanSqlDocuments(sqlDocs) {
  const findings = [];
  const createdTables = new Map(); // table -> { file, line }
  const rlsEnabled = new Set();
  const policyTables = new Set();
  const activePermissivePolicies = new Map(); // `${table}::${policyNameLower}` -> finding
  const activeAnonGrants = new Map(); // table -> finding

  for (const doc of sqlDocs) {
    const cleaned = stripSqlComments(doc.content);
    const statements = splitSqlStatements(cleaned);

    for (const stmt of statements) {
      const line = lineNumberAt(doc.content, stmt.offset);

      const createMatch = stmt.text.match(/^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/i);
      if (createMatch) {
        const table = normalizeTableName(createMatch[1]);
        if (table.startsWith('public.') && !createdTables.has(table)) {
          createdTables.set(table, { file: doc.file, line });
        }
        continue;
      }

      const rlsMatch = stmt.text.match(
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY\b/i
      );
      if (rlsMatch) {
        const table = normalizeTableName(rlsMatch[1]);
        if (rlsMatch[2].toUpperCase() === 'ENABLE') {
          rlsEnabled.add(table);
        } else {
          rlsEnabled.delete(table);
        }
        continue;
      }

      const dropPolMatch = stmt.text.match(
        /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)/i
      );
      if (dropPolMatch) {
        const polName = (dropPolMatch[1] || dropPolMatch[2] || '').toLowerCase();
        const table = normalizeTableName(dropPolMatch[3]);
        activePermissivePolicies.delete(`${table}::${polName}`);
        continue;
      }

      if (/^CREATE\s+POLICY\b/i.test(stmt.text)) {
        const polMatch = stmt.text.match(
          /^CREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)/i
        );
        const policyName = polMatch ? (polMatch[1] || polMatch[2] || '') : '';
        const table = polMatch ? normalizeTableName(polMatch[3]) : 'unknown';
        policyTables.add(table);
        const usingTrue = /\bUSING\s*\(\s*\(?\s*(?:true|1\s*=\s*1)\s*\)?\s*\)/i.test(stmt.text);
        const checkTrue = /\bWITH\s+CHECK\s*\(\s*\(?\s*(?:true|1\s*=\s*1)\s*\)?\s*\)/i.test(stmt.text);
        if (usingTrue || checkTrue) {
          const finding = {
            ruleId: 'VP-SUPA-002',
            severity: 'CRITICAL',
            file: doc.file,
            line,
            table,
            policyName,
            title: 'Overly permissive Supabase RLS policy (USING true)',
            message: `Policy \`${policyName || 'unnamed'}\` on \`${table}\` uses unconditional \`USING (true)\` or \`WITH CHECK (true)\`, effectively bypassing Row Level Security.`,
            remediation: `Drop \`${policyName || 'the permissive policy'}\` and restrict access on \`${table}\` to authenticated owners via \`(SELECT auth.uid()) = user_id\`.`,
          };
          activePermissivePolicies.set(`${table}::${policyName.toLowerCase()}`, finding);
        }
        continue;
      }

      const revokeMatch = stmt.text.match(/^REVOKE\b[\s\S]*?\bON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)[\s\S]*?\bFROM\s+[^;]*\banon\b/i);
      if (revokeMatch) {
        activeAnonGrants.delete(normalizeTableName(revokeMatch[1]));
        continue;
      }

      if (/^GRANT\b/i.test(stmt.text)) {
        if (/\bTO\s+[^;]*\banon\b/i.test(stmt.text) && /\b(ALL|INSERT|UPDATE|DELETE|TRUNCATE)\b/i.test(stmt.text)) {
          const tblMatch = stmt.text.match(/\bON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)/i);
          const table = tblMatch ? normalizeTableName(tblMatch[1]) : 'unknown';
          activeAnonGrants.set(table, {
            ruleId: 'VP-SUPA-003',
            severity: 'CRITICAL',
            file: doc.file,
            line,
            table,
            title: 'Dangerous write/ALL GRANT issued to anon role',
            message: `Statement grants write or ALL privileges on \`${table}\` to the public \`anon\` role.`,
            remediation: `Execute \`REVOKE ALL ON TABLE ${table} FROM anon;\`.`,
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
            title: 'SECURITY DEFINER function missing SET search_path',
            message: `Function \`${fnName}\` runs as SECURITY DEFINER without pinning \`SET search_path = public, pg_temp\`.`,
            remediation: 'Add `SET search_path = public, pg_temp` to the function definition.',
          });
        }
      }
    }
  }

  for (const f of activePermissivePolicies.values()) {
    findings.push(f);
  }
  for (const f of activeAnonGrants.values()) {
    findings.push(f);
  }

  for (const [table, loc] of createdTables.entries()) {
    if (!rlsEnabled.has(table)) {
      findings.push({
        ruleId: 'VP-SUPA-001',
        severity: 'CRITICAL',
        file: loc.file,
        line: loc.line,
        table,
        title: 'Supabase table missing ENABLE ROW LEVEL SECURITY',
        message: `Table \`${table}\` is exposed in schema \`public\` without \`ENABLE ROW LEVEL SECURITY\`.`,
        remediation: `Run \`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;\` and attach owner-scoped policies.`,
      });
    } else if (!policyTables.has(table)) {
      findings.push({
        ruleId: 'VP-SUPA-005',
        severity: 'MEDIUM',
        file: loc.file,
        line: loc.line,
        table,
        title: 'Supabase table enables RLS without explicit policies',
        message: `Table \`${table}\` enables RLS but has zero policies defined (all client access denied by default until policies are added).`,
        remediation: `Add explicit SELECT/INSERT/UPDATE/DELETE policies scoped to \`(SELECT auth.uid())\`.`,
      });
    }
  }

  return findings;
}

export function calculateScore(findings) {
  const penalty = findings.reduce((acc, f) => acc + (SEVERITY_WEIGHTS[f.severity] || 5), 0);
  return Math.max(0, 100 - penalty);
}

export function summarizeFindings(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }
  return {
    total: findings.length,
    score: calculateScore(findings),
    counts,
  };
}

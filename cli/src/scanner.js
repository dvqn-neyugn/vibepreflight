import fs from 'node:fs';
import path from 'node:path';
import { scanFileContent, scanSqlDocuments, summarizeFindings } from './rules.js';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  '.nuxt',
  'dist',
  'build',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  'coverage',
  '.turbo',
]);

const TEXT_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.sql',
  '.py',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.env',
  '.map',
  '.txt',
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB

function shouldScanFile(fileName) {
  if (/^\.env(\.[a-z0-9_-]+)?$/i.test(fileName)) return true;
  if (/\.js\.map$/i.test(fileName)) return true;
  const ext = path.extname(fileName).toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

export function collectFiles(rootDir) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Target path does not exist: ${absRoot}`);
  }
  const stat = fs.statSync(absRoot);
  if (stat.isFile()) {
    return [absRoot];
  }

  const results = [];
  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(fullPath);
      } else if (entry.isFile() && shouldScanFile(entry.name)) {
        try {
          const st = fs.statSync(fullPath);
          if (st.size <= MAX_FILE_BYTES) {
            results.push(fullPath);
          }
        } catch {
          // Skip unreadable files
        }
      }
    }
  }
  walk(absRoot);
  results.sort();
  return results;
}

export function scanDirectory(targetPath) {
  const absRoot = path.resolve(targetPath);
  const files = collectFiles(absRoot);
  const findings = [];
  const sqlDocs = [];

  for (const absFile of files) {
    const relFile = absFile === absRoot ? path.basename(absFile) : path.relative(absRoot, absFile).replace(/\\/g, '/');
    let content;
    try {
      const rawBuf = fs.readFileSync(absFile);
      const sample = rawBuf.subarray(0, Math.min(rawBuf.length, 4096));
      if (sample.includes(0)) {
        // Skip binary files masquerading with text extensions
        continue;
      }
      content = rawBuf.toString('utf8');
    } catch {
      continue;
    }

    findings.push(...scanFileContent(relFile, content));
    if (absFile.toLowerCase().endsWith('.sql')) {
      sqlDocs.push({ file: relFile, content });
    }
  }

  if (sqlDocs.length > 0) {
    findings.push(...scanSqlDocuments(sqlDocs));
  }

  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9) || a.file.localeCompare(b.file) || a.line - b.line);

  return {
    target: absRoot,
    scannedAtUtc: new Date().toISOString(),
    filesScanned: files.length,
    summary: summarizeFindings(findings),
    findings,
  };
}

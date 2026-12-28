'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const { scanDocumentText, scanSqlDocuments, buildRlsFixPatch } = require('./scanner-core');

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB

function toVscodeSeverity(sev) {
  if (sev === 'CRITICAL' || sev === 'HIGH') return vscode.DiagnosticSeverity.Error;
  if (sev === 'MEDIUM') return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function buildDiagnosticsForDocument(doc) {
  const findings = scanDocumentText(doc.fileName || doc.uri.fsPath, doc.getText());
  return {
    findings,
    diagnostics: findings.map((f) => {
      const lineIdx = Math.max(0, Math.min(f.line, Math.max(0, doc.lineCount - 1)));
      const range = new vscode.Range(lineIdx, 0, lineIdx, 200);
      const diag = new vscode.Diagnostic(range, `[${f.ruleId}] ${f.message}`, toVscodeSeverity(f.severity));
      diag.source = 'VibePreflight';
      diag.code = f.ruleId;
      return diag;
    }),
  };
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection('vibepreflight');
  context.subscriptions.push(collection);

  const scanDocument = (doc) => {
    if (!doc || !doc.uri || doc.uri.scheme !== 'file') return [];
    const cfg = vscode.workspace.getConfiguration('vibepreflight');
    if (cfg && cfg.get('scanOnSave') === false) return [];
    const { findings, diagnostics } = buildDiagnosticsForDocument(doc);
    collection.set(doc.uri, diagnostics);
    return findings;
  };

  if (vscode.window.activeTextEditor) {
    scanDocument(vscode.window.activeTextEditor.document);
  }

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(scanDocument),
    vscode.workspace.onDidSaveTextDocument(scanDocument),
    vscode.workspace.onDidCloseTextDocument((doc) => collection.delete(doc.uri))
  );

  const scanWorkspaceCmd = vscode.commands.registerCommand('vibepreflight.scanWorkspace', async () => {
    const folders = vscode.workspace.workspaceFolders || [];
    if (folders.length === 0) {
      vscode.window.showWarningMessage('VibePreflight: Open a folder or workspace first.');
      return { filesChecked: 0, totalFindings: 0 };
    }

    collection.clear();
    let filesChecked = 0;
    const ignored = new Set(['node_modules', '.git', '.next', '.nuxt', 'dist', 'build', '.venv', 'venv', '__pycache__']);
    const findingsByFile = new Map();
    const sqlDocs = [];

    function addFindings(filePath, items) {
      if (!items.length) return;
      if (!findingsByFile.has(filePath)) findingsByFile.set(filePath, []);
      findingsByFile.get(filePath).push(...items);
    }

    function walk(dir) {
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!ignored.has(entry.name)) walk(full);
        } else if (
          entry.isFile() &&
          (/\.(sql|js|mjs|cjs|ts|tsx|jsx|py|env)$/i.test(entry.name) ||
            /^\.env(\.[a-z0-9_-]+)?$/i.test(entry.name) ||
            /\.js\.map$/i.test(entry.name))
        ) {
          let text;
          try {
            const st = fs.statSync(full);
            if (st.size > MAX_FILE_BYTES) continue;
            const buf = fs.readFileSync(full);
            if (buf.subarray(0, Math.min(buf.length, 4096)).includes(0)) continue;
            text = buf.toString('utf8');
          } catch {
            continue;
          }
          filesChecked += 1;
          const isSql = entry.name.toLowerCase().endsWith('.sql');
          const nonSqlFindings = scanDocumentText(full, text, { skipSql: isSql });
          addFindings(full, nonSqlFindings);
          if (isSql) {
            sqlDocs.push({ file: full, content: text });
          }
        }
      }
    }

    for (const folder of folders) {
      walk(folder.uri.fsPath);
    }

    if (sqlDocs.length > 0) {
      const sqlFindings = scanSqlDocuments(sqlDocs);
      for (const f of sqlFindings) {
        addFindings(f.file, [f]);
      }
    }

    let totalFindings = 0;
    for (const [filePath, items] of findingsByFile.entries()) {
      totalFindings += items.length;
      const uri = vscode.Uri.file(filePath);
      const diags = items.map((f) => {
        const range = new vscode.Range(f.line, 0, f.line, 200);
        const d = new vscode.Diagnostic(range, `[${f.ruleId}] ${f.message}`, toVscodeSeverity(f.severity));
        d.source = 'VibePreflight';
        d.code = f.ruleId;
        return d;
      });
      collection.set(uri, diags);
    }

    const cfg = vscode.workspace.getConfiguration('vibepreflight');
    const hasLicense = Boolean(cfg && String(cfg.get('polarLicenseKey') || '').trim());
    const summaryMsg = `VibePreflight scanned ${filesChecked} file(s) and found ${totalFindings} security issue(s).`;
    if (totalFindings > 0 && !hasLicense) {
      const choice = vscode.window.showInformationMessage(summaryMsg, 'Export SARIF / HTML (Pro)');
      if (choice && typeof choice.then === 'function') {
        choice.then((picked) => {
          if (picked === 'Export SARIF / HTML (Pro)' && vscode.env && typeof vscode.env.openExternal === 'function' && vscode.Uri && typeof vscode.Uri.parse === 'function') {
            vscode.env.openExternal(vscode.Uri.parse('https://vibepreflight-c5i.pages.dev/#pricing'));
          }
        });
      }
    } else {
      vscode.window.showInformationMessage(summaryMsg);
    }
    return { filesChecked, totalFindings };
  });

  const fixCmd = vscode.commands.registerCommand('vibepreflight.generateRlsFix', async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      vscode.window.showWarningMessage('VibePreflight: Open a .sql migration file first.');
      return null;
    }
    const findings = scanDocumentText(editor.document.fileName, editor.document.getText());
    const sqlPatch = buildRlsFixPatch(findings);
    const doc = await vscode.workspace.openTextDocument({ language: 'sql', content: sqlPatch });
    await vscode.window.showTextDocument(doc);
    return sqlPatch;
  });

  context.subscriptions.push(scanWorkspaceCmd, fixCmd);
}

function deactivate() {}

module.exports = { activate, deactivate, buildDiagnosticsForDocument };

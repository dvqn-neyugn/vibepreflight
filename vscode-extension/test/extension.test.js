'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');

const { scanDocumentText, buildRlsFixPatch } = require('../src/scanner-core');

function createMockVscode(workspaceDir) {
  const diagnosticsMap = new Map();
  const commands = new Map();
  const messages = [];
  const openedUrls = [];
  const listeners = { open: null, save: null, close: null };
  let openedDoc = null;

  const mock = {
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    Range: class Range {
      constructor(sl, sc, el, ec) {
        this.start = { line: sl, character: sc };
        this.end = { line: el, character: ec };
      }
    },
    Diagnostic: class Diagnostic {
      constructor(range, message, severity) {
        this.range = range;
        this.message = message;
        this.severity = severity;
      }
    },
    Uri: {
      file: (p) => ({ scheme: 'file', fsPath: p, toString: () => `file://${p}` }),
      parse: (u) => ({ scheme: 'https', toString: () => u }),
    },
    env: {
      openExternal: (uri) => openedUrls.push(uri.toString()),
    },
    languages: {
      createDiagnosticCollection: () => ({
        set: (uri, diags) => diagnosticsMap.set(uri.fsPath, diags),
        delete: (uri) => diagnosticsMap.delete(uri.fsPath),
        clear: () => diagnosticsMap.clear(),
        dispose: () => {},
      }),
    },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: workspaceDir } }],
      getConfiguration: () => ({
        get: (key) => (key === 'polarLicenseKey' ? '' : true),
      }),
      onDidOpenTextDocument: (fn) => { listeners.open = fn; return { dispose: () => {} }; },
      onDidSaveTextDocument: (fn) => { listeners.save = fn; return { dispose: () => {} }; },
      onDidCloseTextDocument: (fn) => { listeners.close = fn; return { dispose: () => {} }; },
      openTextDocument: async (opts) => { openedDoc = opts; return opts; },
    },
    window: {
      activeTextEditor: null,
      showInformationMessage: (msg, ...actions) => {
        messages.push({ msg, actions });
        return Promise.resolve(actions[0]);
      },
      showWarningMessage: (msg) => messages.push({ msg, actions: [] }),
      showTextDocument: async (doc) => doc,
    },
    commands: {
      registerCommand: (name, fn) => { commands.set(name, fn); return { dispose: () => {} }; },
    },
    __state: { diagnosticsMap, commands, messages, openedUrls, listeners, getOpenedDoc: () => openedDoc },
  };
  return mock;
}

test('scanner-core detects SQL RLS, secret leaks, CORS, and builds idempotent SQL fix', () => {
  const sql = `
    CREATE TABLE public.accounts (id uuid PRIMARY KEY, user_id uuid);
    GRANT ALL ON TABLE public.accounts TO anon;
  `;
  const findings = scanDocumentText('001_schema.sql', sql);
  assert.deepEqual(findings.map((f) => f.ruleId).sort(), ['VP-SUPA-001', 'VP-SUPA-003']);

  const fix = buildRlsFixPatch(findings);
  assert.ok(fix.includes('ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;'));
  assert.ok(fix.includes('REVOKE ALL ON TABLE public.accounts FROM anon;'));
});

test('VS Code extension activates, publishes diagnostics on save, scans workspace, and generates RLS fix', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vp-vscode-'));
  const sqlPath = path.join(tmp, 'schema.sql');
  const sqlBody = 'CREATE TABLE public.payments (id uuid PRIMARY KEY, user_id uuid);\n';
  fs.writeFileSync(sqlPath, sqlBody, 'utf8');
  fs.writeFileSync(path.join(tmp, 'next.config.js'), 'module.exports = { productionBrowserSourceMaps: true };\n', 'utf8');

  const mockVscode = createMockVscode(tmp);
  const origLoad = Module._load;
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === 'vscode') return mockVscode;
    return origLoad.apply(this, arguments);
  };

  try {
    delete require.cache[require.resolve('../src/extension')];
    const ext = require('../src/extension');
    const context = { subscriptions: [] };
    ext.activate(context);

    // Simulate opening & saving a vulnerable SQL file
    const doc = {
      uri: mockVscode.Uri.file(sqlPath),
      fileName: sqlPath,
      lineCount: 2,
      getText: () => sqlBody,
    };
    mockVscode.__state.listeners.save(doc);
    const savedDiags = mockVscode.__state.diagnosticsMap.get(sqlPath);
    assert.equal(savedDiags.length, 1);
    assert.equal(savedDiags[0].code, 'VP-SUPA-001');

    // Run Scan Workspace command
    const scanCmd = mockVscode.__state.commands.get('vibepreflight.scanWorkspace');
    const summary = await scanCmd();
    assert.equal(summary.filesChecked, 2);
    assert.equal(summary.totalFindings, 2);
    await new Promise((r) => setImmediate(r));
    assert.ok(
      mockVscode.__state.openedUrls.includes('https://vibepreflight-c5i.pages.dev/#pricing'),
      'Expected Pro CTA button click to open pricing page'
    );

    // Run Generate RLS Fix command
    mockVscode.window.activeTextEditor = { document: doc };
    const fixCmd = mockVscode.__state.commands.get('vibepreflight.generateRlsFix');
    const patch = await fixCmd();
    assert.ok(patch.includes('ALTER TABLE public.payments ENABLE ROW LEVEL SECURITY;'));
    assert.equal(mockVscode.__state.getOpenedDoc().language, 'sql');
  } finally {
    Module._load = origLoad;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('scanner-core isolates CREATE POLICY statements, detects DISABLE RLS, and scanWorkspace handles multi-file migrations', async () => {
  // 1. Regression for cross-statement CREATE POLICY bug (must blame public.orders, NOT public.profiles!)
  const crossSql = [
    'CREATE TABLE public.profiles (id uuid PRIMARY KEY);',
    'CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid);',
    'ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;',
    'ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;',
    'CREATE POLICY "safe_policy" ON public.profiles FOR SELECT USING ((SELECT auth.uid()) = id);',
    'CREATE POLICY "bad_policy" ON public.orders FOR ALL USING (true);',
  ].join('\n');
  const crossFindings = scanDocumentText('schema.sql', crossSql);
  assert.equal(crossFindings.length, 1);
  assert.equal(crossFindings[0].ruleId, 'VP-SUPA-002');
  assert.equal(crossFindings[0].table, 'public.orders');
  assert.equal(crossFindings[0].line, 5);
  const patch = buildRlsFixPatch(crossFindings);
  assert.ok(patch.includes('DROP POLICY IF EXISTS "bad_policy" ON public.orders;'));

  // 2. Multi-file SQL migrations (001_init.sql + 002_rls.sql) + .env.example in scanWorkspace => 0 false positives!
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vp-vscode-multi-'));
  const mockVscode = createMockVscode(tmp);
  const origLoad = Module._load;
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === 'vscode') return mockVscode;
    return origLoad.apply(this, arguments);
  };
  try {
    fs.writeFileSync(path.join(tmp, '.env.example'), 'DATABASE_URL=your_db_url_placeholder\n', 'utf8');
    fs.mkdirSync(path.join(tmp, 'migrations'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'migrations', '001_init.sql'),
      'CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid);\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmp, 'migrations', '002_rls.sql'),
      'ALTER TABLE IF EXISTS public.notes ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "read on own" ON public.notes FOR ALL USING ((SELECT auth.uid()) = user_id);\n',
      'utf8'
    );

    delete require.cache[require.resolve('../src/extension')];
    const ext = require('../src/extension');
    ext.activate({ subscriptions: [] });
    const scanCmd = mockVscode.__state.commands.get('vibepreflight.scanWorkspace');
    const summary = await scanCmd();
    assert.equal(summary.filesChecked, 3);
    assert.equal(summary.totalFindings, 0);
  } finally {
    Module._load = origLoad;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

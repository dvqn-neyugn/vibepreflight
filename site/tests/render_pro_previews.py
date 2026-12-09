"""Generate 100% genuine VibePreflight Pro preview PNGs using the real CLI reporters & Playwright.

Produces:
- site/pro-html-preview.png  (real output of cli/src/reporters.js formatHtmlReport)
- site/pro-sarif-preview.png (real output of formatSarifReport + generateSupabaseRlsFixSql)
"""

from __future__ import annotations

import html
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

SITE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SITE_DIR.parent
CLI_INDEX = (REPO_ROOT / "cli" / "src" / "index.js").as_uri()


def generate_cli_artifacts() -> dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="vp-pro-preview-") as tmp_str:
        tmp = Path(tmp_str)
        (tmp / "supabase" / "migrations").mkdir(parents=True, exist_ok=True)
        (tmp / "supabase" / "migrations" / "001_schema.sql").write_text(
            """-- Acme SaaS MVP initial migration
CREATE TABLE public.profiles (
  id uuid PRIMARY KEY,
  email text NOT NULL,
  stripe_customer_id text
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY "allow_all_mvp" ON public.invoices FOR ALL USING (true);
GRANT ALL ON TABLE public.profiles TO anon;
""",
            encoding="utf-8",
        )
        (tmp / ".env").write_text(
            "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.demoSig998877\n",
            encoding="utf-8",
        )
        (tmp / "next.config.mjs").write_text(
            "export default { productionBrowserSourceMaps: true };\n",
            encoding="utf-8",
        )

        node_script = f"""
import {{ scanDirectory, formatHtmlReport, formatSarifReport, generateSupabaseRlsFixSql }} from {json.dumps(CLI_INDEX)};

const result = scanDirectory({json.dumps(str(tmp))});
result.target = './acme-saas-mvp';
result.scannedAtUtc = '2026-12-09T14:30:00.000Z';

const htmlReport = formatHtmlReport(result);
const sarifReport = formatSarifReport(result);
const fixSql = generateSupabaseRlsFixSql(result);

process.stdout.write(JSON.stringify({{ htmlReport, sarifReport, fixSql, count: result.findings.length }}));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", node_script],
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        )
        return json.loads(proc.stdout)


def build_sarif_and_fix_html(sarif_json: str, fix_sql: str) -> str:
    # Build a complete, syntactically valid, zero-clipping view of genuine SARIF 2.1.0 + complete BEGIN..COMMIT SQL patch
    sarif_obj = json.loads(sarif_json)
    run = sarif_obj["runs"][0]
    supa_rule = next(
        (r for r in run["tool"]["driver"]["rules"] if r.get("id") == "VP-SUPA-001"),
        run["tool"]["driver"]["rules"][0],
    )
    supa_result = next(
        (r for r in run["results"] if r.get("ruleId") == "VP-SUPA-001"),
        run["results"][0],
    )
    compact_sarif = {
        "$schema": sarif_obj["$schema"],
        "version": sarif_obj["version"],
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": run["tool"]["driver"]["name"],
                        "version": run["tool"]["driver"]["version"],
                        "informationUri": run["tool"]["driver"]["informationUri"],
                        "rules": [supa_rule],
                    }
                },
                "results": [supa_result],
            }
        ],
    }
    sarif_excerpt = json.dumps(compact_sarif, indent=2)
    # Collapse single-key {"text": "..."} / {"startLine": N} blocks onto 1 line so the full valid JSON fits cleanly
    import re as _re
    sarif_excerpt = _re.sub(
        r'\{\n\s+"(text|startLine|uri)":\s*([^\n]+)\n\s+\}',
        r'{ "\1": \2 }',
        sarif_excerpt,
    )
    sql_lines = [line for line in fix_sql.splitlines() if not line.startswith("-- Generated at:")]
    sql_excerpt = "\n".join(sql_lines)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: 1280px;
    height: 760px;
    overflow: hidden;
    background: #070b14;
    color: #e2e8f0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    padding: 20px 24px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }}
  .topbar {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid #1e293b;
    padding-bottom: 12px;
  }}
  .title-wrap h1 {{
    font-size: 20px;
    font-weight: 800;
    color: #f8fafc;
    margin-bottom: 5px;
  }}
  .cmd {{
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: 12.5px;
    color: #34d399;
    background: #020617;
    border: 1px solid rgba(52, 211, 153, 0.35);
    padding: 5px 11px;
    border-radius: 8px;
    display: inline-block;
  }}
  .badges {{ display: flex; gap: 10px; }}
  .badge {{
    font-size: 12px;
    font-weight: 700;
    padding: 5px 12px;
    border-radius: 999px;
    border: 1px solid rgba(56, 189, 248, 0.45);
    background: rgba(56, 189, 248, 0.14);
    color: #7dd3fc;
  }}
  .badge.green {{
    border-color: rgba(52, 211, 153, 0.45);
    background: rgba(52, 211, 153, 0.14);
    color: #6ee7b7;
  }}
  .grid {{
    display: grid;
    grid-template-columns: 1.18fr 0.82fr;
    gap: 16px;
    flex: 1;
    min-height: 0;
  }}
  .panel {{
    background: #0b1222;
    border: 1px solid #1e293b;
    border-radius: 12px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }}
  .panel-head {{
    background: #0f172a;
    border-bottom: 1px solid #1e293b;
    padding: 9px 14px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 12.5px;
    font-weight: 700;
  }}
  .panel-head .tag {{
    font-family: Consolas, monospace;
    font-size: 11px;
    color: #94a3b8;
  }}
  pre {{
    flex: 1;
    padding: 12px 14px;
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: 10px;
    line-height: 1.36;
    overflow: hidden;
    white-space: pre-wrap;
    word-break: break-word;
    color: #cbd5e1;
    background: #020617;
  }}
  .sql-pre {{
    color: #a7f3d0;
    font-size: 10.6px;
    line-height: 1.38;
    white-space: pre;
  }}
</style>
</head>
<body>
  <div class="topbar">
    <div class="title-wrap">
      <h1>VibePreflight Pro &mdash; CI SARIF 2.1.0 &amp; Auto-Generated RLS Migration Patch</h1>
      <div class="cmd">$ npx vibepreflight-cli scan ./acme-saas-mvp --format sarif --out results.sarif --fix-sql fix_rls.sql</div>
    </div>
    <div class="badges">
      <span class="badge">GitHub Code Scanning Ready</span>
      <span class="badge green">Idempotent SQL Patch</span>
    </div>
  </div>
  <div class="grid">
    <div class="panel">
      <div class="panel-head">
        <span>results.sarif (SARIF 2.1.0 — VP-SUPA-001)</span>
        <span class="tag">github/codeql-action/upload-sarif@v3</span>
      </div>
      <pre>{html.escape(sarif_excerpt)}</pre>
    </div>
    <div class="panel">
      <div class="panel-head">
        <span>fix_rls.sql (--fix-sql)</span>
        <span class="tag">Complete BEGIN..COMMIT Patch</span>
      </div>
      <pre class="sql-pre">{html.escape(sql_excerpt)}</pre>
    </div>
  </div>
</body>
</html>"""


def verify_png(path: Path) -> tuple[int, int, int]:
    raw = path.read_bytes()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n", f"{path.name} is not a PNG"
    w, h = struct.unpack(">II", raw[16:24])
    assert w >= 800 and h >= 500, f"{path.name} unexpected size {w}x{h}"
    assert len(raw) >= 25_000, f"{path.name} too small ({len(raw)} bytes)"
    return w, h, len(raw)


def main() -> None:
    artifacts = generate_cli_artifacts()
    assert artifacts["count"] >= 5, f"Expected >=5 findings in demo scan, got {artifacts['count']}"

    html_out = SITE_DIR / "pro-html-preview.png"
    sarif_out = SITE_DIR / "pro-sarif-preview.png"

    with sync_playwright() as p:
        browser = p.chromium.launch()

        # 1. Render real formatHtmlReport output directly
        page1 = browser.new_page(viewport={"width": 1280, "height": 760}, device_scale_factor=1)
        page1.set_content(artifacts["htmlReport"], wait_until="load")
        page1.screenshot(path=str(html_out), type="png")
        page1.close()

        # 2. Render real SARIF 2.1.0 + --fix-sql side-by-side preview
        page2 = browser.new_page(viewport={"width": 1280, "height": 760}, device_scale_factor=1)
        page2.set_content(build_sarif_and_fix_html(artifacts["sarifReport"], artifacts["fixSql"]), wait_until="load")
        page2.screenshot(path=str(sarif_out), type="png")
        page2.close()

        browser.close()

    for path in (html_out, sarif_out):
        w, h, size = verify_png(path)
        print(f"Verified {path.name}: {w}x{h} ({size:,} bytes)")


if __name__ == "__main__":
    main()

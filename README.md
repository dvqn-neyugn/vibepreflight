# VibePreflight — Local-First Supabase RLS & Pre-Launch Security Scanner

[![npm version](https://img.shields.io/npm/v/vibepreflight-cli.svg)](https://www.npmjs.com/package/vibepreflight-cli)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./cli/LICENSE)
[![Live Browser Demo](https://img.shields.io/badge/Live_Demo-vibepreflight--c5i.pages.dev-22c55e)](https://vibepreflight-c5i.pages.dev/)

Catch missing **Supabase Row Level Security (RLS)**, permissive `USING (true)` policies, leaked `NEXT_PUBLIC_` / `VITE_` secrets, hardcoded Stripe/Supabase `service_role` keys, wildcard CORS with credentials, and exposed sourcemaps **100% locally in 2 seconds** before real users sign up.

Built for modern AI-assisted stacks (**Cursor, Lovable, Bolt, v0, Next.js, Vite, Supabase, Postgres, Express, FastAPI**).

## Quick Start (Zero Dependencies)

```bash
# Scan your local repository (Node.js >= 18, zero external dependencies)
npx vibepreflight-cli scan .

# Audit your own opt-in staging/production URL for headers, robots.txt, sitemap.xml, llms.txt
npx vibepreflight-cli audit-url https://your-own-app.com

# Output JSON for scripts/CI
npx vibepreflight-cli scan . --format json
```

Or try the **100% client-side interactive browser scanner** (nothing uploaded to any server):
👉 **https://vibepreflight-c5i.pages.dev/**

## GitHub Actions CI (Zero Setup Latency)

Run VibePreflight directly in GitHub Actions with **zero `npm install` latency** (executes the bundled zero-dependency Node >= 18 CLI inside `${{ github.action_path }}/cli/bin/vibepreflight.js`):

```yaml
- uses: actions/checkout@v4
- id: preflight
  uses: dvqn-neyugn/vibepreflight@v1
  with:
    path: '.'
    fail-on: 'critical'
```

### Optional: Pro SARIF Upload to GitHub Code Scanning

Pass a Polar.sh Pro `license-key` secret to automatically emit `vibepreflight.sarif` (even when `fail-on` fails the build) and upload alerts to GitHub Security:

```yaml
- uses: actions/checkout@v4
- id: preflight
  uses: dvqn-neyugn/vibepreflight@v1
  with:
    path: '.'
    fail-on: 'critical'
    license-key: ${{ secrets.VIBEPREFLIGHT_LICENSE_KEY }}
- if: always() && steps.preflight.outputs.sarif-file != ''
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.preflight.outputs.sarif-file }}
```

| Input / Output | Kind | Default | Description |
|---|---|---|---|
| `path` | Input | `.` | Directory path to scan relative to the workspace root |
| `fail-on` | Input | `critical` | Failure threshold: `critical`, `high`, `medium`, or `none` |
| `license-key` | Input | `""` | Optional Polar.sh Pro license key for SARIF 2.1.0 export |
| `sarif-file` | Input | `vibepreflight.sarif` | Output path for the generated SARIF 2.1.0 report |
| `score` | Output | — | Pre-flight security score (`0`–`100`) |
| `findings-count` | Output | — | Total number of security findings detected |
| `sarif-file` | Output | — | Generated SARIF report path (empty when `license-key` is unset) |

## Free (MIT) vs Pro Features

| Feature | Open-Source Free (`$0`) | Pro License (`$19/mo` or `$79` Lifetime) |
|---|:---:|:---:|
| Multi-file Supabase SQL RLS audit (`ENABLE`/`DISABLE RLS`, `USING (true)`, `GRANT anon`, `SECURITY DEFINER`) | ✅ | ✅ |
| Secret, `.env`, `NEXT_PUBLIC_`/`VITE_`, CORS & sourcemap scanner | ✅ | ✅ |
| Opt-in URL security header & AI-readiness (`llms.txt`) auditor | ✅ | ✅ |
| Terminal (`text`) & `json` output + VS Code Diagnostics | ✅ | ✅ |
| GitHub Code Scanning SARIF 2.1.0 CI export (`--format sarif`) | — | ✅ |
| Branded standalone HTML executive audit report (`--format html`) | — | ✅ |
| Auto-generated idempotent Supabase RLS migration patch (`--fix-sql`) | — | ✅ |

- **Get Pro Monthly ($19/mo):** https://buy.polar.sh/polar_cl_TRwcaeaGxIq5UVHuboOwkwWNw801vCmzHVyQ91hUEkq
- **Get Indie Lifetime ($79 one-time):** https://buy.polar.sh/polar_cl_EoS5repeaLJIX76uoyuspnULIkSkuHxx9qZNT0ujJp6

*(All Pro software licenses are delivered automatically via Polar.sh License Keys — zero consulting or human services included.)*

## Repository Layout
- [`action.yml`](./action.yml) — Zero-dependency Composite GitHub Action (`dvqn-neyugn/vibepreflight@v1`) exporting `score`, `findings-count`, and optional Pro SARIF reports.
- [`cli/`](./cli) — Published npm package [`vibepreflight-cli`](https://www.npmjs.com/package/vibepreflight-cli) (zero runtime dependencies, `node --test` verified).
- [`vscode-extension/`](./vscode-extension) — Real-time VS Code diagnostics & RLS patch command (`vibepreflight-vscode`).
- [`site/`](./site) — Static landing site & 100% client-side browser scanner deployed at https://vibepreflight-c5i.pages.dev/.

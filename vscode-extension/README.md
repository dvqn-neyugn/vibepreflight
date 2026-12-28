# VibePreflight — Supabase RLS, Secrets & Pre-Launch Security Guard

**Catch exposed Supabase tables, permissive `USING (true)` policies, leaked `NEXT_PUBLIC_*` / `VITE_*` secrets, wildcard CORS, and exposed production sourcemaps right inside Cursor, Windsurf, VSCodium, and VS Code — 100% locally and offline.**

[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/dvqn-neyugn/vibepreflight/blob/main/LICENSE)
[![npm downloads](https://img.shields.io/npm/dt/vibepreflight-cli?label=CLI%20downloads)](https://www.npmjs.com/package/vibepreflight-cli)
[![Live Browser Scanner](https://img.shields.io/badge/demo-browser%20scanner-blue)](https://vibepreflight-c5i.pages.dev/)

---

## Why VibePreflight?

AI coding tools (Cursor, Lovable, Bolt, v0, Windsurf) ship Next.js + Supabase MVPs in minutes — and routinely ship critical security gaps straight to production:

| Rule ID | Severity | What It Catches |
|---|---|---|
| `VP-SUPA-001` | **CRITICAL** | `CREATE TABLE public.*` missing `ENABLE ROW LEVEL SECURITY` (even across multi-file migrations!) or later disabled via `DISABLE ROW LEVEL SECURITY` |
| `VP-SUPA-002` | **CRITICAL** | Permissive RLS policies (`USING (true)`, `WITH CHECK (true)`, `1 = 1`) that leak all tenant rows |
| `VP-SUPA-003` | **CRITICAL** | Blanket `GRANT ALL / SELECT / INSERT ... TO anon` on sensitive tables |
| `VP-SUPA-004` | **HIGH** | `SECURITY DEFINER` Postgres functions missing `SET search_path` |
| `VP-SEC-001` | **CRITICAL** | Hardcoded Supabase `service_role` JWTs, Stripe `sk_live_`, OpenAI `sk-`, AWS keys, GitHub PATs, and PEM private keys |
| `VP-SEC-002` | **CRITICAL** | Secret env vars prefixed with `NEXT_PUBLIC_*` or `VITE_*` bundled into client JavaScript |
| `VP-CORS-001` | **HIGH** | Wildcard CORS (`Access-Control-Allow-Origin: *`) combined with `credentials: true` |
| `VP-MAP-001` | **MEDIUM** | Exposed production browser sourcemaps (`productionBrowserSourceMaps: true` or shipped `.js.map` files) |

**Zero telemetry. Zero cloud uploads. Zero API keys required.** Every check runs deterministically inside your editor.

---

## Features & Commands

- **Real-Time Problems Panel Diagnostics:** Automatically highlights SQL, `.env`, JS/TS, and Next.js config issues as you open or save files.
- **`VibePreflight: Scan Workspace for Pre-Launch Security Issues`** — Multi-file workspace audit that correlates `001_init.sql` + `002_rls.sql` cleanly (zero false positives when RLS is enabled in a later migration).
- **`VibePreflight: Generate Supabase RLS SQL Fix Patch`** — Opens an idempotent `.sql` remediation migration for the active file (`ALTER TABLE ... ENABLE ROW LEVEL SECURITY`, `REVOKE ... FROM anon`, `DROP POLICY IF EXISTS`).

---

## Free MIT Core vs. VibePreflight Pro (CLI & CI)

| Capability | Free (MIT Open Source) | Pro (`$19/mo` or `$79` Indie Lifetime) |
|---|---|---|
| Real-time VS Code / Cursor / Windsurf diagnostics | Included | Included |
| Multi-file workspace scan & inline SQL fix preview | Included | Included |
| Local CLI (`npx vibepreflight-cli scan .`) — text & JSON | Included | Included |
| 5-line GitHub Action (`dvqn-neyugn/vibepreflight@v1`) | Included | Included |
| **GitHub Code Scanning SARIF 2.1.0 export (`--format sarif`)** | — | **Included** |
| **Standalone Client Handover HTML Audit Report (`--format html`)** | — | **Included** |
| **Batch Multi-File `--fix-sql` Migration Patch Generator** | — | **Included** |

- **Get Pro Monthly ($19/mo):** [Subscribe via Polar.sh](https://buy.polar.sh/polar_cl_TRwcaeaGxIq5UVHuboOwkwWNw801vCmzHVyQ91hUEkq)
- **Get Indie Lifetime License ($79 one-time):** [Buy Lifetime via Polar.sh](https://buy.polar.sh/polar_cl_EoS5repeaLJIX76uoyuspnULIkSkuHxx9qZNT0ujJp6)
- **Try the 100% Client-Side Browser Scanner & Pro Previews:** [vibepreflight-c5i.pages.dev](https://vibepreflight-c5i.pages.dev/)

---

## Add VibePreflight to GitHub Actions CI (5 Lines)

```yaml
- uses: actions/checkout@v4
- id: preflight
  uses: dvqn-neyugn/vibepreflight@v1
  with:
    path: '.'
    fail-on: 'critical'
```

---

## Extension Settings

- `vibepreflight.scanOnSave` (boolean, default `true`): Automatically scan supported files on open/save.
- `vibepreflight.polarLicenseKey` (string, optional): Store your Polar.sh Pro license key for CLI/CI SARIF & HTML report workflows.

---

## Support & Source Code

- GitHub Repository: [github.com/dvqn-neyugn/vibepreflight](https://github.com/dvqn-neyugn/vibepreflight)
- npm CLI: [npmjs.com/package/vibepreflight-cli](https://www.npmjs.com/package/vibepreflight-cli)
- Issues & Feedback: [github.com/dvqn-neyugn/vibepreflight/issues](https://github.com/dvqn-neyugn/vibepreflight/issues)

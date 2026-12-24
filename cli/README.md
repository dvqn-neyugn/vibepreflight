# vibepreflight-cli

Local-first pre-launch security & Supabase RLS pre-flight scanner for AI-coded apps (Cursor, Lovable, Bolt, v0, Next.js, Vite, Express, FastAPI).

## Install & Run (Zero External Dependencies)
```bash
npx vibepreflight-cli scan .
npx vibepreflight-cli audit-url https://your-own-app.com
```

## What It Checks
- **Supabase / Postgres RLS:** Public tables missing `ENABLE ROW LEVEL SECURITY`, overly permissive `USING (true)` policies, blanket `GRANT ... TO anon`, `SECURITY DEFINER` without `SET search_path`.
- **Secrets & Env Leaks:** Hardcoded Stripe/OpenAI/AWS/GitHub/Slack/Supabase keys, committed `.env` files, client-bundled `NEXT_PUBLIC_*` / `VITE_*` secret prefixes.
- **Web App Hardening:** Wildcard CORS + credentials, exposed Next.js/Vite production sourcemaps, opt-in public URL security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), plus `robots.txt`, `sitemap.xml`, `llms.txt`, and OpenGraph checks.

## Free vs Pro (Polar.sh License Key)
- **Free (MIT):** Unlimited local scans (`text` & `json`) and opt-in URL audits.
- **Pro ([Pricing & Checkout](https://vibepreflight-c5i.pages.dev/#pricing)):** Activate your Polar.sh license key (`vibepreflight license activate <KEY>`) to unlock:
  - `--format sarif` (SARIF 2.1.0 for GitHub Code Scanning & CI/CD)
  - `--format html` (Standalone Executive Security Report)
  - `--fix-sql patch.sql` (Auto-generated idempotent Supabase RLS migration script)

# Track 3 — VibePreflight (Pure Self-Serve Freemium Developer Software)

> **Polar.sh Compliance:** Track 3 is **100% pure self-serve automated software** (open-source CLI + VS Code Extension + static web demo + automated Polar.sh License Key validation). Zero human services or consulting are sold via Polar.sh.

## Components
1. **`cli/` (`vibepreflight` npm package — name verified available on npm registry)**
   - Zero runtime dependencies (Node.js >= 18 built-ins only).
   - Local codebase pre-flight scanner: leaked secrets, `.env` exposure, `NEXT_PUBLIC_`/`VITE_` secret leaks, Supabase SQL RLS missing/permissive `USING (true)`/`anon` grants/`SECURITY DEFINER` search_path, wildcard CORS+credentials, exposed production sourcemaps.
   - Opt-in public URL auditor: HTTP security headers, `robots.txt`, `sitemap.xml`, `llms.txt`, OpenGraph metadata.
   - **Free Tier:** Full local scanning (`text` and `json` output) + opt-in URL audit.
   - **Pro Tier (Polar.sh License Key API `/v1/customer-portal/license-keys/validate`):** Unlocks `--format sarif` (GitHub Code Scanning CI), `--format html` (Executive Audit Report), and `--fix-sql` (auto-generated idempotent Supabase RLS migration patch).
2. **`vscode-extension/` (`vibepreflight-vscode`)**
   - Real-time VS Code Problems diagnostics on open/save for SQL, `.env`, JS/TS files + Workspace Scan command + RLS SQL Fix generator command.
3. **`site/` (Static Landing Page + 100% Client-Side Interactive Scanner Demo)**
   - Ready for GitHub Pages / Cloudflare Pages deployment at **0 VND/month**.
   - Visitors can paste `.sql`, `.env`, or `next.config.js` right in the browser and see instant live findings, score, and SQL remediation — satisfies Polar.sh's "live working product before account review" requirement.
   - Includes full `legal/terms.html`, `legal/privacy.html`, and `legal/refund.html`.

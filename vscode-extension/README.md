# VibePreflight VS Code Extension

Real-time **Problems Panel** diagnostics inside VS Code and Cursor for:
- Missing `ENABLE ROW LEVEL SECURITY` on `public.*` Postgres/Supabase tables
- Permissive `USING (true)` / `WITH CHECK (true)` RLS policies and blanket `GRANT ... TO anon`
- Client-bundled `NEXT_PUBLIC_*` / `VITE_*` secret environment variables
- Hardcoded Stripe, OpenAI, AWS, GitHub, private keys, and Supabase `service_role` tokens
- Wildcard CORS with `credentials: true` and exposed production sourcemaps

## Commands
- `VibePreflight: Scan Workspace for Pre-Launch Security Issues`
- `VibePreflight: Generate Supabase RLS SQL Fix Patch`

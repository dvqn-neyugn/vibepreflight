"""Playwright E2E test for VibePreflight static site + live client-side demo + screenshot capture."""

from __future__ import annotations

import functools
import http.server
import struct
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

SITE_DIR = Path(__file__).resolve().parents[1]
ASSETS_DIR = SITE_DIR / "assets"


def _load_csp_headers() -> list[tuple[str, str]]:
    headers_file = SITE_DIR / "_headers"
    parsed: list[tuple[str, str]] = []
    if headers_file.exists():
        for raw_line in headers_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("/") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            parsed.append((k.strip(), v.strip()))
    return parsed


def _serve_site() -> tuple[http.server.ThreadingHTTPServer, int]:
    extra_headers = _load_csp_headers()

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(SITE_DIR), **kwargs)

        def end_headers(self) -> None:
            for k, v in extra_headers:
                self.send_header(k, v)
            super().end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


def _assert_png(path: Path, min_bytes: int = 15_000) -> tuple[int, int]:
    raw = path.read_bytes()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n"
    w, h = struct.unpack(">II", raw[16:24])
    assert len(raw) >= min_bytes, f"{path.name} too small ({len(raw)} bytes)"
    return w, h


def test_site_e2e_interactive_demo_legal_and_screenshots() -> None:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    server, port = _serve_site()
    base = f"http://127.0.0.1:{port}"
    console_errors: list[str] = []
    page_errors: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))

            # 1. Load homepage & verify initial vulnerable Supabase preset auto-runs
            resp = page.goto(f"{base}/index.html", wait_until="networkidle")
            assert resp is not None and resp.status == 200
            assert "VibePreflight" in page.title()

            score_1 = page.locator("#score-value").inner_text()
            assert score_1 in {"0/100", "25/100"}
            assert "VP-SUPA-001" in page.locator("#findings-list").inner_text()
            assert "ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;" in page.locator("#fix-sql-output").inner_text()

            # 1b. Verify Direct VS Code (.vsix) download links & Pro preview images loaded cleanly
            expected_vsix = (
                "https://github.com/dvqn-neyugn/vibepreflight/releases/download/v1.0.0/"
                "vibepreflight-vscode-1.0.0.vsix"
            )
            assert page.locator("#hero-vsix-btn").get_attribute("href") == expected_vsix
            assert page.locator("#pricing-vsix-btn").get_attribute("href") == expected_vsix
            assert "code --install-extension vibepreflight-vscode-1.0.0.vsix" in page.locator("body").inner_text()

            for img_src in ("./pro-html-preview.png", "./pro-sarif-preview.png"):
                img = page.locator(f'img[src="{img_src}"]')
                assert img.is_visible(), f"Preview image {img_src} not visible"
                natural_width = img.evaluate("el => el.complete ? el.naturalWidth : 0")
                assert natural_width > 0, f"Preview image {img_src} failed to load (naturalWidth={natural_width})"

            # Verify GitHub Actions CI snippet is rendered before full-page screenshot (keeps nav at top)
            ci_code = page.locator("#ci-yaml-code")
            assert "uses: dvqn-neyugn/vibepreflight@v1" in ci_code.inner_text()

            # Capture desktop full-page screenshot at scroll top (y=0)
            desktop_full = ASSETS_DIR / "site-desktop-1440-full.png"
            page.screenshot(path=str(desktop_full), full_page=True)
            _assert_png(desktop_full)

            # 1c. Verify GitHub Actions CI Pro SARIF tab switch and 1-click Copy button under CSP
            page.click('button[data-ci-tab="sarif"]')
            sarif_yaml = ci_code.inner_text()
            assert "VIBEPREFLIGHT_LICENSE_KEY" in sarif_yaml
            assert "github/codeql-action/upload-sarif@v3" in sarif_yaml
            page.click("#copy-ci-btn")
            expect(page.locator("#copy-ci-btn")).to_have_text("Copied!")
            page.click('button[data-ci-tab="free"]')
            assert "uses: dvqn-neyugn/vibepreflight@v1" in ci_code.inner_text()

            # 2. Switch to Preset 2 (Leaked .env & CORS)
            page.click('button[data-preset="env"]')
            findings_env = page.locator("#findings-list").inner_text()
            assert "VP-ENV-002" in findings_env
            assert "VP-SECRET-STRIPE" in findings_env
            assert "VP-CORS-001" in findings_env
            assert "VP-SOURCEMAP-001" in findings_env

            # Scroll to demo & capture demo screenshot
            page.locator("#demo").scroll_into_view_if_needed()
            demo_shot = ASSETS_DIR / "site-demo-active-1440x900.png"
            page.screenshot(path=str(demo_shot))
            _assert_png(demo_shot)

            # 3. Switch to Preset 3 (Clean schema -> 100/100)
            page.click('button[data-preset="clean"]')
            assert page.locator("#score-value").inner_text() == "100/100"
            assert "PASS: 0 security issues detected" in page.locator("#findings-list").inner_text()

            # 3b. Verify dollar-quoted SECURITY DEFINER with trailing SET search_path passes (parity with CLI)
            page.fill(
                "#code-input",
                "CREATE FUNCTION public.safe_fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $fn$\nBEGIN\n  PERFORM 1;\nEND;\n$fn$ SET search_path = public, pg_temp;",
            )
            page.click("#run-scan-btn")
            assert page.locator("#score-value").inner_text() == "100/100"
            assert "PASS: 0 security issues detected" in page.locator("#findings-list").inner_text()

            # 4. Toggle SQL fix box visibility
            page.click("#toggle-fix-btn")
            assert not page.locator("#fix-sql-output").is_visible()
            page.click("#toggle-fix-btn")
            assert page.locator("#fix-sql-output").is_visible()

            # 5. Verify all 3 legal pages load cleanly (200 OK)
            for legal in ("terms.html", "privacy.html", "refund.html"):
                r = page.goto(f"{base}/legal/{legal}", wait_until="load")
                assert r is not None and r.status == 200
                assert len(page.locator("main").inner_text()) > 200

            # 6. Mobile viewport (390x844) responsiveness & screenshot
            mobile = browser.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=1)
            mobile.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            mobile.on("pageerror", lambda exc: page_errors.append(str(exc)))
            mobile.goto(f"{base}/index.html", wait_until="networkidle")
            mobile_shot = ASSETS_DIR / "site-mobile-390x844.png"
            mobile.screenshot(path=str(mobile_shot))
            _assert_png(mobile_shot)
            # Check no horizontal overflow on mobile
            overflow = mobile.evaluate("document.documentElement.scrollWidth > window.innerWidth + 2")
            assert not overflow, "Mobile layout has horizontal overflow"

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert console_errors == [], f"Console errors: {console_errors}"
    assert page_errors == [], f"Uncaught page errors: {page_errors}"

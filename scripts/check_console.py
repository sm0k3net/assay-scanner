"""Browser smoke test against an isolated local instance. No scan jobs."""
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

from playwright.sync_api import sync_playwright


def check_console(url, key):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.getenv("ASSAY_CHROME"))
        page = browser.new_page()
        page.set_default_timeout(10000)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(url)
        page.wait_for_selector("#signin button:enabled")
        page.fill("#access-key", key)
        page.click("#signin button")
        page.wait_for_selector(".coverage-strip")
        assert "Dashboard" in page.title()
        page.set_viewport_size({"width": 390, "height": 800})
        assert page.evaluate("document.body.scrollWidth") <= 390
        page.set_viewport_size({"width": 1280, "height": 800})
        page.click("[data-outcome=partial]")
        page.wait_for_selector("#s-status")
        assert page.input_value("#s-status") == "partial"
        page.wait_for_selector("#scan-activity .pulse-col:not(:disabled)")
        page.locator("#scan-activity .pulse-col:not(:disabled)").last.click()
        page.wait_for_selector('[data-remove-filter="day"]')
        page.click('[data-remove-filter="day"]')
        page.wait_for_selector('[data-remove-filter="day"]', state="detached")
        page.goto(url + "/#/findings")
        page.click("#f-dates button[data-bucket=unset]")
        page.wait_for_selector("#f-dates button[aria-pressed=true]")
        assert "deadline=unset" in page.locator("#f-export").get_attribute("href")
        page.click("#f-dates button[data-bucket=unset]")
        page.wait_for_selector("#f-dates button[data-bucket=unset][aria-pressed=false]")
        page.click("#f-more")
        page.click("[data-metric=high]")
        page.wait_for_selector('[data-metric=high][aria-pressed=true]')
        assert "severity=high" in page.locator("#f-export").get_attribute("href")
        page.click("[data-metric=high]")
        page.wait_for_selector('[data-metric=high][aria-pressed=false]')
        page.fill("#f-q", 'host:finance.example.test port:443 owner:"Web Team"')
        page.wait_for_selector('[data-remove-filter="q"]')
        page.click("#f-more")
        page.select_option("#f-validation", "validated")
        page.select_option("#f-min_cvss", "7")
        page.wait_for_selector("#f-table tbody")
        assert "min_cvss=7" in page.locator("#f-export").get_attribute("href")
        page.click("#f-pin")
        page.click("[data-view='Unassigned']")
        page.click("#f-recall")
        assert page.input_value("#f-min_cvss") == "7"
        page.click("#f-forget")
        page.goto(url + "/#/status")
        page.fill("#tool-q", "no-such-demo-tool")
        page.wait_for_selector("#tool-count")
        assert page.inner_text("#tool-count") == "0 shown"
        page.goto(url + "/#/settings")
        page.select_option('[name="motion"]', "reduced")
        page.select_option('[name="density"]', "compact")
        page.click("#display-form .btn-primary")
        assert page.locator("html").get_attribute("data-motion") == "reduced"
        page.click("[data-section=runtime]")
        page.wait_for_selector("#executor-mode")
        page.click("[data-section=security]")
        page.wait_for_selector('[data-settings=security]')
        page.click("[data-section=integrations]")
        page.wait_for_selector('[data-settings=integrations]')
        page.set_viewport_size({"width":390,"height":800})
        for path, selector in (("dashboard","#dash-activity"), ("scans","#s-foot"),
                               ("findings","#f-table tbody"), ("settings","#display-form"),
                               ("status","#tool-count")):
            page.goto(url + "/#/" + path)
            page.wait_for_selector(selector)
            assert page.evaluate("document.body.scrollWidth") <= 390, path
            if path in ("scans","findings"):
                page.click("[data-filter-open]")
                page.wait_for_selector(".filters.sheet-open")
                page.click("[data-filter-done]")
        page.set_viewport_size({"width":1280,"height":800})
        page.keyboard.press("Control+k")
        page.keyboard.type("sched")
        page.locator(".suggest-item").first.click()
        page.wait_for_selector("#sc-refresh")
        page.click("#sc-new")
        page.wait_for_selector("#sf-preview")
        assert "UTC" in page.inner_text("#sf-preview")
        page.keyboard.press("Escape")
        page.goto(url + "/#/topology?project=demo")
        page.click('[data-node="asset:demoasset"]')
        page.wait_for_selector("#tp-card [data-next]")
        page.click("#tp-card [data-next]")
        page.click("#tp-card [data-next]")
        page.click('#tp-card a[href*="findings"]')
        page.wait_for_selector("#f-table tbody")
        assert "Review example" in page.inner_text("#f-table")
        assert "asset=demoasset" in page.url
        page.set_viewport_size({"width": 390, "height": 800})
        page.goto(url + "/#/assets?project=demo")
        page.wait_for_selector("#a-monitor summary")
        feed = Path(__file__).resolve().parents[1] / "docs/samples/feed.json"
        page.locator("[data-kind=feeds]").set_input_files(str(feed))
        page.get_by_text("2 open · 1 feeds", exact=False).wait_for()
        page.get_by_text("Import CSV inventory").click()
        page.fill("[data-csv] [name=stamp]", "2025-02-01T10:30")
        page.locator("[data-csv] input[type=file]").set_input_files(
            {"name":"sample.csv","mimeType":"text/csv","buffer":b"host\nexample.test\n"})
        page.click("[data-csv] button")
        page.wait_for_selector("[data-preview] button")
        assert "1 outside scope" in page.inner_text("[data-preview]")
        page.get_by_text("Review changes and feeds").click()
        page.locator("[data-ack]").first.click()
        page.get_by_text("1 open · 1 feeds", exact=False).wait_for()
        page.locator("[data-lifecycle] summary").click()
        page.locator("[data-lifecycle]").get_by_text("finance.example.test").first.wait_for()
        page.goto(url + "/#/assets/demoasset")
        sample = Path(__file__).resolve().parents[1] / "docs/samples/management.json"
        page.locator("#software input[type=file]").set_input_files(str(sample))
        page.get_by_text("Example Desktop", exact=False).first.wait_for()
        page.locator(".audit-checks summary").first.click()
        page.get_by_label("Filter checks").select_option("fail")
        assert page.locator(".audit-checks [data-result]:visible").count() == 1
        page.get_by_label("Software filter").select_option("advisories")
        page.get_by_text("1–1 of 1").wait_for()
        with page.expect_download() as download:
            page.get_by_text("Download review").click()
        assert "DEMO-001" in download.value.path().read_text()
        page.goto(url + "/#/assets?project=demo")
        page.wait_for_selector(".asset-glyph.windows")
        page.wait_for_selector(".asset-ports")
        page.click("[data-services]")
        page.fill(".endpoint-panel input", "443/tcp")
        page.wait_for_selector(".endpoint-panel tbody")
        assert "HTTPS" in page.inner_text(".endpoint-panel tbody")
        assert page.evaluate("document.body.scrollWidth") <= 390
        page.fill(".endpoint-panel input", "missing-service")
        assert "No matching services" in page.inner_text(".endpoint-panel tbody")
        page.click("[data-services]")
        assert page.evaluate("document.body.scrollWidth") <= 390
        page.goto(url + "/#/reports")
        page.click("#rp-inventory")
        page.wait_for_selector("#rp-table a[download]")
        assert "finance.example.test" in page.inner_text("#rp-table")
        page.click("#mobile-more")
        page.click("#signout")
        page.wait_for_selector("#signin")
        assert page.request.get(url + "/api/status").status == 401
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        key = secrets.token_urlsafe(32)
        host = "127.0.0.1"
        url = f"http://{host}:18769"
        env = dict(os.environ, ASSAY_DATA_DIR=folder, ASSAY_DB_PATH=f"{folder}/qa.db",
                   ASSAY_API_KEY=key, ASSAY_HOST=host, ASSAY_PORT="18769",
                   ASSAY_ALLOWED_HOSTS=host, ASSAY_SCHEDULER="0", ASSAY_EXECUTOR="host")
        server = subprocess.Popen([sys.executable, "-m", "app"], env=env,
                                  cwd=Path(__file__).resolve().parents[1])
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("QA instance failed to start")
                try:
                    with urlopen(url + "/api/health", timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("QA instance failed health check")
            with sqlite3.connect(env["ASSAY_DB_PATH"]) as conn:
                conn.execute("INSERT INTO projects(id,name) VALUES('demo','Inventory QA')")
                conn.execute("INSERT INTO assets(id,project_id,host) VALUES('demoasset','demo','finance.example.test')")
                conn.execute("""INSERT INTO asset_services(id,asset_id,port,protocol,service)
                                VALUES('demo-service','demoasset',443,'tcp','HTTPS')""")
                for i in range(65):
                    conn.execute("""INSERT INTO scans(id,name,project_id,profile,status,created_at)
                                  VALUES(?,?,'demo','standard',?,strftime('%Y-%m-%dT%H:%M:%S+00:00','now',?))""",
                                 (f"sample{i}",f"Inventory review {i}",("partial","completed","failed","completed")[i%4],
                                  f"-{(i*i+3*i+i//3)%30} days"))
                conn.execute("""INSERT INTO findings(id,project_id,scan_id,name,owner,severity,tool,
                                host,port,validation_status,cvss,created_at)
                                VALUES('demo-f','demo','sample0','Review example','Web Team','high','demo',
                                'finance.example.test',443,'validated',8,datetime('now','-1 day'))""")
            check_console(url, key)
        finally:
            server.terminate()
            server.wait(timeout=15)

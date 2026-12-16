"""Optional Playwright smoke test. Run after make demo with Chromium installed."""
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright

def check(browser, width):
    page = browser.new_page(viewport={"width": width, "height": 940})
    errors, requests = [], []
    page.set_default_timeout(4000)
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: requests.append(request.url))
    page.goto(Path("build/demo/public/index.html").resolve().as_uri())
    assert "simulation" in page.inner_text("#scope").lower()
    assert page.locator("tbody tr").count() == 5
    page.select_option("#filter", "block")
    assert page.locator("tbody tr").count() == 2
    page.locator("summary").first.click()
    assert page.locator("details[open] code").first.is_visible()
    page.locator(".bar").nth(1).click()
    page.locator("nav button").nth(1).click()
    assert "SEC-142 · active" in page.inner_text("#list")
    page.select_option("#runs", "2")
    assert "SEC-142 · expired" in page.inner_text("#list")
    page.select_option("#runs", "3")
    page.locator("nav button").nth(3).click()
    assert "5 of 6" in page.inner_text("#coverage")
    assert "Missing or invalid receipt" in page.inner_text("#list")
    page.select_option("#runs", "4")
    page.locator("nav button").nth(2).click()
    assert page.locator("tbody tr").count() == 3
    with page.expect_download() as event:
        page.click("#export")
    decision = json.loads(event.value.path().read_bytes())
    assert decision["verdict"] == "PASS" and decision["eligible"] is False
    for i in range(6):
        page.select_option("#runs", str(i))
        for j in range(4):
            page.locator("nav button").nth(j).click()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors, errors
    assert all(r.startswith(("file:", "blob:")) for r in requests), requests
    page.close()
    print(f"PASS • {width}px • six runs, filters, exception, missing evidence, fix, export and offline rendering")

if __name__ == "__main__":
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=os.environ.get("CHROME_BIN"))
        try:
            for width in [1280, 390]:
                check(browser, width)
        finally:
            browser.close()

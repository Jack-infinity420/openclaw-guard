"""Measure synthetic file write -> visible alert count in the real, unmodified UI."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import statistics
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from playwright.sync_api import sync_playwright
from waitress import create_server
from watchdog.observers import Observer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from openclaw_guard.cases import _CASES, _fixture_events, _write_fixture, _default_rules
from openclaw_guard.hot import HotEngine, _watchdog_handler
from openclaw_guard.web import create_app


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--browser")
    args = p.parse_args()
    with TemporaryDirectory() as directory, sync_playwright() as chrome:
        root = Path(directory)
        logs = root / "inputs"
        logs.mkdir()
        app = create_app(root / "events.db", logs)
        web = create_server(app, host="127.0.0.1", port=0)
        t = Thread(target=web.run, daemon=True)
        t.start()
        engine = HotEngine(_default_rules(), app.extensions["guard_store"])
        observer = Observer()
        observer.schedule(_watchdog_handler(engine, False, False), str(logs))
        observer.start()
        try:
            browser = chrome.chromium.launch(executable_path=args.browser)
            page = browser.new_page(viewport={"width":1440,"height":900})
            page.goto(f"http://127.0.0.1:{web.effective_port}/")
            page.locator('#kpi-alerts:text-is("0")').wait_for()
            samples = []
            for i in range(12):
                # Distinct phases relative to the 3 s refresh interval.
                time.sleep(((i * 7) % 12 + 0.5) * 0.25)
                records = _fixture_events(_CASES["policy-risk"])
                records[0]["id"] = f"sample-{i}"
                ts = time.perf_counter()
                _write_fixture(logs / f"sample-{i}.jsonl", records)
                page.locator(f'#kpi-alerts:text-is("{i+1}")').wait_for(timeout=10000)
                page.evaluate("new Promise(resolve => requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))")
                samples.append(round((time.perf_counter()-ts)*1000,1))
            report = {"scope":"Windows loopback / watchdog / Waitress / Chrome / synthetic log write to visible KPI",
                      "engine":"hot", "auto_refresh_ms":3000,"n":len(samples),"samples_ms":samples,
                      "median_ms":round(statistics.median(samples),1),"max_ms":max(samples),
                      "browser":browser.version}
            browser.close()
            args.out.write_text(json.dumps(report,indent=2),encoding="utf-8")
        finally:
            observer.stop()
            observer.join(timeout=5)
            web.close()
            t.join(2)


if __name__ == "__main__":
    main()

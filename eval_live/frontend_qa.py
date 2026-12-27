from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
from unittest.mock import patch
from werkzeug.serving import make_server

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from openclaw_guard.prepare_demo import prepare
from openclaw_guard.web import create_app

OUT = ROOT / "eval_live" / "frontend_artifacts"
OUT.mkdir(parents=True, exist_ok=True)
RESULT = ROOT / "eval_live" / "frontend_qa_result.json"
PASSWORD = os.environ.get("GUARD_FIXTURE_PASSWORD") or ("fixture-" + secrets.token_hex(12))
checks = []
browser_errors = []
http_failures = []
request_failures = []


def check(name, condition, detail=""):
    checks.append({"name": name, "passed": bool(condition), "detail": detail})
    print(("PASS " if condition else "FAIL ") + name + ((" :: " + str(detail)) if detail and not condition else ""))


def shot(page, name):
    page.evaluate("document.querySelector('#toast-stack').replaceChildren()")
    page.evaluate("document.fonts.ready")
    page.wait_for_timeout(500)
    page.screenshot(path=str(OUT / (name + ".png")), animations="disabled")


def no_page_overflow(page, name):
    dims = page.evaluate("({viewport: innerWidth, page: document.documentElement.scrollWidth, body: document.body.scrollWidth})")
    check(name + " 无页面级横向溢出", dims["page"] <= dims["viewport"] + 1 and dims["body"] <= dims["viewport"] + 1, dims)


def no_table_overflow(page, name, selector):
    dims = page.locator(selector).evaluate("el => ({client: el.clientWidth, scroll: el.scrollWidth})")
    check(name + " 内容无需横向滚动", dims["scroll"] <= dims["client"] + 1, dims)


def visible_controls_have_names(page, name):
    unnamed = page.locator("button:visible, input:visible, select:visible").evaluate_all("""els => els.filter(el => {
      const labels = el.labels ? Array.from(el.labels).map(x => x.innerText.trim()).join(' ') : '';
      return !(el.getAttribute('aria-label') || el.getAttribute('title') || labels || el.innerText.trim());
    }).map(el => el.outerHTML.slice(0, 180))""")
    check(name + " 可见控件具有可访问名称", not unnamed, unnamed)


def main():
    with tempfile.TemporaryDirectory(prefix="openclaw-frontend-") as temp:
        fixture = Path(temp)
        prepare(fixture)
        env = patch.dict(os.environ, {
            "GUARD_REVIEW": "1",
            "GUARD_REVIEW_SHA256": hashlib.sha256(PASSWORD.encode()).hexdigest(),
            "GUARD_LIVE_STATUS": str(fixture / "live.json"),
        })
        env.start()
        app = create_app(fixture / "review.db", fixture / "samples")
        server = make_server("127.0.0.1", 0, app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}/"
        try:
            with sync_playwright() as pw:
                launch_options = {"headless": True}
                chrome_path = os.environ.get("GUARD_CHROME_EXECUTABLE")
                if chrome_path:
                    launch_options["executable_path"] = chrome_path
                browser = pw.chromium.launch(**launch_options)
                context = browser.new_context(
                    viewport={"width": 1440, "height": 900},
                    http_credentials={"username": "review", "password": PASSWORD},
                    locale="zh-CN", timezone_id="Asia/Shanghai",
                )
                page = context.new_page()
                page.set_default_timeout(12000)
                page.on("pageerror", lambda error: browser_errors.append(str(error)[:300]))
                page.on("console", lambda message: browser_errors.append(message.text[:300]) if message.type == "error" else None)
                page.on("response", lambda response: http_failures.append({"status": response.status, "url": response.url}) if response.status >= 400 and response.status != 401 else None)
                page.on("requestfailed", lambda request: request_failures.append({"url": request.url, "failure": request.failure}))
                response = page.goto(base, wait_until="domcontentloaded")
                check("本地隔离页面可访问", response and response.status == 200, response.status if response else "no response")
                page.locator(".feed-row").first.wait_for()
                page.locator(".switch").click()
                check("离线与未知状态不伪报在线", page.locator("#gateway-live").inner_text() in ("未知", "未配置") and page.locator("#gateway-ready").inner_text() in ("未知", "未配置"))
                no_page_overflow(page, "桌面总览")
                chart_labels = page.locator(".chart[role='img']").evaluate_all("els => els.map(el => el.getAttribute('aria-label'))")
                check("图表提供真实数据文本替代", len(chart_labels) == 4 and all(label and "正在读取" not in label for label in chart_labels), chart_labels)
                visible_controls_have_names(page, "桌面总览")
                shot(page, "01-desktop-overview")

                # Isolated route fixtures exercise live and failure presentation without external services.
                page.route("**/api/live", lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps({
                    "mode": "live", "review": True, "checked_at": "2026-01-01T08:00:00+00:00",
                    "gateway": {"live": False, "ready": False, "version": "fixture"},
                    "collector": {"state": "offline", "last_seen": None}, "sessions": {},
                })))
                page.locator("#refresh-btn").click()
                page.locator("#gateway-live").get_by_text("未响应", exact=True).wait_for()
                check("实时故障状态明确可见", page.locator("#gateway-ready").inner_text() == "未就绪" and page.locator("#collector-state").inner_text() == "已离线")
                page.unroute("**/api/live")
                page.route("**/api/stats", lambda route: route.fulfill(status=503, content_type="application/json", body='{"error":"fixture unavailable"}'))
                page.locator("#refresh-btn").click()
                page.locator("#refresh-label").get_by_text("更新失败", exact=True).wait_for()
                check("刷新失败有可见反馈", page.locator("#refresh-label").inner_text() == "更新失败")
                page.unroute("**/api/stats")
                page.locator("#refresh-btn").click()
                page.locator("#refresh-label").get_by_text("数据已更新", exact=True).wait_for()

                page.locator('[data-view="alerts"]').click()
                page.locator("#alert-rows tr").first.wait_for()
                check("告警列表载入合成数据", page.locator("#alert-rows tr").count() == 3)
                page.locator('[data-preset="cold"]').click()
                page.locator("#alert-summary").get_by_text("共 1 条告警", exact=False).wait_for()
                check("冷通道筛选可用", page.locator("#alert-rows tr").count() == 1)
                page.locator("#reset-filters").click()
                page.locator("#alert-summary").get_by_text("共 3 条告警", exact=False).wait_for()
                no_page_overflow(page, "桌面告警")
                shot(page, "02-desktop-alerts")

                invoker = page.locator("#alert-rows [data-alert]").first
                invoker.focus()
                invoker.click()
                page.locator("#alert-drawer").wait_for(state="visible")
                page.locator("#drawer-body .evidence-box").wait_for()
                check("告警抽屉为模态对话框", page.locator("#alert-drawer").get_attribute("role") == "dialog" and page.locator("#alert-drawer").get_attribute("aria-modal") == "true")
                check("抽屉初始焦点在关闭按钮", page.evaluate("document.activeElement.id") == "drawer-close")
                check("抽屉打开时背景不可交互", page.locator(".app-shell").evaluate("el => el.inert"))
                page.keyboard.press("Shift+Tab")
                check("抽屉反向 Tab 不逃逸", page.evaluate("document.querySelector('#alert-drawer').contains(document.activeElement)"))
                shot(page, "03-desktop-alert-drawer")
                page.keyboard.press("Escape")
                check("Escape 关闭抽屉并恢复焦点", page.locator("#alert-drawer").is_hidden() and page.evaluate("document.activeElement.hasAttribute('data-alert')"))
                check("抽屉关闭后背景恢复交互", page.locator(".app-shell").evaluate("el => !el.inert"))

                page.locator('[data-view="integrity"]').click()
                page.locator("#verify-btn").click()
                page.locator("#chain-title").get_by_text("证据链完整", exact=True).wait_for()
                check("证据链校验显示真实结果", "4 个审计区块" in page.locator("#chain-desc").inner_text())
                page.locator("#chain-rows [data-alert]").first.wait_for()
                check("证据链区块与告警可联动", page.locator("#chain-rows [data-alert]").count() > 0)
                no_page_overflow(page, "桌面证据链")
                shot(page, "04-desktop-integrity")

                page.locator('[data-open-cases]').count()
                page.locator('[data-view="sessions"]').click()
                page.locator("[data-case]").first.wait_for()
                check("四个预设复测场景完整", page.locator("[data-case]").count() == 4)
                for case_id in ("normal-session", "policy-risk", "statistical-anomaly", "evidence-dedup"):
                    with page.expect_response(lambda response, cid=case_id: response.url.endswith("/" + cid + "/run")) as pending:
                        page.locator('[data-case="' + case_id + '"]').click()
                    response = pending.value
                    payload = response.json()
                    check("复测 " + case_id + " 通过", response.ok and payload.get("passed") is True, payload.get("summary"))
                    page.locator("#case-result").wait_for(state="visible")
                    check("复测 " + case_id + " 后焦点移至结果", page.evaluate("document.activeElement.id") == "case-result-title")
                shot(page, "05-desktop-cases")
                page.locator('[data-replay="fixture-evidence-dedup"]').click()
                page.locator(".tl-hit [data-alert]").first.wait_for()
                check("会话回放事件与告警关联", page.locator(".tl-item.is-alert").count() >= 2)
                check("打开回放后焦点移至页面标题", page.locator("#view-session-detail .replay-title").evaluate("el => el === document.activeElement"))
                no_page_overflow(page, "桌面会话回放")
                shot(page, "06-desktop-replay")

                page.set_viewport_size({"width": 390, "height": 844})
                mobile_views = [
                    ("overview", "#view-overview"),
                    ("alerts", "#alert-rows tr"),
                    ("sessions", "#case-options [data-case]"),
                    ("integrity", "#chain-rows tr"),
                    ("rules", "#rule-rows tr"),
                ]
                for view, ready in mobile_views:
                    page.locator('[data-view="' + view + '"]').first.evaluate("el => el.click()")
                    page.locator(ready).first.wait_for()
                    page.wait_for_timeout(160)
                    if view == "sessions":
                        page.locator("#session-rows tr").first.wait_for()
                    no_page_overflow(page, "手机 " + view)
                    if view == "overview":
                        chart_size = page.locator("#chart-trend").evaluate("el => ({container: el.clientWidth, canvas: el.querySelector('canvas')?.getBoundingClientRect().width || 0})")
                        check("手机回场图表已重算宽度", chart_size["canvas"] <= chart_size["container"] + 1, chart_size)
                    table_selector = {"alerts": "#view-alerts .table-wrap", "sessions": "#view-sessions .table-wrap", "integrity": "#view-integrity .table-wrap", "rules": "#view-rules .table-wrap"}.get(view)
                    if table_selector:
                        no_table_overflow(page, "手机 " + view, table_selector)
                    visible_controls_have_names(page, "手机 " + view)
                    shot(page, "mobile-" + view)
                    if view == "sessions":
                        page.locator("#session-rows").scroll_into_view_if_needed()
                        shot(page, "mobile-session-table")
                page.locator('[data-view="alerts"]').first.evaluate("el => el.click()")
                page.locator("#alert-rows tr").first.wait_for()
                check("手机告警状态与来源可见", page.locator("#alert-rows td:nth-child(9)").first.is_visible())
                page.locator('[data-view="sessions"]').first.evaluate("el => el.click()")
                page.locator("#session-rows tr").first.wait_for()
                check("手机会话累计触发未被隐藏", page.locator("#session-rows td:nth-child(6)").first.is_visible())
                page.locator('[data-view="integrity"]').first.evaluate("el => el.click()")
                page.locator("#chain-rows tr").first.wait_for()
                check("手机证据链当前哈希可见", page.locator("#chain-rows td:nth-child(6)").first.is_visible())
                page.locator('[data-view="rules"]').first.evaluate("el => el.click()")
                page.locator("#rule-rows tr").first.wait_for()
                check("手机规则说明可见", page.locator("#rule-rows td:nth-child(5)").first.is_visible())

                page.locator('[data-replay="fixture-evidence-dedup"]').evaluate("el => el.click()")
                page.locator(".tl-hit [data-alert]").first.wait_for()
                no_page_overflow(page, "手机会话回放")
                shot(page, "mobile-replay")
                page.locator(".tl-hit [data-alert]").first.click()
                page.locator("#alert-drawer").wait_for(state="visible")
                page.wait_for_timeout(250)
                drawer_box = page.locator("#alert-drawer").bounding_box()
                check("手机告警抽屉完整位于视口内", drawer_box and drawer_box["x"] >= 0 and drawer_box["x"] + drawer_box["width"] <= 391, drawer_box)
                no_page_overflow(page, "手机告警抽屉")
                shot(page, "mobile-alert-drawer")
                page.keyboard.press("Escape")

                page.locator("#menu-btn").click()
                check("手机菜单打开并标记展开", page.locator("#menu-btn").get_attribute("aria-expanded") == "true" and page.locator("#sidebar").is_visible())
                check("手机菜单初始焦点在关闭按钮", page.evaluate("document.activeElement.id") == "menu-close")
                page.keyboard.press("Shift+Tab")
                check("手机菜单 Tab 焦点不逃逸", page.locator("#sidebar").evaluate("el => el.contains(document.activeElement)"))
                page.keyboard.press("Escape")
                check("手机菜单 Escape 关闭", page.locator("#menu-btn").get_attribute("aria-expanded") == "false")

                page.set_viewport_size({"width": 320, "height": 700})
                page.locator('[data-view="overview"]').first.evaluate("el => el.click()")
                page.wait_for_timeout(150)
                no_page_overflow(page, "320px 总览")
                shot(page, "mobile-320-overview")
                crumb_box = page.locator("#crumb-current").bounding_box()
                check("320px 顶栏当前页不换行", crumb_box and crumb_box["height"] <= 24, crumb_box)
                page.set_viewport_size({"width": 768, "height": 1024})
                page.wait_for_timeout(200)
                no_page_overflow(page, "平板总览")
                shot(page, "tablet-overview")
                unexpected_browser_errors = [item for item in browser_errors if "503" not in item]
                unexpected_http_failures = [item for item in http_failures if item["status"] != 503]
                check("无浏览器脚本或控制台错误", not unexpected_browser_errors, unexpected_browser_errors)
                check("无非预期 HTTP 错误", not unexpected_http_failures, unexpected_http_failures)
                check("无网络连接失败", not request_failures, request_failures)
                page.wait_for_timeout(250)
                context.close()
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            env.stop()
    result = {
        "scope": "local isolated synthetic frontend QA; no remote host or delivered credentials",
        "checks": checks,
        "browser_errors": unexpected_browser_errors,
        "http_failures": unexpected_http_failures,
        "request_failures": request_failures,
        "expected_fault_injection": [{"status": 503, "path": "/api/stats", "purpose": "验证刷新失败反馈"}],
        "viewport_coverage": ["1440x900", "768x1024", "390x844", "320x700"],
        "passed": all(item["passed"] for item in checks),
    }
    RESULT.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"RESULT {sum(x['passed'] for x in checks)}/{len(checks)} passed -> {RESULT}")
    if not result["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()



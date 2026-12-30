"""Canvas and assistant browser contracts against a temporary local site."""
import json
import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory

from agent_workbench import expect, login, site, sync_playwright


def exercise(browser):
    users = {"alice": (["admin"], secrets.token_hex(32), True)}
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "studio.sqlite"
        with site(False, database=db, users=users) as (_, _, conn):
            manifest = {"revision": 1, "points": {"temperature": {
                "type": "number", "unit": "°C", "access": "r", "min": -40, "max": 125,
            }}}
            with conn:
                conn.execute(
                    """INSERT INTO site_events(site_id,event_id,received_at_ms,kind,topic,payload)
                    VALUES('lab',1,1,'manifest','iota/v1/lab/sensor-01/manifest',?)""",
                    (json.dumps(manifest).encode(),),
                )
        with site(False, database=db, users=users) as (url, _, conn):
            page = browser.new_page(locale="zh-CN")
            errors = []
            page.set_default_timeout(5000)
            page.on("pageerror", lambda e: errors.append(str(e)))
            if dev := os.environ.get("IOTA_TEST_VITE"):
                page.route("**/api/**", lambda r: r.continue_(url=url + r.request.url.split(dev + "/")[1]))
            page.goto(dev or url)
            login(page, users["alice"][1])
            page.click("#devices-list summary")
            page.click("#devices-list .confirm-manifest")
            expect(page.locator("#connection-message")).to_contain_text("清单已确认")
            page.click("#studio-view")
            studio = page.locator("#studio-panel")
            studio.get_by_label("绑定点位").select_option("sensor-01/temperature")
            handle = studio.locator('[data-node="hot"] .st-handle')
            box = handle.bounding_box()
            page.mouse.move(box["x"] + 35, box["y"] + 30)
            page.mouse.down()
            page.mouse.move(box["x"] + 55, box["y"] + 120, steps=5)
            page.mouse.up()
            assert handle.bounding_box()["y"] > box["y"] + 70
            studio.get_by_label("触发分支").select_option("")
            expect(studio.locator("#studio-preview")).to_be_disabled()
            studio.get_by_label("hot.fire").click()
            studio.get_by_label("alarm.in").click()
            studio.locator("#studio-preview").click()
            expect(studio.locator(".st-player")).to_contain_text("高温触发")
            studio.get_by_text("下一步").click()
            expect(studio.locator(".st-player [role=status]")).to_contain_text("2 /")
            studio.get_by_text("自定义事件回放", exact=False).click()
            studio.get_by_text("填入重复报告样例").click()
            studio.get_by_text("回放输入").click()
            expect(studio.locator(".st-player details")).to_contain_text("忽略 1 份报告")
            studio.locator("#studio-save").click()
            share = studio.get_by_label("交给审批人复核的试跑引用")
            expect(share).to_be_visible()
            ref = json.loads(share.input_value())
            page.click("#flow-view")
            page.fill("#review-ref", json.dumps(ref))
            page.click("#review-form button")
            expect(page.locator("#approve-draft")).to_be_enabled()
            page.click("#assistant-view")
            assistant = page.locator("#assistant-panel")
            assistant.get_by_role("combobox", name="设备", exact=True).select_option("sensor-01")
            assistant.get_by_text("分析问题").click()
            expect(assistant.locator(".st-answer")).to_contain_text("设备快照")
            assistant.get_by_text("最近 1 小时读数变化如何？").click()
            assistant.get_by_text("分析问题").click()
            expect(assistant.locator(".st-answer")).to_contain_text("历史查询")
            assistant.get_by_text("生成高于 35 度持续 30 秒只告警的草稿").click()
            assistant.get_by_text("分析问题").click()
            expect(assistant.locator(".st-answer")).to_contain_text("仅试跑")
            assistant.get_by_text("确认保存为草稿").click()
            expect(assistant.locator(".st-answer [role=status]")).to_contain_text("已保存")
            for view in ["studio", "assistant"]:
                page.click("#" + view + "-view")
                page.set_viewport_size({"width": 360, "height": 780})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.close()
            assert errors == [], errors


if __name__ == "__main__":
    with sync_playwright() as playwright:
        chrome = playwright.chromium.launch(channel="chrome", headless=True)
        exercise(chrome)
        chrome.close()

"""Disposable end-to-end workbench checks. No broker, hardware or external services."""
import json
import math
import os
import secrets
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from agent_workbench import test_database, login, site


def seed(conn):
    start = int(time.time()*1000) - 3550000
    manifest = {"revision": 1, "points": {
        "temperature": {"type": "number", "access": "r", "unit": "°C", "min": -40, "max": 125},
        "fan_rpm": {"type": "number", "access": "r", "unit": "rpm", "min": 0}}}
    records = [(start, "manifest", manifest)]
    for index in range(115):
        now = start + 30000*index
        if index in (0, 62):
            boot = 1 if index == 0 else 2
            seq = 0
            records.append((now, "availability", {"online": True, "boot_id": boot}))
        if index == 53:
            records.append((now, "availability", {"online": False, "boot_id": boot}))
        if 53 <= index < 62:
            continue
        seq += 1
        value = round(35 + 5*math.sin(index/8) + 2*math.cos(index/3.3), 2)
        records.append((now, "report", {"boot_id":boot,"seq":seq,"revision":1,"sampled_at_ms":now,
                                       "values":{"temperature":value,"fan_rpm":round(500+25*value)}}))
    with conn.transaction():
        conn.cursor().executemany("""INSERT INTO site_events(site_id,event_id,received_at_ms,received_at,kind,topic,payload)
            VALUES('lab',%s,%s,to_timestamp(%s / 1000.0),%s,%s,%s)""", [(i,t,t,k,'iota/v1/lab/sensor-01/'+k,json.dumps(p).encode())
                                          for i,(t,k,p) in enumerate(records,1)])


def inspect(page, name):
    output = os.environ.get('IOTA_TEST_SCREENSHOTS')
    for width in [1440, 320, 820, 1280]:
        page.set_viewport_size({"width":width, "height":900})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (name, width)
        if name == 'history' and width == 1440:
            boxes = [entry.bounding_box() for entry in page.locator('.telemetry-chart').all()]
            assert len(boxes) == 2 and boxes[0]['y'] == boxes[1]['y']
        if output and width in (1440, 320):
            page.screenshot(path=str(Path(output)/f'{name}-{width}.png'))


def check(browser):
    users = {role:([role],secrets.token_hex(32),True) for role in ("admin","viewer")}
    with test_database() as db:
        with site(False, database=db, users=users) as (_, _, conn):
            seed(conn)
        with site(False, database=db, users=users) as (url, _, conn):
            page = browser.new_page(locale="zh-CN", viewport={"width":1280, "height":900})
            page.set_default_timeout(6000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(url)
            login(page,users['admin'][1])
            page.click("#devices-list summary")
            page.click(".confirm-manifest")
            expect(page.locator("#connection-message")).to_contain_text("清单已确认")
            page.get_by_role("button",name="查看 temperature 历史趋势").click()
            expect(page.locator("#history-target")).to_have_value("sensor-01/temperature")
            expect(page.locator(".telemetry-stats")).to_contain_text("106")
            page.select_option("#history-compare","sensor-01/fan_rpm")
            expect(page.locator(".telemetry-plot")).to_have_count(2)
            inspect(page, 'history')
            with page.expect_download() as dl:
                page.get_by_text("导出 CSV",exact=True).click()
            rows = dl.value.path().read_text().splitlines()
            assert len(rows) == 213 and 'sensor-01,temperature' in rows[1] and 'sensor-01,fan_rpm' in rows[-1]
            page.get_by_text("自定义",exact=True).click()
            page.locator("#history-panel input[type=datetime-local]").first.fill("2020-01-01T00:00")
            expect(page.locator("#history-panel")).to_contain_text("跨度最多 31 天")
            page.click("#rules-view")
            page.get_by_text("新增规则",exact=True).click()
            page.fill("#rule-id","offline-test")
            page.select_option("#rule-condition","offline")
            page.fill("[name=threshold]","5")
            page.get_by_text("保存规则",exact=True).click()
            expect(page.locator(".metric-rule")).to_contain_text('offline-test')
            page.get_by_text("静默 1 小时",exact=True).click()
            expect(page.locator(".metric-rule")).to_contain_text("解除静默")
            page.get_by_text("解除静默",exact=True).click()
            expect(page.locator(".metric-rule")).to_contain_text("静默 1 小时")
            page.click("#configuration-view")
            expect(page.locator('#configuration-panel')).to_contain_text("本站未启用远程采样配置")
            inspect(page,'configuration')
            page.click("#fleet-view")
            page.fill("#fleet-panel [name=device_id]","board-02")
            page.fill("#fleet-panel [name=group]","pilot")
            page.get_by_text("登记设备",exact=True).click()
            expect(page.locator(".fleet-secret")).to_be_visible()
            page.get_by_text("已保存，隐藏激活码").click()
            expect(page.locator(".fleet-secret")).to_have_count(0)
            page.click(".fleet-row summary")
            page.fill(".fleet-row [name=group]","group-2")
            page.get_by_text("更新分组",exact=True).click()
            expect(page.locator(".fleet-row summary")).to_contain_text("group-2")
            inspect(page,'fleet')
            page.click("#updates-view")
            expect(page.locator("#updates-panel")).to_contain_text("暂无版本包")
            expect(page.get_by_text("验签并入库",exact=True)).to_be_disabled()
            inspect(page,'updates')
            page.click("#assistant-view")
            panel=page.locator("#assistant-panel")
            panel.locator("select").nth(1).select_option('temperature')
            panel.locator("textarea").fill("最近 1 小时的温度变化如何")
            panel.locator('button[type=submit]').click()
            expect(panel.locator(".st-answer")).to_contain_text("106 个样本")
            panel.locator("summary").first.click()
            expect(panel.locator("pre").first).to_contain_text("sensor-01")
            inspect(page,'assistant')
            panel.locator("textarea").fill("立即发布并重启设备")
            panel.locator('button[type=submit]').click()
            expect(panel.locator("[role=alert]")).to_contain_text("无法执行")
            panel.locator("textarea").fill("生成高于 35 度持续 30 秒只告警的草稿")
            panel.locator('button[type=submit]').click()
            expect(panel.locator(".st-answer")).to_contain_text("仅试跑")
            assert conn.execute("SELECT count(*) FROM flow_drafts").fetchone() == (0,)
            page.click("#studio-view")
            page.locator(".st-inspector select").first.select_option("sensor-01/temperature")
            node=page.locator('[data-node="temp"] .st-handle')
            node.scroll_into_view_if_needed()
            box=node.bounding_box()
            x,y=box["x"]+40,box["y"]+25
            page.mouse.move(x,y)
            page.mouse.down()
            page.mouse.move(x+18,y+36,steps=8)
            page.mouse.up()
            assert abs(node.bounding_box()["x"]-box["x"]-18)<2
            page.click("#studio-preview")
            expect(page.locator(".st-player")).to_contain_text("逐步调试")
            page.get_by_text("下一步",exact=True).click()
            expect(page.locator(".st-player [role=status]")).to_contain_text("2 /")
            page.click("#studio-save")
            expect(page.locator("#studio-panel .message.success")).to_contain_text("已保存")
            assert conn.execute("SELECT count(*) FROM flow_drafts").fetchone() == (1,)
            assert conn.execute("SELECT count(*) FROM flow_releases").fetchone() == (0,)
            inspect(page,'studio')
            page.click("#rules-view")
            page.get_by_text("刷新",exact=True).first.click()
            expect(page.locator(".metric-rule")).to_contain_text("告警中",timeout=20000)
            expect(page.locator(".journal-row").first).to_contain_text("触发")
            inspect(page,'rules')
            page.locator('.metric-rule button').last.click()
            expect(page.locator('.metric-rule')).to_contain_text("已停用")
            page.click("#disconnect")
            login(page,users['viewer'][1])
            expect(page.locator('#studio-view')).to_be_hidden()
            page.click("#rules-view")
            expect(page.locator(".metric-rule")).to_contain_text("offline-test")
            expect(page.get_by_text("新增规则",exact=True)).to_have_count(0)
            page.click("#fleet-view")
            expect(page.locator('.fleet-row')).to_have_count(1)
            expect(page.locator('.fleet-actions')).to_have_count(0)
            page.click("#disconnect")
            assert not errors, errors
            page.close()
            print('passed history, CSV, offline alert, configuration, fleet, OTA gates, assistant, drag, draft, roles and narrow layouts')


if __name__ == '__main__':
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel='chrome',headless=True)
        try:
            check(chrome)
        finally:
            chrome.close()

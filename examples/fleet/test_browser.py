"""Exercise the embedded console with an isolated local fleet and no real device."""

import json
import unittest
from playwright.sync_api import sync_playwright, expect
from fleet import package, arch
from test_fleet import FleetTest


class Console(FleetTest):
    test_end_to_end = None
    test_install_once_without_activation = None

    def test_browser(self):
        d = self.board("test-01")
        binary = self.dir / "agent"
        binary.write_text("#!/bin/sh\nexit 0\n")
        signed = self.dir / "test.json"
        signed.write_text(json.dumps(package(binary, "v1", arch(), self.signer)))
        with sync_playwright() as playwright:
            chrome = playwright.chromium.launch(channel="chrome", headless=True)
            page = chrome.new_page()
            page.set_default_timeout(5000)
            page.goto(f"http://127.0.0.1:{self.port}/")
            page.fill("#token", self.admin)
            page.click("#connect")
            page.click("#fleet-view")
            screen = page.locator(".fleet-console")
            screen.locator("input[name=device_id]").fill("test-01")
            screen.locator("input[name=group]").fill("pilot")
            screen.locator("select[name=arch]").select_option(arch())
            screen.get_by_role("button", name="登记设备").click()
            code = screen.locator(".fleet-secret code").inner_text()
            screen.get_by_role("button", name="已保存，隐藏激活码").click()
            d.enroll(code)
            screen.get_by_role("button", name="刷新记录").click()
            expect(screen.get_by_text("已激活", exact=True)).to_be_visible()
            screen.locator("summary").click()
            page.set_viewport_size(dict(width=360, height=780))
            self.assertTrue(
                page.evaluate("document.documentElement.scrollWidth<=window.innerWidth")
            )
            page.click("#updates-view")
            screen.locator("input[type=file]").set_input_files(signed)
            screen.get_by_role("button", name="验签并入库").click()
            expect(screen.get_by_text("v1", exact=True)).to_be_visible()
            screen.locator("select").first.select_option("pilot")
            screen.locator("select").last.select_option("v1/" + arch())
            page.on("dialog", lambda d: d.accept())
            screen.get_by_role("button", name="安排升级").click()
            expect(screen.get_by_text("待领取", exact=True)).to_be_visible()
            self.assertEqual(d.update()["stage"], "healthy")
            screen.get_by_role("button", name="刷新记录").click()
            expect(screen.get_by_text("健康检查通过", exact=True)).to_be_visible()
            self.assertTrue(
                page.evaluate("document.documentElement.scrollWidth<=window.innerWidth")
            )
            page.click("#fleet-view")
            screen.locator("summary").click()
            screen.get_by_role("button", name="退役").click()
            expect(screen.get_by_text("已退役", exact=True)).to_be_visible()
            chrome.close()


if __name__ == "__main__":
    unittest.main(defaultTest="Console")

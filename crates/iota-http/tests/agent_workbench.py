"""Optional browser regression against a disposable site. Run after cargo build --workspace."""
import json
import os
import secrets
import signal
import socket
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import psycopg
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[3]
MINUTE = int(datetime(2026, 12, 28, 14, 30, tzinfo=timezone.utc).timestamp() * 1000)
QUEUE = "**/linux-agent/queue"
ALERTS = "**/linux-agent/alerts?*"


@contextmanager
def test_database():
    url = os.environ["IOTA_TIMESCALE_TEST_URL"]
    schema = "iota_test_web_" + secrets.token_hex(12)
    with psycopg.connect(url, autocommit=True) as owner:
        owner.execute(f"CREATE SCHEMA {schema}")
        try:
            separator = "&" if "?" in url else "?"
            yield f"{url}{separator}options=-csearch_path%3D{schema},public"
        finally:
            owner.execute(f"DROP SCHEMA {schema} CASCADE")


@contextmanager
def site(draft_read, agent_socket=None, *, handle=False, audit=True, database=None,
         actor="site-service", users=None, manage_accounts=False, session_ttl=None, security=None, control=None):
    database_scope = nullcontext(database) if database else test_database()
    with tempfile.TemporaryDirectory() as tmp, database_scope as db:
        with closing(socket.socket()) as sock:
            sock.bind(("127.0.0.1", 0))
            host, port = sock.getsockname()
        token = secrets.token_hex(32)
        env = {
            "IOTA_SITE_TOKEN": token,
            "IOTA_CONFIG_HTTP__ACTOR_ID": actor,
            "IOTA_CONFIG_HTTP__BIND": f"{host}:{port}",
            "IOTA_CONFIG_HTTP__DRAFT_READ": str(draft_read).lower(),
            "IOTA_CONFIG_HTTP__ALERT_HANDLE": str(handle).lower(),
            "IOTA_CONFIG_HTTP__AUDIT_READ": str(audit).lower(),
            "IOTA_TIMESCALE_URL": db,
        }
        if agent_socket:
            env["IOTA_CONFIG_LINUX_AGENT__ENABLED"] = "true"
            env["IOTA_CONFIG_LINUX_AGENT__SOCKET_PATH"] = str(agent_socket)
        if manage_accounts:
            env["IOTA_CONFIG_HTTP__MANAGE_ACCOUNTS"] = "true"
        if session_ttl is not None:
            env["IOTA_CONFIG_HTTP__SESSION_TTL_SECS"] = str(session_ttl)
        config = ROOT / "examples/site.toml"
        if users is not None or security is not None:
            settings = config.read_text()
            config = Path(tmp) / "users.toml"
            if security is not None:
                settings += "\n[http.security]\n"
                settings += "".join(f"{key} = {value}\n" for key, value in security.items())
            for number, (actor_id, (roles, secret, enabled)) in enumerate((users or {}).items()):
                key = f"IOTA_TEST_TOKEN_{number}"
                env[key] = secret
                settings += (f'\n[[http.users]]\nactor_id = "{actor_id}"\ntoken_env = "{key}"\n'
                             f'roles = {json.dumps(roles)}\nenabled = {str(enabled).lower()}\n')
            config.write_text(settings)
        process = subprocess.Popen(
            ["target/debug/iota", "serve", "--config", config], cwd=ROOT, env=env
        )
        try:
            deadline = time.monotonic() + 10
            while True:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("temporary site unavailable")
                try:
                    with socket.create_connection((host, port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.05)
            if control is not None:
                assert config.parent == Path(tmp)
                control.update(process=process, config=config)
            with psycopg.connect(db, autocommit=True) as conn:
                yield f"http://{host}:{port}/", token, conn
                assert conn.execute("SELECT count(*) FROM site_outbox").fetchone() == (0,)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise


def seed(conn, rows):
    with conn.transaction():
        conn.cursor().executemany(
            "INSERT INTO site_health_alerts(site_id,agent_id,code,occurred_at_ms,received_at) VALUES('lab',%s,%s,%s,now())",
            rows,
        )


def seed_windows(conn, windows, threshold=5):
    for first, last in windows:
        conn.execute(
            "INSERT INTO http_auth_history(site_id,first_at_ms,last_at_ms,failures,window_secs,"
            "alert_threshold,sources_json,other_failures) VALUES ('lab',%s,%s,%s,60,%s,'[]',%s)",
            (first, last, threshold, threshold, threshold))
        conn.execute(
            """INSERT INTO security_incidents(site_id,kind,reference,first_at_ms,opened_at_ms,
                   last_at_ms,occurrences,severity,ack_due_at_ms,next_escalation_at_ms,resolution_secs)
               SELECT 'lab','auth_failure',%s,%s,%s,%s,%s,'high',due,due,resolution
               FROM (SELECT %s::bigint + COALESCE(high_ack_secs,300)*1000 AS due,
                            COALESCE(resolution_secs,3600) AS resolution
                     FROM (VALUES (1)) s(x)
                     LEFT JOIN security_escalation_policy ON site_id='lab') policy""",
            (first, first, last, last, threshold, last))


def login(page, token, name="lab"):
    page.fill("#site-id", name)
    page.fill("#token", token)
    page.click("#connect")
    expect(page.locator("#token")).to_have_value("")


def check_devices(browser):
    """Exercise local filters and refresh with the same wire format as the HTTP contract test."""
    with site(False) as (url, token, _):
        page = browser.new_page(locale="zh-CN", timezone_id="UTC")
        page.set_default_timeout(5000)
        errors, requests = [], []
        page.on("pageerror", lambda error: errors.append(error))
        page.on("request", lambda req: requests.append(urlsplit(req.url).path))
        snapshot = json.loads((ROOT / "examples/devices.json").read_text())
        fan = snapshot["devices"][0]
        fan["online"] = False
        for i in range(21):
            snapshot["devices"].append({
                "site_id": "lab", "device_id": f"sensor-{i:02}", "manifest_revision": 1,
                "points": ["temperature"], "commands": [], "online": True, "boot_id": 1, "last_seq": None,
            })
        page.route("**/devices", lambda route: route.fulfill(json=snapshot))
        page.goto(url)
        page.click("#token-help")
        expect(page.locator("#help-dialog")).to_be_visible()
        page.click("#help-dialog button")
        page.click("#reveal-login-token")
        expect(page.locator("#token")).to_have_attribute("type", "text")
        login(page, "invalid")
        expect(page.locator("#connection-message")).to_contain_text("令牌无效")
        expect(page.locator("#token")).to_have_attribute("type", "password")
        login(page, token)
        page.click("#devices-view")
        rows = page.locator("#devices-list summary")
        expect(rows).to_have_count(20)
        expect(page.locator('[data-scope="pending"]')).to_be_hidden()
        page.click("#device-next")
        expect(rows).to_have_count(2)
        expect(page.locator("#device-page")).to_have_text("2 / 2")
        page.click("#device-prev")
        page.click('[data-scope="online"]')
        expect(page.locator("#device-count")).to_have_text("共 21 台设备")
        expect(rows.first).to_contain_text("暂无采样")
        page.fill("#device-search", "RPM")
        expect(page.locator("#device-empty")).to_contain_text("没有匹配")
        page.click("#clear-search")
        expect(page.locator("#device-search")).to_have_value("")
        page.select_option("#device-sort", "time")
        expect(rows.first).to_contain_text("fan-01")
        page.click('[data-scope="offline"]')
        page.fill("#device-search", "转速")
        expect(rows).to_have_count(1)
        expect(rows.first.locator(".reading small")).to_have_text("转速")
        page.fill("#device-search", "rpm")
        expect(rows).to_have_count(1)
        expect(rows).to_contain_text("2026-12-28 14:30:00")
        rows.first.click()
        detail = page.locator(".device[open] .device-detail")
        expect(detail).to_contain_text("离线前采样")
        expect(detail).to_contain_text("0 rpm")
        expect(detail.locator("dd").first).to_have_text("关")
        expect(detail.locator(".spark")).to_have_count(0)
        expect(page.locator(".rack-meter meter")).to_have_attribute("value", "21")
        expect(page.locator(".confirm-manifest")).to_have_count(0)
        for width in (320, 390, 820, 1250):
            page.set_viewport_size({"width": width, "height": 840})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        page.route("**/devices", lambda route: route.fulfill(status=503, json={}), times=1)
        page.click("#refresh-button")
        expect(page.locator("#device-message")).to_contain_text("保留上次快照")
        expect(detail).to_contain_text("0 rpm")
        stale = dict(fan, boot_id=9)
        page.route("**/devices", lambda route: route.fulfill(json={"devices": [stale]}), times=1)
        page.click("#refresh-button")
        expect(page.locator("#device-message")).to_contain_text("设备快照不一致")
        fan["last_report"]["values"]["rpm"] = 800
        fan["last_seq"] = fan["last_report"]["seq"] = 2
        page.select_option("#device-interval", "5")
        expect(detail).to_contain_text("800 rpm", timeout=9000)
        expect(page.locator("#device-message")).to_be_empty()
        expect(page.locator("#device-search")).to_have_value("rpm")
        trend = detail.locator(".spark")
        expect(trend).to_have_attribute("aria-label", "本次会话 2 个样本，最低 0，最高 800")
        page.select_option("#device-interval", "0")
        with page.expect_response("**/devices"):
            page.click("#refresh-button")
        expect(page.locator("#refresh-button")).to_be_enabled()
        expect(trend).to_have_attribute("aria-label", "本次会话 2 个样本，最低 0，最高 800")
        fan["boot_id"] = fan["last_report"]["boot_id"] = 9
        fan["last_seq"] = fan["last_report"]["seq"] = 1
        fan["last_report"]["values"]["rpm"] = 930
        page.click("#refresh-button")
        expect(detail).to_contain_text("930 rpm")
        expect(trend).to_have_count(0)
        page.click("#disconnect")
        expect(page.locator("#devices-list")).to_be_empty()
        expect(page.locator("#device-search")).to_have_value("")
        expect(page.locator("#device-interval")).to_have_value("0")
        assert not any(path.endswith(("/workbench", "/events")) for path in requests)
        assert not errors, errors
        page.close()
        print("passed login controls, read-only device paging, filters, refresh, narrow layouts and logout")


def queue_data(count, *, connected=True, stale=False):
    return {
        "site_id": "lab", "agent_id": "host-01", "enabled": True,
        "connected": connected, "stale": stale,
        "queue": None if count is None else {
            "boot_id": 7, "seq": 42, "pending_count": count, "capacity": 1024,
            "sampling_paused": count == 1024, "ack_timeout_ms": 5000,
            "oldest_pending_at_ms": MINUTE if count else None,
            "last_alert_at_ms": MINUTE + 59999,
            "reported_at_ms": MINUTE + 60000, "received_at_ms": MINUTE + 60008,
        },
    }


def check_history(page, conn):
    rows = page.locator("#alert-rows tr")
    expect(page.locator("#alert-message")).to_contain_text("暂无告警")
    seed(conn, [
        ("host-01", "disk_low", MINUTE + 59999),
        ("host-01", "agent_reconnected", MINUTE),
        ("host-01", "agent_disconnected", MINUTE),
        ("host-01", "disk_recovered", MINUTE - 4000),
        ("host-01", "agent_connected", MINUTE - 55000),
        ("host-02", "degraded", MINUTE - 90000),
    ])
    page.click("#refresh-alerts")
    expect(rows).to_have_count(6)
    rows.first.locator(".handling-link").click()
    expect(page.locator("#handling-form")).to_be_hidden()
    expect(page.locator("#audit-message")).to_contain_text("暂无处理记录")
    page.keyboard.press("Escape")
    page.fill("#alert-agent", "host-01")
    for selector in ("#alert-from", "#alert-to"):
        page.fill(selector, "2026-12-28T09:30")
    page.fill("#alert-limit", "2")
    page.click("#alert-filters [type=submit]")
    expect(rows).to_have_count(2)
    expect(rows.first).to_contain_text("09:30:59.999")
    expect(rows.last).to_contain_text("agent_reconnected")
    page.fill("#alert-code", "disk_low")  # unsubmitted edits must not change page two
    with page.expect_request(ALERTS) as request:
        page.click("#next-alerts")
    assert parse_qs(urlsplit(request.value.url).query) == {
        "include_handling": ["true"],
        "agent_id": ["host-01"], "from_ms": [str(MINUTE)], "to_ms": [str(MINUTE + 59999)],
        "limit": ["2"], "before_ms": [str(MINUTE)],
        "before_agent_id": ["host-01"], "before_code": ["agent_reconnected"],
    }
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("agent_disconnected")
    expect(page.locator("#next-alerts")).to_be_disabled()
    page.click("#prev-alerts")
    expect(rows).to_have_count(2)
    page.click("#next-alerts")
    expect(page.locator("#page-info")).to_contain_text("第 2 页")
    page.click("#refresh-alerts")
    expect(page.locator("#page-info")).to_contain_text("第 1 页")
    page.click("#alert-filters [type=submit]")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("disk_low")
    page.fill("#alert-from", "2026-12-28T09:31")
    page.click("#alert-filters [type=submit]")
    expect(page.locator("#alert-message")).to_contain_text("开始时间不能晚于")
    page.fill("#alert-from", "2026-03-08T02:30")
    page.click("#alert-filters [type=submit]")
    expect(page.locator("#alert-message")).to_contain_text("有效的本地时间")
    page.fill("#alert-from", "")
    page.fill("#alert-code", "missing")
    page.click("#alert-filters [type=submit]")
    expect(page.locator("#alert-message")).to_contain_text("没有符合条件")
    page.click("#alert-filters [type=reset]")
    expect(rows).to_have_count(6)


def check_queue(page):
    state = page.locator("#queue-state")
    expect(page.locator("#queue-connection")).to_have_text("未启用")
    data = queue_data(None)
    page.route(QUEUE, lambda route: route.fulfill(json=data))
    page.click("#refresh-queue")
    expect(state).to_have_text("等待快照")
    expect(page.locator("#queue-count")).to_have_text("—")
    data = queue_data(360)
    page.click("#refresh-queue")
    expect(page.locator("#queue-count")).to_have_text("360")
    expect(page.locator("#queue-count-label")).to_have_text("待回执 / 容量")
    page.click("#queue-details summary")
    expect(page.locator("#queue-sequence")).to_have_text("7 / 42")
    expect(page.locator("#queue-received")).to_contain_text("09:31:00.008")
    page.click("#queue-details summary")
    page.screenshot(path=ROOT / "target/agent-workbench.png", full_page=True)
    for width in [1101, 851, 701, 511, 390, 320]:
        page.set_viewport_size({"width": width, "height": 850})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
    page.emulate_media(color_scheme="dark")
    data = queue_data(1024)
    page.click("#refresh-queue")
    expect(page.locator("#queue-message")).to_contain_text("采样已暂停，收到站点入库回执")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert page.locator("#queue-capacity").evaluate("node => node.getClientRects().length === 1")
    page.screenshot(path=ROOT / "target/agent-workbench-mobile.png", full_page=True)
    page.emulate_media(color_scheme="light")
    page.set_viewport_size({"width": 1280, "height": 900})
    for connected in (False, True):
        data = queue_data(0, stale=True, connected=connected)
        page.click("#refresh-queue")
        expect(page.locator("#queue-connection")).to_have_text("在线" if connected else "离线")
        expect(state).to_have_text("快照已过期")
        expect(page.locator("#queue-count-label")).to_contain_text("上次")
    data = queue_data(0)
    expect(state).to_have_text("队列已清空", timeout=8000)  # actual 5-second poll
    page.route(QUEUE, lambda route: route.fulfill(status=500, json={}), times=1)
    page.click("#refresh-queue")
    expect(page.locator("#queue-body")).to_be_hidden()
    expect(page.locator("#queue-message")).to_contain_text("无法读取队列")
    expect(page.locator("#alert-rows tr")).to_have_count(6)
    page.click("#refresh-queue")
    expect(page.locator("#queue-body")).to_be_visible()
    page.route(ALERTS, lambda route: route.fulfill(status=500, json={}), times=1)
    page.click("#refresh-alerts")
    expect(page.locator("#alert-message")).to_contain_text("查询失败")
    expect(page.locator("#alert-rows tr")).to_have_count(6)
    expect(state).to_have_text("队列已清空")
    page.click("#refresh-alerts")
    expect(page.locator("#alert-message")).to_be_empty()


def check_edge_cases(page, conn):
    huge = 2**63 - 1
    literal = "<b>unexpected & code</b>"
    seed(conn, [("host-02", literal, huge), ("host-01", "degraded", huge)])
    page.fill("#alert-limit", "1")
    page.click("#alert-filters [type=submit]")
    expect(page.locator("#alert-rows")).to_contain_text(literal)
    expect(page.locator("#alert-rows b")).to_have_count(0)
    with page.expect_request(ALERTS) as request:
        page.click("#next-alerts")
    params = parse_qs(urlsplit(request.value.url).query)
    assert params["before_ms"] == [str(huge)] and params["before_code"] == [literal]
    expect(page.locator("#alert-rows")).to_contain_text("degraded")
    page.route(QUEUE, lambda route: route.fulfill(json={"enabled": True}), times=1)
    page.click("#refresh-queue")
    expect(page.locator("#queue-message")).to_contain_text("无法读取队列")
    page.route(ALERTS, lambda route: route.fulfill(json={"items": [None]}), times=1)
    page.click("#refresh-alerts")
    expect(page.locator("#alert-message")).to_contain_text("已保留")
    expect(page.locator("#alert-rows")).to_contain_text("degraded")


def check_handling(browser):
    """Exercise two independent sessions, including a committed POST whose response was lost."""
    with site(False, handle=True) as (url, token, conn):
        seed(conn, [("host-01", "disk_low", MINUTE), ("host-01", "degraded", MINUTE)])
        errors, writes = [], []
        pages = [browser.new_page(locale="zh-CN", viewport={"width": 1280, "height": 920}) for _ in range(2)]
        for tab in pages:
            tab.on("pageerror", lambda error: errors.append(error))
            tab.on("request", lambda req: writes.append(req) if req.method == "POST" else None)
            tab.goto(url)
            login(tab, token)
            expect(tab.locator("#flow-view")).to_be_hidden()
            tab.locator("#alert-rows tr").filter(has_text="disk_low").locator("button").click()
            expect(tab.locator("#audit-message")).to_contain_text("暂无处理记录")
            expect(tab.locator("#handling-status")).to_contain_text("待确认")
        page, stale = pages
        page.fill("#handling-note", "已接手，正在核对磁盘用量。")

        def lose_response(route):
            assert route.fetch().status == 200
            route.abort()

        page.route("**/linux-agent/alerts/actions", lose_response, times=1)
        page.click("#ack-alert")
        expect(page.locator("#handling-message")).to_contain_text("安全重试")
        page.click("#ack-alert")
        expect(page.locator("#handling-status")).to_have_text("已确认 · 修订 1")
        expect(page.locator("#audit-list li")).to_have_count(1)
        assert len(writes) == 2 and writes[0].post_data == writes[1].post_data
        stale.click("#ack-alert")
        expect(stale.locator("#handling-message")).to_contain_text("本次未写入")
        expect(stale.locator("#audit-list li")).to_have_count(1)
        stale.close()

        page.click("#resolve-alert")
        expect(page.locator("#handling-message")).to_contain_text("请填写")
        page.fill("#handling-note", "已定位到临时文件增长，正在核查保留策略。")
        page.click("#note-alert")
        expect(page.locator("#audit-list li")).to_have_count(2)
        expect(page.locator("#audit-list li").first).to_contain_text("site-service")
        page.screenshot(path=ROOT / "target/agent-handling.png")
        page.set_viewport_size({"width": 320, "height": 920})
        page.emulate_media(color_scheme="dark")
        assert page.locator("#handling-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
        page.screenshot(path=ROOT / "target/agent-handling-mobile.png")
        page.fill("#handling-note", "已核对恢复事件。<b>测试</b>")
        page.click("#resolve-alert")
        expect(page.locator("#handling-status")).to_have_text("已处理 · 修订 3")
        expect(page.locator("#handling-form")).to_be_hidden()
        expect(page.locator("#audit-list li")).to_have_count(3)
        expect(page.locator("#audit-list li").first).to_contain_text("<b>测试</b>")
        expect(page.locator("#audit-list b")).to_have_count(0)
        page.click("#close-handling")
        expect(page.locator("#audit-list li")).to_have_count(0)
        page.select_option("#alert-status", "resolved")
        page.click("#alert-filters [type=submit]")
        expect(page.locator("#alert-rows tr")).to_have_count(1)
        expect(page.locator(".handling-link")).to_have_text("已处理")
        page.route("**/linux-agent/alerts/audit?*", lambda r: r.fulfill(status=500, json={}), times=1)
        page.click(".handling-link")
        expect(page.locator("#audit-message")).to_contain_text("读取失败")
        page.click("#more-audit")
        expect(page.locator("#audit-list li")).to_have_count(3)
        page.click("#close-handling")
        page.select_option("#alert-status", "open")
        page.click("#alert-filters [type=submit]")
        expect(page.locator("#alert-rows")).to_contain_text("degraded")
        page.click(".handling-link")
        page.click("#ack-alert")
        expect(page.locator("#alert-rows tr")).to_have_count(0)
        for revision in range(2, 12):
            page.fill("#handling-note", f"进度 {revision}")
            page.click("#note-alert")
            expect(page.locator("#handling-status")).to_have_text(f"已确认 · 修订 {revision}")
        page.click("#more-audit")
        expect(page.locator("#audit-list li")).to_have_count(11)
        expect(page.locator("#audit-list li").last).to_contain_text("#1 · 确认告警")
        page.click("#close-handling")
        assert conn.execute(
            "SELECT action,revision,actor_id FROM site_health_alert_audit WHERE code='disk_low' ORDER BY revision"
        ).fetchall() == [(name, n, "site-service") for n, name in enumerate(("acknowledge", "note", "resolve"), 1)]
        assert all(req.url.endswith("/linux-agent/alerts/actions") for req in writes)
        assert not errors, errors
        page.close()
        print("passed alert handling, lost response, stale writer, status filters and audit pagination")

    with site(False, handle=True, audit=False) as (url, token, conn):
        seed(conn, [("host-01", "disk_low", 2**63 - 1)])
        page = browser.new_page()
        requests = []
        page.on("request", lambda req: requests.append(req))
        page.goto(url)
        login(page, token)
        page.click(".handling-link")
        page.click("#ack-alert")
        expect(page.locator("#handling-status")).to_have_text("已确认 · 修订 1")
        expect(page.locator("#audit-message")).to_contain_text("没有查看")
        assert all("/alerts/audit" not in req.url for req in requests)
        assert conn.execute("SELECT occurred_at_ms FROM site_health_alert_audit").fetchone() == (2**63 - 1,)
        page.close()
        print("passed handler without audit access and large timestamp identity")


def check_audit_restart(browser):
    """A new site process and a read-only actor must see the original author's entry."""
    with test_database() as database:
        with site(False, handle=True, database=database, actor="on-call") as (url, token, conn):
            seed(conn, [("host-01", "disk_low", MINUTE)])
            page = browser.new_page()
            page.goto(url)
            login(page, token)
            page.click(".handling-link")
            page.fill("#handling-note", "已接手，待排查")
            page.click("#ack-alert")
            expect(page.locator("#audit-list li")).to_have_count(1)
            original = page.locator("#audit-list li").inner_text()
            request_id = conn.execute("SELECT request_id FROM site_health_alert_audit").fetchone()[0]
            assert "on-call" in original and request_id in original and "已接手，待排查" in original
            page.close()
        with site(False, database=database, actor="auditor") as (url, token, conn):
            page = browser.new_page()
            page.goto(url)
            login(page, token)
            expect(page.locator("#actor-label")).to_have_text("auditor")
            expect(page.locator(".handling-link")).to_have_text("已确认")
            page.click(".handling-link")
            expect(page.locator("#handling-status")).to_have_text("已确认 · 修订 1")
            expect(page.locator("#handling-form")).to_be_hidden()
            expect(page.locator("#audit-list li")).to_have_count(1)
            assert page.locator("#audit-list li").inner_text() == original
            assert conn.execute("SELECT count(*) FROM site_health_alert_audit").fetchone() == (1,)
            page.close()
        print("passed site process restart and audit readback with a different read-only actor")


def check_users(browser):
    """A single process serves distinct users. Session data must never survive a switch."""
    users = {
        "first-shift": (["operator"], secrets.token_hex(32), True),
        "next-shift": (["operator", "auditor"], secrets.token_hex(32), True),
        "inspection": (["auditor"], secrets.token_hex(32), True),
        "watch": (["viewer"], secrets.token_hex(32), True),
        "author": (["editor"], secrets.token_hex(32), True),
        "review": (["approver"], secrets.token_hex(32), True),
        "release": (["publisher"], secrets.token_hex(32), True),
        "admin": (["admin"], secrets.token_hex(32), True),
        "retired": (["admin"], secrets.token_hex(32), False),
    }
    with site(True, handle=True, audit=True, users=users) as (url, legacy, conn):
        seed(conn, [("host-01", "disk_low", MINUTE)])
        errors, requests = [], []
        page, other = [browser.new_page(locale="zh-CN") for _ in range(2)]
        for tab in [page, other]:
            tab.set_default_timeout(5000)
            tab.on("pageerror", lambda error: errors.append(error))
            tab.on("request", lambda request: requests.append(request))
            tab.goto(url)

        def switch(actor):
            page.click("#disconnect")
            expect(page.locator("#actor-label")).to_be_empty()
            expect(page.locator("#role-label")).to_be_empty()
            expect(page.locator("#operations-rows tr")).to_have_count(0)
            expect(page.locator("#operations-actor")).to_have_value("")
            expect(page.locator("#alert-rows tr")).to_have_count(0)
            expect(page.locator("#handling-note")).to_have_value("")
            expect(page.locator("#audit-list li")).to_have_count(0)
            expect(page.locator("#flow-id")).to_have_value("cooling")
            expect(page.locator("#release-approval")).to_have_value("")
            login(page, users[actor][1])
            expect(page.locator("#actor-label")).to_have_text(actor)

        for invalid in [legacy, users["retired"][1]]:
            login(page, invalid)
            expect(page.locator("#connection-message")).to_contain_text("令牌无效")
        login(page, users["first-shift"][1])
        expect(page.locator("#role-label")).to_have_text("操作员")
        expect(page.locator("#flow-view")).to_be_hidden()
        expect(page.locator("#operations-view")).to_be_hidden()
        page.click(".handling-link")
        expect(page.locator("#audit-message")).to_contain_text("没有查看")
        page.fill("#handling-note", "交班待查")
        page.click("#ack-alert")
        expect(page.locator("#handling-status")).to_have_text("已确认 · 修订 1")
        [(operation_id,)] = conn.execute("SELECT id FROM operation_audit").fetchall()
        expect(page.locator("#handling-message")).to_contain_text(f"操作 #{operation_id}")
        page.click("#close-handling")

        login(other, users["next-shift"][1])
        expect(other.locator("#role-label")).to_contain_text("操作员")
        expect(other.locator("#role-label")).to_contain_text("审计员")
        other.click(".handling-link")
        expect(other.locator("#audit-list li")).to_contain_text("first-shift")
        other.fill("#handling-note", "已复核")
        other.click("#note-alert")
        expect(other.locator("#audit-list li")).to_have_count(2)
        other.fill("#handling-note", "已恢复")
        other.click("#resolve-alert")
        expect(other.locator("#audit-list li")).to_have_count(3)
        other.close()

        switch("inspection")
        expect(page.locator("#role-label")).to_have_text("审计员")
        page.click(".handling-link")
        expect(page.locator("#handling-form")).to_be_hidden()
        expect(page.locator("#audit-list li")).to_have_count(3)
        expect(page.locator("#audit-list li").first).to_contain_text("next-shift")
        expect(page.locator("#audit-list li").last).to_contain_text("first-shift")
        page.click("#close-handling")
        page.click("#operations-view")
        rows = page.locator("#operations-rows tr")
        expect(page.locator("#operations-rows")).to_contain_text("first-shift")
        expect(page.locator("#operations-rows")).to_contain_text("next-shift")
        expect(page.locator("#operations-rows")).to_contain_text("成功 · 200")
        page.screenshot(path=ROOT / "target/operations.png", full_page=True)
        page.set_viewport_size({"width": 320, "height": 860})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.screenshot(path=ROOT / "target/operations-mobile.png", full_page=True)
        page.set_viewport_size({"width": 1280, "height": 900})
        page.fill("#operations-actor", "next-shift")
        page.fill("#operations-limit", "1")
        page.click("#operations-filters [type=submit]")
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text("next-shift")
        page.fill("#operations-actor", "first-shift")
        with page.expect_request("**/audit/operations?*") as request:
            page.click("#next-operations")
        params = parse_qs(urlsplit(request.value.url).query)
        assert params["actor_id"] == ["next-shift"] and int(params["before_id"][0]) > 0
        expect(page.locator("#operations-info")).to_contain_text("第 2 页")
        expect(rows.first).to_contain_text("next-shift")
        page.click("#prev-operations")
        expect(page.locator("#operations-info")).to_contain_text("第 1 页")
        page.fill("#operations-actor", "missing")
        page.click("#operations-filters [type=submit]")
        expect(page.locator("#operations-message")).to_contain_text("没有符合条件")
        page.click("#operations-filters [type=reset]")
        expect(page.locator("#operations-rows")).to_contain_text("first-shift")
        page.fill("#operations-actor", "first-shift")

        before = len(requests)
        switch("watch")
        expect(page.locator("#operations-view")).to_be_hidden()
        expect(page.locator("#flow-view")).to_be_hidden()
        page.click(".handling-link")
        expect(page.locator("#handling-form")).to_be_hidden()
        expect(page.locator("#audit-message")).to_contain_text("没有查看")
        page.click("#close-handling")
        assert all("/audit" not in req.url and "/workbench" not in req.url for req in requests[before:])

        for actor, edit, approve, publish in [
            ("author", True, False, False), ("review", False, True, False),
            ("release", False, False, True), ("admin", True, True, True),
        ]:
            switch(actor)
            expect(page.locator("#devices-panel")).to_be_visible()
            page.click("#flow-view")
            expect(page.locator("#workspace")).to_be_visible()
            expect(page.locator("#accounts-view")).to_be_hidden()
            for selector, allowed in [("#compose-panel", edit), ("#approve-draft", approve),
                                      ("#publish-panel", publish), ("#operations-view", actor == "admin")]:
                assert page.locator(selector).is_visible() == allowed, (actor, selector)
            if edit:
                page.fill("#flow-id", "private-editor-value")
                page.click("#agent-view")
                page.click("#flow-view")
                expect(page.locator("#flow-id")).to_have_value("private-editor-value")
            if publish:
                page.fill("#release-approval", "private-approval")
        page.set_viewport_size({"width": 320, "height": 860})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.click("#operations-view")
        expect(page.locator("#operations-rows")).to_contain_text("next-shift")
        page.route("**/audit/operations?*", lambda r: r.fulfill(status=403, json={}), times=1)
        page.click("#refresh-operations")
        expect(page.locator("#login")).to_be_visible()
        expect(page.locator("#operations-rows tr")).to_have_count(0)
        expect(page.locator("#connection-message")).to_contain_text("权限")
        assert all(secret not in req.url for req in requests for _, secret, _ in users.values())
        assert page.evaluate("!localStorage.length && !sessionStorage.length")
        assert not errors, errors
        page.close()
        print("passed concurrent users, grant isolation, switching, cross-actor audit and permissions")


def check_workflow_users(browser):
    """Drive an alert-only draft through separate editor, approver and publisher sessions."""
    users = {
        "author": (["editor"], secrets.token_hex(32), True),
        "review": (["approver"], secrets.token_hex(32), True),
        "release": (["publisher"], secrets.token_hex(32), True),
        "inspection": (["auditor"], secrets.token_hex(32), True),
    }
    with test_database() as database:
        # On restart the site restores a single synthetic read-only capability.
        with site(False, database=database, users=users) as (_, _, conn):
            manifest = {"revision": 1, "points": {"temperature": {
                "type": "number", "unit": "°C", "access": "r", "min": -40, "max": 125,
            }}}
            with conn.transaction():
                conn.execute(
                    """INSERT INTO site_events(site_id,event_id,received_at_ms,received_at,kind,topic,payload)
                       VALUES('lab',1,1,to_timestamp(0.001),'manifest','iota/v1/lab/sensor-01/manifest',%s)""",
                    (json.dumps(manifest).encode(),),
                )
        with site(False, database=database, users=users) as (url, _, conn):
            page = browser.new_page(locale="zh-CN")
            page.set_default_timeout(5000)
            errors = []
            page.on("pageerror", lambda error: errors.append(error))
            page.goto(url)

            def connect(actor):
                login(page, users[actor][1])
                expect(page.locator("#actor-label")).to_have_text(actor)
                expect(page.locator("#share-ref")).to_have_value("")
                expect(page.locator("#review-ref")).to_have_value("")
                expect(page.locator("#release-approval")).to_have_value("")

            connect("release")
            page.click('[data-scope="pending"]')
            expect(page.locator("#devices-list summary")).to_have_count(1)
            page.click('[data-scope="all"]')
            page.click("#devices-list summary")
            page.click("#devices-list .confirm-manifest")
            expect(page.locator("#connection-message")).to_contain_text("清单已确认")
            expect(page.locator("#devices-list .device-detail")).to_contain_text("已确认")
            page.click("#disconnect")

            connect("author")
            run = {
                "site_id": "lab", "flow_id": "test", "revision": 3, "run_id": "run-test",
                "state": "running", "last_event_id": 52, "trigger_event_id": 2,
                "started_at_ms": 0, "command_ids": [],
                "path": [{"at_ms": n, "node_id": "temp", "port": "in", "reason": "received graph input"}
                         for n in range(51)],
            }
            page.route("**/runs", lambda route: route.fulfill(json=[run]), times=1)
            page.click("#flow-view")
            expect(page.locator("#runs-list summary")).to_contain_text("运行中")
            page.click("#runs-list summary")
            expect(page.locator("#runs-list li")).to_have_count(50)
            page.click("#runs-list button")
            expect(page.locator("#runs-list li")).to_have_count(51)
            expect(page.locator("#runs-list button")).to_be_hidden()
            page.click("#refresh-runs")
            expect(page.locator("#runs-list")).to_contain_text("尚无运行记录")
            expect(page.locator("#review-form")).to_be_hidden()
            page.click("#alert-only")
            page.click("#compose-form button")
            expect(page.locator("#compose-message")).to_contain_text("草稿已生成")
            ref = page.locator("#share-ref").input_value()
            candidate = json.loads(ref)
            assert candidate["revision"] == 1 and candidate["report_id"]
            page.click("#disconnect")

            connect("review")
            page.click("#flow-view")
            expect(page.locator("#compose-panel")).to_be_hidden()
            page.click("#load-drafts")
            expect(page.locator("#draft-list")).to_contain_text("尚无持久化草稿")
            for invalid, hint in [("bad-json", "完整"), (json.dumps(dict(candidate, revision=2)), "已变化")]:
                page.fill("#review-ref", invalid)
                page.click("#review-form button")
                expect(page.locator("#draft-message")).to_contain_text(hint)
                expect(page.locator("#approve-draft")).to_be_disabled()
            page.fill("#review-ref", ref)
            page.click("#review-form button")
            expect(page.locator("#draft-message")).to_contain_text("试跑完成")
            expect(page.locator("#review-results summary").first).to_contain_text("未到终态")
            page.locator("#review-results summary").first.click()
            expect(page.locator("#review-results .trace-path").first).to_be_visible()
            page.click("#review-source summary")
            expect(page.locator("#draft-diff")).to_contain_text("cooling_threshold")
            page.click("#review-source summary")
            expect(page.locator("#approve-draft")).to_be_enabled()
            page.screenshot(path=ROOT / "target/workflow-review.png", full_page=True)
            page.click("#approve-draft")
            expect(page.locator("#draft-message")).to_contain_text("已审批")
            approval = page.locator("#draft-message").inner_text().split("审批 ID ")[1]
            expect(page.locator("#publish-panel")).to_be_hidden()
            page.click("#disconnect")

            connect("release")
            page.click("#flow-view")
            page.fill("#release-flow", "cooling")
            page.fill("#release-approval", approval)
            page.click("#publish-draft")
            expect(page.locator("#publish-message")).to_contain_text("已发布")
            expect(page.locator("#active-flow")).to_contain_text("cooling")
            page.click("#pause-flow")
            expect(page.locator("#active-flow")).to_contain_text("已暂停")
            page.click("#resume-flow")
            expect(page.locator("#active-flow")).to_contain_text("已启用")
            page.click("#disconnect")
            connect("inspection")
            page.click("#operations-view")
            expect(page.locator("#operations-rows")).to_contain_text("flow.pause")
            expect(page.locator("#operations-rows")).to_contain_text("flow.resume")
            expect(page.locator("#operations-rows")).to_contain_text("flow.publish")
            expect(page.locator("#operations-rows")).to_contain_text("approval.grant")
            assert conn.execute("SELECT owner_id FROM flow_drafts").fetchall() == [("author",)]
            assert conn.execute(
                "SELECT actor_id FROM approval_audit ORDER BY audit_id"
            ).fetchall() == [("review",), ("release",)]
            assert conn.execute("SELECT published_by,approval_id FROM flow_releases").fetchall() == [
                ("release", approval)
            ]
            assert not errors, errors
            page.close()
            print("passed read-only fixture, cross-user review, stale handoff, approval, release and audit")


def check_user_rotation(browser):
    """The same actor may have different grants over time. Keep the original decision."""
    keys = [secrets.token_hex(32) for _ in range(4)]
    users = {
        "on-call": (["operator"], keys[0], True),
        "leaver": (["admin"], keys[1], True),
        "auditor": (["auditor"], keys[2], True),
    }
    with test_database() as database:
        with site(False, database=database, users=users) as (url, _, conn):
            seed(conn, [("host-01", "disk_low", MINUTE)])
            page = browser.new_page()
            page.goto(url)
            login(page, keys[1])
            expect(page.locator("#role-label")).to_have_text("管理员")
            page.click("#disconnect")
            login(page, keys[0])
            page.click(".handling-link")
            page.click("#ack-alert")
            expect(page.locator("#handling-status")).to_have_text("已确认 · 修订 1")
            page.close()

        users["on-call"] = (["viewer"], keys[3], True)
        users["leaver"] = (["admin"], keys[1], False)
        with site(False, database=database, users=users) as (url, legacy, conn):
            page = browser.new_page()
            page.goto(url)
            for invalid in [keys[0], keys[1], legacy]:
                login(page, invalid)
                expect(page.locator("#connection-message")).to_contain_text("令牌无效")
            login(page, keys[3])
            expect(page.locator("#role-label")).to_have_text("查看者")
            page.click(".handling-link")
            expect(page.locator("#handling-form")).to_be_hidden()
            # Exercise server-side revocation even if a stale client still offers the action.
            result = page.evaluate("""async token => {
                const response = await fetch("/api/v1/sites/lab/linux-agent/alerts/actions", {
                    method: "POST", headers: {Authorization: "Bearer " + token,
                        "Content-Type": "application/json"}, body: "{}"
                });
                return response.status;
            }""", keys[3])
            assert result == 403
            page.click("#close-handling")
            page.click("#disconnect")
            login(page, keys[2])
            page.click("#operations-view")
            rows = page.locator("#operations-rows tr")
            expect(rows).to_have_count(2)
            for row, role, outcome in [(rows.first, "查看者", "拒绝 · 403"),
                                       (rows.last, "操作员", "成功 · 200")]:
                expect(row).to_contain_text("on-call")
                expect(row).to_contain_text(role)
                expect(row).to_contain_text(outcome)
            assert conn.execute("SELECT actor_id FROM site_health_alert_audit").fetchall() == [("on-call",)]
            page.close()
    print("passed restart, credential rotation, disabled account, demotion and original role audit")


def check_session_security(browser):
    """Login creates a distinct session. Revoking it leaves the parent and other tabs usable."""
    users = {"manager": (["admin"], secrets.token_hex(32), True),
             "observer": (["viewer"], secrets.token_hex(32), True)}
    with site(False, users=users, manage_accounts=True) as (url, _, conn):
        pages = [browser.new_page(locale="zh-CN") for _ in range(3)]
        admin, first, second = pages
        errors = []
        for page in pages:
            page.on("pageerror", lambda error: errors.append(error))
            page.goto(url)
        for _ in range(5):
            login(admin, "invalid")
            expect(admin.locator("#connection-message")).to_contain_text("令牌无效")
        for page, actor in zip(pages, ["manager", "observer", "observer"]):
            login(page, users[actor][1])
            page.click("#security-view")
            expect(page.locator("#session-list")).to_contain_text("当前会话")
            expect(page.locator("#credential-deadline")).to_contain_text("个人令牌到期")
        expect(admin.locator("#auth-alerts-list")).to_contain_text("5 次认证失败")
        expect(admin.locator("#auth-alerts-list")).to_contain_text("127.0.0.1 · 5 次")
        expect(admin.locator("#policy-token")).to_have_text("30 天")
        expect(admin.locator("#policy-session")).to_have_text("8 小时")
        expect(second.locator("#auth-alerts")).to_be_hidden()
        expect(second.locator("#session-list li")).to_have_count(2)
        expect(second.locator("#session-list")).not_to_contain_text("manager")
        admin.click("#refresh-security")
        expect(admin.locator("#session-list li")).to_have_count(3)
        expect(admin.locator("#auth-alerts-list")).to_contain_text("5 次认证失败")
        admin.screenshot(path=ROOT / "target/security.png", full_page=True)
        admin.set_viewport_size({"width": 320, "height": 860})
        assert admin.evaluate("document.documentElement.scrollWidth <= innerWidth")
        admin.screenshot(path=ROOT / "target/security-mobile.png", full_page=True)
        admin.on("dialog", lambda dialog: dialog.accept())
        admin.locator("#session-list li").filter(has_text="observer").last.locator("button").click()
        expect(admin.locator("#security-message")).to_contain_text("已撤销")
        expect(first.locator("#login")).to_be_visible(timeout=7000)
        expect(first.locator("#session-list")).to_be_empty()
        second.click("#refresh-security")
        expect(second.locator("#session-list li")).to_have_count(1)
        second.click("#disconnect")
        expect(second.locator("#login")).to_be_visible()
        assert conn.execute("SELECT count(*) FROM http_sessions WHERE revoked_at_ms IS NULL").fetchone() == (1,)
        login(first, users["observer"][1])
        expect(first.locator("#actor-label")).to_have_text("observer")
        for page in pages:
            assert page.evaluate("!localStorage.length && !sessionStorage.length")
            page.close()
        assert not errors, errors
    print("passed managed session isolation, revoke, logout, re-login and scoped auth alerts")


def check_auth_policy(browser):
    """Untrusted forwarded addresses cannot change the site's direct peer or its retry budget."""
    users = {"manager": (["admin"], secrets.token_hex(32), True),
             "audit": (["auditor"], secrets.token_hex(32), True),
             "observer": (["viewer"], secrets.token_hex(32), True)}
    policy = {"window_secs": 4, "alert_threshold": 2, "source_limit": 3}
    with site(False, users=users, manage_accounts=True, security=policy, session_ttl=600) as (url, _, conn):
        page = browser.new_page(locale="zh-CN")
        errors, requests = [], []
        page.on("pageerror", lambda error: errors.append(error))
        page.on("request", lambda req: requests.append(req.url))
        page.goto(url)
        page.set_default_timeout(7000)
        for address in ["192.0.2.1", "192.0.2.2", "192.0.2.3"]:
            status = page.evaluate("""async address => {
                const response = await fetch("/api/v1/sites/lab/me", {
                    headers: {Authorization: "Bearer invalid", Forwarded: "for=" + address,
                              "X-Forwarded-For": address}
                });
                return response.status;
            }""", address)
            assert status == 401
        login(page, users["audit"][1])
        expect(page.locator("#connection-message")).to_contain_text("当前来源认证失败过多")
        expect(page.locator("#connect")).to_be_disabled()
        expect(page.locator("#connect")).to_contain_text("秒后可重试")
        expect(page.locator("#token")).to_be_disabled()
        expect(page.locator("#connect")).to_be_enabled(timeout=7000)
        expect(page.locator("#token")).to_be_enabled()
        expect(page.locator("#token")).to_have_value("")
        assert conn.execute("SELECT count(*) FROM http_sessions").fetchone() == (0,)
        assert sum(url.endswith("/me") for url in requests) == 4
        login(page, users["audit"][1])
        page.click("#security-view")
        expect(page.locator("#policy-threshold")).to_have_text("4 秒内 2 次失败")
        expect(page.locator("#policy-limit")).to_have_text("4 秒内 3 次失败")
        expect(page.locator("#policy-session")).to_have_text("10 分钟")
        alerts = page.locator("#auth-alerts-list")
        expect(alerts).to_contain_text("3 次认证失败")
        expect(alerts).to_contain_text("127.0.0.1 · 3 次")
        expect(alerts).not_to_contain_text("192.0.2.")
        expect(alerts).to_contain_text("当时阈值 4 秒内 2 次失败")
        # An already-connected tab can also encounter the same IP's limit.
        page.route("**/sessions", lambda route: route.fulfill(
            status=429, headers={"Retry-After": "1"}, json={"error": {"code": "rate_limited"}}
        ), times=1)
        page.click("#refresh-security")
        expect(page.locator("#login")).to_be_visible()
        expect(page.locator("#connection-message")).to_contain_text("核对有效会话")
        expect(page.locator("#session-list")).to_be_empty()
        expect(page.locator("#policy-limit")).to_be_empty()
        expect(alerts).to_be_empty()
        expect(page.locator("#connect")).to_be_enabled()
        previous = sum(url.endswith("/auth/alerts") for url in requests)
        login(page, users["observer"][1])
        page.click("#security-view")
        expect(page.locator("#session-list")).to_contain_text("当前会话")
        expect(page.locator("#auth-alerts")).to_be_hidden()
        assert sum(url.endswith("/auth/alerts") for url in requests) == previous
        assert not errors, errors
        page.close()
    print("passed direct peer attribution, policy readback, limited login, recovery and audit visibility")


def check_security_incidents(browser):
    """Persistent incident history, permissions, safe retry and competing operators."""
    users = {"manager": (["admin"], secrets.token_hex(32), True),
             "on-call": (["operator", "auditor"], secrets.token_hex(32), True),
             "audit": (["auditor"], secrets.token_hex(32), True),
             "observer": (["viewer"], secrets.token_hex(32), True)}
    with site(False, users=users, manage_accounts=True) as (url, _, conn):
        # The adapter commits the threshold crossing and incident in one transaction.
        past = int(time.time() * 1000) - 3600000
        with conn.transaction():
            seed_windows(conn, [(past + i * 60000, past + i * 60000 + 1000) for i in range(7)])
            conn.execute(
                "INSERT INTO http_auth_notifications(site_id,first_at_ms,destination,triggered_at_ms,"
                "due_at_ms,attempts,auth_start) VALUES('lab',%s,%s,%s,%s,2,%s)",
                (past, "b"*64, past + 1000, past + 2000, past))
            conn.execute(
                "INSERT INTO security_incidents(site_id,kind,reference,first_at_ms,last_at_ms,occurrences,"
                "recovered_at_ms,opened_at_ms,severity,ack_due_at_ms,next_escalation_at_ms) "
                "VALUES('lab','archive_failure',NULL,%s,%s,2,%s,%s,'high',%s,%s)",
                (past, past + 1200, past + 2400, past, past + 300000, past + 300000))
        # Wait for the actual background sweep, without moving the host clock.
        deadline = time.monotonic() + 10
        while conn.execute("SELECT count(*) FROM security_incidents WHERE escalated_at_ms IS NOT NULL").fetchone() != (8,):
            assert time.monotonic() < deadline
            time.sleep(0.05)
        errors, writes, reads = [], [], []
        page, stale = [browser.new_page(locale="zh-CN") for _ in range(2)]
        for tab, actor in [(page, "on-call"), (stale, "manager")]:
            tab.on("pageerror", lambda error: errors.append(error))
            tab.on("request", lambda r: (reads if r.method == "GET" else writes).append(r)
                   if "/security/" in r.url else None)
            tab.goto(url)
            login(tab, users[actor][1])
            tab.click("#security-view")
            expect(tab.locator("#notify-total")).to_have_text("1")
            expect(tab.locator("#notify-paused")).to_have_text("1")
            expect(tab.locator("#notify-retried")).to_have_text("1 条 / 2 次")
            expect(tab.locator("#archive-failures")).to_have_text("0 次")
            expect(tab.locator("#escalation-high")).to_have_text("高危确认 · 5 分钟")
            expect(tab.locator("#escalation-warning")).to_have_text("警告确认 · 15 分钟")
            expect(tab.locator("#escalation-resolution")).to_have_text("确认后结案 · 1 小时")
            expect(tab.locator("#escalation-notify")).to_have_text("升级通知 · 未启用")
            expect(tab.locator("#stats-total")).to_have_text("8")
            expect(tab.locator("#stats-open")).to_have_text("8")
            expect(tab.locator("#stats-ack-overdue")).to_have_text("8")
            expect(tab.locator("#stats-ack-time")).to_have_text("—")
            expect(tab.locator("#incidents-list li")).to_have_count(6)
            expect(tab.locator("#incidents-list li").first).to_contain_text("自动归档失败")
            expect(tab.locator("#incidents-list li").first).to_contain_text("已恢复")
            expect(tab.locator("#incidents-list li").first).to_contain_text("待确认")
            expect(tab.locator("#incidents-list li").first).to_contain_text("确认超时升级")
            tab.select_option("#incidents-severity", "high")
            expect(tab.locator("#incidents-message")).to_contain_text("暂无符合条件的记录")
            tab.select_option("#incidents-severity", "critical")
            expect(tab.locator("#incidents-list li").first).to_contain_text("紧急")
            tab.select_option("#incidents-escalated", "true")
            expect(tab.locator("#incidents-list li")).to_have_count(6)
            tab.click("#next-incidents")
            expect(tab.locator("#incidents-list li")).to_have_count(2)
            expect(tab.locator("#incidents-info")).to_contain_text("第 2 页")
            filters = parse_qs(urlsplit(next(req.url for req in reversed(reads)
                                           if "/incidents?" in req.url and "before_id=" in req.url)).query)
            assert filters["severity"] == ["critical"] and filters["escalated"] == ["true"]
            tab.click("#prev-incidents")
            expect(tab.locator("#incidents-list li")).to_have_count(6)
            tab.locator("#incidents-list button").first.click()
            expect(tab.locator("#handling-heading")).to_have_text("安全事件详情")
            expect(tab.locator("#audit-message")).to_contain_text("暂无处理记录")
        page.fill("#handling-note", "开始核对来源。")
        # Restore a backgrounded tab with the handling dialog open.
        with page.expect_response("**/security/status"):
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator("#handling-note")).to_have_value("开始核对来源。")

        def lose_response(route):
            assert route.fetch().status == 200
            route.abort()

        page.route("**/security/incidents/*/actions", lose_response, times=1)
        page.click("#ack-alert")
        expect(page.locator("#handling-message")).to_contain_text("安全重试")
        page.click("#ack-alert")
        expect(page.locator("#handling-status")).to_have_text("已确认 · 修订 1")
        expect(page.locator("#audit-list li")).to_have_count(1)
        assert len(writes) == 2 and writes[0].post_data == writes[1].post_data
        assert set(writes[0].post_data_json) == {"action", "note", "request_id", "expected_revision"}
        stale.click("#ack-alert")
        expect(stale.locator("#handling-message")).to_contain_text("本次未写入")
        expect(stale.locator("#audit-list")).to_contain_text("on-call")
        stale.close()
        page.fill("#handling-note", "已联系值班人员")
        page.click("#note-alert")
        expect(page.locator("#handling-message")).to_contain_text("修订 2")
        page.fill("#handling-note", "已确认处理。<i>备注</i>")
        page.click("#resolve-alert")
        expect(page.locator("#handling-form")).to_be_hidden()
        expect(page.locator("#audit-list li")).to_have_count(3)
        expect(page.locator("#audit-list i")).to_have_count(0)
        expect(page.locator("#duty-form")).to_be_hidden()
        page.click("#close-handling")
        expect(page.locator("#stats-resolved")).to_have_text("1")
        expect(page.locator("#stats-ack-time")).not_to_have_text("—")
        expect(page.locator("#stats-resolution-time")).not_to_have_text("—")
        expect(page.locator("#stats-ack-overdue")).to_have_text("8")
        page.select_option("#incidents-status", "resolved")
        expect(page.locator("#incidents-list li")).to_have_count(1)
        expect(page.locator("#incidents-list")).to_contain_text("已处理")
        page.click("#operations-view")
        expect(page.locator("#operations-rows")).to_contain_text("处置安全事件")
        expect(page.locator("#operations-rows")).to_contain_text("409")
        page.click("#disconnect")
        login(page, users["audit"][1])
        page.click("#security-view")
        expect(page.locator("#incidents-access")).to_contain_text("仅查看")
        expect(page.locator("#incidents-status")).to_have_value("")
        expect(page.locator("#incidents-severity")).to_have_value("")
        expect(page.locator("#incidents-escalated")).to_have_value("")
        page.locator("#incidents-list button").last.click()
        expect(page.locator("#handling-form")).to_be_hidden()
        page.click("#close-handling")
        page.locator("#incidents-list button").first.click()
        expect(page.locator("#audit-list li")).to_have_count(3)
        expect(page.locator("#audit-list")).to_contain_text("on-call")
        page.click("#close-handling")
        page.route("**/security/status", lambda r: r.fulfill(status=503, json={}), times=1)
        page.click("#refresh-security")
        expect(page.locator("#security-status-message")).to_contain_text("无法读取")
        expect(page.locator("#notify-total")).to_be_empty()
        expect(page.locator("#escalation-high")).to_be_empty()
        page.click("#refresh-security")
        expect(page.locator("#notify-total")).to_have_text("1")
        page.click("#disconnect")
        expect(page.locator("#login")).to_be_visible()
        for name in ["incidents-list", "policy-audit-list", "notify-total", "notify-dead", "dead-letters-list", "audit-list"]:
            expect(page.locator("#" + name)).to_be_empty()
        previous = len(reads)
        login(page, users["observer"][1])
        page.click("#security-view")
        expect(page.locator("#session-list")).to_contain_text("当前会话")
        for section in ["incidents", "policy-audit", "security-status", "dead-letters", "incident-stats"]:
            expect(page.locator("#" + section)).to_be_hidden()
        assert len(reads) == previous and len(writes) == 5
        assert conn.execute(
            "SELECT action,actor_id FROM security_incident_audit ORDER BY revision"
        ).fetchall() == [(action, "on-call") for action in ["acknowledge", "note", "resolve"]]
        assert not errors, errors
        page.close()
    print("passed security queue, incident paging, safe retry, conflict, audit, read-only and logout")


def check_incident_assignment(browser):
    """Assignment is audited independently and never acknowledges the incident."""
    users = {"manager": (["admin"], secrets.token_hex(32), True),
             "on-call": (["operator", "auditor"], secrets.token_hex(32), True),
             "audit": (["auditor"], secrets.token_hex(32), True),
             "operator": (["operator"], secrets.token_hex(32), True)}
    with site(False, users=users, manage_accounts=True) as (url, _, conn):
        hour = 3600000
        now = int(time.time() * 1000)
        with conn.transaction():
            seed_windows(conn, [(now - age, now - age + 1000) for age in (48 * hour, 60000)])
        page, stale = [browser.new_page(locale="zh-CN") for _ in range(2)]
        errors, changes, lookups = [], [], []
        for tab, actor in [(page, "on-call"), (stale, "manager")]:
            tab.on("pageerror", lambda error: errors.append(error))
            tab.on("request", lambda req: lookups.append(req) if req.url.endswith("/on-call")
                   else changes.append(req) if req.method == "POST" and req.url.endswith("/assignments") else None)
            tab.goto(url)
            login(tab, users[actor][1])
            tab.click("#security-view")
            expect(tab.locator("#stats-total")).to_have_text("2")
            tab.select_option("#stats-window", "1")
            expect(tab.locator("#stats-total")).to_have_text("1")
            expect(tab.locator("#stats-unassigned")).to_have_text("1")
            tab.select_option("#incidents-assignment", "unassigned")
            expect(tab.locator("#incidents-list li")).to_have_count(2)
            tab.locator("#incidents-list button").first.click()
            expect(tab.locator("#duty-current")).to_contain_text("未分派")
            expect(tab.locator("#duty-person option")).to_have_count(3)
            expect(tab.locator("#duty-history-message")).to_have_text("暂无分派记录。")
            expect(tab.locator("#assign-incident")).to_be_disabled()

        def lose_response(route):
            assert route.fetch().status == 200
            route.abort()

        page.set_viewport_size({"width": 320, "height": 860})
        page.fill("#handling-note", "交接前已核对记录")
        page.route("**/security/incidents/*/assignments", lose_response, times=1)
        page.select_option("#duty-person", "on-call")
        page.click("#assign-incident")
        expect(page.locator("#duty-message")).to_contain_text("安全重试")
        page.click("#assign-incident")
        expect(page.locator("#duty-current")).to_have_text("on-call · 分派修订 1")
        expect(page.locator("#handling-note")).to_have_value("交接前已核对记录")
        expect(page.locator("#handling-status")).to_have_text("待确认 · 修订 0")
        assert len(changes) == 2 and changes[0].post_data == changes[1].post_data
        assert set(changes[0].post_data_json) == {"assignee_id", "expected_revision", "request_id"}
        stale.select_option("#duty-person", "manager")
        stale.click("#assign-incident")
        expect(stale.locator("#duty-message")).to_contain_text("本次未写入")
        expect(stale.locator("#duty-current")).to_have_text("on-call · 分派修订 1")
        stale.close()
        page.click("#duty-history summary")
        expect(page.locator("#duty-list li")).to_have_count(1)
        assert page.locator("#handling-dialog").evaluate("el => el.scrollWidth <= el.clientWidth")
        page.click("#close-handling")
        expect(page.locator("#duty-list")).to_be_empty()
        expect(page.locator("#stats-unassigned")).to_have_text("0")
        expect(page.locator("#incidents-list li")).to_have_count(1)
        page.select_option("#incidents-assignment", "mine")
        expect(page.locator("#incidents-list")).to_contain_text("值班人员 · on-call")
        page.locator("#incidents-list button").first.click()
        page.select_option("#duty-person", "manager")
        page.click("#assign-incident")
        expect(page.locator("#duty-current")).to_have_text("manager · 分派修订 2")
        page.select_option("#duty-person", "")
        page.click("#assign-incident")
        expect(page.locator("#duty-current")).to_have_text("未分派 · 分派修订 3")
        assert changes[-1].post_data_json["assignee_id"] is None
        page.click("#close-handling")
        expect(page.locator("#incidents-list li")).to_have_count(0)
        expect(page.locator("#stats-unassigned")).to_have_text("1")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.click("#operations-view")
        expect(page.locator("#operations-rows")).to_contain_text("分派安全事件")
        page.click("#disconnect")
        expect(page.locator("#stats-total")).to_be_empty()
        expect(page.locator("#duty-person")).to_be_empty()
        previous = len(lookups)
        login(page, users["audit"][1])
        page.click("#security-view")
        expect(page.locator("#incidents-assignment")).to_have_value("")
        expect(page.locator("#stats-window")).to_have_value("")
        expect(page.locator("#stats-total")).to_have_text("2")
        page.locator("#incidents-list button").first.click()
        expect(page.locator("#duty-form")).to_be_hidden()
        page.click("#duty-history summary")
        expect(page.locator("#duty-list li")).to_have_count(3)
        expect(page.locator("#duty-list li").first).to_contain_text("on-call 解除分派")
        assert len(lookups) == previous
        assert conn.execute("SELECT count(*) FROM security_incident_audit").fetchone() == (0,)
        assert not errors, errors
        page.close()
    print("passed incident assignments, replay, handoff, conflicts, filters and response metrics")


def check_duty_schedule(browser):
    """Manage a rotation, receive only personal notices, and review handovers by revision."""
    users = {"manager": (["admin"], secrets.token_hex(32), True),
             "on-call": (["operator", "auditor"], secrets.token_hex(32), True),
             "audit": (["auditor"], secrets.token_hex(32), True)}
    with site(False, users=users, manage_accounts=True) as (url, _, conn):
        errors, changes, reads = [], [], []

        def open_security(actor):
            tab = browser.new_page(locale="zh-CN")
            tab.on("pageerror", lambda error: errors.append(error))
            tab.goto(url)
            login(tab, users[actor][1])
            tab.click("#security-view")
            return tab

        admin = open_security("manager")
        stale = open_security("manager")
        admin.on("request", lambda r: changes.append(r) if r.method == "POST"
                 and r.url.endswith("/security/duty-schedule") else None)
        for tab in [admin, stale]:
            expect(tab.locator("#schedule-state")).to_have_text("未配置")
            tab.click("#edit-schedule")
            expect(tab.locator("#schedule-person option")).to_have_count(2)
            tab.check("#schedule-enabled")
            tab.click("#save-schedule")
            expect(tab.locator("#schedule-result")).to_contain_text("请先加入")
            tab.select_option("#schedule-person", "manager")
            tab.click("#add-member")
            expect(tab.locator("#schedule-result")).to_be_empty()
        admin.set_viewport_size({"width": 320, "height": 890})
        admin.select_option("#schedule-person", "on-call")
        admin.click("#add-member")
        admin.locator("#schedule-members li").last.get_by_role("button", name="上移 on-call").click()
        expect(admin.locator("#schedule-members li").first).to_contain_text("1. on-call")
        admin.fill("#schedule-duration", "3600")
        with admin.expect_response("**/security/duty-schedule"):
            admin.click("#refresh-schedule")
        expect(admin.locator("#schedule-duration")).to_have_value("3600")
        assert admin.evaluate("document.documentElement.scrollWidth <= innerWidth")
        admin.locator("#duty-schedule").screenshot(path=ROOT / "target/duty-edit-mobile.png")

        def lose_response(route):
            assert route.request.method == "POST" and route.fetch().status == 200
            route.abort()

        admin.route("**/security/duty-schedule", lose_response, times=1)
        admin.click("#save-schedule")
        expect(admin.locator("#schedule-result")).to_contain_text("安全重试")
        admin.click("#save-schedule")
        expect(admin.locator("#schedule-state")).to_have_text("已启用 · 第 1 版")
        expect(admin.locator("#schedule-current")).to_contain_text("on-call")
        expect(admin.locator("#schedule-next")).to_contain_text("manager")
        expect(admin.locator("#schedule-order")).to_contain_text("每班 1 小时")
        assert len(changes) == 2 and changes[0].post_data == changes[1].post_data
        saved = changes[0].post_data_json
        assert set(saved) == {"request_id", "expected_revision", "enabled", "members", "shift_secs", "starts_at_ms"}
        assert saved["members"] == ["on-call", "manager"] and saved["expected_revision"] == 0
        stale.click("#save-schedule")
        expect(stale.locator("#schedule-result")).to_contain_text("请取消编辑")
        stale.click("#cancel-schedule")
        expect(stale.locator("#schedule-order")).to_contain_text("on-call → manager")
        stale.close()

        # Generate seven local threshold crossings for the real background worker.
        now = int(time.time() * 1000)
        with conn.transaction():
            seed_windows(conn, [(now - i, now - i) for i in range(7)])
        deadline = time.monotonic() + 10
        while conn.execute("SELECT count(*) FROM security_incident_assignments").fetchone() != (7,):
            assert time.monotonic() < deadline
            time.sleep(0.05)
        worker = open_security("on-call")
        expect(worker.locator("#edit-schedule")).to_be_hidden()
        expect(worker.locator("#notifications-unread")).to_have_text("7 条未读")
        expect(worker.locator("#notifications-list li")).to_have_count(6)
        expect(worker.locator("#notifications-list li").first).to_contain_text("已分派给我")
        expect(worker.locator("#handovers-list li").first).to_contain_text("自动分派")
        expect(worker.locator("#handovers-list li").first).to_contain_text("排班第 1 版")
        worker.click("#next-handovers")
        expect(worker.locator("#handovers-list li")).to_have_count(1)
        worker.click("#prev-handovers")
        worker.click("#next-notifications")
        expect(worker.locator("#notifications-list li")).to_have_count(1)
        worker.click("#prev-notifications")
        expect(worker.locator("#notifications-list li")).to_have_count(6)
        worker.select_option("#notifications-filter", "true")
        worker.locator("#notifications-list button").first.click()
        expect(worker.locator("#notifications-unread")).to_have_text("6 条未读")
        expect(worker.locator("#notifications-pages")).to_be_hidden()
        worker.select_option("#notifications-filter", "")
        expect(worker.locator("#notifications-list li").first).to_contain_text("已读 ·")
        worker.select_option("#incidents-assignment", "mine")
        expect(worker.locator("#incidents-list li").first).to_contain_text("值班人员 · on-call")
        worker.locator("#incidents-list button").first.click()
        worker.select_option("#duty-person", "manager")
        worker.click("#assign-incident")
        expect(worker.locator("#duty-current")).to_have_text("manager · 分派修订 2")
        worker.click("#close-handling")
        expect(worker.locator("#notifications-list li").first).to_contain_text("已从我转出")
        expect(worker.locator("#handovers-list li").first).to_contain_text("on-call → manager")
        expect(worker.locator("#handovers-list li").first).to_contain_text("人工分派")
        worker.click("#operations-view")
        expect(worker.locator("#operations-rows")).to_contain_text("标记个人通知已读")
        expect(worker.locator("#operations-rows")).to_contain_text("修改值班排班")
        worker.close()

        admin.click("#refresh-security")
        expect(admin.locator("#notifications-unread")).to_have_text("1 条未读")
        expect(admin.locator("#notifications-list li")).to_have_count(1)
        expect(admin.locator("#notifications-list li")).to_contain_text("已分派给我")
        expect(admin.locator("#handovers-list li").first).to_contain_text("on-call → manager")
        admin.click("#edit-schedule")
        expect(admin.locator("#schedule-enabled")).to_be_visible()
        expect(admin.locator("#schedule-enabled")).to_be_checked()
        admin.uncheck("#schedule-enabled")
        expect(admin.locator("#schedule-enabled")).not_to_be_checked()
        admin.get_by_role("button", name="移除 manager").click()
        admin.click("#save-schedule")
        expect(admin.locator("#schedule-state")).to_have_text("已停用 · 第 2 版")
        admin.click("#schedule-history summary")
        expect(admin.locator("#schedule-history-list li")).to_have_count(2)
        expect(admin.locator("#schedule-history-list li").last).to_contain_text("on-call → manager")
        assert changes[-1].post_data_json["starts_at_ms"] == saved["starts_at_ms"]
        assert admin.evaluate("document.documentElement.scrollWidth <= innerWidth")
        admin.click("#disconnect")
        for name in ["schedule-order", "schedule-state", "schedule-person", "schedule-history-list",
                     "notifications-unread", "notifications-list", "handovers-list"]:
            expect(admin.locator("#" + name)).to_be_empty()
        admin.on("request", lambda r: reads.append(r) if "/security/notifications" in r.url else None)
        login(admin, users["audit"][1])
        admin.click("#security-view")
        expect(admin.locator("#schedule-state")).to_contain_text("已停用")
        expect(admin.locator("#edit-schedule")).to_be_hidden()
        expect(admin.locator("#notifications")).to_be_hidden()
        expect(admin.locator("#handovers-list li").first).to_contain_text("on-call → manager")
        admin.route("**/security/duty-schedule", lambda r: r.fulfill(status=503, json={}), times=1)
        admin.click("#refresh-schedule")
        expect(admin.locator("#schedule-message")).to_contain_text("排班读取失败")
        expect(admin.locator("#schedule-order")).to_be_empty()
        assert not reads and not errors, errors
        admin.close()
    print("passed duty schedule editing, retry, conflict, automatic assignment, inbox isolation and handover audit")


def check_dead_letters(browser):
    """Exhaust a loopback delivery, retry the exact dead letter and verify the next round."""
    users = {"manager": (["admin"], secrets.token_hex(32), True),
             "ops": (["operator", "auditor"], secrets.token_hex(32), True),
             "audit": (["auditor"], secrets.token_hex(32), True)}
    control = {}
    # Reserve a loopback port without listening. No third-party endpoint receives test messages.
    with closing(socket.socket()) as local, site(
            False, users=users, manage_accounts=True, security={"alert_threshold": 1}, control=control
    ) as (url, _, conn):
        local.bind(("127.0.0.1", 0))
        config = control["config"]
        original = config.read_text()
        updated = original + f"""
[http.auth_notification]
url = "http://127.0.0.1:{local.getsockname()[1]}/private-test-notification"
max_attempts = 1
"""
        def reload_policy(contents, revision):
            config.write_text(contents)
            control["process"].send_signal(signal.SIGHUP)
            deadline = time.monotonic() + 5
            while not conn.execute("SELECT 1 FROM security_policy_audit WHERE revision=%s", (revision,)).fetchone():
                assert time.monotonic() < deadline
                time.sleep(0.025)

        def await_round(total):
            deadline = time.monotonic() + 10
            while conn.execute("SELECT count(*) FROM notification_dead_letters").fetchone() != (total,):
                assert time.monotonic() < deadline
                time.sleep(0.05)

        reload_policy(updated, 2)
        page = browser.new_page(locale="zh-CN")
        errors, writes = [], []
        page.on("pageerror", lambda error: errors.append(error))
        page.on("request", lambda req: writes.append(req) if req.url.endswith("/retry") else None)
        page.goto(url)
        login(page, "invalid")
        expect(page.locator("#connection-message")).to_contain_text("令牌无效")
        await_round(1)
        login(page, users["audit"][1])
        page.click("#security-view")
        letters = page.locator("#dead-letters-list")
        expect(page.locator("#notify-dead")).to_have_text("1")
        expect(page.locator("#dead-letters-access")).to_contain_text("仅查看")
        expect(letters).to_contain_text("死信 #1 · 投递失败")
        expect(letters).not_to_contain_text("private-test-notification")
        expect(letters.locator("button")).to_have_count(0)
        expect(page.locator("#policy-audit-list")).to_contain_text("通知尝试上限 — → 1 次")
        page.click("#disconnect")
        expect(letters).to_be_empty()
        reload_policy(original, 3)
        login(page, users["ops"][1])
        page.click("#security-view")
        expect(letters).to_contain_text("通知已停用或目标已变更")
        expect(letters.locator("button")).to_have_count(0)
        reload_policy(updated, 4)
        page.click("#refresh-security")
        expect(letters.locator("button")).to_be_enabled()
        page.select_option("#incidents-severity", "critical")
        page.select_option("#incidents-escalated", "false")
        expect(page.locator("#incidents-list li")).to_have_count(1)
        expect(page.locator("#incidents-list")).to_contain_text("通知投递失败")
        expect(page.locator("#incidents-list")).to_contain_text("确认截止")
        page.set_viewport_size({"width": 320, "height": 860})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        letters.locator("button").click()  # Playwright dismisses the first confirmation by default.
        assert not writes
        page.on("dialog", lambda dialog: dialog.accept())

        def lose_response(route):
            assert route.fetch().status == 200
            route.abort()

        page.route("**/security/dead-letters/*/retry", lose_response, times=1)
        letters.locator("button").click()
        expect(page.locator("#retry-message")).to_contain_text("安全重试")
        await_round(2)
        letters.locator("button").click()
        expect(page.locator("#retry-message")).to_contain_text("死信 #1 已重新排队")
        expect(letters).to_contain_text("死信 #2 · 投递失败")
        assert len(writes) == 2 and writes[0].url == writes[1].url and writes[0].post_data == writes[1].post_data
        assert set(writes[0].post_data_json) == {"request_id"}
        assert conn.execute("SELECT dead_letter_id,actor_id FROM notification_retries").fetchall() == [(1, "ops")]
        page.click("#operations-view")
        expect(page.locator("#operations-rows")).to_contain_text("重试通知死信")
        expect(page.locator("#retry-message")).to_be_empty()
        expect(letters).to_be_empty()
        assert not errors, errors
        page.close()
    print("passed loopback dead letter, role and target checks, manual retry replay and escalation filters")


def check_security_reload(browser):
    """Read live proxy and maintenance settings without losing a browser session."""
    users = {"ops": (["admin"], secrets.token_hex(32), True)}
    control = {}
    with site(False, users=users, manage_accounts=True, control=control) as (url, _, conn):
        page = browser.new_page(locale="zh-CN")
        errors = []
        page.on("pageerror", lambda error: errors.append(error))
        page.goto(url)
        login(page, users["ops"][1])
        page.click("#security-view")
        expect(page.locator("#policy-revision")).to_contain_text("第 1 版")
        expect(page.locator("#policy-source")).to_have_text("仅直连 IP")
        expect(page.locator("#policy-notify")).to_have_text("未启用")
        expect(page.locator("#policy-archive")).to_have_text("未启用")
        config = control["config"]
        original = config.read_text()
        updated = original.replace("[http]", '[http]\ntrusted_proxies = ["127.0.0.1"]')
        # A reserved loopback port refuses delivery, so the escalation reaches
        # dead letters without contacting a real notification service.
        with closing(socket.socket()) as local:
            local.bind(("127.0.0.1", 0))
            updated += f"""
[http.security]
alert_threshold = 2
source_limit = 4
[http.audit_archive]
directory = "{config.parent / 'snapshots'}"
interval_secs = 3600
keep_last = 8
max_age_days = 14
[http.auth_notification]
url = "http://127.0.0.1:{local.getsockname()[1]}/test"
max_attempts = 1
[http.escalation]
high_ack_secs = 1
warning_ack_secs = 120
resolution_secs = 300
notify = true
"""
            config.write_text(updated)
            control["process"].send_signal(signal.SIGHUP)
            page.wait_for_function("""async token => {
                const response = await fetch("/api/v1/sites/lab/auth/alerts", {
                    headers: {Authorization: "Bearer " + token}
                });
                return (await response.json()).runtime.revision === 2;
            }""", arg=users["ops"][1], timeout=5000)
            page.click("#refresh-security")
            expect(page.locator("#policy-revision")).to_contain_text("第 2 版")
            expect(page.locator("#policy-source")).to_have_text("可信代理 · 1 条规则")
            expect(page.locator("#policy-limit")).to_have_text("1 分钟内 4 次失败")
            expect(page.locator("#policy-notify")).to_have_text("已启用")
            expect(page.locator("#policy-archive")).to_have_text("每 1 小时")
            expect(page.locator("#policy-retention")).to_have_text("8 份 · 14 天")
            expect(page.locator("#escalation-high")).to_have_text("高危确认 · 1 秒")
            expect(page.locator("#escalation-warning")).to_have_text("警告确认 · 2 分钟")
            expect(page.locator("#escalation-resolution")).to_have_text("确认后结案 · 5 分钟")
            expect(page.locator("#escalation-notify")).to_have_text("升级通知 · 已启用")
            expect(page.locator("#policy-audit-list li")).to_have_count(2)
            expect(page.locator("#policy-audit-list")).to_contain_text("通知地址已变更")
            expect(page.locator("#policy-audit-list")).to_contain_text("保留数量 — → 8 份")
            expect(page.locator("#policy-audit-list")).to_contain_text("高危确认时限 5 分钟 → 1 秒")
            expect(page.locator("#policy-audit-list")).to_contain_text("升级通知 未启用 → 已启用")
            expect(page.locator("#policy-audit-list")).not_to_contain_text("127.0.0.1")
            expect(page.locator("#policy-audit-list")).not_to_contain_text(str(config.parent))
            config.write_text(updated.replace("keep_last = 8", "keep_last = 0"))
            control["process"].send_signal(signal.SIGHUP)
            deadline = time.monotonic() + 5
            while not conn.execute("SELECT 1 FROM security_policy_audit WHERE reason='invalid_config'").fetchone():
                assert time.monotonic() < deadline
                time.sleep(0.025)
            page.click("#refresh-security")
            expect(page.locator("#policy-revision")).to_contain_text("第 2 版")
            expect(page.locator("#policy-audit-list")).to_contain_text("已拒绝 · 配置无效")
            expect(page.locator("#incidents-list")).to_contain_text("策略变更被拒绝")
            expect(page.locator("#incidents-list")).to_contain_text("策略审计 #3")
            expect(page.locator("#session-list")).to_contain_text("当前会话")
            assert conn.execute("SELECT count(*) FROM http_sessions").fetchone() == (1,)
            # Seed a threshold crossing with no initial webhook.
            now = int(time.time() * 1000)
            with conn.transaction():
                seed_windows(conn, [(now - 100, now)], 2)
            deadline = time.monotonic() + 10
            while not conn.execute(
                    "SELECT 1 FROM notification_dead_letters WHERE escalation_stage='ack'").fetchone():
                assert time.monotonic() < deadline
                time.sleep(0.05)
            page.click("#refresh-security")
            expect(page.locator("#dead-letters-list")).to_contain_text("确认超时通知")
            expect(page.locator("#incidents-list")).to_contain_text("确认超时升级")
            expect(page.locator("#stats-ack-overdue")).to_have_text("1")
            expect(page.locator("#escalation-notify")).to_have_text("升级通知 · 已启用")
            page.set_viewport_size({"width": 320, "height": 860})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            # Capture a single narrow viewport to avoid duplicated tiles on tall pages.
            height = page.evaluate("document.documentElement.scrollHeight")
            page.set_viewport_size({"width": 320, "height": height})
            expect(page.locator("#policy-audit-list li").last).to_be_in_viewport()
            page.screenshot(path=ROOT / "target/security-reload.png")
        page.click("#disconnect")
        expect(page.locator("#login")).to_be_visible()
        for field in ["revision", "source", "notify", "archive", "retention"]:
            expect(page.locator("#policy-" + field)).to_be_empty()
        assert not errors, errors
        page.close()
    print("passed trusted proxy, notification and automatic archive policy reload in a live session")


def check_local_recovery(browser):
    """Rotate a running site's sole admin, verify audit in the UI, then let the session expire."""
    old = secrets.token_hex(32)
    users = {"manager": (["admin"], old, True)}
    with tempfile.TemporaryDirectory() as tmp, test_database() as db:
        config = Path(tmp) / "recovery.toml"
        config.write_text("[site]\nid='lab'\ndatabase_url_env='IOTA_TIMESCALE_URL'\n[http]\nmanage_accounts=true\n")
        with site(False, users=users, manage_accounts=True, database=db) as (url, _, _):
            page = browser.new_page(locale="zh-CN")
            page.goto(url)
            login(page, old)
            page.click("#security-view")
            expect(page.locator("#session-list")).to_contain_text("当前会话")
            subprocess.run([ROOT / "target/debug/iota", "recover-admin", "--config", config,
                            "--actor-id", "manager", "--output", "admin.token"],
                           cwd=tmp, env={"IOTA_TIMESCALE_URL": db}, check=True, timeout=10, capture_output=True)
            expect(page.locator("#login")).to_be_visible(timeout=7000)
            login(page, old)
            expect(page.locator("#connection-message")).to_contain_text("令牌无效")
            replacement = (Path(tmp) / "admin.token").read_text().strip()
            login(page, replacement)
            page.click("#operations-view")
            expect(page.locator("#operations-rows")).to_contain_text("本地恢复管理员")
            expect(page.locator("#operations-rows")).to_contain_text("@local-recovery")
            page.close()
        with site(False, database=db, manage_accounts=True, session_ttl=2) as (url, _, _):
            page = browser.new_page(locale="zh-CN")
            page.goto(url)
            login(page, replacement)
            page.click("#security-view")
            expect(page.locator("#session-list")).to_contain_text("当前会话")
            expect(page.locator("#login")).to_be_visible(timeout=7000)
            expect(page.locator("#session-list")).to_be_empty()
            login(page, replacement)
            expect(page.locator("#actor-label")).to_have_text("manager")
            page.close()
    print("passed local admin recovery on a running site, audit, restart and session-only expiry")


def check_managed_accounts(browser):
    """Drive account changes and watch grants update in a second session without reconnecting."""
    users = {"manager": (["admin"], secrets.token_hex(32), True)}
    with test_database() as database:
        with site(False, database=database, users=users, manage_accounts=True) as (url, _, conn):
            seed(conn, [("host-01", "disk_low", MINUTE)])
            admin, worker = browser.new_page(locale="zh-CN"), browser.new_page(locale="zh-CN")
            errors, urls = [], []
            for page in (admin, worker):
                page.set_default_timeout(6000)
                page.on("pageerror", lambda error: errors.append(error))
                page.on("request", lambda req: urls.append(req.url))
                page.goto(url)
            login(admin, users["manager"][1])
            admin.click("#accounts-view")
            rows = admin.locator("#accounts-rows tr")
            expect(rows).to_have_count(1)
            expect(rows.locator("button")).to_have_count(0)
            admin.click("#create-account")
            admin.fill("#account-id", "on-call")
            admin.click('#account-roles [value="viewer"]')
            admin.click("#save-account")
            expect(admin.locator("#account-error")).to_contain_text("至少一个角色")
            admin.click('#account-roles [value="viewer"]')
            admin.click("#save-account")

            def read_and_clear():
                expect(admin.locator("#token-dialog")).to_be_visible()
                assert admin.evaluate("document.querySelector('#issued-token').type === 'password'")
                admin.click("#reveal-token")
                secret = admin.locator("#issued-token").input_value()
                assert secret
                admin.click("#clear-token")
                assert not admin.locator("#issued-token").input_value()
                return secret

            first = read_and_clear()
            row = rows.filter(has_text="on-call")
            expect(row).to_contain_text("可登录")
            admin.screenshot(path=ROOT / "target/accounts.png", full_page=True)
            admin.set_viewport_size({"width": 320, "height": 860})
            assert admin.evaluate("document.documentElement.scrollWidth <= innerWidth")
            admin.screenshot(path=ROOT / "target/accounts-mobile.png", full_page=True)
            login(worker, first)
            expect(worker.locator("#role-label")).to_have_text("查看者")
            expect(worker.locator("#accounts-view")).to_be_hidden()

            def change(action, *toggle):
                row.locator(f'button[value="{action}"]').click()
                expect(admin.locator("#account-id")).to_have_value("on-call")
                for role in toggle:
                    admin.click(f'#account-roles [value="{role}"]')
                admin.click("#save-account")
                expect(admin.locator("#account-dialog")).to_be_hidden()
                expect(admin.locator("#accounts-message")).to_contain_text("成功")

            change("roles", "viewer", "operator", "auditor")
            expect(worker.locator("#role-label")).to_contain_text("操作员", timeout=7000)
            expect(worker.locator("#operations-view")).to_be_visible()
            worker.click(".handling-link")
            worker.fill("#handling-note", "接班")
            worker.click("#ack-alert")
            expect(worker.locator("#audit-list")).to_contain_text("接班")
            worker.fill("#handling-note", "未提交的交接信息")
            change("roles", "operator", "auditor", "viewer")
            expect(worker.locator("#role-label")).to_have_text("查看者", timeout=7000)
            expect(worker.locator("#operations-view")).to_be_hidden()
            expect(worker.locator("#handling-dialog")).to_be_hidden()
            expect(worker.locator("#handling-note")).to_have_value("")
            expect(worker.locator("#audit-list")).to_be_empty()

            # Both administrators edit the same account. A stale confirmation cannot overwrite it.
            change("roles", "viewer", "admin")
            expect(worker.locator("#accounts-view")).to_be_visible(timeout=7000)
            worker.click("#accounts-view")
            worker.click("#create-account")
            worker.fill("#account-id", "trainee")
            worker.click("#save-account")
            expect(worker.locator("#token-dialog")).to_be_visible()
            worker.keyboard.press("Escape")
            assert not worker.locator("#issued-token").input_value()
            admin.click("#refresh-accounts")
            trainee = rows.filter(has_text="trainee")
            trainee.locator('[value="disable"]').click()
            worker.locator("#accounts-rows tr").filter(has_text="trainee").locator('[value="issue"]').click()
            worker.click("#save-account")
            expect(worker.locator("#token-dialog")).to_be_visible()
            admin.click("#save-account")
            expect(admin.locator("#accounts-message")).to_contain_text("账号冲突")
            expect(trainee).to_contain_text("可登录")
            change("roles", "admin", "viewer")
            expect(worker.locator("#role-label")).to_have_text("查看者", timeout=7000)
            expect(worker.locator("#accounts-view")).to_be_hidden()
            expect(worker.locator("#accounts-rows")).to_be_empty()
            expect(worker.locator("#token-dialog")).to_be_hidden()
            assert not worker.locator("#issued-token").input_value()

            row.locator('[value="revoke"]').click()
            admin.click("#cancel-account")
            expect(row).to_contain_text("可登录")
            change("revoke")
            expect(row).to_contain_text("令牌已撤销")
            expect(worker.locator("#login")).to_be_visible(timeout=7000)
            expect(worker.locator("#actor-label")).to_be_empty()
            expect(worker.locator("#alert-rows")).to_be_empty()
            login(worker, first)
            expect(worker.locator("#connection-message")).to_contain_text("令牌无效")
            change("issue")
            second = read_and_clear()
            login(worker, second)
            expect(worker.locator("#actor-label")).to_have_text("on-call")
            change("disable")
            expect(row).to_contain_text("已停用")
            worker.click("#refresh-alerts")
            expect(worker.locator("#login")).to_be_visible()
            change("enable")
            third = read_and_clear()
            login(worker, third)
            expect(worker.locator("#actor-label")).to_have_text("on-call")
            change("issue")
            fourth = read_and_clear()
            assert len({first, second, third, fourth}) == 4
            expect(worker.locator("#login")).to_be_visible(timeout=7000)
            admin.click("#operations-view")
            for action in ["create", "roles", "revoke", "issue", "disable", "enable"]:
                audit = admin.locator("#operations-rows tr").filter(has_text="account." + action)
                audit = audit.filter(has_text="manager").filter(has_text="on-call").first
                expect(audit).to_contain_text("manager")
                expect(audit).to_contain_text("on-call")
                expect(audit).to_contain_text("成功")
            assert all(secret not in req for req in urls for secret in (first, second, third, fourth))
            for page in (admin, worker):
                assert page.evaluate("!localStorage.length && !sessionStorage.length")
                page.close()
            assert not errors, errors

        with site(False, database=database, users=users, manage_accounts=True) as (url, _, _):
            page = browser.new_page(locale="zh-CN")
            page.goto(url)
            for invalid in (first, second, third):
                login(page, invalid)
                expect(page.locator("#connection-message")).to_contain_text("令牌无效")
            login(page, fourth)
            expect(page.locator("#actor-label")).to_have_text("on-call")
            expect(page.locator("#role-label")).to_have_text("查看者")
            page.close()
        print("passed online management, live grants, demotion cleanup, revocation, rotation, audit and restart")


def check_issuance_failures(browser):
    """A background or interrupted issuance must never offer a retrievable token."""
    users = {"manager": (["admin"], secrets.token_hex(32), True)}
    with site(False, users=users, manage_accounts=True) as (url, _, conn):
        page = browser.new_page(locale="zh-CN")
        page.goto(url)
        login(page, users["manager"][1])
        page.click("#accounts-view")
        page.click("#create-account")
        page.fill("#account-id", "helper")
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event("visibilitychange"));
        }""")
        page.click("#save-account")
        row = page.locator("#accounts-rows tr").filter(has_text="helper")
        expect(row).to_contain_text("可登录")
        expect(page.locator("#token-notice")).to_contain_text("新令牌已清除")
        expect(page.locator("#token-dialog")).to_be_hidden()
        assert not page.locator("#issued-token").input_value()
        page.evaluate("""() => {
            delete document.hidden;
            document.dispatchEvent(new Event("visibilitychange"));
        }""")
        with conn.transaction():
            conn.execute("""CREATE OR REPLACE FUNCTION reject_audit_write() RETURNS trigger
                            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test'; END $$;
                            CREATE TRIGGER fail_result BEFORE INSERT ON operation_results
                            FOR EACH ROW EXECUTE FUNCTION reject_audit_write()""")
        row.locator('[value="issue"]').click()
        page.click("#save-account")
        expect(page.locator("#accounts-message")).to_contain_text("操作结果未知")
        expect(page.locator("#token-dialog")).to_be_hidden()
        assert not page.locator("#issued-token").input_value()
        assert conn.execute("SELECT max(revision) FROM account_revisions WHERE actor_id='helper'").fetchone() == (2,)
        with conn.transaction():
            conn.execute("DROP TRIGGER fail_result ON operation_results")
        row.locator('[value="issue"]').click()
        page.click("#save-account")
        expect(page.locator("#token-dialog")).to_be_visible()
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event("visibilitychange"));
        }""")
        expect(page.locator("#token-dialog")).to_be_hidden()
        expect(page.locator("#token-notice")).to_contain_text("尚未交付")
        assert not page.locator("#issued-token").input_value()
        page.close()
        print("passed background issuance, audit failure, reissue and token cleanup")


def check_operation_failures(browser):
    """Exercise both audit write failures. Missing outcomes must not be presented as failed actions."""
    with site(False, handle=True) as (url, token, conn):
        seed(conn, [("host-01", "disk_low", MINUTE)])
        page = browser.new_page(locale="zh-CN")
        page.goto(url)
        login(page, token)
        page.click(".handling-link")
        with conn.transaction():
            conn.execute("""CREATE OR REPLACE FUNCTION reject_audit_write() RETURNS trigger
                            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test'; END $$;
                            CREATE TRIGGER fail_attempt BEFORE INSERT ON operation_audit
                            FOR EACH ROW EXECUTE FUNCTION reject_audit_write()""")
        page.click("#ack-alert")
        expect(page.locator("#handling-message")).to_contain_text("操作未执行")
        assert conn.execute("SELECT count(*) FROM site_health_alert_audit").fetchone() == (0,)
        with conn.transaction():
            conn.execute("DROP TRIGGER fail_attempt ON operation_audit")
            conn.execute("""CREATE OR REPLACE FUNCTION reject_audit_write() RETURNS trigger
                            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test'; END $$;
                            CREATE TRIGGER fail_result BEFORE INSERT ON operation_results
                            FOR EACH ROW EXECUTE FUNCTION reject_audit_write()""")
        page.click("#ack-alert")
        expect(page.locator("#handling-message")).to_contain_text("操作结果未知")
        [(operation_id,)] = conn.execute("SELECT id FROM operation_audit").fetchall()
        expect(page.locator("#handling-message")).to_contain_text(f"操作 #{operation_id}")
        expect(page.locator("#audit-list li")).to_have_count(1)
        expect(page.locator("#note-alert")).to_be_disabled()
        page.click("#close-handling")
        page.click("#operations-view")
        expect(page.locator("#operations-rows tr")).to_have_count(1)
        expect(page.locator("#operations-rows")).to_contain_text("结果未知")
        assert conn.execute("SELECT count(*) FROM site_health_alert_audit").fetchone() == (1,)
        page.close()
        print("passed unavailable audit, committed action with unknown outcome and operation ID")


def check_ipc(browser):
    """Use the local Agent binary and real HTTP, without any request interception."""
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, site(False, Path(tmp) / "agent.sock") as service:
        url, token, conn = service
        state, sample = Path(tmp) / "state", Path(tmp) / "sample"
        state.mkdir(mode=0o700)
        sample.mkdir(mode=0o500)
        page = browser.new_page(locale="zh-CN")
        page.goto(url)
        login(page, token)
        status = page.locator("#queue-state")
        expect(status).to_have_text("等待快照")
        for low, code in [(2**64 - 2, "disk_low"), (1, "disk_recovered")]:
            agent = subprocess.Popen([
                "target/debug/iota-linux-agent", "--socket-path", Path(tmp) / "agent.sock",
                "--state-dir", state, "--disk-path", sample, "--interval-ms", "100",
                "--low-bytes", str(low), "--recover-bytes", str(low + 1),
            ], cwd=ROOT, env={})
            try:
                # The new snapshot must come from the next connection, not a stale zero.
                expect(status).to_have_text("队列已清空", timeout=12000)
                expect(page.locator("#queue-connection")).to_have_text("在线")
                page.fill("#alert-code", code)
                page.click("#alert-filters [type=submit]")
                expect(page.locator("#alert-rows")).to_contain_text(code)
                assert conn.execute("SELECT count(*) FROM site_health_alerts WHERE code=%s", (code,)).fetchone() == (1,)
            finally:
                agent.terminate()
                try:
                    agent.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    agent.kill()
                    agent.wait()
                    raise
            assert agent.returncode == 0
            expect(status).to_have_text("快照已过期", timeout=12000)
            expect(page.locator("#queue-connection")).to_have_text("离线")
            page.click("#refresh-alerts")
            expect(page.locator("#alert-rows")).to_contain_text(code)
        assert not list(sample.iterdir())
        page.close()
        print("passed local Agent + site + browser, disconnect and recovery")


def run(browser, draft_read):
    with site(draft_read) as (url, token, conn):
        page = browser.new_page(locale="zh-CN", timezone_id="America/New_York",
                                viewport={"width": 1280, "height": 900})
        errors, requests = [], []
        page.on("pageerror", lambda error: errors.append(error))
        page.on("request", lambda request: requests.append(request))
        page.set_default_timeout(5000)
        page.goto(url)
        expect(page.locator("#workspace")).to_be_hidden()
        login(page, "invalid")
        expect(page.locator("#connection-message")).to_contain_text("令牌无效")
        login(page, token, "foreign")
        expect(page.locator("#connection-message")).to_contain_text("找不到该站点")
        login(page, token)
        if draft_read:
            expect(page.locator("#device-empty")).to_be_visible()
            page.click("#flow-view")
            expect(page.locator("#compose-panel")).to_be_hidden()
            expect(page.locator("#publish-panel")).to_be_hidden()
            expect(page.locator("#approve-draft")).to_be_hidden()
            page.click("#agent-view")
            check_history(page, conn)
            check_queue(page)
            check_edge_cases(page, conn)
            page.click("#flow-view")
            before = len(requests)
            page.wait_for_timeout(5200)  # allow one full polling interval off the Agent view
            assert not any("/linux-agent/" in req.url for req in requests[before:])
            expect(page.locator("#workspace")).to_be_visible()
            page.click("#agent-view")
            expect(page.locator("#page-info")).to_contain_text("第 2 页")
        else:
            expect(page.locator("#agent-panel")).to_be_visible()
            expect(page.locator("#flow-view")).to_be_hidden()
            expect(page.locator("#queue-connection")).to_have_text("未启用")
            expect(page.locator("#alert-message")).to_contain_text("暂无告警")
            assert all("/runs" not in req.url for req in requests)

        page.click("#disconnect")
        expect(page.locator("#alert-rows tr")).to_have_count(0)
        expect(page.locator("#queue-agent")).to_be_empty()
        page.route(QUEUE, lambda route: route.fulfill(json=queue_data(2)))
        login(page, token)
        if draft_read:
            page.click("#agent-view")
        expect(page.locator("#queue-count")).to_have_text("2")
        expect(page.locator("#alert-limit")).to_have_value("50")
        page.route(QUEUE, lambda route: route.fulfill(status=401, json={}), times=1)
        page.click("#refresh-queue")
        expect(page.locator("#login")).to_be_visible()
        expect(page.locator("#agent-panel")).to_be_hidden()
        expect(page.locator("#alert-rows tr")).to_have_count(0)
        assert all(req.method == "GET" and token not in req.url for req in requests)
        assert page.evaluate("!localStorage.length && !sessionStorage.length")
        assert not errors, errors
        page.close()
        print("passed", "workflow + monitor" if draft_read else "monitor only")


if __name__ == "__main__":
    with sync_playwright() as playwright:
        chrome = playwright.chromium.launch(channel="chrome", headless=True)
        try:
            check_devices(chrome)
            check_session_security(chrome)
            check_auth_policy(chrome)
            check_security_incidents(chrome)
            check_incident_assignment(chrome)
            check_duty_schedule(chrome)
            if hasattr(socket, "AF_UNIX"):
                check_dead_letters(chrome)
                check_security_reload(chrome)
                check_local_recovery(chrome)
            check_users(chrome)
            check_workflow_users(chrome)
            check_user_rotation(chrome)
            check_managed_accounts(chrome)
            check_issuance_failures(chrome)
            check_operation_failures(chrome)
            check_handling(chrome)
            check_audit_restart(chrome)
            run(chrome, True)
            run(chrome, False)
            if hasattr(socket, "AF_UNIX"):
                check_ipc(chrome)
        finally:
            chrome.close()

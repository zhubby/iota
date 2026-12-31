"""Only the relay's loopback HTTP listener is real. All external clients are stubs."""

import contextlib
import hashlib
import http.client
import io
import json
import os
import secrets
import ssl
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

import notifier


EVENT = {
    "event": "iota.metric.v1",
    "site_id": "lab",
    "device_id": "q8b-disk",
    "journal_id": 13,
    "received_at_ms": 13000,
    "detail": {
        "source": "rule",
        "code": "triggered",
        "severity": "critical",
        "rule": "root-full",
        "point": "disk_used_percent",
        "condition": "high",
        "threshold": 90,
        "value": 95,
        "recovery": 80,
        "occurred_at_ms": 12000,
    },
}
BODY = json.dumps(EVENT, separators=(",", ":"), sort_keys=True).encode()
TOKEN = "test-only-token-value"
KEY = hashlib.sha256(BODY).hexdigest()


@contextlib.contextmanager
def database():
    url = os.environ["IOTA_TIMESCALE_TEST_URL"]
    schema = "iota_test_notifier_" + secrets.token_hex(12)
    with notifier.connect(url) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
        try:
            separator = "&" if "?" in url else "?"
            yield f"{url}{separator}options=-csearch_path%3D{schema},public"
        finally:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


@contextlib.contextmanager
def local(url, send):
    with notifier.Relay(0, TOKEN, url, send) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def post(address, body=BODY, token=TOKEN, key=None, path="/metrics", extra=None):
    client = http.client.HTTPConnection(*address, timeout=2)
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token,
        "Idempotency-Key": hashlib.sha256(body).hexdigest() if key is None else key,
    }
    try:
        client.request("POST", path, body, {**headers, **(extra or {})})
        reply = client.getresponse()
        assert reply.read() == b""
        return reply.status
    finally:
        client.close()


class RelayTests(unittest.TestCase):
    def test_retries_and_restart_receipt_is_persistent(self):
        send = Mock(side_effect=[False, TimeoutError("redact-me"), True])
        log = io.StringIO()
        with database() as db, contextlib.redirect_stderr(log):
            with local(db, send) as address:
                self.assertEqual(address[0], "127.0.0.1")
                for expected in (502, 503, 204, 204):
                    self.assertEqual(post(address), expected)
            with local(db, send) as address:
                self.assertEqual(post(address), 204)
            self.assertEqual(send.call_count, 3)
            with notifier.connect(db) as conn:
                rows = conn.execute("SELECT * FROM metric_delivery_receipts").fetchall()
                self.assertEqual(rows, [(KEY,)])
        self.assertNotIn("redact-me", log.getvalue())
        self.assertNotIn(TOKEN, log.getvalue())
        self.assertIn("root-full", send.call_args.args[0])
        self.assertEqual(send.call_args.args[1], KEY)

    def test_bad_auth_wrong_key_or_invalid_event_never_contacts_destination(self):
        send = Mock(return_value=True)
        with database() as db, local(db, send) as address:
            self.assertEqual(post(address, token="no"), 401)
            self.assertEqual(post(address, key=""), 400)
            self.assertEqual(post(address, key="0" * 64), 400)
            self.assertEqual(post(address, path="/metrics?debug"), 404)
            self.assertEqual(post(address, extra={"Content-Type": "text/html"}), 415)
            self.assertEqual(post(address, extra={"Transfer-Encoding": "chunked"}), 400)
            self.assertEqual(post(address, body=b" " * (notifier.MAX_BYTES + 1)), 413)
            for data in (
                b"x",
                b"{}",
                b"[]",
                BODY.replace(b"95", b"NaN"),
                BODY.replace(b"lab", b"other\\n@all"),
                BODY.replace(b'"journal_id":13', b'"journal_id":1,"journal_id":13'),
                BODY.replace(b"iota.metric.v1", b"iota.auth.v1"),
            ):
                self.assertEqual(post(address, body=data), 400, data)
        send.assert_not_called()

    def test_durable_agent_event_includes_both_times_without_user_text(self):
        detail = {
            "source": "agent",
            "code": "disk_recovered",
            "severity": "recovery",
            "occurred_at_ms": 1000,
            "note": "hidden",
        }
        text = notifier.render({**EVENT, "detail": detail})
        self.assertIn("磁盘空间恢复", text)
        self.assertIn("00:00:01 UTC", text)
        self.assertIn("00:00:13 UTC", text)
        self.assertNotIn("hidden", text)

    def test_two_relays_share_a_single_receipt(self):
        send = Mock(return_value=True)
        with database() as db, local(db, send) as one, local(db, send) as two:
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(list(pool.map(post, [one, two])), [204, 204])
            send.assert_called_once()

    def test_fail_closed_setup(self):
        for token in ("", "x", TOKEN + "\n"):
            with self.assertRaises(ValueError):
                notifier.Relay(0, token, "", Mock())
        for url in (
            "http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=dummy",
            "https://qyapi.weixin.qq.com.other.invalid/cgi-bin/webhook/send?key=dummy",
            "https://qyapi.weixin.qq.com@other.invalid/cgi-bin/webhook/send?key=dummy",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=dummy&redirect=x",
            "https://qyapi.weixin.qq.com/foo",
        ):
            with self.assertRaises(ValueError):
                notifier.sender_for(
                    {"IOTA_NOTIFY_CHANNEL": "wecom", "IOTA_ROBOT_WEBHOOK": url}
                )

    @patch("notifier.http.client.HTTPSConnection")
    def test_robot_success_business_failure_redirect_and_bad_payload(self, connect):
        client = connect.return_value
        response = client.getresponse.return_value
        send = notifier.sender_for(
            {
                "IOTA_NOTIFY_CHANNEL": "wecom",
                "IOTA_ROBOT_WEBHOOK": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake",
            }
        )
        response.status = 302
        self.assertFalse(send("提示", KEY))
        self.assertEqual(connect.call_count, 1)
        response.read.assert_not_called()
        response.status = 200
        for ack, ok in [
            (b'{"errcode":0}', True),
            (b'{"errcode":1}', False),
            (b'{"errcode":false}', False),
            (b"{}", False),
            (b" " * (notifier.MAX_BYTES + 1), False),
        ]:
            response.read.return_value = ack
            self.assertEqual(send("提示", KEY), ok)
        self.assertEqual(client.request.call_count, connect.call_count)
        self.assertEqual(client.close.call_count, connect.call_count)
        self.assertEqual(connect.call_args.kwargs["timeout"], 3)
        self.assertEqual(
            connect.call_args.kwargs["context"].verify_mode, ssl.CERT_REQUIRED
        )
        _, _, raw, headers = client.request.call_args.args
        self.assertEqual(
            json.loads(raw), {"msgtype": "text", "text": {"content": "提示"}}
        )
        self.assertNotIn("Authorization", headers)

    @patch("notifier.http.client.HTTPSConnection")
    def test_signed_feishu(self, connect):
        client = connect.return_value
        response = client.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"code":0}'
        send = notifier.sender_for(
            {
                "IOTA_NOTIFY_CHANNEL": "feishu",
                "IOTA_ROBOT_WEBHOOK": "https://open.feishu.cn/open-apis/bot/v2/hook/fake",
                "IOTA_FEISHU_SECRET": "fake-only",
            }
        )
        self.assertTrue(send("温度", KEY))
        data = json.loads(client.request.call_args.args[2])
        self.assertEqual(data["msg_type"], "text")
        self.assertEqual(data["content"]["text"], "温度")
        self.assertTrue(data["timestamp"].isdigit())
        self.assertNotIn("fake-only", data["sign"])

    @patch("notifier.smtplib.SMTP_SSL")
    def test_smtp_tls_and_stable_message_id(self, smtp):
        env = {
            "IOTA_NOTIFY_CHANNEL": "smtp",
            "IOTA_SMTP_HOST": "relay.invalid",
            "IOTA_SMTP_USER": "test",
            "IOTA_SMTP_PASSWORD": "fake",
            "IOTA_SMTP_FROM": "sender@example.invalid",
            "IOTA_SMTP_TO": "oncall@example.invalid",
        }
        send = notifier.sender_for(env)
        smtp.return_value.send_message.return_value = {}
        self.assertTrue(send(notifier.render(EVENT), KEY))
        self.assertEqual(smtp.call_args.args, ("relay.invalid", 465))
        self.assertEqual(
            smtp.call_args.kwargs["context"].verify_mode, ssl.CERT_REQUIRED
        )
        self.assertEqual(smtp.call_args.kwargs["timeout"], 3)
        msg = smtp.return_value.send_message.call_args.args[0]
        self.assertEqual(msg["Message-ID"], f"<{KEY}@example.invalid>")
        self.assertIn("q8b-disk", msg["Subject"])
        self.assertIn("root-full", msg.get_content())
        smtp.return_value.send_message.return_value = {"recipient": "refused"}
        self.assertFalse(send("告警", KEY))
        with self.assertRaises(ValueError):
            notifier.sender_for(
                {**env, "IOTA_SMTP_TO": "a@b.invalid\nbcc: other@c.invalid"}
            )


if __name__ == "__main__":
    unittest.main()

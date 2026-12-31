"""Local IoTA metric webhook relay. Run as a single, unprivileged process."""

import base64
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import smtplib
import ssl
import sys
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

import psycopg

MAX_BYTES = 16384
TIMEOUT = 3
ROUTES = {
    "wecom": ("qyapi.weixin.qq.com", r"/cgi-bin/webhook/send\?key=[a-zA-Z0-9_-]+"),
    "feishu": ("open.feishu.cn", r"/open-apis/bot/v2/hook/[a-zA-Z0-9_-]+"),
}


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def decode(data):
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(value, dict):
        raise ValueError
    return value


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", value):
        raise ValueError
    return value


def timestamp(ms):
    if type(ms) is not int or not 0 <= ms < 253402300800000:
        raise ValueError
    return datetime.fromtimestamp(ms // 1000, timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )


def render(event):
    """Render only the notification fields, never arbitrary incoming text or URLs."""
    if event["event"] != "iota.metric.v1":
        raise ValueError
    site = identifier(event["site_id"])
    device = identifier(event["device_id"])
    journal = event["journal_id"]
    if type(journal) is not int or not 0 < journal < 2**63:
        raise ValueError
    detail = event["detail"]
    if not isinstance(detail, dict):
        raise ValueError
    code = identifier(detail["code"])
    severity = {"critical": "紧急", "warning": "告警", "recovery": "恢复"}[
        detail["severity"]
    ]
    if detail["source"] == "agent":
        name = {
            "disk_low": "磁盘空间不足",
            "disk_recovered": "磁盘空间恢复",
            "degraded": "采集降级",
            "agent_connected": "采集端已连接",
            "agent_disconnected": "采集端断开",
            "agent_reconnected": "采集端恢复连接",
        }.get(code, code)
        text = f"采集端 · {name}"
    elif detail["source"] == "rule":
        rule = identifier(detail["rule"])
        label = {"triggered": "触发", "recovered": "恢复"}[code]
        if code == "recovered":
            severity = "恢复"
        condition = {"high": "高限", "low": "低限", "offline": "离线秒数"}[
            detail["condition"]
        ]
        point = (
            "心跳" if detail["condition"] == "offline" else identifier(detail["point"])
        )
        values = [detail[k] for k in ("value", "threshold", "recovery")]
        if not all(type(n) in (int, float) and math.isfinite(n) for n in values):
            raise ValueError
        text = (
            f"规则 {rule} · {label}\n{point} {values[0]} · {condition} {values[1]}"
            f" · 恢复阈值 {values[2]}"
        )
    else:
        raise ValueError
    return (
        f"[IoTA {severity}] {site} / {device}  #{journal}\n{text}\n"
        f"发生 {timestamp(detail['occurred_at_ms'])}\n接收 {timestamp(event['received_at_ms'])}"
    )


def required(env, key):
    value = env[key]
    if not value or not value.isprintable():
        raise ValueError
    return value


def robot(env, channel):
    raw = required(env, "IOTA_ROBOT_WEBHOOK")
    endpoint = urlsplit(raw)
    host, path_pattern = ROUTES[channel]
    path = endpoint.path + (("?" + endpoint.query) if endpoint.query else "")
    if (
        endpoint.scheme != "https"
        or endpoint.netloc != host
        or not re.fullmatch(path_pattern, path)
        or raw != f"https://{host}{path}"
    ):
        raise ValueError
    secret = env.get("IOTA_FEISHU_SECRET")
    if secret is not None and (
        channel != "feishu" or not secret or not secret.isprintable()
    ):
        raise ValueError

    def send(text, key):
        if channel == "wecom":
            payload = {"msgtype": "text", "text": {"content": text}}
        else:
            payload = {"msg_type": "text", "content": {"text": text}}
            if secret:
                stamp = str(int(time.time()))
                signature = hmac.digest(f"{stamp}\n{secret}".encode(), b"", "sha256")
                payload.update(
                    timestamp=stamp, sign=base64.b64encode(signature).decode("ascii")
                )
        # One explicit HTTPS request. No redirect handling, proxy or forwarded bearer.
        client = http.client.HTTPSConnection(
            host, timeout=TIMEOUT, context=ssl.create_default_context()
        )
        try:
            client.request(
                "POST",
                path,
                json.dumps(payload, ensure_ascii=False).encode(),
                {"Content-Type": "application/json"},
            )
            response = client.getresponse()
            if response.status != 200:
                return False
            data = response.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                return False
            ack = decode(data)
            code = ack.get("errcode" if channel == "wecom" else "code")
            return type(code) is int and code == 0
        finally:
            client.close()

    return send


def email_sender(env):
    host = required(env, "IOTA_SMTP_HOST")
    port = int(env.get("IOTA_SMTP_PORT", "465"))
    user = required(env, "IOTA_SMTP_USER")
    password = required(env, "IOTA_SMTP_PASSWORD")
    sender = required(env, "IOTA_SMTP_FROM")
    recipient = required(env, "IOTA_SMTP_TO")
    if not 1 <= port <= 65535 or not re.fullmatch(r"[a-zA-Z0-9.-]+", host):
        raise ValueError
    for address in (sender, recipient):
        if not re.fullmatch(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9.-]+", address):
            raise ValueError

    def send(text, key):
        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = recipient
        msg["Subject"] = text.splitlines()[0]
        msg["Message-ID"] = f"<{key}@{sender.split('@')[1]}>"
        msg.set_content(text)
        server = smtplib.SMTP_SSL(
            host, port, timeout=TIMEOUT, context=ssl.create_default_context()
        )
        try:
            server.login(user, password)
            return not server.send_message(msg)
        finally:
            server.close()

    return send


def sender_for(env):
    channel = required(env, "IOTA_NOTIFY_CHANNEL")
    if channel == "smtp":
        return email_sender(env)
    if channel not in ROUTES:
        raise ValueError
    return robot(env, channel)


def connect(url):
    return psycopg.connect(url, autocommit=True, connect_timeout=3)


class Relay(HTTPServer):
    """Serial delivery prevents concurrent duplicate sends within this process."""

    def __init__(self, port, token, database, send):
        if not re.fullmatch(r"[!-~]{16,512}", token):
            raise ValueError
        self.expected = ("Bearer " + token).encode()
        self.deliver = send
        self.database_url = database
        with connect(database) as conn:
            if not conn.execute(
                "SELECT 1 FROM pg_extension WHERE extname='timescaledb'"
            ).fetchone():
                raise ValueError
            conn.execute(
                "CREATE TABLE IF NOT EXISTS metric_delivery_receipts (key TEXT PRIMARY KEY)"
            )
        super().__init__(("127.0.0.1", port), Handler)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(TIMEOUT)
        return sock, address

    def handle_error(self, request, client_address):
        # Python exceptions may contain the webhook URL or SMTP server response.
        print("通知连接异常", file=sys.stderr)

    def process(self, key, body):
        if not hmac.compare_digest(hashlib.sha256(body).hexdigest(), key):
            return 400
        try:
            text = render(decode(body))
        except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
            return 400
        # The unique key serializes competing relays. A rejected delivery or
        # exception rolls back the claim so another attempt can retry it.
        with connect(self.database_url) as conn, conn.transaction() as tx:
            conn.execute("SET LOCAL lock_timeout = '3s'")
            claimed = conn.execute(
                "INSERT INTO metric_delivery_receipts(key) VALUES (%s) "
                "ON CONFLICT DO NOTHING RETURNING key", (key,)
            ).fetchone()
            delivered = not claimed or self.deliver(text, key)
            if not delivered:
                raise psycopg.Rollback(tx)
        return 204 if delivered else 502


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status):
        self.send_response(status)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.path != "/metrics":
            return self.reply(404)
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or not hmac.compare_digest(
            auth[0].encode(), self.server.expected
        ):
            return self.reply(401)
        if "Transfer-Encoding" in self.headers or "Content-Encoding" in self.headers:
            return self.reply(400)
        if self.headers.get_content_type() != "application/json":
            return self.reply(415)
        lengths = self.headers.get_all("Content-Length", [])
        keys = self.headers.get_all("Idempotency-Key", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,8}", lengths[0])
            or len(keys) != 1
            or not re.fullmatch(r"[a-f0-9]{64}", keys[0])
        ):
            return self.reply(400)
        length = int(lengths[0])
        if length > MAX_BYTES:
            return self.reply(413)
        try:
            body = self.rfile.read(length)
            status = self.server.process(keys[0], body) if len(body) == length else 400
        except Exception:
            # No credential, URL, server error text or user payload in logs.
            status = 503
        if status >= 500:
            print("通知未获确认，等待站点重试", file=sys.stderr)
        self.reply(status)


def main():
    os.umask(0o077)
    env = os.environ
    port = int(env.get("IOTA_NOTIFY_PORT", "8787"))
    if not 1 <= port <= 65535:
        raise ValueError
    token = required(env, "IOTA_METRIC_TOKEN")
    send = sender_for(env)
    database = required(env, "IOTA_NOTIFY_DATABASE_URL")
    with Relay(port, token, database, send) as server:
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit("通知适配器无法启动，请检查环境变量、TimescaleDB 和本机端口")

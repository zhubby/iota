"""Local-only signed rollout against an isolated iota process and ephemeral PKI."""

from pathlib import Path
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

import psycopg

from fleet import Device, arch, openssl, package

ROOT = Path(__file__).resolve().parents[2]


class FleetTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.admin = secrets.token_hex(32)
        self.viewer = secrets.token_hex(32)
        self.pki = self.dir / "pki"
        self.pki.mkdir()
        self.signer = self.dir / "signer.key"
        openssl(
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "90",
            "-subj",
            "/CN=FleetTest",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            self.pki / "ca.key",
            "-out",
            self.pki / "ca.pem",
        )
        openssl(
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-out",
            self.signer,
        )
        openssl("pkey", "-in", self.signer, "-pubout", "-out", self.pki / "release.pub")
        with socket.socket() as port:
            port.bind(("127.0.0.1", 0))
            self.port = port.getsockname()[1]
        config = (
            (ROOT / "examples/site-users.toml")
            .read_text()
            .replace("127.0.0.1:8080", f"127.0.0.1:{self.port}")
            .replace('roles = ["operator"]', 'roles = ["admin"]')
        )
        (self.dir / "site.toml").write_text(config)
        url = os.environ["IOTA_TIMESCALE_TEST_URL"]
        owner = self.enterContext(psycopg.connect(url, autocommit=True))
        schema = "iota_test_fleet_" + secrets.token_hex(12)
        owner.execute(f"CREATE SCHEMA {schema}")
        self.addCleanup(owner.execute, f"DROP SCHEMA {schema} CASCADE")
        separator = "&" if "?" in url else "?"
        self.database = f"{url}{separator}options=-csearch_path%3D{schema},public"
        self.start()

    def start(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("IOTA_")}
        env.update(
            IOTA_TIMESCALE_URL=self.database,
            IOTA_HTTP_ALICE_TOKEN=self.admin,
            IOTA_HTTP_BOB_TOKEN=self.viewer,
            IOTA_HTTP_CHEN_TOKEN=secrets.token_hex(32),
            IOTA_FLEET_PKI=str(self.pki),
        )
        self.site = subprocess.Popen(
            [ROOT / "target/debug/iota", "serve", "--config", "site.toml"],
            env=env,
            cwd=self.dir,
        )
        self.addCleanup(self.stop)
        for _ in range(200):
            if self.site.poll() is not None:
                self.fail("site exited before readiness")
            try:
                if self.api()["enrollment_enabled"]:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("site not ready")

    def stop(self):
        if self.site.poll() is None:
            self.site.terminate()
            self.site.wait(timeout=15)

    def api(self, body=None, path="", code=200, viewer=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(
                "GET" if body is None else "POST",
                "/api/v1/sites/lab/fleet" + path,
                None if body is None else json.dumps(body),
                {
                    "Content-Type": "application/json",
                    "Authorization": "Bearer "
                    + (self.viewer if viewer else self.admin),
                },
            )
            resp = conn.getresponse()
            self.assertEqual(code, resp.status)
            if body is not None:
                self.assertTrue(resp.headers.get("x-iota-operation-id"))
            return json.loads(resp.read())
        finally:
            conn.close()

    def board(self, name):
        root = self.dir / name
        root.mkdir()
        for f in ("ca.pem", "release.pub"):
            shutil.copy(self.pki / f, root / f)
        (root / "device.json").write_text(
            json.dumps(
                dict(
                    origin=f"http://127.0.0.1:{self.port}",
                    site_id="lab",
                    device_id=name,
                )
            )
        )
        (root / "initial").write_text("#!/bin/sh\nexit 0\n")
        (root / "initial").chmod(0o700)
        (root / "current").symlink_to("initial")
        return Device(root)

    @unittest.skipIf(os.geteuid() == 0, "installer deliberately rejects root")
    def test_install_once_without_activation(self):
        board = self.board("new")
        dest = self.dir / "install"
        cmd = [
            ROOT / "examples/fleet/install.sh",
            dest,
            board.root / "device.json",
            board.root / "ca.pem",
            board.root / "release.pub",
            board.root / "initial",
        ]
        subprocess.run(cmd, check=True, capture_output=True)
        self.assertFalse((dest / "identity").exists())
        self.assertEqual(
            (dest / "current").read_bytes(), (board.root / "initial").read_bytes()
        )
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)

    def test_end_to_end(self):
        def register(id):
            return dict(kind="register", device_id=id, arch=arch(), group="pilot")

        self.api(register("alpha"), code=403, viewer=True)
        self.api(register("Bad"), code=400)
        d = self.board("alpha")
        other = self.board("bravo")
        code = self.api(register("alpha"))["activation_code"]
        self.assertNotIn(code, json.dumps(self.api()))
        self.api(register("alpha"), code=409)
        with self.assertRaisesRegex(ValueError, "403"):
            other.enroll(code)
        d.enroll(code)
        with self.assertRaisesRegex(ValueError, "403"):
            d.enroll(code)
        other.enroll(self.api(register("bravo"))["activation_code"])
        self.api(dict(kind="move", device_id="bravo", group="others"))
        msg = d.signed("poll")
        d.post("agent", msg)
        with self.assertRaisesRegex(ValueError, "403"):
            d.post("agent", msg)
        old = d.signed("poll")
        d.enroll()
        with self.assertRaisesRegex(ValueError, "403"):
            d.post("agent", old)
        self.stop()
        self.start()
        self.assertIsNone(d.request("poll")["job"])
        file = self.dir / "agent"
        for version, exit_code, expected in [
            ("v1", 0, "healthy"),
            ("v2", 1, "rolled_back"),
        ]:
            file.write_text(f"#!/bin/sh\nexit {exit_code}\n")
            payload = package(file, version, arch(), self.signer)
            self.api(dict(payload, version="modified"), "/releases", 400)
            self.api(dict(payload, sha256="0" * 64), "/releases", 400)
            self.api(payload, "/releases", 403, True)
            self.api(payload, "/releases")
            self.api(payload, "/releases", 409)
            rollout = dict(
                kind="rollout", group="pilot", version=version, arch=arch(), limit=1
            )
            self.assertEqual(self.api(rollout)["count"], 1)
            self.api(rollout, code=409)
            job = d.request("poll")["job"]
            self.assertIsNone(other.request("poll")["job"])
            with self.assertRaisesRegex(ValueError, "403"):
                other.request("download", job_id=job["id"])
            with self.assertRaisesRegex(ValueError, "409"):
                d.request("progress", job_id=job["id"], stage="healthy")
            self.assertEqual(d.update()["stage"], expected)
            self.assertEqual(self.api()["jobs"][0]["stage"], expected)
            self.assertIsNone(d.request("poll")["job"])
            self.assertIn("exit 0", (d.root / "current").read_text())
        self.api(dict(kind="retire", device_id="alpha"))
        with self.assertRaisesRegex(ValueError, "403"):
            d.request("poll")
        self.api(dict(kind="reissue", device_id="alpha"), code=409)
        self.assertEqual(self.api()["devices"][0]["installed"], "v1")


if __name__ == "__main__":
    unittest.main()

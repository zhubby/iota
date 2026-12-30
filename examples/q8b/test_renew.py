"""Offline OpenSSL lab. No network, live CA or Docker access."""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import renew as r


class RenewalTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(tmp).resolve()
        site, broker = root / "site", root / "broker"
        for directory in (site, broker, root / "issued"):
            directory.mkdir()
        self.enterContext(
            patch.multiple(
                r,
                WORK=root,
                CA=root,
                SITE=site,
                BROKER=broker,
                LOCAL={"iota-site": site, "broker": broker},
                CRL=broker / "clients.crl",
            )
        )
        self.enterContext(patch.dict(os.environ, IOTA_TAIL_IP="100.64.0.1"))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.ssh = self.enterContext(patch.object(r, "board"))
        self.docker = self.enterContext(patch.object(r, "reload_broker"))
        self.preflight = self.enterContext(patch.object(r, "preflight"))
        shutil.copy(Path(__file__).with_name("ca.cnf"), root)
        (root / "index.txt").touch()
        for name in ("serial", "crlnumber"):
            (root / name).write_text("2100\n")
        self.req = [
            "openssl",
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "group:P-256",
            "-nodes",
        ]
        r.run(
            *self.req,
            "-x509",
            "-days",
            "730",
            "-subj",
            "/CN=test",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        )
        for name, path in r.LOCAL.items():
            csr = r.run(
                *self.req, "-subj", "/CN=" + name, "-keyout", path / (name + ".key")
            )
            (root / (name + ".csr")).write_bytes(csr)
            (path / (name + ".pem")).write_bytes(r.issue(name, csr))
        self.old = r.issue(
            r.DEVICE, r.run(*self.req, "-subj", "/CN=" + r.DEVICE, "-keyout", "old.key")
        )
        self.newcsr = r.run(*self.req, "-subj", "/CN=" + r.DEVICE, "-keyout", "new.key")
        self.active = self.old
        self.ssh.side_effect = self.request
        r.refresh_crl()

    def request(self, cmd, pem=None):
        if cmd == "prepare":
            return self.newcsr
        if cmd == "install":
            self.active = pem
        if cmd == "rollback":
            self.active = self.old
        return self.active

    def test_rehearsal_then_normal_check(self):
        r.perform(365)
        self.assertNotEqual(
            r.field(self.old, "-pubkey"), r.field(self.active, "-pubkey")
        )
        self.assertEqual(r.crl_serials(r.CRL.read_bytes()), {"2100", "2101", "2102"})
        prior = (r.CA / "index.txt").read_bytes()
        self.docker.reset_mock()
        r.perform(30)
        self.assertEqual((r.CA / "index.txt").read_bytes(), prior)
        self.docker.assert_not_called()

    def test_reject_wrong_subject_before_issuing(self):
        prior = (r.CA / "serial").read_bytes()
        with self.assertRaises(ValueError):
            r.issue(r.DEVICE, (r.CA / "broker.csr").read_bytes())
        self.assertEqual((r.CA / "serial").read_bytes(), prior)

    def test_crl_refresh_without_device(self):
        self.ssh.side_effect = TimeoutError
        with patch.object(r, "due", side_effect=[False, False, True, False]):
            with self.assertRaises(TimeoutError):
                r.perform(30)
        self.docker.assert_called_once()

    def test_preflight_failure_rolls_back(self):
        self.preflight.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            r.renew(r.DEVICE, 365)
        self.assertEqual(self.active, self.old)
        self.assertNotIn(r.serial(self.old), r.revoked())
        self.assertFalse((r.WORK / (r.DEVICE + ".pending")).exists())
        self.assertEqual(r.revoked(), {"2103"})
        self.preflight.side_effect = None
        self.assertTrue(r.renew(r.DEVICE, 365))
        self.assertEqual(r.serial(self.active), "2104")

    def test_stale_ledger_cannot_undo_revocations(self):
        index = r.CA / "index.txt"
        old_index = index.read_bytes()
        r.revoke(r.serial(self.old))
        r.refresh_crl()
        protected = r.CRL.read_bytes()
        index.write_bytes(old_index)
        with self.assertRaisesRegex(ValueError, "dropped revocations"):
            r.perform(365)
        self.assertEqual(protected, r.CRL.read_bytes())
        self.docker.assert_not_called()

    def test_resume_after_commit(self):
        def interrupt(cmd, pem=None):
            if cmd == "commit":
                raise TimeoutError
            return self.request(cmd, pem)

        self.ssh.side_effect = interrupt
        with self.assertRaises(TimeoutError):
            r.renew(r.DEVICE, 365)
        self.ssh.side_effect = self.request
        prior = (r.CA / "serial").read_bytes()
        r.perform(30)
        self.assertEqual(prior, (r.CA / "serial").read_bytes())
        self.assertEqual(r.revoked(), {r.serial(self.old)})

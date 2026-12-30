"""Offline Q8B certificate exchange checks. Requires Python 3 and OpenSSL 3."""

import fcntl
import importlib.util
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "renew_board", Path(__file__).with_name("renew-board.py")
)
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)


class BoardTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.openssl = shutil.which("openssl")
        self.restart = self.enterContext(patch.object(board, "restart"))
        self.enterContext(patch.object(board, "ROOT", self.root))
        self.enterContext(patch.object(board, "OPENSSL", self.openssl))
        self.enterContext(
            patch.object(board.grp, "getgrnam")
        ).return_value.gr_gid = os.getegid()
        self.ca("ca")
        initial = self.root / "new"
        initial.mkdir()
        csr = board.run(
            self.openssl,
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "group:P-256",
            "-nodes",
            "-keyout",
            initial / "device.key",
            "-subj",
            "/CN=q8b-thermal",
        )
        self.original = self.sign(csr)
        (initial / "device.pem").write_bytes(self.original)
        board.point("current", initial)

    def ca(self, name):
        board.run(
            self.openssl,
            "req",
            "-new",
            "-x509",
            "-days",
            "3",
            "-subj",
            "/CN=test",
            "-newkey",
            "ec",
            "-pkeyopt",
            "group:P-256",
            "-nodes",
            "-keyout",
            self.root / (name + ".key"),
            "-out",
            self.root / (name + ".pem"),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        )

    def sign(self, csr, ca="ca", purpose="clientAuth", cn="q8b-thermal", days=2):
        extensions = self.root / "ext.cnf"
        extensions.write_text(
            f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage={purpose}\n"
        )
        return board.run(
            self.openssl,
            "x509",
            "-req",
            "-in",
            "-",
            "-subj",
            "/CN=" + cn,
            "-days",
            str(days),
            "-CA",
            self.root / (ca + ".pem"),
            "-CAkey",
            self.root / (ca + ".key"),
            "-set_serial",
            "2",
            "-extfile",
            extensions,
            data=csr,
        )

    def test_reentrant_rotation_and_commit(self):
        self.assertEqual(board.exchange(b"status\n"), self.original)
        last = b""
        for _ in range(2):
            source = board.version("current")
            csr = board.exchange(b"prepare\n")
            self.assertEqual(board.exchange(b"prepare\n"), csr)
            self.assertNotEqual(csr, last)
            self.assertNotIn(b"PRIVATE KEY", csr)
            cert = self.sign(csr)
            self.assertEqual(board.exchange(b"install\n" + cert), cert)
            self.assertEqual(board.exchange(b"install\n" + cert), cert)
            self.assertEqual(board.version("previous"), source)
            self.assertEqual((source / "device.key").stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                (board.version("current") / "device.key").stat().st_mode & 0o777, 0o640
            )
            self.assertEqual(board.exchange(b"commit\n"), cert)
            self.assertEqual(board.exchange(b"commit\n"), cert)
            with self.assertRaises(ValueError):
                board.exchange(b"rollback\n")
            last = csr
        self.assertEqual(self.restart.call_count, 2)

    def test_restart_failure_and_explicit_rollback(self):
        csr = board.exchange(b"prepare\n")
        cert = self.sign(csr)
        self.restart.side_effect = [OSError("test restart failure"), None]
        with self.assertRaises(OSError):
            board.exchange(b"install\n" + cert)
        self.assertEqual(board.exchange(b"status\n"), self.original)
        self.assertEqual(board.exchange(b"prepare\n"), csr)
        self.restart.side_effect = None
        self.assertEqual(board.exchange(b"install\n" + cert), cert)
        self.assertEqual(board.exchange(b"rollback\n"), self.original)
        with self.assertRaises(ValueError):
            board.exchange(b"rollback\n")
        self.assertEqual(board.exchange(b"status\n"), self.original)

    def test_killed_after_switch_restores_on_reconnect(self):
        csr = board.exchange(b"prepare\n")
        cert = self.sign(csr)
        self.restart.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            board.exchange(b"install\n" + cert)
        self.restart.side_effect = None
        self.assertEqual(board.exchange(b"status\n"), self.original)
        self.assertEqual(board.exchange(b"prepare\n"), csr)
        self.assertEqual(board.exchange(b"install\n" + cert), cert)
        board.point(".pending", board.version("current"))
        self.assertNotEqual(board.exchange(b"prepare\n"), csr)

    def test_cannot_restore_stale_previous(self):
        cert = self.sign(board.exchange(b"prepare\n"))
        board.exchange(b"install\n" + cert)
        with patch.object(
            board.time, "time", return_value=time.time() + board.ROLLBACK_SECONDS
        ):
            with self.assertRaises(ValueError):
                board.exchange(b"rollback\n")
        self.assertEqual(board.exchange(b"status\n"), cert)

    def test_malformed_untrusted_or_wrong_pem_is_rejected(self):
        self.ca("bad")
        csr = board.exchange(b"prepare\n")
        cert = self.sign(csr)
        for bad in [
            b"status",
            b"status\nhelp",
            b"shell\n",
            b"install\n" + b"x" * board.LIMIT,
            b"install\n" + cert * 2,
            b"install\n" + self.sign(csr, cn="wrong"),
            b"install\n" + self.sign(csr, purpose="serverAuth"),
            b"install\n" + self.sign(csr, ca="bad"),
            b"install\n" + self.sign(csr, purpose="clientAuth,serverAuth"),
        ]:
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                board.exchange(bad)
            self.assertEqual(board.exchange(b"status\n"), self.original)
        self.restart.assert_not_called()
        board.exchange(b"install\n" + cert)
        board.exchange(b"prepare\n")
        with self.assertRaisesRegex(ValueError, "key mismatch"):
            board.exchange(b"install\n" + self.original)
        self.assertEqual(board.exchange(b"status\n"), cert)

    def test_expired_leaf(self):
        cert = self.sign(board.exchange(b"prepare\n"), days=1)
        original_run = board.run

        def verify_later(*args, **kwargs):
            if args[1] == "verify":
                args = (*args, "-attime", str(int(time.time()) + 2 * 86400))
            return original_run(*args, **kwargs)

        with patch.object(board, "run", verify_later):
            with self.assertRaises(subprocess.CalledProcessError):
                board.exchange(b"install\n" + cert)
        self.assertEqual(board.exchange(b"status\n"), self.original)

    def test_lock_and_foreign_directory(self):
        fd = os.open(self.root, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                board.exchange(b"prepare\n")
        finally:
            os.close(fd)
        (self.root / ".pending").symlink_to(self.root.parent)
        with self.assertRaises(ValueError):
            board.exchange(b"prepare\n")


if __name__ == "__main__":
    unittest.main()

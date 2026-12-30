#!/usr/bin/python3 -I
"""Q8B SSH forced command. The root-owned credential directory is never user input."""

import fcntl
import grp
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path("/etc/iota-q8b")
OPENSSL = "/usr/bin/openssl"
SYSTEMCTL = "/usr/bin/systemctl"
SERVICE = "iota-thermal.service"
LIMIT = 16384
ROLLBACK_SECONDS = 600


def run(*command, data=b""):
    return subprocess.run(
        command,
        input=data,
        check=True,
        capture_output=True,
        timeout=20,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    ).stdout


def version(name):
    link = ROOT / name
    if not link.is_symlink():
        raise ValueError("missing version")
    path = link.resolve(strict=True)
    if path.parent != ROOT or not re.fullmatch(r"new|renew-[a-z0-9_]+", path.name):
        raise ValueError("invalid version")
    return path


def point(name, directory):
    tmp = ROOT / ".link-next"
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(directory.name)
    tmp.replace(ROOT / name)


def persist(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare():
    if not (ROOT / ".pending").is_symlink():
        path = Path(tempfile.mkdtemp(prefix="renew-", dir=ROOT))
        run(
            OPENSSL,
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "group:P-256",
            "-out",
            path / "device.key",
        )
        run(
            OPENSSL,
            "req",
            "-new",
            "-key",
            path / "device.key",
            "-subj",
            "/CN=q8b-thermal",
            "-out",
            path / "device.csr",
        )
        for name in ("device.key", "device.csr"):
            with (path / name).open("rb") as saved:
                os.fsync(saved.fileno())
        persist(path)
        point(".pending", path)
    return (version(".pending") / "device.csr").read_bytes()


def validate(cert, directory):
    def field(*args):
        return run(OPENSSL, "x509", "-noout", *args, data=cert).strip()

    # Compare the re-encoded PEM too, rejecting extra certificates or trailing data.
    if run(OPENSSL, "x509", data=cert) != cert:
        raise ValueError("expected one PEM")
    run(
        OPENSSL,
        "verify",
        "-trusted",
        ROOT / "ca.pem",
        "-purpose",
        "sslclient",
        data=cert,
    )
    if field("-subject", "-nameopt", "RFC2253") != b"subject=CN=q8b-thermal":
        raise ValueError("wrong client")
    if b"CA:FALSE" not in field("-ext", "basicConstraints"):
        raise ValueError("expected leaf")
    eku = field("-ext", "extendedKeyUsage").splitlines()
    if len(eku) != 2 or eku[1].strip() != b"TLS Web Client Authentication":
        raise ValueError("wrong purpose")
    field("-checkend", "0")
    pub = run(OPENSSL, "pkey", "-in", directory / "device.key", "-pubout")
    if pub.strip() != field("-pubkey"):
        raise ValueError("key mismatch")


def access(directory, active):
    group = grp.getgrnam("iota-mqtt").gr_gid
    directory.chmod(0o700)
    for name in ("device.key", "device.pem"):
        path = directory / name
        os.chown(path, -1, group if active else os.getegid())
        path.chmod(0o640 if active else 0o600)
    if active:
        os.chown(directory, -1, group)
        directory.chmod(0o750)


def restart():
    run(SYSTEMCTL, "restart", SERVICE)
    run(SYSTEMCTL, "is-active", "--quiet", SERVICE)


def recover():
    # A killed SSH process may leave the pointer ahead of the live service.
    if not (ROOT / ".source").is_symlink():
        return
    source, target = version(".source"), version(".target")
    access(source, True)
    point("current", source)
    access(target, False)
    restart()
    (ROOT / ".source").unlink()
    persist(ROOT)
    (ROOT / ".target").unlink()


def activate(source, target, consumed):
    if source == target:
        raise ValueError("duplicate target")
    point(".target", target)
    persist(ROOT)
    point(".source", source)
    persist(ROOT)
    try:
        access(target, True)
        point("current", target)
        access(source, False)
        restart()
    except Exception:
        recover()
        raise
    (ROOT / ".source").unlink()
    persist(ROOT)
    (ROOT / ".target").unlink()
    (ROOT / consumed).unlink()


def install(cert, current):
    if (current / "device.pem").read_bytes() == cert:
        return
    target = version(".pending")
    validate(cert, target)
    pem = target / "device.pem"
    with pem.open("wb") as out:
        out.write(cert)
        out.flush()
        os.fsync(out.fileno())
    persist(target)
    point("previous", current)
    try:
        activate(current, target, ".pending")
    except Exception:
        (ROOT / "previous").unlink()
        raise


def rollback(current):
    previous = version("previous")
    age = time.time() - (ROOT / "previous").lstat().st_mtime
    if previous == current or not 0 <= age < ROLLBACK_SECONDS:
        raise ValueError("rollback unavailable")
    validate((previous / "device.pem").read_bytes(), previous)
    activate(current, previous, "previous")


def handle(request):
    cmd, sep, body = request.partition(b"\n")
    if len(request) > LIMIT or not sep or (body and cmd != b"install"):
        raise ValueError("invalid request")
    recover()
    current = version("current")
    # Activation finished but SSH was cut before the consumed link was removed.
    for name in (".pending", "previous"):
        if (ROOT / name).is_symlink() and version(name) == current:
            (ROOT / name).unlink()
    if cmd == b"status":
        pass
    elif cmd == b"prepare":
        return prepare()
    elif cmd == b"install":
        install(body.rstrip(b"\r\n") + b"\n", current)
    elif cmd == b"rollback":
        rollback(current)
    elif cmd == b"commit":
        (ROOT / "previous").unlink(missing_ok=True)
    else:
        raise ValueError("unsupported command")
    return (version("current") / "device.pem").read_bytes()


def exchange(request):
    fd = os.open(ROOT, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        response = handle(request)
        os.fsync(fd)
        return response
    finally:
        os.close(fd)


if __name__ == "__main__":
    if len(sys.argv) != 1 or os.geteuid() != 0:
        sys.exit("root forced command without arguments required")
    os.umask(0o077)
    signal.alarm(15)
    frame = sys.stdin.buffer.read(LIMIT + 1)
    signal.alarm(0)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        sys.stdout.buffer.write(exchange(frame))
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Q8B credential operation failed")

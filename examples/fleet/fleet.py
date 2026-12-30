#!/usr/bin/env python3
"""IoTA Linux board enrollment and opt-in signed update client."""

import argparse
import base64
import fcntl
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ARCHES = ("x86_64", "aarch64", "armv7l", "riscv64")
MAX_BINARY = 16 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def openssl(*args, data=b""):
    return subprocess.run(
        ["openssl", *args], input=data, capture_output=True, check=True, timeout=20
    ).stdout


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        file.write(data)
        file.flush()
        os.fchmod(file.fileno(), mode)
        os.fsync(file.fileno())
    os.replace(file.name, path)
    sync_dir(path.parent)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def encode(data):
    return base64.b64encode(data).decode("ascii")


def arch():
    return {"arm64": "aarch64", "AMD64": "x86_64"}.get(
        platform.machine(), platform.machine()
    )


def descriptor(version, machine, digest):
    require(
        re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", version) and machine in ARCHES,
        "版本号或架构错误",
    )
    return f"iota-linux-agent-v1\n{version}\n{machine}\n{digest}\n".encode()


def package(binary, version, machine, key):
    data = binary.read_bytes()
    require(0 < len(data) <= MAX_BINARY, "文件大小必须在 1 B 至 16 MiB 之间")
    digest = hashlib.sha256(data).hexdigest()
    sig = openssl(
        "dgst", "-sha256", "-sign", key, data=descriptor(version, machine, digest)
    )
    return dict(
        version=version,
        arch=machine,
        sha256=digest,
        signature=encode(sig),
        payload=encode(data),
    )


def check_package(pack, job, root):
    require(
        pack["version"] == job["version"] and pack["arch"] == job["arch"] == arch(),
        "目标版本或架构不匹配",
    )
    data = base64.b64decode(pack["payload"], validate=True)
    require(
        0 < len(data) <= MAX_BINARY
        and hashlib.sha256(data).hexdigest() == pack["sha256"],
        "摘要错误",
    )
    with tempfile.NamedTemporaryFile(dir=root) as sig:
        sig.write(base64.b64decode(pack["signature"], validate=True))
        sig.flush()
        openssl(
            "dgst",
            "-sha256",
            "-verify",
            root / "release.pub",
            "-signature",
            sig.name,
            data=descriptor(pack["version"], pack["arch"], pack["sha256"]),
        )
    return data


class Device:
    def __init__(self, root):
        self.root = root
        self.config = json.loads((root / "device.json").read_text())
        self.site, self.device = self.config["site_id"], self.config["device_id"]
        for value in (self.site, self.device):
            require(
                re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", value), "站点或设备 ID 不合法"
            )
        url = urlsplit(self.config["origin"])
        require(
            url.hostname
            and not (url.username or url.password or url.query or url.fragment)
            and url.path in ("", "/")
            and (
                url.scheme == "https"
                or (url.scheme == "http" and url.hostname in ("127.0.0.1", "::1"))
            ),
            "仅限 HTTPS 或本机回环",
        )
        self.url = url

    def post(self, action, payload):
        # Deliberately do not follow redirects or send ambient credentials.
        client = (
            http.client.HTTPSConnection
            if self.url.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = client(self.url.hostname, self.url.port, timeout=30)
        try:
            conn.request(
                "POST",
                f"/api/v1/sites/{self.site}/fleet/{action}",
                json.dumps(payload),
                {"Content-Type": "application/json"},
            )
            response = conn.getresponse()
            require(response.status == 200, f"站点返回 HTTP {response.status}")
            return json.loads(response.read(24 * 1024 * 1024))
        finally:
            conn.close()

    def signed(self, kind, **args):
        ident = self.root / "identity"
        serial = (ident / "serial").read_text()
        seq = int((ident / "seq").read_text()) + 1
        atomic(ident / "seq", str(seq).encode())
        body = json.dumps(dict(kind=kind, **args), separators=(",", ":"))
        msg = f"iota-fleet-v1\n{self.site}\n{self.device}\n{serial}\n{seq}\n{body}".encode()
        signature = openssl("dgst", "-sha256", "-sign", ident / "client.key", data=msg)
        return dict(
            device_id=self.device,
            serial=serial,
            seq=seq,
            body=body,
            signature=encode(signature),
        )

    def request(self, kind, **args):
        return self.post("agent", self.signed(kind, **args))

    def enroll(self, code=None):
        folder = Path(tempfile.mkdtemp(prefix="identity-", dir=self.root))
        key = folder / "client.key"
        openssl(
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-out",
            key,
        )
        csr = openssl("req", "-new", "-key", key, "-subj", "/CN=untrusted").decode()
        if code is not None:
            result = self.post(
                "activate", dict(device_id=self.device, code=code, csr=csr)
            )
        else:
            result = self.request("rotate", csr=csr)
        require(
            (result["site_id"], result["device_id"]) == (self.site, self.device),
            "签发身份错误",
        )
        cert = folder / "client.pem"
        atomic(cert, result["cert"].encode())
        openssl(
            "verify", "-purpose", "sslclient", "-CAfile", self.root / "ca.pem", cert
        )
        require(
            openssl("x509", "-in", cert, "-pubkey", "-noout")
            == openssl("pkey", "-in", key, "-pubout"),
            "证书公钥不匹配",
        )
        require(
            int(
                openssl("x509", "-in", cert, "-noout", "-serial")
                .decode()
                .split("=")[1],
                16,
            )
            == int(result["serial"], 16),
            "证书序列号错误",
        )
        atomic(folder / "serial", result["serial"].encode())
        atomic(folder / "seq", b"0")
        self.swap_link("identity", folder.name)
        return {"device": self.device, "cert_until": result["cert_until"]}

    def swap_link(self, name, target):
        tmp = self.root / (name + ".new")
        tmp.unlink(missing_ok=True)
        tmp.symlink_to(target)
        os.replace(tmp, self.root / name)
        sync_dir(self.root)

    def health(self):
        # Local fixed interface. Never evaluate a command supplied by the server.
        try:
            hook = self.root / "restart-and-check"
            argv = [hook] if hook.is_file() else [self.root / "current", "--help"]
            subprocess.run(
                argv,
                check=True,
                timeout=45,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=self.root,
            )
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    def complete(self, journal, stage):
        journal["stage"] = stage
        atomic(self.root / "install.json", json.dumps(journal).encode())
        self.request("progress", job_id=journal["job_id"], stage=stage)
        (self.root / "install.json").unlink()
        sync_dir(self.root)
        return {"stage": stage, "job_id": journal["job_id"]}

    def rollback(self, journal):
        self.swap_link("current", journal["previous"])
        return self.complete(journal, "rolled_back" if self.health() else "failed")

    def update(self):
        path = self.root / "install.json"
        if path.exists():
            # A failed reply must not reinstall the same artifact.
            journal = json.loads(path.read_text())
            if "stage" in journal:
                return self.complete(journal, journal["stage"])
            if os.readlink(self.root / "current") != journal["previous"]:
                return self.rollback(journal)
            job = self.request("poll")["job"]
            if job and job["id"] == journal["job_id"] and job["stage"] == "installing":
                return self.rollback(journal)
            path.unlink()
        job = self.request("poll")["job"]
        if not job:
            return {"job": None}
        require(job["stage"] == "pending", "请核对上次安装记录")
        current = self.root / "current"
        require(current.is_symlink() and current.is_file(), "缺少可信的初始版本")
        pack = self.request("download", job_id=job["id"])
        try:
            binary = check_package(pack, job, self.root)
        except (ValueError, KeyError, subprocess.CalledProcessError):
            self.request("progress", job_id=job["id"], stage="rejected")
            raise
        candidate = "agent-" + pack["sha256"]
        atomic(self.root / candidate, binary, 0o755)
        journal = {"job_id": job["id"], "previous": os.readlink(current)}
        atomic(path, json.dumps(journal).encode())
        self.request("progress", job_id=job["id"], stage="installing")
        self.swap_link("current", candidate)
        if not self.health():
            return self.rollback(journal)
        return self.complete(journal, "healthy")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/var/lib/iota-fleet"))
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("activate", "rotate", "poll", "update"):
        sub.add_parser(name)
    sign = sub.add_parser("sign")
    sign.add_argument("--version", required=True)
    sign.add_argument("--arch", choices=ARCHES, required=True)
    sign.add_argument("--key", type=Path, required=True)
    sign.add_argument("binary", type=Path)
    sign.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.action == "sign":
        pack = package(args.binary, args.version, args.arch, args.key)
        with args.output.open("x") as output:
            json.dump(pack, output)
        return
    root = args.root.resolve()
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        device = Device(root)
        if args.action == "activate":
            result = device.enroll(getpass.getpass("单次激活码：").strip())
        elif args.action == "rotate":
            result = device.enroll()
        elif args.action == "poll":
            result = device.request("poll")
        else:
            result = device.update()
        print(json.dumps(result))
        if result.get("stage") in ("rolled_back", "failed"):
            sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
        http.client.HTTPException,
    ) as error:
        sys.exit(f"操作失败：{error}")

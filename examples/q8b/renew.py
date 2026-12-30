"""Unattended, single-site IoTA lab renewal. Run as the macOS site owner."""

import datetime as dt
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import time

HOME = Path.home() / ".local/share/iota/q8b"
WORK = HOME / "renew"
CA = HOME / "ca"
BROKER = HOME / "broker"
SITE = HOME / "station-tls"
CRL = BROKER / "clients.crl"
DEVICE = "q8b-thermal"
LOCAL = {"iota-site": SITE, "broker": BROKER}
CONTAINER = "iota-q8b-broker-1"
LABEL = "net.iota.q8b-renew"


def log(event, **fields):
    print(
        json.dumps(
            dict(
                utc=dt.datetime.now(dt.timezone.utc).isoformat(), event=event, **fields
            )
        ),
        flush=True,
    )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, data=b"", timeout=45):
    return subprocess.run(
        args, input=data, cwd=CA, capture_output=True, check=True, timeout=timeout
    ).stdout


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def board(action, pem=b""):
    return run(
        "/usr/bin/ssh",
        "-T",
        "-F",
        "/dev/null",
        "-i",
        WORK / "id_ed25519",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={HOME}/q8b_known_hosts",
        "iota-renew@" + os.environ["IOTA_AGENT_HOST"],
        data=action.encode() + b"\n" + pem,
    )


def field(cert, *args):
    return run("openssl", "x509", "-noout", *args, data=cert).strip()


def serial(cert):
    value = field(cert, "-serial").decode().split("=")[1]
    require(re.fullmatch("[0-9A-F]+", value), "unexpected serial")
    return value


def expiry(pem, crl=False):
    cmd = ("crl", "-nextupdate") if crl else ("x509", "-enddate")
    value = run("openssl", *cmd, "-noout", "-dateopt", "iso_8601", data=pem)
    return dt.datetime.strptime(
        value.decode().strip().split("=")[1], "%Y-%m-%d %H:%M:%SZ"
    ).replace(tzinfo=dt.timezone.utc)


def due(pem, days, crl=False):
    return expiry(pem, crl) <= dt.datetime.now(dt.timezone.utc) + dt.timedelta(
        days=days
    )


def identity(name, pem):
    require(
        field(pem, "-subject", "-nameopt", "RFC2253") == f"subject=CN={name}".encode(),
        "unexpected identity",
    )
    number = serial(pem)
    require(
        (CA / "issued" / (number + ".pem")).read_bytes() == pem, "unknown certificate"
    )
    return number


def issue(name, csr):
    require(name in (*LOCAL, DEVICE), "unknown role")
    run("openssl", "req", "-noout", "-verify", data=csr)
    subject = run(
        "openssl",
        "req",
        "-noout",
        "-subject",
        "-nameopt",
        "RFC2253",
        data=csr,
    ).strip()
    require(subject == f"subject=CN={name}".encode(), "invalid CSR identity")
    purpose = "server" if name == "broker" else "client"
    pem = run(
        "openssl",
        "ca",
        "-batch",
        "-config",
        "ca.cnf",
        "-notext",
        "-extensions",
        purpose,
        "-subj",
        "/CN=" + name,
        "-in",
        "/dev/stdin",
        data=csr,
    )
    identity(name, pem)
    run(
        "openssl", "verify", "-trusted", "ca.pem", "-purpose", "ssl" + purpose, data=pem
    )
    require(
        field(pem, "-pubkey")
        == run("openssl", "req", "-pubkey", "-noout", data=csr).strip(),
        "CSR key mismatch",
    )
    log("issued", role=name, serial=serial(pem), expiry=expiry(pem).isoformat())
    return pem


def revoked():
    return {
        row[3]
        for line in (CA / "index.txt").read_text().splitlines()
        if (row := line.split("\t"))[0] == "R"
    }


def crl_serials(data):
    dump = run("openssl", "crl", "-noout", "-text", data=data)
    return set(re.findall(r"Serial Number: ([0-9A-F]+)", dump.decode()))


def refresh_crl():
    if CRL.exists():
        require(
            crl_serials(CRL.read_bytes()) <= revoked(), "CA ledger dropped revocations"
        )
    data = run("openssl", "ca", "-config", "ca.cnf", "-gencrl")
    output = subprocess.run(
        ["openssl", "crl", "-noout", "-verify", "-CAfile", "ca.pem"],
        cwd=CA,
        input=data,
        capture_output=True,
        check=True,
        timeout=15,
    )
    require(b"verify OK" in output.stderr + output.stdout, "bad CRL signature")
    require(
        crl_serials(data) == revoked() and not due(data, 14, True), "incomplete CRL"
    )
    with tempfile.NamedTemporaryFile(dir=WORK) as f:
        f.write(data)
        f.flush()
        run(
            "openssl",
            "verify",
            "-trusted",
            "ca.pem",
            "-crl_check",
            "-CRLfile",
            f.name,
            SITE / "iota-site.pem",
        )
    atomic(CRL, data)
    log("crl", next_update=expiry(data, True).isoformat(), revoked=sorted(revoked()))


def preflight():
    result = run(
        "docker",
        "exec",
        "iota-q8b-site-1",
        "/bin/iota",
        "device-preflight",
        "--broker-url",
        "mqtts://broker:8883",
        "--site",
        "lab",
        "--device",
        DEVICE,
        "--ca",
        "/etc/iota-tls/ca.pem",
        "--client-cert",
        "/etc/iota-tls/iota-site.pem",
        "--client-key",
        "/etc/iota-tls/iota-site.key",
        "--timeout-ms",
        "35000",
    )
    require(
        b"passed manifest=true availability=true report=true" in result
        and b"command_published=false" in result,
        "missing telemetry",
    )
    log("preflight", command_published=False)


def reload_broker():
    run("docker", "restart", CONTAINER, timeout=60)
    for _ in range(15):
        try:
            ip = os.environ["IOTA_TAIL_IP"]
            reply = run(
                "openssl",
                "s_client",
                "-connect",
                ip + ":18883",
                "-verify_ip",
                ip,
                "-verify_return_error",
                "-CAfile",
                "ca.pem",
                "-cert",
                SITE / "iota-site.pem",
                "-key",
                SITE / "iota-site.key",
                timeout=6,
            )
            require(
                serial(reply) == serial((BROKER / "broker.pem").read_bytes()),
                "broker serial",
            )
            require(
                run("docker", "exec", CONTAINER, "cat", "/etc/iota-broker/clients.crl")
                == CRL.read_bytes(),
                "broker CRL",
            )
            log("broker-reloaded", serial=serial(reply))
            return
        except (subprocess.SubprocessError, ValueError):
            time.sleep(1)
    raise ValueError("broker did not recover")


def revoke(number):
    run(
        "openssl",
        "ca",
        "-config",
        "ca.cnf",
        "-revoke",
        "issued/" + number + ".pem",
        "-crl_reason",
        "superseded",
    )


def exchange(name, old, new):
    if name == DEVICE:
        require(board("install", new) == new, "device readback")
        try:
            preflight()
        except Exception:
            require(board("rollback") == old, "rollback failed")
            # The discarded CSR is gone on the board. Retire the unconfirmed
            # certificate and request a fresh key on the next attempt.
            revoke(serial(new))
            (WORK / (name + ".pending")).unlink()
            log("rolled-back", role=name)
            raise
        require(board("commit") == new, "commit failed")
    else:
        path = LOCAL[name] / (name + ".pem")
        require(path.read_bytes() in (old, new), "unexpected local version")
        require(
            field(new, "-pubkey")
            == run(
                "openssl", "pkey", "-pubout", "-in", path.with_suffix(".key")
            ).strip(),
            "local key mismatch",
        )
        if name == "broker":
            run(
                "openssl",
                "verify",
                "-trusted",
                "ca.pem",
                "-verify_ip",
                os.environ["IOTA_TAIL_IP"],
                data=new,
            )
            run(
                "openssl",
                "verify",
                "-trusted",
                "ca.pem",
                "-verify_hostname",
                "broker",
                data=new,
            )
        atomic(path, new)
        try:
            reload_broker()
        except Exception:
            atomic(path, old)
            reload_broker()
            raise


def renew(name, days):
    # Journal the exact predecessor and successor before touching the live files.
    journal = WORK / (name + ".pending")
    current = (
        board("status")
        if name == DEVICE
        else (LOCAL[name] / (name + ".pem")).read_bytes()
    )
    number = identity(name, current)
    if journal.exists():
        pair = json.loads(journal.read_text())
        old, new = [value.encode() for value in pair]
        require(current in (old, new), "unexpected active generation")
    else:
        require(number not in revoked(), "active serial revoked")
        if not due(current, days):
            log("valid", role=name, serial=number, expiry=expiry(current).isoformat())
            return False
        csr = (
            board("prepare") if name == DEVICE else (CA / (name + ".csr")).read_bytes()
        )
        new = issue(name, csr)
        old = current
        atomic(journal, json.dumps([old.decode(), new.decode()]).encode())
    previous = identity(name, old)
    successor = identity(name, new)
    if successor in revoked() and current == old and previous not in revoked():
        journal.unlink()
        raise ValueError("discarded revoked candidate")
    require(previous != successor and successor not in revoked(), "invalid successor")
    if previous not in revoked():
        exchange(name, old, new)
        revoke(previous)
    else:
        require(current == new, "revoked predecessor still active")
    log("superseded", role=name, old=previous, new=successor)
    return True


def perform(days):
    # A lost board must not prevent renewal of the broker's local trust material.
    require(crl_serials(CRL.read_bytes()) <= revoked(), "CA ledger dropped revocations")
    dirty = WORK / "reload.pending"
    changed = False
    try:
        for name in (*LOCAL, DEVICE):
            changed |= renew(name, days)
    finally:
        if (
            dirty.exists()
            or changed
            or revoked() != crl_serials(CRL.read_bytes())
            or due(CRL.read_bytes(), 14, True)
        ):
            atomic(dirty, b"pending")
            refresh_crl()
            reload_broker()
            dirty.unlink()
    if changed:
        preflight()
        for name in (*LOCAL, DEVICE):
            (WORK / (name + ".pending")).unlink(missing_ok=True)
    log(
        "complete", changed=changed, crl_next=expiry(CRL.read_bytes(), True).isoformat()
    )


def plist():
    relay = Path.home() / "Library/LaunchAgents/net.iota.q8b-ipc.plist"
    host = plistlib.loads(relay.read_bytes())["EnvironmentVariables"]["IOTA_AGENT_HOST"]
    env = {
        "PATH": f"/opt/homebrew/opt/openssl@3/bin:{Path.home()}/.local/bin:/opt/homebrew/bin:/usr/bin:/bin",
        "DOCKER_CONTEXT": "orbstack",
        "IOTA_AGENT_HOST": host,
        "LC_ALL": "C",
    }
    plistlib.dump(
        {
            "Label": LABEL,
            "RunAtLoad": True,
            "StartInterval": 86400,
            "EnvironmentVariables": env,
            "ProgramArguments": [
                "/opt/homebrew/bin/python3",
                "-I",
                str(WORK / "renew.py"),
            ],
            "StandardOutPath": str(WORK / "audit.jsonl"),
            "StandardErrorPath": str(WORK / "error.log"),
        },
        sys.stdout.buffer,
    )


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["--plist"]:
        return plist()
    require(sys.argv[1:] in ([], ["--rehearse"]), "unknown argument")
    os.environ["LC_ALL"] = "C"
    params = dict(
        line.split("=", 1)
        for line in (HOME / "compose.env").read_text().splitlines()
        if "=" in line
    )
    network = ipaddress.ip_network("100.64.0.0/10")
    for value in [params["IOTA_TAIL_IP"], os.environ["IOTA_AGENT_HOST"]]:
        require(ipaddress.IPv4Address(value) in network, "unknown network")
    os.environ["IOTA_TAIL_IP"] = params["IOTA_TAIL_IP"]
    with (WORK / "renew.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(
            not due((CA / "ca.pem").read_bytes(), 366), "issuer needs manual rotation"
        )
        perform(365 if "--rehearse" in sys.argv else 30)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log(
            "failed",
            reason=str(exc) if type(exc) is ValueError else type(exc).__name__,
            tool=Path(exc.cmd[0]).name
            if isinstance(exc, subprocess.SubprocessError) and hasattr(exc, "cmd")
            else None,
        )
        sys.exit(1)

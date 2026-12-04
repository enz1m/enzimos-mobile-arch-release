#!/usr/bin/env python3
"""Receive an authenticated, mobile-signed Pacman snapshot on loopback."""
import base64
import binascii
import fcntl
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from repo_release import DIGEST, MAX_BYTES, MAX_FILES, METADATA, REQUIRED, digest, package_name, validate, verify

ROOT = Path(os.environ.get("ENZIM_ARCH_STATE", "/srv/enzimos-mobile-pacman/state"))
CONFIG = Path(os.environ.get("ENZIM_ARCH_CONFIG", "/etc/enzimos-mobile-pacman"))
KEYRING = CONFIG / "release-key.gpg"
TOKEN = CONFIG / "upload-token"
RESERVE = 3 * 1024**3


def current_release():
    link = ROOT / "current"
    if not link.is_symlink():
        return {"release": "bootstrap", "sequence": 0, "packages": 0}
    return json.loads((link / "release.json").read_text())


def unpack(bundle, output):
    seen = set()
    total = 0
    with tarfile.open(bundle, "r|gz") as archive:
        for item in archive:
            name = item.name
            if name in seen or len(seen) >= MAX_FILES:
                raise ValueError("Duplicate or excessive snapshot files.")
            seen.add(name)
            if not item.isfile() or not (name == "release.json" or name in METADATA or package_name(name)):
                raise ValueError("Snapshot contains an unsupported member.")
            limit = 4096 if name == "release.json" or name.endswith(".sig") else (
                32 * 1024**2 if name in METADATA else MAX_BYTES
            )
            total += item.size
            if not 0 < item.size <= limit or total > MAX_BYTES or shutil.disk_usage(ROOT).free < item.size + RESERVE:
                raise ValueError("Snapshot exceeds file or storage limits.")
            with archive.extractfile(item) as source, (output / name).open("xb") as destination:
                shutil.copyfileobj(source, destination, 1024 * 1024)
    if not REQUIRED.issubset(seen) or "release.json" not in seen:
        raise ValueError("Snapshot is missing required metadata.")
    manifest = output / "release.json"
    metadata = json.loads(manifest.read_text())
    manifest.unlink()
    if (not isinstance(metadata, dict) or metadata.get("schema") != 1
            or type(metadata.get("sequence")) is not int or metadata["sequence"] <= 0
            or not isinstance(metadata.get("parent"), str)
            or (metadata["parent"] != "bootstrap" and not DIGEST.fullmatch(metadata["parent"]))):
        raise ValueError("Invalid snapshot metadata.")
    return metadata


def activate(snapshot_id):
    pending = ROOT / "current.next"
    pending.unlink(missing_ok=True)
    pending.symlink_to(Path("releases") / snapshot_id)
    pending.replace(ROOT / "current")


def promote(bundle, signature):
    verify(KEYRING, bundle, signature)
    snapshot_id = digest(bundle)
    with (ROOT / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = current_release()
        if current["release"] == snapshot_id:
            return current
        final = ROOT / "releases" / snapshot_id
        if final.exists():
            receipt = json.loads((final / "release.json").read_text())
            if receipt.get("parent") != current["release"] or receipt["sequence"] <= current["sequence"]:
                raise ValueError("An old release cannot be replayed.")
            activate(snapshot_id)
            return receipt
        with tempfile.TemporaryDirectory(prefix="verify-", dir=ROOT / "incoming") as temporary:
            scratch = Path(temporary)
            metadata = unpack(bundle, scratch)
            if metadata["parent"] != current["release"] or metadata["sequence"] <= current["sequence"]:
                raise ValueError("Active release changed. Sign a new snapshot against it.")
            pool = ROOT / "packages"
            packages = validate(scratch, KEYRING, pool)
            for filename, expected in packages.items():
                target = pool / filename
                if (scratch / filename).exists() and target.exists():
                    if digest(target) != expected:
                        raise ValueError(f"Versioned filename already exists with different bytes. Bump the pkgrel for {filename}.")
                    if (pool / (filename + ".sig")).exists():
                        verify(KEYRING, target, pool / (filename + ".sig"))
            for filename in packages:
                for name in (filename, filename + ".sig"):
                    if not (scratch / name).exists():
                        continue
                    target = pool / name
                    if not target.exists():
                        (scratch / name).chmod(0o644)
                        os.link(scratch / name, target)
                    (scratch / name).unlink()
            receipt = {"release": snapshot_id, "parent": metadata["parent"],
                       "sequence": metadata["sequence"], "packages": len(packages)}
            (scratch / "release.json").write_text(json.dumps(receipt) + "\n")
            for file in scratch.iterdir():
                file.chmod(0o644)
            scratch.chmod(0o755)
            scratch.rename(final)
            activate(snapshot_id)
            return receipt


class Publisher(BaseHTTPRequestHandler):
    server_version = "enzim-pacman"

    def setup(self):
        super().setup()
        self.connection.settimeout(45)

    def log_message(self, _format, *_args):
        print(self.command, self.path.split("?", 1)[0], flush=True)

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v1/current":
            self.reply(200, current_release())
        else:
            self.reply(404, {"error": "Not found."})

    def do_POST(self):
        if self.path != "/api/v1/publish":
            self.reply(404, {"error": "Not found."})
            return
        expected = b"Bearer " + TOKEN.read_bytes().strip()
        supplied = self.headers.get("Authorization", "").encode("utf-8")
        if not hmac.compare_digest(expected, supplied):
            self.reply(401, {"error": "Invalid upload authorization."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if (not 0 < size <= MAX_BYTES or self.headers.get("Transfer-Encoding")
                    or shutil.disk_usage(ROOT).free < size + RESERVE):
                self.reply(413, {"error": "Snapshot exceeds upload or storage limits."})
                return
            signature = base64.b64decode(self.headers.get("X-Release-Signature", ""), validate=True)
            if not 0 < len(signature) <= 4096:
                raise ValueError("Invalid detached signature.")
            with tempfile.TemporaryDirectory(prefix="receive-", dir=ROOT / "incoming") as temporary:
                bundle = Path(temporary) / "repo.tar.gz"
                sig = bundle.with_suffix(".gz.sig")
                sig.write_bytes(signature)
                with bundle.open("wb") as output:
                    remaining = size
                    while remaining:
                        chunk = self.rfile.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise ValueError("Incomplete upload.")
                        output.write(chunk)
                        remaining -= len(chunk)
                result = promote(bundle, sig)
            self.reply(200, result)
        except subprocess.SubprocessError:
            self.reply(400, {"error": "Production signing key verification failed."})
        except (ValueError, OSError, tarfile.TarError, binascii.Error) as error:
            print(f"Release rejected. {error}", file=sys.stderr, flush=True)
            self.reply(400, {"error": "Release rejected. Check the snapshot, parent and available storage."})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(os.environ.get("ENZIM_ARCH_PORT", "8193"))), Publisher).serve_forever()

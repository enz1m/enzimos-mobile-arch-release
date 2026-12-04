#!/usr/bin/env python3
"""Create and deliver a signed enzimOS Pacman snapshot."""
import argparse
import base64
import hashlib
import http.client
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import time
from urllib.parse import urlsplit

DATABASES = ("enzimos-mobile.db", "enzimos-mobile.files")
REQUIRED = frozenset(DATABASES + tuple(f"{name}.sig" for name in DATABASES))
METADATA = REQUIRED
PACKAGE = re.compile(r"[A-Za-z0-9@_.+][A-Za-z0-9@_.+~:-]{0,210}\.pkg\.tar\.zst")
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_BYTES = 2_000_000_000
MAX_FILES = 512
URL = "https://mobile-packages-upload.enzim.dev/api/v1/publish"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def package_name(name):
    return PACKAGE.fullmatch(name.removesuffix(".sig")) is not None


def verify(keyring, file, signature):
    subprocess.run(["gpgv", "--keyring", str(keyring), str(signature), str(file)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)


def sign(file, args):
    command = ["gpg", "--homedir", str(args.signer), "--batch", "--yes", "--local-user", args.key]
    if args.passphrase_file:
        command += ["--pinentry-mode", "loopback", "--passphrase-file", str(args.passphrase_file)]
    subprocess.run([*command, "--detach-sign", "--output", str(file) + ".sig", str(file)], check=True)


def parse_database(path):
    packages = {}
    filenames = set()
    total = 0
    with tarfile.open(path, "r|gz") as archive:
        for entry in archive:
            total += 1 + entry.size
            if total > 32 * 1024**2 or not (entry.isdir() or entry.isfile()):
                raise ValueError("Invalid or oversized Pacman database.")
            if entry.name.rsplit("/", 1)[-1] != "desc":
                continue
            if entry.size > 256 * 1024:
                raise ValueError("Pacman package description exceeds its size limit.")
            fields = {}
            for record in archive.extractfile(entry).read().decode("utf-8").strip().split("\n\n"):
                field, _, value = record.partition("\n")
                fields[field] = value
            name, filename, sha = fields.get("%NAME%"), fields.get("%FILENAME%", ""), fields.get("%SHA256SUM%", "")
            if (not name or name in packages or filename in filenames
                    or not PACKAGE.fullmatch(filename) or not DIGEST.fullmatch(sha)):
                raise ValueError("Invalid package description in the Pacman database.")
            if fields.get("%ARCH%") not in ("aarch64", "any"):
                raise ValueError("The Pacman database contains an unsupported architecture.")
            packages[name] = (filename, sha)
            filenames.add(filename)
    return packages


def validate(snapshot, keyring, pool=None):
    """Check a snapshot's signed databases and packages.

    A package listed in a database may be left out of the snapshot when the
    receiver's pool already holds it with the same digest and a valid signature.
    Returns {filename: sha256} for every listed package.
    """
    names = {path.name for path in snapshot.iterdir()}
    for database in DATABASES:
        verify(keyring, snapshot / database, snapshot / (database + ".sig"))
    listed = parse_database(snapshot / DATABASES[0])
    if listed != parse_database(snapshot / DATABASES[1]):
        raise ValueError("Package and file databases contain different packages.")
    packages = dict(listed.values())
    expected = set(REQUIRED)
    for filename, sha in packages.items():
        signature = filename + ".sig"
        if filename in names:
            expected.update((filename, signature))
            directory = snapshot
        elif pool is not None and (pool / filename).is_file() and (pool / signature).is_file():
            directory = pool
        else:
            raise ValueError(f"The snapshot does not include {filename}.")
        if digest(directory / filename) != sha:
            raise ValueError(f"Package digest differs from the signed database for {filename}.")
        verify(keyring, directory / filename, directory / signature)
    if names != expected:
        raise ValueError("Release includes files outside its signed databases.")
    return packages


def published(paths):
    """(filename, sha256) pairs listed in already published databases."""
    pairs = set()
    for path in paths:
        pairs.update(parse_database(path).values())
    return pairs


def assemble(args):
    source = args.repository.resolve(strict=True)
    output = args.output.resolve()
    if output.exists() or Path(str(output) + ".sig").exists():
        raise ValueError("Choose a new release filename.")
    if args.parent != "bootstrap" and not DIGEST.fullmatch(args.parent):
        raise ValueError("Parent must be the active release digest, or bootstrap for an empty server.")
    metadata = {"schema": 1, "parent": args.parent, "sequence": time.time_ns()}
    files = []
    reuse = published(args.published_db)
    for path in sorted(source.iterdir()):
        if path.name not in METADATA and not package_name(path.name):
            continue
        if package_name(path.name):
            package = Path(str(path).removesuffix(".sig"))
            if package.is_file() and (package.name, digest(package)) in reuse:
                continue
        resolved = path.resolve(strict=True)
        if resolved.parent != source or not resolved.is_file() or (package_name(path.name) and path.is_symlink()):
            raise ValueError(f"Invalid repository file {path.name}.")
        files.append(path)
    if not REQUIRED.issubset({path.name for path in files}) or len(files) >= MAX_FILES:
        raise ValueError("The snapshot needs signed package and file databases and a bounded package set.")
    data = json.dumps(metadata, separators=(",", ":")).encode()
    try:
        with tarfile.open(output, "x:gz", dereference=True) as archive:
            header = tarfile.TarInfo("release.json")
            header.size = len(data)
            archive.addfile(header, io.BytesIO(data))
            for path in files:
                archive.add(path, arcname=path.name, recursive=False)
        if output.stat().st_size > MAX_BYTES:
            raise ValueError("Snapshot exceeds the release delivery limit.")
        sign(output, args)
    except Exception:
        output.unlink(missing_ok=True)
        Path(str(output) + ".sig").unlink(missing_ok=True)
        raise
    print(output)


def upload(args):
    target = urlsplit(args.url)
    if target.scheme != "https" or target.username or target.password or target.query or target.fragment:
        raise ValueError("The receiver requires an HTTPS URL without credentials or a query.")
    signature = Path(str(args.bundle) + ".sig").read_bytes()
    token = args.token_file.read_text().strip()
    if not token or "\n" in token or "\r" in token or len(signature) > 4096:
        raise ValueError("Invalid upload credentials or snapshot signature.")
    size = args.bundle.stat().st_size
    if not 0 < size <= MAX_BYTES:
        raise ValueError("Invalid snapshot size.")
    connection = http.client.HTTPSConnection(target.hostname, target.port or 443, timeout=900)
    try:
        connection.putrequest("POST", target.path)
        connection.putheader("Authorization", "Bearer " + token)
        connection.putheader("X-Release-Signature", base64.b64encode(signature).decode())
        connection.putheader("Content-Type", "application/gzip")
        connection.putheader("Content-Length", str(size))
        connection.endheaders()
        with args.bundle.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                connection.send(chunk)
        response = connection.getresponse()
        data = response.read(8192).decode(errors="replace")
        if response.status != 200:
            raise ValueError(f"Upload returned HTTP {response.status}. {data}")
        print(data)
    finally:
        connection.close()


def signing_options(parser):
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--passphrase-file", type=Path)


def init(args):
    if args.output.exists():
        raise ValueError("Choose a new repository directory.")
    args.output.mkdir(parents=True)
    for name in DATABASES:
        with tarfile.open(args.output / name, "x:gz"):
            pass
        sign(args.output / name, args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    empty = commands.add_parser("init", help="create a signed empty repository")
    signing_options(empty)
    empty.add_argument("--output", type=Path, required=True)
    empty.set_defaults(operation=init)
    bundle = commands.add_parser("bundle", help="sign a complete deployment snapshot")
    signing_options(bundle)
    bundle.add_argument("--parent", required=True)
    bundle.add_argument("--repository", type=Path, required=True)
    bundle.add_argument("--output", type=Path, required=True)
    bundle.add_argument("--published-db", type=Path, action="append", default=[],
                        help="active database; its packages stay on the receiver and are not resent")
    bundle.set_defaults(operation=assemble)
    deliver = commands.add_parser("upload", help="deliver an already signed snapshot")
    deliver.add_argument("--bundle", type=Path, required=True)
    deliver.add_argument("--url", default=URL)
    deliver.add_argument("--token-file", type=Path, required=True)
    deliver.set_defaults(operation=upload)
    args = parser.parse_args()
    try:
        args.operation(args)
    except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError, http.client.HTTPException) as error:
        parser.exit(1, f"Pacman release failed. {error}\n")


if __name__ == "__main__":
    main()

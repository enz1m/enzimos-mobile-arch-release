#!/usr/bin/env python3
"""Mirror a signed Pacman release to the storage backends in deploy/delivery.json.

`publish` takes the same signed snapshot as the receiver. `import` copies the
release a server currently offers, to bootstrap a backend or to resynchronise
one that missed a release. Both verify every database, package and signature
with the release keyring before anything is stored.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import delivery
from repo_release import (DATABASES, DIGEST, MAX_BYTES, MAX_FILES, METADATA,
                          REQUIRED, digest, package_name, parse_database, verify)

ARCH = "aarch64"
REPO = "enzimos-mobile"


def entry(path, sha=None):
    return {"sha256": sha or digest(path), "size": path.stat().st_size, "source": path}


def extract(bundle, output):
    seen, total = set(), 0
    with tarfile.open(bundle, "r|gz") as archive:
        for item in archive:
            name = item.name
            if name in seen or len(seen) >= MAX_FILES:
                raise ValueError("Duplicate or excessive snapshot files.")
            seen.add(name)
            if not item.isfile() or not (name == "release.json" or name in METADATA or package_name(name)):
                raise ValueError("Snapshot contains an unsupported member.")
            total += item.size
            if not 0 < item.size <= MAX_BYTES or total > MAX_BYTES:
                raise ValueError("Snapshot exceeds file limits.")
            with archive.extractfile(item) as source, (output / name).open("xb") as destination:
                shutil.copyfileobj(source, destination, 1024 * 1024)
    if not REQUIRED.issubset(seen) or "release.json" not in seen:
        raise ValueError("Snapshot is missing required metadata.")
    metadata = json.loads((output / "release.json").read_text())
    (output / "release.json").unlink()
    if (not isinstance(metadata, dict) or metadata.get("schema") != 1 or type(metadata.get("sequence")) is not int
            or not isinstance(metadata.get("parent"), str)
            or (metadata["parent"] != "bootstrap" and not DIGEST.fullmatch(metadata["parent"]))):
        raise ValueError("Invalid snapshot metadata.")
    return metadata


def plan(snapshot, keyring, stored):
    """Public paths of a verified snapshot. A package the snapshot omits must
    already be stored with the listed digest."""
    names = {path.name for path in snapshot.iterdir()}
    objects, indexes, expected = {}, {}, set(REQUIRED)
    prefix = f"{REPO}/{ARCH}/"
    for database in DATABASES:
        verify(keyring, snapshot / database, snapshot / (database + ".sig"))
        for name in (database, database + ".sig"):
            indexes[prefix + name] = entry(snapshot / name)
    listed = parse_database(snapshot / DATABASES[0])
    if listed != parse_database(snapshot / DATABASES[1]):
        raise ValueError("Package and file databases contain different packages.")
    for filename, sha in listed.values():
        signature = filename + ".sig"
        if filename in names:
            expected.update((filename, signature))
            if digest(snapshot / filename) != sha:
                raise ValueError(f"Package digest differs from the signed database for {filename}.")
            verify(keyring, snapshot / filename, snapshot / signature)
            objects[prefix + filename] = entry(snapshot / filename, sha)
            objects[prefix + signature] = entry(snapshot / signature)
            continue
        if stored.get(prefix + filename) != sha or prefix + signature not in stored:
            raise ValueError(f"The snapshot omits {filename} and the backends do not hold it.")
        for name in (filename, signature):
            key = prefix + name
            objects[key] = {"sha256": stored[key], "size": None, "source": None}
    if names != expected:
        raise ValueError("Release includes files outside its signed databases.")
    return objects, indexes


def fill_sizes(config, objects):
    """Sizes of reused paths come from the stored release records."""
    sizes = {}
    for entry_config in config["backends"]:
        backend = delivery.backend_from_config(entry_config)
        state = delivery.load_json(backend, delivery.STATE) or delivery.empty_state()
        for record in delivery.retained_records(backend, state).values():
            for key, item in record["objects"].items():
                sizes[key.rsplit("/", 1)[-1]] = item["size"]
    for key, item in objects.items():
        if item["size"] is None:
            item["size"] = sizes[key.rsplit("/", 1)[-1]]


def stored_paths(config):
    """Paths every configured backend's retained releases hold, with digests."""
    merged = None
    for entry_config in config["backends"]:
        backend = delivery.backend_from_config(entry_config)
        state = delivery.load_json(backend, delivery.STATE) or delivery.empty_state()
        known = delivery.stored_digests(backend, delivery.retained_records(backend, state))
        merged = known if merged is None else {key: sha for key, sha in merged.items() if known.get(key) == sha}
    return merged or {}


def publish(args):
    config = delivery.load_config(args.config)
    subprocess.run(["gpgv", "--keyring", str(args.keyring), str(args.bundle) + ".sig", str(args.bundle)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    release_id = digest(args.bundle)
    with tempfile.TemporaryDirectory(prefix="pacman-mirror-") as temporary:
        snapshot = Path(temporary)
        metadata = extract(args.bundle, snapshot)
        heads = set()
        for entry_config in config["backends"]:
            backend = delivery.backend_from_config(entry_config)
            heads.add((delivery.load_json(backend, delivery.STATE) or delivery.empty_state())["head"])
        if args.resync_from and heads - {metadata["parent"], release_id}:
            # A backend missed a release, so packages this snapshot omits may
            # be absent there: copy the server's active release instead.
            delivery.log("a backend missed a release; importing the active release from the server")
            args.source, args.verify_all = args.resync_from, False
            return import_release(args)
        objects, indexes = plan(snapshot, args.keyring, stored_paths(config))
        fill_sizes(config, objects)
        release = delivery.Release(release_id, metadata["sequence"], metadata["parent"], objects, indexes, "snapshot")
        return delivery.publish(config, release)


def fetch(url, target, limit=MAX_BYTES):
    request = urllib.request.Request(url, headers={"User-Agent": "enzim-delivery/1"})
    with urllib.request.urlopen(request, timeout=600) as response, target.open("xb") as output:
        copied = 0
        while chunk := response.read(1024 * 1024):
            copied += len(chunk)
            if copied > limit:
                raise ValueError(f"{url} exceeds its size limit")
            output.write(chunk)


def import_release(args):
    """Copy the release a running server offers, verifying everything."""
    config = delivery.load_config(args.config)
    source = args.source.rstrip("/") + "/"
    parts = urllib.parse.urlsplit(source)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost")):
        raise ValueError("Import from an HTTPS source.")

    def current():
        with urllib.request.urlopen(source + "api/v1/current", timeout=60) as response:
            value = json.loads(response.read(4096))
        if not DIGEST.fullmatch(value.get("release", "")) or type(value.get("sequence")) is not int:
            raise ValueError("The source reports no active release.")
        return value
    active = current()
    stored = stored_paths(config)
    prefix = f"{REPO}/{ARCH}/"
    with tempfile.TemporaryDirectory(prefix="pacman-import-") as temporary:
        snapshot = Path(temporary)
        for database in DATABASES:
            for name in (database, database + ".sig"):
                fetch(source + prefix + name, snapshot / name, 64 * 1024**2)
            verify(args.keyring, snapshot / database, snapshot / (database + ".sig"))
        listed = parse_database(snapshot / DATABASES[0])
        fetched = 0
        for filename, sha in sorted(listed.values()):
            if stored.get(prefix + filename) == sha and prefix + filename + ".sig" in stored:
                continue
            url = source + prefix + urllib.parse.quote(filename, safe="+:@")
            fetch(url, snapshot / filename)
            fetch(url + ".sig", snapshot / (filename + ".sig"), 4096)
            fetched += 1
        delivery.log(f"import: fetched {fetched} packages, reusing {len(listed) - fetched}")
        objects, indexes = plan(snapshot, args.keyring, stored)
        fill_sizes(config, objects)
        if current() != active:
            raise ValueError("The source published a new release during the import; run it again.")
        release = delivery.Release(active["release"], active["sequence"], active.get("parent"), objects, indexes, "import")
        return delivery.publish(config, release, verify_all=args.verify_all)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    mirror = commands.add_parser("publish", help="store a signed snapshot on every backend and switch to it")
    mirror.add_argument("--bundle", type=Path, required=True)
    mirror.add_argument("--keyring", type=Path, required=True)
    mirror.add_argument("--config", type=Path, required=True)
    mirror.add_argument("--resync-from", help="server to import from when a backend missed a release")
    mirror.set_defaults(operation=publish)
    copy = commands.add_parser("import", help="copy the active release of a running server")
    copy.add_argument("--source", required=True, help="server base URL, for example https://mobile-packages.enzim.dev")
    copy.add_argument("--keyring", type=Path, required=True)
    copy.add_argument("--config", type=Path, required=True)
    copy.add_argument("--verify-all", action="store_true", help="read every stored file back, not only new ones")
    copy.set_defaults(operation=import_release)
    args = parser.parse_args()
    # gpgv looks up a bare keyring name in its home directory.
    args.keyring = args.keyring.resolve()
    try:
        print(json.dumps(args.operation(args), indent=1))
    except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError, delivery.DeliveryError) as error:
        parser.exit(1, f"Pacman mirror failed. {error}\n")


if __name__ == "__main__":
    main()

# enzimOS Mobile Pacman releases

The mobile alpha channel serves the signed `enzimos-mobile` database for
aarch64 packages at `https://mobile-packages.enzim.dev/enzimos-mobile/aarch64/`.
Architecture-independent packages are also accepted in that database.
The repository starts empty.

On a mobile client, import the public key from
`https://mobile-packages.enzim.dev/enzimos-mobile-packages.asc`, verify its
fingerprint using the release operator's trusted copy, then locally sign it
with `pacman-key --lsign-key`. Add this to `pacman.conf`:

```ini
[enzimos-mobile]
SigLevel = Required DatabaseRequired
Server = https://mobile-packages.enzim.dev/$repo/$arch
```

Sign each package with the mobile Pacman key before using
`repo-add --include-sigs enzimos-mobile.db.tar.gz ./*.pkg.tar.zst`.
Sign both compressed database archives and expose the signatures as
`enzimos-mobile.db.sig` and `enzimos-mobile.files.sig`.
Use `tools/repo_release.py bundle --help` to assemble and sign the snapshot.
Set its parent to the digest from `/api/v1/current` on
`https://mobile-packages-upload.enzim.dev`. Use `--published-db` to omit
unchanged packages retained by the receiver and mirrors. Publish a GitHub
Release with `repository.tar.gz` and `repository.tar.gz.sig`.

The **Deliver signed enzimOS Pacman repository** workflow verifies the bundle
against `deploy/release-key.gpg`, uploads to the mobile receiver and mirrors
to its R2 bucket. Keep the private key offline from the receiver and Actions.
The receiver uses `/srv/enzimos-mobile-pacman` and loopback port 8193.

With delivery credentials, `python3 tools/delivery.py status --config deploy/delivery.json`
shows the mirrored head and currently served release. The mirror retains the newest
three releases and all releases published within 14 days. Use `serve` with a
retained digest for a temporary edge rollback. The receiver head stays active,
so sign a new snapshot against that head for a durable rollback.

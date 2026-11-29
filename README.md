# UpdateSeeker

A security-first APK source-tracker + verifier. Track Android apps' releases
straight from their source pages, get told when a new version lands, then
verify the download's hash (and PGP signature, when available) and diff its
permissions against the old version **before** you install it.

Inspired by [Obtainium](https://github.com/ImranR98/Obtainium) — "Get Android
app updates straight from the source." **Original implementation of the public
concept; no Obtainium code was used.** This tool is written from scratch in
Python (standard library only) and adds what Obtainium does not do: permission
diffing with dangerous-permission risk flags on every new release.

## Install / run

Requires Python 3.11+. No third-party dependencies.

```bash
python3 updateseeker.py --help
```

Make it executable if you like:

```bash
chmod +x updateseeker.py
./updateseeker.py --help
```

## Commands

### Track an app

```bash
# GitHub releases
python3 updateseeker.py track add obtainium --source github --repo ImranR98/Obtainium

# GitLab releases
python3 updateseeker.py track add myapp --source gitlab --repo group/myapp

# F-Droid (by application ID)
python3 updateseeker.py track add fdroid-app --source fdroid --package org.fdroid.fdroid
```

Tracked apps are stored in a local JSON state file (`state.json` in the
working directory, or `--state FILE`).

### Check for new releases

```bash
python3 updateseeker.py check
python3 updateseeker.py check --app obtainium
python3 updateseeker.py check --state /path/to/state.json
```

Queries the source's public release API (GitHub releases API, GitLab releases
API, F-Droid index), compares with the last-known version in state, and
reports new releases with version, published date, and download URL.
Network errors (404, timeout, no connection) are reported as a clear message
per app — the tool never crashes with a traceback. Version comparison handles
semver-ish tags and strips a leading `v` (`v1.10.0` > `v1.9.0`).

### Verify a downloaded APK

```bash
python3 updateseeker.py verify app.apk --sha256 <expected-sha256-hash>
python3 updateseeker.py verify app.apk --sha256 <expected-hash> --pgp app.apk.asc
```

Computes the real SHA-256 of the file and reports **MATCH** or **MISMATCH**.
A mismatch means: do not install — the file may be corrupt or tampered with.
With `--pgp`, it attempts verification with `gpg` if installed; if `gpg` is
missing it says so plainly and still performs the hash check.

### Diff permissions between versions

```bash
# Get a permission snapshot, e.g.:
aapt dump permissions old.apk > perms-old.txt
aapt dump permissions new.apk > perms-new.txt

python3 updateseeker.py diff perms-old.txt perms-new.txt
```

Reports added/removed permissions and flags added **dangerous** permissions
with a short risk note each — e.g. `READ_SMS` (can read OTP codes),
`RECORD_AUDIO`, `ACCESS_BACKGROUND_LOCATION`, `REQUEST_INSTALL_PACKAGES`,
`BIND_ACCESSIBILITY_SERVICE`. Accepts plain permission names
(`android.permission.CAMERA` or `CAMERA`) and `aapt dump permissions` output.

### Manage the tracked list

```bash
python3 updateseeker.py list
python3 updateseeker.py remove obtainium
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

46 tests, all passing. HTTP is mocked in every test — no test touches the
live network. Coverage includes version comparison (v-prefix, pre-release,
numeric ordering), release-API parsing for all three sources, SHA-256
match/mismatch, permission diffs (added/removed/unchanged, dangerous flags,
aapt-style lines), state add/check/remove, and graceful network-error
handling.

## Remaining limits (v1.0.0)

- Only GitHub, GitLab, and F-Droid sources in v1 — no APKPure/Uptodown/
  Aptoide scraping and no Telegram or direct-link tracking yet.
- PGP verification needs `gpg` installed; without it, only the hash check runs.
- Permission diff needs permission snapshots from `aapt` (or similar) —
  the tool does not parse APK files itself.
- No automatic notifications and no auto-install: it reports updates; you
  decide whether to install.
- GitHub's unauthenticated API is rate-limited (60 requests/hour per IP);
  heavy tracking may need an authenticated client in a future version.
- F-Droid version reporting uses the suggested version; per-architecture
  APK selection is not resolved.

## Disclaimer

AUTHORIZED USE ONLY — only track and verify apps from sources you trust, and
only install APKs you have the right to use. The operator alone is responsible.

## License

MIT — see `LICENSE`.

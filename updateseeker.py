#!/usr/bin/env python3
"""UpdateSeeker — security-first APK source-tracker + verifier.

Original implementation of the public concept "track app releases from
their source pages and verify the downloads" (inspired by Obtainium;
no Obtainium code was used). Standard library only, Python 3.11+.

Commands:
  track add <name> --source github|gitlab|fdroid [--repo owner/repo]
                   [--package com.example.app] [--state FILE]
  check [--app NAME] [--state FILE]
  verify <apk-file> --sha256 <expected-hash> [--pgp <signature-file>]
  diff <perms-old.txt> <perms-new.txt>
  list [--state FILE]
  remove <name> [--state FILE]
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"

DEFAULT_STATE = "state.json"
USER_AGENT = "UpdateSeeker/1.0 (+https://github.com/CyberBoy50/UpdateSeeker)"

# ---------------------------------------------------------------------------
# Dangerous permissions and short risk notes
# ---------------------------------------------------------------------------
DANGEROUS_PERMISSIONS = {
    "READ_SMS": "Can read text messages, including OTP codes and private messages.",
    "RECEIVE_SMS": "Can intercept incoming text messages, including OTP codes.",
    "SEND_SMS": "Can send text messages, potentially at your cost or to premium numbers.",
    "RECORD_AUDIO": "Can record audio from the microphone at any time it runs.",
    "CAMERA": "Can take photos and record video.",
    "ACCESS_FINE_LOCATION": "Can access your precise GPS location.",
    "ACCESS_BACKGROUND_LOCATION": "Can access your location even when the app is not in use.",
    "READ_CONTACTS": "Can read your full contact list.",
    "READ_CALL_LOG": "Can read your call history.",
    "SYSTEM_ALERT_WINDOW": "Can draw over other apps; abused for click-jacking and fake overlays.",
    "REQUEST_INSTALL_PACKAGES": "Can install other apps; a common vector for sideloaded malware.",
    "BIND_ACCESSIBILITY_SERVICE": "Very powerful: can read screen content and perform actions on your behalf.",
}

# ---------------------------------------------------------------------------
# Version comparison (semver-ish, strips a leading "v")
# ---------------------------------------------------------------------------


def parse_version(tag):
    """Parse a version tag into (numeric_parts, prerelease, raw).

    Strips a leading 'v'/'V'. Numeric parts are compared numerically;
    a pre-release suffix (e.g. -beta, -rc.1) sorts before the plain release.
    Returns a key usable with compare_versions.
    """
    raw = str(tag or "").strip()
    cleaned = raw.lstrip("vV")
    # Split off pre-release / build metadata.
    prerelease = ""
    m = re.match(r"^([0-9][0-9A-Za-z.]*)(?:[-+](.*))?$", cleaned)
    if m:
        core, prerelease = m.group(1), (m.group(2) or "")
    else:
        core, prerelease = cleaned, ""
    parts = []
    for piece in core.split("."):
        digits = re.match(r"^(\d+)", piece)
        parts.append(int(digits.group(1)) if digits else 0)
    # Pad to a common length for comparison.
    while len(parts) < 4:
        parts.append(0)
    return (tuple(parts), prerelease)


def compare_versions(a, b):
    """Return -1 if a < b, 0 if equal, 1 if a > b (semver-ish)."""
    pa, pre_a = parse_version(a)
    pb, pre_b = parse_version(b)
    if pa != pb:
        return -1 if pa < pb else 1
    # Same numeric core: no pre-release beats a pre-release.
    if pre_a == pre_b:
        return 0
    if pre_a == "":
        return 1
    if pre_b == "":
        return -1
    return -1 if pre_a < pre_b else 1


def is_newer(candidate, known):
    """True if candidate version is newer than the known version."""
    if not known:
        return True
    return compare_versions(candidate, known) == 1


# ---------------------------------------------------------------------------
# State handling (local JSON file)
# ---------------------------------------------------------------------------


def load_state(path):
    """Load the state file; return {"apps": {}} when missing/empty."""
    if not os.path.exists(path):
        return {"apps": {}}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        print(f"Warning: could not read state file {path}: {exc}", file=sys.stderr)
        return {"apps": {}}
    if not isinstance(data, dict) or not isinstance(data.get("apps"), dict):
        return {"apps": {}}
    return data


def save_state(path, state):
    """Write the state file atomically-ish (plain write, stdlib only)."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
        fh.write("\n")


# ---------------------------------------------------------------------------
# Release fetching (public APIs via urllib)
# ---------------------------------------------------------------------------


def fetch_json(url):
    """GET a URL and parse the JSON body. Raises UpdateSeekerError on failure."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                              "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise UpdateSeekerError(f"HTTP {exc.code} from {url}: {exc.reason}")
    except urllib.error.URLError as exc:
        raise UpdateSeekerError(f"Network error reaching {url}: {exc.reason}")
    except (TimeoutError, OSError) as exc:
        raise UpdateSeekerError(f"Network error reaching {url}: {exc}")
    except json.JSONDecodeError as exc:
        raise UpdateSeekerError(f"Unexpected response from {url}: invalid JSON ({exc})")


class UpdateSeekerError(Exception):
    """A user-facing error (bad input, network failure, missing file)."""


def fetch_github_release(repo):
    """Return (version, published_at, download_url) for a GitHub repo."""
    if "/" not in repo:
        raise UpdateSeekerError("GitHub repo must be 'owner/repo'.")
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    data = fetch_json(url)
    version = str(data.get("tag_name") or data.get("name") or "").strip()
    if not version:
        raise UpdateSeekerError(f"No releases found for GitHub repo {repo}.")
    published = data.get("published_at") or ""
    download = ""
    for asset in data.get("assets") or []:
        if isinstance(asset, dict) and asset.get("browser_download_url"):
            download = asset["browser_download_url"]
            break
    return version, published, download or data.get("html_url", "")


def fetch_gitlab_release(repo):
    """Return (version, published_at, download_url) for a GitLab project."""
    encoded = urllib.parse.quote(repo, safe="")
    url = f"https://gitlab.com/api/v4/projects/{encoded}/releases"
    data = fetch_json(url)
    if not data:
        raise UpdateSeekerError(f"No releases found for GitLab project {repo}.")
    rel = data[0]
    version = str(rel.get("tag_name") or "").strip()
    if not version:
        raise UpdateSeekerError(f"No releases found for GitLab project {repo}.")
    published = rel.get("released_at") or ""
    download = ""
    assets = rel.get("assets") or {}
    for link in assets.get("links") or []:
        if isinstance(link, dict) and link.get("url"):
            download = link["url"]
            break
    if not download:
        download = (assets.get("sources") or [{}])[0].get("url", "") if assets.get("sources") else ""
    return version, published, download


def fetch_fdroid_release(package):
    """Return (version, published_at, download_url) for an F-Droid package."""
    url = f"https://f-droid.org/api/v1/packages/{package}"
    data = fetch_json(url)
    version = str(data.get("suggestedVersionName") or "").strip()
    if not version:
        raise UpdateSeekerError(f"No version found for F-Droid package {package}.")
    code = data.get("suggestedVersionCode")
    download = ""
    if code:
        download = f"https://f-droid.org/repo/{package}_{code}.apk"
    return version, "", download or f"https://f-droid.org/packages/{package}/"


FETCHERS = {
    "github": fetch_github_release,
    "gitlab": fetch_gitlab_release,
    "fdroid": fetch_fdroid_release,
}


def fetch_latest(app):
    """Fetch the latest release for a tracked app dict."""
    source = app.get("source")
    fetcher = FETCHERS.get(source)
    if fetcher is None:
        raise UpdateSeekerError(f"Unknown source '{source}'.")
    key = app.get("repo") if source in ("github", "gitlab") else app.get("package")
    return fetcher(key)


# ---------------------------------------------------------------------------
# SHA-256 verification (+ optional PGP via gpg)
# ---------------------------------------------------------------------------


def sha256_file(path):
    """Compute the SHA-256 hex digest of a file, streaming in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_pgp(apk_path, signature_path):
    """Attempt PGP verification with gpg.

    Returns (status, message) where status is 'ok', 'fail' or 'unavailable'.
    """
    gpg = shutil.which("gpg") or shutil.which("gpg2")
    if not gpg:
        return ("unavailable",
                "gpg is not installed, so PGP verification was skipped. "
                "Install GnuPG (gpg) to verify signatures.")
    try:
        result = subprocess.run(
            [gpg, "--verify", signature_path, apk_path],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ("fail", f"PGP verification could not run: {exc}")
    output = (result.stderr or result.stdout or "").strip()
    if result.returncode == 0:
        return ("ok", f"PGP signature verified. {output}")
    return ("fail", f"PGP signature verification FAILED. {output}")


def verify_apk(apk_path, expected_hash, pgp_path=None):
    """Verify an APK file. Returns a dict with the results."""
    if not os.path.isfile(apk_path):
        raise UpdateSeekerError(f"APK file not found: {apk_path}")
    actual = sha256_file(apk_path)
    expected = (expected_hash or "").strip().lower()
    match = actual.lower() == expected
    result = {"apk": apk_path, "sha256": actual, "expected": expected,
              "match": match, "pgp_status": None, "pgp_message": None}
    if pgp_path:
        if not os.path.isfile(pgp_path):
            raise UpdateSeekerError(f"Signature file not found: {pgp_path}")
        status, message = verify_pgp(apk_path, pgp_path)
        result["pgp_status"] = status
        result["pgp_message"] = message
    return result


# ---------------------------------------------------------------------------
# Permission diff
# ---------------------------------------------------------------------------


def normalize_permission(line):
    """Normalise one permission line: strip, drop android.permission. prefix."""
    perm = line.strip()
    if not perm or perm.startswith("#"):
        return None
    # aapt output sometimes looks like "uses-permission: name='android.permission.CAMERA'"
    m = re.search(r"name=['\"]([^'\"]+)['\"]", perm)
    if m:
        perm = m.group(1)
    perm = perm.split(":")[-1].strip().strip("'\"")
    if perm.startswith("android.permission."):
        perm = perm[len("android.permission."):]
    return perm.upper() if perm else None


def load_permissions(path):
    """Load a permission snapshot file into a set of normalised names."""
    if not os.path.isfile(path):
        raise UpdateSeekerError(f"Permission file not found: {path}")
    perms = set()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            norm = normalize_permission(line)
            if norm:
                perms.add(norm)
    return perms


def diff_permissions(old_path, new_path):
    """Diff two permission snapshots.

    Returns {"added", "removed", "unchanged", "dangerous_added"} where
    dangerous_added maps permission -> risk note.
    """
    old = load_permissions(old_path)
    new = load_permissions(new_path)
    added = sorted(new - old)
    removed = sorted(old - new)
    unchanged = sorted(old & new)
    dangerous_added = {p: DANGEROUS_PERMISSIONS[p]
                       for p in added if p in DANGEROUS_PERMISSIONS}
    return {"added": added, "removed": removed, "unchanged": unchanged,
            "dangerous_added": dangerous_added}


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------


def cmd_track_add(args):
    state = load_state(args.state)
    name = args.name
    if name in state["apps"]:
        print(f"App '{name}' is already tracked. Remove it first to re-add it.")
        return 1
    if args.source in ("github", "gitlab"):
        if not args.repo:
            print("Error: --repo owner/repo is required for github/gitlab sources.",
                  file=sys.stderr)
            return 2
        if "/" not in args.repo:
            print("Error: --repo must be in 'owner/repo' form.", file=sys.stderr)
            return 2
        entry = {"source": args.source, "repo": args.repo,
                 "last_version": None, "last_checked": None, "last_url": None}
    else:  # fdroid
        if not args.package:
            print("Error: --package com.example.app is required for fdroid.",
                  file=sys.stderr)
            return 2
        entry = {"source": "fdroid", "package": args.package,
                 "last_version": None, "last_checked": None, "last_url": None}
    state["apps"][name] = entry
    save_state(args.state, state)
    ident = entry.get("repo") or entry.get("package")
    print(f"Tracking '{name}' ({args.source}: {ident}). State saved to {args.state}.")
    return 0


def cmd_list(args):
    state = load_state(args.state)
    if not state["apps"]:
        print("No apps tracked yet. Use 'updateseeker track add <name> ...' to add one.")
        return 0
    for name in sorted(state["apps"]):
        app = state["apps"][name]
        ident = app.get("repo") or app.get("package") or "?"
        last = app.get("last_version") or "never checked"
        print(f"{name}: {app.get('source')} {ident} — last known: {last}")
    return 0


def cmd_remove(args):
    state = load_state(args.state)
    if args.name not in state["apps"]:
        print(f"App '{args.name}' is not tracked.", file=sys.stderr)
        return 1
    del state["apps"][args.name]
    save_state(args.state, state)
    print(f"Removed '{args.name}' from tracking.")
    return 0


def cmd_check(args):
    state = load_state(args.state)
    if not state["apps"]:
        print("No apps tracked yet. Use 'updateseeker track add <name> ...' to add one.")
        return 0
    names = [args.app] if args.app else sorted(state["apps"])
    if args.app and args.app not in state["apps"]:
        print(f"App '{args.app}' is not tracked.", file=sys.stderr)
        return 1
    updates = 0
    failures = 0
    for name in names:
        app = state["apps"][name]
        ident = app.get("repo") or app.get("package") or "?"
        try:
            version, published, download = fetch_latest(app)
        except UpdateSeekerError as exc:
            print(f"{name}: ERROR — {exc}")
            failures += 1
            continue
        known = app.get("last_version")
        if is_newer(version, known):
            updates += 1
            print(f"{name}: NEW RELEASE {version}"
                  + (f" (was {known})" if known else " (first check)"))
            if published:
                print(f"  Published: {published}")
            if download:
                print(f"  Download: {download}")
            print("  Tip: verify the APK with 'updateseeker verify <file> --sha256 <hash>' "
                  "before installing, and diff permissions with 'updateseeker diff'.")
        else:
            print(f"{name}: up to date ({version})")
        app["last_version"] = version
        app["last_url"] = download or app.get("last_url")
        from datetime import datetime, timezone
        app["last_checked"] = datetime.now(timezone.utc).isoformat()
    save_state(args.state, state)
    if updates:
        print(f"\n{updates} update(s) available.")
    if failures:
        print(f"{failures} source(s) could not be checked (see errors above).")
    return 0


def cmd_verify(args):
    try:
        result = verify_apk(args.apk, args.sha256, args.pgp)
    except UpdateSeekerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"File: {result['apk']}")
    print(f"SHA-256: {result['sha256']}")
    print(f"Expected: {result['expected']}")
    if result["match"]:
        print("Result: MATCH — the file matches the expected hash.")
    else:
        print("Result: MISMATCH — DO NOT INSTALL. The file does not match "
              "the expected hash; it may be corrupt or tampered with.")
    if result["pgp_status"] is not None:
        print(f"PGP: {result['pgp_message']}")
    return 0 if result["match"] else 1


def cmd_diff(args):
    try:
        result = diff_permissions(args.old, args.new)
    except UpdateSeekerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if result["added"]:
        print("Added permissions:")
        for perm in result["added"]:
            flag = "  [DANGEROUS] " if perm in result["dangerous_added"] else "  "
            print(f"{flag}{perm}")
            if perm in result["dangerous_added"]:
                print(f"      Risk: {result['dangerous_added'][perm]}")
    else:
        print("Added permissions: none")
    if result["removed"]:
        print("Removed permissions:")
        for perm in result["removed"]:
            print(f"  {perm}")
    else:
        print("Removed permissions: none")
    print(f"Unchanged: {len(result['unchanged'])} permission(s)")
    if result["dangerous_added"]:
        print(f"\nWARNING: {len(result['dangerous_added'])} new dangerous "
              "permission(s) — review why the new version needs them before installing.")
    return 0


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(
        prog="updateseeker",
        description="UpdateSeeker — track Android app releases straight from "
                    "their source and verify downloads before installing.")
    parser.add_argument("--version", action="version",
                        version=f"UpdateSeeker {__version__}")
    sub = parser.add_subparsers(dest="command")

    # track add
    p_track = sub.add_parser("track", help="Manage tracked apps")
    track_sub = p_track.add_subparsers(dest="track_command")
    p_add = track_sub.add_parser("add", help="Track a new app")
    p_add.add_argument("name", help="A short name for the app, e.g. obtainium")
    p_add.add_argument("--source", required=True,
                       choices=["github", "gitlab", "fdroid"],
                       help="Release source")
    p_add.add_argument("--repo", help="owner/repo (github/gitlab)")
    p_add.add_argument("--package", help="Application ID, e.g. com.example.app (fdroid)")
    p_add.add_argument("--state", default=DEFAULT_STATE, help="State file (default: state.json)")
    p_add.set_defaults(func=cmd_track_add)

    p_list = sub.add_parser("list", help="List tracked apps")
    p_list.add_argument("--state", default=DEFAULT_STATE, help="State file (default: state.json)")
    p_list.set_defaults(func=cmd_list)

    p_remove = sub.add_parser("remove", help="Stop tracking an app")
    p_remove.add_argument("name", help="Name given when the app was added")
    p_remove.add_argument("--state", default=DEFAULT_STATE, help="State file (default: state.json)")
    p_remove.set_defaults(func=cmd_remove)

    p_check = sub.add_parser("check", help="Check tracked apps for new releases")
    p_check.add_argument("--app", help="Check only this tracked app")
    p_check.add_argument("--state", default=DEFAULT_STATE, help="State file (default: state.json)")
    p_check.set_defaults(func=cmd_check)

    p_verify = sub.add_parser("verify", help="Verify an APK file by SHA-256 (and optionally PGP)")
    p_verify.add_argument("apk", help="Path to the APK file")
    p_verify.add_argument("--sha256", required=True, help="Expected SHA-256 hash")
    p_verify.add_argument("--pgp", help="Path to a detached PGP signature file (.asc)")
    p_verify.set_defaults(func=cmd_verify)

    p_diff = sub.add_parser("diff", help="Diff two permission snapshots between versions")
    p_diff.add_argument("old", help="Permission snapshot of the old version (one per line)")
    p_diff.add_argument("new", help="Permission snapshot of the new version (one per line)")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

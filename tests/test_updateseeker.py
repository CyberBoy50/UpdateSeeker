#!/usr/bin/env python3
"""Tests for UpdateSeeker. Stdlib unittest only; HTTP is always mocked —
no test ever touches the live network."""

import hashlib
import io
import json
import os
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import updateseeker as us


class FakeResponse:
    """Minimal stand-in for urllib's HTTP response (context manager)."""

    def __init__(self, payload):
        self._payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_urlopen_factory(payload=None, error=None):
    def _fake(request, timeout=None):
        if error is not None:
            raise error
        return FakeResponse(payload)
    return _fake


class TestVersionComparison(unittest.TestCase):
    def test_equal_versions(self):
        self.assertEqual(us.compare_versions("1.2.3", "1.2.3"), 0)

    def test_v_prefix_ignored(self):
        self.assertEqual(us.compare_versions("v1.2.3", "1.2.3"), 0)

    def test_newer_major(self):
        self.assertEqual(us.compare_versions("2.0.0", "1.9.9"), 1)

    def test_older_minor(self):
        self.assertEqual(us.compare_versions("1.2.0", "1.3.0"), -1)

    def test_numeric_not_lexicographic(self):
        # 10 > 9 numerically; lexicographic string compare would say otherwise.
        self.assertEqual(us.compare_versions("1.10.0", "1.9.0"), 1)

    def test_prerelease_sorts_before_release(self):
        self.assertEqual(us.compare_versions("1.0.0-beta", "1.0.0"), -1)
        self.assertEqual(us.compare_versions("1.0.0", "1.0.0-rc.1"), 1)

    def test_prerelease_ordering(self):
        self.assertEqual(us.compare_versions("1.0.0-alpha", "1.0.0-beta"), -1)

    def test_missing_parts_treated_as_zero(self):
        self.assertEqual(us.compare_versions("1.2", "1.2.0"), 0)

    def test_is_newer_with_no_known_version(self):
        self.assertTrue(us.is_newer("1.0.0", None))
        self.assertTrue(us.is_newer("0.1.0", ""))

    def test_is_newer_false_for_same_or_older(self):
        self.assertFalse(us.is_newer("1.0.0", "1.0.0"))
        self.assertFalse(us.is_newer("1.0.0", "2.0.0"))


class TestStateHandling(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_load_missing_state_returns_empty(self):
        self.assertEqual(us.load_state(self.state), {"apps": {}})

    def test_save_and_load_roundtrip(self):
        data = {"apps": {"demo": {"source": "github", "repo": "a/b", "last_version": "v1.0"}}}
        us.save_state(self.state, data)
        self.assertEqual(us.load_state(self.state), data)

    def test_load_corrupt_state_returns_empty(self):
        with open(self.state, "w") as fh:
            fh.write("{not valid json")
        self.assertEqual(us.load_state(self.state), {"apps": {}})


class TestReleaseParsingMockedHTTP(unittest.TestCase):
    def test_github_release_parsing(self):
        payload = {"tag_name": "v2.1.0", "published_at": "2026-01-01T00:00:00Z",
                   "html_url": "https://example.invalid/r",
                   "assets": [{"browser_download_url": "https://example.invalid/app.apk"}]}
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(payload)):
            version, published, url = us.fetch_github_release("owner/repo")
        self.assertEqual(version, "v2.1.0")
        self.assertEqual(published, "2026-01-01T00:00:00Z")
        self.assertEqual(url, "https://example.invalid/app.apk")

    def test_github_no_assets_falls_back_to_html_url(self):
        payload = {"tag_name": "v1.0.0", "html_url": "https://example.invalid/r", "assets": []}
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(payload)):
            version, _, url = us.fetch_github_release("owner/repo")
        self.assertEqual(url, "https://example.invalid/r")

    def test_github_bad_repo_form_rejected(self):
        with self.assertRaises(us.UpdateSeekerError):
            us.fetch_github_release("not-a-repo")

    def test_gitlab_release_parsing(self):
        payload = [{"tag_name": "v3.0.1", "released_at": "2026-02-02T00:00:00Z",
                    "assets": {"links": [{"url": "https://example.invalid/app.apk"}]}}]
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(payload)):
            version, published, url = us.fetch_gitlab_release("group/proj")
        self.assertEqual(version, "v3.0.1")
        self.assertEqual(url, "https://example.invalid/app.apk")

    def test_gitlab_empty_release_list_errors(self):
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory([])):
            with self.assertRaises(us.UpdateSeekerError):
                us.fetch_gitlab_release("group/proj")

    def test_fdroid_release_parsing(self):
        payload = {"packageName": "com.example.app",
                   "suggestedVersionName": "4.5.6", "suggestedVersionCode": 456}
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(payload)):
            version, _, url = us.fetch_fdroid_release("com.example.app")
        self.assertEqual(version, "4.5.6")
        self.assertIn("com.example.app_456.apk", url)

    def test_http_404_raises_clean_error(self):
        err = urllib.error.HTTPError("https://example.invalid/x", 404, "Not Found", {}, None)
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(error=err)):
            with self.assertRaises(us.UpdateSeekerError) as ctx:
                us.fetch_github_release("owner/missing")
        self.assertIn("404", str(ctx.exception))

    def test_network_failure_raises_clean_error(self):
        err = urllib.error.URLError("fake connection refused")
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(error=err)):
            with self.assertRaises(us.UpdateSeekerError):
                us.fetch_github_release("owner/repo")


class TestCheckCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state.json")
        us.save_state(self.state, {"apps": {
            "demo": {"source": "github", "repo": "owner/repo", "last_version": "v1.0.0",
                     "last_checked": None, "last_url": None}}})

    def tearDown(self):
        self.tmp.cleanup()

    def _args(self, **kw):
        args = mock.Mock()
        args.state = self.state
        args.app = kw.get("app")
        return args

    def test_check_reports_new_release_and_updates_state(self):
        payload = {"tag_name": "v1.1.0", "published_at": "2026-03-01T00:00:00Z",
                   "assets": [{"browser_download_url": "https://example.invalid/app.apk"}]}
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(payload)):
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = us.cmd_check(self._args())
        self.assertEqual(rc, 0)
        self.assertIn("NEW RELEASE v1.1.0", out.getvalue())
        self.assertEqual(us.load_state(self.state)["apps"]["demo"]["last_version"], "v1.1.0")

    def test_check_reports_up_to_date(self):
        payload = {"tag_name": "v1.0.0", "published_at": "2026-01-01T00:00:00Z", "assets": []}
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(payload)):
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = us.cmd_check(self._args())
        self.assertEqual(rc, 0)
        self.assertIn("up to date", out.getvalue())

    def test_check_handles_network_error_gracefully(self):
        err = urllib.error.URLError("fake timeout")
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(error=err)):
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = us.cmd_check(self._args())
        self.assertEqual(rc, 0)  # no traceback, no crash
        self.assertIn("ERROR", out.getvalue())
        # State must not have been overwritten with a bogus version.
        self.assertEqual(us.load_state(self.state)["apps"]["demo"]["last_version"], "v1.0.0")


class TestVerify(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.apk = os.path.join(self.tmp.name, "fake-app.apk")
        with open(self.apk, "wb") as fh:
            fh.write(b"FAKE APK CONTENT FOR TESTING ONLY")
        self.digest = hashlib.sha256(b"FAKE APK CONTENT FOR TESTING ONLY").hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_sha256_match(self):
        result = us.verify_apk(self.apk, self.digest)
        self.assertTrue(result["match"])
        self.assertEqual(result["sha256"], self.digest)

    def test_sha256_mismatch(self):
        result = us.verify_apk(self.apk, "0" * 64)
        self.assertFalse(result["match"])

    def test_sha256_case_insensitive(self):
        result = us.verify_apk(self.apk, self.digest.upper())
        self.assertTrue(result["match"])

    def test_verify_missing_file_errors(self):
        with self.assertRaises(us.UpdateSeekerError):
            us.verify_apk(os.path.join(self.tmp.name, "nope.apk"), self.digest)

    def test_pgp_without_gpg_reports_unavailable_but_hash_still_checked(self):
        with mock.patch("shutil.which", return_value=None):
            result = us.verify_apk(self.apk, self.digest, pgp_path=self.apk)
        self.assertTrue(result["match"])
        self.assertEqual(result["pgp_status"], "unavailable")
        self.assertIn("gpg is not installed", result["pgp_message"])

    def test_verify_cli_match_exit_zero(self):
        args = mock.Mock(apk=self.apk, sha256=self.digest, pgp=None)
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = us.cmd_verify(args)
        self.assertEqual(rc, 0)
        self.assertIn("MATCH", out.getvalue())

    def test_verify_cli_mismatch_exit_one(self):
        args = mock.Mock(apk=self.apk, sha256="f" * 64, pgp=None)
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = us.cmd_verify(args)
        self.assertEqual(rc, 1)
        self.assertIn("MISMATCH", out.getvalue())


class TestPermissionDiff(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_added_removed_unchanged(self):
        old = self._write("old.txt", "android.permission.INTERNET\nandroid.permission.CAMERA\n")
        new = self._write("new.txt", "android.permission.INTERNET\nandroid.permission.ACCESS_FINE_LOCATION\n")
        result = us.diff_permissions(old, new)
        self.assertEqual(result["added"], ["ACCESS_FINE_LOCATION"])
        self.assertEqual(result["removed"], ["CAMERA"])
        self.assertEqual(result["unchanged"], ["INTERNET"])

    def test_dangerous_added_flagged_with_risk_note(self):
        old = self._write("old.txt", "INTERNET\n")
        new = self._write("new.txt", "INTERNET\nREAD_SMS\nRECORD_AUDIO\n")
        result = us.diff_permissions(old, new)
        self.assertIn("READ_SMS", result["dangerous_added"])
        self.assertIn("RECORD_AUDIO", result["dangerous_added"])
        self.assertIn("OTP", result["dangerous_added"]["READ_SMS"])

    def test_safe_added_not_flagged(self):
        old = self._write("old.txt", "INTERNET\n")
        new = self._write("new.txt", "INTERNET\nVIBRATE\n")
        result = us.diff_permissions(old, new)
        self.assertEqual(result["dangerous_added"], {})

    def test_no_changes(self):
        old = self._write("old.txt", "INTERNET\nCAMERA\n")
        new = self._write("new.txt", "android.permission.INTERNET\nandroid.permission.CAMERA\n")
        result = us.diff_permissions(old, new)
        self.assertEqual(result["added"], [])
        self.assertEqual(result["removed"], [])
        self.assertEqual(len(result["unchanged"]), 2)

    def test_aapt_style_lines_parsed(self):
        old = self._write("old.txt", "uses-permission: name='android.permission.INTERNET'\n")
        new = self._write("new.txt", "uses-permission: name='android.permission.INTERNET'\n"
                                     "uses-permission: name='android.permission.SEND_SMS'\n")
        result = us.diff_permissions(old, new)
        self.assertEqual(result["added"], ["SEND_SMS"])
        self.assertIn("SEND_SMS", result["dangerous_added"])

    def test_diff_missing_file_errors(self):
        with self.assertRaises(us.UpdateSeekerError):
            us.diff_permissions(os.path.join(self.tmp.name, "nope.txt"),
                                os.path.join(self.tmp.name, "nope2.txt"))


class TestTrackListRemove(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_list_remove_roundtrip(self):
        add = SimpleNamespace(name="demo", source="github", repo="owner/repo",
                              package=None, state=self.state)
        self.assertEqual(us.cmd_track_add(add), 0)
        self.assertIn("demo", us.load_state(self.state)["apps"])
        lst = mock.Mock(state=self.state)
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(us.cmd_list(lst), 0)
        self.assertIn("demo", out.getvalue())
        rem = SimpleNamespace(name="demo", state=self.state)
        self.assertEqual(us.cmd_remove(rem), 0)
        self.assertNotIn("demo", us.load_state(self.state)["apps"])

    def test_add_fdroid_requires_package(self):
        add = SimpleNamespace(name="demo", source="fdroid", repo=None,
                              package=None, state=self.state)
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(us.cmd_track_add(add), 2)

    def test_add_github_requires_repo(self):
        add = SimpleNamespace(name="demo", source="github", repo=None,
                              package=None, state=self.state)
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(us.cmd_track_add(add), 2)

    def test_add_duplicate_rejected(self):
        add = SimpleNamespace(name="demo", source="github", repo="owner/repo",
                              package=None, state=self.state)
        self.assertEqual(us.cmd_track_add(add), 0)
        self.assertEqual(us.cmd_track_add(add), 1)

    def test_remove_unknown_app_fails(self):
        rem = SimpleNamespace(name="ghost", state=self.state)
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(us.cmd_remove(rem), 1)

    def test_list_empty_state(self):
        lst = mock.Mock(state=self.state)
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(us.cmd_list(lst), 0)
        self.assertIn("No apps tracked", out.getvalue())


class TestCLI(unittest.TestCase):
    def test_help_exits_zero(self):
        with self.assertRaises(SystemExit) as ctx:
            us.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)

    def test_no_args_prints_help_and_exits_zero(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = us.main([])
        self.assertEqual(rc, 0)
        self.assertIn("updateseeker", out.getvalue())

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            us.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()

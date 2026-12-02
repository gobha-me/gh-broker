from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from audit_endpoints import sample
from support import API, OWNER, ROOT, TEMPLATES, TOKEN, repo_paths, response


class ClientTests(unittest.TestCase):
    def setUp(self):
        from ghbroker import github

        self.github = github
        github.set_owner(OWNER)
        self.transport = Mock(return_value=response(200, {"fixture": True}))
        self.client = github.Client(("token", TOKEN), transport=self.transport)

    def test_all_declared_templates_reach_transport_with_expected_headers(self):
        self.assertIsInstance(self.github.ALLOWED_TEMPLATES, tuple)
        self.assertCountEqual(self.github.ALLOWED_TEMPLATES, TEMPLATES)
        for method, template in TEMPLATES:
            path = sample(template)
            with self.subTest(method=method, path=path):
                self.transport.reset_mock()
                self.assertTrue(self.github.endpoint_allowed(method, path))
                self.assertEqual(self.client.raw(method, path), (200, {}, {"fixture": True}))
                self.transport.assert_called_once()
                actual_method, url, headers, body = self.transport.call_args.args
                self.assertEqual((actual_method, url, body), (method, API + path, None))
                headers = {key.lower(): value for key, value in headers.items()}
                for name, value in (
                    ("accept", "application/vnd.github+json"),
                    ("x-github-api-version", "2022-11-28"),
                    ("user-agent", "gh-broker-detector"),
                ):
                    self.assertEqual(headers[name], value)
                self.assertTrue(headers["authorization"].partition(" ")[2] == TOKEN)

    def test_paths_and_methods_outside_allowlist_never_reach_transport(self):
        classic, rules, rulesets, detail = repo_paths("apsis")
        root = f"/repos/{OWNER}/apsis"
        bad = [
            ("GET", "/user"),
            ("GET", f"{root}/pulls/3"),
            ("PUT", f"{root}/pulls/3/merge"),
            ("POST", f"{root}/merges"),
            ("PATCH", f"{root}/rulesets/1"),
            ("DELETE", f"{root}/rulesets/1"),
            ("POST", classic), ("HEAD", classic), ("GET", "/installation/token"),
            ("GET", root + "/branches/../protection"),
            ("GET", root + "/branches//protection"),
            ("GET", root + "/branches/main#/protection"),
            ("GET", f"/repos/{OWNER}/%2e%2e/branches/main/protection"),
            ("GET", f"/repos/{OWNER}/ap%2Fsis/rules/branches/main"),
            ("GET", f"/repos/{OWNER}%2fother/apsis/rules/branches/main"),
            ("GET", classic + "\r"), ("GET", classic + "\n"),
            ("GET", rules + "\r\n"), ("GET", classic + "?per_page=1"),
            ("GET", rulesets.replace("false", "true")),
            ("GET", detail + "/not-numeric"), ("GET", detail + "/1/"),
            ("GET", classic.replace(OWNER, "other-owner")),
            ("GET", "https://" + "off-api.example" + classic),
            ("GET", API + classic),
            ("GET", "/app/installations/12a"),
            ("GET", "/installation/repositories?per_page=100"),
            ("GET", "/installation/repositories?page=1&per_page=100"),
        ]
        for method, path in bad:
            with self.subTest(method=method, path=path):
                self.assertFalse(self.github.endpoint_allowed(method, path))
                with self.assertRaises(self.github.GitHubError):
                    self.client.raw(method, path)
                self.transport.assert_not_called()

    def test_repo_path_requires_owner_to_be_set_in_fresh_process(self):
        script = """
from ghbroker.github import Client, GitHubError, endpoint_allowed
from unittest.mock import Mock
import sys
path = sys.argv[1]
transport = Mock()
assert not endpoint_allowed("GET", path)
try:
    Client(None, transport=transport).raw("GET", path)
except GitHubError:
    transport.assert_not_called()
else:
    raise AssertionError("request accepted before set_owner")
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, repo_paths("apsis")[0]],
            cwd=ROOT, env={}, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_redirect_is_refused_without_a_followup_request(self):
        target = "https://" + "off-api.example" + "/fixture"
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                self.transport.reset_mock()
                self.transport.return_value = response(code, headers={"Location": target})
                with self.assertRaises(self.github.GitHubError):
                    self.client.raw("GET", "/installation/repositories?per_page=1")
                self.transport.assert_called_once()


class AuditTests(unittest.TestCase):
    def test_standalone_passes_in_real_tree(self):
        result = self.run_audit(ROOT)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertRegex(result.stdout.decode(), r"^endpoint audit passed \(")

    @staticmethod
    def run_audit(root):
        return subprocess.run(
            [sys.executable, "-B", "tests/audit_endpoints.py"], cwd=root,
            env={}, capture_output=True, timeout=20,
        )

    def test_standalone_fails_on_injected_api_literal_fstring_and_url_host(self):
        for label, code, message in (
            ("literal", 'x = "/user"\n', b"API path literal"),
            ("method", 'x = client.raw("PUT", "/installation/token")\n', b"API path literal"),
            ("f-string", 'x = f"/repos/{owner}/{repo}/merges"\n', b"API path literal"),
            ("host", 'x = "https://off-api.example/fixture"\n', b"unexpected URL host"),
        ):
            with self.subTest(label=label), TemporaryDirectory() as directory:
                root = Path(directory)
                shutil.copytree(ROOT / "ghbroker", root / "ghbroker", ignore=shutil.ignore_patterns("__pycache__"))
                (root / "tests").mkdir()
                for name in ("support.py", "audit_endpoints.py"):
                    shutil.copyfile(ROOT / "tests" / name, root / "tests" / name)
                (root / "ghbroker" / "audit_probe.py").write_text(code, encoding="utf-8")
                result = self.run_audit(root)
                self.assertEqual(result.returncode, 1, result.stderr.decode())
                self.assertIn(b"RED audit_probe.py:1:", result.stderr)
                self.assertIn(message, result.stderr)

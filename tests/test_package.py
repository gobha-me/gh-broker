import ast
import json
import re
import shlex
import subprocess
import sys
import unittest

from support import ROOT

DIGEST = "f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3"


class ImageTests(unittest.TestCase):
    def test_dockerfile_entrypoint_digest_user_and_copy_contract(self):
        dockerfile = ROOT / "Dockerfile.gh-audit-detector"
        instructions = {}
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                verb, _, args = line.partition(" ")
                instructions.setdefault(verb.upper(), []).append(args)
        self.assertEqual([shlex.split(line, comments=True) for line in instructions["FROM"]],
                         [[f"python@sha256:{DIGEST}"]])
        self.assertEqual([json.loads(args) for args in instructions["ENTRYPOINT"]],
                         [["python", "-m", "ghbroker.detector"]])
        self.assertEqual(instructions["USER"], ["65532:65532"])
        self.assertEqual([shlex.split(args) for args in instructions["COPY"]],
                         [["ghbroker", "/app/ghbroker"]])
        self.assertEqual(set(instructions), {"FROM", "ENV", "WORKDIR", "COPY", "RUN", "USER", "ENTRYPOINT"})
        self.assertEqual(instructions["WORKDIR"], ["/app"])
        self.assertEqual([shlex.split(args) for args in instructions["ENV"]],
                         [["PYTHONDONTWRITEBYTECODE=1", "PYTHONUNBUFFERED=1"]])
        self.assertNotRegex("\n".join(instructions.get("RUN", [])), r"\b(?:apt(?:-get)?|git|curl|pip[0-9]*)\b")

    def test_ignore_files_when_present_keep_credentials_and_build_context_out(self):
        policy = {
            ".gitignore": {"__pycache__/", "*.pyc", "config.json", "*.pem", "*.key",
                           "*.token", "secrets/", ".env", ".env.*"},
            ".dockerignore": {"*", "!ghbroker/", "!ghbroker/**", "**/__pycache__/", "**/*.pyc"},
        }
        for filename, required in policy.items():
            path = ROOT / filename
            if path.exists():
                with self.subTest(filename=filename):
                    self.assertTrue(path.is_file())
                    entries = {line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                               if line.strip() and not line.lstrip().startswith("#")}
                    self.assertLessEqual(required, entries)


class PackageTests(unittest.TestCase):
    def test_version(self):
        from ghbroker import VERSION

        self.assertEqual(VERSION, "1")

    def test_package_passes_the_real_ci_exec_ast_lint(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        layout = re.search(r"(?m)^( +)python - <<'PY'\n(.*?)^\1PY$", workflow, re.DOTALL)
        self.assertIsNotNone(layout, "CI AST lint block was not found")
        indent, code = layout.groups()
        program = "\n".join(line.removeprefix(indent) for line in code.splitlines())
        result = subprocess.run(
            [sys.executable, "-B", "-c", program], cwd=ROOT, env={}, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode())

    def test_network_imports_are_confined_to_github_client(self):
        network_roots = {
            "socket", "socketserver", "ssl", "http", "urllib3", "requests", "httpx", "aiohttp",
            "ftplib", "telnetlib", "smtplib", "imaplib", "poplib", "nntplib", "xmlrpc", "websockets",
        }
        allowed = {"urllib.request", "ssl", "http", "http.client"}
        violations = []
        for path in sorted((ROOT / "ghbroker").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = ([f"urllib.{alias.name}" for alias in node.names]
                             if node.module == "urllib" else [node.module or ""])
                else:
                    continue
                for name in names:
                    network = name.partition(".")[0] in network_roots or name in {
                        "urllib.request", "urllib.robotparser",
                    }
                    if network and (path.name != "github.py" or name not in allowed):
                        violations.append((path.name, node.lineno, name))
        self.assertEqual(violations, [])

    def test_detector_import_has_no_application_io(self):
        program = """
import ast, os, pathlib, socket, sys, sysconfig, urllib.request
stdlib = sysconfig.get_path("stdlib") + os.sep
package = os.path.abspath("ghbroker") + os.sep
attempts = []
def guard(event, args):
    if event == "open":
        path, mode, flags = args
        importing = "importlib" in sys._getframe(1).f_code.co_filename
        if isinstance(path, str) and flags & os.O_ACCMODE == os.O_RDONLY and importing:
            if path.startswith((stdlib, package)) and path.endswith((".py", ".pyc")):
                return
        attempts.append(event)
        raise AssertionError("file access during import")
    if event.startswith(("socket.", "subprocess.")) or event in {"os.system", "os.listdir", "os.scandir"}:
        if event == "os.listdir" and "importlib" in sys._getframe(1).f_code.co_filename:
            return
        attempts.append(event)
        raise AssertionError("external I/O during import")
def stat_guard(function):
    def wrapped(*args, **kwargs):
        if "importlib" not in sys._getframe(1).f_code.co_filename:
            attempts.append(function.__name__)
            raise AssertionError("filesystem metadata access during import")
        return function(*args, **kwargs)
    return wrapped
os.stat = stat_guard(os.stat)
os.lstat = stat_guard(os.lstat)
sys.addaudithook(guard)
import ghbroker.detector
assert not attempts, attempts
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", program], cwd=ROOT, env={}, capture_output=True, timeout=10,
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))

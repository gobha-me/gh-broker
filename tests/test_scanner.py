import importlib.util
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from support import ROOT

SCANNER = ROOT / "scripts" / "scan-cluster-details.py"


def dotted(*parts):
    return ".".join(map(str, parts))


def fixture_hits():
    yield "domain", dotted("gobha", "me")
    for octets in ((127, 0, 0, 1), (0, 0, 0, 0), (8, 8, 4, 4),
                   (198, 18, 0, 1), (169, 254, 10, 1), (255, 255, 255, 255)):
        yield "ipv4", dotted(*octets)
    for stem in (10, 172, 192, 198, 169, 100):
        yield "ipv4-cidr-like", dotted(stem, 23, 45) + "/16"
    yield "ipv4-cidr-like", dotted(10, 23, 45, 67) + "/24"
    yield "ipv4-cidr-like", dotted(8, 9, 10) + "/20"
    for suffix in ("internal", "lan", "svc", dotted("cluster", "local"),
                   dotted("svc", "namespace")):
        yield "internal-suffix", dotted("fixture-host", suffix)
    for parts in (
        ("gh", "audit"), ("merge", "gate"), ("gh", "agents"), ("cluster", "ops"),
        ("agents", "desktop"), ("kube", "system"), ("kube", "ctl"), ("kube", "config"),
        ("cap", "tain"), ("xcal", "iber"), ("node", "1"), ("node", "2"), ("node", "3"),
    ):
        joiner = "-" if parts[0] in {"gh", "merge", "cluster", "agents"} or parts[1] == "system" else ""
        yield "cluster-name", joiner.join(parts)
    yield "registry-port", dotted("registry", "invalid") + ":" + str(5000)
    yield "secret-pem", "-----BEGIN " + "RSA " + "PRIVATE " + "KEY-----"
    for letter in "pousr":
        yield "secret-token", "gh" + letter + "_" + "F" * 24
    yield "secret-token", "github" + "_pat_" + "fixture" * 4
    yield "secret-token", "AK" + "IA" + "1234ABCD" * 2
    yield "secret-token", dotted("ey" + "J" + "F" * 9, "Y" * 10, "Z" * 10)


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("test_scanner_subject", SCANNER)
        cls.scanner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.scanner)

    @staticmethod
    def cli(*args, cwd=ROOT):
        return subprocess.run(
            [sys.executable, "-B", str(SCANNER), *map(str, args)], cwd=cwd,
            env={}, capture_output=True, timeout=10,
        )

    def test_scan_text_all_rules_and_line_numbers(self):
        for index, (rule, secret) in enumerate(fixture_hits()):
            with self.subTest(rule=rule, fixture=index):
                self.assertIn((2, rule), self.scanner.scan_text("ordinary\n" + secret + "\nsafe\n"))

    def test_scan_text_non_hits(self):
        clean = [
            "gh-audit-detector", "3.13.5", "v0.37.1", "gobha-me", "sha256:" + "a" * 64,
            dotted("os", "local"), dotted(256, 34, 56, 78), dotted(2, 3, 4, 5, 6),
            "pre-" + "-".join(("cluster", "ops")), "node" + "11",
        ]
        self.assertEqual(self.scanner.scan_text("\n".join(clean)), [])

    def test_scan_tree_and_cli_report_paths_lines_rules_without_matched_text(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            hits = list(fixture_hits())
            for index, (_, secret) in enumerate(hits):
                (root / f"fixture-{index}.txt").write_text("safe\n" + secret + "\n", encoding="utf-8")
            (root / "binary.dat").write_bytes(b"safe\x00binary payload")
            for skipped in (".git", "__pycache__"):
                subdir = root / skipped
                subdir.mkdir()
                (subdir / "skipped.txt").write_text(hits[0][1], encoding="utf-8")
            found = [(Path(path).name, line, rule) for path, line, rule in self.scanner.scan_tree(root)]
            result = self.cli(root)
        self.assertEqual((result.returncode, result.stderr), (1, b""))
        output = result.stdout.decode()
        reported = output.splitlines()
        for index, (rule, _) in enumerate(hits):
            self.assertIn((f"fixture-{index}.txt", 2, rule), found)
            self.assertTrue(any(line.endswith(f"fixture-{index}.txt:2:{rule}") for line in reported))
        for secret in {secret for _, secret in hits}:
            self.assertNotIn(secret, output)
        self.assertNotIn("skipped.txt", output)
        self.assertNotIn("binary payload", output)
        self.assertTrue(any(path == "binary.dat" and rule == "binary-file" for path, _, rule in found))
        self.assertRegex(output, r"binary\.dat:[0-9]+:binary-file")
        for line in reported:
            self.assertRegex(line, r"^.+:[0-9]+:[a-z0-9-]+$")

    def test_clean_tree_default_cli_and_scanner_source(self):
        self.assertEqual(self.scanner.scan_text(SCANNER.read_text(encoding="utf-8")), [])
        self.assertEqual(self.scanner.scan_tree(ROOT), [])
        result = self.cli(cwd=ROOT / "tests")
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertRegex(result.stdout.decode(), r"^scan-clean [1-9][0-9]* files\n$")

    def test_clean_explicit_root_and_hidden_directories_are_scanned(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            clean = self.cli(root)
            self.assertEqual((clean.returncode, clean.stdout, clean.stderr), (0, b"scan-clean 0 files\n", b""))
            for subdir in ("scripts", "tests", ".github"):
                folder = root / subdir
                folder.mkdir()
                (folder / "fixture.txt").write_text(dotted(8, 8, 8, 8), encoding="utf-8")
            (root / "LICENSE").write_text(dotted(8, 8, 8, 8), encoding="utf-8")
            self.assertCountEqual(
                [((root / path).parent.name, Path(path).name, line, rule)
                 for path, line, rule in self.scanner.scan_tree(root)],
                [(name, "fixture.txt", 1, "ipv4") for name in ("scripts", "tests", ".github")]
                + [(root.name, "LICENSE", 1, "ipv4")],
            )

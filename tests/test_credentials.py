from io import StringIO
import itertools
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from support import (
    APP_ID, ENV_REFUSALS, FLAGS, INSTALLATION_ID, OWNER, ROOT, TOKEN,
    Credentials, FakeGitHub, assert_safe, run_detector,
)


class CredentialTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.credentials = Credentials(Path(directory))

    def run_case(self, **kwargs):
        fake = FakeGitHub()
        run = run_detector(self.credentials, fake, **kwargs)
        assert_safe(run, fake)
        return run, fake

    def assert_refusal(self, slug, *, argv=None, env=None, empty_stdout=False):
        run, fake = self.run_case(argv=argv, env=env)
        self.assertEqual(run.code, 2)
        self.assertEqual(run.stderr, slug + "\n")
        self.assertEqual(fake.calls, [])
        if empty_stdout:
            self.assertEqual(run.stdout, "")
        self.assertNotIn(str(self.credentials.key), run.stdout + run.stderr)
        return run

    def test_cli_no_args_missing_repeated_extra_positional_and_help(self):
        argv = self.credentials.argv()
        cases = {
            "no args": [], "extra flag": argv + ["--extra"],
            "positional": argv + ["unexpected"], "help only": ["--help"],
            "help plus config": argv + ["--help"],
        }
        for i, flag in enumerate(FLAGS):
            pos = 2 * i
            cases["missing " + flag] = argv[:pos] + argv[pos + 2:]
            cases["repeated " + flag] = argv + argv[pos:pos + 2]
            cases["abbreviated " + flag] = argv[:pos] + [flag[:-1]] + argv[pos + 1:]
        for case, args in cases.items():
            with self.subTest(case=case):
                self.assert_refusal("REFUSED-NO-CONFIG", argv=args, empty_stdout=True)

    def test_equals_forms_match_space_forms(self):
        argv = self.credentials.argv()
        baseline, _ = self.run_case(argv=argv)
        self.assertEqual(baseline.code, 0)
        pairs = [argv[i:i + 2] for i in range(0, len(argv), 2)]
        for selected in [(0,), (1,), (2,), (0, 1, 2)]:
            with self.subTest(selected=selected):
                args = [
                    arg for index, pair in enumerate(pairs)
                    for arg in (["=".join(pair)] if index in selected else pair)
                ]
                run, _ = self.run_case(argv=args)
                self.assertEqual(run, baseline)

    def test_all_flag_orders_are_accepted(self):
        argv = self.credentials.argv()
        pairs = [argv[i:i + 2] for i in range(0, len(argv), 2)]
        for order in itertools.permutations(pairs):
            with self.subTest(order=[pair[0] for pair in order]):
                run, _ = self.run_case(argv=list(itertools.chain.from_iterable(order)))
                self.assertEqual((run.code, run.stderr), (0, ""))

    def test_module_entrypoint_refuses_without_config(self):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "ghbroker.detector"],
            cwd=ROOT, env={}, capture_output=True, timeout=10,
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr), (
            2, b"", b"REFUSED-NO-CONFIG\n",
        ))

    def test_every_refused_env_var_even_when_empty(self):
        for name, value in itertools.product(ENV_REFUSALS, ("", "untrusted fixture")):
            with self.subTest(name=name, empty=not value):
                self.assert_refusal("REFUSED:env-token", env={name: value})

    def test_other_environment_values_leave_behavior_unchanged(self):
        baseline, baseline_fake = self.run_case()
        actual, fake = self.run_case(env={
            "OWNER": "other-owner", "GH_OWNER": "other-owner",
            "GH_BROKER_OWNER": "other-owner", "GH_BROKER_REPOS": "other-repo",
            "GITHUB_REPOSITORY": "other-owner/other-repo", "http_proxy": "untrusted fixture",
            "GH_BROKER_TEST_NO_NETWORK": "1", "APP_ID": "42", "INSTALLATION_ID": "43",
            "HOME": "/fictional", "TMPDIR": "/fictional", "RANDOM_TEST_ENV": TOKEN,
        })
        self.assertEqual(actual, baseline)
        self.assertEqual(fake.calls, baseline_fake.calls)
        self.assertEqual(actual.code, 0)
        self.assertEqual(actual.event("installation")["account"], OWNER)

    def test_accepted_modes_and_exact_files_event(self):
        for mode in (0o400, 0o440, 0o600, 0o640):
            with self.subTest(mode=oct(mode)):
                for path in self.credentials.paths:
                    path.chmod(mode)
                run, _ = self.run_case()
                self.assertEqual(run.code, 0)
                entries = []
                for name, path in zip(("key", "app_id", "installation_id"), self.credentials.paths):
                    info = path.stat()
                    entries.append({"name": name, "mode": f"{mode:04o}", "uid": info.st_uid, "gid": info.st_gid})
                self.assertEqual(run.event("files"), {"event": "files", "files": entries})

    def test_load_files_reads_each_open_file_once(self):
        from ghbroker.creds import load_files

        identities = {
            (info.st_dev, info.st_ino)
            for info in (path.stat() for path in self.credentials.paths)
        }
        observed = []
        real_read = os.read

        def observe_read(fd, count):
            info = os.fstat(fd)
            observed.append((info.st_dev, info.st_ino))
            return real_read(fd, count)

        with patch("os.read", side_effect=observe_read):
            creds = load_files(*map(str, self.credentials.paths))
        self.assertCountEqual(observed, identities)
        self.assertTrue(creds.app_id == APP_ID and creds.installation_id == INSTALLATION_ID)

    def test_files_event_is_emitted_before_the_first_content_read(self):
        stream = StringIO()
        fake = FakeGitHub()
        real_read = os.read

        def observe_read(fd, count):
            self.assertIn('"event":"files"', stream.getvalue())
            return real_read(fd, count)

        with patch("os.read", side_effect=observe_read):
            run = run_detector(self.credentials, fake, stdout=stream)
        self.assertEqual(run.code, 0)
        assert_safe(run, fake)

    def test_other_mode_bits_refused_before_any_content_read(self):
        self.credentials.put(self.credentials.key, b"garbage key sentinel")
        real_read = os.read
        with patch("os.read", wraps=real_read) as read:
            for mode in (0o444, 0o404, 0o402, 0o407, 0o644, 0o666, 0o755):
                with self.subTest(mode=oct(mode)):
                    self.credentials.installation.chmod(mode)
                    run = self.assert_refusal("REFUSED:file-mode")
                    self.assertNotIn("file-invalid", run.stderr)
                    self.assertNotIn("garbage key sentinel", run.stdout)
                    read.assert_not_called()

    def test_symlinks_and_secret_volume_indirection_use_target_metadata(self):
        root = self.credentials.root
        real_dir = root / "..version"
        real_dir.mkdir()
        (root / "..data").symlink_to(real_dir.name, target_is_directory=True)
        key, app, installation = self.credentials.paths
        key.rename(real_dir / key.name)
        key.symlink_to(Path("..data") / key.name)
        app.rename(root / "actual-app")
        app.symlink_to("actual-app")
        for path, mode in zip((key, app, installation), (0o440, 0o400, 0o640)):
            path.chmod(mode)
        self.assertNotEqual(stat.S_IMODE(key.lstat().st_mode), 0o440)
        run, _ = self.run_case()
        self.assertEqual(run.code, 0)
        self.assertEqual([entry["mode"] for entry in run.event("files")["files"]],
                         ["0440", "0400", "0640"])
        key.chmod(0o444)
        self.assert_refusal("REFUSED:file-mode")

    def test_invalid_path_types(self):
        root = self.credentials.root
        dangling = root / "dangling"
        dangling.symlink_to("missing")
        directory = root / "directory"
        directory.mkdir(mode=0o700)
        missing = root / "missing"
        for path in (dangling, directory, missing):
            with self.subTest(kind=path.name):
                argv = self.credentials.argv()
                argv[1] = str(path)
                self.assert_refusal("REFUSED:file-invalid", argv=argv)

    def test_fifo_refused_without_blocking(self):
        fifo = self.credentials.root / "pipe"
        os.mkfifo(fifo, 0o600)
        argv = self.credentials.argv()
        argv[1] = str(fifo)
        result = subprocess.run(
            [sys.executable, "-B", "-m", "ghbroker.detector", *argv],
            cwd=ROOT, env={}, capture_output=True, timeout=5,
        )
        self.assertEqual((result.returncode, result.stderr), (2, b"REFUSED:file-invalid\n"))
        self.assertNotIn(str(fifo).encode(), result.stdout + result.stderr)

    def test_same_real_path_refused_for_each_pair(self):
        for first, second in itertools.combinations(range(3), 2):
            with self.subTest(pair=(first, second)):
                alias = self.credentials.root / f"alias-{first}-{second}"
                alias.symlink_to(self.credentials.paths[first])
                argv = self.credentials.argv()
                argv[2 * second + 1] = str(alias)
                self.assert_refusal("REFUSED:file-invalid", argv=argv)

    def test_empty_key_and_oversize_key_or_id_are_file_invalid(self):
        key, app, installation = self.credentials.paths
        for path, content in ((key, b""), (key, b"x" * 16385), (app, b"1" * 33),
                              (installation, b"1" * 33)):
            original = path.read_bytes()
            try:
                with self.subTest(name=path.name, length=len(content)):
                    self.credentials.put(path, content)
                    self.assert_refusal("REFUSED:file-invalid")
            finally:
                self.credentials.put(path, original)

    def test_id_grammar_and_line_endings(self):
        bad = (
            b"0123", b"0", b"abc", b"1 2", b" 12", b"12 ", b"+12", b"-12",
            "１２".encode(), b"9" * 21, b"12\n\n", b"12\r\n\n", b"12\r",
            b"\n", b"\r\n", b"12\x00",
        )
        for path, identifier in ((self.credentials.app, APP_ID),
                                 (self.credentials.installation, INSTALLATION_ID)):
            for content in bad:
                with self.subTest(name=path.name, content=content):
                    self.credentials.put(path, content)
                    self.assert_refusal("REFUSED:ids")
            for ending in (b"", b"\n", b"\r\n"):
                with self.subTest(name=path.name, ending=ending):
                    self.credentials.put(path, identifier.encode() + ending)
                    run, _ = self.run_case()
                    self.assertEqual(run.code, 0)

    def test_AMBIGUOUS_zero_byte_ids_refused_at_file_validation(self):
        for path in self.credentials.paths[1:]:
            with self.subTest(name=path.name):
                original = path.read_bytes()
                self.credentials.put(path, b"")
                self.assert_refusal("REFUSED:file-invalid")
                self.credentials.put(path, original)

    def test_key_parse_failure_does_not_disclose_key_or_path(self):
        from ghbroker.creds import CredsError, load_files

        secret = "spoofed credential content must never escape"
        self.credentials.put(self.credentials.key, secret.encode())
        run = self.assert_refusal("REFUSED:file-invalid")
        self.assertNotIn(secret, run.stdout + run.stderr)
        with self.assertRaises(CredsError) as caught:
            load_files(*map(str, self.credentials.paths))
        self.assertEqual(caught.exception.slug, "file-invalid")
        self.assertNotIn(secret, str(caught.exception) + repr(caught.exception))
        self.assertNotIn(str(self.credentials.key), str(caught.exception))

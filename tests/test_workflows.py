from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from support import ROOT

CHECK = ROOT / "scripts" / "check-workflows.py"
WORKFLOWS = ROOT / ".github" / "workflows"


class WorkflowTests(unittest.TestCase):
    @staticmethod
    def invoke(root=None):
        args = [] if root is None else [str(root)]
        return subprocess.run(
            [sys.executable, "-B", str(CHECK), *args], cwd=ROOT,
            env={}, capture_output=True, timeout=10,
        )

    def mutate(self, filename, original, replacement, *, accepted=False):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / ".github" / "workflows"
            shutil.copytree(WORKFLOWS, target)
            workflow = target / filename
            text = workflow.read_text(encoding="utf-8")
            if original is None:
                text += replacement
            else:
                self.assertIn(original, text, f"mutation failed in {filename}")
                text = text.replace(original, replacement, 1)
            workflow.write_text(text, encoding="utf-8")
            result = self.invoke(root)
        output = (result.stdout + result.stderr).decode()
        self.assertEqual(result.returncode, 0 if accepted else 1, output)
        if accepted:
            self.assertEqual(output, "workflows-ok 3 files\n")
        else:
            self.assertRegex(output, rf"(?m)^RED .*{filename.replace('.', '[.]')}: .+")
        return output

    def test_real_workflows(self):
        result = self.invoke()
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, b"workflows-ok 3 files\n", b""))

    def test_rule_1_forbidden_terms_and_reusable_workflows(self):
        for trigger in ("pull_request_target", "workflow_dispatch", "workflow_run", "workflow_call"):
            with self.subTest(trigger=trigger):
                self.mutate("ci.yml", "  pull_request:", f"  {trigger}:")
        self.mutate("ci.yml", "    runs-on: ubuntu-24.04", "    runs-on: self-hosted")
        self.mutate("ci.yml", "    timeout-minutes: 15",
                    "    timeout-minutes: 15\n    continue-on-error: true")
        self.mutate("ci.yml", "uses: actions/setup-python@", "uses: actions/cache@")
        self.mutate("ci.yml", "uses: actions/setup-python@", "uses: ./reusable.yml@")

    def test_rule_2_runner_must_be_present_and_exact(self):
        old = "    runs-on: ubuntu-24.04"
        for replacement in ("", "    runs-on: ubuntu-latest", "    runs-on: [ubuntu-24.04]",
                            old + "\n    runs-on: ubuntu-latest"):
            with self.subTest(replacement=replacement):
                self.mutate("ci.yml", old, replacement)

    def test_rule_3_only_dot_github_token_is_allowed(self):
        old = "secrets.GITHUB_TOKEN"
        for secret in ("secrets.TEST_CREDENTIAL", "secrets['GITHUB_TOKEN']",
                       "toJSON(secrets)", "secrets", "secrets.GITHUB_TOKEN_SUFFIX"):
            with self.subTest(secret=secret):
                self.mutate("publish.yml", old, secret)
        self.mutate("publish.yml", "    timeout-minutes: 30",
                    "    timeout-minutes: 30\n    secrets: inherit")

    def test_rule_4_permissions_must_be_read_only_at_top_level(self):
        top = "permissions:\n  contents: read\n"
        for workflow, replacement in (
            ("ci.yml", ""), ("ci.yml", "permissions: read-all\n"),
            ("build.yml", "permissions: write-all\n"),
            ("publish.yml", "permissions:\n  packages: write\n"),
            ("publish.yml", top + "  checks: read\n"),
            ("ci.yml", top + "  checks: write\n"),
        ):
            with self.subTest(workflow=workflow, replacement=replacement):
                self.mutate(workflow, top, replacement)

    def test_rule_4_publish_job_scopes_are_exact_and_unmentioned_elsewhere(self):
        for workflow in ("ci.yml", "build.yml"):
            for scope in ("packages", "id-token", "attestations"):
                with self.subTest(workflow=workflow, scope=scope):
                    self.mutate(workflow, None, f"\nfixture: {scope}\n")
        for scope in ("packages", "id-token", "attestations"):
            with self.subTest(scope=scope):
                self.mutate("publish.yml", f"      {scope}: write\n", f"      {scope}: read\n")
        self.mutate("publish.yml", "      packages: write", "      packages: write\n      issues: write")
        self.mutate("publish.yml", "    timeout-minutes: 30", "    timeout-minutes: 30\n    permissions: read-all")

    def test_rule_5_trigger_restrictions(self):
        for workflow in ("ci.yml", "build.yml"):
            with self.subTest(workflow=workflow):
                self.mutate(workflow, "on:\n", "on:\n  schedule:\n    - cron: '0 0 1 * *'\n")
        for old, new in (
            ("on:\n", "on:\n  pull_request:\n"), ("  push:\n", "  ignored:\n"),
            ("    branches: [main]", "    branches: [alternate]"),
            ("  schedule:\n", "  ignored:\n"),
        ):
            with self.subTest(mutation=(old, new)):
                self.mutate("publish.yml", old, new)

    def test_rule_6_actions_need_exact_lowercase_commit_pin_and_no_docker_uses(self):
        old = next(
            line for line in (WORKFLOWS / "ci.yml").read_text(encoding="utf-8").splitlines()
            if "- uses: actions/setup-python@" in line
        )
        invalid = (
            "actions/setup-python@v7", "actions/setup-python@" + "a" * 39,
            "actions/setup-python@" + "a" * 41, "actions/setup-python@" + "A" * 40,
            "docker://fixture@" + "a" * 40,
        )
        for value in invalid:
            with self.subTest(value=value):
                self.mutate("ci.yml", old, "      - uses: " + value)

    def test_rule_7_each_checkout_requires_persist_credentials_false(self):
        old = "          persist-credentials: false"
        for replacement in ("          other-option: false", "          persist-credentials: true"):
            with self.subTest(replacement=replacement):
                self.mutate("ci.yml", old, replacement)
        valid_checkout = next(
            line for line in (WORKFLOWS / "ci.yml").read_text(encoding="utf-8").splitlines()
            if "- uses: actions/checkout@" in line
        )
        self.mutate("ci.yml", old, old + "\n" + valid_checkout)

    def test_rule_8_required_job_names_must_be_job_fields(self):
        for name in ("ci", "build"):
            with self.subTest(name=name):
                self.mutate(name + ".yml", f"    name: {name}\n", "    name: renamed\n")
                self.mutate(
                    name + ".yml",
                    f"    name: {name}\n    runs-on: ubuntu-24.04",
                    f"    env:\n      name: {name}\n    runs-on: ubuntu-24.04",
                )

    def test_whole_line_comments_are_ignored_but_trailing_text_is_active(self):
        marker = "workflow_dispatch"
        self.mutate("ci.yml", "    runs-on:", f"    # {marker}\n    runs-on:", accepted=True)
        output = self.mutate("ci.yml", "    timeout-minutes: 15",
                             f"    timeout-minutes: 15 # {marker} trailing-fixture")
        self.assertNotIn("trailing-fixture", output)

    def test_trailing_text_does_not_hide_runner_or_pin_suffix(self):
        self.mutate("ci.yml", "    runs-on: ubuntu-24.04", "    runs-on: ubuntu-24.04 extra")
        old = next(line for line in (WORKFLOWS / "ci.yml").read_text(encoding="utf-8").splitlines()
                   if "- uses: actions/setup-python@" in line)
        self.mutate("ci.yml", old, old.split(" #", 1)[0] + " trailing-fixture")

    def test_workflow_accepts_trailing_comment_on_runner(self):
        runner = "    runs-on: ubuntu-24.04"
        self.mutate("ci.yml", runner, runner + " # trailing-fixture", accepted=True)

    def test_workflow_accepts_write_scope_text_in_trailing_comment(self):
        self.mutate("ci.yml", "    timeout-minutes: 15",
                    "    timeout-minutes: 15 # issues: write", accepted=True)

    def test_run_block_rejects_expressions_on_comment_looking_lines(self):
        anchor = "          python scripts/check-workflows.py"
        for line, reason in (
            ("# ${{ secrets.DEPLOY_KEY }}", "secret-reference"),
            ("# ${{ toJSON(secrets) }}", "indirect-secrets"),
            ("# ${{ github.event.pull_request.title }}", "untrusted-expression"),
        ):
            with self.subTest(reason=reason):
                output = self.mutate(
                    "ci.yml", anchor,
                    f"          cat <<'EOF' >/dev/null\n          {line}\n          EOF\n{anchor}",
                )
                self.assertRegex(output, rf"(?m)^RED .*ci[.]yml: {reason}$")

    def test_top_level_permissions_can_move_after_jobs(self):
        top = "permissions:\n  contents: read\n"
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / ".github" / "workflows"
            shutil.copytree(WORKFLOWS, target)
            ci = target / "ci.yml"
            text = ci.read_text(encoding="utf-8")
            ci.write_text(text.replace(top, "", 1) + top, encoding="utf-8")
            result = self.invoke(root)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, b"workflows-ok 3 files\n", b""))

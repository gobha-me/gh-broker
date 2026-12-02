import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from support import (
    APP_ID, INSTALLATION_ID, MINT, REPOS, TOKEN, Credentials, FakeGitHub,
    assert_safe, private_key, repo_paths, repo_record, response, run_detector,
)


class OutputTests(unittest.TestCase):
    def test_scrub_or_drop_preserves_safe_line_and_removes_registered_values(self):
        from ghbroker.redact import register, scrub_or_drop

        secret = "private-output-fixture" * 3
        register(secret)
        safe = json.dumps({"event": "safe", "message": "ordinary fixture"})
        self.assertEqual(scrub_or_drop(safe), safe)
        for line in (secret, f"prefix {secret} suffix", json.dumps({"event": "test", "detail": secret})):
            with self.subTest(kind=len(line)):
                result = scrub_or_drop(line)
                if result is not None:
                    self.assertNotIn(secret, result)

    def test_active_token_jwt_and_key_are_registered_for_redaction(self):
        from ghbroker.redact import scrub_or_drop

        with TemporaryDirectory() as directory:
            credentials = Credentials(Path(directory))
            fake = FakeGitHub()
            run = run_detector(credentials, fake)
        self.assertEqual(run.code, 0)
        assert_safe(run, fake)
        jwt = fake.calls[0].headers["authorization"].split(" ", maxsplit=1)[1]
        for label, secret in (("token", TOKEN), ("JWT", jwt), ("PEM", private_key().decode())):
            with self.subTest(label=label):
                result = scrub_or_drop(secret)
                self.assertTrue(result is None or secret not in result, "registered sensitive value survived")

    def test_DEFECT_output_remote_names_and_contexts_must_hide_ids_and_key_body(self):
        with TemporaryDirectory() as directory:
            credentials = Credentials(Path(directory))
            fake = FakeGitHub([repo_record(name) for name in REPOS])
            _, rules, rulesets, detail = repo_paths(REPOS[0])

            def effective_rules(_):
                jwt = fake.calls[0].headers["authorization"].split(" ", maxsplit=1)[1]
                return response(200, [{"type": "required_status_checks", "parameters": {
                    "required_status_checks": [{"context": secret} for secret in [
                        TOKEN, jwt, private_key().splitlines()[1].decode(), APP_ID, INSTALLATION_ID,
                    ]],
                }}])

            fake.overrides["GET", rules] = effective_rules
            fake.overrides["GET", rulesets] = response(200, [{"id": 3}])
            fake.overrides["GET", f"{detail}/3"] = response(200, {
                "id": 3, "name": APP_ID, "enforcement": "disabled", "target": "branch",
                "bypass_actors": [],
            })
            run = run_detector(credentials, fake)
        assert_safe(run, fake)
        self.assertIn(run.code, (0, 1))
        self.assertTrue(run.event("revoke")["ok"])

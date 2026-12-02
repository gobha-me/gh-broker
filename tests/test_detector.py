from contextlib import chdir
import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from support import (
    APP_ID, INSTALLATION_ID, LIST, MINT, OWNER, PERMISSIONS, READBACK, REPOS,
    REVOKE, TOKEN, VERIFY, Credentials, FakeGitHub, assert_safe, classic_protection,
    installation_readback, repo_paths, repo_record, response, run_detector,
)

FIRST = REPOS[0]
CLASSIC, RULES, RULESETS, DETAIL = repo_paths(FIRST)


def actor(kind="Integration", actor_id=71):
    return {"actor_type": kind, "actor_id": actor_id, "bypass_mode": "always"}


class DetectorTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.credentials = Credentials(Path(directory))
        self.fake = FakeGitHub()

    def run_case(self, **kwargs):
        run = run_detector(self.credentials, self.fake, **kwargs)
        assert_safe(run, self.fake)
        return run

    def paths_called(self):
        return [(call.method, call.path) for call in self.fake.calls]

    def assert_repo_outcome(self, run, state, *, reasons=None):
        self.assertEqual([event["repo"] for event in run.repos], list(REPOS))
        repo = run.repos[0]
        self.assertEqual(repo["state"], state)
        self.assertEqual(run.event("summary")["exit"], run.code)
        self.assertTrue(run.event("revoke")["ok"])
        if reasons is None:
            self.assertNotIn("reasons", repo)
        else:
            self.assertEqual(repo["reasons"], reasons)
        return repo

    def ruleset(self, actors, *, enforcement="active"):
        self.fake.overrides["GET", RULESETS] = response(200, [{"id": 57}])
        self.fake.overrides["GET", f"{DETAIL}/57"] = response(200, {
            "id": 57, "name": "r\x00" + "a" * 120 + "\n",
            "enforcement": enforcement, "target": "branch",
            "conditions": {"ref_name": {
                "include": ["~DEFAULT_BRANCH"], "exclude": ["refs/heads/experimental"],
            }},
            "bypass_actors": actors,
        })

    def test_allowlist_full_run_order_schema_and_summary(self):
        from ghbroker.constants import OWNER as actual_owner, REPOS as actual_repos

        self.assertEqual(actual_owner, OWNER)
        self.assertIs(type(actual_repos), tuple)
        self.assertEqual(actual_repos, REPOS)
        self.assertEqual(len(set(actual_repos)), len(actual_repos))
        for name in actual_repos:
            self.assertRegex(name, r"^[A-Za-z0-9._-]{1,100}$")

        run = self.run_case()
        self.assertEqual((run.code, run.stderr), (0, ""))
        self.assertEqual([event["event"] for event in run.events],
                         ["start", "files", "installation", *["repo"] * 9, "revoke", "summary"])
        self.assertEqual(set(run.event("start")), {"event", "version", "ts"})
        self.assertEqual(run.event("start")["version"], "1")
        self.assertEqual(run.event("installation"), {
            "event": "installation", "account": OWNER, "repository_selection": "selected",
            "permissions": PERMISSIONS,
        })
        self.assert_repo_outcome(run, "ok")
        self.assertEqual([event["state"] for event in run.repos], ["ok"] * 9)
        for repo in run.repos:
            self.assertEqual(set(repo), {
                "event", "repo", "private", "archived", "default_branch", "classic",
                "rules", "rulesets", "blocks_force_push", "blocks_deletion", "requires_pr",
                "check_count", "bypass_actor_count", "app_bypass_count", "state",
            })
            self.assertIs(repo["private"], True)
            self.assertIs(repo["archived"], False)
            self.assertEqual(repo["default_branch"], "main")
            self.assertIs(repo["requires_pr"], True)
            self.assertEqual(repo["app_bypass_count"], 0)
            self.assertEqual(repo["classic"]["required_approvals"], 2)
            self.assertIsNone(repo["classic"]["required_signatures"])
            self.assertIs(repo["blocks_force_push"], True)
            self.assertIs(repo["blocks_deletion"], True)
            self.assertEqual(repo["check_count"], 0)
            self.assertEqual(repo["bypass_actor_count"], 0)
            self.assertEqual(repo["rules"]["state"], "none")
            self.assertEqual(repo["rulesets"]["items"], [])
            self.assertIs(repo["rulesets"]["cap"], False)
        summary = run.event("summary")
        self.assertEqual((summary["repos"], summary["extra_repos"], summary["cap"]), (9, 0, False))
        self.assertEqual(summary["counts"]["ok"], 9)
        self.assertEqual(sum(summary["counts"].values()), 9)
        expected = [("GET", READBACK), ("POST", MINT), ("GET", LIST)]
        for name in REPOS:
            expected.extend(("GET", path) for path in repo_paths(name)[:3])
        expected.extend((("DELETE", REVOKE), ("GET", VERIFY)))
        self.assertEqual(self.paths_called(), expected)

    def test_readback_and_mint_requests_and_auth(self):
        run = self.run_case()
        self.assertEqual(run.code, 0)
        before_mint, mint, listing, *_, delete, verify = self.fake.calls
        scheme, jwt = before_mint.headers["authorization"].split(" ", maxsplit=1)
        self.assertEqual(scheme.lower(), "bearer")
        segments = jwt.split(".")
        self.assertEqual(len(segments), 3)

        def decode(segment):
            return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))

        self.assertEqual(decode(segments[0])["alg"], "RS256")
        self.assertEqual(str(decode(segments[1])["iss"]), APP_ID)
        self.assertEqual(mint.headers["authorization"], before_mint.headers["authorization"])
        self.assertEqual(json.loads(mint.body), {"permissions": PERMISSIONS})
        self.assertIsNone(before_mint.body)
        for call in (listing, delete, verify, *self.fake.calls[3:-2]):
            scheme, raw = call.headers["authorization"].split(" ", maxsplit=1)
            self.assertEqual(scheme.lower(), "token")
            self.assertTrue(raw == TOKEN, "installation auth did not use the fixture credential")
        for call in self.fake.calls:
            self.assertEqual(call.headers["accept"], "application/vnd.github+json")
            self.assertEqual(call.headers["x-github-api-version"], "2022-11-28")
            self.assertEqual(call.headers["user-agent"], "gh-broker-detector")

    def test_readback_refuses_id_app_suspension_owner_and_http(self):
        cases = (
            ("id mismatch", {"id": int(INSTALLATION_ID) + 1}, 200, "readback"),
            ("app mismatch", {"app_id": int(APP_ID) + 1}, 200, "readback"),
            ("suspended", {"suspended_at": "2026-01-01"}, 200, "readback"),
            ("owner mismatch", {"account": {"login": "other-owner"}}, 200, "owner"),
            ("owner case mismatch", {"account": {"login": OWNER.upper()}}, 200, "owner"),
            ("denied", {}, 403, "readback"),
            ("missing", {}, 404, "readback"),
            ("server error", {}, 500, "readback"),
        )
        for name, update, status, slug in cases:
            with self.subTest(case=name):
                self.fake = FakeGitHub()
                self.fake.overrides["GET", READBACK] = response(status, {
                    **installation_readback(), **update,
                    "message": "sensitive response " + TOKEN + APP_ID + INSTALLATION_ID,
                })
                run = self.run_case()
                self.assertEqual((run.code, run.stderr), (2, f"REFUSED:{slug}\n"))
                self.assertEqual(self.paths_called(), [("GET", READBACK)])

    def test_readback_accepts_identifiers_returned_as_decimal_strings(self):
        self.fake.overrides["GET", READBACK] = response(200, {
            **installation_readback(), "id": INSTALLATION_ID, "app_id": APP_ID,
        })
        self.assertEqual(self.run_case().code, 0)

    def test_mint_failure_is_refused(self):
        self.fake.overrides["POST", MINT] = response(500, {"message": TOKEN})
        run = self.run_case()
        self.assertEqual((run.code, run.stderr), (2, "REFUSED:mint\n"))
        self.assertEqual(self.paths_called(), [("GET", READBACK), ("POST", MINT)])

    def test_bad_minted_scope_refuses_and_revokes_received_token(self):
        for permissions in (
            {**PERMISSIONS, "contents": "read"},
            {**PERMISSIONS, "administration": "write"},
            {**PERMISSIONS, "metadata": "none"},
        ):
            with self.subTest(permissions=permissions):
                self.fake = FakeGitHub()
                self.fake.overrides["POST", MINT] = response(201, {
                    "token": TOKEN, "permissions": permissions,
                })
                run = self.run_case()
                self.assertEqual((run.code, run.stderr), (2, "REFUSED:scope\n"))
                self.assertEqual(self.paths_called(), [
                    ("GET", READBACK), ("POST", MINT), ("DELETE", REVOKE), ("GET", VERIFY),
                ])
                self.assertTrue(self.fake.calls[-2].headers["authorization"].endswith(" " + TOKEN))

    def test_minted_permission_subset_is_accepted(self):
        for granted in ({}, {"metadata": "read"}, {"administration": "read"}):
            with self.subTest(granted=granted):
                self.fake = FakeGitHub()
                self.fake.overrides["POST", MINT] = response(201, {
                    "token": TOKEN, "permissions": granted,
                })
                run = self.run_case()
                self.assertEqual(run.code, 0)
                self.assertEqual(run.event("installation")["permissions"], granted)

    def test_no_pr_and_sorted_failure_reasons(self):
        for actors, reasons in (([], ["no_pr_required"]), ([actor()], ["app_bypass", "no_pr_required"])):
            with self.subTest(reasons=reasons):
                self.fake = FakeGitHub()
                self.fake.overrides["GET", CLASSIC] = response(200, classic_protection(requires_pr=False))
                self.ruleset(actors)
                run = self.run_case()
                self.assertEqual(run.code, 1)
                repo = self.assert_repo_outcome(run, "fail", reasons=reasons)
                self.assertIs(repo["requires_pr"], False)
                self.assertEqual(repo["app_bypass_count"], len(actors))

    def test_integration_actor_in_active_ruleset_fails_gate_and_records_detail(self):
        self.ruleset([actor(), actor("Team", 72)])
        run = self.run_case()
        self.assertEqual(run.code, 1)
        repo = self.assert_repo_outcome(run, "fail", reasons=["app_bypass"])
        self.assertIs(repo["requires_pr"], True)
        self.assertEqual(repo["app_bypass_count"], 1)
        self.assertEqual(repo["bypass_actor_count"], 2)
        self.assertEqual(len(repo["rulesets"]["items"]), 1)
        item = repo["rulesets"]["items"][0]
        self.assertEqual(len(item["name"]), 100)
        self.assertTrue(all(ch.isprintable() for ch in item["name"]))
        self.assertEqual({key: value for key, value in item.items() if key != "name"}, {
            "id": 57, "enforcement": "active", "target": "branch",
            "include_refs": ["~DEFAULT_BRANCH"], "exclude_refs": ["refs/heads/experimental"],
            "bypass_actors": [actor(), actor("Team", 72)],
        })

    def test_classic_bypass_apps_fail_gate(self):
        self.fake.overrides["GET", CLASSIC] = response(200, classic_protection(
            apps=[{"id": 81, "slug": "arbitrary-app"}, {"id": 82}],
        ))
        run = self.run_case()
        self.assertEqual(run.code, 1)
        repo = self.assert_repo_outcome(run, "fail", reasons=["app_bypass"])
        self.assertEqual(repo["app_bypass_count"], 2)

    def test_disabled_evaluate_and_other_actor_types_do_not_count_as_app_bypass(self):
        cases = (
            ("disabled", [actor()]),
            ("evaluate", [actor()]),
            ("active", [actor("User"), actor("Team"), actor("RepositoryRole"),
                        actor("OrganizationAdmin")]),
        )
        for enforcement, actors in cases:
            with self.subTest(enforcement=enforcement):
                self.fake = FakeGitHub()
                self.ruleset(actors, enforcement=enforcement)
                classic = classic_protection()
                classic["required_pull_request_reviews"]["bypass_pull_request_allowances"].update(
                    users=[{"id": 13}], teams=[{"id": 14}], roles=[{"id": 15}],
                )
                self.fake.overrides["GET", CLASSIC] = response(200, classic)
                run = self.run_case()
                self.assertEqual(run.code, 0)
                repo = self.assert_repo_outcome(run, "ok")
                self.assertEqual(repo["app_bypass_count"], 0)

    def test_effective_pr_rules_and_classic_fields(self):
        self.fake.overrides["GET", CLASSIC] = response(200, {
            **classic_protection(requires_pr=False),
            "allow_force_pushes": {"enabled": True},
            "allow_deletions": {"enabled": True},
            "required_signatures": {"enabled": True},
            "required_status_checks": {"contexts": ["test", "build"]},
        })
        self.fake.overrides["GET", RULES] = response(200, [
            {"type": "pull_request"}, {"type": "non_fast_forward"}, {"type": "deletion"},
            {"type": "pull_request"},
            {"type": "required_status_checks", "parameters": {"required_status_checks": [
                {"context": "lint", "integration_id": 12}, {"context": "build"},
            ]}},
        ])
        run = self.run_case()
        self.assertEqual(run.code, 0)
        repo = self.assert_repo_outcome(run, "ok")
        for field in ("requires_pr", "blocks_force_push", "blocks_deletion"):
            self.assertIs(repo[field], True)
        self.assertEqual(repo["classic"], {
            "state": "protected", "enforce_admins": True, "required_pr_reviews": False,
            "required_approvals": None, "allow_force_pushes": True, "allow_deletions": True,
            "required_status_check_contexts": ["build", "test"], "required_signatures": True,
        })
        for name in ("has_pull_request", "has_non_fast_forward", "has_deletion"):
            self.assertIs(repo["rules"][name], True)
        self.assertEqual(repo["rules"]["rule_types"],
                         ["deletion", "non_fast_forward", "pull_request", "required_status_checks"])
        self.assertEqual(repo["rules"]["required_checks"], [
            {"context": "build", "integration_id": None}, {"context": "lint", "integration_id": 12},
        ])

    def test_both_pr_sources_unreadable_yield_null(self):
        for path in (CLASSIC, RULES):
            self.fake.overrides["GET", path] = response(403, {"message": "upgrade required"})
        run = self.run_case()
        self.assertEqual(run.code, 1)
        repo = self.assert_repo_outcome(run, "unreadable")
        self.assertIsNone(repo["requires_pr"])
        self.assertIsNone(repo["app_bypass_count"])
        self.assertEqual((repo["classic"]["state"], repo["rules"]["state"]),
                         ("unreadable", "unreadable"))

    def test_unreadable_rulesets_prevent_a_known_zero_bypass_count(self):
        self.fake.overrides["GET", RULESETS] = response(403, {"message": "permission refused"})
        run = self.run_case()
        self.assertEqual(run.code, 1)
        repo = self.assert_repo_outcome(run, "unreadable")
        self.assertIs(repo["requires_pr"], True)
        self.assertIsNone(repo["app_bypass_count"])
        self.assertEqual(repo["rulesets"]["state"], "unreadable")

    def test_classic_unprotected_404_is_distinct_from_other_http_failures(self):
        for status, message, state, classic, reasons in (
            (404, "Branch not protected", "fail", "unprotected", ["no_pr_required"]),
            (404, "Not Found", "error", "error", None),
            (403, "Upgrade required", "unreadable", "unreadable", None),
            (500, "server error", "error", "error", None),
        ):
            with self.subTest(status=status, message=message):
                self.fake = FakeGitHub()
                self.fake.overrides["GET", CLASSIC] = response(status, {"message": message})
                if classic != "unprotected":
                    self.fake.overrides["GET", RULES] = response(status, {"message": message})
                run = self.run_case()
                self.assertEqual(run.code, 1)
                repo = self.assert_repo_outcome(run, state, reasons=reasons)
                self.assertEqual(repo["classic"]["state"], classic)

    def test_effective_rules_http_errors_are_reported(self):
        for code, state in ((403, "unreadable"), (404, "error"), (500, "error")):
            with self.subTest(code=code):
                self.fake = FakeGitHub()
                self.fake.overrides["GET", RULES] = response(code, {"message": "not available"})
                run = self.run_case()
                self.assertEqual(run.repos[0]["rules"]["state"], state)

    def test_absent_empty_and_extra_repositories_have_no_followup_calls(self):
        extra = "unlisted-fixture-repository"
        for branch in ("", None):
            with self.subTest(branch=branch):
                self.fake = FakeGitHub([
                    repo_record(REPOS[1], branch),
                    repo_record(REPOS[2], "release/next #1", private=False, archived=True),
                    *[repo_record(name) for name in REPOS[3:]],
                    repo_record(extra),
                ])
                run = self.run_case()
                self.assertEqual(run.code, 1)
                repo = self.assert_repo_outcome(run, "not_installed")
                self.assertEqual(repo["repo"], REPOS[0])
                self.assertEqual(run.repos[1]["state"], "empty")
                self.assertEqual(run.repos[2]["default_branch"], "release/next #1")
                self.assertIs(run.repos[2]["private"], False)
                self.assertIs(run.repos[2]["archived"], True)
                self.assertEqual(run.event("summary")["extra_repos"], 1)
                self.assertNotIn(extra, run.stdout + run.stderr)
                for forbidden in (*REPOS[:2], extra):
                    self.assertFalse(any(f"/{forbidden}/" in call.path for call in self.fake.calls))
                self.assertIn(("GET", repo_paths(REPOS[2], "release/next #1")[0]), self.paths_called())

    def listing_pages(self, size):
        entries = [repo_record(name) for name in REPOS]
        entries += [repo_record(f"page-fixture-{i}") for i in range(size - len(REPOS))]
        pages = [entries[i:i + 100] for i in range(0, len(entries), 100)]
        if len(pages[-1]) == 100:
            pages.append([])
        for page, items in enumerate(pages, 1):
            path = f"/installation/repositories?per_page=100&page={page}"
            self.fake.overrides["GET", path] = response(200, {
                "total_count": size, "repositories": items,
            })

    def test_pagination_follows_exactly_full_page_and_stops_on_short_page(self):
        self.listing_pages(101)
        run = self.run_case()
        self.assertEqual(run.code, 0)
        self.assertEqual(run.event("summary")["extra_repos"], 92)
        listing = [call.path for call in self.fake.calls if "per_page=100&page=" in call.path]
        self.assertEqual(listing, [LIST, "/installation/repositories?per_page=100&page=2"])
        self.assertNotIn("page-fixture-", run.stdout + run.stderr)

    def test_repository_cap_uses_lookahead_to_detect_overflow(self):
        for size, exit_code, capped in ((1000, 0, False), (1001, 1, True)):
            with self.subTest(size=size):
                self.fake = FakeGitHub()
                self.listing_pages(size)
                run = self.run_case()
                self.assertEqual(run.code, exit_code)
                self.assertIs(run.event("summary")["cap"], capped)
                listing = [call.path for call in self.fake.calls if "per_page=100&page=" in call.path]
                self.assertEqual(listing, [
                    f"/installation/repositories?per_page=100&page={page}" for page in range(1, 12)
                ])
                self.assertTrue(run.event("revoke")["ok"])

    def test_ruleset_cap_and_numeric_detail_requests(self):
        self.fake.overrides["GET", RULESETS] = response(200, [{"id": n} for n in range(1, 52)])
        for n in range(1, 52):
            self.fake.overrides["GET", f"{DETAIL}/{n}"] = response(200, {
                "id": n, "name": f"ruleset {n}", "enforcement": "disabled",
                "target": "branch", "bypass_actors": [],
            })
        run = self.run_case()
        self.assertEqual(run.code, 1)
        self.assertIs(run.repos[0]["rulesets"]["cap"], True)
        self.assertIs(run.event("summary")["cap"], True)
        self.assertEqual(len(run.repos[0]["rulesets"]["items"]), 50)
        self.assertEqual([call.path for call in self.fake.calls if call.path.startswith(DETAIL + "/")],
                         [f"{DETAIL}/{n}" for n in range(1, 51)])

    def test_deadline_at_240_seconds_stops_between_repositories(self):
        def finish_first(_):
            self.fake.now += 240
            return response(200, [])

        self.fake.overrides["GET", RULESETS] = finish_first
        run = self.run_case()
        self.assertEqual(run.code, 1)
        self.assert_repo_outcome(run, "ok")
        self.assertEqual([repo["state"] for repo in run.repos[1:]], ["not_run"] * 8)
        self.assertEqual(self.fake.sleeps, [])
        self.assertFalse(any(f"/{REPOS[1]}/" in call.path for call in self.fake.calls))

    def test_rate_limits_stop_without_sleeping_on_403_or_429(self):
        for code in (403, 429):
            for headers in ({"X-RateLimit-Remaining": "0"}, {"Retry-After": "30"}):
                with self.subTest(code=code, headers=headers):
                    self.fake = FakeGitHub()
                    second_classic = repo_paths(REPOS[1])[0]
                    self.fake.overrides["GET", second_classic] = response(code, {"message": TOKEN}, headers)
                    run = self.run_case()
                    self.assertEqual(run.code, 1)
                    self.assert_repo_outcome(run, "ok")
                    self.assertEqual([repo["state"] for repo in run.repos[2:]], ["not_run"] * 7)
                    index = self.paths_called().index(("GET", second_classic))
                    self.assertEqual(self.paths_called()[index + 1:], [("DELETE", REVOKE), ("GET", VERIFY)])
                    self.assertEqual(self.fake.sleeps, [])

    def test_rate_limit_during_listing_stops_all_repository_calls(self):
        self.listing_pages(101)
        second_page = "/installation/repositories?per_page=100&page=2"
        self.fake.overrides["GET", second_page] = response(429, headers={"Retry-After": "1"})
        run = self.run_case()
        self.assertEqual(run.code, 1)
        self.assert_repo_outcome(run, "not_run")
        self.assertEqual([repo["state"] for repo in run.repos], ["not_run"] * 9)
        self.assertEqual(self.paths_called(), [
            ("GET", READBACK), ("POST", MINT), ("GET", LIST), ("GET", second_page),
            ("DELETE", REVOKE), ("GET", VERIFY),
        ])
        self.assertEqual(self.fake.sleeps, [])

    def test_revoke_retries_until_401_including_fifth_attempt(self):
        replies = iter([200, 200, 200, 200, 401])
        self.fake.overrides["GET", VERIFY] = lambda _: response(next(replies))
        run = self.run_case()
        self.assertEqual(run.code, 0)
        self.assertTrue(run.event("revoke")["ok"])
        self.assertEqual(self.paths_called()[-6:], [("DELETE", REVOKE), *[("GET", VERIFY)] * 5])
        self.assertEqual(self.fake.sleeps, [2] * 4)

    def test_revoke_unverified_forever_fails_the_run(self):
        self.fake.overrides["GET", VERIFY] = response(200, {"repositories": []})
        run = self.run_case()
        self.assertEqual(run.code, 1)
        self.assertFalse(run.event("revoke")["ok"])
        self.assertEqual(self.paths_called()[-6:], [("DELETE", REVOKE), *[("GET", VERIFY)] * 5])
        self.assertEqual(self.fake.sleeps, [2] * 4)
        self.assertEqual([repo["state"] for repo in run.repos], ["ok"] * 9)

    def test_revoke_runs_after_transport_exception_or_interruption(self):
        for exception in (OSError, RuntimeError, KeyboardInterrupt, SystemExit):
            with self.subTest(exception=exception.__name__):
                self.fake = FakeGitHub()

                def interrupt(_):
                    raise exception("sensitive transport message " + TOKEN)

                self.fake.overrides["GET", CLASSIC] = interrupt
                run = self.run_case(capture_interruptions=True)
                if run.interruption is None:
                    self.assertEqual(run.code, 1)
                else:
                    self.assertIs(run.interruption, exception)
                self.assertTrue(run.event("revoke")["ok"])
                self.assertEqual(self.paths_called()[-2:], [("DELETE", REVOKE), ("GET", VERIFY)])

    def test_no_files_written_in_cwd_or_temp_location(self):
        cwd = self.credentials.root / "working"
        scratch = self.credentials.root / "scratch"
        cwd.mkdir(mode=0o555)
        scratch.mkdir(mode=0o555)
        self.addCleanup(cwd.chmod, 0o700)
        self.addCleanup(scratch.chmod, 0o700)
        original = [(path.stat(), path.read_bytes()) for path in self.credentials.paths]
        with chdir(cwd), patch("tempfile.tempdir", str(scratch)):
            run = run_detector(self.credentials, self.fake, env={"TMPDIR": str(scratch)})
        assert_safe(run, self.fake)
        self.assertEqual(run.code, 0)
        self.assertEqual(list(cwd.iterdir()), [])
        self.assertEqual(list(scratch.iterdir()), [])
        for path, (info, contents) in zip(self.credentials.paths, original):
            self.assertEqual(path.read_bytes(), contents)
            self.assertEqual(path.stat().st_mtime_ns, info.st_mtime_ns)

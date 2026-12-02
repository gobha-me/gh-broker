"""Read the allowlisted repositories and report the default-branch gate."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import signal
import sys
import time
import unicodedata
from urllib.parse import quote

_PACKAGE_ROOT = Path("/app/ghbroker")
_SUMS_PATH = Path("/app/SHA256SUMS.code")
_REFUSED_ENV = (
    "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
    "GH_HOST", "GITHUB_API_URL", "GITHUB_SERVER_URL", "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
)
_STATES = ("ok", "fail", "unreadable", "error", "empty", "not_installed", "not_run")
_UNAVAILABLE = ("error", "unreadable")


def _raise_walk_error(error):
    raise error


def _manifest_valid():
    try:
        if not _PACKAGE_ROOT.exists():
            return Path(__file__).parent != _PACKAGE_ROOT
        if not _PACKAGE_ROOT.is_dir() or _PACKAGE_ROOT.is_symlink() or _SUMS_PATH.is_symlink():
            return False
        files = set()
        for root, dirs, names in _PACKAGE_ROOT.walk(on_error=_raise_walk_error):
            if any((root / name).is_symlink() for name in dirs):
                return False
            for name in names:
                path = root / name
                if not path.is_file() or path.is_symlink():
                    return False
                if path.suffix != ".pyc":
                    files.add(str(path))
        if not files or not _SUMS_PATH.is_file():
            return False
        for entry in _SUMS_PATH.read_text(encoding="ascii").splitlines():
            match = re.fullmatch(r"([a-f0-9]{64})  (.+)", entry)
            if match is None or match[2] not in files:
                return False
            files.remove(match[2])
            with Path(match[2]).open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != match[1]:
                    return False
        return not files
    except (OSError, ValueError):
        return False


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _NoConfig


class _NoConfig(Exception):
    pass


def _paths(argv):
    parser = _Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("--key", action="append", required=True)
    parser.add_argument("--app-id-file", action="append", required=True)
    parser.add_argument("--installation-id-file", action="append", required=True)
    args = parser.parse_args(argv)
    if any(len(values) != 1 for values in (args.key, args.app_id_file, args.installation_id_file)):
        raise _NoConfig
    return args.key[0], args.app_id_file[0], args.installation_id_file[0]


class _Stopped(Exception):
    pass


def _status_state(status):
    return "unreadable" if status == 403 else "error"


def _installation_repos(read):
    from .constants import REPO_CAP, REPOS

    repos = {}
    extra = seen = 0
    page_size = 100
    for page in range(1, REPO_CAP // page_size + 2):
        try:
            status, data = read(f"/installation/repositories?per_page=100&page={page}")
        except _Stopped:
            return repos, extra, False, "not_run"
        if status != 200:
            return repos, extra, False, _status_state(status)
        batch = data.get("repositories") if isinstance(data, dict) else None
        if not isinstance(batch, list):
            return repos, extra, False, "error"
        for repo in batch:
            if seen == REPO_CAP:
                return repos, extra, True, "error"
            name = repo.get("name") if isinstance(repo, dict) else None
            if not isinstance(name, str) or not name:
                return repos, extra, False, "error"
            seen += 1
            if name in REPOS:
                if name in repos:
                    return repos, extra, False, "error"
                repos[name] = {key: repo.get(key) for key in ("default_branch", "private", "archived")}
            else:
                extra += 1
        if len(batch) < page_size:
            return repos, extra, False, None
    return repos, extra, True, "error"


def _mapping(value):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return value


def _array(value):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("expected array")
    return value


def _strings(value):
    values = _array(value)
    if not all(isinstance(item, str) for item in values):
        raise ValueError("expected strings")
    return values


def _integer(value):
    return value if type(value) is int else None


def _enabled(value):
    if isinstance(value, bool):
        return value
    return _mapping(value).get("enabled") is True


def _classic(read, base, branch):
    status, data = read(f"{base}/branches/{branch}/protection")
    if status == 404 and isinstance(data, dict) and data.get("message") == "Branch not protected":
        return {"state": "unprotected"}, 0, 0
    if status != 200 or not isinstance(data, dict):
        return {"state": _status_state(status)}, None, None
    try:
        reviews = data.get("required_pull_request_reviews")
        review_fields = _mapping(reviews)
        bypass = _mapping(review_fields.get("bypass_pull_request_allowances"))
        apps = len(_array(bypass.get("apps")))
        actors = apps + len(_array(bypass.get("users"))) + len(_array(bypass.get("teams")))
        checks = _mapping(data.get("required_status_checks"))
        contexts = set(_strings(checks.get("contexts")))
        contexts.update(check["context"] for check in _array(checks.get("checks"))
                        if isinstance(check, dict) and isinstance(check.get("context"), str))
        signatures = data.get("required_signatures")
        result = {
            "state": "protected",
            "enforce_admins": _enabled(data.get("enforce_admins")),
            "required_pr_reviews": reviews is not None,
            "required_approvals": _integer(review_fields.get("required_approving_review_count")),
            "allow_force_pushes": _enabled(data.get("allow_force_pushes")),
            "allow_deletions": _enabled(data.get("allow_deletions")),
            "required_status_check_contexts": sorted(contexts),
            "required_signatures": _enabled(signatures) if signatures is not None else None,
        }
    except ValueError:
        return {"state": "error"}, None, None
    return result, apps, actors


def _rules(read, base, branch):
    status, data = read(f"{base}/rules/branches/{branch}")
    if status != 200 or not isinstance(data, list):
        return {"state": _status_state(status)}
    types = set()
    checks = []
    try:
        for rule in data:
            rule_type = _mapping(rule).get("type")
            if not isinstance(rule_type, str) or not rule_type:
                raise ValueError("missing rule type")
            types.add(rule_type)
            if rule_type == "required_status_checks":
                params = _mapping(rule.get("parameters"))
                for check in _array(params.get("required_status_checks")):
                    context = _mapping(check).get("context")
                    if not isinstance(context, str):
                        raise ValueError("missing check context")
                    checks.append({"context": context, "integration_id": _integer(check.get("integration_id"))})
    except ValueError:
        return {"state": "error"}
    checks.sort(key=lambda check: (check["context"], check["integration_id"] is not None, check["integration_id"] or 0))
    return {
        "state": "ok" if data else "none",
        "has_pull_request": "pull_request" in types,
        "has_non_fast_forward": "non_fast_forward" in types,
        "has_deletion": "deletion" in types,
        "required_checks": checks,
        "rule_types": sorted(types),
    }


def _ruleset_item(ruleset_id, header, detail):
    name = detail.get("name", header.get("name"))
    enforcement = detail.get("enforcement", header.get("enforcement"))
    target = detail.get("target", header.get("target"))
    if not all(isinstance(value, str) for value in (name, enforcement, target)):
        raise ValueError("missing ruleset metadata")
    refs = _mapping(_mapping(detail.get("conditions")).get("ref_name"))
    actors = []
    for entry in _array(detail.get("bypass_actors")):
        entry = _mapping(entry)
        actor_type = entry.get("actor_type")
        mode = entry.get("bypass_mode")
        if not isinstance(actor_type, str) or not isinstance(mode, str):
            raise ValueError("missing bypass actor metadata")
        actors.append({"actor_type": actor_type, "actor_id": _integer(entry.get("actor_id")), "bypass_mode": mode})
    return {
        "id": ruleset_id,
        "name": "".join(char for char in name if unicodedata.category(char) != "Cc")[:100],
        "enforcement": enforcement,
        "target": target,
        "include_refs": _strings(refs.get("include")),
        "exclude_refs": _strings(refs.get("exclude")),
        "bypass_actors": actors,
    }


def _rulesets(read, base):
    from .constants import RULESET_CAP

    status, data = read(f"{base}/rulesets?includes_parents=false&per_page=100")
    items = []
    if status != 200 or not isinstance(data, list):
        return {"state": _status_state(status), "items": items, "cap": False}
    state = "ok"
    for header in data[:RULESET_CAP]:
        ruleset_id = header.get("id") if isinstance(header, dict) else None
        if type(ruleset_id) not in (int, str) or re.fullmatch(r"[0-9]+", str(ruleset_id)) is None:
            state = "error"
            continue
        status, detail = read(f"{base}/rulesets/{ruleset_id}")
        detail_id = detail.get("id", ruleset_id) if isinstance(detail, dict) else None
        if status != 200 or type(detail_id) not in (int, str) or str(detail_id) != str(ruleset_id):
            if state != "error":
                state = _status_state(status)
            continue
        try:
            item = _ruleset_item(ruleset_id, header, detail)
        except ValueError:
            state = "error"
            continue
        items.append(item)
        if detail.get("bypass_actors") is None and state != "error":
            state = "unreadable"
    return {"state": state, "items": items, "cap": len(data) > RULESET_CAP}


def _repo_event(repo, info, state):
    info = info or {}
    branch = info.get("default_branch")
    private = info.get("private")
    archived = info.get("archived")
    return {
        "repo": repo,
        "private": private if isinstance(private, bool) else None,
        "archived": archived if isinstance(archived, bool) else None,
        "default_branch": branch if isinstance(branch, str) else None,
        "classic": {"state": "not_run"},
        "rules": {"state": "not_run"},
        "rulesets": {"state": "not_run", "items": [], "cap": False},
        "blocks_force_push": None,
        "blocks_deletion": None,
        "requires_pr": None,
        "check_count": None,
        "bypass_actor_count": None,
        "app_bypass_count": None,
        "state": state,
    }


def _either(classic, classic_key, effective, effective_key, *, invert=False):
    left = classic.get(classic_key)
    if left is not None and invert:
        left = not left
    if classic["state"] == "unprotected":
        left = False
    right = effective.get(effective_key)
    if left is None and right is None:
        return None
    return left is True or right is True


def _evaluate(event, classic_apps, classic_actors):
    classic, rules, rulesets = (event[key] for key in ("classic", "rules", "rulesets"))
    event["blocks_force_push"] = _either(classic, "allow_force_pushes", rules, "has_non_fast_forward", invert=True)
    event["blocks_deletion"] = _either(classic, "allow_deletions", rules, "has_deletion", invert=True)
    event["requires_pr"] = _either(classic, "required_pr_reviews", rules, "has_pull_request")
    if classic["state"] not in _UNAVAILABLE or rules["state"] not in _UNAVAILABLE:
        contexts = set(classic.get("required_status_check_contexts", []))
        contexts.update(check["context"] for check in rules.get("required_checks", []))
        event["check_count"] = len(contexts)
    if classic_apps is not None and rulesets["state"] == "ok" and not rulesets["cap"]:
        event["bypass_actor_count"] = classic_actors + sum(len(item["bypass_actors"]) for item in rulesets["items"])
        event["app_bypass_count"] = classic_apps + sum(
            actor["actor_type"] == "Integration"
            for item in rulesets["items"] if item["enforcement"] == "active"
            for actor in item["bypass_actors"]
        )
    reasons = []
    if event["app_bypass_count"]:
        reasons.append("app_bypass")
    if event["requires_pr"] is False:
        reasons.append("no_pr_required")
    if reasons:
        event.update(state="fail", reasons=reasons)
    elif event["requires_pr"] is True and event["app_bypass_count"] == 0:
        event["state"] = "ok"
    elif rulesets["cap"] or any(section["state"] == "error" for section in (classic, rules, rulesets)):
        event["state"] = "error"
    else:
        event["state"] = "unreadable"


def _repo(read, repo, info, list_state):
    from .constants import OWNER

    event = _repo_event(repo, info, "error")
    if info is None:
        event["state"] = list_state or "not_installed"
    elif info["default_branch"] is None or info["default_branch"] == "":
        event["state"] = "empty"
    elif event["default_branch"] is not None:
        base = f"/repos/{OWNER}/{repo}"
        branch = quote(event["default_branch"], safe="")
        event["classic"], apps, actors = _classic(read, base, branch)
        event["rules"] = _rules(read, base, branch)
        event["rulesets"] = _rulesets(read, base)
        _evaluate(event, apps, actors)
    return event


def _audit(client, check_running, emit):
    from .constants import REPOS
    from .github import GitHubError, RateLimitError

    def read(path):
        check_running()
        try:
            status, _, data = client.raw("GET", path)
        except RateLimitError:
            raise _Stopped from None
        except GitHubError as error:
            return error.status, None
        return status, data

    repos, extra, cap, list_state = _installation_repos(read)
    counts = dict.fromkeys(_STATES, 0)
    stopped = list_state == "not_run"
    for repo in REPOS:
        info = repos.get(repo)
        if not stopped:
            try:
                check_running()
                event = _repo(read, repo, info, list_state)
            except _Stopped:
                stopped = True
            except ValueError:
                event = _repo_event(repo, info, "error")
        if stopped:
            event = _repo_event(repo, info, "not_run")
        counts[event["state"]] += 1
        cap |= event["rulesets"]["cap"]
        emit("repo", **event)
    return counts, extra, cap, stopped or list_state is not None


def _run(argv, env, transport, clock, sleep, stdout):
    from . import VERSION, logjson
    from .appauth import InstallationToken, MintError, startup_readback
    from .constants import DEADLINE_S, REPOS
    from .creds import CredsError, _load_files
    from .github import set_owner

    paths = _paths(argv)
    if any(name in env for name in _REFUSED_ENV):
        raise CredsError("env-token")
    now = clock()
    deadline = now + DEADLINE_S
    interrupted = False

    def interrupt(signum, frame):
        nonlocal interrupted
        interrupted = True

    def check_running():
        if interrupted or clock() >= deadline:
            raise _Stopped

    def emit(event, **fields):
        logjson.line(stdout, event, **fields)

    handlers = {}
    try:
        for signum in (signal.SIGTERM, signal.SIGINT):
            try:
                handlers[signum] = signal.signal(signum, interrupt)
            except ValueError:
                break
        emit("start", version=VERSION, ts=int(now))
        creds = _load_files(*paths, on_validated=lambda files: emit("files", files=files))
        try:
            check_running()
            info = startup_readback(creds, transport, clock)
            check_running()
        except _Stopped:
            raise MintError("readback") from None
        token = InstallationToken(creds, transport, clock, sleep)
        try:
            with token as client:
                emit("installation", **info, permissions=token.granted)
                counts, extra, cap, stopped = _audit(client, check_running, emit)
                try:
                    check_running()
                except _Stopped:
                    stopped = True
        finally:
            if token.revoke_attempted:
                emit("revoke", ok=token.revoke_confirmed)
        exit_code = int(
            counts["ok"] != len(REPOS) or cap or stopped or interrupted or not token.revoke_confirmed
        )
        emit("summary", repos=len(REPOS), counts=counts, extra_repos=extra, cap=cap, exit=exit_code)
        return exit_code
    finally:
        set_owner(None)
        for signum, handler in handlers.items():
            signal.signal(signum, handler)


def main(argv=None, *, env=None, transport=None, clock=None, sleep=None, stdout=None, stderr=None) -> int:
    stderr = sys.stderr if stderr is None else stderr

    def refuse(message):
        stderr.write(message + "\n")
        stderr.flush()
        return 2

    if not _manifest_valid():
        return refuse("REFUSED:file-invalid")

    from .appauth import MintError
    from .creds import CredsError

    try:
        return _run(
            sys.argv[1:] if argv is None else argv,
            os.environ if env is None else env,
            transport,
            time.time if clock is None else clock,
            time.sleep if sleep is None else sleep,
            sys.stdout if stdout is None else stdout,
        )
    except _NoConfig:
        return refuse("REFUSED-NO-CONFIG")
    except (CredsError, MintError) as error:
        return refuse(f"REFUSED:{error.slug}")
    except (OSError, KeyboardInterrupt):
        return 1


if __name__ == "__main__":
    sys.exit(main())

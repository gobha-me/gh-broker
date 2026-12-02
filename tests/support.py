"""Offline fixtures shared by unittest and the standalone audit."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
import base64
from functools import cache
import io
import json
import os
from pathlib import Path
import random
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
API = "https://api.github.com"
OWNER = "gobha-me"
REPOS = (
    "apsis", "venice-cli", "plinth", "arcadectl", "html-games",
    "lowtide-vigil", "machaira", "toon2d", "termforge",
)
APP_ID = "83629170458690327415"
INSTALLATION_ID = "73928061547380296154"
TOKEN = "ghs" + "_" + "FixtureOnly" * 4
FLAGS = ("--key", "--app-id-file", "--installation-id-file")
ENV_REFUSALS = (
    "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
    "GH_HOST", "GITHUB_API_URL", "GITHUB_SERVER_URL", "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
)
PERMISSIONS = {"administration": "read", "metadata": "read"}
READBACK = f"/app/installations/{INSTALLATION_ID}"
MINT = f"{READBACK}/access_tokens"
LIST = "/installation/repositories?per_page=100&page=1"
VERIFY = "/installation/repositories?per_page=1"
REVOKE = "/installation/token"
TEMPLATES = (
    ("GET", "/app/installations/{digits}"),
    ("POST", "/app/installations/{digits}/access_tokens"),
    ("GET", "/installation/repositories?per_page=100&page={digits}"),
    ("GET", VERIFY),
    ("DELETE", REVOKE),
    ("GET", "/repos/{owner}/{repo}/branches/{branch}/protection"),
    ("GET", "/repos/{owner}/{repo}/rules/branches/{branch}"),
    ("GET", "/repos/{owner}/{repo}/rulesets?includes_parents=false&per_page=100"),
    ("GET", "/repos/{owner}/{repo}/rulesets/{id}"),
)


def _prime(rng, exponent):
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53)
    while True:
        candidate = rng.getrandbits(512) | (3 << 510) | 1
        if (candidate - 1) % exponent == 0 or any(candidate % b == 0 for b in bases):
            continue
        odd = candidate - 1
        shifts = 0
        while odd % 2 == 0:
            odd //= 2
            shifts += 1
        for base in bases:
            residue = pow(base, odd, candidate)
            if residue in (1, candidate - 1):
                continue
            for _ in range(shifts - 1):
                residue = pow(residue, 2, candidate)
                if residue == candidate - 1:
                    break
            else:
                break
        else:
            return candidate


def _der(tag, data):
    size = len(data)
    if size < 128:
        length = bytes([size])
    else:
        size_bytes = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([128 + len(size_bytes)]) + size_bytes
    return bytes([tag]) + length + data


def _integer(value):
    return _der(2, value.to_bytes((value.bit_length() + 8) // 8, "big"))


@cache
def private_key():
    rng = random.Random(8675309)
    exponent = 65537
    p, q = _prime(rng, exponent), _prime(rng, exponent)
    assert p != q
    d = pow(exponent, -1, (p - 1) * (q - 1))
    values = (0, p * q, exponent, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))
    encoded = base64.encodebytes(_der(48, b"".join(map(_integer, values))))
    label = b"RSA " + b"PRIVATE KEY"
    return b"-----BEGIN " + label + b"-----\n" + encoded + b"-----END " + label + b"-----\n"


class Credentials:
    def __init__(self, root):
        self.root = root
        self.key = root / "key"
        self.app = root / "app"
        self.installation = root / "installation"
        self.put(self.key, private_key())
        self.put(self.app, APP_ID.encode() + b"\n")
        self.put(self.installation, INSTALLATION_ID.encode() + b"\r\n")

    @staticmethod
    def put(path, content, mode=0o600):
        path.write_bytes(content)
        path.chmod(mode)

    @property
    def paths(self):
        return (self.key, self.app, self.installation)

    def argv(self):
        return [item for pair in zip(FLAGS, map(str, self.paths)) for item in pair]


def repo_record(name, branch="main", *, private=True, archived=False):
    return {"name": name, "default_branch": branch, "private": private, "archived": archived}


def repo_paths(repo, branch="main"):
    root = f"/repos/{OWNER}/{repo}"
    branch = quote(branch, safe="")
    rulesets = root + "/rulesets"
    return (
        f"{root}/branches/{branch}/protection",
        f"{root}/rules/branches/{branch}",
        rulesets + "?includes_parents=false&per_page=100",
        rulesets,
    )


def installation_readback():
    return {
        "id": int(INSTALLATION_ID),
        "app_id": int(APP_ID),
        "suspended_at": None,
        "account": {"login": OWNER},
        "repository_selection": "selected",
        "permissions": {"administration": "write"},
    }


def classic_protection(*, apps=(), requires_pr=True):
    payload = {
        "enforce_admins": {"enabled": True},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
    }
    if requires_pr:
        payload["required_pull_request_reviews"] = {
            "required_approving_review_count": 2,
            "bypass_pull_request_allowances": {"apps": list(apps)},
        }
    return payload


def response(status, payload=None, headers=None):
    return status, headers or {}, b"" if payload is None else json.dumps(payload).encode()


@dataclass
class Call:
    method: str
    path: str
    headers: dict
    body: bytes | None


class FakeGitHub:
    def __init__(self, repositories=None):
        self.calls = []
        self.unexpected = []
        self.overrides = {}
        self.now = 1_700_000_000
        self.sleeps = []
        self.repositories = list(repositories) if repositories is not None else [
            repo_record(name) for name in reversed(REPOS)
        ]
        self.routes = {
            ("GET", READBACK): response(200, installation_readback()),
            ("POST", MINT): response(201, {"token": TOKEN, "permissions": PERMISSIONS}),
            ("GET", LIST): response(200, {"repositories": self.repositories}),
            ("DELETE", REVOKE): response(204),
            ("GET", VERIFY): response(401),
        }
        for entry in self.repositories:
            if entry["name"] in REPOS and entry["default_branch"]:
                classic, rules, rulesets, _ = repo_paths(entry["name"], entry["default_branch"])
                self.routes["GET", classic] = response(200, classic_protection())
                self.routes["GET", rules] = response(200, [])
                self.routes["GET", rulesets] = response(200, [])

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def __call__(self, method, url, headers, body):
        if not url.startswith(API + "/"):
            self.unexpected.append((method, "off-API URL"))
            raise AssertionError("fake received off-API request")
        path = url[len(API):]
        call = Call(method, path, {k.lower(): v for k, v in headers.items()}, body)
        self.calls.append(call)
        key = method, path
        if key in self.overrides:
            override = self.overrides[key]
            return override(call) if callable(override) else override
        if key not in self.routes:
            self.unexpected.append(key)
            raise AssertionError("unexpected fake request")
        return self.routes[key]


@dataclass
class Run:
    code: int | None
    stdout: str
    stderr: str
    interruption: type[BaseException] | None = None

    @property
    def events(self):
        return [json.loads(line) for line in self.stdout.splitlines()]

    @property
    def repos(self):
        return [event for event in self.events if event["event"] == "repo"]

    def event(self, name):
        matches = [event for event in self.events if event["event"] == name]
        if len(matches) != 1:
            raise AssertionError(f"expected one {name} event, got {len(matches)}")
        return matches[0]


def run_detector(credentials, fake, *, argv=None, env=None, stdout=None, capture_interruptions=False):
    from ghbroker.detector import main

    out = io.StringIO() if stdout is None else stdout
    err = io.StringIO()
    direct_out, direct_err = io.StringIO(), io.StringIO()
    with (
        redirect_stdout(direct_out), redirect_stderr(direct_err),
        patch("socket.socket", side_effect=AssertionError("network use in offline test")),
        patch("socket.getaddrinfo", side_effect=AssertionError("DNS use in offline test")),
    ):
        interruption = None
        try:
            code = main(
                credentials.argv() if argv is None else argv,
                env={} if env is None else env,
                transport=fake, clock=fake.clock, sleep=fake.sleep, stdout=out, stderr=err,
            )
        except (KeyboardInterrupt, SystemExit) as caught:
            if not capture_interruptions:
                raise
            interruption = type(caught)
            code = None
    if direct_out.getvalue() or direct_err.getvalue():
        raise AssertionError("detector wrote outside its injected output streams")
    return Run(code, out.getvalue(), err.getvalue(), interruption)


def assert_safe(run, fake):
    output = run.stdout + run.stderr
    sensitive = [
        ("token", TOKEN), ("App ID", APP_ID), ("installation ID", INSTALLATION_ID),
    ]
    sensitive.extend(("key text", line.decode()) for line in private_key().splitlines() if len(line) > 20)
    for call in fake.calls:
        scheme, _, credential = call.headers.get("authorization", "").partition(" ")
        if scheme.lower() in {"bearer", "token"} and credential:
            sensitive.append((scheme.lower() + " credential", credential))
    exposed = sorted({label for label, secret in sensitive if secret in output})
    if exposed:
        raise AssertionError("detector output exposed " + ", ".join(exposed))
    for line in run.stdout.splitlines(keepends=True):
        event = json.loads(line)
        if line != json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n":
            # Escaping non-ASCII is also valid compact JSON.
            if line != json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n":
                raise AssertionError("event is not compact, sorted JSON on one line")
    if fake.unexpected:
        raise AssertionError(f"unexpected transport calls: {len(fake.unexpected)}")


def audit_fixture():
    with TemporaryDirectory() as directory:
        credentials = Credentials(Path(directory))
        # A detail call plus a slash in the branch exercise the remaining route shapes.
        first = repo_record(REPOS[0], "release/next")
        fake = FakeGitHub([first, *map(repo_record, REPOS[1:])])
        _, _, listing, detail = repo_paths(first["name"], first["default_branch"])
        fake.overrides["GET", listing] = response(200, [{"id": 31}])
        fake.overrides["GET", f"{detail}/31"] = response(
            200, {"id": 31, "name": "audit fixture", "enforcement": "active", "target": "branch", "bypass_actors": []},
        )
        run = run_detector(credentials, fake)
        assert_safe(run, fake)
        assert run.code == 0 and len(run.repos) == len(REPOS) and run.event("revoke")["ok"]
        return fake.calls

"""GitHub REST client with a fixed origin and a request allowlist."""

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from .constants import API_URL


class GitHubError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


class RateLimitError(GitHubError):
    pass


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def urllib_transport(method, url, headers, body):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN | ssl.VERIFY_X509_STRICT
    context.load_default_certs()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        _NoRedirects(),
    )
    request = urllib.request.Request(url, method=method, data=body, headers=headers)
    try:
        with opener.open(request, timeout=30) as response:
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as response:
        with response:
            headers = dict(response.headers.items()) if response.headers else {}
            return response.code, headers, response.read()


_DIGITS = r"[0-9]+"
_SEGMENT = r"[A-Za-z0-9._-]{1,100}"
_REPO = rf"/repos/(?P<owner>{_SEGMENT})/(?P<repo>{_SEGMENT})"
_BRANCH = r"(?P<branch>(?:[A-Za-z0-9._~-]|%[A-Fa-f0-9]{2})+)"
_ENDPOINTS = (
    ("GET", "/app/installations/{digits}", rf"/app/installations/{_DIGITS}"),
    ("POST", "/app/installations/{digits}/access_tokens", rf"/app/installations/{_DIGITS}/access_tokens"),
    ("GET", "/installation/repositories?per_page=100&page={digits}", rf"/installation/repositories\?per_page=100&page={_DIGITS}"),
    ("GET", "/installation/repositories?per_page=1", r"/installation/repositories\?per_page=1"),
    ("DELETE", "/installation/token", r"/installation/token"),
    ("GET", "/repos/{owner}/{repo}/branches/{branch}/protection", rf"{_REPO}/branches/{_BRANCH}/protection"),
    ("GET", "/repos/{owner}/{repo}/rules/branches/{branch}", rf"{_REPO}/rules/branches/{_BRANCH}"),
    ("GET", "/repos/{owner}/{repo}/rulesets?includes_parents=false&per_page=100", rf"{_REPO}/rulesets\?includes_parents=false&per_page=100"),
    ("GET", "/repos/{owner}/{repo}/rulesets/{id}", rf"{_REPO}/rulesets/{_DIGITS}"),
)
ALLOWED_TEMPLATES = tuple((method, template) for method, template, _ in _ENDPOINTS)
_ALLOWED = tuple((method, re.compile(pattern)) for method, _, pattern in _ENDPOINTS)
_owner = None


def set_owner(login):
    global _owner
    _owner = None
    if login is not None:
        if not isinstance(login, str) or re.fullmatch(_SEGMENT, login) is None or login == "." or ".." in login:
            raise GitHubError(0, "invalid installation owner")
        _owner = login


def endpoint_allowed(method, path):
    if not isinstance(path, str) or any(part in path for part in ("..", "//", "#", "\r", "\n")):
        return False
    for allowed_method, pattern in _ALLOWED:
        if method != allowed_method or (match := pattern.fullmatch(path)) is None:
            continue
        if not path.startswith("/repos/"):
            return True
        if match["owner"] != _owner or match["repo"] == ".":
            return False
        branch = match.groupdict().get("branch")
        if branch is None:
            return True
        decoded = urllib.parse.unquote_to_bytes(branch)
        return (
            all(byte >= 32 and byte != 127 for byte in decoded)
            and b".." not in decoded
            and all(part not in (b"", b".") for part in decoded.split(b"/"))
        )
    return False


class Client:
    def __init__(self, auth, transport=None):
        self._auth = auth
        self._transport = urllib_transport if transport is None else transport

    def _headers(self):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gh-broker-detector",
        }
        if self._auth is not None:
            kind, value = self._auth
            scheme = "Bearer" if kind == "bearer" else "token"
            headers["Authorization"] = f"{scheme} {value}"
        return headers

    def raw(self, method, path, body=None):
        if not endpoint_allowed(method, path):
            raise GitHubError(0, "endpoint refused")
        if self._auth is None and method != "GET":
            raise GitHubError(0, "authentication required")
        headers = self._headers()
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        try:
            status, response_headers, payload = self._transport(method, API_URL + path, headers, data)
        except Exception:
            raise GitHubError(0, "transport failed") from None
        if 300 <= status < 400:
            raise GitHubError(status, "redirect refused")
        if status in (403, 429):
            rate_headers = {name.lower(): str(value).strip() for name, value in response_headers.items()}
            if rate_headers.get("x-ratelimit-remaining") == "0" or "retry-after" in rate_headers:
                raise RateLimitError(status, "rate limit")
        try:
            response = json.loads(payload) if payload else None
        except (ValueError, RecursionError):
            response = None
        return status, response_headers, response

    def req(self, method, path, body=None, ok=(200,)):
        status, _, response = self.raw(method, path, body)
        if status not in ok:
            raise GitHubError(status, "unexpected response status")
        return response

"""Verify the installation and manage a short-lived, read-only token."""

import re
import time

from . import redact, rs256
from .constants import OWNER, REVOKE_DELAY_S, REVOKE_TRIES, TOKEN_PERMISSIONS
from .github import Client, GitHubError, RateLimitError, set_owner


class MintError(Exception):
    def __init__(self, slug):
        self.slug = slug
        super().__init__(slug)


def _app_client(creds, transport, clock):
    try:
        jwt = rs256.app_jwt(creds.app_id, creds._key, clock())
    except (ValueError, ArithmeticError):
        raise MintError("file-invalid") from None
    redact.register(jwt)
    return Client(("bearer", jwt), transport)


def _matches_id(value, expected):
    return type(value) in (int, str) and str(value) == expected


def startup_readback(creds, transport=None, clock=time.time):
    set_owner(None)
    app = _app_client(creds, transport, clock)
    try:
        info = app.req("GET", f"/app/installations/{creds.installation_id}")
    except GitHubError:
        raise MintError("readback") from None
    if (
        not isinstance(info, dict)
        or not _matches_id(info.get("id"), creds.installation_id)
        or not _matches_id(info.get("app_id"), creds.app_id)
        or "suspended_at" not in info
        or info["suspended_at"] is not None
    ):
        raise MintError("readback")
    account = info.get("account")
    if not isinstance(account, dict) or account.get("login") != OWNER:
        raise MintError("owner")
    set_owner(OWNER)
    selection = info.get("repository_selection")
    return {"account": OWNER, "repository_selection": selection if selection in ("all", "selected") else None}


class InstallationToken:
    """The context yields an authenticated client and verifies revocation on exit."""

    def __init__(self, creds, transport=None, clock=time.time, sleep=time.sleep):
        self._creds = creds
        self._transport = transport
        self._clock = clock
        self._sleep = sleep
        self._client = None
        self.granted = None
        self.revoke_confirmed = False
        self.revoke_attempted = False

    def __enter__(self):
        self.granted = None
        self.revoke_confirmed = False
        self.revoke_attempted = False
        app = _app_client(self._creds, self._transport, self._clock)
        wanted = dict(TOKEN_PERMISSIONS)
        try:
            minted = app.req(
                "POST", f"/app/installations/{self._creds.installation_id}/access_tokens",
                {"permissions": wanted}, ok=(201,),
            )
        except GitHubError:
            raise MintError("mint") from None
        token = minted.get("token") if isinstance(minted, dict) else None
        if not isinstance(token, str) or not token:
            raise MintError("mint")
        redact.register(token)
        if re.fullmatch(r"[!-~]+", token) is None:
            raise MintError("mint")
        self._client = Client(("token", token), self._transport)
        try:
            granted = minted.get("permissions")
            if not isinstance(granted, dict) or any(
                key not in wanted or wanted[key] != value for key, value in granted.items()
            ):
                raise MintError("scope")
            self.granted = dict(granted)
        except BaseException:
            self._close()
            raise
        return self._client

    def _close(self):
        client, self._client = self._client, None
        if client is None:
            return
        self.revoke_attempted = True
        try:
            client.raw("DELETE", "/installation/token")
        except GitHubError:
            pass
        for attempt in range(REVOKE_TRIES):
            try:
                status, _, _ = client.raw("GET", "/installation/repositories?per_page=1")
                if status == 401:
                    self.revoke_confirmed = True
                    return
            except RateLimitError:
                return
            except GitHubError:
                pass
            if attempt + 1 < REVOKE_TRIES:
                self._sleep(REVOKE_DELAY_S)

    def __exit__(self, *exc):
        self._close()

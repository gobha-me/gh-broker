import re


API_URL = "https://api.github.com"
OWNER = "gobha-me"
REPOS = (
    "apsis",
    "venice-cli",
    "plinth",
    "arcadectl",
    "html-games",
    "lowtide-vigil",
    "machaira",
    "toon2d",
    "termforge",
)
assert len(REPOS) == len(set(REPOS))
assert all(re.fullmatch(r"[A-Za-z0-9._-]{1,100}", repo) for repo in REPOS)

TOKEN_PERMISSIONS = (("administration", "read"), ("metadata", "read"))
DEADLINE_S = 240
REPO_CAP = 1000
RULESET_CAP = 50
REVOKE_TRIES = 5
REVOKE_DELAY_S = 2

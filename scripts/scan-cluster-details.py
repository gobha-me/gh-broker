"""Report disallowed details without printing matched text."""

import argparse
import ipaddress
import os
from pathlib import Path
import re
import stat


_NAMES = (
    "gh" + "-audit", "merge" + "-gate", "gh" + "-agents", "cluster" + "-ops",
    "agents" + "-desktop", "kube" + "-system", "kube" + "ctl", "kube" + "config",
    "cap" + "tain", "xca" + "liber", *("node" + str(number) for number in range(1, 4)),
)
_NAME_PATTERN = "|".join(re.escape(name) for name in _NAMES)
_IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_RULES = (
    ("domain", re.compile(r"gobha\.me", re.IGNORECASE)),
    ("ipv4-cidr-like", re.compile(
        r"(?<![0-9.])(?:[0-9]{1,3}\.){2}[0-9]{1,3}/[0-9]{1,2}\b|"
        r"\b(10|172|192|198|169|100)\.[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?/[0-9]{1,2}\b"
    )),
    ("internal-suffix", re.compile(r"[A-Za-z0-9-]\.(cluster\.local|svc|internal|lan)\b|\.svc\.")),
    ("cluster-name", re.compile(rf"(?<![A-Za-z0-9_-])(?:{_NAME_PATTERN})(?![A-Za-z0-9_-])")),
    ("registry-port", re.compile(r"[A-Za-z0-9.-]+:5000\b")),
    ("secret-pem", re.compile(r"-----[B]EGIN [A-Z ]*PRIVATE KEY-----")),
    ("secret-token", re.compile(
        r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    )),
)


def _has_ipv4(line):
    for match in _IPV4.finditer(line):
        try:
            ipaddress.IPv4Address(match[0])
        except ipaddress.AddressValueError:
            continue
        return True
    return False


def scan_text(text):
    if "\x00" in text:
        return [(text.count("\n", 0, text.index("\x00")) + 1, "binary-file")]
    hits = []
    for number, line in enumerate(text.split("\n"), 1):
        if _has_ipv4(line):
            hits.append((number, "ipv4"))
        hits.extend((number, name) for name, rule in _RULES if rule.search(line))
    return hits


def _scan(root):
    hits = []
    count = 0

    def walk_error(error):
        path = os.path.relpath(error.filename, root) if error.filename else "."
        hits.append((path, 1, "unreadable-file"))

    for directory, dirs, files in os.walk(root, onerror=walk_error):
        dirs[:] = sorted(name for name in dirs if name not in (".git", "__pycache__"))
        for name in sorted(files):
            path = Path(directory, name)
            relative = str(path.relative_to(root))
            try:
                if not stat.S_ISREG(path.lstat().st_mode):
                    continue
                count += 1
                contents = path.read_bytes().decode("utf-8", errors="surrogateescape")
            except OSError:
                hits.append((relative, 1, "unreadable-file"))
                continue
            hits.extend((relative, line, rule) for line, rule in scan_text(contents))
    return hits, count


def scan_tree(root):
    hits, _ = _scan(Path(root))
    return hits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    hits, count = _scan(args.root)
    for path, line, rule in hits:
        print(f"{path}:{line}:{rule}")
    if hits:
        return 1
    print(f"scan-clean {count} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Audit source API references and replay the detector with an offline transport."""

import ast
import re
import sys
from urllib.parse import urlsplit

from support import API, INSTALLATION_ID, OWNER, ROOT, TEMPLATES, audit_fixture

HOLE = "@@"
API_PATH = re.compile(r"^/(?:[A-Za-z_][A-Za-z0-9_.-]*|@@)(?:[/\\?]|$)")
URL_HOST = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://([^\s/'\"<>]+)")
FIELD = re.compile(r"\{([a-z]+)\}")
REGEX_SEGMENT = re.compile(r"\(\?P<[a-z]+>" + HOLE + r"\)")
VALUES = {
    "digits": INSTALLATION_ID, "id": "31", "owner": OWNER,
    "repo": "apsis", "branch": "release%2Fnext",
}
PATTERNS = {
    "digits": r"[0-9]+", "id": r"[0-9]+", "owner": re.escape(OWNER),
    "repo": r"[A-Za-z0-9._-]{1,100}", "branch": r"(?:[A-Za-z0-9._~-]|%[A-Fa-f0-9]{2})+",
}


def sample(template):
    return template.format(**VALUES)


def template_regex(template, holes=False):
    parts = FIELD.split(template)
    pieces = [re.escape(parts[0])]
    for field, suffix in zip(parts[1::2], parts[2::2]):
        valid = PATTERNS[field]
        if holes:
            valid = f"({valid}|{HOLE})"
        pieces.extend((valid, re.escape(suffix)))
    return re.compile("".join(pieces))


def concretize(candidate, template):
    match = template_regex(template, holes=True).fullmatch(candidate)
    if match is None:
        return None
    fields = FIELD.findall(template)
    return template.format(**{
        field: VALUES[field] if value == HOLE else value
        for field, value in zip(fields, match.groups())
    })


def rendered(node, bindings):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            item.value if isinstance(item, ast.Constant)
            else bindings.get(item.value.id, HOLE) if isinstance(item.value, ast.Name)
            else HOLE
            for item in node.values
        )
    return None


def normalize_path(value):
    # The client declares both printable templates and compiled route patterns.
    # Normalize the syntax around a regex slot while retaining all fixed text.
    value = REGEX_SEGMENT.sub(HOLE, value).replace(r"\?", "?")
    return FIELD.sub(HOLE, value)


def path_prefixes():
    # Only an unambiguously declared structural prefix can stand in for a full path.
    prefixes = {}
    for method, template in TEMPLATES:
        for end, ch in enumerate(template):
            if end > 0 and ch == "/":
                prefix = template[:end]
                for form in (prefix, prefix + "/"):
                    prefixes.setdefault(FIELD.sub(HOLE, form), []).append((method, template))
    return prefixes


def direct_method(node, parent):
    if isinstance(parent, (ast.Call, ast.Tuple)):
        slots = parent.args[1:2] if isinstance(parent, ast.Call) else parent.elts[1:]
        if node in slots:
            first = parent.args[0] if isinstance(parent, ast.Call) else parent.elts[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.isupper():
                return first.value
    return None


def filesystem_path(node, parent):
    return isinstance(parent, ast.Call) and (
        isinstance(parent.func, ast.Name) and parent.func.id == "Path"
        and parent.args and parent.args[0] is node
    )


def source_issues(root):
    from ghbroker.github import ALLOWED_TEMPLATES, API_URL, endpoint_allowed, set_owner

    set_owner(OWNER)
    issues = []
    files = sorted((root / "ghbroker").glob("*.py"))
    if not files:
        return ["missing package source"]
    if API_URL != API:
        issues.append("API constant differs from the specified host")
    if set(ALLOWED_TEMPLATES) != set(TEMPLATES) or len(ALLOWED_TEMPLATES) != len(TEMPLATES):
        issues.append("declared templates differ from the specification")
    for method, template in TEMPLATES:
        if not endpoint_allowed(method, sample(template)):
            issues.append(f"runtime allowlist rejects declared template {method} {template}")

    prefixes = path_prefixes()
    expected_host = urlsplit(API).netloc
    hosts = set()
    for file in files:
        source = file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(file))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        formatted = {node.value.id for node in parents
                     if isinstance(node, ast.FormattedValue) and isinstance(node.value, ast.Name)}
        prefix_bindings = {}
        for node in parents:
            if isinstance(node, ast.Assign):
                literal = rendered(node.value, {})
                if literal is None:
                    continue
                value = normalize_path(literal)
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in formatted and value in prefixes:
                        prefix_bindings[target.id] = value

        for node, parent in parents.items():
            if isinstance(parent, ast.JoinedStr):
                continue
            value = rendered(node, prefix_bindings)
            if value is None:
                continue
            location = f"{file.name}:{node.lineno}"
            for match in URL_HOST.finditer(value):
                hosts.add(match[1])
                if match[1] != expected_host:
                    issues.append(f"{location}: unexpected URL host literal")
                elif value != API:
                    issues.append(f"{location}: URL literal must be the fixed API origin")
            if not API_PATH.match(value) and not value.startswith(HOLE + "/"):
                continue
            if filesystem_path(node, parent):
                continue

            candidate = normalize_path(value)
            method = direct_method(node, parent)
            choices = []
            for verb, template in TEMPLATES:
                path = concretize(candidate, template)
                if path is not None and method in (None, verb):
                    choices.append((verb, path))
            is_prefix = candidate in prefix_bindings.values() and isinstance(parent, ast.Assign)
            is_prefix_check = isinstance(parent, ast.Call) and isinstance(parent.func, ast.Attribute) and (
                parent.func.attr == "startswith" and parent.args and parent.args[0] is node
            )
            if candidate in prefixes and (is_prefix or is_prefix_check):
                choices.extend((verb, sample(template)) for verb, template in prefixes[candidate])
            if not choices:
                issues.append(f"{location}: API path literal is outside the declared templates")
            elif not any(endpoint_allowed(verb, path) for verb, path in choices):
                issues.append(f"{location}: API path literal is outside the runtime allowlist")
    if hosts != {expected_host}:
        issues.append("package URL host literals differ from the specified host")
    return issues


def replay_issues():
    from ghbroker.github import endpoint_allowed, set_owner

    calls = audit_fixture()
    set_owner(OWNER)
    issues = []
    covered = set()
    for call in calls:
        candidates = {
            (method, template) for method, template in TEMPLATES
            if method == call.method and template_regex(template).fullmatch(call.path)
        }
        if not candidates or not endpoint_allowed(call.method, call.path):
            issues.append("fake run called an endpoint outside the specification")
        covered.update(candidates)
    if covered != set(TEMPLATES):
        issues.append("fake run did not exercise every allowed template")
    return issues, len(calls)


def main():
    try:
        issues = source_issues(ROOT)
        if not issues:
            issues, count = replay_issues()
    except (AssertionError, SyntaxError, OSError):
        issues = ["could not complete source audit or full offline replay"]
    if issues:
        for issue in issues:
            print(f"RED {issue}", file=sys.stderr)
        return 1
    print(f"endpoint audit passed ({len(TEMPLATES)} templates, {count} offline calls)")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    sys.exit(main())

"""Check the repository's workflow policy without third-party libraries."""

import argparse
import json
from pathlib import Path
import re


_WORKFLOWS = Path(".github/workflows")
_FORBIDDEN = (
    "pull_request_target", "workflow_dispatch", "workflow_run", "self-hosted",
    "continue-on-error", "actions/cache", "workflow_call",
)
_PUBLISH_WRITES = {"packages", "id-token", "attestations"}
_PUBLISH_WORD = re.compile(r"\b(?:packages|id-token|attestations)\b")
_SECRET_FIELD = re.compile(r"\bsecrets\s*\.\s*([a-z0-9_-]+)", re.IGNORECASE)
_INDIRECT_SECRET = re.compile(
    r"\bsecrets\s*\[|\btoJSON\s*\(\s*secrets\b|\$\{\{\s*secrets\s*\}\}"
    r"|\bsecrets['\"]?\s*:\s*['\"]?inherit\b", re.IGNORECASE,
)
_UNTRUSTED_EXPRESSION = re.compile(
    r"\$\{\{[^}]*\b(?:github\.event\.|github\.head_ref|inputs\.)", re.IGNORECASE,
)
_ALL_PERMISSIONS = re.compile(r"\bpermissions['\"]?\s*:\s*['\"]?(?:read|write)-all\b", re.IGNORECASE)
_LOCAL_WORKFLOW = re.compile(r"\buses['\"]?\s*:\s*['\"]?\./", re.IGNORECASE)
_SCHEDULE_KEY = re.compile(r"^[ \t]*['\"]?schedule['\"]?[ \t]*:", re.MULTILINE)
_PIN = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+@[0-9a-f]{40}")

_QUOTED_SCALAR = r"\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'"
_QUOTED = re.compile(_QUOTED_SCALAR)
_KEY = rf"(?P<key>[A-Za-z0-9_.-]+|{_QUOTED_SCALAR})"
_BLOCK_KEY = re.compile(_KEY + r"[ \t]*:(?=[ \t]|$)[ \t]*(?P<value>.*)")
_FLOW_KEY = re.compile(
    rf"(?:(?P<plain>[A-Za-z0-9_.-]+)[ \t]*:(?=[ \t\[\]{{}}]|$)|"
    rf"(?P<quoted>{_QUOTED_SCALAR})[ \t]*:)[ \t]*(?P<value>.*)"
)
_ITEM = re.compile(r"-(?: +(?P<value>.*)|$)")
_BLOCK_SCALAR = re.compile(r"[|>](?:[1-9][+-]?|[+-][1-9]?)?")


class _IncompleteFlow(ValueError):
    pass


def _without_inline_comments(text):
    """Remove scalar comments from the parser input, preserving quoted hashes."""
    parts = []
    start = index = 0
    while index < len(text):
        char = text[index]
        previous = text[index - 1] if index else " "
        if char in "'\"" and previous in " \t\n,:{[":
            quoted = _QUOTED.match(text, index)
            if quoted is None:
                break
            index = quoted.end()
            continue
        if char == "#" and previous.isspace():
            parts.append(text[start:index])
            newline = text.find("\n", index)
            if newline == -1:
                return "".join(parts)
            start = index = newline
        index += 1
    parts.append(text[start:])
    return "".join(parts)


def _scalar(value):
    if _QUOTED.fullmatch(value):
        return json.loads(value) if value[0] == '"' else value[1:-1].replace("''", "'")
    return value


def _flow_parts(text):
    """Split one flow collection on commas outside nested collections and quotes."""
    closers = ["]" if text[0] == "[" else "}"]
    parts = []
    start = index = 1
    while index < len(text):
        char = text[index]
        if char in "'\"" and text[index - 1] in " \t,:{[":
            quoted = _QUOTED.match(text, index)
            if quoted is None:
                raise _IncompleteFlow
            index = quoted.end()
            continue
        if char in "[{":
            closers.append("]" if char == "[" else "}")
        elif char in "]}":
            if char != closers.pop():
                raise ValueError("unbalanced flow collection")
            if not closers:
                if text[index + 1:].strip():
                    raise ValueError("trailing flow content")
                tail = text[start:index].strip()
                if tail:
                    parts.append(tail)
                return parts
        elif char == "," and len(closers) == 1:
            part = text[start:index].strip()
            if not part:
                raise ValueError("empty flow entry")
            parts.append(part)
            start = index + 1
        index += 1
    raise _IncompleteFlow


def _put(mapping, key, value):
    if key in mapping:
        raise ValueError("duplicate key")
    mapping[key] = value


def _flow_entry(match):
    return _scalar(match["plain"] or match["quoted"]), _inline(match["value"])


def _inline(value):
    if not value:
        return None
    if value[0] == "[":
        items = []
        for part in _flow_parts(value):
            match = _FLOW_KEY.fullmatch(part)
            if match is None:
                items.append(_inline(part))
            else:
                key, child = _flow_entry(match)
                items.append({key: child})
        return items
    if value[0] == "{":
        result = {}
        for part in _flow_parts(value):
            match = _FLOW_KEY.fullmatch(part)
            if match is None:
                raise ValueError("unsupported flow key")
            _put(result, *_flow_entry(match))
        return result
    if value[0] in "&*!" or value == "?" or value.startswith("? "):
        raise ValueError("unsupported YAML syntax")
    return _scalar(value)


class _BlockParser:
    """Read workflow mappings and sequences, leaving script bodies opaque."""

    def __init__(self, lines):
        self.lines = []
        for line in lines:
            content = line.lstrip(" ")
            if content.startswith("\t"):
                raise ValueError("tab indentation")
            if content.strip():
                self.lines.append((len(line) - len(content), content.rstrip()))
        self.index = 0

    def parse(self):
        if self.lines and self.lines[-1] == (0, "..."):
            self.lines.pop()
        if self.lines and self.lines[0] == (0, "---"):
            self.index += 1
        if self._more_at(0) and self.lines[self.index][1].startswith("{"):
            value = self.lines[self.index][1]
            self.index += 1
            result = self._value(value, 0)
        else:
            result = self._node(0)
        if self.index != len(self.lines) or not isinstance(result, dict):
            raise ValueError("expected one workflow mapping")
        return result

    def _node(self, indent):
        if self._more_at(indent) and _ITEM.fullmatch(self.lines[self.index][1]):
            return self._sequence(indent)
        return self._mapping(indent)

    def _more_at(self, indent):
        return self.index < len(self.lines) and self.lines[self.index][0] == indent

    def _mapping(self, indent, first=None):
        result = {}
        match = first
        while match is not None or self._more_at(indent):
            if match is None:
                content = self.lines[self.index][1]
                if _ITEM.fullmatch(content):
                    break
                match = _BLOCK_KEY.fullmatch(content)
                if match is None:
                    raise ValueError("unsupported mapping key")
                self.index += 1
            _put(result, _scalar(match["key"]), self._value(match["value"], indent, indentless=True))
            match = None
        return result

    def _sequence(self, indent):
        result = []
        while self._more_at(indent):
            match = _ITEM.fullmatch(self.lines[self.index][1])
            if match is None:
                break
            self.index += 1
            value = match["value"] or ""
            key = _BLOCK_KEY.fullmatch(value)
            if key is None:
                result.append(self._value(value, indent))
            else:
                result.append(self._mapping(indent + match.start("value"), key))
        return result

    def _value(self, value, indent, *, indentless=False):
        parsed = _without_inline_comments(value).strip()
        if not parsed:
            if self.index < len(self.lines):
                child_indent, child = self.lines[self.index]
                if child_indent > indent:
                    return self._node(child_indent)
                if indentless and child_indent == indent and _ITEM.fullmatch(child):
                    return self._sequence(indent)
            return None
        if _BLOCK_SCALAR.fullmatch(parsed):
            while self.index < len(self.lines) and self.lines[self.index][0] > indent:
                self.index += 1
            return None
        while True:
            try:
                return _inline(parsed)
            except _IncompleteFlow:
                if self.index == len(self.lines) or self.lines[self.index][0] < indent:
                    raise
                value += "\n" + self.lines[self.index][1]
                self.index += 1
                parsed = _without_inline_comments(value).replace("\n", " ").strip()


def _nodes(node, path=()):
    yield path, node
    if isinstance(node, dict):
        for key, child in node.items():
            yield from _nodes(child, (*path, key))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            yield from _nodes(child, (*path, index))


def _has_trigger(triggers, event):
    return triggers == event or (isinstance(triggers, (dict, list)) and event in triggers)


def _publish_triggers(triggers, reasons):
    if _has_trigger(triggers, "pull_request"):
        reasons.add("publish-pull-request")
    if not isinstance(triggers, dict):
        reasons.update(("publish-push-branches", "publish-schedule"))
        return
    push = triggers.get("push")
    if (not isinstance(push, dict) or push.get("branches") != ["main"]
            or push.keys() & {"branches-ignore", "tags", "tags-ignore"}):
        reasons.add("publish-push-branches")
    schedule = triggers.get("schedule")
    if not isinstance(schedule, list) or not schedule or any(
        not isinstance(item, dict) or not isinstance(item.get("cron"), str) or not item["cron"]
        for item in schedule
    ):
        reasons.add("publish-schedule")


def _uses(mapping, reasons):
    uses = mapping["uses"]
    if not isinstance(uses, str) or _PIN.fullmatch(uses) is None:
        reasons.add("uses-unpinned")
    if not isinstance(uses, str):
        return
    if uses.startswith("./"):
        reasons.add("uses-local-workflow")
    if uses.lower().startswith("docker://"):
        reasons.add("uses-docker")
    action, _, _ = uses.partition("@")
    if action.lower() == "actions/checkout":
        options = mapping.get("with")
        if not isinstance(options, dict) or options.get("persist-credentials") != "false":
            reasons.add("checkout-persist-credentials")


def _structure_checks(name, workflow, reasons):
    if workflow.get("permissions") != {"contents": "read"}:
        reasons.add("top-level-permissions")
    publish = name == "publish.yml"
    triggers = workflow.get("on")
    if publish:
        _publish_triggers(triggers, reasons)
    elif _has_trigger(triggers, "schedule"):
        reasons.add("schedule-outside-publish")
    required_name = {"ci.yml": "ci", "build.yml": "build"}.get(name)
    jobs = workflow.get("jobs")
    if required_name is not None and (
        not isinstance(jobs, dict) or not any(
            isinstance(job, dict) and job.get("name") == required_name for job in jobs.values()
        )
    ):
        reasons.add("required-job-name")

    runners = 0
    job_writes = set()
    for path, mapping in _nodes(workflow):
        if isinstance(mapping, str):
            _text_checks(name, mapping, reasons)
        if not isinstance(mapping, dict):
            continue
        for key in mapping:
            _text_checks(name, key, reasons)
        if "runs-on" in mapping:
            if len(path) == 2 and path[0] == "jobs" and isinstance(path[1], str):
                runners += 1
            if mapping["runs-on"] != "ubuntu-24.04":
                reasons.add("runs-on-value")
        if "uses" in mapping:
            _uses(mapping, reasons)
        if "schedule" in mapping and not publish:
            reasons.add("schedule-outside-publish")
        if mapping.get("secrets") == "inherit":
            reasons.add("indirect-secrets")
        if "permissions" in mapping:
            permissions = mapping["permissions"]
            if permissions in ("write-all", "read-all"):
                reasons.add("permissions-all")
            elif not isinstance(permissions, dict) or any(
                value not in ("read", "write", "none") for value in permissions.values()
            ):
                reasons.add("permissions-shape")
        in_permissions = bool(path) and path[-1] == "permissions"
        writes = {scope for scope, value in mapping.items()
                  if value == "write" and (in_permissions or re.fullmatch(r"[a-z-]+", scope))}
        if writes:
            if publish and in_permissions and len(path) == 3 and path[0] == "jobs" and isinstance(path[1], str):
                job_writes.update(writes)
            else:
                reasons.add("write-outside-publish-job-permissions")
    if runners == 0:
        reasons.add("missing-runs-on")
    if publish and job_writes != _PUBLISH_WRITES:
        reasons.add("publish-write-scopes")


def _secret_checks(text, reasons):
    if any(match[1] != "GITHUB_TOKEN" for match in _SECRET_FIELD.finditer(text)):
        reasons.add("secret-reference")
    if _INDIRECT_SECRET.search(text):
        reasons.add("indirect-secrets")


def _text_checks(name, text, reasons):
    lower = text.lower()
    reasons.update(rule for rule in _FORBIDDEN if rule in lower)
    _secret_checks(text, reasons)
    if _ALL_PERMISSIONS.search(text):
        reasons.add("permissions-all")
    if _LOCAL_WORKFLOW.search(text):
        reasons.add("uses-local-workflow")
    if name != "publish.yml" and _SCHEDULE_KEY.search(text):
        reasons.add("schedule-outside-publish")
    if name in ("ci.yml", "build.yml") and _PUBLISH_WORD.search(lower):
        reasons.add("publish-scope-mention")


def check_workflow(name, source):
    reasons = set()
    # GitHub expands expressions even on lines that look like comments in run blocks.
    _secret_checks(source, reasons)
    if _UNTRUSTED_EXPRESSION.search(source):
        reasons.add("untrusted-expression")
    lines = [line for line in source.splitlines() if not line.lstrip().startswith("#")]
    _text_checks(name, "\n".join(lines), reasons)
    try:
        workflow = _BlockParser(lines).parse()
        _structure_checks(name, workflow, reasons)
    except (ValueError, RecursionError):
        reasons.add("workflow-structure")
    return sorted(reasons)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path(__file__).resolve().parents[1])
    root = parser.parse_args(argv).root
    directory = root / _WORKFLOWS
    files = sorted((*directory.glob("*.yml"), *directory.glob("*.yaml")))
    if not files:
        print(f"RED {_WORKFLOWS}: no-workflow-files")
        return 1
    failed = False
    for path in files:
        try:
            reasons = check_workflow(path.name, path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError):
            reasons = ["workflow-unreadable"]
        for reason in reasons:
            print(f"RED {path.relative_to(root)}: {reason}")
            failed = True
    if failed:
        return 1
    print(f"workflows-ok {len(files)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

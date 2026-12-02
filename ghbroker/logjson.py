"""Write compact, redacted JSON events to an explicit stream."""

import json

from .redact import scrub_or_drop


def _scrub_values(value):
    if isinstance(value, str):
        return scrub_or_drop(value)
    if isinstance(value, list):
        return [_scrub_values(item) for item in value]
    if isinstance(value, dict):
        return {key: _scrub_values(item) for key, item in value.items()}
    return value


def line(stream, event, **fields):
    record = _scrub_values({"event": event, **fields})
    raw = json.dumps(record, sort_keys=True, separators=(",", ":"))
    scrubbed = scrub_or_drop(raw)
    if scrubbed != raw:
        try:
            json.loads(scrubbed)
        except ValueError:
            scrubbed = '{"event":"log_scrub_fail"}'
    stream.write(scrubbed + "\n")
    stream.flush()

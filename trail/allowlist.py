"""Allowlist support: known-good patterns that suppress findings.

An allowlist is a JSON file:
    {"entries": [{"user": "carol.nguyen", "eventName": "StartInstances"},
                 {"user": "svc-deploy", "eventName": "AssumeRole"},
                 {"user": "*", "eventName": "ListBuckets"}]}

An entry matches an event when every field it names matches ("*" is a
wildcard; absent fields match anything). Allowlisted events are still
counted in the totals — they just produce no findings. Use it for
documented on-call or automation patterns, not to hide real incidents.
"""
import json


def load_allowlist(path):
    """Read an allowlist JSON file and return its list of entries."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError("allowlist 'entries' must be a list")
    return entries


def _matches(value, pattern):
    return pattern is None or pattern == "*" or value == pattern


def is_allowlisted(event, entries):
    """True when any allowlist entry matches the event."""
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if not _matches(event["user"], entry.get("user")):
            continue
        if not _matches(event["event_name"], entry.get("eventName")):
            continue
        if not _matches(event["region"], entry.get("region")):
            continue
        if not _matches(event["source_ip"], entry.get("sourceIp")):
            continue
        return True
    return False

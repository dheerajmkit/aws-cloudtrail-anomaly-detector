"""Load CloudTrail-style JSON-lines events into stable event dicts.

Expected fields per line:
    eventTime, eventName, eventSource, awsRegion, sourceIPAddress,
    userIdentity.userName

Optional fields: errorCode, userAgent.

- ``eventTime``: ISO-8601 UTC, e.g. "2026-12-09T14:32:10Z"
- events are returned sorted by eventTime (the file is a log, not a
  database, so order is not guaranteed)
"""
import json
from datetime import datetime

REQUIRED_FIELDS = ("eventTime", "eventName", "eventSource", "awsRegion",
                   "sourceIPAddress")
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _parse_time(raw, lineno):
    try:
        return datetime.strptime(raw, TIME_FORMAT)
    except (TypeError, ValueError):
        raise ValueError(f"line {lineno}: bad eventTime: {raw!r}")


def load_events(path):
    """Read a JSON-lines file and return a list of event dicts."""
    events = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {lineno}: not valid JSON: {exc}")
            if not isinstance(raw, dict):
                raise ValueError(f"line {lineno}: event is not a JSON object")
            missing = [f for f in REQUIRED_FIELDS if not raw.get(f)]
            if missing:
                raise ValueError(
                    f"line {lineno}: missing required fields: "
                    + ", ".join(missing))
            identity = raw.get("userIdentity") or {}
            username = (identity.get("userName") or "").strip()
            if not username:
                raise ValueError(f"line {lineno}: userIdentity.userName "
                                 "is required")
            events.append({
                "event_time": _parse_time(raw["eventTime"], lineno),
                "event_name": raw["eventName"],
                "event_source": raw["eventSource"],
                "service": raw["eventSource"].split(".")[0],
                "user": username,
                "region": raw["awsRegion"],
                "source_ip": raw["sourceIPAddress"],
                "error_code": raw.get("errorCode") or "",
                "user_agent": raw.get("userAgent") or "",
                "lineno": lineno,
            })
    events.sort(key=lambda event: event["event_time"])
    return events

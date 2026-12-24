"""Anomaly rules evaluated against the baseline.

Rules (day 1):
    off-hours          — call outside 06:00-22:00 UTC at an hour the user
                         was never seen active in the baseline
    new-region         — first-seen AWS region for the user
    new-source-ip      — first-seen source IP for the user
    failed-auth-burst  — 3+ failed ConsoleLogin calls in 60 minutes
    failed-login       — a single failed ConsoleLogin (not part of a burst)
    sensitive-call     — IAM policy/credential changes, logging tampering
    assumerole-new-ip  — AssumeRole from a first-seen source IP

One finding is emitted per anomalous event (with every rule that fired
on it), except a failed-auth burst, which is one finding covering the
whole window; the individual failures inside it are not reported
separately.
"""
from datetime import timedelta

from .allowlist import is_allowlisted
from .baseline import is_off_hours, is_new_region, is_new_source_ip

SENSITIVE_EVENTS = {
    # IAM policy changes
    "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
    "DetachUserPolicy", "DetachRolePolicy", "DetachGroupPolicy",
    "CreatePolicy", "DeletePolicy", "CreatePolicyVersion",
    "SetDefaultPolicyVersion", "UpdateAssumeRolePolicy",
    # IAM identity / credential changes
    "CreateUser", "DeleteUser", "CreateAccessKey", "DeleteAccessKey",
    "CreateLoginProfile", "DeleteLoginProfile", "UpdateLoginProfile",
    "DeactivateMFADevice",
    # Logging tampering
    "StopLogging", "DeleteTrail", "UpdateTrail",
}

FAILED_AUTH_EVENT = "ConsoleLogin"
BURST_THRESHOLD = 3
BURST_WINDOW = timedelta(minutes=60)

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}

RULE_SEVERITY = {
    "off-hours": "medium",
    "new-region": "medium",
    "new-source-ip": "low",
    "failed-auth-burst": "high",
    "failed-login": "medium",
    "sensitive-call": "high",
    "assumerole-new-ip": "high",
}


def _finding(event, rules):
    severity = max((RULE_SEVERITY[name] for name, _ in rules),
                   key=lambda level: SEVERITY_RANK[level])
    return {
        "severity": severity,
        "user": event["user"],
        "event_time": event["event_time"].isoformat() + "Z",
        "event_name": event["event_name"],
        "service": event["service"],
        "region": event["region"],
        "source_ip": event["source_ip"],
        "rules": [name for name, _ in rules],
        "detail": "; ".join(detail for _, detail in rules),
    }


def _is_failed_auth(event):
    return (event["event_name"] == FAILED_AUTH_EVENT
            and bool(event["error_code"]))


def _burst_windows(failures):
    """Group a user's failed-auth events into burst windows.

    Returns (bursts, consumed): bursts is a list of event lists, each
    with >= BURST_THRESHOLD failures inside BURST_WINDOW; consumed is
    the set of id()s of events inside a burst.
    """
    ordered = sorted(failures, key=lambda event: event["event_time"])
    bursts = []
    consumed = set()
    index = 0
    while index < len(ordered):
        window = [ordered[index]]
        for candidate in ordered[index + 1:]:
            if candidate["event_time"] - window[0]["event_time"] <= BURST_WINDOW:
                window.append(candidate)
            else:
                break
        if len(window) >= BURST_THRESHOLD:
            bursts.append(window)
            consumed.update(id(event) for event in window)
            index += len(window)
        else:
            index += 1
    return bursts, consumed


def detect(events, baseline, allowlist=None):
    """Evaluate events against the baseline; return a list of findings.

    ``allowlist`` is an optional list of entries (see allowlist.py);
    allowlisted events produce no findings but are still counted in
    the totals by the caller.
    """
    if allowlist:
        events = [e for e in events if not is_allowlisted(e, allowlist)]
    findings = []
    by_user = {}
    for event in events:
        by_user.setdefault(event["user"], []).append(event)
    consumed = set()
    for user, user_events in by_user.items():
        failures = [e for e in user_events if _is_failed_auth(e)]
        bursts, burst_consumed = _burst_windows(failures)
        consumed.update(burst_consumed)
        for window in bursts:
            first, last = window[0], window[-1]
            minutes = int((last["event_time"]
                           - first["event_time"]).total_seconds() // 60)
            findings.append({
                "severity": "high",
                "user": user,
                "event_time": first["event_time"].isoformat() + "Z",
                "event_name": FAILED_AUTH_EVENT,
                "service": "signin",
                "region": first["region"],
                "source_ip": first["source_ip"],
                "rules": ["failed-auth-burst"],
                "detail": (f"{len(window)} failed ConsoleLogin calls in "
                           f"{minutes} minutes "
                           f"({first['event_time'].strftime('%H:%M')}-"
                           f"{last['event_time'].strftime('%H:%M')} UTC)"),
            })
    for event in events:
        if id(event) in consumed:
            continue
        rules = []
        if _is_failed_auth(event):
            rules.append(("failed-login",
                          "failed ConsoleLogin "
                          f"({event['error_code']})"))
        if event["event_name"] in SENSITIVE_EVENTS:
            rules.append(("sensitive-call",
                          f"sensitive call: {event['event_name']}"))
        if (event["event_name"] == "AssumeRole"
                and is_new_source_ip(event, baseline)):
            rules.append(("assumerole-new-ip",
                          "AssumeRole from a first-seen source IP "
                          f"{event['source_ip']}"))
        elif is_new_source_ip(event, baseline):
            rules.append(("new-source-ip",
                          f"first-seen source IP {event['source_ip']}"))
        if is_new_region(event, baseline):
            rules.append(("new-region",
                          f"first-seen region {event['region']}"))
        if is_off_hours(event, baseline):
            rules.append(("off-hours",
                          "call at "
                          f"{event['event_time'].strftime('%H:%M')} UTC, "
                          "outside normal hours"))
        if rules:
            findings.append(_finding(event, rules))
    findings.sort(key=lambda finding: (finding["event_time"],
                                       finding["user"]))
    return findings

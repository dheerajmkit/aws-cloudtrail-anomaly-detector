"""Baseline normal activity from the first part of the event log.

The log is split in time order: the first 70% of events form the
training window and the rest are evaluated against it. The baseline
records, per user, the regions, source IPs, hours of day, and API calls
seen in training, plus per-service call counts.

This is a deliberately simple model for a learning project: a real
detector would baseline over weeks of history, not a single file.
"""
from collections import Counter

TRAIN_FRACTION = 0.7
BUSINESS_HOURS = range(6, 22)  # 06:00-21:59 UTC


def split_baseline(events, train_fraction=TRAIN_FRACTION):
    """Split chronologically sorted events into (training, evaluation)."""
    if len(events) < 2:
        return list(events), []
    cut = int(len(events) * train_fraction)
    cut = max(1, min(cut, len(events) - 1))
    return events[:cut], events[cut:]


def build_baseline(training):
    """Return per-user and per-service normal-activity baselines."""
    baseline = {"users": {}, "services": Counter(), "total": len(training)}
    for event in training:
        user = baseline["users"].setdefault(event["user"], {
            "regions": set(),
            "source_ips": set(),
            "hours": set(),
            "event_counts": Counter(),
        })
        user["regions"].add(event["region"])
        user["source_ips"].add(event["source_ip"])
        user["hours"].add(event["event_time"].hour)
        user["event_counts"][event["event_name"]] += 1
        baseline["services"][event["service"]] += 1
    return baseline


def is_off_hours(event, baseline):
    """True when the event hour is outside business hours and the user
    has never been seen active at that hour in the baseline."""
    hour = event["event_time"].hour
    if hour in BUSINESS_HOURS:
        return False
    user = baseline["users"].get(event["user"])
    if user and hour in user["hours"]:
        return False
    return True


def is_new_region(event, baseline):
    """True when the user has a baseline and this region is not in it."""
    user = baseline["users"].get(event["user"])
    return bool(user) and event["region"] not in user["regions"]


def is_new_source_ip(event, baseline):
    """True when the user has a baseline and this IP is not in it."""
    user = baseline["users"].get(event["user"])
    return bool(user) and event["source_ip"] not in user["source_ips"]

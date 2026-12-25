"""Unit tests for the CloudTrail anomaly detector.

Run with:  python3 -m pytest tests/ -v   (from the repo root)
"""
import json
import os
import subprocess
import sys
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from trail.loader import load_events
from trail.baseline import (split_baseline, build_baseline, is_off_hours,
                            is_new_region, is_new_source_ip)
from trail.rules import detect
from trail.scoring import (score_finding, score_findings, score_users,
                          severity_counts)
from trail.allowlist import load_allowlist, is_allowlisted
from trail.report import summarize, to_text, to_json

SAMPLE = os.path.join(os.path.dirname(__file__), "..",
                      "samples", "events-sample.jsonl")
ALLOWLIST = os.path.join(os.path.dirname(__file__), "..",
                         "samples", "allowlist-sample.json")


def _event(**overrides):
    base = {"event_time": datetime(2026, 12, 9, 10, 0, 0),
            "event_name": "DescribeInstances",
            "event_source": "ec2.amazonaws.com",
            "service": "ec2",
            "user": "alice.chen",
            "region": "us-east-1",
            "source_ip": "203.0.113.10",
            "error_code": "",
            "user_agent": "aws-cli/2.15.0",
            "lineno": 1}
    base.update(overrides)
    return base


def _baseline():
    training = [_event(),
                _event(event_time=datetime(2026, 12, 9, 11, 0, 0)),
                _event(event_time=datetime(2026, 12, 9, 12, 0, 0),
                       event_name="GetObject",
                       event_source="s3.amazonaws.com", service="s3")]
    return build_baseline(training)


def test_loader_reads_sample_file():
    events = load_events(SAMPLE)
    assert len(events) == 54
    assert events[0]["user"] == "alice.chen"
    assert events[0]["event_name"] == "DescribeInstances"
    assert events[-1]["user"] == "alice.chen"
    assert events[-1]["event_time"] == datetime(2026, 12, 10, 9, 5, 33)


def test_loader_sorts_by_event_time(tmp_path):
    path = tmp_path / "unsorted.jsonl"
    late = {"eventTime": "2026-12-09T12:00:00Z", "eventName": "GetObject",
            "eventSource": "s3.amazonaws.com",
            "userIdentity": {"userName": "alice.chen"},
            "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.10"}
    early = dict(late, eventTime="2026-12-09T08:00:00Z",
                 eventName="DescribeInstances")
    path.write_text(json.dumps(late) + "\n" + json.dumps(early) + "\n")
    events = load_events(str(path))
    assert [e["event_name"] for e in events] == ["DescribeInstances",
                                                 "GetObject"]


def test_loader_rejects_bad_json(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text("{not json}\n")
    try:
        load_events(str(path))
    except ValueError as exc:
        assert "not valid JSON" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_loader_rejects_missing_field(tmp_path):
    path = tmp_path / "missing.jsonl"
    path.write_text(json.dumps({"eventTime": "2026-12-09T10:00:00Z",
                                "eventName": "GetObject"}) + "\n")
    try:
        load_events(str(path))
    except ValueError as exc:
        assert "missing required fields" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_baseline_split_is_seventy_percent():
    events = load_events(SAMPLE)
    training, evaluation = split_baseline(events)
    assert len(training) == 37
    assert len(evaluation) == 17
    assert training[-1]["event_time"] < evaluation[0]["event_time"]


def test_baseline_records_user_normals():
    events = load_events(SAMPLE)
    training, _ = split_baseline(events)
    baseline = build_baseline(training)
    alice = baseline["users"]["alice.chen"]
    assert alice["regions"] == {"us-east-1"}
    assert alice["source_ips"] == {"203.0.113.10"}
    assert 9 in alice["hours"] and 23 not in alice["hours"]
    assert alice["event_counts"]["GetObject"] == 3
    assert "erin.patel" not in baseline["users"]


def test_off_hours_detection():
    baseline = _baseline()
    assert is_off_hours(_event(event_time=datetime(2026, 12, 9, 23, 15, 0)),
                         baseline)
    assert not is_off_hours(_event(event_time=datetime(2026, 12, 9, 10, 0, 0)),
                            baseline)
    # 03:00 is outside business hours even for a user with no baseline.
    assert is_off_hours(_event(user="nobody",
                               event_time=datetime(2026, 12, 9, 3, 0, 0)),
                         baseline)


def test_new_region_detection():
    baseline = _baseline()
    assert is_new_region(_event(region="eu-west-1"), baseline)
    assert not is_new_region(_event(region="us-east-1"), baseline)
    assert not is_new_region(_event(user="nobody", region="eu-west-1"),
                             baseline)


def test_new_source_ip_detection():
    baseline = _baseline()
    assert is_new_source_ip(_event(source_ip="198.51.100.77"), baseline)
    assert not is_new_source_ip(_event(source_ip="203.0.113.10"), baseline)


def test_sensitive_call_is_high():
    baseline = _baseline()
    findings = detect([_event(event_name="PutUserPolicy",
                              event_source="iam.amazonaws.com",
                              service="iam")], baseline)
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["rules"] == ["sensitive-call"]


def test_clean_event_produces_no_finding():
    baseline = _baseline()
    assert detect([_event()], baseline) == []


def test_assumerole_from_new_ip_is_high():
    baseline = _baseline()
    findings = detect([_event(event_name="AssumeRole",
                              event_source="sts.amazonaws.com",
                              service="sts",
                              source_ip="198.51.100.77")], baseline)
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["rules"] == ["assumerole-new-ip"]


def test_assumerole_from_known_ip_is_clean():
    baseline = _baseline()
    findings = detect([_event(event_name="AssumeRole",
                              event_source="sts.amazonaws.com",
                              service="sts")], baseline)
    assert findings == []


def test_failed_auth_burst_is_one_finding():
    baseline = _baseline()
    failures = [_event(event_name="ConsoleLogin",
                       event_source="signin.amazonaws.com",
                       service="signin",
                       event_time=datetime(2026, 12, 9, 19, 30 + 3 * i, 0),
                       error_code="AccessDenied")
                for i in range(4)]
    findings = detect(failures, baseline)
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["rules"] == ["failed-auth-burst"]
    assert "4 failed ConsoleLogin" in findings[0]["detail"]


def test_two_failures_are_not_a_burst():
    baseline = _baseline()
    failures = [_event(event_name="ConsoleLogin",
                       event_source="signin.amazonaws.com",
                       service="signin",
                       event_time=datetime(2026, 12, 9, 19, 30 + 5 * i, 0),
                       error_code="AccessDenied")
                for i in range(2)]
    findings = detect(failures, baseline)
    assert len(findings) == 2
    assert all(f["rules"] == ["failed-login"] for f in findings)
    assert all(f["severity"] == "medium" for f in findings)


def test_sample_end_to_end_findings():
    events = load_events(SAMPLE)
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline)
    assert len(findings) == 8
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding["severity"]] += 1
    assert counts == {"high": 5, "medium": 2, "low": 1}
    users = sorted({f["user"] for f in findings})
    assert users == ["alice.chen", "bob.martin", "carol.nguyen",
                     "dave.kim", "erin.patel"]


def test_allowlist_suppresses_known_good():
    entries = load_allowlist(ALLOWLIST)
    event = _event(user="carol.nguyen", event_name="StartInstances",
                   event_time=datetime(2026, 12, 9, 23, 15, 0))
    assert is_allowlisted(event, entries)
    assert not is_allowlisted(_event(), entries)
    events = load_events(SAMPLE)
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline, entries)
    assert len(findings) == 7
    assert all(f["user"] != "carol.nguyen" for f in findings)


def test_scoring_points_and_bands():
    events = load_events(SAMPLE)
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline)
    by_name = {(f["user"], f["event_name"]): f for f in findings}
    score, severity, reasons = score_finding(
        by_name[("alice.chen", "PutUserPolicy")], baseline)
    assert (score, severity) == (75, "critical")
    assert reasons == ["sensitive-call", "new-source-ip", "rare-event"]
    score, severity, _ = score_finding(
        by_name[("bob.martin", "DescribeInstances")], baseline)
    assert (score, severity) == (25, "medium")
    score, severity, _ = score_finding(
        by_name[("alice.chen", "ListBuckets")], baseline)
    assert (score, severity) == (10, "low")


def test_user_risk_scores_sorted():
    events = load_events(SAMPLE)
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline)
    users = summarize(events, training, evaluation, findings)["users"]
    scored = score_users(findings, baseline, users)
    assert [s["user"] for s in scored[:2]] == ["alice.chen", "dave.kim"]
    assert scored[0]["score"] == 90
    assert scored[0]["severity"] == "critical"
    assert scored[-1] == {"user": "svc-deploy", "score": 0,
                          "severity": "ok", "findings": 0, "top_rules": []}
    counts = severity_counts(scored)
    assert sum(counts.values()) == 6
    assert counts == {"critical": 2, "high": 1, "medium": 2, "low": 0,
                      "ok": 1}


def test_text_report_sections():
    events = load_events(SAMPLE)
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline)
    text = to_text(summarize(events, training, evaluation, findings),
                   findings)
    assert "# CloudTrail anomaly report" in text
    assert "## Findings per user" in text
    assert "## Findings per service" in text
    assert "## High findings" in text


def test_json_report_parses():
    events = load_events(SAMPLE)
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline)
    stats = summarize(events, training, evaluation, findings)
    payload = to_json(stats, score_findings(findings, baseline),
                      score_users(findings, baseline, stats["users"]))
    data = json.loads(payload)
    assert data["summary"]["total"] == 54
    assert len(data["findings"]) == 8
    assert len(data["risk_scores"]) == 6


def test_cli_exit_code_high():
    result = subprocess.run(
        [sys.executable, "-B", "run.py", "samples/events-sample.jsonl"],
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        capture_output=True, text=True)
    assert result.returncode == 1
    assert "Findings         : 8 (high: 5, medium: 2, low: 1)" in result.stdout


def test_cli_exit_code_clean(tmp_path):
    clean = tmp_path / "clean.jsonl"
    rows = []
    for hour in (8, 9, 10, 11):
        rows.append({"eventTime": f"2026-12-09T{hour:02d}:00:00Z",
                     "eventName": "DescribeInstances",
                     "eventSource": "ec2.amazonaws.com",
                     "userIdentity": {"userName": "alice.chen"},
                     "awsRegion": "us-east-1",
                     "sourceIPAddress": "203.0.113.10"})
    clean.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    result = subprocess.run(
        [sys.executable, "-B", "run.py", str(clean)],
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        capture_output=True, text=True)
    assert result.returncode == 0
    assert "Findings         : 0" in result.stdout


def test_cli_usage_error():
    result = subprocess.run(
        [sys.executable, "-B", "run.py"],
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        capture_output=True, text=True)
    assert result.returncode == 2

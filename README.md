# aws-cloudtrail-anomaly-detector

Reads CloudTrail-style JSON-lines events, baselines normal activity per
user and service, and flags anomalies: off-hours API calls, first-seen
regions, failed-auth bursts, and sensitive calls (IAM policy changes,
console-login failures, AssumeRole from a new source IP).

This is a **personal portfolio project** exploring cloud detection
engineering and log analysis. It is a learning exercise, not a
production tool, and it has never been deployed at any employer.

## Quickstart

No dependencies to install — the standard library is all you need:

```bash
python3 run.py samples/events-sample.jsonl
```

Input is one JSON object per line, CloudTrail-style:

```json
{"eventTime": "2026-12-09T14:32:10Z", "eventName": "DescribeInstances",
 "eventSource": "ec2.amazonaws.com",
 "userIdentity": {"type": "IAMUser", "userName": "alice.chen"},
 "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.10"}
```

Required fields: `eventTime`, `eventName`, `eventSource`, `awsRegion`,
`sourceIPAddress`, `userIdentity.userName`. Optional: `errorCode`,
`userAgent`. `eventTime` is ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).

The exit code is `1` when high-severity anomalies are found and `0`
otherwise, so the report can gate a review workflow.

## How it works (day 1)

The log is split in time order: the first 70% of events form the
training window and the rest are evaluated against it. The baseline
records, per user, the regions, source IPs, hours of day, and API calls
seen in training, plus per-service call counts.

Rules:

- **off-hours** — call outside 06:00–22:00 UTC at an hour the user was
  never seen active in the baseline (medium)
- **new-region** — first-seen AWS region for the user (medium)
- **new-source-ip** — first-seen source IP for the user (low)
- **failed-auth-burst** — 3+ failed ConsoleLogin calls in 60 minutes,
  reported once per window (high)
- **failed-login** — a single failed ConsoleLogin not part of a burst
  (medium)
- **sensitive-call** — IAM policy/credential changes (`PutUserPolicy`,
  `AttachRolePolicy`, `CreateAccessKey`, `DeleteUser`, ...) and logging
  tampering (`StopLogging`, `DeleteTrail`) (high)
- **assumerole-new-ip** — AssumeRole from a first-seen source IP (high)

A real detector would baseline over weeks of history and enrich events
with threat intel; this one baselines a single file on purpose, so the
behavior is fully reproducible from the sample data.

## What it reports (day 1)

- Total events, baseline/evaluated split, users, and services
- Events per user and per service
- Findings grouped by severity, highest first

## Layout

```
run.py                  # CLI: python3 run.py <events.jsonl>
trail/
  __init__.py
  loader.py             # JSON-lines loading into stable event dicts
  baseline.py           # training split, per-user/per-service baselines
  rules.py              # anomaly rules and finding construction
  report.py             # plain-text report rendering
samples/
  events-sample.jsonl   # 54 fictional events across 6 users, Dec 9-10 2026
```

All sample data is fictional: invented usernames, the AWS
documentation placeholder account ID (`123456789012`), and IPs from
the documentation ranges `203.0.113.0/24` and `198.51.100.0/24`. No
real AWS account IDs and no real credentials appear anywhere.

## Roadmap

- **Day 2:** numeric anomaly scoring per event and per user, per-user
  and per-service finding breakdowns, allowlist support, and JSON
  output (`--json`).
- **Day 3:** pytest unit tests, usage docs, and a sample triage
  playbook.

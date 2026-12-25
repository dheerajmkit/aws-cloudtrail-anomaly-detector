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

Machine-readable output is available with `--json`:

```bash
python3 run.py --json samples/events-sample.jsonl > report.json
```

Known-good patterns can be allowlisted so they raise no findings:

```bash
python3 run.py --allowlist samples/allowlist-sample.json \
    samples/events-sample.jsonl
```

## Features

- **Baseline modeling** — the first 70% of events (in time order)
  define each user's normal regions, source IPs, active hours, and API
  calls; the rest are evaluated against it.
- **Anomaly rules** — off-hours calls, first-seen regions and source
  IPs, failed-auth bursts (3+ failed ConsoleLogins in 60 minutes),
  and a sensitive-call list covering IAM policy/credential changes and
  logging tampering.
- **Numeric scoring** — every finding gets a 0–100 score and a severity
  band (critical/high/medium/low/ok); each user gets an aggregate risk
  score from their findings.
- **Rare-event scoring** — an API the user has never called in the
  baseline adds points to the finding, so first-time sensitive calls
  stand out.
- **Allowlist** — a JSON file of known-good (user, event, region, IP)
  patterns that suppress findings without hiding the events.
- **JSON output** (`--json`) with the full stats, scored findings, and
  per-user risk scores for piping into other tools.

## How it works (day 2)

The log is split in time order: the first 70% of events form the
training window and the rest are evaluated against it. The baseline
records, per user, the regions, source IPs, hours of day, and API calls
seen in training, plus per-service call counts.

Rules:

- **off-hours** — call outside 06:00–22:00 UTC at an hour the user was
  never seen active in the baseline (medium, 20 points)
- **new-region** — first-seen AWS region for the user (medium, 25)
- **new-source-ip** — first-seen source IP for the user (low, 10)
- **failed-auth-burst** — 3+ failed ConsoleLogin calls in 60 minutes,
  reported once per window (high, 50)
- **failed-login** — a single failed ConsoleLogin not part of a burst
  (medium, 20)
- **sensitive-call** — IAM policy/credential changes (`PutUserPolicy`,
  `AttachRolePolicy`, `CreateAccessKey`, `DeleteUser`, ...) and logging
  tampering (`StopLogging`, `DeleteTrail`) (high, 50)
- **assumerole-new-ip** — AssumeRole from a first-seen source IP (high,
  40)
- **rare-event** — the user has never called this API in the baseline
  (scoring only, +15)

Score bands: 70+ critical, 40+ high, 15+ medium, 1+ low, 0 ok. A
user's risk score is their highest finding score plus 5 points per
additional finding, capped at 100.

A real detector would baseline over weeks of history and enrich events
with threat intel; this one baselines a single file on purpose, so the
behavior is fully reproducible from the sample data.

## What it reports

- Total events, baseline/evaluated split, users, and services
- Events per user and per service
- Findings per user and per service
- Findings grouped by severity, highest first
- Per-user risk scores with severity counts

## Try it

```bash
python3 run.py samples/events-sample.jsonl        # text report + risk scores
python3 run.py --json samples/events-sample.jsonl # JSON report
python3 run.py --allowlist samples/allowlist-sample.json \
    samples/events-sample.jsonl                   # with known-good patterns
python3 -m pytest tests/ -v                      # unit tests
```

See [docs/USAGE.md](docs/USAGE.md) for the input format, rule list,
and scoring ladder, and
[examples/triage-playbook.md](examples/triage-playbook.md) for a sample
triage workflow.

## Layout

```
run.py                  # CLI: python3 run.py [--json] [--allowlist FILE] <events.jsonl>
trail/
  __init__.py
  loader.py             # JSON-lines loading into stable event dicts
  baseline.py           # training split, per-user/per-service baselines
  rules.py              # anomaly rules and finding construction
  scoring.py            # numeric finding/user scores and severity bands
  allowlist.py          # known-good pattern matching
  report.py             # plain-text and JSON report rendering
samples/
  events-sample.jsonl   # 54 fictional events across 6 users, Dec 9-10 2026
  allowlist-sample.json # known-good patterns (on-call, automation)
tests/                  # pytest unit tests
docs/USAGE.md           # full usage guide
examples/               # sample triage playbook
```

All sample data is fictional: invented usernames, the AWS
documentation placeholder account ID (`123456789012`), and IPs from
the documentation ranges `203.0.113.0/24` and `198.51.100.0/24`. No
real AWS account IDs and no real credentials appear anywhere.

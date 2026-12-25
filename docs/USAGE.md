# Usage guide

aws-cloudtrail-anomaly-detector is a personal portfolio project: a
CloudTrail anomaly detector in pure Python 3 (standard library only).
It has never been deployed at any employer — it exists to demonstrate
cloud detection engineering and log-analysis skills.

## Install

Nothing to install beyond Python 3. Clone the repo and run from its root:

```bash
git clone https://github.com/dheerajmkit/aws-cloudtrail-anomaly-detector.git
cd aws-cloudtrail-anomaly-detector
```

## Input format

One JSON object per line, CloudTrail-style:

```json
{"eventTime": "2026-12-09T14:32:10Z", "eventName": "DescribeInstances",
 "eventSource": "ec2.amazonaws.com",
 "userIdentity": {"type": "IAMUser", "userName": "alice.chen"},
 "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.10"}
```

- `eventTime`: ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`)
- `eventName` / `eventSource`: e.g. `DescribeInstances`,
  `ec2.amazonaws.com`
- `userIdentity.userName`: the calling user or role
- `awsRegion`, `sourceIPAddress`: where the call came from
- `errorCode` (optional): present on failed calls, e.g. `AccessDenied`
- `userAgent` (optional): e.g. `aws-cli/2.15.0`

Malformed lines and missing required fields raise a `ValueError`
naming the line number. Blank lines are skipped, and events are sorted
by `eventTime` before analysis.

## Basic report

```bash
python3 run.py samples/events-sample.jsonl
```

Exit code `1` means high-severity anomalies were found; `0` means
none; `2` means a usage error. The report shows the baseline split,
events per user and service, findings per user and service, findings
grouped by severity, and per-user risk scores.

## How baselining works

The log is split in time order: the first 70% of events form the
training window and the rest are evaluated against it. The baseline
records, per user, the regions, source IPs, hours of day, and API calls
seen in training, plus per-service call counts. A finding is therefore
always relative to what that user did earlier in the same file — there
is no external history. For a longer log, the same split applies; the
fraction is `TRAIN_FRACTION` in `trail/baseline.py`.

## Rules

| Rule | Meaning | Severity | Points |
| ---- | ------- | -------- | ------ |
| sensitive-call | IAM policy/credential change or logging tampering | high | 50 |
| failed-auth-burst | 3+ failed ConsoleLogins in 60 min (one finding per window) | high | 50 |
| assumerole-new-ip | AssumeRole from a first-seen source IP | high | 40 |
| new-region | first-seen AWS region for the user | medium | 25 |
| off-hours | call outside 06:00–22:00 UTC at an hour the user was never seen active | medium | 20 |
| failed-login | a single failed ConsoleLogin, not part of a burst | medium | 20 |
| new-source-ip | first-seen source IP for the user | low | 10 |
| rare-event | user has never called this API in the baseline (scoring only) | — | +15 |

The sensitive-call list lives in `SENSITIVE_EVENTS` in `trail/rules.py`
and covers IAM policy changes (`PutUserPolicy`, `AttachRolePolicy`,
`CreatePolicy`, ...), identity/credential changes (`CreateUser`,
`CreateAccessKey`, `DeactivateMFADevice`, ...), and logging tampering
(`StopLogging`, `DeleteTrail`, `UpdateTrail`). Edit it to match your
policy.

"Off-hours" is 06:00–22:00 UTC by default (`BUSINESS_HOURS` in
`trail/baseline.py`). A user's own history can widen it: an hour the
user was active in training is never off-hours for them. A user with no
baseline history is judged against the default window only.

## Scoring

A finding's score is the sum of its rules' points plus 15 when the API
is rare for that user, capped at 100. Bands: 70+ critical, 40+ high,
15+ medium, 1+ low, 0 ok. A user's risk score is their highest finding
score plus 5 points per additional finding, capped at 100.

## JSON mode

For piping into other tools:

```bash
python3 run.py --json samples/events-sample.jsonl > report.json
```

The JSON payload contains `summary`, `per_user`, `per_service`,
`findings_per_user`, `findings_per_service`, `findings` (each with
`score`, `severity`, and `reasons`), and `risk_scores`.

## Allowlist

Known-good patterns suppress findings (events are still counted):

```bash
python3 run.py --allowlist samples/allowlist-sample.json \
    samples/events-sample.jsonl
```

An allowlist is JSON with an `entries` list; each entry names any of
`user`, `eventName`, `region`, `sourceIp` (`*` is a wildcard, absent
fields match anything). Use it for documented on-call or automation
patterns — the sample allowlists carol.nguyen's scheduled
`StartInstances` and svc-deploy's `AssumeRole` — not to hide real
incidents.

## Triage playbook

See `examples/triage-playbook.md` for a sample step-by-step workflow
built on the report output.

## Tests

```bash
python3 -m pytest tests/ -v
```

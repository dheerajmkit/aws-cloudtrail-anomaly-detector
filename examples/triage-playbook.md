# Sample CloudTrail triage playbook

A worked example of turning the detector's output into an action plan.
All names, IPs, and account IDs are fictional.

## 1. Generate the report

```bash
python3 run.py --json samples/events-sample.jsonl > trail-report.json
```

Exit code `1` means high-severity findings exist — treat the file as a
triage queue, not a verdict. Every finding here is relative to a
single file's baseline, so confirm each one against real history
before acting.

## 2. Triage the criticals first

Sort `risk_scores` by score. In the sample, alice.chen (90) and
dave.kim (85) lead:

1. **alice.chen — failed-auth burst, then AssumeRole and PutUserPolicy
   from the same new IP.** Four failed ConsoleLogins in 9 minutes,
   followed 6 minutes later by a successful AssumeRole and an IAM
   policy change from `198.51.100.77`. That sequence — burst, then
   privilege use from the same unfamiliar IP — is the highest blast
   radius in the file. Confirm with alice whether she was travelling
   or on a new network; if not, treat the session as compromised:
   revoke the assumed-role session and any keys created around it,
   reset her console password, and review what the policy change
   granted.
2. **dave.kim — CreateAccessKey at 23:20.** A credential-creation call
   outside his normal hours. Confirm whether it was scheduled work;
   if not, deactivate the new key immediately and check what it has
   been used for since creation.

## 3. Clear the mediums with context

- **bob.martin — DescribeInstances from eu-west-1.** A first-seen
  region, but a read-only call from his usual IP in business hours.
  Ask whether he started work in a new region; if yes, the finding is
  a baseline update, not an incident.
- **carol.nguyen — StartInstances at 23:15.** Off-hours, but the
  allowlist documents her on-call rotation running scheduled starts.
  With `--allowlist samples/allowlist-sample.json` this finding
  disappears — the playbook's example of a known-good pattern.

## 4. Note the lows, don't chase them

- **alice.chen — ListBuckets from 198.51.100.77.** A low on its own,
  but it shares the attack IP from finding 1, so it corroborates the
  incident rather than standing alone. Lows earn a look when they
  share an IP, region, or user with a high.

## 5. Re-run and diff

```bash
python3 run.py --json samples/events-sample.jsonl > trail-report-new.json
diff <(python3 -c "import json;print(json.load(open('trail-report.json'))['summary'])") \
     <(python3 -c "import json;print(json.load(open('trail-report-new.json'))['summary'])")
```

After allowlisting a confirmed-good pattern or closing an incident,
the high count should only move down. A high that reappears under a
new user or IP is a new incident, not a repeat of the old one.

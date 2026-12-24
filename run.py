#!/usr/bin/env python3
"""CLI entry point: flag anomalies in CloudTrail-style JSON-lines events.

Usage:
    python3 run.py [--json] [--allowlist allowlist.json]
        samples/events-sample.jsonl

Exits 1 when high-severity anomalies are found, 0 otherwise.
"""
import sys

from trail.loader import load_events
from trail.baseline import split_baseline, build_baseline
from trail.rules import detect
from trail.report import summarize, to_text, to_json
from trail.scoring import score_findings, score_users, severity_counts
from trail.allowlist import load_allowlist

USAGE = ("usage: python3 run.py [--json] [--allowlist FILE] "
         "<events.jsonl>")


def main(argv):
    json_mode = False
    allowlist_path = None
    positional = []
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg == "--json":
            json_mode = True
        elif arg == "--allowlist":
            index += 1
            if index >= len(argv):
                print(USAGE, file=sys.stderr)
                return 2
            allowlist_path = argv[index]
        elif arg.startswith("-"):
            print(f"unknown option: {arg}", file=sys.stderr)
            print(USAGE, file=sys.stderr)
            return 2
        else:
            positional.append(arg)
        index += 1
    if len(positional) != 1:
        print(USAGE, file=sys.stderr)
        return 2
    allowlist = (load_allowlist(allowlist_path)
                 if allowlist_path else None)
    events = load_events(positional[0])
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline, allowlist)
    stats = summarize(events, training, evaluation, findings)
    scored = score_findings(findings, baseline)
    risk_scores = score_users(findings, baseline, stats["users"])
    if json_mode:
        print(to_json(stats, scored, risk_scores), end="")
    else:
        print(to_text(stats, findings), end="")
        print("## Risk scores")
        for item in risk_scores:
            if item["severity"] == "ok":
                continue
            rules = ", ".join(item["top_rules"])
            print(f"- {item['user']} [{item['severity']}] "
                  f"score={item['score']} "
                  f"({item['findings']} findings) — {rules}")
        counts = severity_counts(risk_scores)
        summary = ", ".join(f"{sev}: {counts[sev]}" for sev in counts)
        print(f"\nSeverity counts — {summary}")
    return 1 if stats["high"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

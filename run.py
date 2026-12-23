#!/usr/bin/env python3
"""CLI entry point: flag anomalies in CloudTrail-style JSON-lines events.

Usage:
    python3 run.py samples/events-sample.jsonl

Exits 1 when high-severity anomalies are found, 0 otherwise.
"""
import sys

from trail.loader import load_events
from trail.baseline import split_baseline, build_baseline
from trail.rules import detect
from trail.report import summarize, to_text


def main(argv):
    if len(argv) != 2:
        print("usage: python3 run.py <events.jsonl>", file=sys.stderr)
        return 2
    events = load_events(argv[1])
    training, evaluation = split_baseline(events)
    baseline = build_baseline(training)
    findings = detect(evaluation, baseline)
    stats = summarize(events, training, evaluation, findings)
    print(to_text(stats, findings), end="")
    return 1 if stats["high"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

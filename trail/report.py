"""Plain-text and JSON CloudTrail anomaly report rendering."""
import json
from collections import Counter


def summarize(events, training, evaluation, findings):
    """Return report stats: totals, per-user/per-service counts, findings."""
    per_user = Counter(event["user"] for event in events)
    per_service = Counter(event["service"] for event in events)
    by_severity = Counter(finding["severity"] for finding in findings)
    findings_per_user = Counter(finding["user"] for finding in findings)
    findings_per_service = Counter(finding["service"]
                                   for finding in findings)
    return {
        "total": len(events),
        "training": len(training),
        "evaluated": len(evaluation),
        "users": sorted(per_user),
        "per_user": dict(sorted(per_user.items())),
        "per_service": dict(sorted(per_service.items())),
        "findings": len(findings),
        "high": by_severity.get("high", 0),
        "medium": by_severity.get("medium", 0),
        "low": by_severity.get("low", 0),
        "findings_per_user": dict(sorted(findings_per_user.items())),
        "findings_per_service": dict(sorted(findings_per_service.items())),
    }


def to_text(stats, findings):
    """Render the stats and findings as plain text."""
    lines = ["# CloudTrail anomaly report", ""]
    lines.append(f"Events analyzed : {stats['total']} "
                 f"(baseline: first {stats['training']}, "
                 f"evaluated: {stats['evaluated']})")
    lines.append(f"Users            : {len(stats['users'])}")
    lines.append(f"Findings         : {stats['findings']} "
                 f"(high: {stats['high']}, medium: {stats['medium']}, "
                 f"low: {stats['low']})")
    lines.append("")
    lines.append("## Events per user")
    for user, count in stats["per_user"].items():
        lines.append(f"- {user}: {count}")
    lines.append("")
    lines.append("## Events per service")
    for service, count in stats["per_service"].items():
        lines.append(f"- {service}: {count}")
    lines.append("")
    lines.append("## Findings per user")
    if stats["findings_per_user"]:
        for user, count in stats["findings_per_user"].items():
            lines.append(f"- {user}: {count}")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Findings per service")
    if stats["findings_per_service"]:
        for service, count in stats["findings_per_service"].items():
            lines.append(f"- {service}: {count}")
    else:
        lines.append("- none")
    lines.append("")
    for severity in ("high", "medium", "low"):
        group = [f for f in findings if f["severity"] == severity]
        lines.append(f"## {severity.capitalize()} findings — {len(group)}")
        for finding in group:
            lines.append(
                f"- [{finding['event_time']}] {finding['user']} "
                f"{finding['event_name']} ({finding['region']}, "
                f"{finding['source_ip']}) — {finding['detail']}")
        lines.append("")
    return "\n".join(lines) + "\n"


def to_json(stats, scored, risk_scores):
    """Render the full report (stats, findings, risk scores) as JSON."""
    return json.dumps({
        "summary": {
            "total": stats["total"],
            "training": stats["training"],
            "evaluated": stats["evaluated"],
            "findings": stats["findings"],
            "high": stats["high"],
            "medium": stats["medium"],
            "low": stats["low"],
        },
        "per_user": stats["per_user"],
        "per_service": stats["per_service"],
        "findings_per_user": stats["findings_per_user"],
        "findings_per_service": stats["findings_per_service"],
        "findings": scored,
        "risk_scores": risk_scores,
    }, indent=2) + "\n"

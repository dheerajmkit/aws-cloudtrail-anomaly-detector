"""Numeric anomaly scoring for CloudTrail findings.

Each rule contributes points to the finding it fired on; a finding's
score is the sum of its rules' points plus a rarity bonus when the user
has never called that API in the baseline. Scores cap at 100.

    sensitive-call      50    failed-auth-burst   50
    assumerole-new-ip   40    new-region          25
    off-hours           20    failed-login        20
    new-source-ip       10    rare-event          15

Severity bands for scores (per finding and per user):
    >= 70 critical, >= 40 high, >= 15 medium, > 0 low, 0 ok.

A burst finding is scored on the burst alone: the failed logins inside
it are not also scored as rare events.
"""
RULE_POINTS = {
    "sensitive-call": 50,
    "failed-auth-burst": 50,
    "assumerole-new-ip": 40,
    "new-region": 25,
    "off-hours": 20,
    "failed-login": 20,
    "new-source-ip": 10,
    "rare-event": 15,
}

SEVERITIES = ("critical", "high", "medium", "low", "ok")


def _band(score):
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    if score > 0:
        return "low"
    return "ok"


def score_finding(finding, baseline):
    """Score one finding; returns (score, severity, reasons)."""
    points = sum(RULE_POINTS[rule] for rule in finding["rules"])
    reasons = list(finding["rules"])
    user = baseline["users"].get(finding["user"])
    if (user is not None and finding["rules"] != ["failed-auth-burst"]
            and user["event_counts"].get(finding["event_name"], 0) == 0):
        points += RULE_POINTS["rare-event"]
        reasons.append("rare-event")
    score = min(100, points)
    return score, _band(score), reasons


def score_findings(findings, baseline):
    """Attach score/severity/reasons to every finding (new dicts)."""
    scored = []
    for finding in findings:
        score, severity, reasons = score_finding(finding, baseline)
        item = dict(finding)
        item["score"] = score
        item["severity"] = severity
        item["reasons"] = reasons
        scored.append(item)
    return scored


def score_users(findings, baseline, users):
    """Aggregate findings into a per-user risk score (0-100) and band.

    A user's score is their highest finding score plus 5 points per
    additional finding, capped at 100.
    """
    scored = []
    by_user = {}
    for finding in findings:
        by_user.setdefault(finding["user"], []).append(finding)
    for user in users:
        user_findings = by_user.get(user, [])
        event_scores = [score_finding(f, baseline)
                        for f in user_findings]
        if event_scores:
            top = max(score for score, _, _ in event_scores)
            total = min(100, top + 5 * (len(event_scores) - 1))
        else:
            total = 0
        scored.append({
            "user": user,
            "score": total,
            "severity": _band(total),
            "findings": len(user_findings),
            "top_rules": sorted({rule for f in user_findings
                                 for rule in f["rules"]}),
        })
    scored.sort(key=lambda item: (-item["score"], item["user"]))
    return scored


def severity_counts(scored):
    """Count scored users per severity band."""
    counts = {sev: 0 for sev in SEVERITIES}
    for item in scored:
        counts[item["severity"]] += 1
    return counts

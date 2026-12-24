"""aws-cloudtrail-anomaly-detector: anomaly flags for CloudTrail-style logs."""

from .loader import load_events
from .baseline import split_baseline, build_baseline
from .rules import detect
from .report import summarize, to_text, to_json
from .scoring import score_findings, score_users, severity_counts
from .allowlist import load_allowlist, is_allowlisted

__all__ = ["load_events", "split_baseline", "build_baseline", "detect",
           "summarize", "to_text", "to_json", "score_findings",
           "score_users", "severity_counts", "load_allowlist",
           "is_allowlisted"]
__version__ = "0.2.0"

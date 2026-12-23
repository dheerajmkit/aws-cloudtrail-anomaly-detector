"""aws-cloudtrail-anomaly-detector: anomaly flags for CloudTrail-style logs."""

from .loader import load_events
from .baseline import split_baseline, build_baseline
from .rules import detect
from .report import summarize, to_text

__all__ = ["load_events", "split_baseline", "build_baseline", "detect",
           "summarize", "to_text"]
__version__ = "0.1.0"

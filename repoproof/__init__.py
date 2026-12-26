"""RepoProof: independent evaluation toolkit for patches, traces, SQL
and video annotations, built only on the Python standard library.
"""
from .patching import PatchError, apply_patch, parse_patch, patch_stats, reverse_patch
from .runner import RunnerError, evaluate_case, evaluate_patch, run_command
from .scoring import aggregate_scores, calibration, fingerprint, redact
from .sqlcheck import SqlError, compare_sql, validate_sql
from .store import Store
from .traces import score_trace, validate_trace
from .videoqa import score_video_annotations, temporal_iou

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "PatchError", "apply_patch", "parse_patch", "patch_stats", "reverse_patch",
    "RunnerError", "evaluate_case", "evaluate_patch", "run_command",
    "aggregate_scores", "calibration", "fingerprint", "redact",
    "SqlError", "compare_sql", "validate_sql",
    "Store", "score_trace", "validate_trace",
    "score_video_annotations", "temporal_iou",
]

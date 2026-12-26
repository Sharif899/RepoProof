"""Temporal video annotation quality checks.

Annotations are dicts with numeric ``start`` and ``end`` seconds and a
``label``. The module measures overlap, gaps, coverage, temporal IoU
matching against a reference, inter annotator agreement through Cohen
kappa on fixed time segments, and frame sampling plans.
"""
from __future__ import annotations

import math
from collections import Counter

__all__ = [
    "VideoQaError",
    "validate_annotations",
    "overlap_seconds",
    "temporal_iou",
    "iou",
    "find_overlaps",
    "find_gaps",
    "coverage",
    "match_annotations",
    "cohens_kappa",
    "segment_kappa",
    "frame_sampling_plan",
    "plan_frames",
    "score_video_annotations",
]


class VideoQaError(ValueError):
    """Raised when annotations or timing inputs are invalid."""


def _clean(annotations, duration: float | None = None) -> list[dict]:
    if not isinstance(annotations, (list, tuple)):
        raise VideoQaError("annotations must be a list")
    cleaned = []
    for index, item in enumerate(annotations):
        if not isinstance(item, dict):
            raise VideoQaError(f"annotation {index} is not an object")
        try:
            start, end = float(item["start"]), float(item["end"])
        except (KeyError, TypeError, ValueError) as exc:
            raise VideoQaError(f"annotation {index} needs numeric start and end") from exc
        label = str(item.get("label", "")).strip()
        if not label:
            raise VideoQaError(f"annotation {index} needs a label")
        if start < 0 or end <= start:
            raise VideoQaError(f"annotation {index} must satisfy 0 <= start < end")
        if duration is not None and end > float(duration) + 1e-9:
            raise VideoQaError(f"annotation {index} ends after the video duration")
        entry = dict(item)
        entry.update({"start": start, "end": end, "label": label})
        cleaned.append(entry)
    return sorted(cleaned, key=lambda a: (a["start"], a["end"], a["label"]))


def validate_annotations(annotations, duration: float | None = None) -> dict:
    """Validate annotations and return counts plus any overlap warnings."""
    if duration is not None and float(duration) <= 0:
        raise VideoQaError("duration must be positive")
    cleaned = _clean(annotations, duration)
    return {
        "valid": True,
        "count": len(cleaned),
        "labels": sorted({a["label"] for a in cleaned}),
        "overlaps": find_overlaps(cleaned),
        "annotations": cleaned,
    }


def overlap_seconds(a: dict, b: dict) -> float:
    return max(0.0, min(float(a["end"]), float(b["end"]))
               - max(float(a["start"]), float(b["start"])))


def temporal_iou(a: dict, b: dict) -> float:
    """Intersection over union of two time spans, in [0, 1]."""
    intersection = overlap_seconds(a, b)
    union = (float(a["end"]) - float(a["start"])) + \
            (float(b["end"]) - float(b["start"])) - intersection
    return intersection / union if union > 0 else 0.0


iou = temporal_iou


def find_overlaps(annotations) -> list[dict]:
    cleaned = _clean(annotations)
    overlaps = []
    for i, first in enumerate(cleaned):
        for second in cleaned[i + 1:]:
            if second["start"] >= first["end"]:
                break
            seconds = overlap_seconds(first, second)
            if seconds > 0:
                overlaps.append({
                    "first": first, "second": second,
                    "overlap_seconds": round(seconds, 6),
                    "same_label": first["label"] == second["label"],
                })
    return overlaps


def find_gaps(annotations, duration: float, *, min_gap: float = 0.0) -> list[dict]:
    """Unannotated spans inside [0, duration] at least ``min_gap`` long."""
    if float(duration) <= 0:
        raise VideoQaError("duration must be positive")
    cleaned = _clean(annotations, duration)
    gaps = []
    cursor = 0.0
    for item in cleaned:
        if item["start"] > cursor and item["start"] - cursor >= min_gap:
            gaps.append({"start": cursor, "end": item["start"],
                         "seconds": round(item["start"] - cursor, 6)})
        cursor = max(cursor, item["end"])
    if duration - cursor >= min_gap and duration > cursor:
        gaps.append({"start": cursor, "end": float(duration),
                     "seconds": round(float(duration) - cursor, 6)})
    return gaps


def coverage(annotations, duration: float) -> dict:
    """Fraction of the video covered by at least one annotation."""
    if float(duration) <= 0:
        raise VideoQaError("duration must be positive")
    cleaned = _clean(annotations, duration)
    covered, cursor = 0.0, 0.0
    for item in cleaned:
        start = max(item["start"], cursor)
        if item["end"] > start:
            covered += item["end"] - start
            cursor = item["end"]
    return {
        "duration": float(duration),
        "covered_seconds": round(covered, 6),
        "coverage_ratio": round(covered / float(duration), 6),
        "gaps": find_gaps(cleaned, duration),
    }


def match_annotations(reference, candidate, *,
                      iou_threshold: float = 0.5) -> dict:
    """Greedily match candidate spans to reference spans by best IoU.

    Only same label pairs can match. Returns precision, recall, F1 and
    mean IoU over matched pairs.
    """
    if not 0 <= iou_threshold <= 1:
        raise VideoQaError("iou_threshold must be between 0 and 1")
    refs, cands = _clean(reference), _clean(candidate)
    pairs = []
    for ref_index, ref in enumerate(refs):
        for cand_index, cand in enumerate(cands):
            if ref["label"] != cand["label"]:
                continue
            score = temporal_iou(ref, cand)
            if score >= iou_threshold:
                pairs.append((score, ref_index, cand_index))
    pairs.sort(reverse=True)
    used_refs: set[int] = set()
    used_cands: set[int] = set()
    matches = []
    for score, ref_index, cand_index in pairs:
        if ref_index in used_refs or cand_index in used_cands:
            continue
        used_refs.add(ref_index)
        used_cands.add(cand_index)
        matches.append({"reference": refs[ref_index], "candidate": cands[cand_index],
                        "iou": round(score, 6)})
    tp = len(matches)
    fp, fn = len(cands) - tp, len(refs) - tp
    precision = tp / len(cands) if cands else (1.0 if not refs else 0.0)
    recall = tp / len(refs) if refs else 1.0
    f1 = (2 * precision * recall / (precision + recall)
          if precision + recall else 0.0)
    return {
        "matches": matches,
        "true_positives": tp, "false_positives": fp, "false_negatives": fn,
        "precision": round(precision, 6), "recall": round(recall, 6),
        "f1": round(f1, 6),
        "mean_iou": round(sum(m["iou"] for m in matches) / tp, 6) if tp else 0.0,
        "iou_threshold": iou_threshold,
        "unmatched_reference": [r for i, r in enumerate(refs) if i not in used_refs],
        "unmatched_candidate": [c for i, c in enumerate(cands) if i not in used_cands],
    }


def cohens_kappa(labels_a, labels_b) -> float:
    """Cohen kappa for two equal length label sequences."""
    a, b = list(labels_a), list(labels_b)
    if len(a) != len(b) or not a:
        raise VideoQaError("kappa needs two non empty sequences of equal length")
    observed = sum(1 for x, y in zip(a, b) if x == y) / len(a)
    counts_a, counts_b = Counter(a), Counter(b)
    expected = sum((counts_a[label] / len(a)) * (counts_b[label] / len(b))
                   for label in set(counts_a) | set(counts_b))
    if expected >= 1.0:
        return 1.0 if observed >= 1.0 else 0.0
    return round((observed - expected) / (1 - expected), 6)


def _segment_labels(annotations, duration: float, segment_seconds: float) -> list[str]:
    cleaned = _clean(annotations, duration)
    segments = max(1, math.ceil(float(duration) / segment_seconds))
    labels = []
    for index in range(segments):
        start = index * segment_seconds
        end = min(float(duration), start + segment_seconds)
        span = {"start": start, "end": end}
        best_label, best_overlap = "none", 0.0
        for item in cleaned:
            overlap = overlap_seconds(span, item)
            if overlap > best_overlap:
                best_label, best_overlap = item["label"], overlap
        labels.append(best_label)
    return labels


def segment_kappa(annotations_a, annotations_b, duration: float, *,
                  segment_seconds: float = 1.0) -> dict:
    """Kappa between two annotators over fixed time segments."""
    if float(duration) <= 0 or segment_seconds <= 0:
        raise VideoQaError("duration and segment_seconds must be positive")
    labels_a = _segment_labels(annotations_a, duration, segment_seconds)
    labels_b = _segment_labels(annotations_b, duration, segment_seconds)
    agreement = sum(1 for x, y in zip(labels_a, labels_b) if x == y) / len(labels_a)
    return {
        "kappa": cohens_kappa(labels_a, labels_b),
        "observed_agreement": round(agreement, 6),
        "segments": len(labels_a),
        "segment_seconds": segment_seconds,
        "labels_a": labels_a, "labels_b": labels_b,
    }


def frame_sampling_plan(duration: float, *, fps: float | None = None,
                        interval: float | None = None,
                        max_frames: int | None = None) -> dict:
    """Plan frame timestamps for review or model input.

    Exactly one of ``fps`` and ``interval`` may be given; the default is
    one frame per second. ``max_frames`` thins the plan evenly.
    """
    if float(duration) <= 0:
        raise VideoQaError("duration must be positive")
    if fps is not None and interval is not None:
        raise VideoQaError("give fps or interval, not both")
    if fps is not None:
        if fps <= 0:
            raise VideoQaError("fps must be positive")
        step = 1.0 / float(fps)
    else:
        step = float(interval) if interval is not None else 1.0
        if step <= 0:
            raise VideoQaError("interval must be positive")
    count = int(math.floor(float(duration) / step)) + 1
    if count > 100000:
        raise VideoQaError("frame plan would exceed 100000 frames")
    timestamps = [round(min(i * step, float(duration)), 6) for i in range(count)]
    if timestamps[-1] < float(duration):
        timestamps.append(round(float(duration), 6))
    if max_frames is not None:
        if max_frames <= 0:
            raise VideoQaError("max_frames must be positive")
        if len(timestamps) > max_frames:
            if max_frames == 1:
                timestamps = [timestamps[0]]
            else:
                picks = [round(i * (len(timestamps) - 1) / (max_frames - 1))
                         for i in range(max_frames)]
                timestamps = [timestamps[i] for i in picks]
    return {"duration": float(duration), "interval_seconds": round(step, 6),
            "frame_count": len(timestamps), "timestamps": timestamps}


plan_frames = frame_sampling_plan


def score_video_annotations(reference, candidate, duration: float, *,
                            iou_threshold: float = 0.5,
                            segment_seconds: float = 1.0) -> dict:
    """Full quality report for candidate annotations against a reference."""
    matching = match_annotations(reference, candidate, iou_threshold=iou_threshold)
    agreement = segment_kappa(reference, candidate, duration,
                              segment_seconds=segment_seconds)
    candidate_coverage = coverage(candidate, duration)
    overall = round(0.5 * matching["f1"] + 0.3 * matching["mean_iou"]
                    + 0.2 * max(0.0, agreement["kappa"]), 6)
    return {
        "overall": overall,
        "matching": matching,
        "agreement": agreement,
        "candidate_coverage": candidate_coverage,
        "candidate_overlaps": find_overlaps(candidate),
        "frame_plan": frame_sampling_plan(duration),
    }

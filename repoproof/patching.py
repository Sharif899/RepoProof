"""Unified diff parsing and safe application.

Only unified diffs are supported. Paths are validated before any file is
touched: absolute paths, parent traversal, ``.git`` internals and symlinks
that escape the target root are rejected. Application is all or nothing for
the common failure modes because every file is first transformed in memory
and only then written.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

__all__ = [
    "PatchError",
    "HunkLine",
    "Hunk",
    "FilePatch",
    "is_safe_path",
    "parse_patch",
    "patch_stats",
    "reverse_patch",
    "apply_patch",
    "apply_patch_to_text",
]


class PatchError(ValueError):
    """Raised when a patch is malformed or unsafe."""


@dataclass
class HunkLine:
    kind: str  # " ", "+" or "-"
    content: str
    no_newline: bool = False


@dataclass
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[HunkLine] = field(default_factory=list)
    section: str = ""


@dataclass
class FilePatch:
    old_path: str | None
    new_path: str | None
    hunks: list[Hunk] = field(default_factory=list)

    @property
    def is_new(self) -> bool:
        return self.old_path is None

    @property
    def is_delete(self) -> bool:
        return self.new_path is None

    @property
    def is_rename(self) -> bool:
        return (
            self.old_path is not None
            and self.new_path is not None
            and self.old_path != self.new_path
        )

    @property
    def additions(self) -> int:
        return sum(1 for h in self.hunks for line in h.lines if line.kind == "+")

    @property
    def deletions(self) -> int:
        return sum(1 for h in self.hunks for line in h.lines if line.kind == "-")


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def is_safe_path(path: str | None) -> bool:
    """Return True when *path* is a safe relative repository path."""
    if path is None:
        return True
    if not path or path.strip() != path:
        return False
    if "\x00" in path or "\\" in path:
        return False
    pure = PurePosixPath(path)
    if pure.is_absolute():
        return False
    parts = pure.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return False
    if parts[0] == ".git":
        return False
    # Windows drive style paths such as C:/x
    if re.match(r"^[A-Za-z]:", path):
        return False
    return True


def _clean_header_path(raw: str) -> str | None:
    raw = raw.strip()
    # Strip a trailing timestamp separated by a tab, as in classic diffs.
    if "\t" in raw:
        raw = raw.split("\t", 1)[0].strip()
    if raw == "/dev/null":
        return None
    # Git quotes unusual paths; accept simple quoted form.
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        raw = raw[1:-1]
    for prefix in ("a/", "b/"):
        if raw.startswith(prefix):
            raw = raw[2:]
            break
    if not is_safe_path(raw):
        raise PatchError(f"unsafe patch path: {raw!r}")
    return raw


def parse_patch(text: str) -> list[FilePatch]:
    """Parse unified diff *text* into a list of :class:`FilePatch`."""
    if not isinstance(text, str) or not text.strip():
        raise PatchError("patch text is empty")
    lines = text.splitlines()
    patches: list[FilePatch] = []
    current: FilePatch | None = None
    hunk: Hunk | None = None
    pending_old: str | None = None
    have_pending_old = False

    def finish_hunk() -> None:
        nonlocal hunk
        if hunk is None:
            return
        old_seen = sum(1 for line in hunk.lines if line.kind in (" ", "-"))
        new_seen = sum(1 for line in hunk.lines if line.kind in (" ", "+"))
        if old_seen != hunk.old_count or new_seen != hunk.new_count:
            raise PatchError(
                "hunk line counts do not match header: "
                f"expected -{hunk.old_count}/+{hunk.new_count}, "
                f"saw -{old_seen}/+{new_seen}"
            )
        hunk = None

    def finish_file() -> None:
        nonlocal current
        finish_hunk()
        if current is not None:
            if current.old_path is None and current.new_path is None:
                raise PatchError("file patch has no paths")
            patches.append(current)
            current = None

    for raw in lines:
        if raw.startswith("diff --git "):
            finish_file()
            have_pending_old = False
            rest = raw[len("diff --git "):].strip()
            # Paths with spaces are ambiguous here; ---/+++ headers that
            # follow are authoritative, so only use this as a fallback.
            parts = rest.split()
            if len(parts) == 2:
                try:
                    current = FilePatch(_clean_header_path(parts[0]),
                                        _clean_header_path(parts[1]))
                except PatchError:
                    current = FilePatch(None, None)
            else:
                current = FilePatch(None, None)
            continue
        if raw.startswith("--- "):
            # A --- header after hunks starts a new file in plain diffs.
            if current is not None and current.hunks:
                finish_file()
            if current is None:
                current = FilePatch(None, None)
            pending_old = _clean_header_path(raw[4:])
            have_pending_old = True
            current.old_path = pending_old
            continue
        if raw.startswith("+++ "):
            if current is None:
                raise PatchError("+++ header without preceding --- header")
            if not have_pending_old and not current.hunks:
                # diff --git fallback already supplied old path.
                pass
            current.new_path = _clean_header_path(raw[4:])
            have_pending_old = False
            continue
        match = _HUNK_RE.match(raw)
        if match:
            if current is None:
                raise PatchError("hunk header without file header")
            finish_hunk()
            hunk = Hunk(
                old_start=int(match.group(1)),
                old_count=int(match.group(2)) if match.group(2) is not None else 1,
                new_start=int(match.group(3)),
                new_count=int(match.group(4)) if match.group(4) is not None else 1,
                section=match.group(5).strip(),
            )
            current.hunks.append(hunk)
            continue
        if raw.startswith("\\"):
            if hunk is None or not hunk.lines:
                raise PatchError("no newline marker without a preceding line")
            if "No newline" not in raw:
                raise PatchError(f"unsupported diff marker: {raw!r}")
            hunk.lines[-1].no_newline = True
            continue
        if hunk is not None and raw[:1] in (" ", "+", "-"):
            hunk.lines.append(HunkLine(raw[0], raw[1:]))
            continue
        if hunk is not None and raw == "":
            # Some tools strip the leading space on blank context lines.
            hunk.lines.append(HunkLine(" ", ""))
            continue
        # Metadata lines between file header and first hunk.
        if raw.startswith((
            "index ", "new file mode", "deleted file mode", "old mode",
            "new mode", "similarity index", "dissimilarity index",
            "rename from ", "rename to ", "copy from ", "copy to ",
            "Binary files ", "GIT binary patch",
        )):
            if raw.startswith("Binary files ") or raw == "GIT binary patch":
                raise PatchError("binary patches are not supported")
            if current is not None and raw.startswith("rename from "):
                current.old_path = _clean_header_path(raw[len("rename from "):])
            if current is not None and raw.startswith("rename to "):
                current.new_path = _clean_header_path(raw[len("rename to "):])
            continue
        if raw.strip() == "":
            continue
        raise PatchError(f"unrecognised patch line: {raw!r}")

    finish_file()
    if not patches:
        raise PatchError("no file patches found")
    for patch in patches:
        for path in (patch.old_path, patch.new_path):
            if path is not None and not is_safe_path(path):
                raise PatchError(f"unsafe patch path: {path!r}")
        if not patch.hunks and not patch.is_rename:
            raise PatchError(
                f"file patch for {patch.new_path or patch.old_path!r} has no hunks"
            )
    return patches


def patch_stats(patch: str | list[FilePatch]) -> dict:
    """Return file, hunk, addition and deletion counts for a patch."""
    patches = parse_patch(patch) if isinstance(patch, str) else patch
    files = []
    for item in patches:
        files.append({
            "old_path": item.old_path,
            "new_path": item.new_path,
            "additions": item.additions,
            "deletions": item.deletions,
            "hunks": len(item.hunks),
            "is_new": item.is_new,
            "is_delete": item.is_delete,
            "is_rename": item.is_rename,
        })
    return {
        "files_changed": len(patches),
        "hunks": sum(len(p.hunks) for p in patches),
        "additions": sum(p.additions for p in patches),
        "deletions": sum(p.deletions for p in patches),
        "files": files,
    }


def _format_range(start: int, count: int) -> str:
    return f"{start}" if count == 1 else f"{start},{count}"


def _render(patches: list[FilePatch]) -> str:
    out: list[str] = []
    for patch in patches:
        old_label = "/dev/null" if patch.old_path is None else f"a/{patch.old_path}"
        new_label = "/dev/null" if patch.new_path is None else f"b/{patch.new_path}"
        out.append(f"diff --git {old_label} {new_label}")
        out.append(f"--- {old_label}")
        out.append(f"+++ {new_label}")
        for hunk in patch.hunks:
            section = f" {hunk.section}" if hunk.section else ""
            out.append(
                f"@@ -{_format_range(hunk.old_start, hunk.old_count)} "
                f"+{_format_range(hunk.new_start, hunk.new_count)} @@{section}"
            )
            for line in hunk.lines:
                out.append(f"{line.kind}{line.content}")
                if line.no_newline:
                    out.append("\\ No newline at end of file")
    return "\n".join(out) + "\n"


def reverse_patch(text: str) -> str:
    """Return the inverse of a unified diff."""
    reversed_patches: list[FilePatch] = []
    for patch in parse_patch(text):
        hunks = []
        for hunk in patch.hunks:
            lines = []
            for line in hunk.lines:
                kind = {"+": "-", "-": "+", " ": " "}[line.kind]
                lines.append(HunkLine(kind, line.content, line.no_newline))
            hunks.append(Hunk(hunk.new_start, hunk.new_count,
                              hunk.old_start, hunk.old_count, lines, hunk.section))
        reversed_patches.append(FilePatch(patch.new_path, patch.old_path, hunks))
    return _render(reversed_patches)


def _split_content(text: str) -> tuple[list[str], bool]:
    if text == "":
        return [], True
    ends = text.endswith("\n")
    body = text[:-1] if ends else text
    return body.split("\n"), ends


def _join_content(lines: list[str], ends_with_newline: bool) -> str:
    if not lines:
        return ""
    text = "\n".join(lines)
    return text + "\n" if ends_with_newline else text


def _apply_hunks(original: str, patch: FilePatch, label: str) -> str:
    lines, ends_with_newline = _split_content(original)
    delta = 0
    for hunk in patch.hunks:
        old_block = [line.content for line in hunk.lines if line.kind in (" ", "-")]
        new_block = [line.content for line in hunk.lines if line.kind in (" ", "+")]
        # Unified diff starts are 1 based; a zero count start points at the
        # line before the insertion point.
        expected = (hunk.old_start - 1 if hunk.old_count else hunk.old_start) + delta
        position = None
        if lines[expected:expected + len(old_block)] == old_block:
            position = expected
        else:
            # Allow a drifted hunk only when the old block matches uniquely.
            matches = [
                i for i in range(0, len(lines) - len(old_block) + 1)
                if lines[i:i + len(old_block)] == old_block
            ] if old_block else []
            if len(matches) == 1:
                position = matches[0]
            else:
                raise PatchError(
                    f"patch does not apply to {label} at hunk "
                    f"@@ -{hunk.old_start},{hunk.old_count} @@"
                )
        touches_end = position + len(old_block) == len(lines)
        lines[position:position + len(old_block)] = new_block
        if touches_end and hunk.lines:
            last_new = [line for line in hunk.lines if line.kind in (" ", "+")]
            if last_new:
                ends_with_newline = not last_new[-1].no_newline
            elif not lines:
                ends_with_newline = True
        delta += len(new_block) - len(old_block)
    return _join_content(lines, ends_with_newline)


def apply_patch_to_text(original: str, patch_text: str) -> str:
    """Apply a single file patch to *original* text and return the result."""
    patches = parse_patch(patch_text)
    if len(patches) != 1:
        raise PatchError("apply_patch_to_text needs exactly one file patch")
    return _apply_hunks(original, patches[0],
                         patches[0].old_path or patches[0].new_path or "text")


def _resolve_inside(root: Path, relative: str) -> Path:
    target = (root / relative)
    # Reject any existing symlink component that escapes the root.
    probe = root
    for part in PurePosixPath(relative).parts:
        probe = probe / part
        if probe.is_symlink():
            resolved = probe.resolve()
            if root.resolve() not in (resolved, *resolved.parents):
                raise PatchError(f"patch path escapes root through symlink: {relative!r}")
    resolved_parent = target.parent.resolve() if target.parent.exists() else root.resolve()
    if root.resolve() not in (resolved_parent, *resolved_parent.parents):
        raise PatchError(f"patch path escapes root: {relative!r}")
    return target


def apply_patch(root: str | os.PathLike, patch_text: str, *,
                reverse: bool = False, dry_run: bool = False) -> dict:
    """Apply *patch_text* under directory *root*.

    Returns patch statistics plus the list of changed paths. With
    ``dry_run`` every file is transformed in memory and nothing is written.
    """
    root_path = Path(root)
    if not root_path.is_dir():
        raise PatchError(f"patch root is not a directory: {root}")
    text = reverse_patch(patch_text) if reverse else patch_text
    patches = parse_patch(text)

    planned: list[tuple[FilePatch, Path | None, Path | None, str | None]] = []
    for patch in patches:
        old_target = _resolve_inside(root_path, patch.old_path) if patch.old_path else None
        new_target = _resolve_inside(root_path, patch.new_path) if patch.new_path else None
        if patch.is_new:
            if new_target is not None and new_target.exists() and new_target.stat().st_size:
                raise PatchError(f"cannot create existing file: {patch.new_path}")
            original = ""
        else:
            if old_target is None or not old_target.is_file():
                raise PatchError(f"patch source file missing: {patch.old_path}")
            original = old_target.read_text(encoding="utf-8")
        if patch.is_rename and new_target is not None and new_target.exists():
            raise PatchError(f"rename target already exists: {patch.new_path}")
        result = _apply_hunks(original, patch, patch.old_path or patch.new_path or "?")
        if patch.is_delete and result.strip():
            raise PatchError(f"delete patch leaves content in {patch.old_path}")
        planned.append((patch, old_target, new_target, None if patch.is_delete else result))

    changed: list[str] = []
    if not dry_run:
        for patch, old_target, new_target, result in planned:
            if patch.is_delete:
                if old_target is not None and old_target.exists():
                    old_target.unlink()
                changed.append(patch.old_path or "")
                continue
            assert new_target is not None and result is not None
            new_target.parent.mkdir(parents=True, exist_ok=True)
            # Write through a sibling temp file then replace atomically.
            tmp = new_target.with_name(new_target.name + ".repoproof.tmp")
            tmp.write_text(result, encoding="utf-8")
            os.replace(tmp, new_target)
            if patch.is_rename and old_target is not None and old_target.exists():
                old_target.unlink()
            changed.append(patch.new_path or "")
    else:
        changed = [(p.new_path or p.old_path or "") for p in patches]

    stats = patch_stats(patches)
    stats["changed"] = changed
    stats["dry_run"] = dry_run
    stats["reverse"] = reverse
    return stats

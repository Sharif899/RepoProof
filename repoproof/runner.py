"""Sandboxed fixture test execution.

Commands are executed without a shell, from an allowlist of python, ruby
and node test invocations, inside a disposable copy of the fixture, with a
scrubbed environment, a timeout and a hard output cap. This is process
isolation for trusted synthetic fixtures, not a security boundary against
hostile code: there is no container or syscall filter here, and callers
must not run untrusted repositories through it.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .patching import PatchError, apply_patch

__all__ = [
    "RunnerError",
    "RunResult",
    "validate_command",
    "scrubbed_env",
    "copy_fixture",
    "run_command",
    "run_tests",
    "evaluate_patch",
    "evaluate_case",
]

ALLOWED_EXECUTABLES = {"python", "python3", "ruby", "node"}
_DENIED_ENV_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
                       "CREDENTIAL", "AUTH", "SESSION", "COOKIE", "PRIVATE")
_IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "node_modules",
                                 ".pytest_cache", ".venv", "venv")


class RunnerError(ValueError):
    """Raised when a command or fixture is not allowed."""


@dataclass
class RunResult:
    command: list[str]
    exit_code: int | None
    passed: bool
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    timed_out: bool = False
    truncated: bool = False
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _is_script_arg(arg: str, suffixes: tuple[str, ...]) -> bool:
    if arg.startswith("-") or "://" in arg:
        return False
    if Path(arg).is_absolute() or ".." in Path(arg).parts:
        return False
    return arg.endswith(suffixes)


def validate_command(command) -> list[str]:
    """Validate an allowlisted test command and return it as a list."""
    if isinstance(command, str) or not isinstance(command, (list, tuple)):
        raise RunnerError("command must be a list of strings, not a shell string")
    cmd = [str(part) for part in command]
    if not cmd:
        raise RunnerError("command is empty")
    exe = Path(cmd[0]).name
    if exe not in ALLOWED_EXECUTABLES:
        raise RunnerError(f"executable not allowlisted: {exe!r}")
    for arg in cmd[1:]:
        if any(token in arg for token in (";", "&&", "||", "`", "$(", "\n", "\x00")):
            raise RunnerError(f"shell metacharacters are not allowed: {arg!r}")
    args = cmd[1:]
    if exe in ("python", "python3"):
        if args[:2] in (["-m", "unittest"], ["-m", "pytest"]):
            rest = args[2:]
            if any(a in ("-c", "--collect-only") or a.startswith("--rootdir")
                   for a in rest):
                raise RunnerError(f"python flag not allowlisted in {cmd!r}")
        elif args and _is_script_arg(args[0], (".py",)):
            if any(a.startswith("-") for a in args[1:]):
                raise RunnerError("flags after a python test script are not allowlisted")
        else:
            raise RunnerError(
                "python commands must be -m unittest, -m pytest or a .py test script"
            )
    elif exe == "ruby":
        rest = list(args)
        while rest and rest[0] in ("-Ilib", "-Itest", "-I.", "-w"):
            rest.pop(0)
        if rest and rest[0].startswith("-I") and ".." not in rest[0]:
            rest.pop(0)
        if not rest or not _is_script_arg(rest[0], (".rb",)):
            raise RunnerError("ruby commands must run a .rb test script")
        if any(a.startswith("-") for a in rest[1:]):
            raise RunnerError("flags after a ruby test script are not allowlisted")
    elif exe == "node":
        rest = list(args)
        if rest and rest[0] == "--test":
            rest.pop(0)
            if not rest:
                raise RunnerError("node --test needs a test file")
        if not rest or not _is_script_arg(rest[0], (".js", ".mjs", ".cjs")):
            raise RunnerError("node commands must run a .js, .mjs or .cjs test script")
        if any(a.startswith("-") for a in rest[1:]):
            raise RunnerError("flags after a node test script are not allowlisted")
    return cmd


def scrubbed_env(workdir: str | Path, extra: dict | None = None) -> dict[str, str]:
    """Build the minimal environment handed to test processes."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(workdir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "CI": "true",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONPATH": str(workdir),
        "NODE_ENV": "test",
        "NO_COLOR": "1",
        "TERM": "dumb",
    }
    for key, value in (extra or {}).items():
        upper = str(key).upper()
        if any(marker in upper for marker in _DENIED_ENV_MARKERS):
            raise RunnerError(f"environment variable is not allowed: {key}")
        if upper in ("PATH", "HOME", "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
                     "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "RUBYOPT",
                     "PYTHONSTARTUP", "BASH_ENV"):
            raise RunnerError(f"environment variable is reserved: {key}")
        env[str(key)] = str(value)
    return env


def copy_fixture(source: str | Path, destination: str | Path) -> Path:
    """Copy a fixture tree, rejecting symlinks that escape the source."""
    src = Path(source)
    dst = Path(destination)
    if not src.is_dir():
        raise RunnerError(f"fixture is not a directory: {source}")
    for path in src.rglob("*"):
        if path.is_symlink():
            resolved = path.resolve()
            if src.resolve() not in (resolved, *resolved.parents):
                raise RunnerError(f"fixture symlink escapes fixture: {path}")
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=_IGNORE, symlinks=False)
    return dst


def _cap(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit] + "\n[output truncated]", True


def run_command(command, workdir: str | Path, *, timeout: float = 30.0,
                output_cap: int = 20000, env_extra: dict | None = None) -> RunResult:
    """Run one allowlisted command inside *workdir*."""
    cmd = validate_command(command)
    work = Path(workdir)
    if not work.is_dir():
        raise RunnerError(f"workdir is not a directory: {workdir}")
    if timeout <= 0:
        raise RunnerError("timeout must be positive")
    executable = shutil.which(cmd[0])
    started = time.monotonic()
    if executable is None:
        return RunResult(cmd, None, False, duration_seconds=0.0,
                         error=f"interpreter not found: {cmd[0]}")
    process = subprocess.Popen(
        [executable, *cmd[1:]],
        cwd=str(work),
        env=scrubbed_env(work, env_extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        stdout, stderr = process.communicate()
    duration = time.monotonic() - started
    stdout, cut_out = _cap(stdout or "", output_cap)
    stderr, cut_err = _cap(stderr or "", output_cap)
    exit_code = None if timed_out else process.returncode
    return RunResult(
        command=cmd,
        exit_code=exit_code,
        passed=(exit_code == 0 and not timed_out),
        stdout=stdout,
        stderr=stderr,
        duration_seconds=round(duration, 4),
        timed_out=timed_out,
        truncated=cut_out or cut_err,
        error="timed out" if timed_out else None,
    )


def run_tests(commands, workdir: str | Path, **kwargs) -> list[dict]:
    """Run every command and return JSON ready result dicts."""
    return [run_command(cmd, workdir, **kwargs).to_dict() for cmd in commands]


@dataclass
class _Phase:
    fail_to_pass: list[dict] = field(default_factory=list)
    pass_to_pass: list[dict] = field(default_factory=list)


def _normalise_commands(value, label: str) -> list[list[str]]:
    if not value:
        return []
    # Accept a single command such as ["python3", "test_x.py"].
    if isinstance(value, (list, tuple)) and value and isinstance(value[0], str):
        return [validate_command(list(value))]
    commands = []
    for item in value:
        commands.append(validate_command(item))
    if label == "fail_to_pass" and not commands:
        raise RunnerError("at least one FAIL_TO_PASS command is required")
    return commands


def evaluate_patch(fixture_dir: str | Path, patch_text: str,
                   fail_to_pass, pass_to_pass=(), *,
                   timeout: float = 30.0, reruns: int = 1,
                   output_cap: int = 20000) -> dict:
    """Evaluate a patch against a fixture directory.

    Runs FAIL_TO_PASS and PASS_TO_PASS commands before the patch, applies
    the patch to a fresh copy, then runs them again. ``reruns`` is the
    number of extra after patch repetitions used for flaky detection.
    A case resolves only when every FAIL_TO_PASS command fails before and
    passes after, every PASS_TO_PASS command passes on both sides, and no
    after result flips between repetitions.
    """
    if reruns < 0:
        raise RunnerError("reruns must be zero or more")
    f2p = _normalise_commands(fail_to_pass, "fail_to_pass")
    if not f2p:
        raise RunnerError("at least one FAIL_TO_PASS command is required")
    p2p = _normalise_commands(pass_to_pass, "pass_to_pass")
    source = Path(fixture_dir)
    if not source.is_dir():
        raise RunnerError(f"fixture is not a directory: {fixture_dir}")

    with tempfile.TemporaryDirectory(prefix="repoproof") as tmp:
        before_dir = copy_fixture(source, Path(tmp) / "before")
        before = _Phase(run_tests(f2p, before_dir, timeout=timeout,
                                  output_cap=output_cap),
                        run_tests(p2p, before_dir, timeout=timeout,
                                  output_cap=output_cap))
        after_dir = copy_fixture(source, Path(tmp) / "after")
        try:
            stats = apply_patch(after_dir, patch_text)
            patch_error = None
        except PatchError as exc:
            stats = None
            patch_error = str(exc)
        after_runs: list[_Phase] = []
        if patch_error is None:
            for _ in range(1 + reruns):
                after_runs.append(_Phase(
                    run_tests(f2p, after_dir, timeout=timeout, output_cap=output_cap),
                    run_tests(p2p, after_dir, timeout=timeout, output_cap=output_cap),
                ))

    interpreter_missing = any(
        result.get("error", "") and "interpreter not found" in str(result["error"])
        for phase in [before, *after_runs]
        for result in phase.fail_to_pass + phase.pass_to_pass
    )
    flaky: list[list[str]] = []
    if len(after_runs) > 1:
        for group in ("fail_to_pass", "pass_to_pass"):
            for index, command in enumerate(f2p if group == "fail_to_pass" else p2p):
                outcomes = {getattr(run, group)[index]["passed"] for run in after_runs}
                if len(outcomes) > 1:
                    flaky.append(command)

    after = after_runs[0] if after_runs else _Phase()
    f2p_before_failed = all(not r["passed"] for r in before.fail_to_pass)
    f2p_after_passed = bool(after.fail_to_pass) and all(
        r["passed"] for r in after.fail_to_pass)
    p2p_before_passed = all(r["passed"] for r in before.pass_to_pass)
    p2p_after_passed = all(r["passed"] for r in after.pass_to_pass)
    resolved = bool(
        patch_error is None and f2p_before_failed and f2p_after_passed
        and p2p_before_passed and p2p_after_passed and not flaky
        and not interpreter_missing
    )
    if patch_error:
        status = "patch_error"
    elif interpreter_missing:
        status = "interpreter_missing"
    elif flaky:
        status = "flaky"
    elif resolved:
        status = "resolved"
    elif not f2p_before_failed:
        status = "invalid_before"
    elif not p2p_before_passed:
        status = "invalid_pass_to_pass_before"
    elif not f2p_after_passed:
        status = "fail_to_pass_still_failing"
    else:
        status = "pass_to_pass_regression"

    return {
        "resolved": resolved,
        "status": status,
        "patch_error": patch_error,
        "patch_stats": stats,
        "flaky_commands": flaky,
        "checks": {
            "fail_to_pass_failed_before": f2p_before_failed,
            "fail_to_pass_passed_after": f2p_after_passed,
            "pass_to_pass_passed_before": p2p_before_passed,
            "pass_to_pass_passed_after": p2p_after_passed,
        },
        "before": {"fail_to_pass": before.fail_to_pass,
                   "pass_to_pass": before.pass_to_pass},
        "after": {"fail_to_pass": after.fail_to_pass,
                  "pass_to_pass": after.pass_to_pass},
        "after_reruns": [
            {"fail_to_pass": run.fail_to_pass, "pass_to_pass": run.pass_to_pass}
            for run in after_runs[1:]
        ],
    }


def evaluate_case(case: dict, patch_text: str | None = None, **kwargs) -> dict:
    """Materialise a dataset case fixture and evaluate a patch for it.

    The case dict follows the shape produced by ``datasets.get_cases``.
    """
    from .datasets import materialize_case

    with tempfile.TemporaryDirectory(prefix="repoproofcase") as tmp:
        fixture = materialize_case(case, Path(tmp) / "fixture")
        result = evaluate_patch(
            fixture,
            patch_text if patch_text is not None else case["patch"],
            case["fail_to_pass"],
            case.get("pass_to_pass", ()),
            **kwargs,
        )
    result["case_id"] = case.get("id")
    result["language"] = case.get("language")
    return result

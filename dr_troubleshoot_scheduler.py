#!/usr/bin/env python3
"""Safe scheduling and storage lifecycle helpers for the collector.

This module intentionally uses only the Python standard library.  It owns only
the marked crontab block for this collector installation and never rewrites
unrelated crontab entries.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Mapping, Protocol, Sequence, TextIO

try:
    import fcntl
except ImportError:  # pragma: no cover - supported collector platforms provide it
    fcntl = None  # type: ignore[assignment]


DEFAULT_SCHEDULE_HOURS = 3
DEFAULT_RETAIN_HOURS = 72.0
DEFAULT_MAX_STORAGE_GIB = 10.0
DEFAULT_MIN_FREE_GIB = 2.0
SCHEDULER_LOG_MAX_BYTES = 2 * 1024 * 1024
SCHEDULER_LOG_KEEP_BYTES = 1024 * 1024
_CRON_LABEL = "DATAROBOT TROUBLESHOOT COLLECTOR"


class SchedulerError(RuntimeError):
    """Raised when scheduler state cannot be inspected or changed safely."""


class ScheduledRunAlreadyActive(SchedulerError):
    """Raised when another scheduled collector invocation owns the run lock."""


class DiskUsageResult(Protocol):
    free: int


@dataclass(frozen=True)
class StoragePruneReport:
    removed_sets: tuple[str, ...]
    remaining_bytes: int
    free_bytes: int


def default_state_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Return the XDG-compatible owner state directory used by default."""
    values = os.environ if environ is None else environ
    xdg_state = values.get("XDG_STATE_HOME", "").strip()
    if xdg_state:
        root = Path(xdg_state).expanduser()
    else:
        home = values.get("HOME", "").strip()
        root = (Path(home).expanduser() if home else Path.home()) / ".local" / "state"
    return root / "datarobot" / "troubleshoot-collector"


def default_config_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Return the XDG-compatible owner configuration directory."""
    values = os.environ if environ is None else environ
    xdg_config = values.get("XDG_CONFIG_HOME", "").strip()
    if xdg_config:
        root = Path(xdg_config).expanduser()
    else:
        home = values.get("HOME", "").strip()
        root = (Path(home).expanduser() if home else Path.home()) / ".config"
    return root / "datarobot" / "troubleshoot-collector"


def installation_id(script_path: Path) -> str:
    resolved = str(script_path.expanduser().resolve()).encode("utf-8")
    return hashlib.sha256(resolved).hexdigest()[:12]


def installation_config_dir(script_path: Path) -> Path:
    return default_config_dir() / "installations" / installation_id(script_path)


def managed_privacy_key_path(script_path: Path) -> Path:
    return installation_config_dir(script_path) / "privacy.key"


def prompt_state_path(script_path: Path) -> Path:
    return installation_config_dir(script_path) / "first-run-prompt.json"


def managed_run_config_path(script_path: Path) -> Path:
    return installation_config_dir(script_path) / "scheduled-run.json"


def write_scheduled_arguments(path: Path, arguments: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        path.parent.chmod(0o700)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(
            {"format_version": 1, "arguments": list(map(str, arguments))},
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    temporary.chmod(0o600)
    temporary.replace(path)


def read_scheduled_arguments(path: Path) -> list[str]:
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise SchedulerError(
                f"Scheduled-run config must not be accessible by group/other users: {path}"
            )
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SchedulerError(f"Scheduled-run config does not exist: {path}") from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SchedulerError(f"Could not read scheduled-run config {path}: {exc}") from exc
    if payload.get("format_version") != 1:
        raise SchedulerError(f"Unsupported scheduled-run config version in {path}.")
    arguments = payload.get("arguments")
    if not isinstance(arguments, list) or not all(
        isinstance(item, str) for item in arguments
    ):
        raise SchedulerError(f"Scheduled-run config has invalid arguments in {path}.")
    return arguments


def schedule_minute(hostname: str | None = None) -> int:
    """Spread fleet jobs deterministically across minutes 5 through 54."""
    host = hostname if hostname is not None else socket.gethostname()
    digest = hashlib.sha256(host.encode("utf-8", errors="replace")).digest()
    return 5 + int.from_bytes(digest[:2], "big") % 50


def cron_markers(script_path: Path) -> tuple[str, str]:
    suffix = installation_id(script_path)
    return (
        f"# BEGIN {_CRON_LABEL} {suffix}",
        f"# END {_CRON_LABEL} {suffix}",
    )


def _safe_cron_value(value: str) -> str:
    if "\n" in value or "\r" in value or "\x00" in value:
        raise SchedulerError("Cron values cannot contain newlines or NUL bytes.")
    # Cron treats an unescaped percent as a command delimiter, even in quotes.
    return shlex.quote(value).replace("%", r"\%")


def _scheduled_path(values: Mapping[str, str]) -> str:
    """Keep cron PATH short while preserving resolved collection executables."""
    source_path = values.get(
        "PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    )
    directories: list[str] = []
    for executable in (values.get("PYTHON_BIN", "python3"), "kubectl", "helm"):
        resolved = shutil.which(executable, path=source_path)
        if resolved:
            directories.append(str(Path(resolved).parent))
    directories.extend(
        ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    )
    return os.pathsep.join(dict.fromkeys(directories))


def build_cron_block(
    *,
    script_path: Path,
    output_dir: Path,
    command_args: Sequence[str],
    schedule_hours: int = DEFAULT_SCHEDULE_HOURS,
    environ: Mapping[str, str] | None = None,
    hostname: str | None = None,
) -> str:
    """Render the complete, installation-specific managed crontab block."""
    if schedule_hours not in {1, 2, 3, 4, 6, 8, 12, 24}:
        raise SchedulerError(
            "Schedule hours must be one of 1, 2, 3, 4, 6, 8, 12, or 24."
        )
    values = os.environ if environ is None else environ
    script = script_path.expanduser().resolve()
    output = output_dir.expanduser().resolve()
    log_path = output / "collector-logs" / "scheduler.log"
    env_tokens = [
        "/usr/bin/env",
        f"PATH={_scheduled_path(values)}",
    ]
    python_bin = values.get("PYTHON_BIN", "").strip()
    if python_bin:
        env_tokens.append(f"PYTHON_BIN={python_bin}")
    kubeconfig = values.get("KUBECONFIG", "").strip()
    if kubeconfig:
        resolved_kubeconfig = os.pathsep.join(
            str(Path(item).expanduser().resolve())
            for item in kubeconfig.split(os.pathsep)
            if item
        )
        env_tokens.append(f"KUBECONFIG={resolved_kubeconfig}")
    command_tokens = [*env_tokens, str(script), *map(str, command_args)]
    rendered_command = " ".join(_safe_cron_value(token) for token in command_tokens)
    begin, end = cron_markers(script)
    hour_field = "*" if schedule_hours == 1 else f"*/{schedule_hours}"
    return "\n".join(
        [
            begin,
            "# Managed by run_troubleshoot_collector.sh; edit with its scheduler commands.",
            (
                f"{schedule_minute(hostname)} {hour_field} * * * "
                f"umask 077; /bin/mkdir -p {_safe_cron_value(str(log_path.parent))} && "
                f"{rendered_command} >> {_safe_cron_value(str(log_path))} 2>&1"
            ),
            end,
        ]
    )


def _run_crontab(
    argv: Sequence[str],
    *,
    input_text: str | None,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> subprocess.CompletedProcess[str]:
    try:
        return runner(
            list(argv),
            input=input_text,
            text=True,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise SchedulerError(
            "crontab was not found. Install a cron implementation or run the collector manually."
        ) from exc


def read_crontab(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    result = _run_crontab(["crontab", "-l"], input_text=None, runner=runner)
    if result.returncode == 0:
        return result.stdout
    if (
        result.returncode == 1
        and not result.stdout.strip()
        and (
            not result.stderr.strip()
            or "no crontab" in result.stderr.casefold()
        )
    ):
        return ""
    detail = result.stderr.strip() or f"exit status {result.returncode}"
    raise SchedulerError(f"Could not read the current user crontab: {detail}")


def remove_managed_block(crontab: str, script_path: Path) -> tuple[str, bool]:
    """Remove this installation's block while preserving every other line."""
    begin, end = cron_markers(script_path)
    lines = crontab.splitlines()
    output: list[str] = []
    found = False
    inside = False
    for line in lines:
        if line == begin:
            if inside:
                raise SchedulerError("The managed crontab block is malformed.")
            inside = True
            found = True
            continue
        if line == end:
            if not inside:
                raise SchedulerError("The managed crontab block is malformed.")
            inside = False
            continue
        if not inside:
            output.append(line)
    if inside:
        raise SchedulerError("The managed crontab block is missing its end marker.")
    rendered = "\n".join(output).rstrip()
    return ((rendered + "\n") if rendered else "", found)


def install_cron(
    block: str,
    script_path: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> bool:
    current = read_crontab(runner=runner)
    without_old, _ = remove_managed_block(current, script_path)
    updated = (
        (without_old.rstrip() + "\n\n" if without_old.strip() else "")
        + block
        + "\n"
    )
    if current.rstrip() == updated.rstrip():
        return False
    result = _run_crontab(["crontab", "-"], input_text=updated, runner=runner)
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise SchedulerError(f"Could not install the collector cron entry: {detail}")
    return True


def remove_cron(
    script_path: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> bool:
    current = read_crontab(runner=runner)
    updated, found = remove_managed_block(current, script_path)
    if not found:
        return False
    result = _run_crontab(["crontab", "-"], input_text=updated, runner=runner)
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise SchedulerError(f"Could not remove the collector cron entry: {detail}")
    return True


def installed_cron_block(
    script_path: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str | None:
    current = read_crontab(runner=runner)
    begin, end = cron_markers(script_path)
    lines = current.splitlines()
    try:
        start = lines.index(begin)
    except ValueError:
        return None
    try:
        finish = lines.index(end, start + 1)
    except ValueError as exc:
        raise SchedulerError(
            "The managed crontab block is missing its end marker."
        ) from exc
    return "\n".join(lines[start : finish + 1])


def write_prompt_state(script_path: Path, answer: str) -> None:
    path = prompt_state_path(script_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        path.parent.chmod(0o700)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(
            {"answer": answer, "recorded_at_epoch": int(time.time())},
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    temporary.chmod(0o600)
    temporary.replace(path)


def prompt_was_answered(script_path: Path) -> bool:
    return prompt_state_path(script_path).is_file()


def rotate_scheduler_log(output_dir: Path) -> None:
    path = output_dir / "collector-logs" / "scheduler.log"
    try:
        if not path.is_file() or path.stat().st_size <= SCHEDULER_LOG_MAX_BYTES:
            return
        with path.open("rb") as handle:
            handle.seek(-SCHEDULER_LOG_KEEP_BYTES, os.SEEK_END)
            tail = handle.read()
        newline = tail.find(b"\n")
        if newline >= 0:
            tail = tail[newline + 1 :]
        with path.open("wb") as handle:
            handle.write(b"[scheduler log truncated]\n")
            handle.write(tail)
        path.chmod(0o600)
    except FileNotFoundError:
        return


def _artifact_stamp(path: Path, output_dir: Path) -> str | None:
    if path.parent == output_dir and path.name.startswith("snapshot-"):
        return path.name[len("snapshot-") :]
    if path.parent == output_dir and path.name.startswith("dr-troubleshoot-"):
        suffixes = ("-status-configs.zip", "-combined-logs.zip")
        for suffix in suffixes:
            if path.name.endswith(suffix):
                return path.name[len("dr-troubleshoot-") : -len(suffix)]
    collector_logs = output_dir / "collector-logs"
    if path.parent == collector_logs and path.name.startswith("dr-troubleshoot-"):
        suffix = "-collector.log"
        if path.name.endswith(suffix):
            return path.name[len("dr-troubleshoot-") : -len(suffix)]
    return None


def artifact_groups(output_dir: Path) -> dict[str, list[Path]]:
    groups: dict[str, list[Path]] = {}
    candidates: list[Path] = []
    if output_dir.is_dir():
        candidates.extend(output_dir.iterdir())
    collector_logs = output_dir / "collector-logs"
    if collector_logs.is_dir():
        candidates.extend(collector_logs.iterdir())
    for path in candidates:
        stamp = _artifact_stamp(path, output_dir)
        if stamp:
            groups.setdefault(stamp, []).append(path)
    return groups


def _path_size(path: Path) -> int:
    try:
        if path.is_symlink():
            return path.lstat().st_size
        if path.is_file():
            return path.stat().st_size
        if path.is_dir():
            return sum(_path_size(child) for child in path.iterdir())
    except FileNotFoundError:
        return 0
    return 0


def output_storage_bytes(output_dir: Path) -> int:
    if not output_dir.is_dir():
        return 0
    return sum(_path_size(path) for path in output_dir.iterdir())


def _group_mtime(paths: Sequence[Path]) -> float:
    mtimes: list[float] = []
    for path in paths:
        try:
            mtimes.append(path.lstat().st_mtime)
        except FileNotFoundError:
            pass
    return max(mtimes, default=0.0)


def _group_is_active(paths: Sequence[Path]) -> bool:
    snapshot_dirs = [
        path
        for path in paths
        if path.is_dir() and path.name.startswith("snapshot-")
    ]
    for snapshot_dir in snapshot_dirs:
        marker = snapshot_dir / ".collection-in-progress"
        if not marker.is_file():
            continue
        try:
            payload = json.loads(marker.read_text(encoding="utf-8"))
            pid = int(payload["pid"])
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except (KeyError, TypeError, ValueError, json.JSONDecodeError, OSError):
            # A marker that cannot be verified is protected. It is safer to leave
            # a stale set for manual review than to remove a live collection.
            return True
        else:
            return True
    return False


def _remove_path(path: Path) -> None:
    try:
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)
    except FileNotFoundError:
        pass


def prune_collector_outputs(
    output_dir: Path,
    *,
    retain_seconds: int,
    max_storage_bytes: int,
    min_free_bytes: int = 0,
    protected_stamps: Sequence[str] = (),
    now: float | None = None,
    disk_usage: Callable[[Path], DiskUsageResult] = shutil.disk_usage,
) -> StoragePruneReport:
    """Prune whole snapshot artifact sets by age, size, and free-space pressure."""
    protected = set(protected_stamps)
    removed: list[str] = []
    groups = artifact_groups(output_dir)
    cutoff = (time.time() if now is None else now) - retain_seconds

    if retain_seconds > 0:
        for stamp, paths in sorted(
            groups.items(), key=lambda item: _group_mtime(item[1])
        ):
            if (
                stamp in protected
                or _group_is_active(paths)
                or _group_mtime(paths) >= cutoff
            ):
                continue
            for path in paths:
                _remove_path(path)
            removed.append(stamp)

    def current_free() -> int:
        return int(disk_usage(output_dir).free)

    groups = artifact_groups(output_dir)
    while True:
        used = output_storage_bytes(output_dir)
        free = current_free()
        over_cap = max_storage_bytes > 0 and used > max_storage_bytes
        low_free = min_free_bytes > 0 and free < min_free_bytes
        if not over_cap and not low_free:
            break
        candidates = [
            (stamp, paths)
            for stamp, paths in groups.items()
            if stamp not in protected
            and stamp not in removed
            and not _group_is_active(paths)
        ]
        if not candidates:
            break
        stamp, paths = min(candidates, key=lambda item: _group_mtime(item[1]))
        for path in paths:
            _remove_path(path)
        removed.append(stamp)
        groups.pop(stamp, None)

    return StoragePruneReport(
        removed_sets=tuple(removed),
        remaining_bytes=output_storage_bytes(output_dir),
        free_bytes=current_free(),
    )


@contextlib.contextmanager
def scheduled_run_lock(output_dir: Path) -> Iterator[None]:
    """Hold a non-blocking, owner-only advisory lock for one scheduled run."""
    if fcntl is None:
        raise SchedulerError("Scheduled-run locking requires fcntl on Linux or macOS.")
    lock_path = output_dir / ".scheduled-run.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle: TextIO = lock_path.open("a+", encoding="utf-8")
    with contextlib.suppress(OSError):
        lock_path.chmod(0o600)
    try:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ScheduledRunAlreadyActive(
                f"Another scheduled collector run is active (lock: {lock_path})."
            ) from exc
        handle.seek(0)
        handle.truncate()
        handle.write(f"pid={os.getpid()} started={int(time.time())}\n")
        handle.flush()
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()

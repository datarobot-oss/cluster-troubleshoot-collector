#!/usr/bin/env python3
"""
Collect read-only DataRobot/Kubernetes troubleshooting snapshots.

Main logic:
  1. Parse CLI options such as namespace, log window, output directory,
     parallelism, snapshot duration, and snapshot interval.
     If --dry-run is set, print the plan and exit without creating files or
     running kubectl/helm.
  2. Refuse unsafe commands before execution. This collector is intentionally
     read-only: it does not restart, delete, exec/login, follow logs, patch,
     scale, apply, or run mutating Helm operations.
  3. For each snapshot, run status/config commands and bounded log collection
     concurrently with asyncio, limited by --parallel.
  4. Print compact phase milestones and failures by default. Use --verbose for
     the complete START, RUNNING, DONE, SKIPPED, FAILED, and TIMEOUT stream.
  5. Write command outputs to files, apply local privacy processing, generate
     profiling summaries, and zip only sanitized evidence. Log analysis is a
     separate DataRobot Support workflow and is never invoked by this collector.

Data collected:
  - Pods sorted by creation time for all namespaces and the target namespace.
  - Target namespace pod JSON, non-running pods, pod descriptions, jobs, and
    recent events/warnings.
  - cert-manager Issuers, ClusterIssuers, Certificates, CertificateRequests,
    Orders, and Challenges across all namespaces.
  - Target namespace service accounts rendered as Kubernetes identities.
  - Helm release list for the namespace, selected newest release, release
    history, and `helm get values` output for the selected release.
  - Namespace list, ingress-nginx deployment status, and cluster-info dump.
  - Current logs for target namespace pods, previous logs for restarted
    containers, plain per-container .log files, dr-job log excerpts, and
    regex-based issue matches.

Output:
  - dr-troubleshoot-<timestamp>-status-configs.zip
      Privacy-processed status/config command files, cluster-state dump
      metadata, privacy_manifest.json, and other status/config evidence.
  - dr-troubleshoot-<timestamp>-combined-logs.zip
      Sanitized container-logs/<pod-name>/<container>.log,
      combined_logs.txt, issue_matches.txt, dr_job_logs.txt, pod/log metadata,
      and privacy_manifest.json. Strict mode omits duplicate cluster-state logs
      and reduces application logs to diagnostic signal excerpts.
  - snapshot-<timestamp>/profiling/
      Profiling summaries are kept beside the archive source directories and
      are intentionally not included in the zip archives.
  - collector-logs/dr-troubleshoot-<timestamp>-collector.log
      Privacy-processed collector execution log kept outside the evidence
      archives.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import json
import math
import os
import re
import shlex
import shutil
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence, TextIO

COLLECTOR_DIR = Path(__file__).resolve().parent
if str(COLLECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(COLLECTOR_DIR))

from dr_troubleshoot_common import (
    ConfigurationError,
    iso_now,
    load_env_file,
    shorten_text,
    zip_directory,
)
from dr_troubleshoot_privacy import (
    PRIVACY_POLICY_VERSION,
    SUPPORTED_NETWORK_PRIVACY_POLICIES,
    SUPPORTED_PRIVACY_MODES,
    PrivacyContext,
    PrivacyError,
    apply_privacy_to_collector_output,
    load_or_create_privacy_key,
    load_redaction_literals,
)


MAX_LOG_SECONDS = 12 * 60 * 60
DEFAULT_LOG_LIMIT_BYTES = 50 * 1024 * 1024
DEFAULT_ISSUE_REGEX = r"(?i)error|exception|failed|traceback|panic|crashloop|imagepullbackoff"
ALLOWED_COMMAND_EXECUTABLES = frozenset({"helm", "kubectl"})
FORBIDDEN_COMMAND_PATTERNS = [
    re.compile(
        r"\bkubectl\s+(?:"
        r"rollout\s+restart|delete|exec|attach|port-forward|apply|patch|replace|"
        r"scale|cordon|uncordon|drain|taint|label|annotate|create|run|edit|set"
        r")\b"
    ),
    re.compile(r"\bkubectl\s+logs\b[^\n;|&]*(?:\s-f\b|\s--follow\b)"),
    re.compile(r"\bkubectl\s+(?:cp|proxy)\b"),
    re.compile(r"\bhelm\s+(?:install|upgrade|rollback|uninstall|delete|repo\s+update)\b"),
    re.compile(r"\bwhile\s+true\b"),
    re.compile(r"\b(?:--stdin|--tty|-it)\b"),
]


@dataclass(frozen=True)
class CommandSpec:
    name: str
    command: str
    timeout_seconds: int


@dataclass(frozen=True)
class CommandResult:
    name: str
    command: str
    started_at: str
    finished_at: str
    duration_seconds: float
    returncode: int | None
    timed_out: bool
    stdout: str
    stderr: str


@dataclass(frozen=True)
class LogTask:
    label: str
    pod: str
    container: str | None
    mode: str
    command: str


class UnsafeCommandError(RuntimeError):
    pass


class ProgressReporter:
    COMPACT_EVENTS = {"SNAPSHOT", "PROFILE", "ARCHIVE", "PRIVACY", "READY"}
    ERROR_EVENTS = {"FAILED", "TIMEOUT"}

    def __init__(
        self,
        *,
        terminal_mode: str,
        status_interval: int,
        log_path: Path | None,
        log_transform: Callable[[str], str] | None = None,
        command_length: int = 180,
    ) -> None:
        self.terminal_mode = terminal_mode
        self.status_interval = status_interval
        self.log_path = log_path
        self.log_transform = log_transform
        self.command_length = command_length
        self.output_stream: TextIO = sys.stdout
        self.error_stream: TextIO = sys.stderr
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self.log_path.write_text("", encoding="utf-8")

    def _protect(self, text: str) -> str:
        return self.log_transform(text) if self.log_transform else text

    def write_block(self, text: str, *, terminal: bool = False) -> None:
        protected = self._protect(text)
        if terminal:
            print(protected, file=self.output_stream, flush=True)
        if self.log_path:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(protected.rstrip("\n") + "\n")

    def _compact_line(
        self,
        event: str,
        name: str,
        *,
        elapsed_seconds: float | None,
        returncode: int | None,
        timed_out: bool | None,
        extra: str | None,
    ) -> str:
        labels = {
            "SNAPSHOT": "STARTING",
            "PROFILE": "COLLECTED",
            "ARCHIVE": "PACKAGING",
            "PRIVACY": "PRIVACY",
            "READY": "READY",
        }
        parts = [f"[{iso_now()}]", labels.get(event, event), name]
        if elapsed_seconds is not None:
            parts.append(f"elapsed={elapsed_seconds:.1f}s")
        if returncode is not None:
            parts.append(f"rc={returncode}")
        if timed_out:
            parts.append("timed_out=true")
        if extra and event in {"PROFILE", "READY", "FAILED", "TIMEOUT"}:
            parts.append(shorten_text(extra, 180))
        if event in self.ERROR_EVENTS and self.log_path:
            parts.append(f"details={self.log_path}")
        return " ".join(parts)

    def emit(
        self,
        event: str,
        name: str,
        *,
        command: str | None = None,
        elapsed_seconds: float | None = None,
        returncode: int | None = None,
        timed_out: bool | None = None,
        extra: str | None = None,
    ) -> None:
        parts = [f"[{iso_now()}]", f"{event:<8}", name]
        if elapsed_seconds is not None:
            parts.append(f"elapsed={elapsed_seconds:.1f}s")
        if returncode is not None:
            parts.append(f"rc={returncode}")
        if timed_out is not None:
            parts.append(f"timed_out={str(timed_out).lower()}")
        if extra:
            parts.append(extra)
        if command:
            parts.append(f"command={shorten_text(command, self.command_length)!r}")
        line = " ".join(parts)
        line = self._protect(line)

        if self.terminal_mode == "verbose":
            stream = (
                self.error_stream
                if event in self.ERROR_EVENTS
                else self.output_stream
            )
            print(line, file=stream, flush=True)
        elif event in self.ERROR_EVENTS:
            print(
                self._protect(
                    self._compact_line(
                        event,
                        name,
                        elapsed_seconds=elapsed_seconds,
                        returncode=returncode,
                        timed_out=timed_out,
                        extra=extra,
                    )
                ),
                file=self.error_stream,
                flush=True,
            )
        elif self.terminal_mode == "compact" and event in self.COMPACT_EVENTS:
            print(
                self._protect(
                    self._compact_line(
                        event,
                        name,
                        elapsed_seconds=elapsed_seconds,
                        returncode=returncode,
                        timed_out=timed_out,
                        extra=extra,
                    )
                ),
                file=self.output_stream,
                flush=True,
            )
        if self.log_path:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")


def parse_duration(value: str) -> int:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)([smhd]?)\s*", value)
    if not match:
        raise argparse.ArgumentTypeError(
            f"invalid duration {value!r}; use values like 30m, 4h, 1d"
        )
    amount = float(match.group(1))
    unit = match.group(2) or "s"
    multiplier = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    seconds = int(amount * multiplier)
    if seconds <= 0:
        raise argparse.ArgumentTypeError("duration must be greater than zero")
    return seconds


def parse_bool_env(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "y", "on"}:
        return True
    if normalized in {"0", "false", "no", "n", "off"}:
        return False
    raise SystemExit(
        f"{name} must be a boolean value such as true/false, yes/no, or 1/0."
    )


def parse_int_env(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    try:
        return int(value)
    except ValueError as exc:
        raise SystemExit(f"{name} must be an integer.") from exc


def duration_for_kubectl(seconds: int) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def utc_stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def safe_name(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._")
    return safe[:140] or "unnamed"


def parse_k8s_time(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def quote(value: str | Path) -> str:
    return shlex.quote(str(value))


def collect_only_command_argv(name: str, command: str) -> list[str]:
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        raise UnsafeCommandError(
            f"Refusing malformed collection command {name!r}: {exc}"
        ) from exc
    if not argv or argv[0] not in ALLOWED_COMMAND_EXECUTABLES:
        executable = argv[0] if argv else "<empty>"
        raise UnsafeCommandError(
            f"Refusing non-allowlisted executable for {name!r}: {executable}"
        )
    for pattern in FORBIDDEN_COMMAND_PATTERNS:
        if pattern.search(command):
            raise UnsafeCommandError(
                f"Refusing to run non-collection command {name!r}: {command}"
            )
    return argv


async def command_heartbeat(
    reporter: ProgressReporter | None,
    name: str,
    command: str,
    started_monotonic: float,
    stop_event: asyncio.Event,
) -> None:
    if reporter is None or reporter.status_interval <= 0:
        return

    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=reporter.status_interval)
        except asyncio.TimeoutError:
            reporter.emit(
                "RUNNING",
                name,
                command=command,
                elapsed_seconds=time.monotonic() - started_monotonic,
            )


async def run_command(
    name: str,
    command: str,
    timeout_seconds: int,
    reporter: ProgressReporter | None,
    nonzero_event_classifier: Callable[[str], str | None] | None = None,
) -> CommandResult:
    argv = collect_only_command_argv(name, command)
    started = dt.datetime.now(dt.timezone.utc)
    started_monotonic = time.monotonic()
    if reporter:
        reporter.emit(
            "START",
            name,
            command=command,
            extra=f"timeout={timeout_seconds}s",
        )
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )

    timed_out = False
    stop_event = asyncio.Event()
    heartbeat = asyncio.create_task(
        command_heartbeat(reporter, name, command, started_monotonic, stop_event)
    )
    communicate = asyncio.create_task(proc.communicate())
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            asyncio.shield(communicate), timeout=timeout_seconds
        )
    except asyncio.TimeoutError:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            proc.kill()
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                asyncio.shield(communicate), timeout=5
            )
        except asyncio.TimeoutError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                proc.kill()
            stdout_bytes, stderr_bytes = await communicate
    finally:
        stop_event.set()
        with contextlib.suppress(asyncio.CancelledError):
            await heartbeat

    finished = dt.datetime.now(dt.timezone.utc)
    stdout = stdout_bytes.decode("utf-8", errors="replace")
    stderr = stderr_bytes.decode("utf-8", errors="replace")
    if timed_out:
        stderr = (
            stderr
            + f"\n[TIMEOUT] Command exceeded {timeout_seconds} seconds and was stopped.\n"
        )

    duration_seconds = round((finished - started).total_seconds(), 3)
    if reporter:
        if timed_out:
            event = "TIMEOUT"
        elif proc.returncode == 0:
            event = "DONE"
        else:
            event = (
                nonzero_event_classifier(stderr)
                if nonzero_event_classifier is not None
                else None
            ) or "FAILED"
        reporter.emit(
            event,
            name,
            command=command,
            elapsed_seconds=duration_seconds,
            returncode=proc.returncode,
            timed_out=timed_out,
        )

    return CommandResult(
        name=name,
        command=command,
        started_at=started.isoformat(),
        finished_at=finished.isoformat(),
        duration_seconds=duration_seconds,
        returncode=proc.returncode,
        timed_out=timed_out,
        stdout=stdout,
        stderr=stderr,
    )


def write_command_file(path: Path, result: CommandResult) -> None:
    metadata = {
        "name": result.name,
        "command": result.command,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "duration_seconds": result.duration_seconds,
        "returncode": result.returncode,
        "timed_out": result.timed_out,
    }
    path.write_text(
        "\n".join(
            [
                "# Metadata",
                json.dumps(metadata, indent=2, sort_keys=True),
                "",
                "# STDOUT",
                result.stdout or "",
                "",
                "# STDERR",
                result.stderr or "",
            ]
        ),
        encoding="utf-8",
    )


async def collect_command(
    spec: CommandSpec,
    output_dir: Path,
    semaphore: asyncio.Semaphore,
    reporter: ProgressReporter,
) -> CommandResult:
    async with semaphore:
        result = await run_command(
            spec.name, spec.command, spec.timeout_seconds, reporter
        )
    write_command_file(output_dir / f"{safe_name(spec.name)}.txt", result)
    return result


def status_commands(args: argparse.Namespace, status_dir: Path) -> list[CommandSpec]:
    namespace = quote(args.namespace)
    core_namespace = quote(args.core_namespace)
    cluster_dump_dir = quote(status_dir / "cluster-state")

    return [
        CommandSpec(
            "pods_all_namespaces_sorted_by_creation_time",
            "kubectl get pods --all-namespaces --sort-by=.metadata.creationTimestamp -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "pods_namespace_sorted_by_creation_time",
            f"kubectl get pods -n {namespace} --sort-by=.metadata.creationTimestamp -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "pods_namespace_json",
            f"kubectl get pods -n {namespace} -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "pods_namespace_not_running",
            f"kubectl get pods -n {namespace} --field-selector=status.phase!=Running -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "cert_manager_resources_all_namespaces",
            "kubectl get Issuers,ClusterIssuers,Certificates,CertificateRequests,Orders,Challenges --all-namespaces -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "service_accounts_namespace",
            f"kubectl get sa -n {namespace} -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "namespaces",
            "kubectl get ns -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "events_namespace_sorted",
            f"kubectl get events -n {namespace} --sort-by=.lastTimestamp -o wide",
            args.command_timeout,
        ),
        CommandSpec(
            "events_namespace_warnings_sorted",
            f"kubectl get events -n {namespace} --field-selector type=Warning --sort-by=.lastTimestamp -o wide",
            args.command_timeout,
        ),
        CommandSpec(
            "describe_pods_namespace",
            f"kubectl describe pods -n {namespace}",
            args.describe_timeout,
        ),
        CommandSpec(
            "jobs_namespace",
            f"kubectl get jobs.batch -n {namespace} -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "ingress_nginx_deployments",
            "kubectl get deployments.apps -n ingress-nginx -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "cluster_info_dump",
            f"kubectl cluster-info dump -n {core_namespace} --output-directory={cluster_dump_dir}",
            args.cluster_dump_timeout,
        ),
    ]


def helm_list_namespace_command(args: argparse.Namespace) -> str:
    return f"helm list -n {quote(args.namespace)} --date --reverse -o json"


def helm_plan_commands(args: argparse.Namespace) -> list[CommandSpec]:
    namespace = quote(args.namespace)
    release = quote(args.release) if args.release else "<detected-latest-release>"
    return [
        CommandSpec(
            "helm_list_namespace",
            helm_list_namespace_command(args),
            args.command_timeout,
        ),
        CommandSpec(
            "helm_history_release",
            f"helm history {release} -n {namespace} -o json",
            args.command_timeout,
        ),
        CommandSpec(
            "helm_get_values_release",
            f"helm get values {release} -n {namespace} -o json",
            args.command_timeout,
        ),
    ]


def parse_helm_releases(stdout: str) -> list[dict]:
    try:
        data = json.loads(stdout or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def select_helm_release(
    args: argparse.Namespace, helm_list_result: CommandResult
) -> tuple[str | None, str, list[str]]:
    releases = parse_helm_releases(helm_list_result.stdout)
    release_names = [
        item.get("name", "")
        for item in releases
        if isinstance(item.get("name"), str) and item.get("name")
    ]
    if args.release:
        return args.release, "explicit --release", release_names
    if helm_list_result.returncode != 0:
        return None, "helm list failed", release_names
    if release_names:
        return release_names[0], "latest release from helm list --date --reverse", release_names
    return None, "no releases found in namespace", release_names


def write_skipped_file(path: Path, reason: str) -> None:
    path.write_text(f"Skipped: {reason}\n", encoding="utf-8")


def write_helm_selection_file(
    path: Path,
    *,
    namespace: str,
    selected_release: str | None,
    selection_reason: str,
    release_names: list[str],
) -> None:
    lines = [
        "Helm release selection",
        f"Namespace: {namespace}",
        f"Selected release: {selected_release or '<none>'}",
        f"Selection reason: {selection_reason}",
        "",
        "Releases returned by helm list --date --reverse:",
    ]
    if release_names:
        lines.extend(f"- {name}" for name in release_names)
    else:
        lines.append("- none")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


async def collect_helm_release_details(
    args: argparse.Namespace,
    status_dir: Path,
    semaphore: asyncio.Semaphore,
    reporter: ProgressReporter,
) -> list[CommandResult]:
    results: list[CommandResult] = []
    helm_available = shutil.which("helm") is not None
    list_command = helm_list_namespace_command(args)
    if helm_available:
        async with semaphore:
            list_result = await run_command(
                "helm_list_namespace", list_command, args.command_timeout, reporter
            )
    else:
        timestamp = iso_now()
        list_result = CommandResult(
            name="helm_list_namespace",
            command=list_command,
            started_at=timestamp,
            finished_at=timestamp,
            duration_seconds=0.0,
            returncode=127,
            timed_out=False,
            stdout="",
            stderr="helm was not found on PATH; skipping Helm release discovery.\n",
        )
        reporter.emit(
            "SKIPPED",
            "helm_list_namespace",
            command=list_command,
            returncode=127,
            extra="helm was not found on PATH",
        )
    write_command_file(status_dir / "helm_list_namespace.txt", list_result)
    results.append(list_result)

    selected_release, selection_reason, release_names = select_helm_release(
        args, list_result
    )
    write_helm_selection_file(
        status_dir / "helm_release_selection.txt",
        namespace=args.namespace,
        selected_release=selected_release,
        selection_reason=selection_reason,
        release_names=release_names,
    )

    if not helm_available:
        reason = "helm was not found on PATH"
        write_skipped_file(status_dir / "helm_history_release.txt", reason)
        write_skipped_file(status_dir / "helm_get_values_release.txt", reason)
        return results

    if not selected_release:
        reason = "no Helm release could be selected"
        write_skipped_file(status_dir / "helm_history_release.txt", reason)
        write_skipped_file(status_dir / "helm_get_values_release.txt", reason)
        return results

    namespace = quote(args.namespace)
    release = quote(selected_release)
    for name, command in [
        ("helm_history_release", f"helm history {release} -n {namespace} -o json"),
        ("helm_get_values_release", f"helm get values {release} -n {namespace} -o json"),
    ]:
        async with semaphore:
            result = await run_command(name, command, args.command_timeout, reporter)
        write_command_file(status_dir / f"{safe_name(name)}.txt", result)
        results.append(result)

    return results


async def collect_filtered_events(
    args: argparse.Namespace,
    status_dir: Path,
    semaphore: asyncio.Semaphore,
    reporter: ProgressReporter,
) -> CommandResult:
    namespace = quote(args.namespace)
    command = f"kubectl get events -n {namespace} -o json"
    async with semaphore:
        result = await run_command(
            "events_namespace_since_json", command, args.command_timeout, reporter
        )
    write_command_file(status_dir / "events_namespace_raw_json.txt", result)

    filtered_path = status_dir / "events_namespace_since.txt"
    if result.returncode != 0:
        filtered_path.write_text(
            "Could not filter events because kubectl returned a non-zero exit code.\n",
            encoding="utf-8",
        )
        return result

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        filtered_path.write_text(
            f"Could not parse events JSON: {exc}\n", encoding="utf-8"
        )
        return result

    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=args.since_seconds)
    rows: list[tuple[dt.datetime, str]] = []
    for item in data.get("items", []):
        timestamp = (
            parse_k8s_time(item.get("lastTimestamp"))
            or parse_k8s_time(item.get("eventTime"))
            or parse_k8s_time(item.get("firstTimestamp"))
            or parse_k8s_time(item.get("metadata", {}).get("creationTimestamp"))
        )
        if timestamp is None or timestamp < cutoff:
            continue
        involved = item.get("involvedObject", {})
        involved_name = "/".join(
            part
            for part in [involved.get("kind", ""), involved.get("name", "")]
            if part
        )
        row = "\t".join(
            [
                timestamp.isoformat(),
                item.get("type", ""),
                item.get("reason", ""),
                involved_name,
                item.get("message", "").replace("\n", " "),
            ]
        )
        rows.append((timestamp, row))

    rows.sort(key=lambda value: value[0])
    header = (
        f"Events in namespace {args.namespace} since "
        f"{duration_for_kubectl(args.since_seconds)} before collection time.\n"
        "timestamp\ttype\treason\tobject\tmessage\n"
    )
    body = "\n".join(row for _, row in rows)
    filtered_path.write_text(header + body + ("\n" if body else ""), encoding="utf-8")
    return result


async def load_pods(
    namespace: str,
    timeout_seconds: int,
    semaphore: asyncio.Semaphore,
    reporter: ProgressReporter,
) -> tuple[list[dict], CommandResult]:
    command = f"kubectl get pods -n {quote(namespace)} -o json"
    async with semaphore:
        result = await run_command(
            "load_pods_for_logs", command, timeout_seconds, reporter
        )
    if result.returncode != 0:
        return [], result
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [], result
    return data.get("items", []), result


def restarted_containers(pod: dict) -> Iterable[str]:
    statuses = []
    pod_status = pod.get("status", {})
    statuses.extend(pod_status.get("initContainerStatuses", []))
    statuses.extend(pod_status.get("containerStatuses", []))
    statuses.extend(pod_status.get("ephemeralContainerStatuses", []))
    for status in statuses:
        if int(status.get("restartCount", 0)) > 0 and status.get("name"):
            yield status["name"]


def pod_container_names(pod: dict) -> list[str]:
    names: list[str] = []
    spec = pod.get("spec", {})
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for container in spec.get(key, []):
            name = container.get("name")
            if name and name not in names:
                names.append(name)
    return names


def log_file_relative_path(task: LogTask) -> Path:
    container = task.container or "all-containers"
    suffix = ".previous.log" if task.mode == "previous" else ".log"
    return Path("container-logs") / safe_name(task.pod) / f"{safe_name(container)}{suffix}"


def kubectl_log_flags(args: argparse.Namespace) -> str:
    since = duration_for_kubectl(args.since_seconds)
    flags = [f"--since={quote(since)}"]
    if args.log_timestamps:
        flags.append("--timestamps")
    if args.log_limit_bytes:
        flags.append(f"--limit-bytes={args.log_limit_bytes}")
    return " ".join(flags)


def build_log_tasks(args: argparse.Namespace, pods: list[dict]) -> list[LogTask]:
    flags = kubectl_log_flags(args)
    tasks: list[LogTask] = []

    for pod in pods:
        pod_name = pod.get("metadata", {}).get("name")
        if not pod_name:
            continue
        base = f"kubectl logs -n {quote(args.namespace)} {quote(pod_name)}"
        containers = pod_container_names(pod)
        if not containers:
            tasks.append(
                LogTask(
                    label=f"{pod_name}:current:all-containers",
                    pod=pod_name,
                    container=None,
                    mode="current",
                    command=f"{base} --all-containers=true {flags}",
                )
            )
            continue

        for container in containers:
            tasks.append(
                LogTask(
                    label=f"{pod_name}:current:{container}",
                    pod=pod_name,
                    container=container,
                    mode="current",
                    command=f"{base} -c {quote(container)} {flags}",
                )
            )

        if args.include_previous:
            for container in sorted(set(restarted_containers(pod))):
                tasks.append(
                    LogTask(
                        label=f"{pod_name}:previous:{container}",
                        pod=pod_name,
                        container=container,
                        mode="previous",
                        command=f"{base} -c {quote(container)} --previous {flags}",
                    )
                )

    return tasks


async def collect_log_task(
    task: LogTask,
    timeout_seconds: int,
    semaphore: asyncio.Semaphore,
    reporter: ProgressReporter,
) -> tuple[LogTask, CommandResult]:
    async with semaphore:
        result = await run_command(
            task.label,
            task.command,
            timeout_seconds,
            reporter,
            nonzero_event_classifier=(
                classify_previous_log_nonzero if task.mode == "previous" else None
            ),
        )
    return task, result


def classify_previous_log_nonzero(stderr: str) -> str | None:
    lowered = stderr.casefold()
    if "previous terminated container" in lowered and "not found" in lowered:
        return "SKIPPED"
    return None


def write_logs_archive_files(
    args: argparse.Namespace,
    log_dir: Path,
    pod_load_result: CommandResult,
    results: list[tuple[LogTask, CommandResult]],
) -> None:
    issue_pattern = None
    issue_error = None
    if args.grep:
        try:
            issue_pattern = re.compile(args.grep)
        except re.error as exc:
            issue_error = str(exc)

    combined_path = log_dir / "combined_logs.txt"
    issues_path = log_dir / "issue_matches.txt"
    job_logs_path = log_dir / "dr_job_logs.txt"
    metadata_path = log_dir / "log_collection_metadata.json"

    results = sorted(results, key=lambda item: (item[0].pod, item[0].mode, item[0].container or ""))
    log_file_map = {
        task.label: str(log_file_relative_path(task))
        for task, _ in results
    }
    metadata = {
        "collected_at": iso_now(),
        "namespace": args.namespace,
        "since": duration_for_kubectl(args.since_seconds),
        "include_previous": args.include_previous,
        "log_timestamps": args.log_timestamps,
        "log_limit_bytes_per_request": args.log_limit_bytes,
        "grep": args.grep,
        "job_pod_pattern": args.job_pod_pattern,
        "pod_load_returncode": pod_load_result.returncode,
        "log_commands": [
            {
                "label": task.label,
                "pod": task.pod,
                "container": task.container,
                "mode": task.mode,
                "command": result.command,
                "log_file": log_file_map[task.label],
                "returncode": result.returncode,
                "timed_out": result.timed_out,
                "duration_seconds": result.duration_seconds,
            }
            for task, result in results
        ],
    }
    metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8")

    issue_lines: list[str] = []
    job_blocks: list[str] = []

    with combined_path.open("w", encoding="utf-8") as combined:
        combined.write(
            f"Combined pod logs for namespace {args.namespace}; "
            f"window: last {duration_for_kubectl(args.since_seconds)}.\n"
        )
        combined.write(f"Collected at: {iso_now()}\n\n")
        if pod_load_result.returncode != 0:
            combined.write("Could not load pods for log collection.\n\n")
            combined.write("# kubectl get pods stderr\n")
            combined.write(pod_load_result.stderr)
            combined.write("\n")

        for task, result in results:
            plain_log_path = log_dir / log_file_relative_path(task)
            plain_log_path.parent.mkdir(parents=True, exist_ok=True)
            plain_log_path.write_text(result.stdout or "", encoding="utf-8")
            if result.stderr:
                stderr_path = plain_log_path.with_name(
                    f"{plain_log_path.name}.stderr.txt"
                )
                stderr_path.write_text(result.stderr, encoding="utf-8")

            block_header = (
                f"\n===== {task.pod} | {task.mode}"
                f"{' | ' + task.container if task.container else ''} =====\n"
                f"log_file={log_file_relative_path(task)}\n"
                f"$ {result.command}\n"
                f"returncode={result.returncode} timed_out={result.timed_out} "
                f"duration_seconds={result.duration_seconds}\n\n"
            )
            combined.write(block_header)
            if result.stdout:
                combined.write(result.stdout)
                if not result.stdout.endswith("\n"):
                    combined.write("\n")
            if result.stderr:
                combined.write("\n# STDERR\n")
                combined.write(result.stderr)
                if not result.stderr.endswith("\n"):
                    combined.write("\n")

            if issue_pattern is not None:
                for line in result.stdout.splitlines():
                    if issue_pattern.search(line):
                        issue_lines.append(f"[{task.pod} {task.mode}] {line}")

            if args.job_pod_pattern and args.job_pod_pattern.lower() in task.pod.lower():
                job_blocks.append(block_header + result.stdout + ("\n" if result.stdout else ""))

    if issue_error:
        issues_path.write_text(
            f"Invalid --grep regex; issue matching skipped: {issue_error}\n",
            encoding="utf-8",
        )
    elif issue_pattern is None:
        issues_path.write_text("--grep was empty; issue matching skipped.\n", encoding="utf-8")
    else:
        content = "\n".join(issue_lines)
        issues_path.write_text(
            content + ("\n" if content else "No matching log lines found.\n"),
            encoding="utf-8",
        )

    job_logs_path.write_text(
        "\n".join(job_blocks) if job_blocks else "No matching job pod logs found.\n",
        encoding="utf-8",
    )


async def collect_logs(
    args: argparse.Namespace,
    log_dir: Path,
    semaphore: asyncio.Semaphore,
    reporter: ProgressReporter,
) -> list[CommandResult]:
    pods, pod_load_result = await load_pods(
        args.namespace, args.command_timeout, semaphore, reporter
    )
    write_command_file(log_dir / "pods_for_log_collection_json.txt", pod_load_result)
    tasks = build_log_tasks(args, pods)
    reporter.emit(
        "LOGS",
        "pod_log_collection",
        extra=f"pods={len(pods)} log_commands={len(tasks)}",
    )
    results = await asyncio.gather(
        *[
            collect_log_task(task, args.log_timeout, semaphore, reporter)
            for task in tasks
        ]
    )
    write_logs_archive_files(args, log_dir, pod_load_result, list(results))
    return [pod_load_result] + [result for _, result in results]


def write_snapshot_metadata(
    snapshot_dir: Path,
    args: argparse.Namespace,
    status_zip: Path,
    logs_zip: Path,
    collector_log: Path,
) -> None:
    metadata = {
        "collected_at": iso_now(),
        "namespace": args.namespace,
        "core_namespace": args.core_namespace,
        "release": args.release,
        "since": duration_for_kubectl(args.since_seconds),
        "status_archive": str(status_zip),
        "logs_archive": str(logs_zip),
        "analysis_invoked": False,
        "collector_log": str(collector_log),
        "collector_log_archived": False,
    }
    (snapshot_dir / "snapshot_metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8"
    )


def command_profile(result: CommandResult) -> dict:
    return {
        "name": result.name,
        "command": result.command,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "duration_seconds": result.duration_seconds,
        "returncode": result.returncode,
        "timed_out": result.timed_out,
        "stdout_bytes": len(result.stdout.encode("utf-8", errors="replace")),
        "stderr_bytes": len(result.stderr.encode("utf-8", errors="replace")),
    }


def write_profile_files(
    output_dir: Path,
    *,
    title: str,
    wall_seconds: float,
    results: list[CommandResult],
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    sorted_results = sorted(results, key=lambda item: item.duration_seconds, reverse=True)
    failed = [
        result
        for result in results
        if result.timed_out or result.returncode not in (0, None)
    ]
    timed_out = [result for result in results if result.timed_out]
    total_runtime = sum(result.duration_seconds for result in results)

    profile = {
        "title": title,
        "generated_at": iso_now(),
        "wall_seconds": round(wall_seconds, 3),
        "command_count": len(results),
        "failed_count": len(failed),
        "timeout_count": len(timed_out),
        "summed_command_runtime_seconds": round(total_runtime, 3),
        "slowest_commands": [command_profile(result) for result in sorted_results[:10]],
        "failed_commands": [command_profile(result) for result in failed],
        "commands": [command_profile(result) for result in results],
    }
    (output_dir / "profiling_summary.json").write_text(
        json.dumps(profile, indent=2, sort_keys=True), encoding="utf-8"
    )

    lines = [
        title,
        f"Generated at: {profile['generated_at']}",
        f"Wall time: {profile['wall_seconds']}s",
        f"Commands: {profile['command_count']}",
        f"Failures: {profile['failed_count']}",
        f"Timeouts: {profile['timeout_count']}",
        f"Summed command runtime: {profile['summed_command_runtime_seconds']}s",
        "",
        "Slowest commands:",
    ]
    if sorted_results:
        for result in sorted_results[:10]:
            lines.append(
                f"- {result.duration_seconds:.3f}s rc={result.returncode} "
                f"timeout={str(result.timed_out).lower()} {result.name}"
            )
    else:
        lines.append("- none")

    lines.extend(["", "Failures and timeouts:"])
    if failed:
        for result in failed:
            lines.append(
                f"- {result.duration_seconds:.3f}s rc={result.returncode} "
                f"timeout={str(result.timed_out).lower()} {result.name}"
            )
    else:
        lines.append("- none")

    lines.extend(["", "All commands:"])
    for result in sorted(results, key=lambda item: item.started_at):
        lines.append(
            f"- {result.duration_seconds:.3f}s rc={result.returncode} "
            f"timeout={str(result.timed_out).lower()} {result.name}: "
            f"{shorten_text(result.command, 220)}"
        )

    (output_dir / "profiling_summary.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def relocate_cluster_state_logs(status_dir: Path, log_dir: Path) -> list[Path]:
    cluster_state_dir = status_dir / "cluster-state"
    if not cluster_state_dir.exists():
        return []
    relocated: list[Path] = []
    for path in cluster_state_dir.rglob("logs.txt"):
        if not path.is_file():
            continue
        relative_path = path.relative_to(cluster_state_dir)
        destination = log_dir / "cluster-state-logs" / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), str(destination))
        relocated.append(relative_path)
    if relocated:
        manifest_lines = [
            (
                f"Moved {len(relocated)} cluster-info dump logs.txt files from the "
                "status/config archive into combined-logs/cluster-state-logs/."
            ),
            "This preserves cluster dump logs without duplicating them across archives.",
            "",
            "Relocated files:",
            *(f"- {path}" for path in relocated),
        ]
        (status_dir / "cluster_state_logs_relocated.txt").write_text(
            "\n".join(manifest_lines) + "\n", encoding="utf-8"
        )
    return relocated


def snapshot_count(args: argparse.Namespace) -> int:
    count = 1
    if args.duration and args.snapshot_interval:
        count = math.floor(args.duration / args.snapshot_interval) + 1
        if args.max_snapshots:
            count = min(count, args.max_snapshots)
    return count


def log_command_templates(args: argparse.Namespace) -> list[tuple[str, str]]:
    flags = kubectl_log_flags(args)
    namespace = quote(args.namespace)
    templates = [
        (
            "load_pods_for_logs",
            f"kubectl get pods -n {namespace} -o json",
        ),
        (
            "pod_current_logs",
            (
                f"kubectl logs -n {namespace} <pod-name> -c <container-name> "
                f"{flags}"
            ),
        ),
    ]
    if args.include_previous:
        templates.append(
            (
                "pod_previous_logs_for_restarted_containers",
                (
                    f"kubectl logs -n {namespace} <pod-name> -c <container-name> "
                    f"--previous {flags}"
                ),
            )
        )
    return templates


def print_command_plan(title: str, commands: list[CommandSpec]) -> None:
    print(f"\n{title}")
    for index, spec in enumerate(commands, 1):
        print(f"{index:>2}. {spec.name}")
        print(f"    timeout: {spec.timeout_seconds}s")
        print(f"    command: {spec.command}")


def render_privacy_startup_notice(args: argparse.Namespace) -> str:
    key_scope = (
        "customer-held key file; the key is never archived"
        if args.privacy_key_file
        else "fresh in-memory key for this invocation; the key is never archived"
    )
    literal_notice = (
        "configured; exact values are read locally and are never copied to the\n"
        "  audit"
        if args.privacy_redact_literals_file
        else "not configured; direct personal-data and credential detectors still\n"
        "  run locally"
    )
    network_notice = (
        "Private/non-public IP addresses are intentionally retained. This exposes\n"
        "  internal network topology; public IP addresses remain pseudonymized."
        if args.privacy_network == "retain-private"
        else "Private and public IP addresses are pseudonymized. Generic loopback and\n"
        "  unspecified addresses are retained."
    )
    return "\n".join(
        [
            "=" * 78,
            "DATAROBOT TROUBLESHOOTING COLLECTOR - PRIVACY & DATA-HANDLING NOTICE",
            "=" * 78,
            "Collection has not started. Please review this notice first.",
            "",
            "DATA TRANSFER BOUNDARY",
            "- The collection-only path contains no log-upload or telemetry step.",
            "- The collection phase does not send evidence to DataRobot or a third party.",
            "- kubectl and helm communicate only through the customer's existing local",
            "  cluster configuration. They are used for read-only collection.",
            "- Output archives remain on the customer-configured filesystem until the",
            "  customer explicitly chooses to share them.",
            "- No LLM, model endpoint, analyzer, upload client, or telemetry client is invoked.",
            "",
            "PRIVACY CONTROLS",
            f"- Policy: {PRIVACY_POLICY_VERSION}; mode: {args.privacy_mode}",
            "- Sanitization runs locally with the Python standard library before ZIP.",
            "- Secrets and literal environment values are removed.",
            "- Direct identifiers such as email/login values, service accounts, and",
            "  customer-supplied private literals become typed HMAC aliases.",
            "- Opaque user/customer/tenant/account IDs, generic UUIDs, trace/request/",
            "  correlation IDs, and Kubernetes metadata UIDs remain unchanged unless",
            "  they match a high-confidence personal-data or secret pattern.",
            f"- Network policy: {args.privacy_network}.",
            f"  {network_notice}",
            "- Operational Namespace, Node, Pod, workload-controller, Job, and CronJob",
            "  names are retained unless a name matches a high-confidence privacy pattern.",
            "- Retained application context includes project, dataset, application-job,",
            "  model, and deployment/application IDs.",
            "- Strict mode retains diagnostic signals and bounded context, not complete",
            "  application-log windows.",
            "- A mandatory residual scan repairs high-confidence findings and verifies",
            "  the result again. ZIP creation is blocked only if a finding remains.",
            "- Audit output may show intentionally retained operational resource names",
            "  in file paths, but never prints protected secret or personal values.",
            "- Pseudonym scope:",
            f"  {key_scope}.",
            "- Customer literal dictionary:",
            f"  {literal_notice}.",
            "",
            "CUSTOMER-CONTROLLED WORKING DATA",
            "- Raw command output may exist temporarily on the customer-controlled",
            "  filesystem. It is sanitized in place before ZIP creation.",
            "- Secure deletion is not claimed; use an encrypted local filesystem when",
            "  required by the customer's data-handling policy.",
            "- Both customer-facing evidence ZIPs include privacy_report.txt and",
            "  privacy_manifest.json for review before sharing.",
            "=" * 78,
        ]
    )


def render_compact_startup_notice(args: argparse.Namespace) -> str:
    return "\n".join(
        [
            "DataRobot Troubleshooting Collector",
            (
                f"Privacy: {args.privacy_mode}; network={args.privacy_network}; "
                "local processing; residual repair plus fail-closed verification; no collection "
                "upload or telemetry."
            ),
            "Terminal output: compact. Use --verbose for every command and privacy step.",
            (
                "Collector diagnostics: "
                f"{args.output_dir / 'collector-logs'} (kept outside evidence ZIPs)."
            ),
        ]
    )


def render_privacy_completion_summary(manifest: dict) -> str:
    aliases = manifest.get("aliases_created") or {}
    redactions = manifest.get("redactions") or {}
    alias_total = sum(int(value) for value in aliases.values())
    redaction_total = sum(int(value) for value in redactions.values())
    return "\n".join(
        [
            "",
            "=" * 78,
            "PRIVACY CHECK COMPLETE - SAFE TO ARCHIVE",
            "=" * 78,
            f"Policy/mode: {manifest.get('policy_version')} / {manifest.get('privacy_mode')}",
            f"Network privacy: {manifest.get('network_privacy_policy')}",
            f"Files scanned: {manifest.get('files_scanned', 0)}",
            f"Unique typed aliases created: {alias_total}",
            f"Redaction and omission actions: {redaction_total}",
            "Residual findings remediated: "
            f"{manifest.get('residual_remediations') or 'none'}",
            f"Residual high-confidence findings: {manifest.get('residual_findings') or 'none'}",
            "No protected secret or personal values are printed; retained operational",
            "Kubernetes names may appear in per-file audit paths.",
            "Review privacy_report.txt for methods and per-file counts.",
            "Review privacy_manifest.json for the machine-readable audit.",
            "=" * 78,
        ]
    )


def print_dry_run(args: argparse.Namespace) -> int:
    status_dir = Path("snapshot-<timestamp>") / "statuses-configs"
    commands = status_commands(args, status_dir)
    event_since_command = CommandSpec(
        "events_namespace_since_json",
        f"kubectl get events -n {quote(args.namespace)} -o json",
        args.command_timeout,
    )
    commands_with_event_filter = commands + [event_since_command]
    snapshots = snapshot_count(args)

    print("DR Troubleshooting Collector Dry Run")
    print("No kubectl or helm commands will be executed.")
    print("")
    print("Snapshot plan:")
    print(f"- namespace: {args.namespace}")
    print(f"- core namespace: {args.core_namespace}")
    print(
        "- helm release: "
        + (args.release if args.release else "auto-detect newest release in namespace")
    )
    print(f"- log/event lookback: {duration_for_kubectl(args.since_seconds)}")
    print(
        "- per-container log limit: "
        + (f"{args.log_limit_bytes} bytes" if args.log_limit_bytes else "unlimited")
    )
    print(f"- output directory: {args.output_dir}")
    print(f"- parallel command limit: {args.parallel}")
    print(f"- status heartbeat interval: {args.status_interval}s")
    print(
        "- terminal output: "
        + ("quiet" if args.quiet else "verbose" if args.verbose else "compact")
    )
    print(f"- snapshots planned: {snapshots}")
    print("- log analysis: not part of this collector; Support analyzes shared ZIPs separately")
    print(
        "- privacy: mode={0} network={1} policy={2} fail_closed={3}".format(
            args.privacy_mode,
            args.privacy_network,
            PRIVACY_POLICY_VERSION,
            str(args.privacy_fail_closed).lower(),
        )
    )
    print(
        "- pseudonym scope: "
        + (
            f"customer-held key file {args.privacy_key_file}"
            if args.privacy_key_file
            else "ephemeral per collector invocation"
        )
    )
    if args.privacy_redact_literals_file:
        print(
            "- customer literal dictionary: "
            + str(args.privacy_redact_literals_file)
        )
    if args.duration and args.snapshot_interval:
        print(f"- total run duration: {duration_for_kubectl(args.duration)}")
        print(f"- snapshot interval: {duration_for_kubectl(args.snapshot_interval)}")
    if args.max_snapshots:
        print(f"- max snapshots guardrail: {args.max_snapshots}")

    print("")
    print("Safety policy:")
    print("- collect-only mode")
    print("- refuses restart, delete, exec/login, follow-log, apply, patch, scale, and mutating Helm commands")

    print_command_plan("Status/config commands:", commands_with_event_filter)
    print_command_plan("Helm release discovery and values:", helm_plan_commands(args))
    if not args.release:
        print("    note: <detected-latest-release> is selected from helm_list_namespace output during a real run.")

    print("\nLog collection templates:")
    for index, (name, command) in enumerate(log_command_templates(args), 1):
        print(f"{index:>2}. {name}")
        print(f"    command: {command}")
    print("    note: concrete pod/container log commands are generated after pod discovery during a real run.")
    print("    note: sanitized per-container stdout is saved as plain .log files under container-logs/.")

    print("\nStatus/config archive would contain:")
    status_files = [f"{safe_name(spec.name)}.txt" for spec in commands]
    status_files.extend(
        [
            "events_namespace_raw_json.txt",
            "events_namespace_since.txt",
            "helm_list_namespace.txt",
            "helm_release_selection.txt",
            "helm_history_release.txt",
            "helm_get_values_release.txt",
            "cluster-state/",
            "cluster_state_logs_relocated.txt",
            "privacy_manifest.json",
            "privacy_report.txt",
        ]
    )
    for item in status_files:
        print(f"- {item}")

    print("\nCombined logs archive would contain:")
    log_archive_items = [
        "container-logs/<pod-name>/<container-name>.log",
        "container-logs/<pod-name>/<container-name>.previous.log",
        "combined_logs.txt",
        "issue_matches.txt",
        "dr_job_logs.txt",
        "pods_for_log_collection_json.txt",
        "log_collection_metadata.json",
        "privacy_manifest.json",
        "privacy_report.txt",
    ]
    if args.privacy_mode == "balanced":
        log_archive_items.insert(
            2, "cluster-state-logs/<cluster-dump-relative-path>/logs.txt"
        )
    for item in log_archive_items:
        print(f"- {item}")
    if args.privacy_mode == "strict":
        print("- note: duplicate cluster-state logs are omitted by strict privacy mode")

    print("\nCollector diagnostics and profiling stay outside the zip archives:")
    profiling_items = [
        "collector-logs/dr-troubleshoot-<timestamp>-collector.log",
        "snapshot-<timestamp>/profiling/all-commands/profiling_summary.txt",
        "snapshot-<timestamp>/profiling/all-commands/profiling_summary.json",
        "snapshot-<timestamp>/profiling/logs/profiling_summary.txt",
        "snapshot-<timestamp>/profiling/logs/profiling_summary.json",
    ]
    for item in profiling_items:
        print(f"- {item}")

    print("\nArchive names:")
    print("- dr-troubleshoot-<timestamp>-status-configs.zip")
    print("- dr-troubleshoot-<timestamp>-combined-logs.zip")
    return 0


async def collect_snapshot(
    args: argparse.Namespace,
    snapshot_index: int,
    privacy_key: bytes,
    privacy_literals: Sequence[str],
) -> tuple[Path, Path, Path]:
    snapshot_started = time.monotonic()
    stamp = utc_stamp()
    snapshot_dir = args.output_dir / f"snapshot-{stamp}"
    status_dir = snapshot_dir / "statuses-configs"
    log_dir = snapshot_dir / "combined-logs"
    profiling_dir = snapshot_dir / "profiling"
    collector_log = (
        args.output_dir
        / "collector-logs"
        / f"dr-troubleshoot-{stamp}-collector.log"
    )
    status_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    profiling_dir.mkdir(parents=True, exist_ok=True)
    privacy_context = PrivacyContext(
        privacy_key,
        mode=args.privacy_mode,
        network_policy=args.privacy_network,
        literals=privacy_literals,
    )
    privacy_context.resource_name("namespace", args.namespace)
    if args.release:
        privacy_context.resource_name("release", args.release)
    reporter = ProgressReporter(
        terminal_mode=(
            "quiet" if args.quiet else "verbose" if args.verbose else "compact"
        ),
        status_interval=args.status_interval,
        log_path=collector_log,
        log_transform=privacy_context.sanitize_text,
    )
    reporter.write_block(
        render_privacy_startup_notice(args),
        terminal=args.verbose,
    )

    reporter.emit(
        "SNAPSHOT",
        f"snapshot-{snapshot_index}",
        extra=(
            f"namespace={args.namespace} since={duration_for_kubectl(args.since_seconds)} "
            f"parallel={args.parallel}"
        ),
    )

    semaphore = asyncio.Semaphore(args.parallel)
    commands = status_commands(args, status_dir)
    status_tasks = [
        collect_command(spec, status_dir, semaphore, reporter)
        for spec in commands
    ]
    status_tasks.append(collect_filtered_events(args, status_dir, semaphore, reporter))
    helm_task = collect_helm_release_details(args, status_dir, semaphore, reporter)
    logs_task = collect_logs(args, log_dir, semaphore, reporter)

    gathered = await asyncio.gather(*status_tasks, helm_task, logs_task)
    status_results: list[CommandResult] = []
    for item in gathered[:-1]:
        if isinstance(item, list):
            status_results.extend(item)
        else:
            status_results.append(item)
    log_results = gathered[-1]
    all_results = status_results + list(log_results)
    wall_seconds = time.monotonic() - snapshot_started

    status_zip = args.output_dir / f"dr-troubleshoot-{stamp}-status-configs.zip"
    logs_zip = args.output_dir / f"dr-troubleshoot-{stamp}-combined-logs.zip"
    write_snapshot_metadata(
        snapshot_dir,
        args,
        status_zip,
        logs_zip,
        collector_log,
    )
    write_profile_files(
        profiling_dir / "all-commands",
        title="Snapshot command profiling",
        wall_seconds=wall_seconds,
        results=all_results,
    )
    write_profile_files(
        profiling_dir / "logs",
        title="Log command profiling",
        wall_seconds=wall_seconds,
        results=list(log_results),
    )
    reporter.emit(
        "PROFILE",
        f"snapshot-{snapshot_index}",
        extra=(
            f"commands={len(all_results)} failures="
            f"{sum(1 for result in all_results if result.timed_out or result.returncode not in (0, None))} "
            f"wall={wall_seconds:.1f}s"
        ),
    )
    reporter.emit(
        "ARCHIVE",
        f"snapshot-{snapshot_index}",
        extra="preparing privacy-processed zip archives",
    )
    relocated_cluster_logs = relocate_cluster_state_logs(status_dir, log_dir)
    if relocated_cluster_logs:
        reporter.emit(
            "ARCHIVE",
            f"snapshot-{snapshot_index}",
            extra=(
                f"relocated_cluster_state_logs={len(relocated_cluster_logs)} "
                "destination=combined-logs/cluster-state-logs"
            ),
        )
    reporter.emit(
        "PRIVACY",
        f"snapshot-{snapshot_index}",
        extra=(
            f"mode={args.privacy_mode} policy={PRIVACY_POLICY_VERSION} "
            f"network={args.privacy_network} "
            f"fail_closed={str(args.privacy_fail_closed).lower()}"
        ),
    )
    privacy_manifest = apply_privacy_to_collector_output(
        status_dir,
        log_dir,
        privacy_context,
        additional_paths=(
            snapshot_dir / "snapshot_metadata.json",
            profiling_dir,
            collector_log,
        ),
        fail_closed=bool(args.privacy_fail_closed),
        progress=lambda message: reporter.emit(
            "PRIVACY_DETAIL",
            f"snapshot-{snapshot_index}",
            extra=message,
        ),
    )
    zip_directory(status_dir, status_zip)
    zip_directory(log_dir, logs_zip)

    if args.verbose:
        print(render_privacy_completion_summary(privacy_manifest), flush=True)
    reporter.emit(
        "READY",
        f"snapshot-{snapshot_index}",
        extra=(
            "safe_to_archive=true; evidence ZIPs created; "
            f"collector log kept separately at {collector_log}"
        ),
    )
    return status_zip, logs_zip, collector_log


def prune_old_outputs(output_dir: Path, retain_seconds: int) -> None:
    cutoff = time.time() - retain_seconds
    for path in output_dir.iterdir():
        if not (
            path.name.startswith("snapshot-")
            or (path.name.startswith("dr-troubleshoot-") and path.suffix == ".zip")
        ):
            continue
        try:
            mtime = path.stat().st_mtime
        except FileNotFoundError:
            continue
        if mtime >= cutoff:
            continue
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()

    collector_log_dir = output_dir / "collector-logs"
    if not collector_log_dir.is_dir():
        return
    for path in collector_log_dir.iterdir():
        if not (
            path.is_file()
            and path.name.startswith("dr-troubleshoot-")
            and path.name.endswith("-collector.log")
        ):
            continue
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
        except FileNotFoundError:
            continue


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Collect parallel read-only Kubernetes/DataRobot troubleshooting snapshots."
    )
    parser.add_argument(
        "--namespace",
        default=os.environ.get("DR_NAMESPACE", "dr-app"),
        help="Application namespace. Defaults to DR_NAMESPACE or dr-app.",
    )
    parser.add_argument(
        "--core-namespace",
        default=os.environ.get(
            "DR_CORE_NAMESPACE", os.environ.get("DR_NAMESPACE", "dr-app")
        ),
        help="Namespace used for kubectl cluster-info dump. Defaults to DR_CORE_NAMESPACE, DR_NAMESPACE, or dr-app.",
    )
    parser.add_argument(
        "--release",
        default=os.environ.get("RELEASE_NAME", ""),
        help="Helm release name. If omitted, the newest release in --namespace is selected from helm list.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(os.environ.get("DR_TROUBLESHOOT_OUTPUT_DIR", "troubleshooting-output")),
        help="Directory where snapshots and zip archives are written. Defaults to DR_TROUBLESHOOT_OUTPUT_DIR or troubleshooting-output.",
    )
    parser.add_argument(
        "--since",
        type=parse_duration,
        default=parse_duration(os.environ.get("DR_SINCE", "4h")),
        help="Log and event lookback window. Defaults to DR_SINCE or 4h. Values above 12h are clamped.",
    )
    parser.add_argument(
        "--duration",
        type=parse_duration,
        default=None,
        help="Total run time for repeated snapshots, for example 24h. Omit for one snapshot.",
    )
    parser.add_argument(
        "--snapshot-interval",
        type=parse_duration,
        default=None,
        help="Delay between snapshots, for example 1h. Requires --duration.",
    )
    parser.add_argument(
        "--max-snapshots",
        type=int,
        default=None,
        help="Optional upper bound on snapshots for this run.",
    )
    parser.add_argument(
        "--retain-hours",
        type=float,
        default=24.0,
        help="Prune generated snapshots, ZIPs, and collector logs older than this many hours from output-dir. Default: 24.",
    )
    parser.add_argument(
        "--no-prune",
        action="store_true",
        help="Disable pruning of old generated snapshots, ZIPs, and collector logs.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the collection plan without checking kubectl, creating files, or running commands.",
    )
    parser.add_argument(
        "--parallel",
        type=int,
        default=parse_int_env("DR_PARALLEL", 8),
        help="Maximum parallel kubectl/helm commands. Defaults to DR_PARALLEL or 8.",
    )
    parser.add_argument(
        "--status-interval",
        type=int,
        default=30,
        help="Record RUNNING status every N seconds for active commands. Heartbeats are printed only with --verbose. Use 0 to disable. Default: 30.",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--verbose",
        action="store_true",
        default=parse_bool_env("DR_VERBOSE", False),
        help=(
            "Print the complete command and privacy progress stream. The same detailed "
            "stream is always written to the separate collector log."
        ),
    )
    output_group.add_argument(
        "--quiet",
        action="store_true",
        help=(
            "Suppress non-error terminal progress. FAILED and TIMEOUT messages are still "
            "printed, and the separate collector log is still written."
        ),
    )
    parser.add_argument(
        "--command-timeout",
        type=int,
        default=180,
        help="Timeout in seconds for normal status commands. Default: 180.",
    )
    parser.add_argument(
        "--describe-timeout",
        type=int,
        default=300,
        help="Timeout in seconds for kubectl describe pods. Default: 300.",
    )
    parser.add_argument(
        "--cluster-dump-timeout",
        type=int,
        default=900,
        help="Timeout in seconds for kubectl cluster-info dump. Default: 900.",
    )
    parser.add_argument(
        "--log-timeout",
        type=int,
        default=900,
        help="Timeout in seconds per pod log command. Default: 900.",
    )
    parser.add_argument(
        "--log-limit-bytes",
        type=int,
        default=parse_int_env("DR_LOG_LIMIT_BYTES", DEFAULT_LOG_LIMIT_BYTES),
        help=(
            "kubectl logs --limit-bytes value per container log command. "
            "Defaults to DR_LOG_LIMIT_BYTES or 52428800 (50 MiB). Use 0 for unlimited."
        ),
    )
    parser.add_argument(
        "--privacy-mode",
        choices=SUPPORTED_PRIVACY_MODES,
        default=os.environ.get("DR_PRIVACY_MODE", "strict").strip().lower(),
        help=(
            "Privacy processing before archive creation. strict keeps sanitized "
            "diagnostic signal excerpts; balanced keeps sanitized full log windows. "
            "Default: DR_PRIVACY_MODE or strict."
        ),
    )
    parser.add_argument(
        "--privacy-network",
        choices=SUPPORTED_NETWORK_PRIVACY_POLICIES,
        default=os.environ.get(
            "DR_PRIVACY_NETWORK", "pseudonymize"
        ).strip().lower(),
        help=(
            "Network identifier handling. pseudonymize protects private and public "
            "IP addresses; retain-private keeps non-public addresses for subnet and "
            "endpoint diagnosis while public addresses remain protected. Default: "
            "DR_PRIVACY_NETWORK or pseudonymize."
        ),
    )
    parser.add_argument(
        "--privacy-key-file",
        type=Path,
        default=(
            Path(os.environ["DR_PRIVACY_KEY_FILE"])
            if os.environ.get("DR_PRIVACY_KEY_FILE", "").strip()
            else None
        ),
        help=(
            "Optional customer-held pseudonym key file. It is created with mode 0600 "
            "when missing and is never archived. Reuse it only for snapshots that "
            "must have comparable aliases."
        ),
    )
    parser.add_argument(
        "--privacy-redact-literals-file",
        type=Path,
        default=(
            Path(os.environ["DR_PRIVACY_REDACT_LITERALS_FILE"])
            if os.environ.get("DR_PRIVACY_REDACT_LITERALS_FILE", "").strip()
            else None
        ),
        help=(
            "Optional local text file containing one customer-specific name or literal "
            "per line. Values are pseudonymized and the file is never archived."
        ),
    )
    parser.set_defaults(privacy_fail_closed=True)
    parser.add_argument(
        "--log-timestamps",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Prefix container log lines with Kubernetes RFC3339 timestamps. Use --no-log-timestamps to omit that prefix; privacy processing still runs. Default: true.",
    )
    parser.add_argument(
        "--grep",
        default=DEFAULT_ISSUE_REGEX,
        help="Regex for issue_matches.txt. Use an empty string to disable.",
    )
    parser.add_argument(
        "--job-pod-pattern",
        default="dr-job",
        help="Case-insensitive pod-name substring copied into dr_job_logs.txt.",
    )
    parser.add_argument(
        "--include-previous",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include previous logs for containers that have restarted. Default: true.",
    )
    return parser


def parse_extra_args_env() -> list[str]:
    raw_args = os.environ.get("DR_EXTRA_ARGS", "")
    if not raw_args.strip():
        return []
    try:
        return shlex.split(raw_args)
    except ValueError as exc:
        raise SystemExit(f"DR_EXTRA_ARGS could not be parsed: {exc}") from exc


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = build_parser()
    cli_args = list(sys.argv[1:] if argv is None else argv)
    return parser.parse_args([*parse_extra_args_env(), *cli_args])


def load_configuration_environment() -> Path | None:
    configured = os.environ.get("ENV_FILE", "").strip()
    config_path = (
        Path(configured).expanduser()
        if configured
        else COLLECTOR_DIR / ".env"
    )
    loaded = load_env_file(config_path, os.environ)
    return config_path.resolve() if loaded else None


def validate_args(args: argparse.Namespace) -> None:
    if not args.dry_run and shutil.which("kubectl") is None:
        raise SystemExit("kubectl was not found on PATH.")

    if args.since > MAX_LOG_SECONDS:
        print(
            "Requested --since exceeds 12h; clamping log/event lookback to 12h.",
            file=sys.stderr,
        )
        args.since = MAX_LOG_SECONDS
    args.since_seconds = args.since

    if args.parallel <= 0:
        raise SystemExit("--parallel must be greater than zero.")
    if args.status_interval < 0:
        raise SystemExit("--status-interval cannot be negative.")
    if args.verbose and args.quiet:
        raise SystemExit("--verbose and --quiet cannot be used together.")
    if args.max_snapshots is not None and args.max_snapshots <= 0:
        raise SystemExit("--max-snapshots must be greater than zero.")
    if args.snapshot_interval and not args.duration:
        raise SystemExit("--snapshot-interval requires --duration.")
    if args.duration and not args.snapshot_interval:
        raise SystemExit("--duration requires --snapshot-interval.")
    if args.log_limit_bytes < 0:
        raise SystemExit("--log-limit-bytes cannot be negative.")
    if args.privacy_mode not in SUPPORTED_PRIVACY_MODES:
        raise SystemExit(
            "DR_PRIVACY_MODE/--privacy-mode must be one of: "
            + ", ".join(SUPPORTED_PRIVACY_MODES)
        )
    if args.privacy_network not in SUPPORTED_NETWORK_PRIVACY_POLICIES:
        raise SystemExit(
            "DR_PRIVACY_NETWORK/--privacy-network must be one of: "
            + ", ".join(SUPPORTED_NETWORK_PRIVACY_POLICIES)
        )
    if args.privacy_redact_literals_file is not None:
        args.privacy_redact_literals_file = (
            args.privacy_redact_literals_file.expanduser().resolve()
        )
        if not args.privacy_redact_literals_file.is_file():
            raise SystemExit(
                "--privacy-redact-literals-file does not exist: "
                + str(args.privacy_redact_literals_file)
            )
    if args.privacy_key_file is not None:
        args.privacy_key_file = args.privacy_key_file.expanduser().resolve()
    args.output_dir = args.output_dir.expanduser().resolve()
    if not args.dry_run:
        args.output_dir.mkdir(parents=True, exist_ok=True)


async def run(args: argparse.Namespace) -> int:
    validate_args(args)
    if args.dry_run:
        print(render_privacy_startup_notice(args), flush=True)
        return print_dry_run(args)

    if not args.quiet and not args.verbose:
        print(render_compact_startup_notice(args), flush=True)

    planned_snapshots = snapshot_count(args)
    privacy_key = load_or_create_privacy_key(args.privacy_key_file)
    privacy_literals = load_redaction_literals(args.privacy_redact_literals_file)

    if not args.no_prune and args.retain_hours > 0:
        prune_old_outputs(args.output_dir, int(args.retain_hours * 3600))

    status_zip = None
    logs_zip = None
    collector_log = None
    for index in range(1, planned_snapshots + 1):
        started = time.monotonic()
        status_zip, logs_zip, collector_log = await collect_snapshot(
            args,
            index,
            privacy_key,
            privacy_literals,
        )
        if index >= planned_snapshots:
            break
        elapsed = time.monotonic() - started
        sleep_seconds = max(0, args.snapshot_interval - elapsed)
        if not args.quiet:
            print(
                f"[{iso_now()}] waiting {round(sleep_seconds, 1)} seconds before next snapshot",
                flush=True,
            )
        await asyncio.sleep(sleep_seconds)

    if not args.quiet:
        print("\nDone.")
        if status_zip:
            print(f"Status/config archive: {status_zip}")
        if logs_zip:
            print(f"Combined logs archive: {logs_zip}")
        if collector_log:
            print(f"Collector log (separate, not archived): {collector_log}")
    return 0


def main() -> int:
    try:
        config_path = load_configuration_environment()
        args = parse_arguments()
        if config_path and args.verbose:
            print(f"Loaded supported collector settings from {config_path}", flush=True)
        return asyncio.run(run(args))
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 4
    except UnsafeCommandError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except PrivacyError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

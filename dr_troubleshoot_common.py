#!/usr/bin/env python3
"""Shared, standard-library-only helpers for the troubleshooting collector."""

from __future__ import annotations

import datetime as dt
import re
import shlex
import zipfile
from collections.abc import MutableMapping
from pathlib import Path


SUPPORTED_ENV_KEYS = frozenset(
    {
        "DR_CORE_NAMESPACE",
        "DR_EXTRA_ARGS",
        "DR_LOG_LIMIT_BYTES",
        "DR_MAX_STORAGE_GIB",
        "DR_MIN_FREE_GIB",
        "DR_NAMESPACE",
        "DR_PARALLEL",
        "DR_PRIVACY_KEY_FILE",
        "DR_PRIVACY_MODE",
        "DR_PRIVACY_NETWORK",
        "DR_PRIVACY_REDACT_LITERALS_FILE",
        "DR_SINCE",
        "DR_RETAIN_HOURS",
        "DR_SCHEDULE_HOURS",
        "DR_TROUBLESHOOT_OUTPUT_DIR",
        "DR_VERBOSE",
        "RELEASE_NAME",
    }
)
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ConfigurationError(ValueError):
    """Raised when local collector configuration is unsafe or malformed."""


def iso_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def shorten_text(value: str, max_length: int) -> str:
    value = " ".join(str(value).split())
    if len(value) <= max_length:
        return value
    return value[: max(0, max_length - 3)] + "..."


def zip_directory(source_dir: Path, zip_path: Path) -> None:
    """Create an evidence ZIP without including local profiling summaries."""
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(
        zip_path,
        "w",
        compression=zipfile.ZIP_DEFLATED,
        allowZip64=True,
    ) as archive:
        for path in sorted(source_dir.rglob("*")):
            if path.is_file() and path.name not in {
                "profiling_summary.txt",
                "profiling_summary.json",
            }:
                archive.write(path, arcname=path.relative_to(source_dir.parent))


def _parse_env_value(raw_value: str, *, path: Path, line_number: int) -> str:
    if not raw_value.strip():
        return ""

    lexer = shlex.shlex(raw_value, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = "#"
    try:
        tokens = list(lexer)
    except ValueError as exc:
        raise ConfigurationError(
            f"Invalid quoted value in {path} at line {line_number}: {exc}"
        ) from exc
    if not tokens:
        return ""
    if len(tokens) != 1:
        raise ConfigurationError(
            f"Invalid value in {path} at line {line_number}; quote values containing spaces"
        )
    return tokens[0]


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse the supported KEY=VALUE subset without executing shell code."""
    values: dict[str, str] = {}
    try:
        source_lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ConfigurationError(
            f"Could not read collector configuration {path}: {exc}"
        ) from exc
    for line_number, source_line in enumerate(
        source_lines,
        start=1,
    ):
        line = source_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            raise ConfigurationError(
                f"Invalid configuration in {path} at line {line_number}; expected KEY=VALUE"
            )

        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.fullmatch(key):
            raise ConfigurationError(
                f"Invalid environment key in {path} at line {line_number}: {key!r}"
            )
        if key not in SUPPORTED_ENV_KEYS:
            raise ConfigurationError(
                f"Unsupported collector setting in {path} at line {line_number}: {key}"
            )
        values[key] = _parse_env_value(
            raw_value,
            path=path,
            line_number=line_number,
        )
    return values


def load_env_file(
    path: Path,
    environ: MutableMapping[str, str],
) -> dict[str, str]:
    """Load an optional local config file into an environment mapping."""
    if not path.exists():
        return {}
    if not path.is_file():
        raise ConfigurationError(f"Collector configuration is not a file: {path}")
    values = parse_env_file(path)
    environ.update(values)
    return values

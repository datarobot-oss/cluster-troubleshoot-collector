#!/usr/bin/env python3
"""Air-gapped privacy processing for Troubleshoot Collector output.

The module deliberately uses only the Python standard library.  It turns the
collector working directories into support-safe artifacts before they are
zipped:

* stable, typed HMAC pseudonyms preserve correlation inside one support case;
* schema-aware Kubernetes/JSON handling removes literal environment values and
  secret payloads while retaining operational state;
* free-text handling removes credentials, protects direct identifiers, and
  retains opaque diagnostic correlation IDs;
* strict mode keeps diagnostic signals and bounded context instead of complete
  application logs;
* a residual-risk scan can fail closed before customer-facing archives exist.

The pseudonym key never belongs in an archive.  Reuse an explicitly supplied
key file only when separately collected snapshots must be compared.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import heapq
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


PRIVACY_POLICY_VERSION = "1.7"
SUPPORTED_PRIVACY_MODES = ("strict", "balanced")
SUPPORTED_NETWORK_PRIVACY_POLICIES = ("pseudonymize", "retain-private")

PRIVACY_TRANSFORMATIONS = (
    {
        "category": "credentials_and_secrets",
        "detects": "passwords, tokens, authorization headers, API/access keys, private keys, cookies, and secret-like fields",
        "method": "value removal",
        "output": "<REDACTED> or a category-specific redaction marker",
    },
    {
        "category": "kubernetes_secret_and_environment_values",
        "detects": "Secret data/stringData and literal container environment values",
        "method": "schema-aware value removal",
        "output": "<REDACTED>",
    },
    {
        "category": "customer_and_person_identifiers",
        "detects": "email, login/user names, customer-supplied private literals, and other direct person- or customer-linked values",
        "method": "typed HMAC-SHA256 pseudonymization with a customer-local key",
        "output": "a typed token such as EMAIL_<10 hex characters>",
    },
    {
        "category": "operational_resources_and_opaque_identifiers",
        "detects": "Kubernetes operational names and UIDs, application/project/dataset/job/model IDs, opaque user/customer/tenant/account IDs, generic UUIDs, and trace/request/correlation IDs",
        "method": "intentional retention for component identification and cross-file correlation, unless a value matches a high-confidence privacy pattern",
        "output": "the original opaque operational identifier, or a typed pseudonym when privacy protection takes precedence",
    },
    {
        "category": "personal_and_network_identifiers",
        "detects": "public IP address, private IP address when network policy is pseudonymize, MAC address, phone number, URL host, and local user path",
        "method": "typed HMAC-SHA256 pseudonymization with a customer-local key; explicit retain-private policy keeps non-public IP addresses",
        "output": "a typed token or an intentionally retained private address; URL query values and credentials are removed",
    },
    {
        "category": "certificate_and_encoded_material",
        "detects": "PEM certificate/request bodies and long base64-like values",
        "method": "content removal or keyed pseudonymization",
        "output": "a redaction marker or ENCODED_BLOB_<10 hex characters>",
    },
    {
        "category": "low_signal_application_logs",
        "detects": "routine log lines outside bounded error, warning, trace, crash, timeout, and lifecycle context",
        "method": "data minimization in strict mode",
        "output": "omission marker with only the number of omitted lines",
    },
    {
        "category": "duplicate_cluster_dump_logs_and_binary_files",
        "detects": "duplicate cluster-info log payloads in strict mode and files that cannot be safely treated as text",
        "method": "file omission",
        "output": "safe file path and reason only; content is not archived",
    },
    {
        "category": "residual_high_confidence_patterns",
        "detects": "secret, credential, email, non-retained IP, MAC, phone, certificate, and encoded-data patterns after processing",
        "method": "mandatory remediation followed by fail-closed verification",
        "output": "findings are removed and verified again; customer ZIP creation is blocked only when a finding remains",
    },
)

_PRESERVED_OPERATIONAL_RESOURCE_KINDS = {
    "cronjob",
    "daemonset",
    "deployment",
    "job",
    "namespace",
    "node",
    "pod",
    "replicaset",
    "replicationcontroller",
    "statefulset",
    "workload",
}

_PRESERVED_OPERATIONAL_ALIAS_KINDS = {
    "ACCOUNT",
    "APP",
    "APPLICATION",
    "COMPANY",
    "CORRELATION",
    "CRONJOB",
    "CUSTOMER",
    "DAEMONSET",
    "DATASET",
    "DEPLOYMENT",
    "EVENT",
    "JOB",
    "MODEL",
    "NAMESPACE",
    "NODE",
    "OBJECT",
    "ORGANIZATION",
    "POD",
    "REPLICASET",
    "REPLICATIONCONTROLLER",
    "REQUEST",
    "STATEFULSET",
    "PROJECT",
    "TENANT",
    "TRACE",
    "UID",
    "USER",
    "UUID",
    "WORKLOAD",
}

_PRESERVED_APPLICATION_IDENTIFIER_KINDS = {
    "app",
    "application",
    "dataset",
    "deployment",
    "job",
    "model",
    "project",
}

_PRESERVED_OPAQUE_ID_KINDS = {
    "account",
    "company",
    "correlation",
    "customer",
    "event",
    "organization",
    "request",
    "tenant",
    "trace",
    "uid",
    "user",
    "uuid",
}

_OPERATIONAL_RESOURCE_REFERENCE_KEYS = {
    "cronjob": "cronjob",
    "cronjob_name": "cronjob",
    "cronjobname": "cronjob",
    "daemonset": "daemonset",
    "daemonset_name": "daemonset",
    "daemonsetname": "daemonset",
    "deployment": "deployment",
    "deployment_name": "deployment",
    "deploymentname": "deployment",
    "job": "job",
    "job_name": "job",
    "jobname": "job",
    "pod": "pod",
    "pod_name": "pod",
    "podname": "pod",
    "replicaset": "replicaset",
    "replicaset_name": "replicaset",
    "replicasetname": "replicaset",
    "replicationcontroller": "replicationcontroller",
    "replicationcontroller_name": "replicationcontroller",
    "replicationcontrollername": "replicationcontroller",
    "statefulset": "statefulset",
    "statefulset_name": "statefulset",
    "statefulsetname": "statefulset",
    "workload": "workload",
    "workload_name": "workload",
    "workloadname": "workload",
}

_PUBLIC_METADATA_KEY_PREFIXES = (
    "app.kubernetes.io/",
    "batch.kubernetes.io/",
    "cert-manager.io/",
    "controller-revision-hash",
    "datarobot.com/",
    "helm.sh/",
    "k8s.ovn.org/",
    "kubernetes.io/",
    "kubectl.kubernetes.io/",
    "meta.helm.sh/",
    "nginx.ingress.kubernetes.io/",
    "pod-template-hash",
    "prometheus.io/",
)

_OPERATIONAL_NETWORK_ANNOTATION_PREFIXES = (
    "k8s.ovn.org/",
    "ovn.kubernetes.io/",
)

# These are public Kubernetes API/annotation domains, not customer hostnames.
# Keeping them intact preserves machine-readable diagnostics such as
# ``certificate.cert-manager.io/<name>`` while customer-specific hostnames are
# still pseudonymized by the generic hostname rule.
_PUBLIC_TECHNICAL_HOSTNAMES = {
    "app.kubernetes.io",
    "batch.kubernetes.io",
    "cert-manager.io",
    "certificate.cert-manager.io",
    "datarobot.com",
    "helm.sh",
    "k8s.ovn.org",
    "kubernetes.io",
    "kubectl.kubernetes.io",
    "meta.helm.sh",
    "nginx.ingress.kubernetes.io",
    "prometheus.io",
}

_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|passwd|pwd|token|api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|"
    r"client[_-]?secret|credential|authorization|cookie|private[_-]?key|"
    r"license[_-]?key|connection[_-]?string)",
    re.IGNORECASE,
)
_REFERENCE_NAME_KEY_RE = re.compile(
    r"(?:secret|configmap|claim|serviceaccount)(?:[_-]?(?:name|ref))?$", re.IGNORECASE
)
_IDENTITY_KEY_RE = re.compile(
    r"(?:customer|company|organization|tenant|account|user|email|app|application|"
    r"project|dataset|job|model|deployment|trace|request|correlation|event|uid|uuid)"
    r"[_-]?(?:id|name)?$",
    re.IGNORECASE,
)
_MESSAGE_KEY_RE = re.compile(
    r"(?:message|detail|description|error|exception|stack|trace|reason|output|stderr|stdout)$",
    re.IGNORECASE,
)
_IP_KEY_RE = re.compile(r"(?:ip|hostip|podip|clusterip|externalip)$", re.IGNORECASE)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b"
)
_IP_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:.])")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?![0-9A-Fa-f:])"
)
_MAC_ADDRESS_RE = re.compile(
    r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])"
)
_PHONE_RE = re.compile(
    r"(?<![\w])(?:\+\d{1,3}[ .-]?(?:\(\d{2,4}\)|\d{2,4})[ .-]?"
    r"\d{3,4}[ .-]?\d{3,4}|\(\d{3}\)[ ]*\d{3}[ .-]\d{4}|"
    r"\d{3}[ .-]\d{3}[ .-]\d{4})(?![\w])"
)
_URL_RE = re.compile(r"\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s\]\[<>'\"]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{20,}\b")
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?-----END [^-\r\n]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
_PUBLIC_PEM_RE = re.compile(
    r"-----BEGIN (?:CERTIFICATE|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST)-----"
    r".*?-----END (?:CERTIFICATE|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST)-----",
    re.IGNORECASE | re.DOTALL,
)
_LONG_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
_SENSITIVE_ASSIGNMENT_NAME = (
    r"(?:[A-Za-z][A-Za-z0-9]*[_-])*"
    r"(?:password|passwd|pwd|token|api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|"
    r"client[_-]?secret|authorization|cookie|credential|private[_-]?key|"
    r"license[_-]?key|connection[_-]?string)"
    r"(?:[_-](?:value|file|path|data))?"
)
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9])([\"']?)({_SENSITIVE_ASSIGNMENT_NAME})\1"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}\[{]+)"
)
_IDENTIFIER_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(user|user[_-]?id|customer|customer[_-]?id|tenant|tenant[_-]?id|"
    r"account|account[_-]?id|company|company[_-]?id|organization|organization[_-]?id|"
    r"project|project[_-]?id|dataset|dataset[_-]?id|"
    r"job|job[_-]?id|model|model[_-]?id|deployment|deployment[_-]?id|"
    r"application|application[_-]?id|app|app[_-]?id|trace[_-]?id|"
    r"request[_-]?id|correlation[_-]?id|event[_-]?id|uid|uuid)"
    r"(\s*[:=]\s*)([A-Za-z0-9][A-Za-z0-9._:@/-]{2,})"
)
_HOME_PATH_RE = re.compile(r"(?i)(/(?:home|users)/)([^/\s]+)")
_WINDOWS_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\\s]+)")
_HOSTNAME_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|io|ai|cloud|internal|local|corp|lan|dev|app|co\.uk|de|fr|ca|us)\b",
    re.IGNORECASE,
)

_LOG_SIGNAL_RE = re.compile(
    r"error|fatal|critical|exception|traceback|panic|fail(?:ed|ure)?|"
    r"forbidden|unauthorized|quota|refused|timeout|timed out|unavailable|"
    r"not[\s_-]*ready|oom|evict|backoff|insufficient|no space left|"
    r"permission denied|killed|network.*unreachable|no route to host|"
    r"no such host|dns|lookup|corrupt|deadlock|segfault",
    re.IGNORECASE,
)
_LIFECYCLE_RE = re.compile(
    r"\b(?:start(?:ing|ed|up)?|initializ(?:e|ing|ed)|ready|readiness|"
    r"shut(?:ting)?\s*down|stop(?:ping|ped)|terminat(?:e|ing|ed)|"
    r"restart(?:ing|ed)?|exiting|signal\s+\d+)\b",
    re.IGNORECASE,
)
_TRACE_START_RE = re.compile(
    r"traceback \(most recent call last\)|(?:^|\s)(?:caused by:|exception:)|"
    r"\b[a-z0-9_.]+(?:error|exception):",
    re.IGNORECASE,
)
_TRACE_CONTINUATION_RE = re.compile(
    r"^\s+(?:file\b|at\b|\.\.\.|[a-z0-9_./<>-]+\()|^\s*\^|^\s*caused by:",
    re.IGNORECASE,
)
_OMITTED_LOG_LINES_RE = re.compile(
    r"\[privacy strict: (\d+) lower-signal line\(s\) omitted\]"
)
_NO_SIGNAL_LINES_RE = re.compile(
    r"\[privacy strict\] No diagnostic signal lines retained from (\d+) line\(s\)\."
)

_JSONISH_NAMES = {
    "cert_manager_resources_all_namespaces.txt",
    "events_namespace_raw_json.txt",
    "helm_get_values_release.txt",
    "helm_history_release.txt",
    "helm_list_namespace.txt",
    "ingress_nginx_deployments.txt",
    "jobs_namespace.txt",
    "namespaces.txt",
    "pods_all_namespaces_sorted_by_creation_time.txt",
    "pods_for_log_collection_json.txt",
    "pods_namespace_json.txt",
    "pods_namespace_not_running.txt",
    "pods_namespace_sorted_by_creation_time.txt",
    "service_accounts_namespace.txt",
}
_LEGACY_TABULAR_RESOURCE_FILES = {
    "jobs_namespace.txt": "job",
    "namespaces.txt": "namespace",
    "pods_all_namespaces_sorted_by_creation_time.txt": "pod",
    "pods_namespace_not_running.txt": "pod",
    "pods_namespace_sorted_by_creation_time.txt": "pod",
}
_LOG_ARTIFACT_NAMES = {
    "combined_logs.txt",
    "dr_job_logs.txt",
    "issue_matches.txt",
}
_ALIAS_TOKEN_RE = re.compile(r"\b([A-Z][A-Z0-9_]{1,24})_[A-F0-9]{10}\b")
_EXACT_REPLACEMENT_KINDS = {
    "CONFIG_NAME",
    "JOB",
    "NAMESPACE",
    "NODE",
    "OBJECT",
    "POD",
    "REFERENCE_NAME",
    "RELEASE",
    "SECRET_NAME",
    "SERVICE",
    "SERVICE_ACCOUNT",
    "VOLUME",
    "WORKLOAD",
}


class PrivacyError(RuntimeError):
    """Raised when support-safe artifacts cannot be produced safely."""


@dataclass
class PrivacyStats:
    files_scanned: int = 0
    files_rewritten: int = 0
    bytes_before: int = 0
    bytes_after: int = 0
    aliases_created: dict[str, int] = field(default_factory=dict)
    redactions: dict[str, int] = field(default_factory=dict)
    omitted_files: list[str] = field(default_factory=list)
    residual_remediations: dict[str, int] = field(default_factory=dict)
    residual_findings: dict[str, int] = field(default_factory=dict)
    file_summaries: list[dict[str, Any]] = field(default_factory=list)

    def increment_alias(self, kind: str) -> None:
        self.aliases_created[kind] = self.aliases_created.get(kind, 0) + 1

    def decrement_alias(self, kind: str) -> None:
        remaining = self.aliases_created.get(kind, 0) - 1
        if remaining > 0:
            self.aliases_created[kind] = remaining
        else:
            self.aliases_created.pop(kind, None)

    def increment_redaction(self, kind: str, amount: int = 1) -> None:
        if amount > 0:
            self.redactions[kind] = self.redactions.get(kind, 0) + amount


class _MultiValueReplacer:
    """Replace many literal values in one linear pass.

    A single regular expression containing every Kubernetes resource name can
    become extremely slow on large combined log files.  This compact
    Aho-Corasick matcher keeps processing proportional to the input size while
    preserving the previous leftmost, longest-match replacement behaviour.
    """

    def __init__(self, replacements: dict[str, str]) -> None:
        self._transitions: list[dict[str, int]] = [{}]
        self._failures: list[int] = [0]
        self._outputs: list[list[tuple[int, str]]] = [[]]
        self._maximum_source_length = 0

        for source, replacement in replacements.items():
            if not source:
                continue
            self._maximum_source_length = max(
                self._maximum_source_length, len(source)
            )
            state = 0
            for character in source:
                next_state = self._transitions[state].get(character)
                if next_state is None:
                    next_state = len(self._transitions)
                    self._transitions[state][character] = next_state
                    self._transitions.append({})
                    self._failures.append(0)
                    self._outputs.append([])
                state = next_state
            self._outputs[state].append((len(source), replacement))

        queue: deque[int] = deque(self._transitions[0].values())
        while queue:
            state = queue.popleft()
            for character, next_state in self._transitions[state].items():
                queue.append(next_state)
                failure = self._failures[state]
                while failure and character not in self._transitions[failure]:
                    failure = self._failures[failure]
                self._failures[next_state] = self._transitions[failure].get(
                    character, 0
                )
                inherited = self._outputs[self._failures[next_state]]
                if inherited:
                    self._outputs[next_state].extend(inherited)

        for outputs in self._outputs:
            outputs.sort(key=lambda item: item[0], reverse=True)

    def replace(self, text: str) -> str:
        if not text or len(self._transitions) == 1:
            return text

        # Keep only the longest match at each start offset.  A small sliding
        # window is enough: after maximum_source_length characters, no future
        # match can begin at an earlier offset.  This prevents a highly
        # repetitive multi-gigabyte log from accumulating every match in RAM.
        pending: dict[int, tuple[int, str]] = {}
        pending_starts: list[int] = []
        parts: list[str] = []
        cursor = 0
        protected_until = 0
        state = 0
        for index, character in enumerate(text):
            while state and character not in self._transitions[state]:
                state = self._failures[state]
            state = self._transitions[state].get(character, 0)
            for length, replacement in self._outputs[state]:
                start = index - length + 1
                end = index + 1
                current = pending.get(start)
                if current is None or end > current[0]:
                    if current is None:
                        heapq.heappush(pending_starts, start)
                    pending[start] = (end, replacement)

            safe_start = index - self._maximum_source_length + 1
            while pending_starts and pending_starts[0] <= safe_start:
                start = heapq.heappop(pending_starts)
                match = pending.pop(start, None)
                if match is None or start < max(cursor, protected_until):
                    continue
                end, replacement = match
                if replacement == text[start:end]:
                    # Identity entries protect intentionally retained
                    # operational names from shorter nested replacements.  Do
                    # not rebuild unchanged text or allocate output parts.
                    protected_until = end
                    continue
                parts.append(text[cursor:start])
                parts.append(replacement)
                cursor = end

        while pending_starts:
            start = heapq.heappop(pending_starts)
            match = pending.pop(start, None)
            if match is None or start < max(cursor, protected_until):
                continue
            end, replacement = match
            if replacement == text[start:end]:
                protected_until = end
                continue
            parts.append(text[cursor:start])
            parts.append(replacement)
            cursor = end

        if not parts:
            return text
        parts.append(text[cursor:])
        return "".join(parts)


def _normalized_kind(kind: str) -> str:
    value = re.sub(r"[^A-Za-z0-9]+", "_", str(kind or "value")).strip("_")
    return (value or "value").upper()[:24]


def _opaque_identifier_kind_from_key(value: Any) -> str:
    lowered = str(value or "").casefold()
    if lowered in {
        "app.kubernetes.io/name",
        "app.kubernetes.io/instance",
        "app.kubernetes.io/component",
        "app.kubernetes.io/part-of",
    }:
        return "app"
    terminal = re.split(r"[/.:]", lowered)[-1].replace("-", "_")
    for kind in _PRESERVED_APPLICATION_IDENTIFIER_KINDS:
        if terminal == kind or re.fullmatch(
            re.escape(kind) + r"_?(?:id|name)", terminal
        ):
            return kind
    for kind in _PRESERVED_OPAQUE_ID_KINDS:
        if terminal == kind and kind in {"uid", "uuid"}:
            return kind
        if re.fullmatch(re.escape(kind) + r"_?id", terminal):
            return kind
    return ""


def _looks_opaque_identifier(value: Any) -> bool:
    raw = str(value or "").strip()
    if (
        not raw
        or _EMAIL_RE.search(raw)
        or _PHONE_RE.fullmatch(raw)
        or _URL_RE.fullmatch(raw)
        or _HOSTNAME_RE.fullmatch(raw)
    ):
        return False
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(raw)
        return False
    if _UUID_RE.fullmatch(raw) or _LONG_HEX_RE.fullmatch(raw) or raw.isdigit():
        return True
    return bool(
        len(raw) >= 3
        and any(character.isdigit() for character in raw)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", raw)
    )


def load_or_create_privacy_key(path: Path | None) -> bytes:
    """Load a customer-held key or create it with owner-only permissions."""
    if path is None:
        return secrets.token_bytes(32)

    key_path = path.expanduser().resolve()
    if key_path.exists():
        if not key_path.is_file():
            raise PrivacyError(f"Privacy key path is not a regular file: {key_path}")
        mode = stat.S_IMODE(key_path.stat().st_mode)
        if mode & 0o077:
            raise PrivacyError(
                f"Privacy key file must be owner-only (chmod 600): {key_path}"
            )
        raw = key_path.read_text(encoding="utf-8").strip()
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            key = raw.encode("utf-8")
        if len(key) < 32:
            raise PrivacyError("Privacy key file must contain at least 32 bytes of key material.")
        return key

    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    descriptor = os.open(
        key_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        stat.S_IRUSR | stat.S_IWUSR,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(key.hex() + "\n")
    key_path.chmod(0o600)
    return key


def load_redaction_literals(path: Path | None) -> list[str]:
    if path is None:
        return []
    values: list[str] = []
    for line in path.expanduser().read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if value and not value.startswith("#") and value not in values:
            values.append(value)
    return values


class PrivacyContext:
    """Per-case pseudonymization and redaction context."""

    def __init__(
        self,
        key: bytes,
        *,
        mode: str = "strict",
        network_policy: str = "pseudonymize",
        literals: Sequence[str] = (),
        stats: PrivacyStats | None = None,
    ) -> None:
        if mode not in SUPPORTED_PRIVACY_MODES:
            raise PrivacyError(
                f"Unsupported privacy mode {mode!r}; expected one of {SUPPORTED_PRIVACY_MODES}."
            )
        if network_policy not in SUPPORTED_NETWORK_PRIVACY_POLICIES:
            raise PrivacyError(
                f"Unsupported network privacy policy {network_policy!r}; expected "
                f"one of {SUPPORTED_NETWORK_PRIVACY_POLICIES}."
            )
        if len(key) < 32:
            raise PrivacyError("Privacy pseudonym key must contain at least 32 bytes.")
        self.key = bytes(key)
        self.mode = mode
        self.network_policy = network_policy
        self.stats = stats or PrivacyStats()
        self._aliases: dict[tuple[str, str], str] = {}
        self._preserved_identifiers: set[str] = set()
        self._preserved_tokens: dict[str, str] = {}
        self._preserved_values: list[str] = []
        self._exact_replacements: dict[str, str] = {}
        self._replacement_engine: _MultiValueReplacer | None = None
        self._literals = sorted(
            {str(value) for value in literals if len(str(value)) >= 2},
            key=len,
            reverse=True,
        )
        self._literal_aliases: dict[str, str] = {}
        for literal in self._literals:
            self._literal_aliases[literal.casefold()] = self.alias(
                "customer_literal", literal
            )
        self._literal_pattern = (
            re.compile(
                "|".join(re.escape(value) for value in self._literals),
                re.IGNORECASE,
            )
            if self._literals
            else None
        )

    @property
    def scope_id(self) -> str:
        return "scope-" + hashlib.sha256(self.key).hexdigest()[:12]

    def alias(self, kind: str, raw_value: Any) -> str:
        raw = str(raw_value or "").strip()
        if not raw:
            return raw
        normalized_kind = _normalized_kind(kind)
        if (
            raw in self._preserved_identifiers
            and normalized_kind in _PRESERVED_OPERATIONAL_ALIAS_KINDS
        ):
            return raw
        key = (normalized_kind, raw)
        existing = self._aliases.get(key)
        if existing:
            return existing
        digest = hmac.new(
            self.key,
            (normalized_kind + "\0" + raw).encode("utf-8", errors="replace"),
            hashlib.sha256,
        ).hexdigest()[:10].upper()
        value = f"{normalized_kind}_{digest}"
        self._aliases[key] = value
        if normalized_kind in _EXACT_REPLACEMENT_KINDS and len(raw) >= 4:
            if raw not in self._exact_replacements:
                self._exact_replacements[raw] = value
                self._replacement_engine = None
        self.stats.increment_alias(normalized_kind.lower())
        return value

    def namespace(self, value: Any) -> str:
        return self.resource_name("namespace", value)

    def _can_retain_operational_identifier(self, value: Any) -> bool:
        raw = str(value or "")
        if not raw:
            return False
        if any(
            pattern.search(raw)
            for pattern in (
                _PRIVATE_KEY_RE,
                _PUBLIC_PEM_RE,
                _LONG_BASE64_RE,
                _JWT_RE,
                _AWS_ACCESS_KEY_RE,
                _BEARER_RE,
                _SENSITIVE_ASSIGNMENT_RE,
                _EMAIL_RE,
                _MAC_ADDRESS_RE,
                _PHONE_RE,
            )
        ):
            return False
        for pattern in (_IP_CANDIDATE_RE, _IPV6_CANDIDATE_RE):
            for match in pattern.finditer(raw):
                try:
                    parsed = ipaddress.ip_address(match.group(0))
                except ValueError:
                    continue
                if not self.ip_is_intentionally_retained(parsed):
                    return False
        return True

    def _preserve_identifier(self, value: Any, *, protect_in_text: bool = True) -> str:
        raw = str(value or "")
        if not raw:
            return raw
        if raw not in self._preserved_identifiers:
            self._preserved_identifiers.add(raw)
            for alias_kind in _PRESERVED_OPERATIONAL_ALIAS_KINDS:
                if self._aliases.pop((alias_kind, raw), None) is not None:
                    self.stats.decrement_alias(alias_kind.lower())
        if not protect_in_text or raw in self._preserved_tokens:
            return raw
        token = f"\ue000{len(self._preserved_values)}\ue001"
        self._preserved_values.append(raw)
        self._preserved_tokens[raw] = token
        # A full-value token wins the replacer's leftmost-longest match.  It
        # protects retained identifiers from shorter nested replacements and
        # from later UUID, hostname, and long-ID rules.  Tokens are restored
        # before output leaves sanitize_text().
        self._exact_replacements[raw] = token
        self._replacement_engine = None
        return raw

    def _restore_preserved_identifiers(self, text: str) -> str:
        if "\ue000" not in text:
            return text

        def restore(match: re.Match[str]) -> str:
            index = int(match.group(1))
            if 0 <= index < len(self._preserved_values):
                return self._preserved_values[index]
            return match.group(0)

        return re.sub(r"\ue000(\d+)\ue001", restore, text)

    def resource_name(self, kind: Any, value: Any) -> str:
        resource_kind = str(kind or "object").lower()
        raw = str(value or "")
        if not raw:
            return raw
        if resource_kind in {"container", "initcontainer"}:
            return raw
        if (
            resource_kind in _PRESERVED_OPERATIONAL_RESOURCE_KINDS
            and self._can_retain_operational_identifier(raw)
        ):
            return self._preserve_identifier(raw)
        aliases = {
            "node": "node",
            "service": "service",
            "serviceaccount": "service_account",
            "persistentvolumeclaim": "volume",
            "persistentvolume": "volume",
            "secret": "secret_name",
            "configmap": "config_name",
        }
        alias_kind = aliases.get(
            resource_kind,
            resource_kind
            if resource_kind in _PRESERVED_OPERATIONAL_RESOURCE_KINDS
            else "object",
        )
        return self.alias(alias_kind, raw)

    def identity(self, kind: Any, value: Any) -> str:
        key = str(kind or "identity").casefold()
        identity_kind = _opaque_identifier_kind_from_key(key)
        raw = str(value or "")
        should_retain = (
            identity_kind in _PRESERVED_APPLICATION_IDENTIFIER_KINDS
            or identity_kind in {"uid", "uuid"}
            or (
                identity_kind in _PRESERVED_OPAQUE_ID_KINDS
                and _looks_opaque_identifier(raw)
            )
        )
        if should_retain and self._can_retain_operational_identifier(raw):
            return self._preserve_identifier(
                raw,
                protect_in_text=(
                    identity_kind in _PRESERVED_APPLICATION_IDENTIFIER_KINDS
                    or identity_kind not in {"uid", "uuid"}
                    or bool(_LONG_HEX_RE.search(raw))
                ),
            )
        alias_kind = re.sub(r"[_-]?(?:id|name)$", "", key)
        return self.alias(alias_kind or identity_kind or "identity", raw)

    def is_preserved_identifier(self, value: Any) -> bool:
        return str(value or "") in self._preserved_identifiers

    def ip(self, value: Any) -> str:
        raw = str(value or "")
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError:
            return self.alias("ip", raw)
        if self.ip_is_intentionally_retained(parsed):
            return self._preserve_identifier(raw, protect_in_text=False)
        if parsed.is_loopback:
            kind = "ip_loopback"
        elif parsed.is_private:
            kind = "ip_private"
        else:
            kind = "ip_public"
        return self.alias(kind, raw)

    def ip_is_intentionally_retained(
        self, value: ipaddress.IPv4Address | ipaddress.IPv6Address | str
    ) -> bool:
        try:
            parsed = value if isinstance(
                value, (ipaddress.IPv4Address, ipaddress.IPv6Address)
            ) else ipaddress.ip_address(value)
        except ValueError:
            return False
        if parsed.is_loopback or parsed.is_unspecified:
            return True
        return self.network_policy == "retain-private" and not parsed.is_global

    def replace_known_values(
        self,
        text: str,
        *,
        restore_preserved: bool = True,
    ) -> str:
        if not text:
            return text
        output = text
        if self._exact_replacements:
            if self._replacement_engine is None:
                self._replacement_engine = _MultiValueReplacer(
                    self._exact_replacements
                )
            output = self._replacement_engine.replace(output)
        if self._literal_pattern is not None:
            def replace_literal(match: re.Match[str]) -> str:
                existing = self._literal_aliases.get(match.group(0).casefold())
                if existing:
                    return existing
                return self.alias("customer_literal", match.group(0))

            output = self._literal_pattern.sub(
                replace_literal,
                output,
            )
        if restore_preserved:
            output = self._restore_preserved_identifiers(output)
        return output

    def sanitize_url(self, value: str) -> str:
        try:
            parsed = urlsplit(value)
        except ValueError:
            self.stats.increment_redaction("url")
            return "URL_<redacted>"
        hostname = parsed.hostname or ""
        if hostname:
            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                safe_host = self.alias("host", hostname)
            else:
                safe_host = self.ip(hostname)
        else:
            safe_host = "HOST_REDACTED"
        try:
            port = parsed.port
        except ValueError:
            port = None
        netloc = safe_host + (f":{port}" if port else "")
        if parsed.username or parsed.password:
            netloc = "CREDENTIAL_REDACTED@" + netloc
            self.stats.increment_redaction("url_credentials")

        safe_segments: list[str] = []
        for segment in parsed.path.split("/"):
            decoded = segment
            if not segment:
                safe_segments.append(segment)
            elif _LONG_HEX_RE.fullmatch(decoded):
                safe_segments.append(self.alias("path_value", decoded))
            else:
                safe_segments.append(decoded)
        query = urlencode(
            [(key, "REDACTED") for key, _value in parse_qsl(parsed.query, keep_blank_values=True)]
        )
        if parsed.query:
            self.stats.increment_redaction("url_query_values")
        return urlunsplit(
            (parsed.scheme, netloc, "/".join(safe_segments), query, "")
        )

    def hostname(self, value: Any) -> str:
        raw = str(value or "")
        if raw.casefold() in _PUBLIC_TECHNICAL_HOSTNAMES:
            return raw
        return self.alias("host", raw)

    def metadata_key(self, value: Any) -> str:
        raw = str(value or "")
        lowered = raw.lower()
        if lowered.startswith(_PUBLIC_METADATA_KEY_PREFIXES):
            return raw
        return self.sanitize_text(raw)

    def metadata_value(self, category: str, key: Any, value: Any) -> str:
        identity_kind = _opaque_identifier_kind_from_key(key)
        if identity_kind:
            return self.identity(key, value)
        if category == "annotation" and str(key or "").casefold().startswith(
            _OPERATIONAL_NETWORK_ANNOTATION_PREFIXES
        ):
            return self.sanitize_text(value)
        return self.alias(category, value)

    def sanitize_text(self, value: Any) -> str:
        text = str(value or "").replace("\x00", "")
        text = self.replace_known_values(text, restore_preserved=False)

        text, count = _PRIVATE_KEY_RE.subn("<PRIVATE_KEY_REDACTED>", text)
        self.stats.increment_redaction("private_key", count)
        text, count = _PUBLIC_PEM_RE.subn("<CERTIFICATE_DATA_REDACTED>", text)
        self.stats.increment_redaction("certificate_data", count)
        text, count = _JWT_RE.subn("<JWT_REDACTED>", text)
        self.stats.increment_redaction("jwt", count)
        text, count = _AWS_ACCESS_KEY_RE.subn("<ACCESS_KEY_REDACTED>", text)
        self.stats.increment_redaction("access_key", count)
        text, count = _BEARER_RE.subn(lambda match: match.group(1) + " <REDACTED>", text)
        self.stats.increment_redaction("authorization", count)
        text, count = _SENSITIVE_ASSIGNMENT_RE.subn(
            lambda match: (
                match.group(1)
                + match.group(2)
                + match.group(1)
                + match.group(3)
                + "<REDACTED>"
            ),
            text,
        )
        self.stats.increment_redaction("sensitive_assignment", count)

        def replace_identifier(match: re.Match[str]) -> str:
            key = match.group(1)
            raw = match.group(3)
            safe_value = self.identity(key, raw)
            if self.is_preserved_identifier(raw):
                safe_value = self._preserved_tokens.get(raw, safe_value)
            return key + match.group(2) + safe_value

        text = _IDENTIFIER_ASSIGNMENT_RE.sub(replace_identifier, text)
        text = _URL_RE.sub(lambda match: self.sanitize_url(match.group(0)), text)
        text = _EMAIL_RE.sub(lambda match: self.alias("email", match.group(0)), text)

        def replace_ip(match: re.Match[str]) -> str:
            raw = match.group(0)
            try:
                parsed = ipaddress.ip_address(raw)
            except ValueError:
                return raw
            return self.ip(raw)

        text = _IP_CANDIDATE_RE.sub(replace_ip, text)
        text = _IPV6_CANDIDATE_RE.sub(replace_ip, text)
        text = _MAC_ADDRESS_RE.sub(
            lambda match: self.alias("mac", match.group(0)), text
        )
        text = _PHONE_RE.sub(
            lambda match: self.alias("phone", match.group(0)), text
        )
        text = _LONG_BASE64_RE.sub(
            lambda match: self.alias("encoded_blob", match.group(0)), text
        )
        text = _LONG_HEX_RE.sub(lambda match: self.alias("long_id", match.group(0)), text)
        text = _HOSTNAME_RE.sub(lambda match: self.hostname(match.group(0)), text)
        text = _HOME_PATH_RE.sub(
            lambda match: match.group(1) + self.alias("local_user", match.group(2)),
            text,
        )
        text = _WINDOWS_USER_PATH_RE.sub(
            lambda match: match.group(1) + self.alias("local_user", match.group(2)),
            text,
        )
        return self._restore_preserved_identifiers(text)

    def sanitize_residual_text(self, value: Any) -> tuple[str, dict[str, int]]:
        """Remove residual high-confidence patterns without retaining known values."""
        text = str(value or "").replace("\x00", "")
        remediated: dict[str, int] = {}

        def replace(
            name: str,
            pattern: re.Pattern[str],
            replacement: str | Callable[[re.Match[str]], str],
        ) -> None:
            nonlocal text
            text, count = pattern.subn(replacement, text)
            if count:
                remediated[name] = remediated.get(name, 0) + count
                self.stats.increment_redaction(f"residual_{name}", count)

        replace("private_key", _PRIVATE_KEY_RE, "<PRIVATE_KEY_REDACTED>")
        replace("certificate_data", _PUBLIC_PEM_RE, "<CERTIFICATE_DATA_REDACTED>")
        replace("jwt", _JWT_RE, "<JWT_REDACTED>")
        replace("access_key", _AWS_ACCESS_KEY_RE, "<ACCESS_KEY_REDACTED>")
        replace(
            "authorization",
            _BEARER_RE,
            lambda match: match.group(1) + " <REDACTED>",
        )

        def replace_assignment(match: re.Match[str]) -> str:
            if _is_redacted_assignment_value(match.group(4)):
                return match.group(0)
            remediated["sensitive_assignment"] = (
                remediated.get("sensitive_assignment", 0) + 1
            )
            self.stats.increment_redaction("residual_sensitive_assignment")
            return (
                match.group(1)
                + match.group(2)
                + match.group(1)
                + match.group(3)
                + "<REDACTED>"
            )

        text = _SENSITIVE_ASSIGNMENT_RE.sub(replace_assignment, text)
        replace("email", _EMAIL_RE, lambda match: self.alias("email", match.group(0)))

        def replace_ip(match: re.Match[str]) -> str:
            raw = match.group(0)
            try:
                parsed = ipaddress.ip_address(raw)
            except ValueError:
                return raw
            if self.ip_is_intentionally_retained(parsed):
                return raw
            remediated["ip"] = remediated.get("ip", 0) + 1
            self.stats.increment_redaction("residual_ip")
            return self.ip(raw)

        text = _IP_CANDIDATE_RE.sub(replace_ip, text)
        text = _IPV6_CANDIDATE_RE.sub(replace_ip, text)
        replace("mac_address", _MAC_ADDRESS_RE, lambda match: self.alias("mac", match.group(0)))
        replace("phone", _PHONE_RE, lambda match: self.alias("phone", match.group(0)))
        replace(
            "encoded_blob",
            _LONG_BASE64_RE,
            lambda match: self.alias("encoded_blob", match.group(0)),
        )
        return text, remediated


def _json_payload(text: str) -> tuple[Any, tuple[int, int] | None]:
    stripped = text.strip()
    if stripped:
        try:
            return json.loads(stripped), (text.find(stripped), text.find(stripped) + len(stripped))
        except (TypeError, ValueError):
            pass
    marker = "# STDOUT"
    if marker not in text:
        return None, None
    start = text.find(marker) + len(marker)
    while start < len(text) and text[start] in "\r\n":
        start += 1
    end = text.find("# STDERR", start)
    if end < 0:
        end = len(text)
    candidate = text[start:end].strip()
    if candidate.startswith("USER-SUPPLIED VALUES:"):
        candidate = candidate.split("USER-SUPPLIED VALUES:", 1)[1].lstrip()
        start = text.find(candidate, start, end)
    try:
        return json.loads(candidate), (start, start + len(candidate))
    except (TypeError, ValueError):
        return None, None


def _singular_kind(value: Any) -> str:
    kind = str(value or "Object")
    return kind[:-4] if kind.lower().endswith("list") else kind


def inventory_json(value: Any, context: PrivacyContext, *, inherited_kind: str = "Object") -> None:
    if isinstance(value, list):
        for item in value:
            inventory_json(item, context, inherited_kind=inherited_kind)
        return
    if not isinstance(value, dict):
        return

    kind = _singular_kind(value.get("kind") or inherited_kind)
    normalized_keys = {str(key).lower().replace("-", "_") for key in value}
    helm_release = {"name", "namespace", "revision", "status"}.issubset(
        normalized_keys
    )
    if helm_release and value.get("name"):
        context.alias("release", value["name"])
    metadata = value.get("metadata")
    if isinstance(metadata, dict):
        if metadata.get("name"):
            context.resource_name(kind, metadata["name"])
        if metadata.get("namespace"):
            context.namespace(metadata["namespace"])
        if metadata.get("uid"):
            if isinstance(metadata["uid"], str):
                context.identity("uid", metadata["uid"])
        for field in ("labels", "annotations"):
            values = metadata.get(field)
            if not isinstance(values, dict):
                continue
            for metadata_key, metadata_value in values.items():
                identity_kind = _opaque_identifier_kind_from_key(
                    metadata_key
                )
                if identity_kind:
                    context.identity(metadata_key, metadata_value)
        for owner in metadata.get("ownerReferences") or []:
            if isinstance(owner, dict) and owner.get("name"):
                context.resource_name(owner.get("kind") or "workload", owner["name"])

    involved = value.get("involvedObject") or value.get("regarding")
    if isinstance(involved, dict):
        if involved.get("name"):
            context.resource_name(involved.get("kind") or "object", involved["name"])
        if involved.get("namespace"):
            context.namespace(involved["namespace"])
        if involved.get("uid"):
            if isinstance(involved["uid"], str):
                context.identity("uid", involved["uid"])

    spec = value.get("spec")
    if isinstance(spec, dict):
        if spec.get("nodeName"):
            context.resource_name("node", spec["nodeName"])
        if spec.get("serviceAccountName"):
            context.resource_name("serviceaccount", spec["serviceAccountName"])
        for key in ("clusterIP", "loadBalancerIP"):
            if spec.get(key) and str(spec[key]).lower() != "none":
                context.ip(spec[key])

    status = value.get("status")
    if isinstance(status, dict):
        for key in ("hostIP", "podIP"):
            if status.get(key):
                context.ip(status[key])

    items = value.get("items")
    if isinstance(items, list):
        for item in items:
            inventory_json(item, context, inherited_kind=kind)

    for key, item in value.items():
        if key in {"metadata", "involvedObject", "regarding", "spec", "status", "items"}:
            continue
        lowered = str(key).lower().replace("-", "_")
        if isinstance(item, str):
            if helm_release and lowered == "name":
                context.alias("release", item)
            elif lowered in {"namespace", "core_namespace"}:
                context.namespace(item)
            elif lowered in _OPERATIONAL_RESOURCE_REFERENCE_KEYS:
                context.resource_name(
                    _OPERATIONAL_RESOURCE_REFERENCE_KEYS[lowered], item
                )
            elif lowered in {"node", "nodename", "node_name"}:
                context.resource_name("node", item)
            elif lowered in {"serviceaccountname", "service_account"}:
                context.resource_name("serviceaccount", item)
            elif _REFERENCE_NAME_KEY_RE.search(lowered):
                context.alias("reference_name", item)
            elif _IDENTITY_KEY_RE.search(lowered):
                context.identity(lowered, item)
            elif _IP_KEY_RE.search(lowered) and item.lower() != "none":
                context.ip(item)
        if isinstance(item, (dict, list)):
            inventory_json(item, context, inherited_kind=kind)


def _sanitize_metadata(metadata: dict[str, Any], context: PrivacyContext, kind: str) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in metadata.items():
        lowered = key.lower()
        if key == "name":
            output[key] = context.resource_name(kind, value)
        elif key == "namespace":
            output[key] = context.namespace(value)
        elif lowered == "uid":
            output[key] = (
                context.identity("uid", value)
                if isinstance(value, str)
                else value
            )
        elif lowered in {"resourceversion", "generation"}:
            output[key] = context.alias(lowered, value)
        elif key in {"labels"} and isinstance(value, dict):
            output[key] = {
                context.metadata_key(label): context.metadata_value(
                    "label", label, label_value
                )
                for label, label_value in value.items()
            }
        elif key == "annotations" and isinstance(value, dict):
            output[key] = {
                context.metadata_key(annotation): context.metadata_value(
                    "annotation", annotation, annotation_value
                )
                for annotation, annotation_value in value.items()
            }
        elif key == "ownerReferences" and isinstance(value, list):
            owners: list[Any] = []
            for owner in value:
                if not isinstance(owner, dict):
                    owners.append(owner)
                    continue
                safe_owner = dict(owner)
                if owner.get("name"):
                    safe_owner["name"] = context.resource_name(
                        owner.get("kind") or "workload", owner["name"]
                    )
                if owner.get("uid"):
                    safe_owner["uid"] = (
                        context.identity("uid", owner["uid"])
                        if isinstance(owner["uid"], str)
                        else owner["uid"]
                    )
                owners.append(safe_owner)
            output[key] = owners
        elif lowered == "managedfields":
            context.stats.increment_redaction("managed_fields")
            continue
        else:
            output[key] = sanitize_json(value, context, inherited_kind=kind, path=("metadata", key))
    return output


def sanitize_json(
    value: Any,
    context: PrivacyContext,
    *,
    inherited_kind: str = "Object",
    path: tuple[str, ...] = (),
) -> Any:
    if isinstance(value, list):
        return [
            sanitize_json(item, context, inherited_kind=inherited_kind, path=path + ("[]",))
            for item in value
        ]
    if not isinstance(value, dict):
        if isinstance(value, str):
            return context.sanitize_text(value)
        return value

    kind = _singular_kind(value.get("kind") or inherited_kind)
    metadata = value.get("metadata")
    if isinstance(metadata, dict) and metadata.get("name"):
        # Register intentional operational-name retention before nested fields
        # and free text are sanitized.
        context.resource_name(kind, metadata["name"])
    normalized_keys = {str(key).lower().replace("-", "_") for key in value}
    network_address_record = str(value.get("type") or "").casefold() in {
        "internalip",
        "externalip",
    }
    helm_release = {"name", "namespace", "revision", "status"}.issubset(
        normalized_keys
    )
    output: dict[str, Any] = {}
    for key, item in value.items():
        lowered = str(key).lower().replace("-", "_")
        current_path = path + (str(key),)
        if key == "metadata" and isinstance(item, dict):
            output[key] = _sanitize_metadata(item, context, kind)
            continue
        if helm_release and lowered == "name" and isinstance(item, str):
            output[key] = context.alias("release", item)
            continue
        if kind.lower() == "secret" and lowered in {"data", "stringdata"}:
            output[key] = "<REDACTED>"
            context.stats.increment_redaction("kubernetes_secret_payload")
            continue
        if _SENSITIVE_KEY_RE.search(lowered) and not _REFERENCE_NAME_KEY_RE.search(lowered):
            output[key] = "<REDACTED>"
            context.stats.increment_redaction("sensitive_json_field")
            continue
        if key in {"labels", "selector", "matchLabels"} and isinstance(item, dict):
            output[key] = {
                context.metadata_key(label): context.metadata_value(
                    "label", label, label_value
                )
                for label, label_value in item.items()
            }
            continue
        if lowered in {"namespace", "core_namespace"} and isinstance(item, str):
            output[key] = context.namespace(item)
            continue
        if (
            lowered in _OPERATIONAL_RESOURCE_REFERENCE_KEYS
            and isinstance(item, str)
        ):
            output[key] = context.resource_name(
                _OPERATIONAL_RESOURCE_REFERENCE_KEYS[lowered], item
            )
            continue
        if lowered in {"node", "nodename", "node_name"} and isinstance(item, str):
            output[key] = context.resource_name("node", item)
            continue
        if lowered in {"serviceaccountname", "service_account"} and isinstance(item, str):
            output[key] = context.resource_name("serviceaccount", item)
            continue
        if lowered == "uid" and isinstance(item, (str, int)):
            output[key] = (
                context.identity("uid", item)
                if isinstance(item, str)
                else item
            )
            continue
        if lowered == "resourceversion" and isinstance(item, (str, int)):
            output[key] = context.alias(lowered, item)
            continue
        if _IP_KEY_RE.search(lowered) and isinstance(item, str) and item.lower() != "none":
            output[key] = context.ip(item)
            continue
        if (
            network_address_record
            and lowered == "address"
            and isinstance(item, str)
        ):
            output[key] = context.ip(item)
            continue
        if lowered == "value" and "env" in {segment.lower() for segment in path}:
            output[key] = "<REDACTED>"
            context.stats.increment_redaction("literal_environment_value")
            continue
        if _REFERENCE_NAME_KEY_RE.search(lowered) and isinstance(item, str):
            output[key] = context.alias("reference_name", item)
            continue
        if _IDENTITY_KEY_RE.search(lowered) and isinstance(item, str):
            output[key] = context.identity(lowered, item)
            continue
        if lowered == "image" and isinstance(item, str):
            output[key] = context.sanitize_text(item)
            continue
        if _MESSAGE_KEY_RE.search(lowered) and isinstance(item, str):
            output[key] = context.sanitize_text(item)
            continue
        output[key] = sanitize_json(
            item,
            context,
            inherited_kind=kind,
            path=current_path,
        )
    return output


def sanitize_json_text(text: str, context: PrivacyContext) -> tuple[str, bool]:
    value, span = _json_payload(text)
    if span is None:
        return context.sanitize_text(text), False
    inventory_json(value, context)
    safe = sanitize_json(value, context)
    rendered = json.dumps(safe, indent=2, sort_keys=True, ensure_ascii=False)
    start, end = span
    return (
        context.sanitize_text(text[:start]) + rendered + context.sanitize_text(text[end:]),
        True,
    )


def reduce_log_to_signals(text: str) -> str:
    """Keep errors, bounded traces, lifecycle boundaries, and nearby context."""
    lines = text.splitlines()
    if not lines:
        return ""
    keep: set[int] = set()
    trace_starts: list[int] = []
    for index, line in enumerate(lines):
        if _LOG_SIGNAL_RE.search(line):
            keep.update(range(max(0, index - 2), min(len(lines), index + 4)))
        if _LIFECYCLE_RE.search(line):
            keep.update(range(max(0, index - 1), min(len(lines), index + 2)))
        if _TRACE_START_RE.search(line):
            trace_starts.append(index)
        if line.startswith("=====") or line.startswith("# STDERR"):
            keep.add(index)

    for start in trace_starts[:40]:
        keep.add(start)
        for index in range(start + 1, min(len(lines), start + 81)):
            line = lines[index]
            if not line.strip():
                keep.add(index)
                break
            if not _TRACE_CONTINUATION_RE.search(line) and re.match(
                r"^\d{4}-\d{2}-\d{2}[T ]", line
            ):
                break
            keep.add(index)

    if not keep:
        return f"[privacy strict] No diagnostic signal lines retained from {len(lines)} line(s).\n"
    rendered: list[str] = []
    previous: int | None = None
    ordered_keep = sorted(keep)
    if ordered_keep[0] > 0:
        rendered.append(
            f"... [privacy strict: {ordered_keep[0]} lower-signal line(s) omitted] ..."
        )
    for index in ordered_keep:
        if previous is not None and index > previous + 1:
            rendered.append(
                f"... [privacy strict: {index - previous - 1} lower-signal line(s) omitted] ..."
            )
        rendered.append(lines[index])
        previous = index
    if previous is not None and previous < len(lines) - 1:
        rendered.append(
            f"... [privacy strict: {len(lines) - previous - 1} lower-signal line(s) omitted] ..."
        )
    return "\n".join(rendered) + "\n"


def _omitted_log_line_count(reduced_text: str) -> int:
    no_signal = _NO_SIGNAL_LINES_RE.search(reduced_text)
    if no_signal:
        return int(no_signal.group(1))
    return sum(
        int(match.group(1)) for match in _OMITTED_LOG_LINES_RE.finditer(reduced_text)
    )


def _is_json_candidate(path: Path) -> bool:
    return path.suffix.lower() == ".json" or path.name in _JSONISH_NAMES


def _is_log_artifact(path: Path) -> bool:
    parts = set(path.parts)
    return (
        "container-logs" in parts
        or "cluster-state-logs" in parts
        or path.name in _LOG_ARTIFACT_NAMES
    )


def _read_text(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def _inventory_tree(roots: Sequence[Path], context: PrivacyContext) -> None:
    for root in roots:
        if not root.exists():
            continue
        paths = [root] if root.is_file() else sorted(root.rglob("*"))
        for path in paths:
            if not path.is_file() or not _is_json_candidate(path):
                continue
            text = _read_text(path)
            if text is None:
                continue
            value, _span = _json_payload(text)
            if value is not None:
                inventory_json(value, context)
                continue
            resource_kind = _LEGACY_TABULAR_RESOURCE_FILES.get(path.name)
            if not resource_kind or "# STDOUT" not in text:
                continue
            table = text.split("# STDOUT", 1)[1].split("# STDERR", 1)[0]
            name_column: int | None = None
            for line in table.splitlines():
                columns = line.split()
                if not columns:
                    continue
                if name_column is None:
                    lowered_columns = [column.casefold() for column in columns]
                    if "name" in lowered_columns:
                        name_column = lowered_columns.index("name")
                    continue
                if len(columns) <= name_column or columns[0].casefold() == "no":
                    continue
                context.resource_name(resource_kind, columns[name_column])


def _rename_mapped_paths(root: Path, context: PrivacyContext) -> None:
    if not root.exists() or not root.is_dir():
        return
    for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        safe_name = context.replace_known_values(path.name)
        if safe_name == path.name:
            continue
        destination = path.with_name(safe_name)
        if destination.exists():
            digest = hmac.new(
                context.key,
                path.as_posix().encode("utf-8", errors="replace"),
                hashlib.sha256,
            ).hexdigest()[:8]
            destination = path.with_name(f"{destination.stem}_{digest}{destination.suffix}")
        path.rename(destination)


def _safe_manifest_path(path: Path, root: Path, context: PrivacyContext) -> str:
    if root.is_file():
        rendered = root.name
    else:
        try:
            rendered = (Path(root.name) / path.relative_to(root)).as_posix()
        except ValueError:
            rendered = path.name
    return context.sanitize_text(rendered)


def _count_delta(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
    return {
        key: value - before.get(key, 0)
        for key, value in sorted(after.items())
        if value - before.get(key, 0) > 0
    }


def _pseudonym_occurrences(text: str) -> dict[str, int]:
    counts = Counter(match.group(1).lower() for match in _ALIAS_TOKEN_RE.finditer(text))
    return dict(sorted(counts.items()))


def _harden_permissions(roots: Sequence[Path]) -> None:
    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            with contextlib.suppress(OSError):
                root.chmod(0o600)
            continue
        with contextlib.suppress(OSError):
            root.chmod(0o700)
        for path in root.rglob("*"):
            with contextlib.suppress(OSError):
                path.chmod(0o700 if path.is_dir() else 0o600)


def _is_redacted_assignment_value(value: str) -> bool:
    normalized = value.strip("\\\"'").upper()
    # A trailing '$' is retained when a shell command contains an assignment
    # immediately before an end-of-line anchor.  Do not accept arbitrary text
    # around the marker: '<REDACTED>$suffix' must still fail closed.
    return normalized in {"<REDACTED>", "<REDACTED>$"}


def _residual_scan(
    roots: Sequence[Path], context: PrivacyContext
) -> dict[str, int]:
    findings, _affected_paths = _residual_scan_details(roots, context)
    return findings


def _residual_scan_details(
    roots: Sequence[Path], context: PrivacyContext
) -> tuple[dict[str, int], list[Path]]:
    findings: dict[str, int] = {}
    affected_paths: set[Path] = set()
    checks = {
        "private_key": _PRIVATE_KEY_RE,
        "certificate_data": _PUBLIC_PEM_RE,
        "encoded_blob": _LONG_BASE64_RE,
        "jwt": _JWT_RE,
        "access_key": _AWS_ACCESS_KEY_RE,
        "authorization": _BEARER_RE,
        "sensitive_assignment": _SENSITIVE_ASSIGNMENT_RE,
        "email": _EMAIL_RE,
        "ipv4": _IP_CANDIDATE_RE,
        "ipv6": _IPV6_CANDIDATE_RE,
        "mac_address": _MAC_ADDRESS_RE,
        "phone": _PHONE_RE,
    }
    for root in roots:
        if not root.exists():
            continue
        paths = [root] if root.is_file() else root.rglob("*")
        for path in paths:
            if not path.is_file() or path.name == "privacy_manifest.json":
                continue
            text = _read_text(path)
            if text is None:
                continue
            for name, pattern in checks.items():
                matches = pattern.finditer(text)
                if name == "sensitive_assignment":
                    count = sum(
                        1
                        for match in matches
                        if not _is_redacted_assignment_value(match.group(4))
                    )
                elif name in {"ipv4", "ipv6"}:
                    count = 0
                    for match in matches:
                        candidate = match.group(0)
                        with contextlib.suppress(ValueError):
                            parsed = ipaddress.ip_address(candidate)
                            if context.ip_is_intentionally_retained(parsed):
                                continue
                            count += 1
                else:
                    count = sum(1 for _match in matches)
                if count:
                    findings[name] = findings.get(name, 0) + count
                    affected_paths.add(path)
    return findings, sorted(affected_paths)


def _remediate_residual_findings(
    paths: Sequence[Path], context: PrivacyContext
) -> tuple[dict[str, int], int]:
    remediated: dict[str, int] = {}
    files_rewritten = 0
    for path in paths:
        text = _read_text(path)
        if text is None:
            continue
        safe_text, counts = context.sanitize_residual_text(text)
        if not counts:
            continue
        before = len(text.encode("utf-8", errors="replace"))
        after = len(safe_text.encode("utf-8", errors="replace"))
        path.write_text(safe_text, encoding="utf-8")
        context.stats.bytes_after += after - before
        files_rewritten += 1
        for name, count in counts.items():
            remediated[name] = remediated.get(name, 0) + count
    return dict(sorted(remediated.items())), files_rewritten


def _manifest(context: PrivacyContext) -> dict[str, Any]:
    stats = context.stats
    return {
        "schema": "datarobot-troubleshoot-privacy-manifest-v1",
        "policy_version": PRIVACY_POLICY_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "privacy_mode": context.mode,
        "network_privacy_policy": context.network_policy,
        "pseudonym_scope_id": context.scope_id,
        "implementation": "python-standard-library-only",
        "raw_to_alias_map_included": False,
        "data_handling": {
            "collection_phase_upload_step_present": False,
            "collection_phase_telemetry_present": False,
            "external_service_used_for_sanitization": False,
            "network_privacy_policy": context.network_policy,
            "private_network_topology_retained": (
                context.network_policy == "retain-private"
            ),
            "cluster_access": "kubectl and helm use the customer's existing local configuration",
            "archive_destination": "customer-configured local filesystem",
            "raw_working_data": "may exist temporarily on the customer-controlled filesystem and is sanitized in place before ZIP creation; secure deletion is not claimed",
            "model_or_analyzer_invoked": False,
            "model_or_analyzer_notice": (
                "No LLM, model endpoint, analyzer, upload client, or telemetry client "
                "is invoked by this collector."
            ),
        },
        "transformations": [dict(item) for item in PRIVACY_TRANSFORMATIONS],
        "files_scanned": stats.files_scanned,
        "files_rewritten": stats.files_rewritten,
        "bytes_before": stats.bytes_before,
        "bytes_after": stats.bytes_after,
        "aliases_created": dict(sorted(stats.aliases_created.items())),
        "redactions": dict(sorted(stats.redactions.items())),
        "omitted_files": sorted(stats.omitted_files),
        "file_summaries": sorted(
            stats.file_summaries,
            key=lambda item: (str(item.get("path", "")), str(item.get("action", ""))),
        ),
        "residual_remediations": dict(
            sorted(stats.residual_remediations.items())
        ),
        "residual_findings": dict(sorted(stats.residual_findings.items())),
        "safe_to_archive": not bool(stats.residual_findings),
        "limitations": [
            "Free-text personal names that do not match a configured literal or a structured identifier may not be detectable without a local NER model.",
            "Typed pseudonyms preserve within-scope correlation and are pseudonymization, not irreversible anonymization.",
        ],
    }


def render_privacy_report(manifest: dict[str, Any]) -> str:
    """Render a customer-readable audit without protected source values."""
    safe = bool(manifest.get("safe_to_archive"))
    lines = [
        "DataRobot Troubleshooting Collector - Privacy Transparency Report",
        "=" * 68,
        f"Result: {'SAFE TO ARCHIVE' if safe else 'BLOCKED - DO NOT SHARE'}",
        f"Policy version: {manifest.get('policy_version', 'unknown')}",
        f"Privacy mode: {manifest.get('privacy_mode', 'unknown')}",
        f"Network privacy: {manifest.get('network_privacy_policy', 'unknown')}",
        f"Pseudonym scope: {manifest.get('pseudonym_scope_id', 'unknown')}",
        "",
        "Trust boundary",
        "--------------",
        "- Sanitization ran inside the customer environment using Python's standard library.",
        "- The collection and sanitization path contains no upload or telemetry step.",
        "- kubectl and helm use the customer's existing cluster configuration.",
        "- Archives are written only to the customer-configured filesystem.",
        "- No raw-to-pseudonym map or pseudonym key is included in an archive.",
    ]
    handling = manifest.get("data_handling") or {}
    lines.append(
        f"- {handling.get('model_or_analyzer_notice', 'Model/analyzer state unknown.')}"
    )
    lines.extend(
        [
            "- Raw working files may exist temporarily on the customer filesystem and are",
            "  sanitized in place before ZIP creation. Secure deletion is not claimed.",
            "",
            "What was protected and how",
            "--------------------------",
        ]
    )
    for item in manifest.get("transformations") or []:
        lines.extend(
            [
                f"- {item.get('category', 'unknown')}:",
                f"  Detects: {item.get('detects', 'unknown')}",
                f"  Method: {item.get('method', 'unknown')}",
                f"  Output: {item.get('output', 'unknown')}",
            ]
        )

    lines.extend(
        [
            "",
            "Aggregate result",
            "----------------",
            f"- Files scanned: {manifest.get('files_scanned', 0)}",
            f"- Files rewritten: {manifest.get('files_rewritten', 0)}",
            f"- Bytes before processing: {manifest.get('bytes_before', 0)}",
            f"- Bytes after processing: {manifest.get('bytes_after', 0)}",
            f"- Raw-to-pseudonym map included: {manifest.get('raw_to_alias_map_included', False)}",
        ]
    )
    aliases = manifest.get("aliases_created") or {}
    redactions = manifest.get("redactions") or {}
    residual = manifest.get("residual_findings") or {}
    remediations = manifest.get("residual_remediations") or {}
    lines.append("- Unique typed aliases created:")
    lines.extend(
        f"  - {key}: {value}" for key, value in aliases.items()
    )
    if not aliases:
        lines.append("  - none")
    lines.append("- Redaction/omission actions:")
    lines.extend(
        f"  - {key}: {value}" for key, value in redactions.items()
    )
    if not redactions:
        lines.append("  - none")
    lines.append("- Residual findings remediated before final verification:")
    lines.extend(
        f"  - {key}: {value}" for key, value in remediations.items()
    )
    if not remediations:
        lines.append("  - none")
    lines.append("- Residual high-confidence findings:")
    lines.extend(
        f"  - {key}: {value}" for key, value in residual.items()
    )
    if not residual:
        lines.append("  - none")

    lines.extend(
        [
            "",
            "Per-file audit (counts and retained operational paths; no protected values)",
            "--------------------------------------------------------------------------",
        ]
    )
    summaries = manifest.get("file_summaries") or []
    if not summaries:
        lines.append("- none")
    for summary in summaries:
        lines.append(
            "- {path}: action={action}, type={content_type}, bytes={before}->{after}".format(
                path=summary.get("path", "unknown"),
                action=summary.get("action", "unknown"),
                content_type=summary.get("content_type", "unknown"),
                before=summary.get("bytes_before", 0),
                after=summary.get("bytes_after", 0),
            )
        )
        pseudonyms = summary.get("pseudonym_occurrences") or {}
        actions = summary.get("redaction_actions") or {}
        if pseudonyms:
            lines.append(
                "  Pseudonym tokens present: "
                + ", ".join(f"{key}={value}" for key, value in pseudonyms.items())
            )
        if actions:
            lines.append(
                "  Redaction actions: "
                + ", ".join(f"{key}={value}" for key, value in actions.items())
            )
        omitted_lines = int(summary.get("lower_signal_log_lines_omitted") or 0)
        if omitted_lines:
            lines.append(f"  Lower-signal log lines omitted: {omitted_lines}")
        reason = summary.get("reason")
        if reason:
            lines.append(f"  Reason: {reason}")

    lines.extend(
        [
            "",
            "Limitations",
            "-----------",
            "- This is de-identification and keyed pseudonymization, not a claim of",
            "  mathematically irreversible anonymization.",
            "- Arbitrary personal names in free text require the customer literal file",
            "  when they cannot be recognized by deterministic local rules.",
            "- Review safe_to_archive in privacy_manifest.json before sharing.",
            "",
        ]
    )
    return "\n".join(lines)


def apply_privacy_to_collector_output(
    status_dir: Path,
    log_dir: Path,
    context: PrivacyContext,
    *,
    additional_paths: Iterable[Path] = (),
    fail_closed: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Sanitize collector output in place and return a transparency manifest."""
    roots = [status_dir, log_dir, *list(additional_paths)]
    if progress:
        progress(
            "[PRIVACY 1/4] Building a local structured-identifier inventory; "
            "no protected values will be printed; intentionally retained "
            "operational names may appear in paths."
        )
    _inventory_tree(roots, context)
    if progress:
        progress(
            "[PRIVACY 2/4] Applying value removal, configured network handling, "
            "typed HMAC pseudonyms, and strict diagnostic-signal minimization."
        )

    if context.mode == "strict":
        cluster_logs = log_dir / "cluster-state-logs"
        if cluster_logs.exists():
            omitted_cluster_logs = 0
            for path in cluster_logs.rglob("*"):
                if path.is_file():
                    omitted_cluster_logs += 1
                    safe_path = context.sanitize_text(
                        path.relative_to(log_dir).as_posix()
                    )
                    context.stats.omitted_files.append(
                        safe_path
                    )
                    context.stats.increment_redaction(
                        "duplicate_cluster_dump_log_omitted"
                    )
                    size = path.stat().st_size
                    context.stats.bytes_before += size
                    context.stats.file_summaries.append(
                        {
                            "path": safe_path,
                            "action": "omitted",
                            "content_type": "cluster_dump_log",
                            "bytes_before": size,
                            "bytes_after": 0,
                            "pseudonym_occurrences": {},
                            "redaction_actions": {
                                "duplicate_cluster_dump_log_omitted": 1
                            },
                            "reason": "strict mode omits duplicate cluster-info dump log payloads",
                        }
                    )
            shutil.rmtree(cluster_logs)
            if progress:
                progress(
                    "[PRIVACY] Omitted "
                    f"{omitted_cluster_logs} duplicate cluster-info log file(s); "
                    "their content will not be archived."
                )

    file_total = sum(
        1
        for root in roots
        if root.exists()
        for path in ([root] if root.is_file() else root.rglob("*"))
        if path.is_file()
    )
    file_index = 0

    for root in roots:
        if not root.exists():
            continue
        paths = [root] if root.is_file() else sorted(root.rglob("*"))
        for path in paths:
            if not path.is_file():
                continue
            file_index += 1
            safe_path = _safe_manifest_path(path, root, context)
            text = _read_text(path)
            if text is None:
                context.stats.omitted_files.append(
                    safe_path
                )
                context.stats.increment_redaction("non_text_file_omitted")
                size = path.stat().st_size
                context.stats.bytes_before += size
                context.stats.file_summaries.append(
                    {
                        "path": safe_path,
                        "action": "omitted",
                        "content_type": "non_text",
                        "bytes_before": size,
                        "bytes_after": 0,
                        "pseudonym_occurrences": {},
                        "redaction_actions": {"non_text_file_omitted": 1},
                        "reason": "content could not be safely processed as text",
                    }
                )
                path.unlink()
                if progress:
                    progress(
                        f"[PRIVACY file {file_index}/{file_total}] {safe_path}: "
                        "omitted non-text content; no value was recorded in the audit."
                    )
                continue
            context.stats.files_scanned += 1
            before = len(text.encode("utf-8", errors="replace"))
            redactions_before = dict(context.stats.redactions)
            is_strict_log = context.mode == "strict" and _is_log_artifact(path)
            action = "sanitized"
            omitted_log_lines = 0
            if is_strict_log:
                # Minimize first, then run the more expensive privacy transforms
                # only on diagnostic signal and its bounded context.  Discarded
                # lines never reach an archive, so sanitizing them first adds
                # cost without improving the privacy boundary.
                minimized_text = reduce_log_to_signals(text)
                if minimized_text != text:
                    omitted_log_lines = _omitted_log_line_count(minimized_text)
                    context.stats.increment_redaction(
                        "lower_signal_log_lines_omitted",
                        max(1, omitted_log_lines),
                    )
                safe_text = context.sanitize_text(minimized_text)
                content_type = "log"
                action = "sanitized_and_signal_reduced"
            elif _is_json_candidate(path):
                safe_text, _parsed = sanitize_json_text(text, context)
                content_type = "structured_json" if _parsed else "text"
            else:
                safe_text = context.sanitize_text(text)
                content_type = "log" if _is_log_artifact(path) else "text"
            path.write_text(safe_text, encoding="utf-8")
            after = len(safe_text.encode("utf-8", errors="replace"))
            context.stats.files_rewritten += 1
            context.stats.bytes_before += before
            context.stats.bytes_after += after
            context.stats.file_summaries.append(
                {
                    "path": safe_path,
                    "action": action,
                    "content_type": content_type,
                    "bytes_before": before,
                    "bytes_after": after,
                    "pseudonym_occurrences": _pseudonym_occurrences(safe_text),
                    "redaction_actions": _count_delta(
                        redactions_before, context.stats.redactions
                    ),
                    "lower_signal_log_lines_omitted": omitted_log_lines,
                }
            )
            if progress:
                file_summary = context.stats.file_summaries[-1]
                pseudonym_count = sum(
                    file_summary["pseudonym_occurrences"].values()
                )
                redaction_count = sum(file_summary["redaction_actions"].values())
                progress(
                    f"[PRIVACY file {file_index}/{file_total}] {safe_path}: "
                    f"{action}; pseudonym_tokens={pseudonym_count}; "
                    f"redaction_actions={redaction_count}; "
                    f"lower_signal_lines_omitted={omitted_log_lines}; "
                    f"bytes={before}->{after}."
                )

    for root in roots:
        _rename_mapped_paths(root, context)

    if progress:
        progress(
            "[PRIVACY 3/4] Running mandatory residual scan for high-confidence "
            "secret and personal-data patterns."
        )
    initial_residual, affected_paths = _residual_scan_details(roots, context)
    residual = initial_residual
    if initial_residual:
        remediated, remediated_files = _remediate_residual_findings(
            affected_paths, context
        )
        context.stats.residual_remediations = remediated
        if progress:
            remediated_summary = ", ".join(
                f"{key}:{value}" for key, value in sorted(remediated.items())
            )
            progress(
                "[PRIVACY 3/4] Residual hardening rewrote "
                f"{remediated_files} file(s); remediated patterns: "
                f"{remediated_summary or 'none'}. Re-running verification."
            )
        residual = _residual_scan(roots, context)
    context.stats.residual_findings = residual
    manifest = _manifest(context)
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    report_text = render_privacy_report(manifest)
    status_dir.joinpath("privacy_manifest.json").write_text(manifest_text, encoding="utf-8")
    log_dir.joinpath("privacy_manifest.json").write_text(manifest_text, encoding="utf-8")
    status_dir.joinpath("privacy_report.txt").write_text(report_text, encoding="utf-8")
    log_dir.joinpath("privacy_report.txt").write_text(report_text, encoding="utf-8")
    _harden_permissions(roots)
    if progress:
        residual_summary = ", ".join(
            f"{key}:{value}" for key, value in sorted(residual.items())
        )
        progress(
            "[PRIVACY 4/4] "
            + (
                "PASS: no high-confidence residual findings; audit files are ready."
                if not residual
                else (
                    "BLOCKED: residual findings remain after remediation; customer ZIP "
                    "creation is prohibited. Categories and counts (values withheld): "
                    + residual_summary
                    + "."
                )
            )
        )
    if fail_closed and residual:
        summary = ", ".join(f"{key}={value}" for key, value in sorted(residual.items()))
        raise PrivacyError(
            "Privacy residual scan blocked archive creation; no new customer ZIP was "
            "created. Review privacy_report.txt and privacy_manifest.json in the local "
            "snapshot directories. Findings: "
            + summary
        )
    return manifest


__all__ = [
    "PRIVACY_POLICY_VERSION",
    "SUPPORTED_NETWORK_PRIVACY_POLICIES",
    "SUPPORTED_PRIVACY_MODES",
    "PrivacyContext",
    "PrivacyError",
    "PrivacyStats",
    "PRIVACY_TRANSFORMATIONS",
    "apply_privacy_to_collector_output",
    "load_or_create_privacy_key",
    "load_redaction_literals",
    "reduce_log_to_signals",
    "render_privacy_report",
    "sanitize_json",
]

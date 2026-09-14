# DataRobot Troubleshooting Collector

Read-only Kubernetes/DataRobot evidence collector with a local privacy boundary for on-prem support cases.

This repo is intended to ship as a simple archive for air-gapped or restricted customer environments. There is no Docker requirement, no PyPI package, and no external Python dependency. The customer unpacks the archive on a provisioning server that already has `kubectl` and optionally `helm`, runs one bash script, then sends the generated zip files to DataRobot Support. Privacy processing uses only the Python standard library and happens locally before either zip is created.

For customer-facing instructions, use `CUSTOMER_GUIDE.md`.

## What Runs

Default command:

```bash
./run_troubleshoot_collector.sh
```

The wrapper:

1. Parses only documented `KEY=VALUE` settings from `.env` if present; the file is never executed as shell code.
2. Uses compact terminal output by default so failures remain easy to spot.
3. Checks Python 3.10+.
4. Runs `dr_troubleshoot_collect.py`; Python checks `kubectl` for real runs and records missing optional Helm evidence as skipped.

Dry run:

```bash
./run_troubleshoot_collector.sh --dry-run
```

Dry run prints the exact collection plan without running `kubectl` or `helm`.

## Safety

The collector is intentionally read-only. Commands are launched directly without a shell, only `kubectl` and `helm` executables are allowlisted, and a runtime guard refuses commands that restart, delete, exec/login, follow logs forever, patch, apply, scale, create, edit, or run mutating Helm operations.

Manual remediation commands are not automated:

- `kubectl rollout restart`
- `kubectl delete`
- `kubectl exec`
- `kubectl logs -f`
- `kubectl apply` or `kubectl patch`
- Helm install/upgrade/rollback/uninstall

### Privacy Boundary

Privacy processing is always applied before the customer-facing archives are created:

- `strict` mode, the default, keeps sanitized error, exception, warning, retry, timeout, crash, and lifecycle evidence with bounded context instead of full application-log windows.
- Kubernetes JSON is handled structurally. Secret payloads and literal environment values are removed; direct email/login values, service-account names, customer-supplied private literals, public IPs, URL hosts, phones, and MAC addresses are replaced with typed HMAC aliases. Namespace, Node, Pod, Deployment, ReplicaSet, ReplicationController, StatefulSet, DaemonSet, Job, and CronJob names are retained for correlation unless a value itself matches a high-confidence personal-data or secret pattern. The same exception applies to otherwise retained opaque user/customer/tenant/account IDs, Kubernetes UIDs, generic UUIDs, trace/request/correlation IDs, and project/dataset/application-job/model/deployment IDs.
- Network handling is independent of log-volume mode. The default `--privacy-network pseudonymize` protects private and public IPs while retaining generic loopback/unspecified addresses. Explicit `--privacy-network retain-private` keeps non-public IPs for subnet and endpoint diagnosis, continues to pseudonymize public IPs, and discloses in the startup notice and audit that internal network topology is retained.
- Aliases are stable within one collector invocation, so Support can correlate the same entity across status and log files without seeing the original value.
- The alias key, raw-to-alias map, and optional customer literal dictionary are never included in an archive.
- Duplicate logs produced by `kubectl cluster-info dump` are omitted in strict mode.
- A residual scan repairs any remaining high-confidence patterns and verifies the sanitized files again. Zip creation is blocked only if a finding remains after remediation; there is no CLI or environment bypass.
- Both customer-facing evidence zip archives contain `privacy_report.txt`, a human-readable explanation of what was protected and how, with aggregate/per-file counts and intentionally retained operational resource paths, but no protected secret or personal values.
- Both archives also contain `privacy_manifest.json`, including policy version, structured transformation descriptions, per-file audit data, omissions, residual remediations, final residual findings, and `safe_to_archive`.

This is de-identification/pseudonymization, not a mathematical guarantee of anonymity. Arbitrary personal names in unstructured messages cannot be reliably detected without a local language model. Put known customer, user, project, or dataset names in the optional literal file so they are pseudonymized deterministically.

## Default Collection

Defaults:

- Namespace: `dr-app`
- Core namespace for `kubectl cluster-info dump`: `dr-app`
- Log/event lookback: `4h`
- Maximum log/event lookback: `12h`
- Maximum bytes per current/previous container-log request: `50 MiB` (most recent bytes)
- Parallel command limit: `8`
- Output: `${XDG_STATE_HOME:-$HOME/.local/state}/datarobot/troubleshoot-collector/`
- Generated artifact retention: `72h`
- Collector output limit: `10 GiB`
- Minimum free filesystem space before collection: `2 GiB`
- Helm release: auto-detect newest release in namespace
- Privacy mode: `strict`
- Network privacy: `pseudonymize`
- Privacy residual policy: remediate, verify again, then fail closed if necessary
- LLM/log analyzer: not included; Support analyzes customer-approved ZIPs separately

The script collects status/config commands and pod logs in parallel with `asyncio`. By default, the terminal shows only major phases, actionable failures, timeouts, and final file paths. A normally unavailable optional `--previous` container log is recorded as `SKIPPED` in the separate collector log and does not appear as a terminal error. Use `--verbose` to print the complete `START`, `RUNNING`, `DONE`, `SKIPPED`, `FAILED`, and `TIMEOUT` stream. Use `--quiet` to suppress non-error progress.

The full execution stream and privacy detail are always written to a privacy-processed `collector-logs/dr-troubleshoot-<timestamp>-collector.log`. This file stays outside both evidence ZIPs. With `--verbose`, the full privacy/data-handling notice and per-file privacy progress are also printed to the terminal. Protected source values are never printed.

## What Is Collected

Status and configuration evidence:

- Pods sorted by creation time across all namespaces
- Pods sorted by creation time in the target namespace
- Target namespace pod JSON
- Non-running target namespace pods
- cert-manager Issuers, ClusterIssuers, Certificates, CertificateRequests, Orders, and Challenges
- Target namespace service accounts as structured, privacy-processed JSON
- Namespace list
- Target namespace events and warning events
- Target namespace pod descriptions
- Target namespace batch jobs
- ingress-nginx deployment status
- `kubectl cluster-info dump`; its `logs.txt` files are separated from status data and omitted by the default strict privacy policy
- Helm release list
- Selected newest Helm release
- Helm release history
- `helm get values <release> -n <namespace> -o json`; secret-like and literal values are removed before archiving

Log evidence:

- Sanitized diagnostic excerpts from current logs for every discovered pod container in the target namespace
- Sanitized diagnostic excerpts from previous logs for restarted containers when available
- Plain per-container files under `container-logs/<pod-name>/<container>.log`; operational pod names are intentionally retained by privacy policy
- `combined_logs.txt`, reduced to diagnostic signal in strict mode
- Regex issue matches in `issue_matches.txt`
- `dr-job` pod excerpts in `dr_job_logs.txt`
- Log collection metadata

Use `--privacy-mode balanced` only when Support genuinely needs the complete selected log window. Balanced mode still sanitizes and runs the same fail-closed residual scan, but it exposes more operational content than strict mode.

Use `--privacy-network retain-private` only when exact Pod, Service, Node, DNS, CNI, routing, or subnet evidence is required. It intentionally preserves RFC1918 IPv4, IPv6 ULA, link-local, and other non-public addresses. Public IPs remain pseudonymized. The collector announces this choice before collection and records it in both privacy audit files.

The per-container `.log` files are normal text files for Linux tools:

```bash
grep -Rni "error" container-logs/
awk '/timeout|failed/i { print }' container-logs/*/*.log
find container-logs -name '*.log' -size +0 -print
```

By default, `kubectl logs --timestamps` adds Kubernetes RFC3339 timestamps. Use `--no-log-timestamps` to omit that prefix; privacy processing still runs before archiving.

## Output

Default output directory:

```text
${XDG_STATE_HOME:-$HOME/.local/state}/datarobot/troubleshoot-collector/
```

This owner-local state directory keeps generated data out of the unpacked
collector, source checkout, and current working directory. Set
`DR_TROUBLESHOOT_OUTPUT_DIR` or use `--output-dir` only when a different
customer-controlled filesystem is required. The wrapper applies `umask 077`,
so newly created collector files are accessible only to the current user by
default.

Each run creates one snapshot folder and two customer-facing zip archives:

```text
<state-dir>/
  collector-logs/
    dr-troubleshoot-YYYYMMDDTHHMMSSZ-collector.log
    scheduler.log
  snapshot-YYYYMMDDTHHMMSSZ/
    statuses-configs/
      privacy_manifest.json
      privacy_report.txt
    combined-logs/
      privacy_manifest.json
      privacy_report.txt
    profiling/
      all-commands/
      logs/
  dr-troubleshoot-YYYYMMDDTHHMMSSZ-status-configs.zip
  dr-troubleshoot-YYYYMMDDTHHMMSSZ-combined-logs.zip
```

Send these two files to DataRobot Support:

```text
dr-troubleshoot-YYYYMMDDTHHMMSSZ-status-configs.zip
dr-troubleshoot-YYYYMMDDTHHMMSSZ-combined-logs.zip
```

Profiling stays local under `snapshot-*/profiling/` and is intentionally excluded from the zip archives.

The collector execution log also stays outside the ZIP archives. Attach it separately only when Support needs to troubleshoot the collector itself:

```text
collector-logs/dr-troubleshoot-YYYYMMDDTHHMMSSZ-collector.log
```

Before sending the archives, read `privacy_report.txt`, then inspect either manifest and confirm:

```json
"safe_to_archive": true
```

## Configuration

The default run needs no `.env` file. To override defaults:

```bash
cp .env.example .env
vi .env
./run_troubleshoot_collector.sh
```

Useful settings:

```bash
DR_NAMESPACE=dr-app
DR_CORE_NAMESPACE=dr-app
RELEASE_NAME=
DR_TROUBLESHOOT_OUTPUT_DIR=
DR_SINCE=4h
DR_LOG_LIMIT_BYTES=52428800
DR_PARALLEL=8
DR_SCHEDULE_HOURS=3
DR_RETAIN_HOURS=72
DR_MAX_STORAGE_GIB=10
DR_MIN_FREE_GIB=2
DR_VERBOSE=false
DR_PRIVACY_MODE=strict
DR_PRIVACY_NETWORK=pseudonymize
```

To cover customer-specific names that generic detectors cannot recognize, create a local file with one exact value per line:

```text
Acme Corporation
Jane Smith
customer-project-west
```

Then set:

```bash
DR_PRIVACY_REDACT_LITERALS_FILE=./customer-private-literals.txt
```

The file is read locally and is never archived.

By default, aliases are stable across snapshots from one process and change on the next invocation. If two separate runs must be compared, keep a customer-held key locally:

```bash
DR_PRIVACY_KEY_FILE=./case-pseudonym.key
./run_troubleshoot_collector.sh
```

The collector creates a missing key with owner-only permissions and rejects an existing key readable by group/other users. Do not attach that key to the support case; deleting it breaks the link between aliases and later runs.

Leave `RELEASE_NAME` empty to select the newest Helm release from:

```bash
helm list -n <namespace> --date --reverse -o json
```

## Scheduled Collection

After the first successful run in an interactive terminal, the collector offers
to install a user-level cron schedule. The safe default is one independent
snapshot every three hours. Because each snapshot looks back four hours, adjacent
runs overlap by one hour and are less likely to miss evidence around a boundary.
The prompt defaults to **No**, appears only once, and is never shown for dry runs,
non-interactive/CI executions, or scheduled executions.

Manage the schedule explicitly:

```bash
./run_troubleshoot_collector.sh --install-cron
./run_troubleshoot_collector.sh --cron-status
./run_troubleshoot_collector.sh --remove-cron
```

Installation pins the selected Kubernetes context for both `kubectl` and Helm.
Use `--install-cron --context production` to choose it explicitly; otherwise
the current kubeconfig context is captured. Later `kubectl config use-context`
changes do not redirect the scheduled collector to another cluster. Installation
stops if no context can be determined. After upgrading an older scheduled config
without a pinned context, run `--install-cron` again before the next collection.

Use `--no-cron-prompt` to suppress the first-run offer. Use
`--schedule-hours 6` (supported: `1`, `2`, `3`, `4`, `6`, `8`, `12`, `24`)
with `--install-cron` to choose another cadence.

The installer:

- shows the cadence, retention, disk limits, output path, Kubernetes context,
  kubeconfig path, and privacy-key path before changing the crontab;
- adds or updates only an installation-specific marked block and preserves all
  unrelated crontab content;
- uses absolute paths, a minimal `PATH` containing the currently resolved
  Python/`kubectl`/`helm` locations, optional `PYTHON_BIN`, optional
  `KUBECONFIG`;
- spreads hosts across minutes 5–54 to avoid a fleet-wide burst;
- uses an owner-only advisory lock so overlapping scheduled runs are skipped;
- reuses an owner-only local privacy key so aliases remain comparable across
  scheduled snapshots; the key is never archived;
- appends scheduler startup/errors to `<state-dir>/collector-logs/scheduler.log`
  and bounds that log to approximately 2 MiB; a missing log directory is recreated
  with owner-only permissions before the command starts.

The installed command stores the effective collection settings in an owner-only
`scheduled-run.json` under the user's XDG config directory. The cron line stays
short for portable cron implementations and deliberately ignores
`DR_EXTRA_ARGS`, ensuring that a foreground `--duration` configuration cannot
turn one cron invocation into a long-lived process. `--cron-status` shows both
the managed block and effective arguments. Re-run `--install-cron` after
changing collection settings to refresh them.

`--no-prune` is preserved when installing the schedule, so scheduled runs retain
the same prohibition on automatic deletion as the manual invocation. The
minimum-free-space check still applies. A user-supplied privacy-key path does not
change permissions on its existing parent directory.

Removing cron preserves collected snapshots and the local privacy key. The
schedule runs locally and does not upload data or invoke an analyzer.
Keep the collector at the same absolute path while cron is installed; remove
the old entry before moving or replacing that directory, then install from the
new copy.

By default, complete snapshot sets older than 72 hours are deleted together.
Older sets may also be removed sooner to keep collector output below 10 GiB or
to restore 2 GiB of free filesystem space. The just-created snapshot is protected
from size pruning. Override these safeguards with `--retain-hours`,
`--max-storage-gib`, and `--min-free-gib` (or their documented `.env` keys).

For a bounded foreground session instead of cron:

```bash
DR_EXTRA_ARGS="--duration 12h --snapshot-interval 1h --max-snapshots 12"
./run_troubleshoot_collector.sh
```

`DR_EXTRA_ARGS` uses shell-like quoting through Python `shlex`; it is not
evaluated as shell code. Explicit command-line flags override values from
`DR_EXTRA_ARGS`.

## Analysis Boundary

This repository contains collection and local privacy processing only. It has no model SDK, analyzer runtime, upload client, telemetry client, or model credentials. DataRobot Support can analyze only the ZIP files that the customer reviews and explicitly chooses to share.

## Build Customer Archive

```bash
make test
make bundle VERSION=0.1.0
```

The bundle target creates:

```text
dist/datarobot-troubleshoot-collector-0.1.0.tar.gz
dist/datarobot-troubleshoot-collector-0.1.0.tar.gz.sha256
```

Publish those files through the approved DataRobot OSS release process.

## Files

- `run_troubleshoot_collector.sh`: customer entrypoint
- `dr_troubleshoot_collect.py`: read-only collection logic
- `dr_troubleshoot_common.py`: safe configuration parsing and shared stdlib helpers
- `dr_troubleshoot_privacy.py`: stdlib-only schema-aware privacy processing, log signal reduction, and residual scan
- `dr_troubleshoot_scheduler.py`: user-cron ownership, overlap locking, and storage lifecycle safeguards
- `.env.example`: optional configuration template
- `requirements.txt`: documents that no external packages are required
- `COMMANDS.md`: support-command mapping
- `REPORT_STRUCTURE.md`: archive structure contract
- `CUSTOMER_GUIDE.md`: customer instructions

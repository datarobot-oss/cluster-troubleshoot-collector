# DataRobot Troubleshooting Collector Customer Guide

## Purpose

Use this collector on a DataRobot on-prem provisioning server to gather read-only Kubernetes evidence for Support. The collector does not restart workloads, delete resources, exec into pods, follow logs forever, or modify Helm/Kubernetes objects. It removes credentials and direct personal identifiers, pseudonymizes protected network/identity values, and filters logs locally before creating the files sent to Support. Operational Kubernetes names and opaque diagnostic IDs are intentionally retained for correlation.

The default run collects two zip files:

- `dr-troubleshoot-<timestamp>-status-configs.zip`
- `dr-troubleshoot-<timestamp>-combined-logs.zip`

After reviewing the included privacy reports, attach both ZIP files through the approved DataRobot Support case channel.

## Requirements

- Linux or macOS shell with `bash`
- Python 3.10 or newer
- `kubectl` already configured on the provisioning server
- Permission to read namespaces, pods, events, logs, jobs, service accounts, cert-manager resources, ingress-nginx deployments, and cluster-info dump
- Optional: `helm` on PATH for release history and `helm get values`
- Optional: a running cron service and user `crontab` command for scheduled collection

No internet access and no Python package download are required. `requirements.txt` is included only to show that there are no external Python packages.

The privacy module uses only the Python standard library. No external redaction service, model, or network call is used.

## Download And Unpack

Download the collector archive and checksum from the approved DataRobot OSS release, then run:

```bash
tar -xzf datarobot-troubleshoot-collector-0.1.0.tar.gz
cd datarobot-troubleshoot-collector-0.1.0
```

If a checksum file is provided:

```bash
# Linux
sha256sum -c datarobot-troubleshoot-collector-0.1.0.tar.gz.sha256

# macOS
shasum -a 256 -c datarobot-troubleshoot-collector-0.1.0.tar.gz.sha256
```

## Preview What Will Run

This does not call `kubectl`, does not create output files, and does not require cluster access:

```bash
./run_troubleshoot_collector.sh --dry-run
```

Review the printed command list before running the real collection.

## Run Default Collection

```bash
./run_troubleshoot_collector.sh
```

Default behavior:

- Namespace: `dr-app`
- Core namespace for `cluster-info dump`: `dr-app`
- Log and event lookback: last 4 hours
- Maximum lookback: 12 hours, even if a larger value is configured
- Maximum current/previous log response per container: 50 MiB of the most recent bytes
- Parallel commands: 8
- Output: `${XDG_STATE_HOME:-$HOME/.local/state}/datarobot/troubleshoot-collector/`
- Generated artifact retention: 72 hours
- Collector output limit: 10 GiB
- Minimum free filesystem space before collection: 2 GiB
- Helm release: auto-detect newest release in the namespace
- Privacy: strict diagnostic-signal mode
- Residual privacy scan: repair, verify again, then fail closed if necessary
- LLM/log analyzer: not included; Support analyzes reviewed ZIPs separately
- Terminal output: compact; failures and timeouts remain visible

In strict mode, support-visible logs retain sanitized errors, exceptions, warnings, retries, timeouts, crashes, and relevant lifecycle lines with small context windows. Email/login values, service accounts, customer-supplied private literals, protected IP/host values, phones, and MAC addresses become typed aliases. Secret values and literal environment values are removed. Namespace, Node, Pod, workload-controller, Job, and CronJob names normally remain unchanged for diagnostic correlation, as do opaque identity IDs, Kubernetes UIDs, generic UUIDs, trace/request/correlation IDs, and application/project/model/deployment IDs. If one of these values matches a high-confidence personal-data or secret pattern, it is pseudonymized or redacted. The pseudonym key is not put in either zip.

## Send Output To Support

After the run completes, send these files from the state directory shown at the
end of the run. By default it is
`${XDG_STATE_HOME:-$HOME/.local/state}/datarobot/troubleshoot-collector/`:

```text
dr-troubleshoot-<timestamp>-status-configs.zip
dr-troubleshoot-<timestamp>-combined-logs.zip
```

Do not send the local `snapshot-*/profiling/` folder unless Support asks for it. Profiling data is intentionally not included in the zip files.

Collector execution diagnostics are written separately to:

```text
<state-dir>/collector-logs/dr-troubleshoot-<timestamp>-collector.log
```

The collector log is privacy-processed but is not included in either evidence ZIP. Attach this file separately only when Support needs to troubleshoot the collector itself.

Both zip files contain `privacy_report.txt` and `privacy_manifest.json`. The text report explains the trust boundary, every protection method, aggregate results, and per-file counts without showing source values. Before attaching the archives, read the report and verify that manifest field `safe_to_archive` is `true`. If the first residual scan finds a high-confidence pattern, the collector removes it and verifies the files again. The collector fails without creating new archives only when a finding remains after remediation.

The default terminal view is intentionally compact. It shows major phases, failures, timeouts, and final output paths so errors are not hidden by successful command messages.

Use `--verbose` when the complete command stream and privacy progress are needed:

```bash
./run_troubleshoot_collector.sh --verbose
```

Verbose mode prints the full privacy/data-handling notice, `START`, `RUNNING`, `DONE`, `SKIPPED`, `FAILED`, and `TIMEOUT` records, and per-file privacy processing. The same detail is written to the separate collector log even in compact mode. An optional previous container log that no longer exists is `SKIPPED`, not treated as a collector failure. Use `--quiet` to suppress non-error progress; actionable failures and timeouts are still printed.

## Optional Configuration

The default run does not need customer input. Create `.env` only if defaults must change:

```bash
cp .env.example .env
vi .env
./run_troubleshoot_collector.sh
```

Common `.env` settings:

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

Leave `RELEASE_NAME` empty to auto-detect the newest Helm release in `DR_NAMESPACE`.

## Collect Automatically

After the first successful manual run in an interactive terminal, the collector
offers this optional schedule:

- one independent snapshot every three hours;
- a four-hour evidence lookback, giving one hour of overlap;
- 72 hours of retained artifact sets (about 24 scheduled snapshots);
- at most 10 GiB of collector output;
- at least 2 GiB of free filesystem space before a new collection starts.

The prompt shows the exact output directory, Kubernetes context and kubeconfig,
retention, storage thresholds, and local privacy-key path. It defaults to No.
It is not shown during `--dry-run`, cron/CI/non-interactive execution, or when
`--no-cron-prompt` is supplied.

Install or manage the schedule at any time:

```bash
./run_troubleshoot_collector.sh --install-cron
./run_troubleshoot_collector.sh --cron-status
./run_troubleshoot_collector.sh --remove-cron
```

The installer saves the current Kubernetes context and uses it for every
scheduled `kubectl` and Helm command. To select one explicitly, use
`./run_troubleshoot_collector.sh --install-cron --context production`.
Switching your interactive kubeconfig context afterward does not change the
scheduled target. If the context cannot be determined, installation stops with
instructions to select one. Schedules created without a pinned context must be
refreshed with `--install-cron` after upgrading.

To use a supported cadence other than three hours:

```bash
./run_troubleshoot_collector.sh --install-cron --schedule-hours 6
```

Supported values are 1, 2, 3, 4, 6, 8, 12, and 24 hours. The installer changes
only this collector copy's clearly marked user-crontab block. It preserves other
cron jobs and uses absolute paths plus a minimal `PATH` containing the currently
resolved Python/`kubectl`/`helm` locations. Optional `PYTHON_BIN`, `KUBECONFIG`,
values are also captured. The minute is distributed between 5 and 54 based on
the hostname so many hosts do not collect simultaneously.

Every cron invocation runs one snapshot and exits. An owner-only lock skips a
new invocation if the prior scheduled run is still active. Scheduler messages
are kept in `<state-dir>/collector-logs/scheduler.log`; the file is bounded to
approximately 2 MiB. Removing the schedule does not delete snapshots or the
local privacy key.

If the output directory or `collector-logs` is removed, the next cron invocation
recreates the log directory with owner-only permissions before starting.
Installing with `--no-prune` preserves that setting for scheduled runs; low
free space then prevents collection instead of deleting old evidence.
Supplying your own privacy-key file preserves its existing parent-directory
permissions. A failure to install the optional schedule after collection is
reported separately; the completed collection remains successful.

The installer writes effective collection settings to an owner-only
`scheduled-run.json` under the user's XDG config directory, keeping the cron
line portable and easy to inspect. Scheduled execution ignores `DR_EXTRA_ARGS`,
so foreground `--duration` options cannot accidentally create a long-running
cron process. `--cron-status` prints both the managed entry and effective
arguments. Run `--install-cron` again after changing collection settings; it
updates the same managed block and settings file.

Keep the unpacked collector at the same absolute path while the schedule is
installed. Before moving, replacing, or deleting that directory, run
`--remove-cron`; install again from the new copy afterward.

Scheduled runs reuse an owner-only pseudonym key under the user's XDG config
directory so the same protected values receive comparable aliases across runs.
The key is never copied to an evidence ZIP and must not be sent to Support.

Complete snapshot sets older than 72 hours are removed together. If storage
pressure occurs, the oldest complete sets are removed first to respect the
10 GiB output cap and 2 GiB minimum-free-space threshold. The snapshot being
created is never selected for cleanup. Customize the policy through the four
`DR_*` settings above or the equivalent command-line flags.

For a bounded foreground observation period instead of cron:

```bash
DR_EXTRA_ARGS="--duration 12h --snapshot-interval 1h --max-snapshots 12"
./run_troubleshoot_collector.sh
```

The collector still clamps each snapshot log/event lookback to 12 hours.
Quoted values in `DR_EXTRA_ARGS` are parsed with Python `shlex`, and explicit
command-line flags take precedence.

The collector parses a documented allowlist of `.env` keys. It does not source
or execute `.env` as shell code, and it rejects unknown settings.

### Customer-Specific Names

Generic local rules cannot reliably recognize every personal, customer, project, or dataset name in free text. For known values, make a local file containing one exact value per line and configure:

```bash
DR_PRIVACY_REDACT_LITERALS_FILE=./customer-private-literals.txt
./run_troubleshoot_collector.sh
```

The literal file is never archived. Values are replaced with stable aliases, not copied into the manifest.

### Compare Separate Runs

Aliases are already stable across repeated snapshots within one invocation. To keep aliases stable across separate invocations, use a customer-held key:

```bash
DR_PRIVACY_KEY_FILE=./case-pseudonym.key
./run_troubleshoot_collector.sh
```

If the path does not exist, the collector creates it with owner-only permissions. An existing key must also have mode `0600`. Keep it on the customer system and do not send it to Support. Without this option, a fresh in-memory key is generated for every invocation.

`DR_PRIVACY_MODE=balanced` retains the complete selected log window after sanitization. Use it only if Support specifically needs that additional context; strict mode is safer and remains the default.

## Analysis Boundary

The customer bundle contains no LLM SDK, analyzer runtime, upload client, telemetry client, or model credentials. DataRobot Support can analyze only the ZIP files that the customer reviews and explicitly chooses to share.

## Maintainer Build

DataRobot engineers can build the downloadable archive from the source directory:

```bash
make test
make bundle VERSION=0.1.0
```

Generated files:

```text
dist/datarobot-troubleshoot-collector-0.1.0.tar.gz
dist/datarobot-troubleshoot-collector-0.1.0.tar.gz.sha256
```

Publish both files through the approved DataRobot OSS release process.

# Support Command Mapping

The collector writes command output as separate files in the status/config archive and sanitized diagnostic log evidence in the combined logs archive. Privacy processing runs locally before archive creation.

Default customer output:

- `*-status-configs.zip`
- `*-combined-logs.zip`

The default output root is
`${XDG_STATE_HOME:-$HOME/.local/state}/datarobot/troubleshoot-collector/`.
Generated snapshot sets are retained for 72 hours and are also bounded by the
documented storage/free-space safeguards.

## Scheduler Management

| Operator need | Command |
| --- | --- |
| Install or idempotently update the default three-hour schedule | `./run_troubleshoot_collector.sh --install-cron` |
| Inspect the exact managed crontab block | `./run_troubleshoot_collector.sh --cron-status` |
| Remove only this collector copy's managed block | `./run_troubleshoot_collector.sh --remove-cron` |
| Suppress the one-time first-run offer | `./run_troubleshoot_collector.sh --no-cron-prompt` |
| Install a six-hour schedule | `./run_troubleshoot_collector.sh --install-cron --schedule-hours 6` |

Cron runs one read-only snapshot per invocation. The internal `--scheduled-run`
flag enables overlap locking and log maintenance; it is managed by the installer
and is not intended for normal operator use.

The script is collect-only. Commands are launched directly without a shell; only `kubectl` and `helm` are allowlisted. A runtime safety guard refuses restart, delete, login/`exec`, follow-log, apply, patch, scale, create, edit, and Helm mutating commands before they can run.

Each evidence archive includes `privacy_report.txt` for customer-readable protection details and per-file counts, and `privacy_manifest.json` for machine-readable verification of the privacy policy and residual scan. Neither privacy audit contains source values. Collector execution diagnostics are written to a separate privacy-processed `collector-logs/*-collector.log` file and are never added to an evidence ZIP. Profiling summaries also stay local. The logs archive includes plain per-container `.log` files under `container-logs/` for normal `grep`, `awk`, `less`, and `find` workflows. In default strict mode, these files contain sanitized diagnostic-signal excerpts rather than full raw logs.

## Status And Config Archive

| Support need | Automated file |
| --- | --- |
| Get pods sorted by creation time | `pods_all_namespaces_sorted_by_creation_time.txt`, `pods_namespace_sorted_by_creation_time.txt` |
| Get certificate resources | `cert_manager_resources_all_namespaces.txt` |
| Get DataRobot service accounts | `service_accounts_namespace.txt` |
| Find newest Helm release in namespace | `helm_list_namespace.txt`, `helm_release_selection.txt` |
| List Helm deployment history | `helm_history_release.txt` |
| Get Helm release values | `helm_get_values_release.txt`, emitted as JSON and sanitized structurally |
| Gather cluster dump | `cluster-state/`; duplicate `logs.txt` payloads are omitted by strict privacy mode |
| List namespaces | `namespaces.txt` |
| Get recent namespace events | `events_namespace_since.txt`, `events_namespace_sorted.txt`, `events_namespace_warnings_sorted.txt` |
| Describe DR pods | `describe_pods_namespace.txt` |
| Review batch jobs | `jobs_namespace.txt` |
| Review ingress nginx deployments | `ingress_nginx_deployments.txt` |
| Review privacy processing | `privacy_manifest.json` |
| Read customer privacy explanation | `privacy_report.txt` |

## Combined Logs Archive

| Support need | Automated file |
| --- | --- |
| Get diagnostic evidence from DR pods | `combined_logs.txt`, reduced to sanitized signal excerpts in strict mode |
| Get regular log files for filtering | `container-logs/<pod-name>/<container>.log`, sanitized and reduced in strict mode; Pod names are intentionally retained |
| Search pod logs for issue text | `issue_matches.txt` via `--grep` |
| Capture `dr-job` logs | `dr_job_logs.txt` via `--job-pod-pattern` |
| Include previous crash logs | `container-logs/<pod-name>/<container>.previous.log`, enabled by default for restarted containers |
| Review privacy processing | `privacy_manifest.json` |
| Read customer privacy explanation | `privacy_report.txt` |

## Local Snapshot Folder Only

| Support need | Local file |
| --- | --- |
| Review collector commands, failures, and timeouts | `collector-logs/dr-troubleshoot-<timestamp>-collector.log` |
| Review cron startup or preflight failures | `collector-logs/scheduler.log` |
| Review collector profiling | `snapshot-*/profiling/all-commands/profiling_summary.txt`, `snapshot-*/profiling/all-commands/profiling_summary.json` |
| Review log profiling | `snapshot-*/profiling/logs/profiling_summary.txt`, `snapshot-*/profiling/logs/profiling_summary.json` |

## Collection Context

`--context NAME` applies the selected Kubernetes context to every collected
command (`kubectl --context=NAME`, `helm --kube-context=NAME`). Cron installation
stores that choice so later changes to kubeconfig's current context do not
redirect scheduled collection. `--no-prune` is also retained in scheduled settings.

## Manual Only

These commands are intentionally left out of automation:

- Restart ingress nginx deployments
- Delete pods in a specific state
- Delete batch jobs
- Follow logs with `kubectl logs -f`
- Exec into a pod container

They are useful during active remediation, but a snapshot collector must stay read-only and non-interactive.

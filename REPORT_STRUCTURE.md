# Troubleshooting Report Structure

This document describes the files created by `dr_troubleshoot_collect.py`.

The default customer run creates one timestamped snapshot folder, two evidence ZIP archives, and one separate collector execution log. The timestamp format is UTC:

```text
YYYYMMDDTHHMMSSZ
```

Example:

```text
snapshot-20260428T073948Z/
dr-troubleshoot-20260428T073948Z-status-configs.zip
dr-troubleshoot-20260428T073948Z-combined-logs.zip
```

## Naming Rules

- `snapshot-<timestamp>/` is the local working folder for one collection run.
- `dr-troubleshoot-<timestamp>-status-configs.zip` contains privacy-processed cluster status, events, Helm output, and configuration evidence.
- `dr-troubleshoot-<timestamp>-combined-logs.zip` contains sanitized container-log evidence plus log collection metadata. The default strict mode keeps diagnostic-signal excerpts instead of full log windows.
- `collector-logs/dr-troubleshoot-<timestamp>-collector.log` contains the privacy-processed collector execution stream. It stays outside both evidence ZIP archives.
- Local profiling files stay under `snapshot-<timestamp>/profiling/` and are intentionally not included in zip archives.

## Top-Level Output Layout

```text
${XDG_STATE_HOME:-$HOME/.local/state}/datarobot/troubleshoot-collector/
  collector-logs/
    dr-troubleshoot-YYYYMMDDTHHMMSSZ-collector.log
    scheduler.log
  .scheduled-run.lock
  snapshot-YYYYMMDDTHHMMSSZ/
    statuses-configs/
    combined-logs/
    profiling/
      all-commands/
      logs/
  dr-troubleshoot-YYYYMMDDTHHMMSSZ-status-configs.zip
  dr-troubleshoot-YYYYMMDDTHHMMSSZ-combined-logs.zip
```

`scheduler.log` and `.scheduled-run.lock` exist only after scheduled collection
is used. They stay local and are never included in an evidence archive. A
transient `.collection-in-progress` marker protects an active snapshot from
lifecycle cleanup and is removed after successful archive creation.

The lifecycle manager removes all files belonging to an expired timestamp as a
set: the snapshot folder, both evidence ZIPs, and the separate collector log.
The default policy retains 72 hours, caps the output root at 10 GiB, and requires
2 GiB of free filesystem space before collection.

## Status/Config Archive

Archive name:

```text
dr-troubleshoot-YYYYMMDDTHHMMSSZ-status-configs.zip
```

Internal layout:

```text
statuses-configs/
  pods_all_namespaces_sorted_by_creation_time.txt
  pods_namespace_sorted_by_creation_time.txt
  pods_namespace_json.txt
  pods_namespace_not_running.txt
  cert_manager_resources_all_namespaces.txt
  service_accounts_namespace.txt
  namespaces.txt
  events_namespace_sorted.txt
  events_namespace_warnings_sorted.txt
  events_namespace_raw_json.txt
  events_namespace_since.txt
  describe_pods_namespace.txt
  jobs_namespace.txt
  ingress_nginx_deployments.txt
  helm_list_namespace.txt
  helm_release_selection.txt
  helm_history_release.txt
  helm_get_values_release.txt
  cluster-state/
  cluster_state_logs_relocated.txt
  privacy_manifest.json
  privacy_report.txt
```

| File | Contents | Primary use |
| --- | --- | --- |
| `pods_all_namespaces_sorted_by_creation_time.txt` | Schema-sanitized, creation-time-sorted pod JSON across namespaces | Cluster-wide pod age and placement context |
| `pods_namespace_sorted_by_creation_time.txt` | Schema-sanitized target namespace pod JSON sorted by creation time | Identify new/restarted application pods |
| `pods_namespace_json.txt` | Schema-sanitized target namespace pod JSON | Machine-readable pod/container state without literal env values or credentials; operational names and opaque IDs are retained |
| `pods_namespace_not_running.txt` | Non-running pods in target namespace | Quick unhealthy pod scan |
| `cert_manager_resources_all_namespaces.txt` | Issuers, certificates, orders, challenges | Certificate and TLS troubleshooting |
| `service_accounts_namespace.txt` | Schema-sanitized target namespace service-account JSON | RBAC and identity checks |
| `namespaces.txt` | Namespace list | Cluster scope/context |
| `events_namespace_sorted.txt` | Target namespace events sorted by timestamp | Timeline review |
| `events_namespace_warnings_sorted.txt` | Warning events only | Fast failure scan |
| `events_namespace_raw_json.txt` | Schema-sanitized event JSON | Deeper event analysis |
| `events_namespace_since.txt` | Time-filtered recent events | Match event window to log window |
| `describe_pods_namespace.txt` | `kubectl describe pods` output | Scheduling, image pull, readiness, volume details |
| `jobs_namespace.txt` | Batch jobs in target namespace | Failed/completed job status |
| `ingress_nginx_deployments.txt` | ingress-nginx deployment status | Ingress availability evidence |
| `helm_list_namespace.txt` | Helm releases in namespace | Release discovery |
| `helm_release_selection.txt` | Selected release decision | Shows auto-detected or user-supplied release |
| `helm_history_release.txt` | Helm release history | Upgrade/rollback timeline |
| `helm_get_values_release.txt` | Structurally sanitized JSON values for the selected release | Configuration evidence without secret-like or literal values |
| `cluster-state/` | Privacy-processed `kubectl cluster-info dump` status output | Broad cluster state evidence without duplicate log payloads |
| `cluster_state_logs_relocated.txt` | List of cluster dump log files separated from status output | Audits the separation step; strict privacy mode then omits those duplicate logs |
| `privacy_manifest.json` | Privacy policy, aliases/redaction counts, omissions, and residual findings | Verify `safe_to_archive` before sending |
| `privacy_report.txt` | Human-readable trust boundary, protection methods, aggregate result, and safe per-file counts | Customer review before sharing |

If `helm` is missing, the Helm files are still present and state that Helm collection was skipped.

## Combined Logs Archive

Archive name:

```text
dr-troubleshoot-YYYYMMDDTHHMMSSZ-combined-logs.zip
```

The archive includes target-namespace logs under `container-logs/`. Pod path
components retain the operational Pod names. Default strict mode omits duplicate
`kubectl cluster-info dump` log files; balanced mode retains them after
sanitization under `cluster-state-logs/`.

Internal layout:

```text
combined-logs/
  container-logs/
    <pod-name>/
      <container-name>.log
      <container-name>.previous.log
  combined_logs.txt
  issue_matches.txt
  dr_job_logs.txt
  pods_for_log_collection_json.txt
  log_collection_metadata.json
  privacy_manifest.json
  privacy_report.txt
```

| File | Contents | Primary use |
| --- | --- | --- |
| `container-logs/<pod-name>/<container>.log` | Sanitized current log evidence with the operational Pod name retained; diagnostic excerpts in strict mode | Service-specific review with `grep`, `less`, `awk` |
| `container-logs/<pod-name>/<container>.previous.log` | Sanitized previous log evidence for restarted containers | Crash/restart review |
| `combined_logs.txt` | Sanitized combined evidence; diagnostic excerpts in strict mode | Full-text search and later Support analysis of customer-approved evidence |
| `issue_matches.txt` | Lines matching the configured `--grep` regex | Fast manual triage |
| `dr_job_logs.txt` | Excerpts from pods matching the job pod pattern | Job-specific evidence |
| `pods_for_log_collection_json.txt` | Pod JSON used to decide log commands | Reproduce log collection decisions |
| `log_collection_metadata.json` | Log command metadata and options | Debug collection behavior |
| `privacy_manifest.json` | Privacy policy, aliases/redaction counts, omissions, and residual findings | Verify `safe_to_archive` before sending |
| `privacy_report.txt` | Human-readable trust boundary, protection methods, aggregate result, and safe per-file counts | Customer review before sharing |

## Privacy Manifest Contract

The same `privacy_manifest.json` is written into both customer-facing archives. Important fields are:

| Field | Meaning |
| --- | --- |
| `privacy_mode` | `strict` or `balanced` |
| `pseudonym_scope_id` | Non-secret ID confirming which files share an alias scope |
| `raw_to_alias_map_included` | Always `false` |
| `data_handling` | Machine-readable collection, no-upload/no-telemetry, filesystem, and no-model trust boundary |
| `transformations` | Protection categories with detection method and safe output form |
| `redactions` / `aliases_created` | Transformation counters, never source values |
| `omitted_files` | Files excluded because policy could not safely retain them |
| `file_summaries` | Sanitized path, action, byte counts, and category counts for each processed file |
| `residual_remediations` | High-confidence patterns removed by the final hardening pass before verification |
| `residual_findings` | High-confidence patterns still detected after processing |
| `safe_to_archive` | Must be `true`; the collector does not create customer-facing archives otherwise |

`file_summaries` reports only sanitized paths, action names, byte counts,
pseudonym-token counts, redaction counters, and omitted lower-signal line counts. It never records the source
value behind a pseudonym or redaction. `privacy_report.txt` renders this same
information for human review.

Privacy processing is deterministic within its key scope, but typed aliases are pseudonyms rather than irreversible anonymization. Known customer-specific names should be supplied through `DR_PRIVACY_REDACT_LITERALS_FILE`.

## Local Snapshot Profiling

When a context is selected (always for scheduled runs), recorded command lines
include the explicit `--context` or `--kube-context` argument used for collection.
The scheduled context and pruning preference can also be inspected locally with
`--cron-status`.

Profiling is local-only and not included in zip archives. It is still passed through the same privacy processor so the local snapshot does not retain unsanitized command metadata:

```text
snapshot-YYYYMMDDTHHMMSSZ/
  profiling/
    all-commands/
      profiling_summary.txt
      profiling_summary.json
    logs/
      profiling_summary.txt
      profiling_summary.json
```

| File | Contents | Primary use |
| --- | --- | --- |
| `profiling/all-commands/profiling_summary.txt` | Human-readable status/config command timing | Find slow, failed, or timed-out commands |
| `profiling/all-commands/profiling_summary.json` | Machine-readable status/config timing | Automation or UI profiling view |
| `profiling/logs/profiling_summary.txt` | Human-readable log collection timing | Find slow or failed log commands |
| `profiling/logs/profiling_summary.json` | Machine-readable log collection timing | Automation or UI profiling view |

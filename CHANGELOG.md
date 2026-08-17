# Changelog

All notable changes to the DataRobot Troubleshooting Collector will be documented here.

## Unreleased

- Added local fail-closed privacy processing with customer-readable and machine-readable audits.
- Retained operational Kubernetes names and opaque diagnostic IDs for Support correlation.
- Removed the private support-side log analyzer and all model/runtime configuration from the customer collector.
- Replaced executable `.env` sourcing with strict allowlisted `KEY=VALUE` parsing.
- Replaced shell command execution with direct `kubectl`/`helm` process execution and an executable allowlist.
- Added a 50 MiB default per-container log response limit; `0` remains available for explicitly unlimited collection.
- Added deterministic customer bundles with neutral ownership and timestamps.

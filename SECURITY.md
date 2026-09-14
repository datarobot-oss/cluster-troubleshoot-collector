# Security Policy

## Supported Versions

Security fixes are applied to the latest published release of the DataRobot Troubleshooting Collector.

## Reporting a Vulnerability

Do not disclose a suspected vulnerability, credentials, customer names, cluster output, or troubleshooting archives in a public GitHub issue.

Use GitHub private vulnerability reporting when it is enabled for this repository. Otherwise, contact DataRobot Support through the [Support portal](https://support.datarobot.com/) or `support@datarobot.com` and state that the report concerns a security issue in the open-source Troubleshooting Collector.

Include reproduction steps and the collector version, but replace customer data and secrets with synthetic examples. DataRobot will coordinate follow-up and public disclosure when appropriate.

## Scheduled Collection Security

Scheduled collection is optional and local. The first-run prompt defaults to
No, and explicit installation adds only an installation-specific marked block
to the current user's crontab. The collector never requests root privileges.

The wrapper applies `umask 077`. New snapshot data, scheduler state, the
scheduled-run lock, and the reusable pseudonym key are therefore owner-only.
The key is stored under the user's XDG configuration directory, is never placed
in an evidence ZIP, and must never be attached to a Support case.

The cron command uses absolute paths and a minimal tool `PATH`. Effective
collection arguments are stored in an owner-only `scheduled-run.json`; optional
`PYTHON_BIN` and `KUBECONFIG` paths are captured in the managed entry at
installation time. The selected Kubernetes context is saved separately and
passed explicitly to both `kubectl` and Helm, so changing the interactive
current context does not redirect scheduled collection. Installation requires
a resolvable current context or an explicit `--context` value.

The cron shell applies `umask 077` before recreating a missing log directory
or opening its log file. A customer-supplied privacy-key file does not cause
permission changes to its existing parent directory. `--no-prune` is preserved
in scheduled settings and prevents automatic evidence deletion.

Review the exact entry with `--cron-status` after moving the collector, rotating
cluster credentials, or changing kubeconfig. Re-run `--install-cron` to refresh
it. Use `--remove-cron` before deleting or relocating the collector directory.

Generated evidence remains on the customer-controlled filesystem and is never
uploaded automatically. The default 72-hour retention, 10 GiB output cap, and
2 GiB minimum-free-space check reduce unattended storage risk. These controls
do not replace filesystem encryption, host access control, or the customer's
data-retention policy.

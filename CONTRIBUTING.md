# Contributing

Thank you for helping improve the DataRobot Troubleshooting Collector.

## Before Opening a Pull Request

1. Never add real customer logs, Kubernetes output, credentials, private hostnames, pseudonym keys, or customer literal dictionaries to source code, tests, fixtures, issues, or pull requests.
2. Keep the customer runtime compatible with Python 3.10+ and the Python standard library. New runtime package dependencies require an explicit design and security review.
3. Keep collection read-only. Only `kubectl` and optional `helm` collection commands belong in this repository; remediation commands must remain manual.
4. Update `README.md`, `CUSTOMER_GUIDE.md`, `COMMANDS.md`, and `REPORT_STRUCTURE.md` when behavior or the privacy policy changes.
5. Add or update tests for behavior changes.
6. Keep scheduler tests hermetic: mock the `crontab` subprocess and never alter a contributor's real crontab. Preserve installation-specific markers, short cron commands, owner-only scheduler files, overlap locking, and whole-artifact-set pruning.

Run the local verification suite:

```bash
make test
make bundle VERSION=0.1.0
```

Report security problems privately as described in `SECURITY.md`.

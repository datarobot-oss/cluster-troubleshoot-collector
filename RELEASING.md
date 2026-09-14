# Release Checklist

This directory currently lives inside a larger support repository. Never publish the parent repository or change its remote to a public destination.

Before the first public release:

1. Obtain the DataRobot-approved open-source license and add it as `LICENSE` at the standalone repository root. Do not publish without it.
2. Export only the `troubleshoot_collector` tree into a clean standalone repository. If history is preserved with `git subtree split`, review the resulting history and tree before pushing.
3. Confirm that `.env`, local output directories, privacy key files, customer literal files, local archives, and editor artifacts are absent. The default XDG state/config paths live outside the repository, but inspect the tree for explicit `--output-dir` test data as well.
4. Run an approved secret scanner over both the standalone tree and its complete history.
5. Enable GitHub secret scanning, push protection, and private vulnerability reporting where available.
6. Select the release version and run the test and release build:

   ```bash
   make test
   make bundle VERSION=<release-version>
   ```

7. Verify the checksum and inspect every archive member before publishing.
8. Publish the source tag, tarball, checksum, and customer guide through the approved DataRobot OSS release process.

The downloadable customer tarball intentionally excludes tests, maintainer build files, CI configuration, and support-side analysis code.

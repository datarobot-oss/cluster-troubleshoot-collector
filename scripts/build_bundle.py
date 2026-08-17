#!/usr/bin/env python3
"""Build a deterministic customer tarball with neutral file metadata."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import tarfile
from pathlib import Path


def normalized_info(name: str, *, mode: int, size: int = 0) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.mode = mode
    info.size = size
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info


def build_bundle(
    *,
    bundle_name: str,
    version: str,
    dist_dir: Path,
    files: list[Path],
) -> tuple[Path, Path]:
    archive_root = f"{bundle_name}-{version}"
    dist_dir.mkdir(parents=True, exist_ok=True)
    archive_path = dist_dir / f"{archive_root}.tar.gz"
    checksum_path = archive_path.with_suffix(archive_path.suffix + ".sha256")

    missing = [str(path) for path in files if not path.is_file()]
    if missing:
        raise SystemExit("Missing bundle file(s): " + ", ".join(missing))

    with archive_path.open("wb") as raw_output:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=raw_output,
            mtime=0,
        ) as compressed:
            with tarfile.open(
                fileobj=compressed,
                mode="w",
                format=tarfile.PAX_FORMAT,
            ) as archive:
                root_info = normalized_info(
                    archive_root + "/",
                    mode=0o755,
                )
                root_info.type = tarfile.DIRTYPE
                archive.addfile(root_info)

                for source_path in sorted(files, key=lambda item: item.as_posix()):
                    data = source_path.read_bytes()
                    mode = 0o755 if source_path.name == "run_troubleshoot_collector.sh" else 0o644
                    info = normalized_info(
                        f"{archive_root}/{source_path.as_posix()}",
                        mode=mode,
                        size=len(data),
                    )
                    archive.addfile(info, io.BytesIO(data))

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    checksum_path.write_text(
        f"{digest}  {archive_path.name}\n",
        encoding="ascii",
    )
    return archive_path, checksum_path


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle-name", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--dist-dir", type=Path, required=True)
    parser.add_argument("files", nargs="+", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()
    archive_path, checksum_path = build_bundle(
        bundle_name=args.bundle_name,
        version=args.version,
        dist_dir=args.dist_dir,
        files=args.files,
    )
    print(f"Created {archive_path}")
    print(f"Created {checksum_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

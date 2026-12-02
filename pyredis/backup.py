"""Per-Shard AOF Backup, Checksum Verification, and Restore Tool (`python -m pyredis.backup`).

Creates verifiable `.tar.gz` archives of standalone or cluster AOF directories
with a SHA-256 `manifest.json`, validates archive integrity before restore, and
supports atomic restoration into a target data directory.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

from . import __version__


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_backup(data_dir: str | Path, output_archive: str | Path) -> dict[str, Any]:
    """Archive all ``*.aof`` files in ``data_dir`` with a SHA-256 manifest."""
    src = Path(data_dir)
    if not src.is_dir():
        raise FileNotFoundError(f"Data directory does not exist: {src}")

    aof_files = sorted(p for p in src.iterdir() if p.is_file() and p.suffix == ".aof")
    out = Path(output_archive)
    out.parent.mkdir(parents=True, exist_ok=True)

    manifest_files: list[dict[str, Any]] = []
    file_payloads: list[tuple[str, bytes]] = []

    for path in aof_files:
        raw = path.read_bytes()
        manifest_files.append(
            {
                "name": path.name,
                "size_bytes": len(raw),
                "sha256": _sha256_bytes(raw),
            }
        )
        file_payloads.append((path.name, raw))

    manifest: dict[str, Any] = {
        "pyredis_version": __version__,
        "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source_dir": str(src),
        "files": manifest_files,
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")

    tmp_archive = out.with_suffix(out.suffix + ".tmp")
    with tarfile.open(tmp_archive, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="manifest.json")
        info.size = len(manifest_bytes)
        tf.addfile(info, io.BytesIO(manifest_bytes))

        for name, raw in file_payloads:
            finfo = tarfile.TarInfo(name=name)
            finfo.size = len(raw)
            tf.addfile(finfo, io.BytesIO(raw))

    tmp_archive.replace(out)
    return manifest


def verify_backup(archive_path: str | Path) -> dict[str, Any]:
    """Verify every AOF file in ``archive_path`` against ``manifest.json`` SHA-256."""
    arch = Path(archive_path)
    if not arch.is_file():
        raise FileNotFoundError(f"Backup archive not found: {arch}")

    with tarfile.open(arch, mode="r:gz") as tf:
        manifest_member = tf.extractfile("manifest.json")
        if manifest_member is None:
            raise ValueError("Backup archive is missing manifest.json")
        manifest = json.loads(manifest_member.read().decode("utf-8"))

        for entry in manifest.get("files", []):
            name = entry["name"]
            member = tf.extractfile(name)
            if member is None:
                raise ValueError(f"Backup archive is missing declared AOF file: {name}")
            raw = member.read()
            actual_hash = _sha256_bytes(raw)
            if actual_hash != entry["sha256"]:
                raise ValueError(
                    f"Checksum mismatch for {name}: expected {entry['sha256']}, got {actual_hash}"
                )
    return manifest


def restore_backup(
    archive_path: str | Path,
    target_dir: str | Path,
    *,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Verify checksums and restore all AOF files from ``archive_path`` into ``target_dir``."""
    manifest = verify_backup(archive_path)
    dest = Path(target_dir)
    dest.mkdir(parents=True, exist_ok=True)

    existing = [dest / entry["name"] for entry in manifest.get("files", []) if (dest / entry["name"]).exists()]
    if existing and not overwrite:
        names = ", ".join(p.name for p in existing)
        raise FileExistsError(
            f"Target directory {dest} already contains AOF file(s) ({names}); pass --overwrite to replace."
        )

    with tarfile.open(archive_path, mode="r:gz") as tf:
        for entry in manifest.get("files", []):
            name = entry["name"]
            member = tf.extractfile(name)
            assert member is not None
            raw = member.read()
            target_file = dest / name
            tmp_file = target_file.with_suffix(".aof.restore.tmp")
            tmp_file.write_bytes(raw)
            tmp_file.replace(target_file)

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pyredis-backup",
        description="Backup, verify, and restore PyRedis per-shard AOF data directories",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_bak = sub.add_parser("backup", help="Create a checksummed .tar.gz backup of all *.aof files")
    p_bak.add_argument("--data-dir", required=True, help="Directory containing shard .aof files")
    p_bak.add_argument("--output", required=True, help="Output .tar.gz archive path")

    p_ver = sub.add_parser("verify", help="Verify SHA-256 checksums in a backup archive")
    p_ver.add_argument("--archive", required=True, help="Path to backup .tar.gz archive")

    p_res = sub.add_parser("restore", help="Verify and restore AOF files into a target directory")
    p_res.add_argument("--archive", required=True, help="Path to backup .tar.gz archive")
    p_res.add_argument("--target-dir", required=True, help="Destination directory for restored .aof files")
    p_res.add_argument("--overwrite", action="store_true", help="Overwrite existing .aof files")

    args = parser.parse_args(argv)
    try:
        if args.action == "backup":
            m = create_backup(args.data_dir, args.output)
            print(f"Backed up {len(m['files'])} AOF file(s) to {args.output}")
        elif args.action == "verify":
            m = verify_backup(args.archive)
            print(f"Verified {len(m['files'])} AOF file(s) in {args.archive} (created {m['created_at_utc']})")
        elif args.action == "restore":
            m = restore_backup(args.archive, args.target_dir, overwrite=args.overwrite)
            print(f"Restored {len(m['files'])} AOF file(s) into {args.target_dir}")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

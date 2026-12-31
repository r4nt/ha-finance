#!/usr/bin/env python3
"""Extract decrypted documents from the ha-finance DocumentVault to a folder or ZIP.

Usage:
    # List counts & sizes per provider
    .venv/bin/python scripts/vault_extract.py --list

    # Extract all documents to a folder (grouped by provider/)
    .venv/bin/python scripts/vault_extract.py --out ./vault_export

    # Extract only Trade Republic PDFs as a ZIP archive
    .venv/bin/python scripts/vault_extract.py --provider trade_republic --out ./tr_docs.zip

    # Extract from an explicit HA /data directory
    .venv/bin/python scripts/vault_extract.py --data-dir /data --out ./vault_export
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "ha-finance"))

from app.backup.service import (  # noqa: E402
    BackupError,
    export_vault_zip,
    extract_vault_to_dir,
)
from app.security.doc_vault import DocumentVault  # noqa: E402
from app.security.vault import SecretVault  # noqa: E402


def _fmt_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024.0 or unit == "GiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="Extract decrypted documents from the ha-finance DocumentVault"
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=REPO_ROOT / "data" / "local_dev",
        help="Local dev state directory containing app_data/{vault,doc_vault}",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Explicit app data directory containing vault/ and doc_vault/ (overrides --state-dir)",
    )
    parser.add_argument(
        "--provider",
        default=None,
        help="Optional provider filter (e.g. comdirect, flatex, trade_republic, schwab, gmail)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Destination directory (or .zip file path)",
    )
    parser.add_argument(
        "--zip",
        dest="as_zip",
        action="store_true",
        help="Write a ZIP archive even if --out does not end with .zip",
    )
    parser.add_argument(
        "--list",
        dest="list_only",
        action="store_true",
        help="List document counts and sizes per provider without extracting",
    )
    args = parser.parse_args()

    data_dir = args.data_dir if args.data_dir is not None else (args.state_dir / "app_data")
    vault_dir = data_dir / "vault"
    doc_vault_dir = data_dir / "doc_vault"
    if not (vault_dir / ".master.key").is_file():
        print(f"Error: master key not found at {vault_dir / '.master.key'}", file=sys.stderr)
        return 1
    if not doc_vault_dir.is_dir():
        print(f"Error: document vault not found at {doc_vault_dir}", file=sys.stderr)
        return 1

    secret_vault = SecretVault(vault_dir)
    doc_vault = DocumentVault(doc_vault_dir, secret_vault)

    if args.list_only:
        docs = doc_vault.list_docs(provider=args.provider)
        by_provider: dict[str, list[int]] = {}
        for doc in docs:
            prov = str(doc.get("provider") or "unknown")
            by_provider.setdefault(prov, []).append(int(doc.get("size_bytes") or 0))
        if not by_provider:
            print("No documents found.")
            return 0
        total_files = 0
        total_bytes = 0
        for prov, sizes in sorted(by_provider.items()):
            total_files += len(sizes)
            total_bytes += sum(sizes)
            print(f"{prov:18s} {len(sizes):6d} files  {_fmt_bytes(sum(sizes)):>10s}")
        print(f"{'TOTAL':18s} {total_files:6d} files  {_fmt_bytes(total_bytes):>10s}")
        return 0

    if args.out is None:
        parser.error("--out is required unless --list is passed")

    write_zip = args.as_zip or args.out.suffix.lower() == ".zip"
    try:
        if write_zip:
            stats = export_vault_zip(doc_vault, args.out, provider=args.provider)
            print(
                f"Exported {stats['document_count']} files "
                f"({_fmt_bytes(int(stats['total_bytes']))}) -> {args.out}"
            )
        else:
            stats = extract_vault_to_dir(doc_vault, args.out, provider=args.provider)
            print(
                f"Extracted {stats['document_count']} files "
                f"({_fmt_bytes(int(stats['total_bytes']))}) -> {args.out}"
            )
    except BackupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

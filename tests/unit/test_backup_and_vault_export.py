"""Unit tests for vault extraction, SQLite KV snapshot/restore, and backup tar hardening."""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from app.backup.service import (
    BackupError,
    _safe_extract_tar,
    export_vault_zip,
    extract_vault_to_dir,
)
from app.evidence.kv_store import EvidenceKVStore
from app.security.doc_vault import DocumentVault
from app.security.vault import SecretVault, VaultError


def test_vault_zip_and_dir_extraction_with_collisions_and_provider_filter(
    tmp_path: Path,
) -> None:
    sv = SecretVault(tmp_path / "vault")
    dv = DocumentVault(tmp_path / "doc_vault", sv)

    # Two distinct PDFs with identical filename under the same provider -> collision disambiguation
    pdf_a = b"%PDF-1.4\nAlpha statement\n%%EOF"
    pdf_b = b"%PDF-1.4\nBeta statement\n%%EOF"
    pdf_g = b"%PDF-1.4\nGmail invoice\n%%EOF"
    sha_a = hashlib.sha256(pdf_a).hexdigest()
    sha_b = hashlib.sha256(pdf_b).hexdigest()
    sha_g = hashlib.sha256(pdf_g).hexdigest()

    dv.put("comdirect", pdf_a, filename="statement.pdf", content_type="application/pdf")
    dv.put("comdirect", pdf_b, filename="statement.pdf", content_type="application/pdf")
    dv.put("gmail", pdf_g, filename="../evil/invoice.pdf", content_type="application/pdf")

    # 1. Full ZIP export
    zip_path = tmp_path / "all_docs.zip"
    stats = export_vault_zip(dv, zip_path)
    assert stats["document_count"] == 3
    assert stats["total_bytes"] == len(pdf_a) + len(pdf_b) + len(pdf_g)
    assert (zip_path.stat().st_mode & 0o777) == 0o600

    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names
        # Traversal prefix in original filename was sanitized away
        assert "gmail/invoice.pdf" in names
        assert zf.read("gmail/invoice.pdf") == pdf_g
        comdirect_files = sorted(n for n in names if n.startswith("comdirect/"))
        assert len(comdirect_files) == 2
        assert "comdirect/statement.pdf" in comdirect_files
        assert {zf.read(n) for n in comdirect_files} == {pdf_a, pdf_b}

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["document_count"] == 3
        shas = {entry["sha256"] for entry in manifest["documents"]}
        assert shas == {sha_a, sha_b, sha_g}

    # 2. Provider-filtered directory extraction
    out_dir = tmp_path / "extracted_comdirect"
    dir_stats = extract_vault_to_dir(dv, out_dir, provider="comdirect")
    assert dir_stats["document_count"] == 2
    extracted_pdfs = list((out_dir / "comdirect").glob("*.pdf"))
    assert len(extracted_pdfs) == 2
    assert {p.read_bytes() for p in extracted_pdfs} == {pdf_a, pdf_b}
    assert not (out_dir / "gmail").exists()
    assert (out_dir / "manifest.json").is_file()
    assert stat.S_IMODE(extracted_pdfs[0].stat().st_mode) == 0o600

    # 3. Invalid provider rejected
    with pytest.raises(BackupError):
        export_vault_zip(dv, tmp_path / "bad.zip", provider="../etc")
    with pytest.raises(BackupError):
        extract_vault_to_dir(dv, tmp_path / "bad_dir", provider="bad/prov")


def test_kv_store_snapshot_and_restore_under_wal(tmp_path: Path) -> None:
    src_kv = EvidenceKVStore(tmp_path / "src_kv.sqlite")
    src_kv.put(
        "gmail:acc1:msg1",
        {
            "evidence_key": "gmail:acc1:msg1",
            "source_type": "gmail_receipt",
            "account_alias": "acc1",
            "subject": "Order #1001",
            "text_body": "Widget 42,00 EUR",
        },
    )
    src_kv.set_meta("gmail_backfill", {"enabled": True})
    src_kv.mark_txs_checked([("00000000-0000-0000-0000-000000000001", 0)])

    snap_path = tmp_path / "snapshot.sqlite"
    src_kv.snapshot_to(snap_path)
    assert snap_path.is_file()
    assert stat.S_IMODE(snap_path.stat().st_mode) == 0o600

    dst_kv = EvidenceKVStore(tmp_path / "dst_kv.sqlite")
    dst_kv.put("old:key", {"evidence_key": "old:key", "source_type": "old"})
    restored_count = dst_kv.restore_from(snap_path)
    assert restored_count == 1
    assert dst_kv.get_many(["old:key"]) == []
    items = dst_kv.get_many(["gmail:acc1:msg1"])
    assert len(items) == 1
    assert items[0]["subject"] == "Order #1001"
    assert dst_kv.get_meta("gmail_backfill") == {"enabled": True}
    assert "00000000-0000-0000-0000-000000000001" in dst_kv.get_checked_tx_ids()

    # Corrupt / wrong-schema SQLite rejected without clobbering dst_kv
    bad_db = tmp_path / "wrong_schema.sqlite"
    with sqlite3.connect(bad_db) as conn:
        conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    with pytest.raises(ValueError, match="missing evidence_items"):
        dst_kv.restore_from(bad_db)
    assert len(dst_kv.get_many(["gmail:acc1:msg1"])) == 1


def test_secret_vault_list_namespaces_and_scoped_denial(tmp_path: Path) -> None:
    sv = SecretVault(tmp_path / "vault")
    sv.set_json("fints_bank", {"blz": "12030000"})
    sv.set_json("gmail_accounts", {"accounts": []})
    sv.set_json("agent_token", {"token_hash": "abc"})

    assert sv.list_namespaces() == ["agent_token", "fints_bank", "gmail_accounts"]
    assert ".master.key" not in sv.list_namespaces()

    scoped = sv.scoped("fints_bank")
    with pytest.raises(VaultError, match="not permitted on a scoped vault"):
        scoped.list_namespaces()


def test_safe_extract_tar_blocks_traversal_and_symlinks(tmp_path: Path) -> None:
    # 1. Path traversal entry
    trav_tar = tmp_path / "traversal.tar.gz"
    with tarfile.open(trav_tar, "w:gz") as tf:
        info = tarfile.TarInfo("../escape.txt")
        data = b"pwned"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(BackupError, match="unsafe path"):
        _safe_extract_tar(trav_tar, tmp_path / "out1")

    # 2. Absolute path entry
    abs_tar = tmp_path / "abs.tar.gz"
    with tarfile.open(abs_tar, "w:gz") as tf:
        info = tarfile.TarInfo("/etc/evil.txt")
        data = b"pwned"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(BackupError, match="unsafe path"):
        _safe_extract_tar(abs_tar, tmp_path / "out2")

    # 3. Symlink entry
    sym_tar = tmp_path / "symlink.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        info = tarfile.TarInfo("link.txt")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    with pytest.raises(BackupError, match="unsafe link/device"):
        _safe_extract_tar(sym_tar, tmp_path / "out3")

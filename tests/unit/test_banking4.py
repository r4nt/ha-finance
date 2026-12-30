"""Unit tests for the read-only Banking4 (.sub) vault reader and overlap verifier."""

from __future__ import annotations

import struct
from datetime import date
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.connectors.banking4.importer import (
    ExistingTxView,
    analyze_account_overlap,
    booking_to_canonical_tx,
    make_b4_dedup_key,
    suggest_target_account,
)
from app.connectors.banking4.sub_reader import (
    _PASS_CONSTANT,
    Banking4Account,
    Banking4Booking,
    Banking4Error,
    Banking4PasswordError,
    read_banking4_vault,
    ripemd160,
)


def _pack_decimal(val: Decimal) -> bytes:
    neg = val < 0
    abs_val = abs(val)
    tup = abs_val.as_tuple()
    exp = int(tup.exponent) if isinstance(tup.exponent, int) else 0
    scale = max(0, -exp)
    scaled_int = int(abs_val * (Decimal(10) ** scale))
    lo = scaled_int & 0xFFFFFFFF
    mid = (scaled_int >> 32) & 0xFFFFFFFF
    hi = (scaled_int >> 64) & 0xFFFFFFFF
    flags = (scale << 16) | (0x8000_0000 if neg else 0)
    return struct.pack("<4I", lo, mid, hi, flags)


def _pack_str(text: str | None) -> bytes:
    if not text:
        return struct.pack("<H", 0)
    raw = text.encode("utf-8")
    return struct.pack("<H", len(raw)) + raw


def _pack_code(text: str | None, width: int) -> bytes:
    raw = (text or "").encode("latin-1")[:width]
    return raw.ljust(width, b"\x00")


def _pack_date(d: date | None) -> bytes:
    if d is None:
        return b"\x00\x00\x00\x00"
    return struct.pack("<HBB", d.year, d.month, d.day)


def _wrap_record(chunks: list[bytes]) -> bytes:
    parts: list[bytes] = []
    for idx, ch in enumerate(chunks):
        size = 4 + len(ch)
        hdr = size | (0x8000_0000 if idx < len(chunks) - 1 else 0)
        parts.append(struct.pack("<I", hdr) + ch)
    body = b"".join(parts)
    return struct.pack("<i", len(body)) + body


def _build_synthetic_sub_vault(*, password: str, rounds: int = 10) -> bytes:
    """Build a minimal valid encrypted Banking4 (.sub) vault (1 account, 3 bookings, 1 decoy)."""
    cs = 1024
    salt = bytes(range(32))
    content_key = bytes(range(100, 132))

    # Derive pass_key identically to Banking4 spec
    digest = ripemd160(_PASS_CONSTANT + password.encode("utf-16-le"))
    pass_key = bytearray(32)
    running = 0
    for i in range(32):
        running ^= digest[i % 20]
        pass_key[i] = running
    for _ in range(rounds):
        enc = Cipher(algorithms.AES(bytes(pass_key)), modes.ECB()).encryptor()  # noqa: S305
        x = enc.update(salt)
        for i in range(32):
            pass_key[i] ^= x[i]

    enc_pw = Cipher(algorithms.AES(bytes(pass_key)), modes.ECB()).encryptor()  # noqa: S305
    salt_check = enc_pw.update(salt)
    enc_wk = Cipher(algorithms.AES(bytes(pass_key)), modes.ECB()).encryptor()  # noqa: S305
    wrapped_key = enc_wk.update(content_key) + b"\x00" * (256 - 32)

    # Build AcctsNew (1 bank account, oid=1001)
    acct_chunk = b"".join(
        [
            struct.pack("<ii", 1001, 0),  # oid, update_stamp
            struct.pack("<i", 0x01),  # kind = bank
            _pack_code("DE", 2),
            _pack_str("20041133"),  # bank_code
            _pack_str("123456789"),  # account_number
            _pack_code("EUR", 3),
            _pack_str("Comdirect Giro"),  # name
            _pack_str("SECRET_CONTACT"),  # contact_name (must be skipped)
            _pack_str("DE12200411330123456789"),  # iban
            _pack_str("COBADEHD055"),  # bic
            _pack_str("Test Holder"),  # holder
            _pack_str("Main"),  # description
            _pack_date(date(2026, 12, 1)),  # last_download
            b"\x00",  # unused_15
            struct.pack("<i", 0),  # retention
            b"\x01",  # record_version
            struct.pack("<i", 0),  # sync_flags
            _pack_date(date(2026, 12, 1)),  # last_sync
            _pack_date(date(2026, 12, 1)),  # statement_balance_date
            _pack_decimal(Decimal("900.00")),  # statement_balance
        ]
    )
    accts_plain = _wrap_record([acct_chunk])

    def _mk_booking(
        oid: int,
        debit: bool,
        amt: Decimal,
        d: date,
        cp: str,
        purpose: str,
        status: int = 0,
        split_flags: int = 0,
        batch_oid: int = 0,
    ) -> bytes:
        c1 = b"".join(
            [
                struct.pack("<ii", oid, 0),
                bytes([1 if debit else 0]),
                _pack_decimal(amt),
                _pack_code("EUR", 3),
                _pack_str(cp),
                _pack_str("DE89370400440532013000"),
                _pack_str("BYLADEM1001"),
                _pack_code("DE", 2),
                _pack_str(purpose),
                _pack_date(None),
                _pack_str(None),
                _pack_str("Groceries"),
            ]
        )
        c2 = b"".join(
            [
                _pack_date(d),  # booking_date
                _pack_date(d),  # value_date
                struct.pack("<i", 0),  # tx_code
                _pack_str("SEPA Lastschrift"),  # booking_text
                _pack_str("900"),  # primanota
                b"\x00",  # entry_bits
                struct.pack("<i", 0),  # color_flag
                bytes([split_flags]),
                struct.pack("<i", batch_oid),
                _pack_str("REF-1"),  # bank_ref
                _pack_str(None),  # notes
                bytes([status]),
            ]
        )
        return _wrap_record([c1, c2])

    stmt_plain = b"".join(
        [
            _mk_booking(2001, False, Decimal("1000.00"), date(2026, 8, 15), "Employer", "Salary"),
            _mk_booking(
                2002,
                True,
                Decimal("100.00"),
                date(2026, 10, 5),
                "REWE",
                "Split parent",
                0,
                0x01,
                2002,
            ),
            _mk_booking(
                2003, True, Decimal("60.00"), date(2026, 10, 5), "REWE", "Food", 0, 0x02, 2002
            ),
            _mk_booking(
                2004, True, Decimal("40.00"), date(2026, 10, 5), "REWE", "Household", 0, 0x02, 2002
            ),
            _mk_booking(
                2005, True, Decimal("12.34"), date(2026, 12, 20), "Pending Shop", "Hold", status=1
            ),
        ]
    )

    def _encrypt(plain: bytes) -> bytes:
        pad_len = ((len(plain) + 15) // 16) * 16
        enc_f = Cipher(algorithms.AES(content_key), modes.ECB()).encryptor()  # noqa: S305
        return enc_f.update(plain.ljust(pad_len, b"\x00"))

    accts_enc = _encrypt(accts_plain)
    stmt_enc = _encrypt(stmt_plain)
    assert len(accts_enc) <= cs and len(stmt_enc) <= cs

    # Clusters:
    # 0 = allocation table page
    # 1 = root dir (AcctsNew -> c2, Acct1001 dir -> c3, Contacts decoy -> c5)
    # 2 = AcctsNew file (encrypted)
    # 3 = Acct1001 dir (Stmt -> c4)
    # 4 = Acct1001/Stmt file (encrypted)
    # 5 = Contacts decoy (corrupt garbage — must NEVER be read!)
    def _dir_slot(first_c: int, size: int, flags: int, name: str) -> bytes:
        nb = name.encode("utf-8")
        return struct.pack("<iiBB", first_c, size, flags, len(nb)) + nb.ljust(54, b"\x00")

    root_dir = (
        _dir_slot(2, len(accts_plain), 0x01, "AcctsNew")
        + _dir_slot(3, 0, 0x02, "Acct1001")
        + _dir_slot(5, 999999, 0x01, "Contacts")  # huge invalid size: proves Contacts is never read
    ).ljust(cs, b"\x00")
    acct_dir = _dir_slot(4, len(stmt_plain), 0x01, "Stmt").ljust(cs, b"\x00")

    fat = bytearray(cs)
    for c in range(6):
        fat[c * 4] = 0xFF  # STATUS_END

    header = bytearray(cs)
    header[0:4] = b"SUB\x01"
    struct.pack_into("<iiIiii", header, 4, cs, 0, 1, 0, 3, rounds)
    header[0x1C:0x3C] = salt
    header[0x3C:0x5C] = salt_check
    header[0x70:0x80] = bytes(range(1, 17))
    header[0x100:0x200] = wrapped_key

    return (
        bytes(header)
        + bytes(fat)
        + root_dir
        + accts_enc.ljust(cs, b"\x00")
        + acct_dir
        + stmt_enc.ljust(cs, b"\x00")
        + b"DECOY_CREDENTIAL_DATA".ljust(cs, b"\x00")
    )


def test_ripemd160_standard_vectors() -> None:
    assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert ripemd160(b"message digest").hex() == "5d0689ef49d2fae572b881b123a85ffa21595f36"


def test_sub_reader_decrypts_synthetic_vault_and_skips_credentials() -> None:
    raw = _build_synthetic_sub_vault(password="s3cr3t-pass!")

    with pytest.raises(Banking4PasswordError):
        read_banking4_vault(raw, password="wrong-password")

    with pytest.raises(Banking4Error):
        read_banking4_vault(b"not a sub file", password="x")

    vault = read_banking4_vault(raw, password="s3cr3t-pass!")
    assert len(vault.accounts) == 1
    acct = vault.accounts[0]
    assert acct.oid == 1001
    assert acct.name == "Comdirect Giro"
    assert acct.iban == "DE12200411330123456789"
    assert acct.statement_balance == Decimal("900.00")

    bookings = vault.bookings_by_account[1001]
    assert len(bookings) == 5
    booked = [b for b in bookings if b.is_counted and b.is_booked]
    masters = [b for b in bookings if not b.is_counted]
    pending = [b for b in bookings if b.is_counted and not b.is_booked]
    assert len(masters) == 1 and masters[0].oid == 2002
    assert len(pending) == 1 and pending[0].oid == 2005
    assert len(booked) == 3
    assert sum((b.amount for b in booked), Decimal("0")) == Decimal("900.00")


def test_overlap_verification_exact_split_boundary_and_gap_detection() -> None:
    acct = Banking4Account(
        oid=1001,
        kind_code=1,
        kind_name="bank",
        name="Comdirect Giro",
        iban="DE12200411330123456789",
        bic="COBADEHD055",
        bank_code="20041133",
        account_number="0123456789",
        country_code="DE",
        currency="EUR",
        statement_balance=Decimal("900.00"),
        statement_balance_date=date(2026, 12, 1),
        has_statements=True,
        is_hidden=False,
    )

    # Auto-match by Enable Banking alias last-4 '(6789)' + institution hint
    ex_accts = [
        {
            "id": "11111111-1111-1111-1111-111111111111",
            "alias": "DKB Giro (3000)",
            "institution_name": "DKB",
            "external_id": "eb:dkb",
            "currency": "EUR",
        },
        {
            "id": "22222222-2222-2222-2222-222222222222",
            "alias": "Comdirect Girokonto (6789)",
            "institution_name": "Comdirect",
            "external_id": "eb:com",
            "currency": "EUR",
        },
    ]
    tid, _label, reason = suggest_target_account(acct, ex_accts)
    assert tid == "22222222-2222-2222-2222-222222222222"
    assert "6789" in reason

    # Re-upload auto-matches previously created IBAN-less Banking4 account by vault_guid+oid
    cash_acct = Banking4Account(
        oid=777,
        kind_code=2,
        kind_name="cash",
        name="Wallet",
        iban=None,
        bic=None,
        bank_code=None,
        account_number=None,
        country_code="DE",
        currency="EUR",
        statement_balance=Decimal("0.00"),
        statement_balance_date=None,
        has_statements=True,
        is_hidden=False,
    )
    tid_cash, _, reason_cash = suggest_target_account(
        cash_acct,
        [
            {
                "id": "44444444-4444-4444-4444-444444444444",
                "alias": "Wallet",
                "institution_name": "Wallet",
                "external_id": "b4:1f3e1d3c6ab7:777",
                "currency": "EUR",
            }
        ],
        vault_guid="1f3e1d3c-6ab7-469e-ac0f-920612d97802",
    )
    assert tid_cash == "44444444-4444-4444-4444-444444444444"
    assert "Previously imported" in reason_cash

    def _bk(oid: int, d: date, amt: str, cp: str, batch_oid: int = 0) -> Banking4Booking:
        return Banking4Booking(
            oid=oid,
            account_oid=1001,
            amount=Decimal(amt),
            currency="EUR",
            booking_date=d,
            value_date=d,
            counterparty_name=cp,
            counterparty_account=None,
            counterparty_bic=None,
            purpose=cp,
            booking_text="SEPA",
            primanota=None,
            bank_reference=None,
            end_to_end_id=None,
            category=None,
            notes=None,
            booking_status=0,
            split_flags=0x02 if batch_oid else 0,
            batch_oid=batch_oid,
        )

    # Case 1: Verified overlap (+-1d shift, split-group sum match, & boundary-shift dedup)
    b4_bookings = [
        _bk(1, date(2025, 5, 1), "-50.00", "Old Shop"),  # historical -> import!
        _bk(
            2, date(2026, 9, 29), "-25.00", "Boundary Cafe"
        ),  # shifted to 2026-09-30 in DB -> dedup!
        _bk(3, date(2026, 10, 5), "-60.00", "REWE", batch_oid=999),  # split slave 1
        _bk(
            4, date(2026, 10, 5), "-40.00", "REWE", batch_oid=999
        ),  # split slave 2 -> sums to -100!
        _bk(5, date(2026, 10, 10), "2000.00", "Salary"),  # exact match
    ]
    db_txs = [
        ExistingTxView(
            date(2026, 9, 30),
            date(2026, 9, 29),
            Decimal("-25.00"),
            "EUR",
            "Boundary Cafe",
            "Cafe",
            "eb:1",
        ),
        ExistingTxView(
            date(2026, 10, 6),
            date(2026, 10, 5),
            Decimal("-100.00"),
            "EUR",
            "REWE",
            "REWE Markt",
            "eb:2",
        ),
        ExistingTxView(
            date(2026, 10, 10),
            date(2026, 10, 10),
            Decimal("2000.00"),
            "EUR",
            "Salary",
            "Payroll",
            "eb:3",
        ),
    ]
    ov = analyze_account_overlap(
        vault_guid="1f3e1d3c-6ab7-469e-ac0f-920612d97802",
        b4_account=acct,
        b4_bookings=b4_bookings,
        target_account_id="22222222-2222-2222-2222-222222222222",
        target_label="Comdirect Girokonto (6789)",
        match_reason="IBAN last-4 (6789) match",
        existing_txs=db_txs,
    )
    assert ov.status == "verified_exact"
    assert ov.overlap_matched_count == 3
    assert ov.overlap_b4_only == []
    assert ov.overlap_db_only == []
    # Only oid=1 (2025-05-01) is selected for historical backfill (oid=2 was boundary-matched!)
    assert ov.historical_to_import_count == 1
    assert ov.historical_min_date == date(2025, 5, 1)

    # Canonical tx conversion produces stable b4 dedup key
    canon = booking_to_canonical_tx(
        vault_guid="1f3e1d3c-6ab7-469e-ac0f-920612d97802",
        b4_account=acct,
        booking=b4_bookings[0],
        target_external_id="eb:com",
    )
    assert canon.dedup_key == make_b4_dedup_key("1f3e1d3c-6ab7-469e-ac0f-920612d97802", 1001, 1)
    assert canon.amount == Decimal("-50.0000")
    assert "b4_category" not in canon.raw_payload

    # Case 2: Missing gap detected!
    gap_ov = analyze_account_overlap(
        vault_guid="1f3e1d3c-6ab7-469e-ac0f-920612d97802",
        b4_account=acct,
        b4_bookings=[_bk(10, date(2026, 9, 10), "-10.00", "Earlier")],
        target_account_id="22222222-2222-2222-2222-222222222222",
        target_label="Comdirect",
        match_reason="Selected",
        existing_txs=db_txs,
    )
    assert gap_ov.status == "gap_detected"
    assert gap_ov.gap_days == 19  # Sep 11 .. Sep 29 missing!


@pytest.mark.asyncio
async def test_banking4_preview_review_and_merge_routes() -> None:
    """End-to-end test of Banking4 2-step preview -> overlap review -> safe merge routes."""
    from pathlib import Path
    from urllib.parse import urlparse
    from uuid import UUID

    import httpx
    from fastapi import FastAPI
    from fastapi.templating import Jinja2Templates
    from jinja2 import ChoiceLoader, Environment, FileSystemLoader

    from app.connectors.banking4.routes import build_banking4_plugin

    acct_uuid = UUID("22222222-2222-2222-2222-222222222222")
    inserted_calls: list[tuple[UUID, list[object]]] = []

    class _FakeRepo:
        async def list_accounts_with_tx_bounds(self) -> list[dict[str, object]]:
            return [
                {
                    "id": acct_uuid,
                    "provider": "enable_banking",
                    "institution_name": "Comdirect",
                    "external_id": "eb:com-1",
                    "alias": "Comdirect Giro (6789)",
                    "account_type": "checking",
                    "currency": "EUR",
                    "is_tracked": True,
                    "tx_count": 1,
                    "min_date": date(2026, 10, 5),
                    "max_date": date(2026, 12, 1),
                }
            ]

        async def list_account_transactions_for_overlap(
            self, account_id: UUID
        ) -> list[dict[str, object]]:
            assert account_id == acct_uuid
            return [
                {
                    "booked_date": date(2026, 10, 5),
                    "value_date": date(2026, 10, 5),
                    "amount": Decimal("-100.00"),
                    "currency": "EUR",
                    "counterparty_name": "REWE",
                    "description": "REWE Markt",
                    "dedup_key": "eb:rewe-100",
                }
            ]

        async def start_sync_run(self, provider: str, account_id: UUID | None = None) -> UUID:
            return UUID("33333333-3333-3333-3333-333333333333")

        async def finish_sync_run(self, *args: object, **kwargs: object) -> None:
            return None

        async def insert_transactions(self, account_id: UUID, txs: list[object]) -> list[object]:
            inserted_calls.append((account_id, txs))
            return txs

    app_dir = Path(__file__).resolve().parents[2] / "ha-finance" / "app"
    env = Environment(
        loader=ChoiceLoader(
            [FileSystemLoader(app_dir / "templates"), FileSystemLoader(app_dir / "connectors")]
        ),
        autoescape=True,
    )
    app = FastAPI()
    app.state.templates = Jinja2Templates(env=env)
    plugin = build_banking4_plugin(ingestor_repo=_FakeRepo())  # type: ignore[arg-type]
    app.include_router(plugin.router)

    raw_vault = _build_synthetic_sub_vault(password="vault-pw")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # Wrong password redirects cleanly with error
        r_bad = await client.post(
            "/reauth/banking4/preview",
            files={"vault_file": ("test.sub", raw_vault, "application/octet-stream")},
            data={"password": "wrong"},
        )
        assert r_bad.status_code == 303
        assert "Wrong+Banking4+vault+password" in r_bad.headers["location"]

        # Correct password opens overlap review page
        r_ok = await client.post(
            "/reauth/banking4/preview",
            files={"vault_file": ("test.sub", raw_vault, "application/octet-stream")},
            data={"password": "vault-pw"},
        )
        assert r_ok.status_code == 303
        review_path = urlparse(r_ok.headers["location"]).path
        assert review_path.startswith("/reauth/banking4/review/")

        r_rev = await client.get(review_path)
        assert r_rev.status_code == 200
        # Split slaves (-60 + -40 = -100 on 2026-10-05) matched DB's -100.00 -> Verified exact!
        assert "Verified exact overlap" in r_rev.text
        assert "+1" in r_rev.text  # only the 2026-08-15 historical salary tx

        # Merge inserts ONLY the 1 historical tx (never duplicates the overlap!)
        r_merge = await client.post(
            f"{review_path}/merge",
            data={"map_1001": str(acct_uuid)},
        )
        assert r_merge.status_code == 303
        assert "1+new+historical+transaction" in r_merge.headers["location"]
        assert len(inserted_calls) == 1
        assert inserted_calls[0][0] == acct_uuid
        assert len(inserted_calls[0][1]) == 1

        # Preview token is immediately evicted from memory after merge
        r_gone = await client.get(review_path)
        assert r_gone.status_code == 303
        assert "/reauth" in r_gone.headers["location"]


def test_banking4_iban_blz_institution_resolution_and_alias_suggestions() -> None:
    from app.connectors.banking4.importer import (
        build_new_banking4_account,
        resolve_b4_institution,
        suggest_b4_account_alias,
    )

    # Generic vault name + German BLZ in IBAN -> clean bank-prefixed alias
    dkb_acct = Banking4Account(
        oid=10,
        kind_code=0x01,
        kind_name="bank",
        name="Girokonto",
        iban="DE12120300000000004321",
        bic=None,
        bank_code="12030000",
        account_number="00004321",
        country_code="DE",
        currency="EUR",
        statement_balance=Decimal("0"),
        statement_balance_date=None,
        has_statements=True,
        is_hidden=False,
    )
    assert resolve_b4_institution(dkb_acct) == "DKB"
    assert suggest_b4_account_alias(dkb_acct) == "DKB Girokonto (4321)"

    # Numeric-only vault name + description + comdirect BLZ -> uses description + bank
    cd_card = Banking4Account(
        oid=11,
        kind_code=0x04,
        kind_name="credit_card",
        name="4111 **** **** 9184",
        iban=None,
        bic="COBADEHD044",
        bank_code="20041144",
        account_number="4111000000009184",
        country_code="DE",
        currency="EUR",
        statement_balance=Decimal("0"),
        statement_balance_date=None,
        has_statements=True,
        is_hidden=False,
        description="Visa-Karte",
    )
    assert resolve_b4_institution(cd_card) == "comdirect"
    assert suggest_b4_account_alias(cd_card) == "comdirect Visa-Karte (9184)"

    # Unparenthesized card last-4 and source_ibans both auto-match existing accounts
    existing = [
        {
            "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "alias": "comdirect Visa-Karte 9184",
            "institution_name": "comdirect",
            "external_id": "comdirect:visa:9184",
            "currency": "EUR",
            "source_ibans": [],
            "source_card_last4s": ["9184"],
        },
        {
            "id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "alias": "DKB Main",
            "institution_name": "DKB",
            "external_id": "eb:dkb:uid-1",
            "currency": "EUR",
            "source_ibans": ["DE12120300000000004321"],
            "source_card_last4s": [],
        },
    ]
    tid_card, _, _ = suggest_target_account(cd_card, existing)
    assert tid_card == "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    tid_dkb, _, reason_dkb = suggest_target_account(dkb_acct, existing)
    assert tid_dkb == "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    assert reason_dkb == "Exact IBAN match"

    # Custom alias overrides default when creating a new historical account
    new_canon = build_new_banking4_account("guid-1", dkb_acct, custom_alias="My Custom DKB")
    assert new_canon.alias == "My Custom DKB"
    assert new_canon.institution_name == "DKB"

    # PayPal pass-through funding & FX legs are excluded cleanly while real refunds stay
    from app.connectors.banking4.importer import is_b4_paypal_passthrough_leg

    def _pp_bk(amt: str, cp: str) -> Banking4Booking:
        return Banking4Booking(
            oid=1,
            account_oid=2,
            amount=Decimal(amt),
            currency="EUR",
            booking_date=date(2024, 1, 2),
            value_date=date(2024, 1, 2),
            counterparty_name=cp,
            counterparty_account=None,
            counterparty_bic=None,
            purpose=cp,
            booking_text=None,
            primanota=None,
            bank_reference=None,
            end_to_end_id=None,
            category=None,
            notes=None,
            booking_status=0,
            split_flags=0,
            batch_oid=0,
        )

    assert is_b4_paypal_passthrough_leg(_pp_bk("44.48", "Credit Card")) is True
    assert is_b4_paypal_passthrough_leg(_pp_bk("-39.99", "Credit Card")) is True
    assert is_b4_paypal_passthrough_leg(_pp_bk("21.67", "Bank Account (direct debit)")) is True
    assert is_b4_paypal_passthrough_leg(_pp_bk("-191.25", "Bank Account")) is True
    assert is_b4_paypal_passthrough_leg(_pp_bk("-21.67", "To U.S. Dollar")) is True
    assert is_b4_paypal_passthrough_leg(_pp_bk("25.00", "Example Refund Merchant")) is False
    assert is_b4_paypal_passthrough_leg(_pp_bk("-44.48", "Example Shop GmbH")) is False

    # Credit-card internal replacement UMBUCHUNG in DB does not pollute overlap check
    card_ov = analyze_account_overlap(
        vault_guid="guid-1",
        b4_account=cd_card,
        b4_bookings=[_pp_bk("-42.49", "Example Box")],
        target_account_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        target_label="comdirect Visa-Karte 9184",
        match_reason="IBAN/card last-4 (9184) match",
        existing_txs=[
            ExistingTxView(
                date(2024, 1, 2),
                date(2024, 1, 2),
                Decimal("-42.49"),
                "EUR",
                "Example Box",
                "Example Box",
                "cd:1",
            ),
            ExistingTxView(
                date(2024, 1, 2),
                date(2024, 1, 2),
                Decimal("-340.44"),
                "EUR",
                "UMBUCHUNG",
                "UMBUCHUNG",
                "cd:rollover",
            ),
        ],
    )
    assert card_ov.status == "verified_exact"
    assert card_ov.overlap_matched_count == 1
    assert card_ov.overlap_db_only == []

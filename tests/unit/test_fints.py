"""Unit & regression tests for the strictly read-only FinTS 3.0 connector."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fints.client import FinTSClientMode, NeedTANResponse
from fints.exceptions import (
    FinTSClientPINError,
    FinTSConnectionError,
    FinTSSCARequiredError,
)
from fints.formals import TANMedia4
from fints.models import SEPAAccount
from fints.segments.auth import HITAN6, HKTAN6
from fints.utils import Password, mt940_to_array

from app.connectors.base import WriteMethodBlockedError
from app.connectors.fints.connector import (
    FINTS_CONNECTIONS_NAMESPACE,
    FinTSAuthRequiredError,
    FinTSConnector,
    FinTSError,
    _assert_readonly_hbci_segments,
    _extract_tan_challenge_payload,
    _ReadOnlyFinTSHTTPSConnection,
    _sanitize_fints_exception,
)
from app.security.vault import SecretVault


class _FakeTanResponse(NeedTANResponse):
    def __init__(
        self,
        *,
        challenge: str = "Approve in DKB-App",
        decoupled: bool = True,
        challenge_matrix: tuple[str, bytes] | None = None,
    ) -> None:
        self.challenge = challenge
        self.decoupled = decoupled
        self.challenge_matrix = challenge_matrix

    def get_data(self) -> bytes:
        return b"fake-tan-blob"


class _FakeFinTSClient:
    def __init__(
        self,
        *,
        init_tan: NeedTANResponse | None = None,
        stale_init_tan: NeedTANResponse | None = None,
        accounts: list[SEPAAccount] | None = None,
        balance_result: Any = None,
        balance_amt: Decimal = Decimal("1234.56"),
        txs: list[Any] | NeedTANResponse | None = None,
        tx_exc: Exception | None = None,
        bal_exc: Exception | None = None,
        send_tan_result: Any = None,
        tan_media_required: bool = False,
        tan_media_list: list[Any] | None = None,
        mechanisms: dict[str, Any] | None = None,
        mode: FinTSClientMode = FinTSClientMode.INTERACTIVE,
    ) -> None:
        self.mode = mode
        self._bootstrap_mode = True
        self._enter_init_tan = init_tan
        self.init_tan_response = stale_init_tan
        self._accounts = accounts or [
            SEPAAccount(
                iban="DE89370400440532013000",
                bic="BYLADEM1001",
                accountnumber="0532013000",
                subaccount="",
                blz="12030000",
            )
        ]
        self._balance_result = balance_result
        self._balance_amt = balance_amt
        self._txs = txs if txs is not None else []
        self._tx_exc = tx_exc
        self._bal_exc = bal_exc
        self._send_tan_result = send_tan_result
        self._tan_media_required = tan_media_required
        self._tan_media_list = tan_media_list if tan_media_list is not None else []
        self._mechanisms = (
            mechanisms
            if mechanisms is not None
            else {"940": SimpleNamespace(decoupled_max_poll_number=10)}
        )
        self._fetched_mechs = False
        self._mech: str | None = None
        self.selected_tan_medium: Any = None
        self.set_tan_medium_arg: Any = None
        self.last_send_tan_resp: NeedTANResponse | None = None

    def __enter__(self) -> _FakeFinTSClient:
        # Mirror fints==5.0.1: OFFLINE mode raises on dialog init!
        if self.mode == FinTSClientMode.OFFLINE:
            raise AssertionError("FinTSClientMode.OFFLINE cannot open online dialog")
        self.init_tan_response = self._enter_init_tan
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def resume_dialog(self, dialog_data: bytes) -> _FakeFinTSClient:
        assert dialog_data == b"frozen-dialog"
        return self

    def pause_dialog(self) -> bytes:
        return b"frozen-dialog"

    def deconstruct(self, including_private: bool = False) -> bytes:
        return b"client-state-bytes"

    def fetch_tan_mechanisms(self) -> None:
        self._fetched_mechs = True

    def get_tan_mechanisms(self) -> dict[str, Any]:
        return self._mechanisms if self._fetched_mechs else {}

    def get_current_tan_mechanism(self) -> str | None:
        return self._mech

    def set_tan_mechanism(self, mech: str | None) -> None:
        self._mech = mech

    def is_tan_media_required(self) -> bool:
        if self._mech not in self.get_tan_mechanisms():
            raise KeyError(self._mech)
        return self._tan_media_required

    def get_tan_media(self) -> tuple[str, list[Any]]:
        self.init_tan_response = _FakeTanResponse(challenge="stale from get_tan_media")
        return ("ALL_ACTIVE", self._tan_media_list)

    def set_tan_medium(self, medium: Any) -> None:
        # Mirror real fints==5.0.1: requires object with .tan_medium_name attribute!
        self.set_tan_medium_arg = medium
        self.selected_tan_medium = medium.tan_medium_name

    def get_sepa_accounts(self) -> list[SEPAAccount]:
        return self._accounts

    def send_tan(self, tan_resp: NeedTANResponse, tan: str) -> Any:
        self.last_send_tan_resp = tan_resp
        if self._send_tan_result is not None:
            return self._send_tan_result
        return self._accounts

    def get_balance(self, acct: SEPAAccount) -> Any:
        if self._bal_exc is not None:
            raise self._bal_exc
        if self._balance_result is not None:
            return self._balance_result
        return SimpleNamespace(amount=SimpleNamespace(amount=self._balance_amt, currency="EUR"))

    def get_transactions(
        self,
        acct: SEPAAccount,
        *,
        start_date: date,
        end_date: date,
        include_pending: bool = False,
    ) -> Any:
        assert include_pending is False
        assert self._bootstrap_mode is False
        if self._tx_exc is not None:
            raise self._tx_exc
        return self._txs


def test_fints_readonly_wire_guard_blocks_payments_redirects_and_enforces_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression tests (SEC-1, SEC-2, PROD-9, PROD-14): real FinTS3PinTanClient wire guard."""
    # 1. Real _build_client attaches _ReadOnlyFinTSHTTPSConnection and re-applies tan_medium
    cfg = {
        "blz": "12030000",
        "user_id": "testuser",
        "pin": "12345",
        "server": "https://fints.dkb.de/fints",
        "product_id": "PROD-TEST",
        "tan_mechanism": "940",
        "tan_medium": "iPhone",
    }
    client = FinTSConnector._build_client(cfg, mode=FinTSClientMode.INTERACTIVE)
    try:
        assert isinstance(client.connection, _ReadOnlyFinTSHTTPSConnection)
        assert client.selected_tan_medium == "iPhone"
        assert client.get_current_tan_mechanism() == "940"
    finally:
        client.connection.session.close()

    # 2. Wire segment allowlist permits read-only segments (including HNVSD inner & HKCAZ)
    readonly_seg = SimpleNamespace(
        header=SimpleNamespace(type="HNVSD"),
        data=SimpleNamespace(
            segments=[
                SimpleNamespace(header=SimpleNamespace(type="HNSHK")),
                SimpleNamespace(header=SimpleNamespace(type="HKSPA")),
                SimpleNamespace(header=SimpleNamespace(type="HKSAL")),
                SimpleNamespace(header=SimpleNamespace(type="HKKAZ")),
                SimpleNamespace(header=SimpleNamespace(type="HKCAZ")),
                SimpleNamespace(header=SimpleNamespace(type="HKTAN"), segment_type="HKKAZ"),
                SimpleNamespace(header=SimpleNamespace(type="HNSHA")),
            ]
        ),
    )
    _assert_readonly_hbci_segments([readonly_seg])

    # 3. Wire segment allowlist blocks payment & VoP segments (even nested inside HNVSD or HKTAN)
    for blocked_type in ("HKCCS", "HKCCM", "HKDSE", "HKIPZ", "HKVPP", "HKVPA"):
        nested = SimpleNamespace(
            header=SimpleNamespace(type="HNVSD"),
            data=SimpleNamespace(
                segments=[SimpleNamespace(header=SimpleNamespace(type=blocked_type))]
            ),
        )
        with pytest.raises(WriteMethodBlockedError):
            _assert_readonly_hbci_segments([nested])

    bad_tan = SimpleNamespace(header=SimpleNamespace(type="HKTAN"), segment_type="HKCCS")
    with pytest.raises(WriteMethodBlockedError):
        _assert_readonly_hbci_segments([bad_tan])

    # 4. _ReadOnlyFinTSHTTPSConnection.send enforces allow_redirects=False, timeout, & blocks 307
    conn = _ReadOnlyFinTSHTTPSConnection("https://fints.dkb.de/fints")
    captured: dict[str, Any] = {}

    def _fake_post(url: str, **kwargs: Any) -> Any:
        captured.update(kwargs)
        return SimpleNamespace(status_code=307, content=b"")

    monkeypatch.setattr(conn.session, "post", _fake_post)
    fake_msg = SimpleNamespace(
        segments=[SimpleNamespace(header=SimpleNamespace(type="HNHBK"))],
        render_bytes=lambda: b"hello",
    )
    with pytest.raises(FinTSConnectionError, match="Blocked HTTP redirect"):
        conn.send(fake_msg)  # type: ignore[arg-type]
    assert captured["allow_redirects"] is False
    assert captured["timeout"] == (10.0, 30.0)
    conn.session.close()


def test_fints_config_validation_preset_lock_and_state_reset(tmp_path: Path) -> None:
    """Regression tests (SEC-1, SEC-9, SEC-11, PROD-14): presets-only config & state reset."""
    vault = SecretVault(tmp_path / "vault")
    fints = FinTSConnector(vault)

    with pytest.raises(FinTSError, match="alias"):
        fints.configure_connection(
            preset="dkb", conn_id="bad:alias", user_id="u", pin="p", product_id="PID"
        )
    with pytest.raises(FinTSError, match="Unsupported bank preset"):
        fints.configure_connection(
            preset="custom", conn_id="mybank", user_id="u", pin="p", product_id="PID"
        )
    with pytest.raises(FinTSError, match="product_id"):
        fints.configure_connection(preset="dkb", conn_id="dkb", user_id="u", pin="p", product_id="")

    # Changing user_id clears stale client_data_b64, accounts, and pending TAN
    fints.configure_connection(
        preset="dkb", conn_id="dkb", user_id="user1", pin="p1", product_id="PID"
    )
    conns = vault.get_json(FINTS_CONNECTIONS_NAMESPACE) or {}
    conns["dkb"]["client_data_b64"] = "c3RhbGU="
    conns["dkb"]["accounts"] = [{"stable_id": "DE89370400440532013000"}]
    conns["dkb"]["needs_sca"] = False
    vault.set_json(FINTS_CONNECTIONS_NAMESPACE, conns)

    fints.configure_connection(
        preset="dkb", conn_id="dkb", user_id="user2", pin="p2", product_id="PID"
    )
    updated = (vault.get_json(FINTS_CONNECTIONS_NAMESPACE) or {})["dkb"]
    assert updated["client_data_b64"] is None
    assert updated["accounts"] == []
    assert updated["needs_sca"] is True


def test_fints_challenge_matrix_svg_and_size_caps_and_error_sanitization() -> None:
    """Regression tests (SEC-3, SEC-4): reject SVG/oversized matrix and never leak PIN."""
    svg_resp = _FakeTanResponse(
        challenge="Scan",
        decoupled=False,
        challenge_matrix=("image/svg+xml", b"<svg onload=alert(1)/>"),
    )
    p_svg = _extract_tan_challenge_payload(
        conn_id="dkb", tan_resp=svg_resp, dialog_data=b"d", client_data=b"c"
    )
    assert p_svg["matrix_mime"] is None and p_svg["matrix_b64"] is None

    big_resp = _FakeTanResponse(
        challenge="Scan",
        decoupled=False,
        challenge_matrix=("image/png", b"\x89PNG" + b"0" * 300_000),
    )
    p_big = _extract_tan_challenge_payload(
        conn_id="dkb", tan_resp=big_resp, dialog_data=b"d", client_data=b"c"
    )
    assert p_big["matrix_b64"] is None

    # SEC-3: Password plaintext inside raw exception must never survive sanitization
    secret_pin = Password("MY_ULTRA_SECRET_PIN_999")
    raw_exc = RuntimeError(f"Failed rendering segment with pin={secret_pin!r}")
    sanitized = _sanitize_fints_exception(raw_exc)
    assert "MY_ULTRA_SECRET_PIN_999" not in str(sanitized)
    assert "RuntimeError" in str(sanitized)


def test_fints_real_mt940_parsing_rc_sign_nonref_and_booking_date(tmp_path: Path) -> None:
    """Regression tests (PROD-4, PROD-8, PROD-16): real mt940_to_array parsing."""
    fints = FinTSConnector(SecretVault(tmp_path / "vault"))
    # Two transactions with NONREF (must NOT collide!), one RC (reversal of credit -> negative!),
    # one RD (reversal of debit -> positive!), and distinct entry_date vs value_date.
    raw_mt940 = (
        ":20:STARTUMS\r\n"
        ":25:12030000/0532013000\r\n"
        ":28C:00001/001\r\n"
        ":60F:C261201EUR1000,00\r\n"
        ":61:2612211220RC15,00NTRFNONREF//NONREF\r\n"
        ":86:020?00STORNO?20Reversal of credit?32Some Sender\r\n"
        ":61:2612221221RD25,00NTRFNONREF//NONREF\r\n"
        ":86:020?00RUECK?20Reversal of debit?32Shop GmbH\r\n"
        ":62F:C261222EUR1010,00\r\n"
    )
    parsed = mt940_to_array(raw_mt940)
    assert len(parsed) == 2

    tx_rc = fints._normalize_mt940_tx("DE89370400440532013000", parsed[0])
    tx_rd = fints._normalize_mt940_tx("DE89370400440532013000", parsed[1])
    assert tx_rc is not None and tx_rd is not None

    # PROD-8: RC must be negative outflow; RD must be positive inflow
    assert tx_rc.amount == Decimal("-15.00")
    assert tx_rd.amount == Decimal("25.00")

    # PROD-4: NONREF ignored -> distinct hash dedup keys
    assert "NONREF" not in tx_rc.dedup_key
    assert "NONREF" not in tx_rd.dedup_key
    assert tx_rc.dedup_key != tx_rd.dedup_key

    # PROD-16: entry_date (12-20) -> booked_at, date (12-21) -> value_date
    assert tx_rc.booked_at.date() == date(2026, 12, 20)
    assert tx_rc.value_date == date(2026, 12, 21)


@pytest.mark.asyncio
async def test_fints_real_need_tan_decoupled_roundtrip_and_tan_media_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression tests (PROD-2, PROD-3): decoupled restored & TANMedia4 object passed."""
    vault = SecretVault(tmp_path / "vault")
    fints = FinTSConnector(vault)
    fints.configure_connection(
        preset="dkb",
        conn_id="dkb",
        user_id="myuser",
        pin="secret-pin",
        product_id="TEST-PROD-ID",
        tan_mechanism="940",  # preset tan_mechanism must STILL fetch mechanisms!
    )

    # Real fints==5.0.1 NeedTANResponse with decoupled=True (its from_data drops decoupled=True!)
    tan_req = HKTAN6(tan_process="4")
    real_decoupled_tan = NeedTANResponse(
        command_seg=tan_req,
        tan_request=HITAN6(
            tan_process="4",
            task_reference="ref-1",
            challenge="Approve in DKB-App",
            tan_medium_name="iPhone",
        ),
        decoupled=True,
    )
    assert NeedTANResponse.from_data(real_decoupled_tan.get_data()).decoupled is False

    media_obj = TANMedia4(
        tan_medium_class="A",
        status="1",
        tan_medium_name="iPhone-DKB",
    )
    connect_client = _FakeFinTSClient(
        init_tan=real_decoupled_tan,
        tan_media_required=True,
        tan_media_list=[media_obj],
    )
    monkeypatch.setattr(
        FinTSConnector, "_build_client", staticmethod(lambda *a, **kw: connect_client)
    )
    res1 = await fints.connect_and_discover("dkb")
    assert res1["status"] == "tan_required"
    assert res1["decoupled"] is True
    # PROD-3: set_tan_medium must have received the TANMedia4 object, NOT a str
    assert connect_client.set_tan_medium_arg is media_obj
    assert connect_client._fetched_mechs is True

    # Submit TAN -> verify real NeedTANResponse.from_data() gets decoupled=True restored!
    submit_client = _FakeFinTSClient(init_tan=None)
    monkeypatch.setattr(
        FinTSConnector, "_build_client", staticmethod(lambda *a, **kw: submit_client)
    )
    res2 = await fints.submit_tan("dkb", "")
    assert res2["status"] == "connected"
    assert submit_client.last_send_tan_resp is not None
    assert submit_client.last_send_tan_resp.decoupled is True


@pytest.mark.asyncio
async def test_fints_multistep_tan_balance_non_clobber_and_pin_lockout_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression tests (PROD-1, PROD-5, PROD-7, SIMP-3): non-clobber & PIN lockout guard."""
    vault = SecretVault(tmp_path / "vault")
    fints = FinTSConnector(vault)
    fints.configure_connection(
        preset="dkb", conn_id="dkb", user_id="u1", pin="p1", product_id="PID"
    )
    fints.configure_connection(
        preset="comdirect", conn_id="comdirect", user_id="u2", pin="p2", product_id="PID"
    )

    tan1 = _FakeTanResponse(challenge="Step 1", decoupled=True)
    tan2 = _FakeTanResponse(challenge="Still waiting", decoupled=True)
    monkeypatch.setattr(
        FinTSConnector,
        "_build_client",
        staticmethod(lambda *a, **kw: _FakeFinTSClient(init_tan=tan1)),
    )
    assert (await fints.connect_and_discover("dkb"))["status"] == "tan_required"

    # Multi-step NeedTANResponse retry must keep needs_sca=True and pending TAN alive
    monkeypatch.setattr(NeedTANResponse, "from_data", staticmethod(lambda blob: tan1))
    monkeypatch.setattr(
        FinTSConnector,
        "_build_client",
        staticmethod(lambda *a, **kw: _FakeFinTSClient(send_tan_result=tan2)),
    )
    retry = await fints.submit_tan("dkb", "")
    assert retry["status"] == "tan_required"
    assert fints.get_pending_tan("dkb") is not None
    assert (vault.get_json(FINTS_CONNECTIONS_NAMESPACE) or {})["dkb"]["needs_sca"] is True

    # Connect both cleanly
    dkb_acct = SEPAAccount(
        iban="DE89370400440532013000",
        bic="BYLADEM1001",
        accountnumber="0532013000",
        subaccount="",
        blz="12030000",
    )
    com_acct = SEPAAccount(
        iban="DE12200411330123456789",
        bic="COBADEHD055",
        accountnumber="0123456789",
        subaccount="",
        blz="20041133",
    )
    monkeypatch.setattr(
        FinTSConnector,
        "_build_client",
        staticmethod(
            lambda cfg, *, mode, from_data=None: _FakeFinTSClient(
                accounts=[dkb_acct] if cfg["blz"] == "12030000" else [com_acct], mode=mode
            )
        ),
    )
    assert (await fints.submit_tan("dkb", ""))["status"] == "connected"
    assert (await fints.connect_and_discover("comdirect"))["status"] == "connected"

    # PROD-7 / SIMP-3: comdirect hits NeedTANResponse on balance, dkb succeeds ->
    # comdirect MUST stay needs_sca=True (never clobbered by dkb's vault save or fallthrough!)
    monkeypatch.setattr(
        FinTSConnector,
        "_build_client",
        staticmethod(
            lambda cfg, *, mode, from_data=None: _FakeFinTSClient(
                mode=mode,
                balance_result=tan1 if cfg["blz"] == "20041133" else None,
                balance_amt=Decimal("500.00"),
            )
        ),
    )
    bals = await fints.fetch_balances()
    assert len(bals) == 1 and bals[0].account_external_id == "DE89370400440532013000"
    stored = vault.get_json(FINTS_CONNECTIONS_NAMESPACE) or {}
    assert stored["comdirect"]["needs_sca"] is True
    assert stored["dkb"]["needs_sca"] is False

    # PROD-5: Wrong PIN halts immediately (2nd call fails fast without opening client!)
    build_calls = 0

    def _pin_fail_builder(
        cfg: dict[str, Any], *, mode: FinTSClientMode, from_data: bytes | None = None
    ) -> _FakeFinTSClient:
        nonlocal build_calls
        build_calls += 1
        return _FakeFinTSClient(mode=mode, tx_exc=FinTSClientPINError("9942"))

    monkeypatch.setattr(FinTSConnector, "_build_client", staticmethod(_pin_fail_builder))
    with pytest.raises(FinTSAuthRequiredError, match="PIN"):
        await fints.fetch_transactions(
            account_external_id="DE89370400440532013000",
            date_from=date(2026, 12, 1),
            date_to=date(2026, 12, 24),
        )
    assert build_calls == 1

    # Second attempt must fail fast from needs_sca=True WITHOUT calling _build_client again!
    with pytest.raises(FinTSAuthRequiredError):
        await fints.fetch_transactions(
            account_external_id="DE89370400440532013000",
            date_from=date(2026, 12, 1),
            date_to=date(2026, 12, 24),
        )
    assert build_calls == 1

    # Verify FinTSSCARequiredError (9075) marks needs_sca=True & raises FinTSAuthRequiredError
    fints._update_connection_state("dkb", needs_sca=False)
    monkeypatch.setattr(
        FinTSConnector,
        "_build_client",
        staticmethod(
            lambda cfg, *, mode, from_data=None: _FakeFinTSClient(
                mode=mode, tx_exc=FinTSSCARequiredError("9075")
            )
        ),
    )
    with pytest.raises(FinTSAuthRequiredError, match="SCA"):
        await fints.fetch_transactions(
            account_external_id="DE89370400440532013000",
            date_from=date(2026, 12, 1),
            date_to=date(2026, 12, 24),
        )
    assert (vault.get_json(FINTS_CONNECTIONS_NAMESPACE) or {})["dkb"]["needs_sca"] is True

    # Disconnect removes connection from vault cleanly
    assert await fints.remove_connection("dkb") is True
    assert await fints.remove_connection("dkb") is False
    assert all(c["conn_id"] != "dkb" for c in fints.list_connections_summary())


def test_fints_readonly_allowlist_includes_credit_card_and_statement_segments() -> None:
    readonly_card_and_stmt = SimpleNamespace(
        header=SimpleNamespace(type="HNVSD"),
        data=SimpleNamespace(
            segments=[
                SimpleNamespace(header=SimpleNamespace(type="DKKKU")),
                SimpleNamespace(header=SimpleNamespace(type="DKKKS")),
                SimpleNamespace(header=SimpleNamespace(type="HKKAU")),
                SimpleNamespace(header=SimpleNamespace(type="HKEKA")),
                SimpleNamespace(header=SimpleNamespace(type="HKEKP")),
            ]
        ),
    )
    _assert_readonly_hbci_segments([readonly_card_and_stmt])


def test_fints_dikku_parser_extracts_balance_fx_txs_and_masks_pan() -> None:
    from app.connectors.fints.connector import parse_dikku_responses

    fake_seg = SimpleNamespace(
        _additional_data=[
            "4748123456789999",
            ["123,45", "EUR", "D", "20261220"],
            [
                "4748123456789999",
                "20261218",
                "20261219",
                "42,00",
                "GBP",
                "D",
                "50,12",
                "EUR",
                "D",
                "0,8380",
                "LONDON COFFEE SHOP",
                "LONDON GB",
            ],
            [
                "4748123456789999",
                "20261220",
                "20261220",
                "100,00",
                "EUR",
                "C",
                "100,00",
                "EUR",
                "C",
                "",
                "EINZAHLUNG KREDITKARTE",
            ],
        ]
    )
    bal, ccy, txs = parse_dikku_responses([fake_seg], account_external_id="12030000:card:9999")
    assert bal == Decimal("-123.45")
    assert ccy == "EUR"
    assert len(txs) == 2

    assert txs[0].amount == Decimal("-50.1200")
    assert txs[0].booked_at.date() == date(2026, 12, 19)
    assert txs[0].value_date == date(2026, 12, 18)
    assert "LONDON COFFEE SHOP" in txs[0].description
    assert txs[0].raw_payload["original_currency"] == "GBP"
    assert txs[0].raw_payload["card_masked"] == "****9999"
    assert "474812345678" not in str(txs[0].raw_payload)

    assert txs[1].amount == Decimal("100.0000")


@pytest.mark.asyncio
async def test_fints_discovers_hiupd_visa_card_filters_credit_cards_only_and_archives_pdfs(
    tmp_path: Path,
) -> None:
    from fints.models import SEPAAccount

    from app.connectors.fints.connector import _discover_all_accounts
    from app.domain.models import AccountType
    from app.security.doc_vault import DocumentVault

    fake_upd_seg_card = SimpleNamespace(
        iban=None,
        account_information=SimpleNamespace(account_number="4748123456789999"),
        allowed_transactions=[
            SimpleNamespace(transaction="DKKKU"),
            SimpleNamespace(transaction="DKKKS"),
        ],
    )
    fake_upd_seg_giro = SimpleNamespace(
        iban="DE89370400440532013000",
        account_information=SimpleNamespace(account_number="0532013000"),
        allowed_transactions=[
            SimpleNamespace(transaction="HKKAZ"),
            SimpleNamespace(transaction="HKKAU"),
            SimpleNamespace(transaction="HKEKA"),
        ],
    )
    fake_client = SimpleNamespace(
        get_information=lambda: {
            "accounts": [
                {
                    "iban": "DE89370400440532013000",
                    "account_number": "0532013000",
                    "subaccount_number": "",
                    "bank_identifier": SimpleNamespace(bank_code="12030000"),
                    "type": 1,
                    "currency": "EUR",
                    "product_name": "Girokonto",
                    "supported_operations": {},
                },
                {
                    "iban": None,
                    "account_number": "4748123456789999",
                    "subaccount_number": "",
                    "bank_identifier": SimpleNamespace(bank_code="12030000"),
                    "type": 50,
                    "currency": "EUR",
                    "product_name": "DKB-VISA-Card",
                    "supported_operations": {},
                },
            ]
        },
        upd=SimpleNamespace(find_segments=lambda _name: [fake_upd_seg_giro, fake_upd_seg_card]),
    )
    sepa = [
        SEPAAccount(
            iban="DE89370400440532013000",
            bic="BYLADEM1001",
            accountnumber="0532013000",
            subaccount="",
            blz="12030000",
        )
    ]
    discovered = _discover_all_accounts(fake_client, sepa, blz="12030000")  # type: ignore[arg-type]
    assert len(discovered) == 2
    card = next(a for a in discovered if a["account_type"] == AccountType.CREDIT_CARD.value)
    assert card["stable_id"] == "12030000:card:9999"
    assert card["supports_dkkku"] is True

    # Verify credit_cards_only=True skips Girokonto in fetch_accounts()
    vault = SecretVault(tmp_path / "vault")
    doc_vault = DocumentVault(tmp_path / "doc_vault", vault)
    fints = FinTSConnector(vault, doc_vault=doc_vault)
    fints.configure_connection(
        preset="dkb",
        conn_id="dkb",
        user_id="user",
        pin="pin",
        product_id="PID",
        credit_cards_only=True,
        archive_statements=True,
    )
    fints._update_connection_state("dkb", accounts=discovered, needs_sca=False)
    accts = await fints.fetch_accounts()
    assert len(accts) == 1
    assert accts[0].account_type == AccountType.CREDIT_CARD
    assert accts[0].external_id == "12030000:card:9999"
    assert "474812345678" not in accts[0].alias

    # Verify electronic PDF statement archival + deduplication
    stmt_calls = 0

    def _get_stmt(sepa_acct: Any, *, number: int, year: int, format: Any = None) -> Any:
        nonlocal stmt_calls
        stmt_calls += 1
        return SimpleNamespace(data=b"%PDF-1.4 synthetic dkb statement")

    stmt_client = SimpleNamespace(
        get_statements=lambda _s: [
            SimpleNamespace(year=2026, statement_number=11, date_created=date(2026, 11, 30))
        ],
        get_statement=_get_stmt,
    )
    cfg = (vault.get_json(FINTS_CONNECTIONS_NAMESPACE) or {})["dkb"]
    giro_meta = next(a for a in discovered if a["account_type"] == AccountType.CHECKING.value)
    archived_1 = fints._archive_electronic_statements_sync(
        stmt_client,  # type: ignore[arg-type]
        cfg=cfg,
        acct_meta=giro_meta,
        sepa=sepa[0],
    )
    archived_2 = fints._archive_electronic_statements_sync(
        stmt_client,  # type: ignore[arg-type]
        cfg=cfg,
        acct_meta=giro_meta,
        sepa=sepa[0],
    )
    assert archived_1 == 1
    assert archived_2 == 0
    assert stmt_calls == 1
    assert len(doc_vault.list_docs("dkb")) == 1

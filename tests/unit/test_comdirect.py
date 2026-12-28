"""Unit tests for the strictly read-only comdirect REST API connector & PDF parser."""

from __future__ import annotations

import base64
import json
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fpdf import FPDF

from app.connectors.base import WriteMethodBlockedError
from app.connectors.comdirect import (
    ComdirectConnector,
    build_comdirect_plugin,
    combine_comdirect_pdf_events,
    parse_comdirect_pdf,
    parse_comdirect_pdf_text,
)
from app.connectors.comdirect.connector import (
    COMDIRECT_API_BASE_URL,
    ComdirectError,
    _build_auth_client,
    _build_readonly_data_client,
)
from app.domain.models import AuthState, BrokerageEventType, BrokerageTaxType
from app.security.doc_vault import DocumentVault
from app.security.vault import SecretVault

_TINY_PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32).decode("ascii")

_SAMPLE_BUY_WITH_TAX = """
GESCHÄFTSABRECHNUNG VOM 08.06.2024
Wertpapierkauf
Geschäftsnummer   : 23 551988
Ordernummer       : 000999888777-001  Rechnungsnummer   : 424029016868D1B5
Geschäftstag      : 07.06.2024        Ausführung          XETRA

Wertpapier-Bezeichnung                                     WPKNR/ISIN
Vanguard FTSE All-World U.ETF                                  A2PKXG
Registered Shares USD Acc.oN                             IE00BK5BQT80

Nennwert                  Zum Kurs von
St.  10                   EUR  120,50
Kurswert                    : EUR            1.205,00
Eigene Entgelte
Provision                   : EUR                9,90-
IBAN                                  Valuta     Zu Ihren Lasten vor Steuern
DE00 0000 0000 0000 0000 00   EUR     11.06.2024     EUR         1.214,90
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
R  e f e r e n z - N u mmer: 1 C I C 1 5 I R S RR000PS
Steuerliche Behandlung: Wertpapierkauf Nr. 91032160 vom 07.06.2024
Stk.  10 VANG.FTSE ALL-WORLD ACC , WKN / ISIN: A2PKXG / IE00BK5BQT80
Zu Ih r e n L a s te n v o r S te u e r n:           E U R  -1.214,9 0
K ap i ta le r tr a gs t e ue r                      E U R     0 , 0 0
S ol id a ri tä t sz u s c hl a g                    E U R     0 , 0 0
K irc h e n s te u e r                               _E _U R_ _0_ _, 0_ 0_
Zu Ih r e n L a s te n n a ch S te u e r n :         E U R  -1.214,9 0
Die Belastung erfolgt mit Valuta 11.06.2024 auf Konto EUR
KEINE STEUERBESCHEINIGUNG ...
Bisher einbehaltene bzw. angerechnete Steuer in EUR (4)
Kapitalertragsteuer 999,00
"""

_SAMPLE_SELL_WITH_TAX = """
GESCHÄFTSABRECHNUNG VOM 06.02.2025
Wertpapierverkauf
Geschäftsnummer   : 68 434132
Ordernummer       : 000117637940-001  Rechnungsnummer   : 508104401078D295
Geschäftstag      : 06.02.2025        Abwicklung        : Live Trading
Wertpapier-Bezeichnung                                     WPKNR/ISIN
Example AG                                                     EXM001
Namens-Aktien o.N.                                       DE000EXM0017
Nennwert                  Zum Kurs von
St.  8                    EUR  78,26
Kurswert                    : EUR              626,08
Eigene Entgelte
Provision                   : EUR                9,90-
IBAN                                  Valuta     Zu Ihren Gunsten vor Steuern
DE00 0000 0000 0000 0000 00   EUR     10.02.2025     EUR           616,18
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
R e f e r e n z - N u mmer: 0G I F M W N I POL0000U
Steuerliche Behandlung: Wertpapierverkauf Nr. 91023920 vom 06.02.2025
Stk.  8 EXAMPLE AG NA O.N. , WKN / ISIN: EXM001 / DE000EXM0017
Zu Ih r e n G u n s t e n v o r S te u e r n :       E U R     616,1 8
S te u e rb e m e ss u n g s g r u n d la g e ( 1 )  E U R     100 , 0 0
K ap i ta le r tr a gs t e ue r                      E U R     -25 , 0 0
S ol id a ri tä t sz u s c hl a g                    E U R      -1 , 3 8
K irc h e n s te u e r                               _E _U R_  _0 _, _0 0_
Z u Ih r e n G u n s t e n n a c h S t e u er n :    E U R     589,8 0
Die Gutschrift erfolgt mit Valuta 10.02.2025 auf Konto EUR
KEINE STEUERBESCHEINIGUNG ...
"""

_SAMPLE_USD_DIVIDEND = """
28.03.2025
G u t s c h ri f t fä ll ig e r W e r t p a p i e r -E r tr ä g e
Dividendengutschrift
Depotbestand                  Wertpapier-Bezeichnung             WKN/ISIN
per 13.03.2025                E x a m p l e  C o r p .           870967
STK           36,000          R e g i s t e r e d  S h a r e s   US74144T1088
Emissionsland: VEREINIGTE STAATEN
USD 1,27  Dividende pro Stück für Geschäftsjahr  01.01.25 bis 31.12.25
zahlbar ab 28.03.2025         Quartalsdividende
Abrechnung Dividendengutschrift
Bruttobetrag:                 USD              45,72
15,000 % Quellensteuer        USD               6,86 -
Ausmachender Betrag           USD              38,86
zum Devisenkurs: EUR/USD      1,080200         EUR              35,97
Verrechnung über Konto (IBAN)     Valuta       Zu Ihren Gunsten vor Steuern
DE00 0000 0000 0000 0000 00  EUR  01.04.2025   EUR              35,97
Information zur steuerlichen Behandlung dieses Geschäftsvorganges finden Sie auf der
separaten Steuermitteilung (Referenz-Nr. 1PIM3WVHN4Z002UF).
"""

_SAMPLE_SEPARATE_TAX_NOTICE = """
D a t u m : 2 8 . 0 3 .2025
R e f e r e n z - N u mmer: 1 P I M 3 W V H N 4 Z 0 0 2 U F
Steuerliche Behandlung: Ausländische Dividende vom 28.03.2025
Stk.  36,000 EXAMPLE CORP. , WKN / ISIN: 870967 / US74144T1088
Z u Ih r e n G u n s t e n v o r S te u e r n :      E U R      35,9 7
S te u e rb e m e ss u n g s g r u n d la g e ( 1 )  E U R      42 , 3 3
K ap i ta le r tr a gs t e ue r                      E U R      -4 , 2 3
S ol id a ri tä t sz u s c hl a g                    E U R      -0 , 2 3
K irc h e n s te u e r                               _E _U _R _0 ,_ 0 0_
Zu Ih r e n G u n s t e n n a c h S t e u er n :     E U R      31,5 1
Die Gutschrift erfolgt mit Valuta 01.04.2025 auf Konto EUR
KEINE STEUERBESCHEINIGUNG ...
"""

_SAMPLE_VORABPAUSCHALE = """
D a t u m : 1 4 . 0 1 .2025
R e f e r e n z - N u mmer: 0 8 I F L C B P Y 1000J7B
Steuerliche Behandlung: Vorabpauschale Ausland vom 02.01.2025
Stk.  11,486 EXAMPLE WORLD ETF ACC , WKN / ISIN: A12ATD / IE00BP3QZJ36
Zu Ih r e n G u n s t e n v o r S te u e r n :       E U R       0,0 0
S te u e rb e m e ss u n g s g r u n d la g e ( 1 )  E U R      10 , 0 0
K ap i ta le r tr a gs t e ue r                      E U R      -2 , 5 0
S ol id a ri tä t sz u s c hl a g                    E U R      -0 , 1 4
K irc h e n s te u e r                               _E _U _R _0 ,_ 0 0_
Zu Ih r e n L a s te n n a ch S te u e r n :         E U R      -2,6 4
Die Belastung erfolgt mit Valuta 14.01.2025 auf Konto EUR
KEINE STEUERBESCHEINIGUNG ...
"""

_SAMPLE_FINANZREPORT = """
comdirect bank AG, 25449 Quickborn
Finanzreport Nr. 9 per 01.10.2024
In Ihrem aktuellen Finanzreport finden Sie alle Informationen rund um Ihre Konten und Ihr Depot.
Girokonto DE00 0000 0000 0000 0000 00 +4.830,37
"""


def _make_pdf_bytes(text: str) -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=10)
    pdf.add_page()
    pdf.set_font("Courier", size=8)
    for line in text.strip().splitlines():
        safe = line.encode("latin-1", errors="replace").decode("latin-1")
        pdf.cell(0, 4.5, safe, new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


def test_parse_buy_with_embedded_tax_section() -> None:
    ev = parse_comdirect_pdf_text(_SAMPLE_BUY_WITH_TAX)
    assert ev.provider == "comdirect"
    assert ev.event_type == BrokerageEventType.BUY
    assert ev.isin == "IE00BK5BQT80"
    assert ev.wkn == "A2PKXG"
    assert ev.name == "Vanguard FTSE All-World U.ETF"
    assert ev.trade_date == date(2024, 6, 7)
    assert ev.settlement_date == date(2024, 6, 11)
    assert ev.quantity == Decimal("10")
    assert ev.gross_amount == Decimal("1205.0000")
    assert ev.fees == Decimal("9.9000")
    assert ev.net_amount == Decimal("-1214.9000")
    # Must NOT pick up YTD Kapitalertragsteuer 999,00 after KEINE STEUERBESCHEINIGUNG
    assert ev.tax_lines == []


def test_parse_sell_with_embedded_german_taxes() -> None:
    ev = parse_comdirect_pdf_text(_SAMPLE_SELL_WITH_TAX)
    assert ev.event_type == BrokerageEventType.SELL
    assert ev.isin == "DE000EXM0017"
    assert ev.wkn == "EXM001"
    assert ev.quantity == Decimal("8")
    assert ev.gross_amount == Decimal("626.0800")
    assert ev.fees == Decimal("9.9000")
    assert ev.net_amount == Decimal("589.8000")
    tax_map = {t.tax_type: t.amount for t in ev.tax_lines}
    assert tax_map == {
        BrokerageTaxType.CAPITAL_GAINS_TAX: Decimal("25.0000"),
        BrokerageTaxType.SOLIDARITY_SURCHARGE: Decimal("1.3800"),
    }


def test_parse_usd_dividend_and_merge_separate_steuermitteilung() -> None:
    div_ev = parse_comdirect_pdf_text(_SAMPLE_USD_DIVIDEND)
    assert div_ev.event_type == BrokerageEventType.DIVIDEND
    assert div_ev.isin == "US74144T1088"
    assert div_ev.wkn == "870967"
    assert div_ev.name == "Example Corp."
    assert div_ev.trade_currency == "USD"
    assert div_ev.settlement_currency == "EUR"
    assert div_ev.fx_rate == Decimal("1.080200")
    assert div_ev.gross_amount == Decimal("42.3300")
    assert div_ev.net_amount == Decimal("35.9700")
    assert len(div_ev.tax_lines) == 1
    assert div_ev.tax_lines[0].tax_type == BrokerageTaxType.WITHHOLDING_TAX
    assert div_ev.tax_lines[0].jurisdiction == "US"
    assert div_ev.tax_lines[0].amount == Decimal("6.3500")

    tax_notice = parse_comdirect_pdf_text(_SAMPLE_SEPARATE_TAX_NOTICE)
    merged = combine_comdirect_pdf_events([div_ev, tax_notice])
    assert len(merged) == 1
    ev = merged[0]
    assert ev.event_type == BrokerageEventType.DIVIDEND
    assert ev.net_amount == Decimal("31.5100")
    tax_types = {(t.tax_type, t.jurisdiction, t.amount) for t in ev.tax_lines}
    assert tax_types == {
        (BrokerageTaxType.WITHHOLDING_TAX, "US", Decimal("6.3500")),
        (BrokerageTaxType.CAPITAL_GAINS_TAX, "DE", Decimal("4.2300")),
        (BrokerageTaxType.SOLIDARITY_SURCHARGE, "DE", Decimal("0.2300")),
    }


def test_parse_vorabpauschale_and_reject_finanzreport() -> None:
    ev = parse_comdirect_pdf_text(_SAMPLE_VORABPAUSCHALE)
    assert ev.event_type == BrokerageEventType.VORABPAUSCHALE
    assert ev.isin == "IE00BP3QZJ36"
    assert ev.trade_date == date(2025, 1, 2)
    assert ev.settlement_date == date(2025, 1, 14)
    assert ev.gross_amount == Decimal("10.0000")
    assert ev.net_amount == Decimal("-2.6400")
    assert len(ev.tax_lines) == 2

    with pytest.raises(ValueError, match="Non-transaction comdirect document"):
        parse_comdirect_pdf_text(_SAMPLE_FINANZREPORT)


def test_parse_comdirect_pdf_bytes_roundtrip() -> None:
    pdf_bytes = _make_pdf_bytes(_SAMPLE_SELL_WITH_TAX)
    ev = parse_comdirect_pdf(pdf_bytes)
    assert ev.event_type == BrokerageEventType.SELL
    assert ev.isin == "DE000EXM0017"
    assert ev.net_amount == Decimal("589.8000")


def test_comdirect_reauth_plugin_route_contract(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    conn = ComdirectConnector(vault.scoped(*ComdirectConnector.VAULT_NAMESPACES))
    plugin = build_comdirect_plugin(conn)
    assert plugin.provider_name == "comdirect"
    assert plugin.card_template == "comdirect/reauth_card.html"
    for route in plugin.router.routes:
        assert str(getattr(route, "path", "")).startswith("/reauth/comdirect/")


@pytest.mark.asyncio
async def test_readonly_http_client_blocks_brokerage_and_banking_writes() -> None:
    async with _build_readonly_data_client() as client:
        with pytest.raises(WriteMethodBlockedError):
            await client.post("/api/brokerage/v3/orders", json={"order": "blocked"})
        with pytest.raises(WriteMethodBlockedError):
            await client.patch("/api/session/clients/user/v1/sessions/SESS12345678", json={})

    async with _build_auth_client(session_id="SESS12345678") as auth_client:
        with pytest.raises(WriteMethodBlockedError):
            await auth_client.post("/api/brokerage/v3/orders", json={})
        with pytest.raises(WriteMethodBlockedError):
            await auth_client.patch("/api/session/clients/user/v1/sessions/OTHER9999999", json={})


@pytest.mark.asyncio
@respx.mock
async def test_comdirect_push_tan_retry_keeps_pending_alive(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    conn = ComdirectConnector(vault.scoped(*ComdirectConnector.VAULT_NAMESPACES))
    conn.save_credentials(client_id="User_Push", client_secret="SecPush", username="87654321")

    respx.post(f"{COMDIRECT_API_BASE_URL}/oauth/token").mock(
        side_effect=[
            httpx.Response(200, json={"access_token": "tok_p1", "refresh_token": "r1"}),
            httpx.Response(200, json={"access_token": "tok_sec", "refresh_token": "r2"}),
        ]
    )
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions").mock(
        return_value=httpx.Response(200, json=[{"identifier": "PUSH_SESS_12345678"}])
    )
    respx.post(
        f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions/PUSH_SESS_12345678/validate"
    ).mock(
        return_value=httpx.Response(
            201,
            headers={
                "x-once-authentication-info": json.dumps({"id": "PUSH-CHAL-1", "typ": "P_TAN_PUSH"})
            },
            json={"identifier": "PUSH_SESS_12345678"},
        )
    )
    respx.patch(
        f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions/PUSH_SESS_12345678"
    ).mock(
        side_effect=[
            httpx.Response(422, json={"code": "TAN_NOT_CONFIRMED"}),
            httpx.Response(
                200, json={"identifier": "PUSH_SESS_12345678", "sessionTanActive": True}
            ),
        ]
    )

    res = await conn.start_login(pin="654321")
    assert res["tan_type"] == "P_TAN_PUSH"
    assert res["has_photo_tan_image"] is False

    # Premature confirm before tapping Approve on phone must keep pending challenge alive
    with pytest.raises(ComdirectError, match="not approved yet"):
        await conn.complete_2fa()
    assert conn.get_ui_status()["pending_2fa"] is not None

    # After phone approval, second confirm succeeds
    done = await conn.complete_2fa()
    assert done["connected"] is True
    assert conn.get_ui_status()["pending_2fa"] is None


@pytest.mark.asyncio
@respx.mock
async def test_comdirect_push_tan_auto_polls_without_second_click(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    conn = ComdirectConnector(vault.scoped(*ComdirectConnector.VAULT_NAMESPACES))
    conn.save_credentials(client_id="User_Push2", client_secret="SecPush2", username="87654321")

    respx.post(f"{COMDIRECT_API_BASE_URL}/oauth/token").mock(
        side_effect=[
            httpx.Response(200, json={"access_token": "tok_p1", "refresh_token": "r1"}),
            httpx.Response(200, json={"access_token": "tok_sec", "refresh_token": "r2"}),
        ]
    )
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions").mock(
        return_value=httpx.Response(200, json=[{"identifier": "PUSH_AUTO_12345678"}])
    )
    respx.post(
        f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions/PUSH_AUTO_12345678/validate"
    ).mock(
        return_value=httpx.Response(
            201,
            headers={
                "x-once-authentication-info": json.dumps({"id": "PUSH-AUTO-1", "typ": "P_TAN_PUSH"})
            },
            json={"identifier": "PUSH_AUTO_12345678"},
        )
    )
    patch_route = respx.patch(
        f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions/PUSH_AUTO_12345678"
    ).mock(
        side_effect=[
            httpx.Response(422, json={"code": "TAN_NOT_CONFIRMED"}),
            httpx.Response(422, json={"code": "TAN_NOT_CONFIRMED"}),
            httpx.Response(
                200, json={"identifier": "PUSH_AUTO_12345678", "sessionTanActive": True}
            ),
        ]
    )

    await conn.start_login(pin="654321")
    conn.mark_auto_polling(True)
    assert conn.get_ui_status()["pending_2fa"]["auto_polling"] is True

    done = await conn.complete_2fa(poll_timeout_seconds=5.0, poll_interval_seconds=0.05)
    assert done["connected"] is True
    assert patch_route.call_count == 3


def test_parse_multifill_sell_with_summe_row() -> None:
    sample = """
GESCHÄFTSABRECHNUNG VOM 29.04.2022
Wertpapierverkauf
Geschäftstag      : 29.04.2022        Abwicklung        : XETRA
Wertpapier-Bezeichnung                                     WPKNR/ISIN
Example Bond ETF                                               EXM999
Inhaber-Anteile                                          IE00EXM99910
Handelszeit   Nennwert                Zum Kurs von               Kurswert
12:08         St.  100                EUR  100,0000   EUR       10.000,00
12:08         St.   50                EUR  102,0000   EUR        5.100,00
Summe         St.  150                EUR  100,66667  EUR       15.100,00
Eigene Entgelte
Börsenplatzabhäng. Entgelt  : EUR          2,50-
Summe Entgelte              : EUR         25,00-
IBAN                                  Valuta     Zu Ihren Gunsten vor Steuern
DE00 0000 0000 0000 0000 00   EUR     03.05.2022     EUR        15.075,00
"""
    ev = parse_comdirect_pdf_text(sample)
    assert ev.event_type == BrokerageEventType.SELL
    assert ev.quantity == Decimal("150")
    assert ev.gross_amount == Decimal("15100.0000")
    assert ev.fees == Decimal("25.0000")
    assert ev.net_amount == Decimal("15075.0000")


@pytest.mark.asyncio
@respx.mock
async def test_comdirect_full_oauth_phototan_depot_and_postbox_flow(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    doc_vault = DocumentVault(tmp_path / "doc_vault", vault)
    conn = ComdirectConnector(
        vault.scoped(*ComdirectConnector.VAULT_NAMESPACES), doc_vault=doc_vault
    )

    # Initially not configured
    st0 = await conn.auth_status()
    assert st0[0].state == AuthState.NOT_CONFIGURED

    conn.save_credentials(
        client_id="User_TestClient", client_secret="Secret123", username="12345678"
    )
    assert conn.get_ui_status()["configured"] is True

    # Step 1-3: Primary OAuth + session lookup + P_TAN graphic challenge
    respx.post(f"{COMDIRECT_API_BASE_URL}/oauth/token").mock(
        side_effect=[
            httpx.Response(200, json={"access_token": "tok_primary", "refresh_token": "ref1"}),
            httpx.Response(200, json={"access_token": "tok_secondary", "refresh_token": "ref2"}),
        ]
    )
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions").mock(
        return_value=httpx.Response(200, json=[{"identifier": "SESS1234567890ABCDEF"}])
    )
    respx.post(
        f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions/SESS1234567890ABCDEF/validate"
    ).mock(
        return_value=httpx.Response(
            201,
            headers={
                "x-once-authentication-info": json.dumps(
                    {"id": "CHAL-999", "typ": "P_TAN", "challenge": _TINY_PNG}
                )
            },
            json={"identifier": "SESS1234567890ABCDEF"},
        )
    )
    respx.patch(
        f"{COMDIRECT_API_BASE_URL}/api/session/clients/user/v1/sessions/SESS1234567890ABCDEF"
    ).mock(
        return_value=httpx.Response(
            200,
            json={"identifier": "SESS1234567890ABCDEF", "sessionTanActive": True},
        )
    )

    login_res = await conn.start_login(pin="654321", full_backfill=True)
    assert login_res["tan_type"] == "P_TAN"
    assert login_res["has_photo_tan_image"] is True
    ui_pending = conn.get_ui_status()["pending_2fa"]
    assert ui_pending is not None and ui_pending["photo_tan_b64"] == _TINY_PNG

    # Missing TAN rejected without losing challenge
    with pytest.raises(ComdirectError):
        await conn.complete_2fa(tan="")

    comp = await conn.complete_2fa(tan="123456")
    assert comp["connected"] is True
    assert comp["lookback_days"] == 3650
    assert (await conn.auth_status())[0].state == AuthState.OK

    # Mock depots, positions, PostBox list + 2 PDFs (1 Sell + 1 non-tx Finanzreport)
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/brokerage/clients/user/v3/depots").mock(
        return_value=httpx.Response(
            200,
            json={
                "values": [
                    {
                        "depotId": "DEPOT001",
                        "depotDisplayId": "1234567 01",
                        "holderName": "Test User",
                    }
                ]
            },
        )
    )
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/brokerage/v3/depots/DEPOT001/positions").mock(
        return_value=httpx.Response(
            200,
            json={
                "values": [
                    {
                        "wkn": "A2PKXG",
                        "quantity": {"value": "10.000", "unit": "XXX"},
                        "currentPrice": {"price": {"value": "130.00", "unit": "EUR"}},
                        "currentValue": {"value": "1300.00", "unit": "EUR"},
                        "purchaseValue": {"value": "1214.90", "unit": "EUR"},
                        "instrument": {
                            "isin": "IE00BK5BQT80",
                            "wkn": "A2PKXG",
                            "name": "Vanguard FTSE All-World U.ETF",
                        },
                    }
                ]
            },
        )
    )

    sell_pdf = _make_pdf_bytes(_SAMPLE_SELL_WITH_TAX)
    report_pdf = _make_pdf_bytes(_SAMPLE_FINANZREPORT)
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/messages/clients/user/v2/documents").mock(
        return_value=httpx.Response(
            200,
            json={
                "values": [
                    {
                        "documentId": "DOC_SELL_01",
                        "name": "Wertpapierabrechnung Verkauf",
                        "dateCreation": "2025-02-06",
                        "mimeType": "application/pdf",
                    },
                    {
                        "documentId": "DOC_REPORT_02",
                        "name": "Finanzreport Nr. 9",
                        "dateCreation": "2024-10-01",
                        "mimeType": "application/pdf",
                    },
                    {
                        "documentId": "DOC_HTML_03",
                        "name": "Info HTML",
                        "dateCreation": "2025-01-01",
                        "mimeType": "text/html",
                    },
                ]
            },
        )
    )
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/messages/v2/documents/DOC_SELL_01").mock(
        return_value=httpx.Response(
            200, content=sell_pdf, headers={"Content-Type": "application/pdf"}
        )
    )
    respx.get(f"{COMDIRECT_API_BASE_URL}/api/messages/v2/documents/DOC_REPORT_02").mock(
        return_value=httpx.Response(
            200, content=report_pdf, headers={"Content-Type": "application/pdf"}
        )
    )
    revoke_route = respx.delete(f"{COMDIRECT_API_BASE_URL}/oauth/revoke").mock(
        return_value=httpx.Response(204)
    )

    accounts = await conn.fetch_accounts()
    assert len(accounts) == 1
    assert accounts[0].external_id == "comdirect:depot:DEPOT001"
    assert await conn.fetch_balances() == []
    assert (
        await conn.fetch_transactions(
            account_external_id="comdirect:depot:DEPOT001",
            date_from=date(2024, 1, 1),
            date_to=date(2025, 12, 31),
        )
        == []
    )

    positions = await conn.fetch_positions()
    assert len(positions) == 1
    assert positions[0].isin == "IE00BK5BQT80"
    assert positions[0].quantity == Decimal("10.000")
    assert positions[0].market_value == Decimal("1300.0000")
    assert positions[0].cost_basis == Decimal("1214.9000")

    events = await conn.fetch_brokerage_events(
        account_external_id="comdirect:depot:DEPOT001",
        date_from=date(2024, 1, 1),
        date_to=date(2025, 12, 31),
    )
    # Only the sell PDF produces a brokerage event; BOTH PDFs are archived in DocumentVault
    assert len(events) == 1
    assert events[0].event_type == BrokerageEventType.SELL
    assert events[0].net_amount == Decimal("589.8000")
    assert events[0].source_doc_key is not None
    vaulted = doc_vault.list_docs("comdirect")
    assert len(vaulted) == 2

    # Revoke & wipe ephemeral session cleanly
    await conn.close_ephemeral_session(synced_ok=True)
    assert revoke_route.called
    assert conn.get_ui_status()["connected"] is False
    assert conn.get_ui_status()["last_synced_at"] is not None
    # Verify PIN and access tokens were never persisted to SecretVault
    raw_cfg: dict[str, Any] = vault.get_json("comdirect_config") or {}
    assert "pin" not in raw_cfg
    assert "password" not in raw_cfg
    assert "access_token" not in raw_cfg


def _make_synthetic_finanzreport_pdf() -> bytes:
    """Build a minimal coordinate-accurate synthetic comdirect Finanzreport PDF."""
    pdf = FPDF(unit="pt", format="A4")
    pdf.add_page()
    pdf.set_font("Helvetica", size=8)
    # Page 1: header + Kontoübersicht + Girokonto table + Visa table
    rows = [
        (65, 60, "Finanzreport Nr. 11 per 01.12.2025"),
        (65, 110, "Kontoübersicht"),
        (65, 130, "Girokonto"),
        (260, 130, "DE00 2004 1133 0000 0012 34"),
        (510, 130, "+1.150,00"),
        (65, 145, "Visa-Karte 5678"),
        (510, 145, "-50,00"),
        (65, 160, "Gesamtsaldo"),
        (65, 190, "Girokonto"),
        (65, 210, "Buchungstag"),
        (125, 210, "Vorgang"),
        (200, 210, "Auftraggeber/Empfänger"),
        (315, 210, "Buchungstext"),
        (515, 210, "Ausgang"),
        (65, 220, "Valuta"),
        (125, 220, "Referenz"),
        (200, 220, "IBAN/BIC"),
        (515, 220, "Eingang"),
        (65, 238, "Alter Saldo"),
        (125, 238, "01.11.2025"),
        (510, 238, "+1.000,00"),
        # Tx 1: -100,00
        (65, 255, "05.11.2025"),
        (515, 255, "-100,00"),
        (65, 265, "05.11.2025"),
        (125, 255, "Lastschrift /"),
        (125, 265, "Belastung"),
        (125, 275, "REF20251105001"),
        (200, 255, "Example Grocery GmbH"),
        (315, 255, "Weekly shop"),
        (315, 265, "End-to-End-Ref.: E2E-123"),
        (315, 275, "CORE / Mandatsref.: MND-456"),
        (315, 285, "Gläubiger-ID: DE99ZZZ000001"),
        # Tx 2: +250,00
        (65, 305, "20.11.2025"),
        (515, 305, "+250,00"),
        (65, 315, "20.11.2025"),
        (125, 305, "Überweisung"),
        (125, 315, "REF20251120002"),
        (200, 305, "Example Employer"),
        (200, 315, "DE11100000000000001234"),
        (315, 305, "Bonus payout"),
        (65, 340, "Neuer Saldo"),
        (125, 340, "01.12.2025"),
        (510, 340, "+1.150,00"),
        # Visa-Karte 5678 section
        (65, 375, "Visa-Karte 5678"),
        (65, 395, "Buchungstag"),
        (125, 395, "Vorgang"),
        (230, 395, "Buchungstext"),
        (515, 395, "Ausgang"),
        (65, 405, "Valuta"),
        (125, 405, "Referenz"),
        (515, 405, "Eingang"),
        (65, 422, "Alter Saldo"),
        (125, 422, "01.11.2025 +0,00"),
        (65, 440, "10.11.2025"),
        (515, 440, "-50,00"),
        (65, 450, "09.11.2025"),
        (125, 440, "Visa-Umsatz"),
        (125, 450, "1251110000001"),
        (230, 440, "TEST MERCHANT LONDON Betrag: -42,00"),
        (230, 450, "GBP Kurs: 0,8400"),
        (65, 475, "Neuer Saldo"),
        (125, 475, "01.12.2025"),
        (515, 475, "-50,00"),
    ]
    for idx, (x, y, txt) in enumerate(rows):
        # Tiny unique y jitter ensures FPDF emits explicit Tm coordinates per token
        pdf.text(x, y + (idx % 3) * 0.05, txt.encode("latin-1", errors="replace").decode("latin-1"))
    return bytes(pdf.output())


def test_finanzreport_parser_and_overlap_verification() -> None:
    from app.connectors.banking4.importer import ExistingTxView
    from app.connectors.comdirect import analyze_finanzreport_overlap, parse_finanzreport_pdf
    from app.connectors.comdirect.finanzreport_backfill import aggregate_finanzreports

    pdf_bytes = _make_synthetic_finanzreport_pdf()
    rep = parse_finanzreport_pdf(pdf_bytes)
    assert rep.report_number == "11"
    assert rep.report_date == date(2025, 12, 1)
    assert len(rep.sections) == 2

    giro = rep.sections[0]
    assert giro.reconciled is True
    assert giro.balance_diff == Decimal("0.00")
    assert giro.iban == "DE00200411330000001234"
    assert len(giro.transactions) == 2
    assert giro.transactions[0].amount == Decimal("-100.0000")
    assert giro.transactions[0].raw_payload["end_to_end_id"] == "E2E-123"
    assert giro.transactions[0].raw_payload["mandate_id"] == "MND-456"
    assert giro.transactions[0].raw_payload["creditor_id"] == "DE99ZZZ000001"
    assert giro.transactions[1].counterparty_iban == "DE11100000000000001234"

    visa = rep.sections[1]
    assert visa.reconciled is True
    assert visa.card_last4 == "5678"
    assert len(visa.transactions) == 1
    # Must take the EUR column (-50.00), NOT the foreign-currency GBP wrap (-42.00)
    assert visa.transactions[0].amount == Decimal("-50.0000")

    # Test overlap verification: existing DB starts 2025-11-15 with the +250.00 tx
    bundle = aggregate_finanzreports([("Finanzreport 11", rep)])
    giro_agg = next(a for a in bundle.accounts if a.iban == "DE00200411330000001234")
    existing = [
        ExistingTxView(
            booked_date=date(2025, 11, 20),
            value_date=date(2025, 11, 20),
            amount=Decimal("250.0000"),
            currency="EUR",
            counterparty_name="Example Employer",
            description="Bonus payout",
            dedup_key="eb:tx:20251120",
        )
    ]
    analysis = analyze_finanzreport_overlap(
        aggregate=giro_agg,
        target_account_id="00000000-0000-0000-0000-000000000001",
        target_label="Comdirect Girokonto (1234)",
        match_reason="Exact IBAN match",
        existing_txs=existing,
    )
    assert analysis.status == "verified_exact"
    assert analysis.overlap_matched_count == 1
    assert analysis.overlap_unmatched_indices == []
    # Only the pre-overlap 2025-11-05 (-100.00) transaction is queued for historical import
    assert analysis.historical_to_import_count == 1
    assert giro_agg.transactions[analysis.historical_indices[0]].amount == Decimal("-100.0000")


def test_finanzreport_auto_detects_and_merges_card_renewal_chain() -> None:
    from datetime import UTC, datetime

    from app.connectors.comdirect.finanzreport_backfill import (
        aggregate_finanzreports,
        suggest_finanzreport_target,
    )
    from app.connectors.comdirect.finanzreport_parser import (
        FinanzreportAccountSection,
        ParsedFinanzreport,
    )
    from app.domain.models import AccountType, CanonicalTransaction, TransactionStatus

    def _tx(key: str, dt: date, amt: str) -> CanonicalTransaction:
        return CanonicalTransaction(
            provider="comdirect",
            account_external_id=key,
            dedup_key=f"fr:{key}:{dt}:{amt}",
            raw_external_id=f"fr:{key}:{dt}:{amt}",
            booked_at=datetime(dt.year, dt.month, dt.day, tzinfo=UTC),
            value_date=dt,
            amount=Decimal(amt),
            currency="EUR",
            status=TransactionStatus.BOOKED,
            description="Visa-Umsatz",
        )

    # Month 1: Card 1111 active
    r1 = ParsedFinanzreport(
        report_number="8",
        report_date=date(2021, 9, 1),
        sha256="a" * 64,
        sections=[
            FinanzreportAccountSection(
                account_label="Visa-Karte 1111",
                account_key="visa:1111",
                account_type=AccountType.CREDIT_CARD,
                iban=None,
                card_last4="1111",
                currency="EUR",
                report_date=date(2021, 9, 1),
                opening_date=date(2021, 8, 1),
                opening_balance=Decimal("0.00"),
                closing_date=date(2021, 9, 1),
                closing_balance=Decimal("-50.00"),
                transactions=[_tx("visa:1111", date(2021, 8, 15), "-50.00")],
                reconciled=True,
                balance_diff=Decimal("0.00"),
            )
        ],
    )
    # Month 2: Card renewal 1111 -> 2222 with exact cancelling rollover (-80.00 / +80.00)
    r2 = ParsedFinanzreport(
        report_number="9",
        report_date=date(2021, 10, 1),
        sha256="b" * 64,
        sections=[
            FinanzreportAccountSection(
                account_label="Visa-Karte 1111",
                account_key="visa:1111",
                account_type=AccountType.CREDIT_CARD,
                iban=None,
                card_last4="1111",
                currency="EUR",
                report_date=date(2021, 10, 1),
                opening_date=date(2021, 9, 1),
                opening_balance=Decimal("-50.00"),
                closing_date=date(2021, 10, 1),
                closing_balance=Decimal("-130.00"),
                transactions=[],
                reconciled=False,
                balance_diff=Decimal("-80.00"),
            ),
            FinanzreportAccountSection(
                account_label="Visa-Karte 2222",
                account_key="visa:2222",
                account_type=AccountType.CREDIT_CARD,
                iban=None,
                card_last4="2222",
                currency="EUR",
                report_date=date(2021, 10, 1),
                opening_date=date(2021, 9, 1),
                opening_balance=Decimal("0.00"),
                closing_date=date(2021, 10, 1),
                closing_balance=Decimal("0.00"),
                transactions=[_tx("visa:2222", date(2021, 9, 10), "-80.00")],
                reconciled=False,
                balance_diff=Decimal("80.00"),
            ),
        ],
    )
    # Month 3: Card 2222 continues cleanly
    r3 = ParsedFinanzreport(
        report_number="10",
        report_date=date(2021, 11, 1),
        sha256="c" * 64,
        sections=[
            FinanzreportAccountSection(
                account_label="Visa-Karte 2222",
                account_key="visa:2222",
                account_type=AccountType.CREDIT_CARD,
                iban=None,
                card_last4="2222",
                currency="EUR",
                report_date=date(2021, 11, 1),
                opening_date=date(2021, 10, 1),
                opening_balance=Decimal("0.00"),
                closing_date=date(2021, 11, 1),
                closing_balance=Decimal("-25.00"),
                transactions=[_tx("visa:2222", date(2021, 10, 12), "-25.00")],
                reconciled=True,
                balance_diff=Decimal("0.00"),
            )
        ],
    )

    bundle = aggregate_finanzreports([("R1", r1), ("R2", r2), ("R3", r3)])
    assert bundle.sections_reconciled == bundle.sections_total == 4
    # Must auto-merge into ONE logical Visa account (2222) with both cards' txs & 2222's balance
    assert len(bundle.accounts) == 1
    agg = bundle.accounts[0]
    assert agg.account_key == "visa:2222"
    assert agg.merged_card_last4s == ["1111", "2222"]
    assert agg.renewal_note is not None and "1111 → 2222" in agg.renewal_note
    assert len(agg.transactions) == 3
    assert agg.latest_closing_balance == Decimal("-25.00")

    target_id, target_label, _ = suggest_finanzreport_target(agg, [])
    assert target_id == "create_new"
    assert "1111 → 2222" in target_label

    # Verify ongoing monthly Visa updates (> db_max) are queued without duplicating prior months
    from app.connectors.banking4.importer import ExistingTxView
    from app.connectors.comdirect import analyze_finanzreport_overlap

    prior_db = [
        ExistingTxView(
            booked_date=date(2021, 8, 15),
            value_date=date(2021, 8, 15),
            amount=Decimal("-50.00"),
            currency="EUR",
            counterparty_name="Visa-Umsatz",
            description="Visa-Umsatz",
            dedup_key="fr:visa:1111:2021-08-15:-50.00",
        ),
        ExistingTxView(
            booked_date=date(2021, 9, 10),
            value_date=date(2021, 9, 10),
            amount=Decimal("-80.00"),
            currency="EUR",
            counterparty_name="Visa-Umsatz",
            description="Visa-Umsatz",
            dedup_key="fr:visa:2222:2021-09-10:-80.00",
        ),
    ]
    fwd = analyze_finanzreport_overlap(
        aggregate=agg,
        target_account_id="00000000-0000-0000-0000-000000000099",
        target_label="comdirect Visa-Karte 2222",
        match_reason="Exact match",
        existing_txs=prior_db,
    )
    assert fwd.status == "verified_exact"
    assert fwd.historical_to_import_count == 1
    assert agg.transactions[fwd.historical_indices[0]].booked_at.date() == date(2021, 10, 12)

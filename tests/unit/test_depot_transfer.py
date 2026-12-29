"""Unit tests for comdirect & Trade Republic Depotübertrag PDF parsing and FIFO lot carry-over."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from uuid import uuid4

from app.connectors.comdirect.pdf_parser import parse_comdirect_pdf_text
from app.connectors.trade_republic.pdf_parser import (
    _detect_event_type,
    _extract_dates,
    _extract_fields,
    _extract_isin_and_name,
    _reconcile_and_normalize_net,
)
from app.domain.models import BrokerageEventType
from app.ledger.fifo import compute_fifo_ledger


def test_comdirect_depot_transfer_out_and_in_parsing() -> None:
    out_text = """
    AUSGANG
    012312
    VALUTA
    09.09.22
    GESCHAEFTSTAG:
    07.09.22
    DEPOTNR.: 100000000
    NENNWERT WPKNR BEZEICHNUNG
    STK 1.699 628949 Example Gov Bond ETF DE
    DE0006289499 Inhaber-Anteile
    Sollten Sie Fragen zu den gelieferten Anschaffungsdaten haben, wenden Sie sich
    bitte mit der Taxbox-ID "2022091200000001" direkt an die Empfängerbank.
    BEGUENSTIGTER
    Trade Republic Bank GmbH
    """
    ev_out = parse_comdirect_pdf_text(out_text)
    assert ev_out.event_type == BrokerageEventType.TRANSFER_OUT
    assert ev_out.isin == "DE0006289499"
    assert ev_out.wkn == "628949"
    assert ev_out.quantity == Decimal("1699")
    assert ev_out.trade_date == date(2022, 9, 7)
    assert ev_out.settlement_date == date(2022, 9, 9)
    assert ev_out.net_amount == Decimal("0.00")
    assert ev_out.raw_payload["transfer_kind"] == "depot_transfer"
    assert ev_out.raw_payload["taxbox_id"] == "2022091200000001"

    in_text = """
    DEPOTUEBERTRAG
    VALUTA
    13.01.20
    GESCHAEFTSTAG:
    13.01.20
    Auftragsgemäß haben wir nachstehende Werte Ihrem Depot beigefügt.
    NENNWERT WPKNR BEZEICHNUNG
    STK 767 622391 Example Core S&P 500 ETF
    IE0031442068 Registered Shares USD (Dist)
    AUFTRAGGEBER
    External Broker AG
    """
    ev_in = parse_comdirect_pdf_text(in_text)
    assert ev_in.event_type == BrokerageEventType.TRANSFER_IN
    assert ev_in.isin == "IE0031442068"
    assert ev_in.wkn == "622391"
    assert ev_in.quantity == Decimal("767")
    assert ev_in.trade_date == date(2020, 1, 13)
    assert ev_in.net_amount == Decimal("0.00")
    assert ev_in.raw_payload["transfer_kind"] == "depot_transfer"


def test_trade_republic_depot_transfer_detection_and_fields() -> None:
    tr_in = """
    TRADE REPUBLIC BANK GMBH
    DATUM 08.09.2022
    DEPOTÜBERTRAG EINGEHEND
    ÜBERSICHT
    NR. BUCHUNG WERTPAPIER BETRAG
    1 Depotübertrag eingehend Example Gov Bond ETF DE
    Inhaber-Anteile
    DE0006289499
    1.699 Stk.
    """
    lines = [ln.strip() for ln in tr_in.splitlines() if ln.strip()]
    ev_type = _detect_event_type(tr_in)
    assert ev_type == BrokerageEventType.TRANSFER_IN
    td, _ = _extract_dates(lines)
    assert td == date(2022, 9, 8)
    isin, name = _extract_isin_and_name(lines, tr_in)
    assert isin == "DE0006289499"
    assert name == "Example Gov Bond ETF DE"
    fields = _extract_fields(lines, event_type=ev_type, isin=isin)
    assert fields["quantity"] == Decimal("1699")
    assert _reconcile_and_normalize_net(
        event_type=ev_type,
        gross_amount=fields["gross_amount"],
        fees=fields["fees"],
        tax_lines=fields["tax_lines"],
        net_amount=fields["net_amount"],
    ) == Decimal("0.00")

    tr_out = "DATUM 10.10.2023\nDEPOTÜBERTRAG AUSGEHEND\nDE0006289499\n500 Stk.\n"
    assert _detect_event_type(tr_out) == BrokerageEventType.TRANSFER_OUT


def test_fifo_tax_neutral_depot_transfer_carries_lots_and_respects_original_dates() -> None:
    acct_cd = str(uuid4())
    acct_tr = str(uuid4())
    isin = "IE00B53SZB19"

    events = [
        # 1. Buy 10 shares @ 100 EUR on comdirect in 2020
        {
            "id": str(uuid4()),
            "account_id": acct_cd,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "event_type": "buy",
            "isin": isin,
            "name": "Example ETF",
            "quantity": Decimal("10"),
            "unit_price": Decimal("100.00"),
            "gross_amount": Decimal("1000.00"),
            "net_amount": Decimal("-1000.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2020, 3, 1),
            "raw_payload": {},
        },
        # 2. Buy 5 shares @ 120 EUR directly on Trade Republic in 2021
        {
            "id": str(uuid4()),
            "account_id": acct_tr,
            "account_alias": "trade_republic_depot",
            "provider": "trade_republic",
            "event_type": "buy",
            "isin": isin,
            "name": "Example ETF",
            "quantity": Decimal("5"),
            "unit_price": Decimal("120.00"),
            "gross_amount": Decimal("600.00"),
            "net_amount": Decimal("-600.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2021, 6, 1),
            "raw_payload": {},
        },
        # 3. Tax-neutral Depotübertrag: 10 shares comdirect -> TR (Sep 2022)
        {
            "id": str(uuid4()),
            "account_id": acct_cd,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "event_type": "transfer_out",
            "isin": isin,
            "name": "Example ETF",
            "quantity": Decimal("10"),
            "unit_price": None,
            "gross_amount": None,
            "net_amount": Decimal("0.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2022, 9, 7),
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": str(uuid4()),
            "account_id": acct_tr,
            "account_alias": "trade_republic_depot",
            "provider": "trade_republic",
            "event_type": "transfer_in",
            "isin": isin,
            "name": "Example ETF",
            "quantity": Decimal("10"),
            "unit_price": None,
            "gross_amount": None,
            "net_amount": Decimal("0.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2022, 9, 8),
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        # 4. Sell 12 shares @ 150 EUR on TR in 2023 -> MUST consume 2020 lot (10@100) then 2@120!
        {
            "id": str(uuid4()),
            "account_id": acct_tr,
            "account_alias": "trade_republic_depot",
            "provider": "trade_republic",
            "event_type": "sell",
            "isin": isin,
            "name": "Example ETF",
            "quantity": Decimal("12"),
            "unit_price": Decimal("150.00"),
            "gross_amount": Decimal("1800.00"),
            "net_amount": Decimal("1800.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2023, 5, 10),
            "raw_payload": {},
        },
    ]

    report = compute_fifo_ledger(events, fx_lookup=lambda ccy, dt: (Decimal("1"), dt))

    t_out = next(e for e in report.entries if e.kind == "transfer_out")
    t_in = next(e for e in report.entries if e.kind == "transfer_in")
    sell = next(e for e in report.entries if e.kind == "sell")

    # Transfer is tax-neutral with carried cost basis = 1000 EUR
    assert t_out.gain_loss_eur is None
    assert t_out.cost_basis_eur == Decimal("1000.00")
    assert t_out.running_qty == Decimal("0.00000000")
    assert t_in.gain_loss_eur is None
    assert t_in.cost_basis_eur == Decimal("1000.00")
    assert t_in.running_qty == Decimal("15.00000000")

    # Sale consumes oldest 2020 transferred lot FIRST (10*100 + 2*120 = 1240 cost -> 560 gain)
    assert sell.cost_basis_eur == Decimal("1240.00")
    assert sell.gain_loss_eur == Decimal("560.00")
    assert sell.unmatched_qty == Decimal("0.00000000")
    assert sell.consumed_lots[0].lot_date == date(2020, 3, 1)
    assert sell.consumed_lots[1].lot_date == date(2021, 6, 1)

    # Open positions: 0 on comdirect, 3 @ 120 EUR remaining on TR
    assert len(report.open_positions) == 1
    assert report.open_positions[0].account_id == acct_tr
    assert report.open_positions[0].open_qty == Decimal("3.00000000")
    assert report.open_positions[0].cost_basis_eur == Decimal("360.00")


def test_fifo_depot_transfer_missing_prehistory_buy_never_fabricates_zero_basis() -> None:
    acct_cd = str(uuid4())
    acct_tr = str(uuid4())
    isin = "DE0006289499"

    events = [
        {
            "id": str(uuid4()),
            "account_id": acct_cd,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "event_type": "transfer_out",
            "isin": isin,
            "name": "Example Gov Bond ETF",
            "quantity": Decimal("100"),
            "unit_price": None,
            "gross_amount": None,
            "net_amount": Decimal("0.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2022, 9, 7),
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": str(uuid4()),
            "account_id": acct_tr,
            "account_alias": "trade_republic_depot",
            "provider": "trade_republic",
            "event_type": "transfer_in",
            "isin": isin,
            "name": "Example Gov Bond ETF",
            "quantity": Decimal("100"),
            "unit_price": None,
            "gross_amount": None,
            "net_amount": Decimal("0.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2022, 9, 8),
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": str(uuid4()),
            "account_id": acct_tr,
            "account_alias": "trade_republic_depot",
            "provider": "trade_republic",
            "event_type": "sell",
            "isin": isin,
            "name": "Example Gov Bond ETF",
            "quantity": Decimal("100"),
            "unit_price": Decimal("120.00"),
            "gross_amount": Decimal("12000.00"),
            "net_amount": Decimal("12000.00"),
            "fees": Decimal("0.00"),
            "settlement_currency": "EUR",
            "trade_date": date(2022, 9, 12),
            "raw_payload": {},
        },
    ]

    report = compute_fifo_ledger(events, fx_lookup=lambda ccy, dt: (Decimal("1"), dt))
    sell = next(e for e in report.entries if e.kind == "sell")
    # Must NOT fabricate a bogus 0.00 EUR cost basis / +12,000 EUR taxable gain!
    assert sell.gain_loss_eur is None
    assert sell.unmatched_qty == Decimal("100.00000000")
    assert any("cost basis not fabricated" in w for w in report.warnings)

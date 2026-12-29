"""Synthetic unit tests for flatex PDF parsing, Storno cancellation, and Clearstream DZ FIFO."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from uuid import uuid4

import pytest

from app.connectors.flatex.pdf_parser import (
    combine_flatex_pdf_events,
    parse_flatex_pdf_text,
)
from app.domain.models import BrokerageEventType, BrokerageTaxType
from app.ledger.fifo import canonical_security_key, compute_fifo_ledger


def test_flatex_single_buy_old_format_and_zwischengewinn_credit() -> None:
    text = """
    biw AG
    E-Mail: kunden@\ufb02atex.de
    Schlusstag        30.11.2015
    Valuta            02.12.2015
    Wertpapierabrechnung Kauf Fonds/Zertifikate
    Nr.70000001/1  Kauf            EXAMPLE BOND ETF DZ (DE000A0LGQB6/A0LGQB)
    Ausgeführt     50 St.
    Kurs           100,000000 EUR          Kurswert       EUR             5.000,00
    Devisenkurs                            Provision      EUR                 5,90
    Verwahrart     GS-Verwahrung           Eigene Spesen
    Gewinn/Verlust 0,00 EUR              **Einbeh. Steuer EUR                -1,20
    Endbetrag      EUR            -5.004,70
    Evtl. Details dazu finden Sie im Steuerreport unter der Transaktion-Nr.: 900000001
    """
    evs = parse_flatex_pdf_text(text)
    assert len(evs) == 1
    ev = evs[0]
    assert ev.event_type == BrokerageEventType.BUY
    assert ev.isin == "DE000A0LGQB6"
    assert ev.wkn == "A0LGQB"
    assert ev.quantity == Decimal("50")
    assert ev.gross_amount == Decimal("5000.0000")
    assert ev.fees == Decimal("5.9000")
    assert ev.net_amount == Decimal("-5004.7000")
    assert ev.trade_date == date(2015, 11, 30)
    assert ev.settlement_date == date(2015, 12, 2)
    assert len(ev.tax_lines) == 1
    assert ev.tax_lines[0].tax_type == BrokerageTaxType.TAX_REFUND
    assert ev.tax_lines[0].amount == Decimal("1.2000")


def test_flatex_multipage_sammelabrechnung_and_sell() -> None:
    text = """
    FinTech Group Bank AG
    Sammelabrechnung (Wertpapierkauf/-verkauf)
    Nr.90000001/1  Kauf                   EXAMPLE ALPHA SE (DE000A1ML7J1/A1ML7J)
    Ordervolumen  : 100,00 St.              Handelsplatz  :                München
    davon ausgef. : 100,00 St.              Schlusstag    :  19.12.2017, 08:00 Uhr
    Kurs          : 40,0000 EUR             Kurswert      :           4.000,00 EUR
    Devisenkurs   :                         Provision     :               5,00 EUR
    Eigene Spesen :
    Verwahrart    : GS-Verwahrung          *Fremde Spesen :              10,50 EUR
    Valuta        : 21.12.2017            **Einbeh. Steuer:               0,00 EUR
                                            Endbetrag     :          -4.015,50 EUR
    *   Enthalten sind folgende Gebühren    Courtage      :               8,00 EUR
                                            Regulierung   :               2,50 EUR
    Evtl. Details dazu finden Sie im Steuerreport unter der Transaktion-Nr.: 1000001.

    Nr.90000002/1  Verkauf                EXAMPLE BETA SE (DE000A0HN5C6/A0HN5C)
    Ordervolumen  : 50,00 St.               Handelsplatz  :              Tradegate
    davon ausgef. : 50,00 St.               Schlusstag    :  19.12.2017, 09:00 Uhr
    Kurs          : 30,0000 EUR             Kurswert      :           1.500,00 EUR
    Provision     : 5,90 EUR
    *Fremde Spesen: 1,10 EUR
    Valuta        : 21.12.2017            **Einbeh. Steuer:              52,75 EUR
                                            Endbetrag     :           1.440,25 EUR
                                     Kapitalertragsteuer  :              50,00 EUR
                                     Solidaritätszuschlag :               2,75 EUR
                                     Kirchensteuer        :               0,00 EUR
    """
    evs = parse_flatex_pdf_text(text)
    assert len(evs) == 2

    buy, sell = evs
    assert buy.event_type == BrokerageEventType.BUY
    assert buy.isin == "DE000A1ML7J1"
    assert buy.quantity == Decimal("100")
    assert buy.fees == Decimal("15.5000")  # Provision 5.00 + Fremde Spesen 10.50 (no double count!)
    assert buy.net_amount == Decimal("-4015.5000")

    assert sell.event_type == BrokerageEventType.SELL
    assert sell.isin == "DE000A0HN5C6"
    assert sell.quantity == Decimal("50")
    assert sell.fees == Decimal("7.0000")
    assert sell.net_amount == Decimal("1440.2500")
    assert len(sell.tax_lines) == 2
    assert {tl.tax_type for tl in sell.tax_lines} == {
        BrokerageTaxType.CAPITAL_GAINS_TAX,
        BrokerageTaxType.SOLIDARITY_SURCHARGE,
    }


def test_flatex_usd_distribution_with_us_wht_and_teilfreistellung() -> None:
    text = """
    flatex Bank AG
    Ertragsmitteilung - ausschüttender/teilthesaurierender Fonds
    Nr.1600000001                  EXAMPLE US ETF            (US4642872000/940869)
    St.             :       100,0          Bruttoausschüttung
                                           pro Stück          :     1,1200 USD
    Extag           :  20.03.2019          Bruttoausschüttung :     112,00 USD
    Valuta          :  26.03.2019
    Devisenkurs     :    1,120000         *Einbeh. Steuer     :      10,55 EUR
    Quellenst.-satz :       15,00 %        Gez. Quellensteuer :      16,80 USD
    Teilfreist.-satz:       30,00 %        Teilfreistellung   :      33,60 USD
                                           Endbetrag          :      74,45 EUR
                                     Kapitalertragsteuer      :      10,00 EUR
                                     Solidaritätszuschlag     :       0,55 EUR
    Dieser   Beleg   ist    keine   Steuerbescheinigung.
    """
    evs = parse_flatex_pdf_text(text)
    assert len(evs) == 1
    ev = evs[0]
    assert ev.event_type == BrokerageEventType.DISTRIBUTION
    assert ev.isin == "US4642872000"
    assert ev.trade_currency == "USD"
    assert ev.settlement_currency == "EUR"
    assert ev.fx_rate == Decimal("1.120000")
    assert ev.gross_amount == Decimal("100.0000")  # 112.00 / 1.12
    assert ev.net_amount == Decimal("74.4500")  # 100 - 15 (WHT) - 10.55 (DE)
    wht = [tl for tl in ev.tax_lines if tl.tax_type == BrokerageTaxType.WITHHOLDING_TAX]
    assert len(wht) == 1
    assert wht[0].jurisdiction == "US"
    assert wht[0].amount == Decimal("15.0000")
    assert wht[0].teilfreistellung_rate == Decimal("0.3000")


def test_flatex_dividend_and_storno_cancel_in_batch_and_fifo() -> None:
    orig_txt = """
    flatex Bank AG
    Dividendengutschrift für inländische Wertpapiere
    Nr.1600000099         EXAMPLE CORP DIV.CASH              (DE000A2TSGY3/A2TSGY)
    St.             :          100,00      Bruttodividende
                                           pro Stück       :          1,0000 EUR
    Extag           :      11.06.2019      Bruttodividende :          100,00 EUR
    Zahlungstag     :      13.06.2019
    Valuta          :      13.06.2019     *Einbeh. Steuer  :           26,38 EUR
                                           Endbetrag       :           73,62 EUR
                                      Kapitalertragsteuer  :           25,00 EUR
                                      Solidaritätszuschlag :            1,38 EUR
    """
    storno_txt = orig_txt.replace(
        "Dividendengutschrift für inländische Wertpapiere",
        "Storno Dividendengutschrift",
    )
    rebooked_txt = """
    flatex Bank AG
    Dividendengutschrift für inländische Wertpapiere
    Nr.1600000100         EXAMPLE CORP DIV.CASH              (DE000A2TSGY3/A2TSGY)
    St.             :          100,00      Bruttodividende
                                           pro Stück       :          1,0000 EUR
    Extag           :      11.06.2019      Bruttodividende :          100,00 EUR
    Valuta          :      13.06.2019     *Einbeh. Steuer  :            0,00 EUR
                                           Endbetrag       :          100,00 EUR
    """
    e1 = parse_flatex_pdf_text(orig_txt)[0]
    e2 = parse_flatex_pdf_text(storno_txt)[0]
    e3 = parse_flatex_pdf_text(rebooked_txt)[0]

    # Batch combine cancels (e1, e2) cleanly
    merged = combine_flatex_pdf_events([e1, e2, e3])
    assert len(merged) == 1
    assert merged[0].raw_external_id == "1600000100"

    # Even if uploaded standalone without batch combine, FIFO respects is_storno
    acct_id = str(uuid4())
    income_rows = []
    for ev in (e1, e2, e3):
        income_rows.append(
            {
                "id": str(uuid4()),
                "account_id": acct_id,
                "account_alias": "flatex_depot",
                "provider": "flatex",
                "institution_country": "DE",
                "trade_date": ev.trade_date,
                "tax_year": ev.tax_year,
                "event_type": ev.event_type.value,
                "isin": ev.isin,
                "name": ev.name,
                "gross_amount": ev.gross_amount,
                "net_amount": ev.net_amount,
                "settlement_currency": "EUR",
                "raw_payload": ev.raw_payload,
                "tax_lines": [
                    {
                        "tax_type": tl.tax_type.value,
                        "jurisdiction": tl.jurisdiction,
                        "amount": tl.amount,
                        "currency": tl.currency,
                    }
                    for tl in ev.tax_lines
                ],
            }
        )
    rep = compute_fifo_ledger(
        [],
        fx_lookup=lambda _c, d: (Decimal("1"), d),
        income_events=income_rows,
    )
    assert len(rep.kap_summary) == 1
    assert rep.kap_summary[0].dividends_eur == Decimal("100.00")
    assert rep.kap_summary[0].german_tax_withheld_eur == Decimal("0.00")


@pytest.mark.parametrize(
    "doc_text",
    [
        (
            "FinTech Group Bank AG\nWertpapierabrechnung Fiktive Veräußerung Fonds\n"
            "ISHS (US4642872000/940869)"
        ),
        "FinTech Group Bank AG\nBerichtigte Wertpapierabrechnung Fiktive Veräußerung Fonds",
        "biw AG\nSammelbestätigung Auftragsstreichung/-löschung",
        "flatex Bank AG\nSTEUERREPORT 01.04.2019 - 30.06.2019",
        "flatex Bank AG\nSTEUERBESCHEINIGUNG\nHöhe der Kapitalerträge 1.000,00 EUR",
        "flatex Bank AG\nJährliche Kosteninformation",
        "comdirect bank AG\nDepotübertrag\nan comdirect\nPflichtangaben zum Depotübertrag",
    ],
)
def test_flatex_rejects_non_transaction_docs(doc_text: str) -> None:
    with pytest.raises(ValueError, match="Non-transaction flatex document"):
        parse_flatex_pdf_text(doc_text)


def test_clearstream_dz_isin_consolidation_and_17day_depot_transfer_carryover() -> None:
    assert canonical_security_key("DE0002643889") == "IE0031442068"
    assert canonical_security_key("DE000A0LGQB6") == "IE00B1FZS798"

    fl_acct = str(uuid4())
    cd_acct = str(uuid4())
    events = [
        # Bought under legacy Clearstream DZ ISIN in 2013
        {
            "id": str(uuid4()),
            "account_id": fl_acct,
            "account_alias": "flatex_depot",
            "provider": "flatex",
            "institution_country": "DE",
            "trade_date": date(2013, 12, 10),
            "event_type": "buy",
            "isin": "DE0002643889",
            "name": "iShares S&P 500 DZ",
            "quantity": Decimal("100"),
            "unit_price": Decimal("13.00"),
            "gross_amount": Decimal("1300.00"),
            "fees": Decimal("5.90"),
            "settlement_currency": "EUR",
        },
        # Bought under migrated Irish ICSD ISIN in 2016
        {
            "id": str(uuid4()),
            "account_id": fl_acct,
            "account_alias": "flatex_depot",
            "provider": "flatex",
            "institution_country": "DE",
            "trade_date": date(2016, 11, 15),
            "event_type": "buy",
            "isin": "IE0031442068",
            "name": "iShares Core S&P 500 Dist",
            "quantity": Decimal("200"),
            "unit_price": Decimal("20.00"),
            "gross_amount": Decimal("4000.00"),
            "fees": Decimal("5.90"),
            "settlement_currency": "EUR",
        },
        # Blanket transfer out on Dec 27, 2019 -> paired with broker transfer_in 17 days later!
        {
            "id": str(uuid4()),
            "account_id": fl_acct,
            "account_alias": "flatex_depot",
            "provider": "flatex",
            "institution_country": "DE",
            "trade_date": date(2019, 12, 27),
            "event_type": "transfer_out",
            "isin": "IE0031442068",
            "name": "iShares Core S&P 500 Dist",
            "quantity": Decimal("300"),
            "settlement_currency": "EUR",
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": str(uuid4()),
            "account_id": cd_acct,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "institution_country": "DE",
            "trade_date": date(2020, 1, 13),
            "event_type": "transfer_in",
            "isin": "IE0031442068",
            "name": "iShares Core S&P 500 Dist",
            "quantity": Decimal("300"),
            "settlement_currency": "EUR",
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        # Sold all 300 shares at comdirect in 2021
        {
            "id": str(uuid4()),
            "account_id": cd_acct,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "institution_country": "DE",
            "trade_date": date(2021, 2, 22),
            "event_type": "sell",
            "isin": "IE0031442068",
            "name": "iShares Core S&P 500 Dist",
            "quantity": Decimal("300"),
            "unit_price": Decimal("30.00"),
            "gross_amount": Decimal("9000.00"),
            "fees": Decimal("10.00"),
            "settlement_currency": "EUR",
        },
    ]

    rep = compute_fifo_ledger(events, fx_lookup=lambda _c, d: (Decimal("1"), d))
    assert not rep.warnings
    assert not rep.open_positions
    sells = [e for e in rep.entries if e.kind == "sell"]
    assert len(sells) == 1
    assert sells[0].unmatched_qty == Decimal("0")
    assert sells[0].cost_basis_eur == Decimal("5311.80")  # 1305.90 + 4005.90
    assert sells[0].gain_loss_eur == Decimal("3678.20")  # 9000 - 10 - 5311.80
    assert [sl.lot_date for sl in sells[0].consumed_lots] == [
        date(2013, 12, 10),
        date(2016, 11, 15),
    ]


def test_detect_depot_transfer_candidates_avoids_multihop_false_positive() -> None:
    fl_acct = str(uuid4())
    cd_acct = str(uuid4())
    tr_acct = str(uuid4())

    # Before Flatex -> comdirect is confirmed:
    # - Flatex holds IE0031442068 (300), DE0006289499 (500), US4642872000 (100)
    # - comdirect has: unpaired transfer_in IE0031442068 (300 on 2020-01-13) + later sell,
    #   paired transfer_out DE0006289499 (500 on 2022-09-07) -> Trade Republic,
    #   and broker snapshot US4642872000 (100)
    # - Trade Republic has paired transfer_in DE0006289499 (500 on 2022-09-08) + sell (500)
    events = [
        {
            "id": str(uuid4()),
            "account_id": fl_acct,
            "account_alias": "flatex_depot",
            "provider": "flatex",
            "institution_country": "DE",
            "trade_date": date(2016, 5, 1),
            "event_type": "buy",
            "isin": "IE0031442068",
            "name": "Example S&P 500 Dist",
            "quantity": Decimal("300"),
            "gross_amount": Decimal("6000.00"),
            "fees": Decimal("5.90"),
            "settlement_currency": "EUR",
        },
        {
            "id": str(uuid4()),
            "account_id": fl_acct,
            "account_alias": "flatex_depot",
            "provider": "flatex",
            "institution_country": "DE",
            "trade_date": date(2017, 6, 1),
            "event_type": "buy",
            "isin": "DE0006289499",
            "name": "Example Gov Bond ETF",
            "quantity": Decimal("500"),
            "gross_amount": Decimal("70000.00"),
            "fees": Decimal("5.90"),
            "settlement_currency": "EUR",
        },
        {
            "id": str(uuid4()),
            "account_id": fl_acct,
            "account_alias": "flatex_depot",
            "provider": "flatex",
            "institution_country": "DE",
            "trade_date": date(2018, 7, 1),
            "event_type": "buy",
            "isin": "US4642872000",
            "name": "Example US S&P 500",
            "quantity": Decimal("100"),
            "gross_amount": Decimal("20000.00"),
            "fees": Decimal("5.90"),
            "settlement_currency": "EUR",
        },
        # comdirect unpaired transfer_in PDF + sell
        {
            "id": str(uuid4()),
            "account_id": cd_acct,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "institution_country": "DE",
            "trade_date": date(2020, 1, 13),
            "event_type": "transfer_in",
            "isin": "IE0031442068",
            "name": "Example S&P 500 Dist",
            "quantity": Decimal("300"),
            "settlement_currency": "EUR",
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": str(uuid4()),
            "account_id": cd_acct,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "institution_country": "DE",
            "trade_date": date(2021, 2, 22),
            "event_type": "sell",
            "isin": "IE0031442068",
            "name": "Example S&P 500 Dist",
            "quantity": Decimal("300"),
            "gross_amount": Decimal("9000.00"),
            "fees": Decimal("10.00"),
            "settlement_currency": "EUR",
        },
        # comdirect -> Trade Republic paired transfer of DE0006289499
        {
            "id": str(uuid4()),
            "account_id": cd_acct,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "institution_country": "DE",
            "trade_date": date(2022, 9, 7),
            "event_type": "transfer_out",
            "isin": "DE0006289499",
            "name": "Example Gov Bond ETF",
            "quantity": Decimal("500"),
            "settlement_currency": "EUR",
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": str(uuid4()),
            "account_id": tr_acct,
            "account_alias": "trade_republic_depot",
            "provider": "trade_republic",
            "institution_country": "DE",
            "trade_date": date(2022, 9, 8),
            "event_type": "transfer_in",
            "isin": "DE0006289499",
            "name": "Example Gov Bond ETF",
            "quantity": Decimal("500"),
            "settlement_currency": "EUR",
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": str(uuid4()),
            "account_id": tr_acct,
            "account_alias": "trade_republic_depot",
            "provider": "trade_republic",
            "institution_country": "DE",
            "trade_date": date(2022, 9, 12),
            "event_type": "sell",
            "isin": "DE0006289499",
            "name": "Example Gov Bond ETF",
            "quantity": Decimal("500"),
            "gross_amount": Decimal("65000.00"),
            "fees": Decimal("1.00"),
            "settlement_currency": "EUR",
        },
    ]
    latest_positions = [
        {
            "account_id": cd_acct,
            "account_alias": "comdirect_depot",
            "provider": "comdirect",
            "security_key": "US4642872000",
            "isin": "US4642872000",
            "name": "Example US S&P 500",
            "quantity": Decimal("100"),
            "currency": "EUR",
        }
    ]

    rep = compute_fifo_ledger(
        events,
        fx_lookup=lambda _c, d: (Decimal("1"), d),
        latest_positions=latest_positions,
    )
    # Must detect ONLY flatex -> comdirect (all 3 securities) and NOT flatex -> trade_republic!
    assert len(rep.depot_transfer_candidates) == 1
    cand = rep.depot_transfer_candidates[0]
    assert cand.source_account_id == fl_acct
    assert cand.target_account_id == cd_acct
    assert cand.suggested_date == date(2020, 1, 13)
    assert cand.matched_securities == ["DE0006289499", "IE0031442068", "US4642872000"]
    assert cand.total_source_open_count == 3
    assert cand.total_cost_basis_eur == Decimal("96017.70")

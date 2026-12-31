"""Unit tests for transaction channel classification (Online / Offline POS / Direct Debit)."""

from __future__ import annotations

import pytest

from app.ledger.channel import TX_CHANNEL_SQL, VALID_TX_CHANNELS, classify_tx_channel


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        # Online e-commerce, subscriptions, app stores, PayPal, and receipt-backed transactions
        ({"counterparty_name": "AMZN Mktp DE", "description": "Order"}, "online"),
        (
            {
                "counterparty_name": "Some Local Merchant",
                "account_provider": "paypal",
                "description": "Payment",
            },
            "online",
        ),
        ({"counterparty_name": "Klarna Bank AB", "description": "Purchase"}, "online"),
        ({"counterparty_name": "Netflix.com", "description": "VISA Debitkartenumsatz"}, "online"),
        (
            {"counterparty_name": "WHOOP/WHOOP.COM", "description": "VISA Debitkartenumsatz"},
            "online",
        ),
        ({"counterparty_name": "DocMorris NV", "description": "Online Pharmacy"}, "online"),
        (
            {"counterparty_name": "Max Huber", "description": "Kursgebühr Lastschrift"},
            "bank_debit",
        ),
        (
            {
                "counterparty_name": "Rundfunk ARD ZDF",
                "description": "Aenderungen: www.rundfunkbeitrag.de",
            },
            "bank_debit",
        ),
        (
            {
                "counterparty_name": "Vodafone GmbH 09/2026",
                "description": "Ihre Rechnung online bei www.vodafone.de/meink abel",
            },
            "bank_debit",
        ),
        (
            {
                "counterparty_name": "TOKYO DISNEY RESORT",
                "account_type": "credit_card",
                "description": "Betrag: -3200,00 JPY",
            },
            "offline",
        ),
        (
            {
                "counterparty_name": "DEUTSCHE KREDITBANK AG",
                "counterparty_iban": "DE00123456780000000000",
                "description": "Zahl.System VISA Debit — KARTENZAHLUNG",
            },
            "offline",
        ),
        (
            {
                "counterparty_name": "Acme Boutique",
                "description": "Card purchase",
                "has_evidence": True,
            },
            "online",
        ),
        # Offline POS: supermarkets, bakeries, pharmacies, Girocard terminals, dining, fuel, ATMs
        ({"counterparty_name": "REWE Markt GmbH", "description": "Kartenzahlung"}, "offline"),
        ({"counterparty_name": "DM.DROGERIE.SAGT.DANKE/City", "description": ""}, "offline"),
        ({"counterparty_name": "Sonnen-Apotheke", "description": "Kartenzahlung"}, "offline"),
        (
            {"counterparty_name": "Backstube GmbH", "description": "VISA Debitkartenumsatz"},
            "offline",
        ),
        ({"counterparty_name": "Shop X", "description": "GIR 69012345//BERLIN/DE"}, "offline"),
        ({"counterparty_name": "Shell Station", "description": "Kartenzahlung"}, "offline"),
        (
            {"counterparty_name": "Local Bistro", "account_type": "credit_card", "description": ""},
            "offline",
        ),
        # Direct Debit / Bank Transfers / Brokerage / Salary / Utilities / Insurance
        (
            {"counterparty_name": "Employer GmbH", "description": "Lohn / Gehalt"},
            "bank_debit",
        ),
        (
            {"counterparty_name": "Stadtwerke GmbH", "description": "Lastschrift Abschlag Strom"},
            "bank_debit",
        ),
        (
            {
                "counterparty_name": "Transfer",
                "flow_types": {"transfer_internal"},
                "has_evidence": True,
            },
            "bank_debit",
        ),
        (
            {"counterparty_name": "ETF Buy", "account_type": "brokerage", "description": "Buy"},
            "bank_debit",
        ),
        (
            {
                "counterparty_name": "Landlord",
                "counterparty_iban": "DE00123456780000000000",
                "account_type": "checking",
            },
            "bank_debit",
        ),
    ],
)
def test_classify_tx_channel(kwargs: dict[str, object], expected: str) -> None:
    assert classify_tx_channel(**kwargs) == expected  # type: ignore[arg-type]


def test_tx_channel_sql_has_no_raw_percent_placeholders() -> None:
    """TX_CHANNEL_SQL must have zero '%' and use PostgreSQL \\y word boundaries (never \\b)."""
    assert "%" not in TX_CHANNEL_SQL
    assert r"\b" not in TX_CHANNEL_SQL
    assert r"\y" in TX_CHANNEL_SQL
    assert {"online", "offline", "bank_debit"} == set(VALID_TX_CHANNELS)

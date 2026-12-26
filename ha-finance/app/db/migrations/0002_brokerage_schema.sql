-- Phase 2 Brokerage Schema (Pure Standard PostgreSQL, forward-only)
-- Immutable holdings snapshots, security/corporate-action events, and German/US tax lines.
-- Written strictly by ha_finance_ingestor (deterministic API & PDF parsers); SELECT-only for agent.

CREATE TABLE IF NOT EXISTS finance.position_snapshots (
    captured_at TIMESTAMPTZ NOT NULL,
    account_id UUID NOT NULL REFERENCES finance.accounts(id) ON DELETE CASCADE,
    security_key TEXT NOT NULL,
    isin TEXT,
    wkn TEXT,
    ticker TEXT,
    name TEXT NOT NULL,
    quantity NUMERIC(20, 8) NOT NULL,
    unit_price NUMERIC(18, 6),
    market_value NUMERIC(18, 4),
    cost_basis NUMERIC(18, 4),
    currency CHAR(3) NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (captured_at, account_id, security_key, source)
);

CREATE INDEX IF NOT EXISTS idx_position_snapshots_account_time
    ON finance.position_snapshots (account_id, captured_at DESC);

CREATE TABLE IF NOT EXISTS finance.brokerage_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES finance.accounts(id) ON DELETE CASCADE,
    cash_transaction_id UUID REFERENCES finance.transactions(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'buy',
            'sell',
            'dividend',
            'distribution',
            'interest',
            'vorabpauschale',
            'tax_adjustment',
            'split',
            'spinoff',
            'merger',
            'transfer_in',
            'transfer_out',
            'fee',
            'fx_conversion'
        )
    ),
    isin TEXT,
    wkn TEXT,
    ticker TEXT,
    name TEXT,
    quantity NUMERIC(20, 8),
    unit_price NUMERIC(18, 6),
    gross_amount NUMERIC(18, 4),
    net_amount NUMERIC(18, 4),
    fees NUMERIC(18, 4),
    trade_currency CHAR(3),
    settlement_currency CHAR(3) NOT NULL,
    fx_rate NUMERIC(18, 8),
    trade_date DATE NOT NULL,
    settlement_date DATE,
    tax_year SMALLINT NOT NULL,
    realized_gain_loss NUMERIC(18, 4),
    dedup_key TEXT NOT NULL,
    raw_payload_id UUID REFERENCES finance.raw_payloads(id) ON DELETE SET NULL,
    source_doc_key TEXT,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, dedup_key)
);

CREATE INDEX IF NOT EXISTS idx_brokerage_events_account_date
    ON finance.brokerage_events (account_id, trade_date DESC);

CREATE INDEX IF NOT EXISTS idx_brokerage_events_tax_year
    ON finance.brokerage_events (tax_year, event_type);

CREATE TABLE IF NOT EXISTS finance.brokerage_tax_lines (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    brokerage_event_id UUID NOT NULL REFERENCES finance.brokerage_events(id) ON DELETE CASCADE,
    tax_type TEXT NOT NULL CHECK (
        tax_type IN (
            'withholding_tax',
            'capital_gains_tax',
            'solidarity_surcharge',
            'church_tax',
            'vorabpauschale_tax',
            'tax_refund',
            'exemption_used',
            'loss_pool_delta'
        )
    ),
    jurisdiction CHAR(2) NOT NULL,
    amount NUMERIC(18, 4) NOT NULL,
    currency CHAR(3) NOT NULL,
    taxable_base NUMERIC(18, 4),
    rate NUMERIC(8, 6),
    teilfreistellung_rate NUMERIC(8, 6)
);

CREATE INDEX IF NOT EXISTS idx_brokerage_tax_lines_event
    ON finance.brokerage_tax_lines (brokerage_event_id);

CREATE OR REPLACE VIEW finance.v_latest_positions AS
WITH latest_ts AS (
    SELECT account_id, MAX(captured_at) AS max_captured_at
    FROM finance.position_snapshots
    GROUP BY account_id
)
SELECT
    p.captured_at,
    p.account_id,
    a.alias AS account_alias,
    a.institution_name,
    p.security_key,
    p.isin,
    p.wkn,
    p.ticker,
    p.name,
    p.quantity,
    p.unit_price,
    p.market_value,
    p.cost_basis,
    p.currency,
    p.source
FROM finance.position_snapshots p
JOIN latest_ts lt
  ON lt.account_id = p.account_id
 AND lt.max_captured_at = p.captured_at
JOIN finance.accounts a ON a.id = p.account_id
WHERE a.is_tracked = true
ORDER BY a.alias ASC, p.market_value DESC NULLS LAST, p.security_key ASC;

CREATE OR REPLACE VIEW finance.v_tax_summary_annual AS
SELECT
    be.tax_year,
    tl.jurisdiction,
    tl.tax_type,
    tl.currency,
    be.account_id,
    a.alias AS account_alias,
    SUM(tl.amount) AS total_tax_amount,
    SUM(COALESCE(tl.taxable_base, 0)) AS total_taxable_base,
    COUNT(*) AS line_count
FROM finance.brokerage_tax_lines tl
JOIN finance.brokerage_events be ON be.id = tl.brokerage_event_id
JOIN finance.accounts a ON a.id = be.account_id
GROUP BY 1, 2, 3, 4, 5, 6
ORDER BY be.tax_year DESC, tl.jurisdiction ASC, tl.tax_type ASC;

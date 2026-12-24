-- Pure-PostgreSQL Phase 1 schema, analytical views, and least-privilege dual-role grants.
-- Executed forward-only inside a transaction by app.db.migrate using ha_finance_ingestor.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.schemata WHERE schema_name = 'finance'
    ) THEN
        CREATE SCHEMA finance;
    END IF;
END
$$;

-- --- 1. Core immutable financial facts & sync audit ---

CREATE TABLE finance.accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider TEXT NOT NULL,
    institution_name TEXT NOT NULL,
    institution_country CHAR(2),
    external_id TEXT NOT NULL,
    alias TEXT NOT NULL,
    account_type TEXT NOT NULL CHECK (
        account_type IN (
            'checking', 'savings', 'credit_card', 'payment',
            'brokerage', 'untracked_own'
        )
    ),
    currency CHAR(3) NOT NULL,
    is_tracked BOOLEAN NOT NULL DEFAULT true,
    is_active BOOLEAN NOT NULL DEFAULT true,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, institution_name, external_id)
);
CREATE INDEX idx_accounts_type ON finance.accounts (account_type);
CREATE INDEX idx_accounts_tracked ON finance.accounts (is_tracked);

CREATE TABLE finance.sync_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider TEXT NOT NULL,
    account_id UUID REFERENCES finance.accounts(id),
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    status TEXT NOT NULL CHECK (status IN ('running', 'ok', 'auth_required', 'error')),
    fetched_count INTEGER NOT NULL DEFAULT 0,
    inserted_count INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT
);
CREATE INDEX idx_sync_runs_provider_started
    ON finance.sync_runs (provider, started_at DESC);

CREATE TABLE finance.raw_payloads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    external_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload JSONB NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, entity_type, external_id, payload_sha256)
);

CREATE TABLE finance.transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES finance.accounts(id),
    booked_at TIMESTAMPTZ NOT NULL,
    value_date DATE,
    amount NUMERIC(18, 4) NOT NULL,
    currency CHAR(3) NOT NULL,
    status TEXT NOT NULL DEFAULT 'booked' CHECK (status IN ('booked', 'pending')),
    counterparty_name TEXT,
    counterparty_iban TEXT,
    description TEXT NOT NULL DEFAULT '',
    merchant_raw TEXT,
    dedup_key TEXT NOT NULL,
    raw_payload_id UUID REFERENCES finance.raw_payloads(id),
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, dedup_key)
);
CREATE INDEX idx_transactions_booked_at ON finance.transactions (booked_at DESC);
CREATE INDEX idx_transactions_account_booked
    ON finance.transactions (account_id, booked_at DESC);
CREATE INDEX idx_transactions_amount ON finance.transactions (amount);

-- --- 2. Append-only timeline tables (pure PostgreSQL, B-tree indexed) ---

CREATE TABLE finance.balance_snapshots (
    captured_at TIMESTAMPTZ NOT NULL,
    account_id UUID NOT NULL REFERENCES finance.accounts(id),
    balance NUMERIC(18, 4) NOT NULL,
    available_balance NUMERIC(18, 4),
    currency CHAR(3) NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (captured_at, account_id, source)
);
CREATE INDEX idx_balance_snapshots_account_time
    ON finance.balance_snapshots (account_id, captured_at DESC);

CREATE TABLE finance.fx_rates (
    rate_date DATE NOT NULL,
    base_currency CHAR(3) NOT NULL,
    quote_currency CHAR(3) NOT NULL,
    rate NUMERIC(18, 8) NOT NULL CHECK (rate > 0),
    source TEXT NOT NULL DEFAULT 'ecb',
    PRIMARY KEY (rate_date, base_currency, quote_currency)
);
CREATE INDEX idx_fx_rates_pair_date
    ON finance.fx_rates (base_currency, quote_currency, rate_date DESC);

-- --- 3. Agent-managed arbitrary taxonomy, splits, transfers, audit & evidence links ---

CREATE TABLE finance.categories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    parent_id UUID REFERENCES finance.categories(id),
    default_flow_type TEXT CHECK (
        default_flow_type IS NULL OR default_flow_type IN (
            'expense', 'income', 'transfer_internal', 'transfer_own_untracked',
            'investment_flow', 'refund_offset', 'fee_tax', 'adjustment'
        )
    ),
    is_archived BOOLEAN NOT NULL DEFAULT false,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (parent_id IS NULL OR parent_id <> id)
);
CREATE INDEX idx_categories_parent ON finance.categories (parent_id);

CREATE TABLE finance.transaction_allocations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    transaction_id UUID NOT NULL REFERENCES finance.transactions(id),
    amount NUMERIC(18, 4) NOT NULL,
    flow_type TEXT NOT NULL CHECK (
        flow_type IN (
            'expense', 'income', 'transfer_internal', 'transfer_own_untracked',
            'investment_flow', 'refund_offset', 'fee_tax', 'adjustment'
        )
    ),
    category_id UUID REFERENCES finance.categories(id),
    transfer_group_id UUID,
    counterparty_account_id UUID REFERENCES finance.accounts(id),
    tags TEXT[] NOT NULL DEFAULT '{}'::text[],
    note TEXT,
    evidence_keys TEXT[] NOT NULL DEFAULT '{}'::text[],
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    classified_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    classified_by TEXT NOT NULL DEFAULT 'agent'
);
CREATE INDEX idx_allocations_tx ON finance.transaction_allocations (transaction_id);
CREATE INDEX idx_allocations_category ON finance.transaction_allocations (category_id);
CREATE INDEX idx_allocations_flow_type ON finance.transaction_allocations (flow_type);
CREATE INDEX idx_allocations_transfer_group
    ON finance.transaction_allocations (transfer_group_id)
    WHERE transfer_group_id IS NOT NULL;
CREATE INDEX idx_allocations_tags ON finance.transaction_allocations USING GIN (tags);

CREATE TABLE finance.classification_audit (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    batch_id UUID NOT NULL,
    transaction_id UUID NOT NULL REFERENCES finance.transactions(id),
    previous_allocations JSONB NOT NULL DEFAULT '[]'::jsonb,
    new_allocations JSONB NOT NULL DEFAULT '[]'::jsonb,
    actor TEXT NOT NULL,
    batch_reason TEXT NOT NULL DEFAULT '',
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_classification_audit_batch
    ON finance.classification_audit (batch_id);
CREATE INDEX idx_classification_audit_tx
    ON finance.classification_audit (transaction_id, changed_at DESC);

CREATE TABLE finance.evidence_links (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    transaction_id UUID NOT NULL REFERENCES finance.transactions(id),
    evidence_key TEXT NOT NULL,
    source_account TEXT NOT NULL,
    match_method TEXT NOT NULL CHECK (match_method IN ('deterministic', 'agent_search')),
    matched_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (transaction_id, evidence_key)
);
CREATE INDEX idx_evidence_links_tx ON finance.evidence_links (transaction_id);

-- --- 4. Analytical SQL views (pure PostgreSQL, UTC dates, NULL on missing FX) ---

CREATE OR REPLACE VIEW finance.v_category_paths AS
WITH RECURSIVE tree AS (
    SELECT
        c.id,
        c.slug,
        c.name,
        c.parent_id,
        c.default_flow_type,
        c.is_archived,
        0 AS depth,
        c.name AS full_path,
        ARRAY[c.slug] AS slug_path,
        ARRAY[c.id] AS id_path
    FROM finance.categories c
    WHERE c.parent_id IS NULL
    UNION ALL
    SELECT
        c.id,
        c.slug,
        c.name,
        c.parent_id,
        c.default_flow_type,
        c.is_archived,
        t.depth + 1,
        t.full_path || ' > ' || c.name,
        t.slug_path || c.slug,
        t.id_path || c.id
    FROM finance.categories c
    JOIN tree t ON c.parent_id = t.id
    WHERE NOT (c.id = ANY(t.id_path))
      AND t.depth < 64
)
SELECT * FROM tree;

CREATE OR REPLACE VIEW finance.v_spending_clean AS
SELECT
    t.id AS transaction_id,
    t.booked_at,
    t.account_id,
    a.alias AS account_alias,
    al.id AS allocation_id,
    al.amount,
    t.currency,
    CASE
        WHEN t.currency = 'EUR' THEN al.amount
        ELSE ROUND(
            al.amount * COALESCE(
                (
                    SELECT fx.rate
                    FROM finance.fx_rates fx
                    WHERE fx.base_currency = t.currency
                      AND fx.quote_currency = 'EUR'
                      AND fx.rate_date <= (t.booked_at AT TIME ZONE 'UTC')::date
                    ORDER BY fx.rate_date DESC
                    LIMIT 1
                ),
                (
                    SELECT (1.0 / fx.rate)
                    FROM finance.fx_rates fx
                    WHERE fx.base_currency = 'EUR'
                      AND fx.quote_currency = t.currency
                      AND fx.rate_date <= (t.booked_at AT TIME ZONE 'UTC')::date
                    ORDER BY fx.rate_date DESC
                    LIMIT 1
                )
            ),
            4
        )
    END AS amount_eur,
    al.category_id,
    cp.slug AS category_slug,
    cp.full_path AS category_path,
    al.tags,
    al.note,
    t.counterparty_name,
    t.description
FROM finance.transaction_allocations al
JOIN finance.transactions t ON t.id = al.transaction_id
JOIN finance.accounts a ON a.id = t.account_id
LEFT JOIN finance.v_category_paths cp ON cp.id = al.category_id
WHERE al.flow_type = 'expense'
  AND t.status = 'booked';

CREATE OR REPLACE VIEW finance.v_cashflow_by_flow_type AS
SELECT
    date_trunc('month', t.booked_at AT TIME ZONE 'UTC') AS month,
    al.flow_type,
    t.currency,
    COALESCE(cp.full_path, 'Uncategorized') AS category_path,
    SUM(al.amount) AS total_amount,
    COUNT(*) AS allocation_count
FROM finance.transaction_allocations al
JOIN finance.transactions t ON t.id = al.transaction_id
LEFT JOIN finance.v_category_paths cp ON cp.id = al.category_id
WHERE t.status = 'booked'
GROUP BY 1, 2, 3, 4;

CREATE OR REPLACE VIEW finance.v_net_worth_daily AS
WITH bounds AS (
    SELECT
        MIN((captured_at AT TIME ZONE 'UTC')::date) AS min_day,
        MAX((captured_at AT TIME ZONE 'UTC')::date) AS max_day
    FROM finance.balance_snapshots
),
days AS (
    SELECT generate_series(b.min_day, b.max_day, INTERVAL '1 day')::date AS day
    FROM bounds b
    WHERE b.min_day IS NOT NULL
),
latest_per_account AS (
    SELECT
        d.day,
        a.id AS account_id,
        bs.currency,
        bs.balance,
        CASE
            WHEN bs.currency = 'EUR' THEN bs.balance
            ELSE ROUND(
                bs.balance * COALESCE(
                    (
                        SELECT fx.rate
                        FROM finance.fx_rates fx
                        WHERE fx.base_currency = bs.currency
                          AND fx.quote_currency = 'EUR'
                          AND fx.rate_date <= d.day
                        ORDER BY fx.rate_date DESC
                        LIMIT 1
                    ),
                    (
                        SELECT (1.0 / fx.rate)
                        FROM finance.fx_rates fx
                        WHERE fx.base_currency = 'EUR'
                          AND fx.quote_currency = bs.currency
                          AND fx.rate_date <= d.day
                        ORDER BY fx.rate_date DESC
                        LIMIT 1
                    )
                ),
                4
            )
        END AS balance_eur
    FROM days d
    CROSS JOIN finance.accounts a
    JOIN LATERAL (
        SELECT s.balance, s.currency
        FROM finance.balance_snapshots s
        WHERE s.account_id = a.id
          AND (s.captured_at AT TIME ZONE 'UTC')::date <= d.day
        ORDER BY s.captured_at DESC
        LIMIT 1
    ) bs ON true
    WHERE a.is_tracked = true
)
SELECT
    l.day,
    CASE
        WHEN COUNT(*) FILTER (WHERE l.balance_eur IS NULL) > 0 THEN NULL
        ELSE SUM(l.balance_eur)
    END AS total_cash_eur,
    COUNT(*) AS account_count,
    COUNT(*) FILTER (WHERE l.balance_eur IS NULL) AS missing_fx_accounts
FROM latest_per_account l
GROUP BY l.day
ORDER BY l.day ASC;

CREATE OR REPLACE VIEW finance.v_unclassified_transactions AS
SELECT
    t.id,
    t.account_id,
    a.alias AS account_alias,
    t.booked_at,
    t.amount,
    t.currency,
    t.status,
    t.counterparty_name,
    t.description,
    t.merchant_raw
FROM finance.transactions t
JOIN finance.accounts a ON a.id = t.account_id
WHERE t.status = 'booked'
  AND NOT EXISTS (
      SELECT 1
      FROM finance.transaction_allocations al
      WHERE al.transaction_id = t.id
  );

-- --- 5. Strict least-privilege grants & fail-closed triggers ---
-- Note: sync_runs and raw_payloads are intentionally NOT granted to ha_finance_agent_api.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ha_finance_agent_api') THEN
        GRANT USAGE ON SCHEMA finance TO ha_finance_agent_api;

        -- Read-only on financial facts & analytical views
        GRANT SELECT ON
            finance.accounts,
            finance.transactions,
            finance.balance_snapshots,
            finance.fx_rates,
            finance.v_category_paths,
            finance.v_spending_clean,
            finance.v_cashflow_by_flow_type,
            finance.v_net_worth_daily,
            finance.v_unclassified_transactions
        TO ha_finance_agent_api;

        -- Agent-managed classification & evidence-link tables
        GRANT SELECT, INSERT, UPDATE ON finance.categories TO ha_finance_agent_api;
        GRANT SELECT, INSERT, UPDATE, DELETE ON finance.transaction_allocations
            TO ha_finance_agent_api;
        GRANT SELECT, INSERT ON finance.classification_audit TO ha_finance_agent_api;
        GRANT SELECT, INSERT ON finance.evidence_links TO ha_finance_agent_api;

        -- Allow untracked_own pseudo-accounts only (enforced fail-closed by trigger below)
        GRANT INSERT, UPDATE ON finance.accounts TO ha_finance_agent_api;
    END IF;
END
$$;

-- Fail-closed DB trigger: ANY non-ingestor role may ONLY insert/update untracked_own rows
CREATE OR REPLACE FUNCTION finance.guard_agent_accounts_mutation()
RETURNS TRIGGER AS $$
BEGIN
    IF current_user <> 'ha_finance_ingestor' THEN
        IF NEW.provider <> 'untracked'
           OR NEW.account_type <> 'untracked_own'
           OR NEW.is_tracked IS TRUE THEN
            RAISE EXCEPTION 'non-ingestor roles may only manage untracked_own accounts';
        END IF;
        IF TG_OP = 'UPDATE' AND (
            OLD.provider <> 'untracked'
            OR OLD.account_type <> 'untracked_own'
            OR OLD.is_tracked IS TRUE
        ) THEN
            RAISE EXCEPTION 'non-ingestor roles cannot modify tracked accounts';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_guard_agent_accounts
    BEFORE INSERT OR UPDATE ON finance.accounts
    FOR EACH ROW
    EXECUTE FUNCTION finance.guard_agent_accounts_mutation();

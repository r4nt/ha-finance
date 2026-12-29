-- Migration 0005: Multi-source account linking (IBAN / credit card / manual merge)
-- Maps multiple upstream provider account handles (Enable Banking UIDs, FinTS IBANs/cards,
-- replaced credit card numbers, etc.) onto one canonical finance.accounts row.
-- Intentionally NOT granted to ha_finance_agent_api so raw IBANs stay ingestor-only.

CREATE TABLE finance.account_sources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES finance.accounts(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    institution_name TEXT NOT NULL,
    external_id TEXT NOT NULL,
    iban TEXT,
    card_last4 TEXT,
    source_alias TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, institution_name, external_id)
);

CREATE INDEX idx_account_sources_account ON finance.account_sources (account_id);
CREATE INDEX idx_account_sources_iban
    ON finance.account_sources (iban)
    WHERE iban IS NOT NULL;
CREATE INDEX idx_account_sources_card
    ON finance.account_sources (card_last4)
    WHERE card_last4 IS NOT NULL;

-- Backfill existing tracked accounts into finance.account_sources idempotently.
INSERT INTO finance.account_sources (
    account_id, provider, institution_name, external_id, iban, card_last4, source_alias
)
SELECT
    a.id,
    a.provider,
    a.institution_name,
    a.external_id,
    CASE
        WHEN a.metadata->>'iban' ~ '^[A-Za-z]{2}[0-9]{2}[A-Za-z0-9]{10,30}$'
            THEN UPPER(REGEXP_REPLACE(a.metadata->>'iban', '\s+', '', 'g'))
        WHEN a.external_id ~ '^[A-Za-z]{2}[0-9]{2}[A-Za-z0-9]{10,30}$'
            THEN UPPER(a.external_id)
        ELSE NULL
    END,
    CASE
        WHEN a.account_type = 'credit_card' AND a.external_id ~ '([0-9]{4})$'
            THEN substring(a.external_id from '([0-9]{4})$')
        WHEN a.account_type = 'credit_card' AND a.alias ~ '([0-9]{4})\)?$'
            THEN substring(a.alias from '([0-9]{4})\)?$')
        ELSE NULL
    END,
    a.alias
FROM finance.accounts a
WHERE a.is_tracked = true
ON CONFLICT (provider, institution_name, external_id) DO NOTHING;

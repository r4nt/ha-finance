-- Phase 4 Deterministic Classification Rules Schema (Pure Standard PostgreSQL, forward-only)
-- Priority-ordered static rules for repeatable, zero-LLM matching of income, brokerage flows,
-- fees, and recurring merchants — managed by both the Ingress UI and the AI Agent API.

CREATE TABLE IF NOT EXISTS finance.classification_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    priority INT NOT NULL DEFAULT 100 CHECK (priority >= 1 AND priority <= 10000),
    enabled BOOLEAN NOT NULL DEFAULT true,
    is_builtin BOOLEAN NOT NULL DEFAULT false,
    account_id UUID REFERENCES finance.accounts(id) ON DELETE CASCADE,
    provider TEXT,
    account_type TEXT CHECK (
        account_type IS NULL OR account_type IN (
            'checking', 'savings', 'credit_card', 'payment', 'brokerage', 'untracked_own'
        )
    ),
    direction TEXT NOT NULL DEFAULT 'any' CHECK (direction IN ('any', 'in', 'out')),
    currency CHAR(3),
    min_amount NUMERIC(18, 4) CHECK (min_amount IS NULL OR min_amount >= 0),
    max_amount NUMERIC(18, 4) CHECK (max_amount IS NULL OR max_amount >= 0),
    counterparty_regex TEXT,
    description_regex TEXT,
    full_text_regex TEXT,
    flow_type TEXT NOT NULL CHECK (
        flow_type IN (
            'expense', 'income', 'transfer_internal', 'transfer_own_untracked',
            'investment_flow', 'refund_offset', 'fee_tax', 'adjustment'
        )
    ),
    category_id UUID REFERENCES finance.categories(id) ON DELETE SET NULL,
    tags TEXT[] NOT NULL DEFAULT '{}'::text[],
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (min_amount IS NULL OR max_amount IS NULL OR max_amount >= min_amount)
);

CREATE INDEX IF NOT EXISTS idx_classification_rules_priority
    ON finance.classification_rules (enabled, priority ASC, slug ASC);

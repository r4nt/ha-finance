-- Phase 3 First-Class Trips / Vacations Schema (Pure Standard PostgreSQL, forward-only)
-- Orthogonal trip/event dimension on transaction_allocations so cross-year bookings,
-- pre-payments, on-trip spend, and post-trip refunds roll up into true per-trip,
-- multi-year subcategory, and clustered vacation analytics.

CREATE TABLE IF NOT EXISTS finance.trips (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    start_date DATE NOT NULL,
    end_date DATE NOT NULL,
    destination TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    trip_type TEXT NOT NULL DEFAULT '',
    travelers_count SMALLINT NOT NULL DEFAULT 1 CHECK (travelers_count >= 1 AND travelers_count <= 50),
    tags TEXT[] NOT NULL DEFAULT '{}'::text[],
    notes TEXT NOT NULL DEFAULT '',
    is_archived BOOLEAN NOT NULL DEFAULT false,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (end_date >= start_date)
);

CREATE INDEX IF NOT EXISTS idx_trips_start_date ON finance.trips (start_date DESC);
CREATE INDEX IF NOT EXISTS idx_trips_trip_type ON finance.trips (trip_type) WHERE trip_type <> '';
CREATE INDEX IF NOT EXISTS idx_trips_region ON finance.trips (region) WHERE region <> '';
CREATE INDEX IF NOT EXISTS idx_trips_tags ON finance.trips USING GIN (tags);

ALTER TABLE finance.transaction_allocations
    ADD COLUMN IF NOT EXISTS trip_id UUID REFERENCES finance.trips(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_allocations_trip
    ON finance.transaction_allocations (trip_id)
    WHERE trip_id IS NOT NULL;

CREATE OR REPLACE VIEW finance.v_trip_spending AS
SELECT
    tr.id AS trip_id,
    tr.slug AS trip_slug,
    tr.name AS trip_name,
    tr.start_date,
    tr.end_date,
    (tr.end_date - tr.start_date + 1) AS duration_days,
    EXTRACT(YEAR FROM tr.start_date)::int AS trip_year,
    EXTRACT(YEAR FROM (t.booked_at AT TIME ZONE 'UTC'))::int AS payment_year,
    tr.destination,
    tr.country,
    tr.region,
    tr.trip_type,
    tr.travelers_count,
    tr.tags AS trip_tags,
    t.id AS transaction_id,
    t.booked_at,
    t.account_id,
    a.alias AS account_alias,
    t.counterparty_name,
    t.description,
    t.currency,
    al.id AS allocation_id,
    al.amount,
    al.flow_type,
    al.category_id,
    COALESCE(cp.name, al.flow_type) AS category_name,
    COALESCE(cp.full_path, al.flow_type) AS category_path,
    al.tags AS allocation_tags,
    al.note AS allocation_note
FROM finance.transaction_allocations al
JOIN finance.trips tr ON tr.id = al.trip_id
JOIN finance.transactions t ON t.id = al.transaction_id
JOIN finance.accounts a ON a.id = t.account_id
LEFT JOIN finance.v_category_paths cp ON cp.id = al.category_id
WHERE tr.is_archived = false;

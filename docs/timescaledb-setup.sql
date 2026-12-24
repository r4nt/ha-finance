-- One-time setup script for the dedicated 'finance' database on your existing
-- Home Assistant PostgreSQL server (e.g., Expaso TimescaleDB Add-on).
--
-- Prerequisites in Expaso TimescaleDB Add-on configuration:
--   databases:
--     - homeassistant
--     - finance
--   (Pure standard PostgreSQL — no TimescaleDB extension is required on 'finance'!)
--
-- Connect as the postgres superuser to the 'finance' database and run this script
-- after replacing the two placeholder passwords with strong random secrets.
--
-- Security model:
--   * Neither role has ANY access to the 'homeassistant' database.
--   * ha_finance_ingestor: owns schema migrations and writes immutable facts/time-series.
--   * ha_finance_agent_api: SELECT-only on facts/brokerage tables; INSERT/UPDATE ONLY on
--     agent-managed classification tables (categories, transaction_allocations,
--     classification_audit, and untracked_own accounts).

-- Pure standard PostgreSQL 13+ (gen_random_uuid() is built-in; zero extensions needed).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ha_finance_ingestor') THEN
        CREATE ROLE ha_finance_ingestor LOGIN PASSWORD 'change_me_ingestor';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ha_finance_agent_api') THEN
        CREATE ROLE ha_finance_agent_api LOGIN PASSWORD 'change_me_agent';
    END IF;
END
$$;

-- Lock down default PUBLIC privileges on this database
REVOKE ALL ON DATABASE finance FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- Recommended defense-in-depth on Home Assistant OS (run as superuser while
-- confirming your HA recorder DB user owns or has CONNECT on 'homeassistant'):
--   GRANT CONNECT ON DATABASE homeassistant TO homeassistant;
--   REVOKE ALL ON DATABASE homeassistant FROM PUBLIC;

-- Dedicated 'finance' schema inside the dedicated 'finance' database
CREATE SCHEMA IF NOT EXISTS finance AUTHORIZATION ha_finance_ingestor;

GRANT CONNECT ON DATABASE finance TO ha_finance_ingestor, ha_finance_agent_api;
GRANT ALL PRIVILEGES ON SCHEMA finance TO ha_finance_ingestor;
GRANT USAGE ON SCHEMA finance TO ha_finance_agent_api;

-- Ensure both roles default to the 'finance' schema first
ALTER ROLE ha_finance_ingestor IN DATABASE finance SET search_path = finance, public;
ALTER ROLE ha_finance_agent_api IN DATABASE finance SET search_path = finance, public;

-- Fine-grained per-table grants for ha_finance_agent_api are applied automatically
-- by Alembic migrations (see ha-finance/app/db/migrations/) so newly created tables
-- and views always inherit exact least-privilege permissions.

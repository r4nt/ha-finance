-- One-time role setup for your Home Assistant PostgreSQL server (e.g., Expaso TimescaleDB Add-on).
--
-- MINIMAL SETUP (recommended — ha-finance auto-creates the 'finance' database,
-- locks down PUBLIC access, creates the 'finance' schema, and applies all grants on first boot!):
--
--   Connect as the 'postgres' superuser to the 'postgres' database and run ONLY these two lines
--   (replacing the placeholder passwords with strong random secrets):
--
--     CREATE ROLE ha_finance_ingestor LOGIN CREATEDB PASSWORD 'change_me_ingestor';
--     CREATE ROLE ha_finance_agent_api LOGIN PASSWORD 'change_me_agent';
--
--   (Note: CREATEDB grants ZERO access to the 'homeassistant' database; it only allows
--   ha_finance_ingestor to create its own 'finance' database on first startup.)
--
-- Below is the idempotent version of this script (also used by docker-compose.dev.yml):

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ha_finance_ingestor') THEN
        CREATE ROLE ha_finance_ingestor LOGIN CREATEDB PASSWORD 'change_me_ingestor';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ha_finance_agent_api') THEN
        CREATE ROLE ha_finance_agent_api LOGIN PASSWORD 'change_me_agent';
    END IF;
END
$$;

-- If you already pre-created the 'finance' database (e.g. via docker-compose.dev.yml
-- or Expaso's databases: list), ensure ha_finance_ingestor owns the 'finance' schema:
DO $$
BEGIN
    IF current_database() = 'finance' THEN
        REVOKE ALL ON DATABASE finance FROM PUBLIC;
        REVOKE ALL ON SCHEMA public FROM PUBLIC;
        CREATE SCHEMA IF NOT EXISTS finance AUTHORIZATION ha_finance_ingestor;
        GRANT CONNECT ON DATABASE finance TO ha_finance_ingestor, ha_finance_agent_api;
        GRANT ALL PRIVILEGES ON SCHEMA finance TO ha_finance_ingestor;
        GRANT USAGE ON SCHEMA finance TO ha_finance_agent_api;
    END IF;
END
$$;

-- Optional extra hardening on Home Assistant OS (run as superuser):
-- 1. After first boot creates the 'finance' database, you may revoke CREATEDB:
--   ALTER ROLE ha_finance_ingestor NOCREATEDB;
-- 2. Confirm your HA recorder DB user owns or has CONNECT on 'homeassistant':
--   GRANT CONNECT ON DATABASE homeassistant TO homeassistant;
--   REVOKE ALL ON DATABASE homeassistant FROM PUBLIC;

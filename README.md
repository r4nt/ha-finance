# ha-finance

A **strictly read-only** Home Assistant App (Add-on) that ingests banking accounts, balances, and booked transactions into a dedicated PostgreSQL `finance` database and exposes a scoped **Agent REST + MCP API** for automated transaction classification, split allocations, internal/untracked transfer linking, and receipt cross-referencing via Gmail.

---

## Core Security Invariants

1. **Wire-Enforced Read-Only Ingestion**
   - **Direct FinTS 3.0 (`DKB`, `comdirect`):** `_ReadOnlyFinTSHTTPSConnection` connects only to hardcoded DKB/comdirect HTTPS endpoints, inspects every outbound HBCI segment (including `HNVSD` encrypted envelopes and `HKTAN` target segments) against a strict 16-segment read-only allowlist (`HKSPA`, `HKSAL`, `HKKAZ`, `HKCAZ`, plus dialog/TAN envelopes), blocks HTTP redirects, and enforces connect/read timeouts.
   - **Gmail Multi-Account Evidence:** Enforces exact `gmail.readonly` OAuth scope on token exchange and refresh, with GET-only Gmail API calls and zero SMTP/send/modify capability.
2. **Strict Isolation Inside Home Assistant OS**
   - **Admin & Re-Auth UI (`:8099`):** Accessible only through the Home Assistant Ingress proxy (`172.30.32.2`), with `script-src 'none'` CSP, `Sec-Fetch-Site` + `Origin` CSRF checks, and zero exposed host ports.
   - **Scoped Agent API (`:8080`):** Bound only to the internal `hassio` Docker network, authenticated with a rotatable Bearer `AGENT_TOKEN` (stored salted-hashed in `/data/vault`). Structurally mounts zero admin, vault, re-auth, or connector endpoints.
   - **Two Least-Privilege PostgreSQL Roles:** `ha_finance_ingestor` owns `finance.*` and ingests immutable financial facts; `ha_finance_agent_api` has read-only access to financial facts and may write only to `categories`, `transaction_allocations`, `classification_audit`, `evidence_links`, and `untracked_own` pseudo-accounts (enforced by a database trigger).
   - **Private Local Secrets & Receipts:** All credentials, FinTS states, OAuth tokens (`/data/vault/*.enc`, Fernet-encrypted `0600`), and cleaned receipt texts (`/data/evidence_kv.sqlite`, `0600`) live strictly in the add-on's private `/data` volume and never enter PostgreSQL or Git.

---

## Architecture Overview

- **Connectors (`ha-finance/app/connectors/`):**
  - `fints.py` — Direct FinTS 3.0 / HBCI (DKB BLZ `12030000`, comdirect BLZ `20041133`; supports decoupled push approval & inline photoTAN QR challenges).
  - `gmail.py` — Multi-account `gmail.readonly` receipt fetcher with transaction-anchored, rate-limited queries (`app/evidence/matcher.py`).
- **Database (`ha-finance/app/db/`):**
  - Pure standard PostgreSQL (no TimescaleDB or `pgcrypto` extensions required — runs directly on the Expaso TimescaleDB add-on or any PostgreSQL 14+ server).
  - Pure-`psycopg` forward-only SQL migrations (`migrations/0001_initial_schema.sql`) with SHA-256 checksum verification, automatic `finance` DB creation on first boot (`CREATEDB`), and idempotent role grant reconciliation.
- **Agent Classification Model (`ha-finance/app/api/` & `app/domain/models.py`):**
  - Zero LLM or confidence logic inside core — Claude (running in a Protection Mode = ON HA Terminal) owns classification rules via REST (`/api/v1/*`) or Streamable HTTP MCP (`/mcp`).
  - Arbitrary-depth `categories` tree with cycle-safe advisory locking, exact `Decimal` split `transaction_allocations`, `transfer_internal` leg linking, `untracked_own` accounts (`transfer_own_untracked` / `investment_flow`), transactional `dry_run=true`, and append-only `classification_audit` with one-click Ingress rollback.
- **Home Assistant Integration (`ha-finance/app/ha/supervisor.py`):**
  - Publishes `sensor.ha_finance_unclassified_count`, `sensor.ha_finance_last_sync`, `sensor.ha_finance_auth_status`, and proactive `persistent_notification` re-auth alerts.

---

## Home Assistant OS Setup

1. **Create the two PostgreSQL roles** (connect as `postgres` to the `postgres` database — see [docs/timescaledb-setup.sql](docs/timescaledb-setup.sql)):
   ```sql
   CREATE ROLE ha_finance_ingestor LOGIN CREATEDB PASSWORD 'change_me_ingestor';
   CREATE ROLE ha_finance_agent_api LOGIN PASSWORD 'change_me_agent';
   ```
   On first boot, `ha-finance` automatically creates the `finance` database, revokes `PUBLIC` access, applies SQL migrations, and grants least-privilege access to `ha_finance_agent_api`. Afterward, you may optionally run `ALTER ROLE ha_finance_ingestor NOCREATEDB;`.
2. **Install the App** in Home Assistant by adding this repository (`repository.yaml`), configure `db_host`, `db_ingestor_password`, and `db_agent_password`, and start the add-on.
3. **Connect banks & Gmail** via the Ingress UI (**Re-Auth & Connectors**), then generate an `AGENT_TOKEN` in **Agent API & Audit** for your Claude terminal.

---

## Local Development & Testing (No Docker / No HA Required)

`scripts/dev_local.py` starts an embedded PostgreSQL instance (`pgserver`) inside gitignored `data/local_dev/`, runs migrations, and launches both servers on localhost:

```bash
# Empty database for testing live FinTS / Gmail connections:
.venv/bin/python scripts/dev_local.py

# Or pre-seed synthetic DKB / comdirect / Amazon demo data:
.venv/bin/python scripts/dev_local.py --seed-demo
```

- Admin / Re-Auth UI: `http://127.0.0.1:8099/`
- Agent REST Docs: `http://127.0.0.1:8080/api/v1/docs`
- Agent MCP Endpoint: `http://127.0.0.1:8080/mcp`

### Running Verification Suite

```bash
.venv/bin/ruff format --check ha-finance tests scripts
.venv/bin/ruff check ha-finance tests scripts
.venv/bin/mypy ha-finance/app
.venv/bin/pytest -v
```

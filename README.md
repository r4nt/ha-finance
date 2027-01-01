# ha-finance

A **strictly read-only** Home Assistant App (Add-on) that ingests banking accounts, balances, brokerage statements, and booked transactions into a dedicated PostgreSQL `finance` database and exposes a scoped **Agent REST + MCP API** for automated transaction classification, split allocations, internal/untracked transfer linking, German FIFO tax reporting, and receipt cross-referencing via Gmail & Amazon GDPR exports.

---

## Core Security Invariants

1. **Wire-Enforced Read-Only Ingestion**
   - **Direct FinTS 3.0 (`DKB`, `comdirect`):** `_ReadOnlyFinTSHTTPSConnection` connects only to hardcoded DKB/comdirect HTTPS endpoints, inspects every outbound HBCI segment (including `HNVSD` encrypted envelopes and `HKTAN` target segments) against a strict read-only allowlist (`HKSPA`, `HKSAL`, `HKKAZ`, `HKCAZ`, plus dialog/TAN envelopes), blocks HTTP redirects, and enforces connect/read timeouts.
   - **Brokerage & Read-Only Connectors:** Trade Republic (read-only WebSocket + PDF vault archiving), Charles Schwab (OAuth read-only), Enable Banking (PSD2 read-only), PayPal, plus deterministic local parsers for comdirect PostBox PDFs, flatex PDFs, Banking4 exports, and Amazon GDPR CSVs.
   - **Gmail Multi-Account Evidence:** Enforces exact `gmail.readonly` OAuth scope on token exchange and refresh, with GET-only Gmail API calls and zero SMTP/send/modify capability.
2. **Strict Isolation Inside Home Assistant OS**
   - **Admin & Re-Auth UI (`:8099`):** Accessible only through the Home Assistant Ingress proxy (`172.30.32.2`), with `script-src 'none'` CSP, `Sec-Fetch-Site` + `Origin` CSRF checks, and zero exposed host ports.
   - **Scoped Agent API (`:8080`):** Bound only to the internal `hassio` Docker network, authenticated with a rotatable Bearer `AGENT_TOKEN` (stored salted-hashed in `/data/vault`). Structurally mounts zero admin, vault, backup, re-auth, or connector endpoints.
   - **Two Least-Privilege PostgreSQL Roles:** `ha_finance_ingestor` owns `finance.*` and ingests immutable financial facts; `ha_finance_agent_api` has read-only access to financial facts and may write only to `categories`, `trips`, `classification_rules`, `transaction_allocations`, `classification_audit`, `evidence_links`, and `untracked_own` pseudo-accounts (enforced by a database trigger).
   - **Private Local Secrets, Vault & Receipts:** All credentials, FinTS states, OAuth tokens (`/data/vault/*.enc`, Fernet-encrypted `0600`), archived statements (`/data/doc_vault/`, Fernet-encrypted `0600`), and cleaned receipt texts (`/data/evidence_kv.sqlite`, `0600`) live strictly in the add-on's private `/data` volume and never enter PostgreSQL or Git.

---

## Architecture Overview

- **Connectors (`ha-finance/app/connectors/`):**
  - FinTS 3.0 (`fints`), Enable Banking (`enable_banking`), Trade Republic (`trade_republic`), Charles Schwab (`schwab`), PayPal (`paypal`), comdirect PostBox (`comdirect`), flatex (`flatex`), Banking4 (`banking4`), Amazon GDPR (`amazon`), and multi-account Gmail (`gmail`).
- **Database (`ha-finance/app/db/`):**
  - Pure standard PostgreSQL (no TimescaleDB or `pgcrypto` extensions required — runs directly on the Expaso TimescaleDB add-on or any PostgreSQL 14+ server).
  - Pure-`psycopg` forward-only SQL migrations (`ha-finance/app/db/migrations/`) with SHA-256 checksum verification, automatic `finance` DB creation on first boot (`CREATEDB`), and idempotent role grant reconciliation.
- **Backup & Vault Extraction (`ha-finance/app/backup/`):**
  - Pure-Python + `psycopg3` `COPY` full-state `.tar.gz` export/import (zero `pg_dump`/`psql` dependency, `REPEATABLE READ` snapshot on export, single-transaction atomic `TRUNCATE` + `COPY` on restore, automatic re-encryption under the target instance's own `.master.key`).
  - Decrypted Document Vault extraction (ZIP or local folder grouped by `<provider>/<filename>` + `manifest.json`).
- **Home Assistant Integration (`ha-finance/app/ha/supervisor.py`):**
  - Publishes `sensor.ha_finance_unclassified_count`, `sensor.ha_finance_last_sync`, `sensor.ha_finance_auth_status`, and proactive `persistent_notification` re-auth alerts.

---

## Home Assistant OS Setup

### 1. Create the two PostgreSQL roles (one-time)

Connect as the `postgres` superuser to the `postgres` database on your Home Assistant PostgreSQL server (e.g., the Expaso TimescaleDB add-on — see [docs/timescaledb-setup.sql](docs/timescaledb-setup.sql)) and run:

```sql
CREATE ROLE ha_finance_ingestor LOGIN CREATEDB PASSWORD 'YOUR_STRONG_INGESTOR_PW';
CREATE ROLE ha_finance_agent_api LOGIN PASSWORD 'YOUR_STRONG_AGENT_PW';
```

You do **not** need to create the `finance` database or tables manually. On first boot, `ha-finance` automatically creates `finance`, revokes `PUBLIC` access, runs all SQL migrations, and grants least-privilege permissions to `ha_finance_agent_api`.

### 2. Add the repository & install the add-on

1. In Home Assistant, open **Settings → Apps (Add-ons) → Add-on Store → ⋮ (top right) → Repositories**.
2. Add the repository URL: `https://github.com/r4nt/ha-finance`
   *(Note: HA Supervisor clones via unauthenticated HTTPS. If the repository is private on GitHub, either make it public or place a local copy under `/addons/ha-finance` on your HA host.)*
3. Find **ha-finance** in the Add-on Store and click **Install** *(the first build installs Python dependencies into `python:3.12-slim-bookworm` and takes a few minutes)*.
4. Open the **Configuration** tab and configure:
   - `db_host`: `77b2833f-timescaledb` *(default for Expaso TimescaleDB; adjust if your Postgres hostname differs)*
   - `db_port`: `5432`
   - `db_name`: `finance`
   - `db_ingestor_user`: `ha_finance_ingestor`
   - `db_ingestor_password`: password chosen in Step 1
   - `db_agent_user`: `ha_finance_agent_api`
   - `db_agent_password`: password chosen in Step 1
5. Enable **Show in sidebar** and click **Start**.
6. Check the **Log** tab to confirm migrations completed and both servers started (`:8099` Ingress UI and `:8080` internal Agent REST/MCP API).

### 3. Connect accounts (fresh install) or migrate from local dev

- **Fresh install:** Open **Finance → Connections** in the HA sidebar to connect banks/brokers and Gmail, then generate an `AGENT_TOKEN` in **Finance → Agent & Audit** for your Claude terminal.
- **Migrating from `local_dev` (or restoring a backup):** See [Full-State Backup, Migration & Vault Extraction](#full-state-backup-migration--vault-extraction) below.

### 4. Post-install hardening & updates

- **Revoke `CREATEDB` (optional, recommended after first boot):**
  ```sql
  ALTER ROLE ha_finance_ingestor NOCREATEDB;
  ```
- **Updating the add-on in Home Assistant:** HA Supervisor detects new releases when `version:` in [ha-finance/config.yaml](ha-finance/config.yaml) is incremented. Click **Check for updates** in the Add-on Store and **Update** on `ha-finance`; schema migrations run automatically on restart.
- **Agent API / MCP access:** Inside HA's internal `hassio` Docker network, your agent connects to `http://<addon-hostname>:8080/mcp` (or `/api/v1/*`) using the Bearer `AGENT_TOKEN` shown under **Finance → Agent & Audit**.

---

## Full-State Backup, Migration & Vault Extraction

All backup and vault extraction endpoints are **strictly Ingress-only (`:8099`) or local CLI** — they are never mounted on the `:8080` Agent API, and `.master.key` is never exported.

### Web UI (Single-Click)

1. Open **Finance → Backup** (`/backup` in the left sidebar).
2. Click **1-Click Full Backup (.tar.gz)** in the header to download a complete portable archive (all 16 Postgres tables, SQLite Evidence KV, Bundesbank FX cache, all Document Vault files including Gmail PDFs, and Credentials Vault), or use **Custom Export** to toggle individual sections.
3. To **restore** into Home Assistant (or another instance):
   - Open **Finance → Backup** on the target instance.
   - Upload the `.tar.gz` under **Restore Snapshot**, tick **Also restore credentials from archive** (if migrating tokens), tick **Confirm: replace all current data in this instance**, and click **Restore Full Backup**.
   - Imported vault documents and credentials are automatically re-encrypted under the target instance's own `/data/vault/.master.key`.
4. To **extract decrypted documents** as plain PDFs/statements (`<provider>/<filename>` + `manifest.json`), click **Extract All (ZIP)** or any per-provider download button on **Backup** or **Document Vault**.

> **Large archive note (HA Ingress proxy):** Home Assistant's Ingress proxy can reject or time out very large uploads (`413` / `504`). If your full archive with Gmail PDFs is too large for browser upload through Ingress, either:
> - Export via **Custom Export** with **Gmail PDF attachments unchecked** (keeps all DB rows, all Evidence KV receipt texts & links, all bank/broker statements, and credentials in a much smaller archive), **or**
> - Use the CLI tool below (`scripts/backup_restore.py import --dsn ... --data-dir /data`).

### Local CLI Tools

```bash
# Export a complete portable backup from running (or stopped) local_dev:
.venv/bin/python scripts/backup_restore.py export \
  --out ./ha-finance-full.tar.gz \
  --include-gmail-pdfs --include-credentials

# Restore into a fresh local state directory (auto-bootstraps pgserver & migrations):
.venv/bin/python scripts/backup_restore.py import \
  --state-dir ./data/restore_test \
  --in ./ha-finance-full.tar.gz \
  --restore-credentials --yes

# Restore into Home Assistant / external PostgreSQL:
.venv/bin/python scripts/backup_restore.py import \
  --dsn "postgresql://ha_finance_ingestor:PW@HOST:5432/finance" \
  --data-dir /data \
  --in ./ha-finance-full.tar.gz \
  --restore-credentials --yes

# List or extract decrypted Document Vault files to a folder or .zip:
.venv/bin/python scripts/vault_extract.py --list
.venv/bin/python scripts/vault_extract.py --out ./vault_export
.venv/bin/python scripts/vault_extract.py --provider comdirect --out ./comdirect_docs.zip
```

> **Security note:** Portable `.tar.gz` archives and extracted vault folders contain decrypted financial data (and tokens if included). Store them strictly locally/encrypted and delete them after migration.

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
.venv/bin/pytest -q
```

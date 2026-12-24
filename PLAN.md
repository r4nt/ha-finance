# ha-finance — Architecture & Implementation Plan

> **Status:** Agreed Architecture Plan (ready for Phase 1 implementation)
> **Core Invariant:** Strictly read-only ingestion across every financial and email source; minimal, auditable core; strict privilege separation between ingestion/secrets (`ha-finance`) and AI classification (external agent via scoped REST + MCP API).

---

## 1. Architecture Overview & Security Boundaries

`ha-finance` is split into two strictly isolated security domains inside Home Assistant OS:

```mermaid
flowchart LR
    subgraph External["External Read-Only Sources"]
        EB["Enable Banking (PSD2)\nDKB + comdirect banking"]
        FINTS["comdirect FinTS\nDepot (HKWPD)"]
        PP["PayPal API\n(Multi-account)"]
        SCHWAB["Schwab API\n(Read-only endpoints)"]
        TR["Trade Republic\n(pytr / statement import)"]
        GMAIL["Gmail API\n(Multi-account, gmail.readonly)"]
    end

    subgraph HAF["ha-finance HA App Container (Isolated /data)"]
        ING["Read-Only Ingestion Workers\n(Pluggable Connector Interface)"]
        VAULT["Encrypted Secret Vault\n(/data/vault, 0600 key)"]
        KV["Side Evidence KV Store\n(/data/evidence_kv.sqlite)"]
        UI["Ingress Admin & Re-Auth UI\n(Jinja2 + HTMX, :8099)"]
        API["Scoped Agent API\n(REST + MCP, internal :8080)"]
    end

    subgraph TSDB["Expaso TimescaleDB Add-on"]
        DB[("Dedicated 'finance' DB\nRoles: ha_finance_ingestor +\nha_finance_agent_api\n(Zero access to HA DB)")]
    end

    subgraph AgentEnv["HA Terminal Add-on (Protection Mode = ON)"]
        CLAUDE["Claude / Outer LLM Loop\n(Holds ONLY AGENT_TOKEN)"]
    end

    subgraph HACore["Home Assistant Core"]
        HA["Sensors & Re-Auth Notifications\n(Supervisor Core API)"]
    end

    External -->|Read-only| ING
    VAULT -.-> ING
    ING -->|Immutable facts + time-series| DB
    ING -->|Matched receipt text| KV
    UI -->|Auth / Status / Inspect| VAULT
    UI --> ING
    ING --> HA
    CLAUDE -->|"AGENT_TOKEN (No secrets, no raw DB writes)"| API
    API -->|Read facts / Write allocations & categories| DB
    API -->|Read cached receipts / Tx-scoped search| KV
```

### Hard Security Invariants

1. **Read-Only Connectors Only**
   * **Enable Banking (PSD2):** Bank-enforced AISP read-only consent (up to 180-day validity, ≤4 background syncs/day, €0 Restricted/Personal Mode).
   * **comdirect FinTS (`HKWPD`):** Read-only FinTS segment allowlist only; payment/order segments are never implemented or imported.
   * **PayPal:** Read-only Transaction Search / reporting scopes only.
   * **Schwab:** Strictly GET-only account/positions/transactions endpoints; zero order-placement code paths.
   * **Trade Republic:** Strictly read-only portfolio/cash/timeline queries + statement import fallback.
   * **Gmail:** Strictly `https://www.googleapis.com/auth/gmail.readonly` OAuth2 scope (Google-enforced read-only); zero SMTP, zero send/draft/delete/modify permissions.
   * **Amazon:** Start with **Gmail order/shipment emails only** — zero Amazon passwords, cookies, or scraping.
2. **Secret Isolation (`/data` only)**
   * All OAuth tokens, Enable Banking RSA private keys, FinTS PINs/state, DB credentials, and `AGENT_TOKEN` hashes live exclusively inside `ha-finance`'s private container `/data` (encrypted at rest using a local key file with `0600` permissions).
   * Nothing sensitive is ever written to `/config`, `/share`, Git, Postgres, HA `secrets.yaml`, or logs.
3. **Agent Blast-Radius Isolation (HA Terminal with `Protection Mode = ON`)**
   * Claude runs in a protected HA Terminal add-on (**no Docker socket**, **no host filesystem**, **no access to `ha-finance`'s `/data`**, **no Postgres credentials**).
   * `ha-finance` exposes the Agent API on an internal container port (`:8080`, **not** published to host/LAN), reachable only over the internal `hassio` Docker network with `Authorization: Bearer <AGENT_TOKEN>`.
   * The Agent API **cannot** access `/admin/*` or `/auth/*` (Ingress-only), cannot read secrets, cannot mutate raw transactions/balances/positions, and cannot dump arbitrary emails (on-demand Gmail search is strictly bounded to a specific `tx_id` and date window).
   * The core contains **zero LLM, prompt, or confidence-scoring logic** — keeping the security-critical codebase small and auditable.
4. **PostgreSQL Isolation (Dual-Role Enforcement, Pure Standard SQL)**
   * Dedicated `finance` database hosted on your existing **Expaso TimescaleDB / PostgreSQL** add-on (`77b2833f-timescaledb`) — using **pure standard PostgreSQL** (no TimescaleDB extension or hypertables required, ensuring 100% parity with local `pgserver` testing and trouble-free Postgres upgrades).
   * **Two restricted Postgres roles** scoped exclusively to `finance` (zero access to Home Assistant's `homeassistant` database):
     * `ha_finance_ingestor` — used only by deterministic ingestion workers; can insert into immutable fact tables (`accounts`, `raw_payloads`, `transactions`, `brokerage_events`, `brokerage_tax_lines`, timeline tables).
     * `ha_finance_agent_api` — used exclusively by the Agent REST/MCP routes; granted **`SELECT`-only** on all fact & brokerage tables, and **`INSERT`/`UPDATE` only** on `categories`, `transaction_allocations`, `classification_audit`, and `untracked_own` accounts. Even a bug in the Agent API handler is physically blocked by Postgres from modifying ingested facts.

---

## 2. Database Schema Design (`finance` DB — Pure PostgreSQL)

> **Design Note:** Personal finance timelines stay well under 1M rows (~100 MB over 30 years), so pure standard PostgreSQL with B-tree indexes and standard SQL `generate_series` + `LATERAL` views gives single-digit-millisecond performance, full foreign-key integrity everywhere, effortless HA Postgres upgrades, and 100% dev/prod parity via embedded `pgserver` in `pytest` — while running directly on your existing Expaso Postgres/TimescaleDB add-on.

### 2.1 Immutable Financial Facts & Sync Metadata

| Table | Type | Key Columns & Notes |
| :--- | :--- | :--- |
| `institutions` | Relational | `id`, `provider` (`enable_banking`, `comdirect_fints`, `paypal`, `schwab`, `trade_republic`, `untracked`), `name`, `country`, `metadata JSONB` |
| `accounts` | Relational | `id`, `institution_id`, `external_id` (stable ID such as IBAN or account hash — **never** an ephemeral PSD2 session account ID), `alias`, `account_type` (`checking`, `savings`, `credit_card`, `payment`, `brokerage`, `untracked_own`), `currency CHAR(3)`, `is_tracked BOOLEAN`, `is_active BOOLEAN`, `metadata JSONB`. Supporting `untracked_own` pseudo-accounts makes invisible own accounts (e.g., pre-sync Trade Republic or offline savings) first-class targets for capital-movement allocations. |
| `sync_runs` | Relational | `id`, `provider`, `account_id` (nullable), `started_at`, `finished_at`, `status` (`running`, `ok`, `auth_required`, `error`), `fetched_count`, `inserted_count`, `error_summary` |
| `sync_cursors` | Relational | `account_id`, `stream` (`transactions`, `balances`, `positions`, `gmail_evidence`), `cursor_value`, `last_synced_at`, `auth_valid_until` |
| `raw_payloads` | Relational | `id`, `provider`, `entity_type`, `external_id`, `payload_sha256`, `payload JSONB`, `ingested_at` (append-only lossless archive for replay/debugging) |
| `transactions` | Relational | `id UUID`, `account_id FK`, `booked_at TIMESTAMPTZ`, `value_date DATE`, `amount NUMERIC(18,4)` (signed: negative = outflow, positive = inflow), `currency CHAR(3)`, `status` (`booked`, `pending`), `counterparty_name`, `counterparty_iban`, `description`, `merchant_raw`, `dedup_key TEXT`, `raw_payload_id FK`, `ingested_at`. `UNIQUE(account_id, dedup_key)` guarantees idempotent re-syncs with overlapping date windows. Universal cash ledger across checking, cards, PayPal, and brokerage settlement cash accounts. |
| `brokerage_events` | Relational | Immutable security & corporate-action facts written strictly by **deterministic API & PDF parsers** (`ha_finance_ingestor`, never by the agent): `id UUID`, `account_id FK`, `cash_transaction_id UUID REFERENCES transactions(id)` (nullable for non-cash events like stock splits or depot transfers), `event_type` (`buy`, `sell`, `dividend`, `distribution`, `interest`, `vorabpauschale`, `tax_adjustment`, `split`, `spinoff`, `merger`, `transfer_in`, `transfer_out`, `fee`, `fx_conversion`), `isin`, `wkn`, `ticker`, `quantity NUMERIC(20,8)`, `unit_price NUMERIC(18,6)`, `gross_amount NUMERIC(18,4)`, `net_amount NUMERIC(18,4)`, `fees NUMERIC(18,4)`, `trade_currency CHAR(3)`, `settlement_currency CHAR(3)`, `fx_rate NUMERIC(18,8)`, `trade_date DATE`, `settlement_date DATE`, `tax_year SMALLINT`, `realized_gain_loss NUMERIC(18,4)`, `dedup_key TEXT`, `raw_payload_id FK`, `source_doc_key TEXT` (pointer to raw PDF in `/data/evidence_kv.sqlite` if parsed from PDF). Deterministic parsers enforce `gross ± fees ± SUM(cash_tax_lines) == net_amount` (and exact match to `cash_transaction_id.amount` when cash-linked). |
| `brokerage_tax_lines` | Relational | 1-to-many normalized German/US tax breakdown per `brokerage_event`: `id UUID`, `brokerage_event_id UUID REFERENCES brokerage_events(id)`, `tax_type` (`withholding_tax`, `capital_gains_tax`, `solidarity_surcharge`, `church_tax`, `vorabpauschale_tax`, `tax_refund`, `exemption_used`, `loss_pool_delta`), `jurisdiction CHAR(2)` (`DE`, `US`, etc.), `amount NUMERIC(18,4)`, `currency CHAR(3)`, `taxable_base NUMERIC(18,4)`, `rate NUMERIC(8,6)`, `teilfreistellung_rate NUMERIC(8,6)`. Enables direct SQL tax-year rollups (`SUM(amount) GROUP BY tax_year, jurisdiction, tax_type`). |

### 2.2 Append-Only Time-Series Tables (B-Tree Indexed Standard Postgres)

| Table | Time Column | Key Columns & Purpose |
| :--- | :--- | :--- |
| `balance_snapshots` | `captured_at` | `account_id`, `balance NUMERIC(18,4)`, `available_balance NUMERIC(18,4)`, `currency CHAR(3)`, `source` |
| `position_snapshots` | `captured_at` | `account_id`, `isin`, `wkn`, `ticker`, `name`, `quantity NUMERIC(20,8)`, `unit_price NUMERIC(18,6)`, `market_value NUMERIC(18,4)`, `cost_basis NUMERIC(18,4)`, `currency CHAR(3)` |
| `fx_rates` | `rate_date` | `base_currency CHAR(3)`, `quote_currency CHAR(3)`, `rate NUMERIC(18,8)`, `source` (e.g. ECB daily reference rates for EUR/USD normalization) |
| `security_prices` *(optional, Phase 3+)* | `captured_at` | `isin`, `ticker`, `price NUMERIC(18,6)`, `currency CHAR(3)`, `source` (enables daily mark-to-market timelines between brokerage syncs) |

### 2.3 Agent-Managed Taxonomy, Splits, Transfers & Audit

| Table | Purpose & Key Columns |
| :--- | :--- |
| `categories` | **Arbitrary-depth tree** managed by the agent via API: `id UUID`, `slug TEXT UNIQUE`, `name TEXT`, `parent_id UUID REFERENCES categories(id)`, `default_flow_type`, `is_archived BOOLEAN`, `metadata JSONB` (e.g. include/exclude rules, reporting hints), `created_at`, `updated_at`. |
| `transaction_allocations` | **1-to-many split lines** per transaction: `id UUID`, `transaction_id UUID REFERENCES transactions(id)`, `amount NUMERIC(18,4)` (API enforces `SUM(amount) == tx.amount` for every classified transaction), `flow_type` enum (`expense`, `income`, `transfer_internal`, `transfer_own_untracked`, `investment_flow`, `refund_offset`, `fee_tax`, `adjustment`), `category_id UUID REFERENCES categories(id)` (nullable for pure transfers), `transfer_group_id UUID` (links paired legs across tracked accounts, e.g., DKB Visa ↔ PayPal funding or DKB ↔ comdirect), `counterparty_account_id UUID REFERENCES accounts(id)` (points to either a tracked account OR an `untracked_own` account like `"trade_republic_pre_sync"`), `tags TEXT[]` (arbitrary include/exclude facets like `one_off`, `reimbursable`, `vacation_2026`), `note TEXT`, `evidence_keys TEXT[]`, `metadata JSONB`, `classified_at`, `classified_by`. |
| `classification_audit` | Append-only log of every classification / re-classification batch: `id`, `batch_id UUID`, `transaction_id`, `previous_allocations JSONB`, `new_allocations JSONB`, `actor TEXT`, `batch_reason TEXT`, `changed_at`. Enables fearless bulk re-classification whenever you refine hints for Claude. |
| `evidence_links` | Lightweight pointer table (`transaction_id`, `evidence_key`, `source_account`, `match_method` [`deterministic` \| `agent_search`], `matched_at`). **Actual email text stays in `/data/evidence_kv.sqlite`**, keeping TimescaleDB lean and private. |

### 2.4 Built-In Analytical SQL Views (Grafana / Ad-hoc SQL)

* `v_category_paths`: recursive CTE resolving full hierarchical paths (`Living > Housing > Utilities`) at any depth.
* `v_spending_clean`: joins `transactions` + `transaction_allocations` + `v_category_paths` + `fx_rates`, filtering strictly to `flow_type = 'expense'` (so internal transfers, PayPal funding legs, and €100k moves to an untracked Trade Republic account never distort spending).
* `v_cashflow_by_flow_type`: monthly rollups grouped by `flow_type`, category path, and tags.
* `v_net_worth_daily`: standard SQL `generate_series` + `LATERAL` carry-forward combining `balance_snapshots` converted to EUR via `fx_rates`.
* `v_tax_summary_annual`: rollups over `brokerage_events` + `brokerage_tax_lines` grouped by `tax_year`, `jurisdiction`, `tax_type`, and `account_id` (Abgeltungsteuer, SolZ, Quellensteuer, Vorabpauschale, Freistellungsauftrag).
* `v_unclassified_transactions`: transactions currently having zero rows in `transaction_allocations`.

---

## 3. Deterministic Gmail Evidence Intake & Side KV Store

Ingestion stays completely decoupled from categorization:

1. **Multi-Account Gmail Connector (`gmail.readonly`):**
   * Supports multiple Gmail accounts configured via OAuth2 in the Ingress UI.
   * Setup guide documents switching the personal Google Cloud OAuth consent screen from *Testing* to *Production* (personal click-through once) so refresh tokens do not expire every 7 days.
2. **Deterministic Matcher (runs during/after transaction intake):**
   * For newly ingested transactions matching configurable trigger patterns (e.g., `AMZN`, `Amazon`, `PAYPAL`, card charges with generic/opaque descriptions, or all expenses above a configurable threshold):
     * Queries each connected Gmail account using a narrow deterministic query:
       * Date window: `[booked_at - 7 days, booked_at + 3 days]`
       * Amount variants: e.g., `"19,99" OR "19.99"` (for EUR/USD formatting)
       * Optional merchant / `amazon` / `paypal` tokens
   * Fetches matching message headers (`From`, `To`, `Date`, `Subject`, `Message-ID`) and cleaned plain-text body (HTML stripped to readable text, tracking links/CSS removed, size-capped).
3. **Private Side KV Store (`/data/evidence_kv.sqlite`):**
   * Stores `(evidence_key -> {account_alias, gmail_msg_id, date, from, subject, text_body, fetched_at})` locally inside `ha-finance`'s `/data` volume (SQLite with WAL mode & optional retention TTL).
   * Writes lightweight links into `finance.evidence_links` pointing `transaction_id -> evidence_key`.
4. **Transaction-Scoped On-Demand Search:**
   * If the deterministic pre-match missed a receipt (e.g., bundled Amazon shipment where the card charge differs from an individual order subtotal), the agent can call `search_transaction_evidence(tx_id, keywords, days_before, days_after)` (hard-capped, e.g., max ±14 days around `tx.booked_at`). Newly found messages are cached into the KV store and linked automatically.

---

## 4. Scoped Agent API (REST + MCP)

Exposed on internal port `:8080` (both REST `/api/v1/...` and MCP `/mcp` over Streamable HTTP/SSE via the official Python `mcp` SDK), authenticated with `Authorization: Bearer <AGENT_TOKEN>`:

### Read Tools / Endpoints
* `list_accounts(include_untracked=true)` — accounts with sanitized aliases, types, currencies (no IBANs unless explicitly opted in, never credentials).
* `list_transactions(filter)` — filter by `classified=true|false|all`, date range, `account_id`, `flow_type`, `category_id` (with optional `include_descendants=true`), `tag`, `amount_min/max`, `search`, paginated cursor.
* `get_transaction(tx_id)` — canonical transaction + current allocations + linked brokerage event/tax lines (read-only) + linked evidence metadata.
* `list_brokerage_events(filter)` — read-only view of security trades, dividends, and tax lines (for context when classifying cashflows or transfers).
* `get_evidence(tx_id)` — returns full cleaned text of all KV-cached receipts linked to `tx_id`.
* `search_transaction_evidence(tx_id, keywords, days_before=7, days_after=7)` — bounded Gmail search + KV cache.
* `list_categories(include_archived=false)` — full arbitrary-depth category tree + metadata.
* `find_transfer_candidates(tx_id, days_window=5, amount_tolerance=0.02)` — surfaces matching opposite-sign legs across other tracked accounts to make linking transfers effortless.
* `get_classification_history(tx_id | batch_id)` — inspect previous classification batches.

### Write Tools / Endpoints (Classification & Taxonomy Only)
* `upsert_category(slug, name, parent_id=None, default_flow_type=None, metadata=None, dry_run=false)`
* `move_category(category_id, new_parent_id, dry_run=false)` / `archive_category(category_id, dry_run=false)`
* `upsert_untracked_account(slug, name, account_type='untracked_own', currency='EUR', dry_run=false)` — lets Claude label invisible own accounts (e.g., `trade_republic_pre_sync`, `external_broker`) so capital transfers are modeled cleanly.
* `classify_transactions(batch_reason, items=[{tx_id, allocations: [...]}], dry_run=false)` — **bulk atomic upsert/replace**; validates `SUM(allocations.amount) == tx.amount`, valid `flow_type` & `category_id`, writes previous state into `classification_audit`, replaces current allocations cleanly.
* `link_transfer(tx_id_a, tx_id_b, fee_tx_id=None, note=None, dry_run=false)` — convenience wrapper assigning a shared `transfer_group_id` and `flow_type='transfer_internal'` on both legs (validates opposite signs and zero net sum in same currency).

### Safe Agent Update Guarantees (Server- & DB-Enforced)
* **DB-enforced immutability:** Agent routes execute solely under the restricted `ha_finance_agent_api` Postgres role (cannot `UPDATE`/`DELETE` `transactions`, `brokerage_events`, `brokerage_tax_lines`, `balance_snapshots`, or `position_snapshots`).
* **Strict deterministic math validation:** Exact `Decimal` checks on split sums (`SUM(allocations.amount) == tx.amount`) and transfer leg reconciliation before commit.
* **`dry_run=true` on every mutation:** Validates all invariants and returns a structured diff summary without touching Postgres.
* **Atomic batches & zero destructive deletes:** Every write commits atomically with a `batch_id`, `actor`, and `batch_reason` logged to append-only `classification_audit`. Categories are only archived, never hard-deleted.
* **One-click Ingress rollback:** `POST /admin/rollback/{batch_id}` (Ingress-only, inaccessible to `AGENT_TOKEN`) atomically restores the exact prior state of any agent batch.
* **Prompt-injection containment:** Untrusted bank memos/emails cannot trigger admin actions, credential reads, arbitrary inbox dumps (on-demand Gmail search is hard-capped to `tx_id ± 14 days` and rate-limited), or raw ledger tampering.

---

## 5. Tech Stack, Packaging & Ingress UI

* **Language & Runtime:** Python 3.12+ (async)
* **Web / API / MCP:** FastAPI + Uvicorn + official `mcp` Python SDK + Pydantic v2
* **Database:** `psycopg` v3 (async pool) + Alembic migrations
* **HTTP & Connectors:** `httpx` (Enable Banking, PayPal, Schwab, ECB FX), `google-api-python-client` / `google-auth` (Gmail `gmail.readonly`), `python-fints` (comdirect `HKWPD` Depot), `pytr` (Trade Republic read-only wrapper)
* **Ingress UI:** Server-rendered **Jinja2 + HTMX + minimal CSS** (zero Node/npm build pipeline, minimal supply-chain footprint inside the security-sensitive container):
  * **Dashboard:** Per-connector sync status, last run, auth expiry countdown badges.
  * **Re-Auth Center:** Unified flow for Enable Banking PSD2 (redirect + callback/URL paste-back), Gmail OAuth2 (multi-account), comdirect FinTS (in-browser photoTAN QR graphic + TAN input), Schwab (7-day OAuth URL paste-back), Trade Republic (2FA prompt + statement upload fallback).
  * **Inspector:** Read-only view of accounts, recent transactions, depot positions, sync logs, and manual "Sync Now" trigger.
  * **Agent Access:** Generate/rotate `AGENT_TOKEN` (shown once) and inspect recent classification audit batches.
* **Home Assistant App Packaging (`repository.yaml` + `ha-finance/`):**
  * `config.yaml`: `ingress: true`, `ingress_port: 8099`, `homeassistant_api: true`, `arch: [amd64, aarch64]`, **no host `ports:` published** (Agent API `:8080` is reachable only inside the internal `hassio` Docker network).
  * **HA Sensors & Notifications (via Supervisor Core API):**
    * `sensor.ha_finance_unclassified_count`
    * `sensor.ha_finance_auth_status` (attributes: per-connector days remaining until expiry)
    * `sensor.ha_finance_last_sync`
    * Optional configurable `sensor.ha_finance_net_worth_eur`
    * Proactive HA notifications when re-auth approaches (e.g., Schwab ≤2d, FinTS ≤7d, PSD2 ≤14d) or a sync repeatedly fails.

---

## 6. Proposed Repository Layout

```text
ha-finance/
├── repository.yaml                  # HA App Store repository manifest
├── README.md
├── PLAN.md                          # This architecture & implementation plan
├── pyproject.toml                   # Python dependencies, ruff, mypy, pytest
├── ha-finance/                      # Home Assistant App directory
│   ├── config.yaml                  # HA App manifest (Ingress, arch, options)
│   ├── build.yaml                   # Base images (amd64, aarch64)
│   ├── Dockerfile
│   ├── rootfs/                      # s6-overlay / startup entrypoint
│   └── app/
│       ├── main.py                  # FastAPI + Ingress + internal Agent API/MCP
│       ├── config.py                # HA /data/options.json + env settings
│       ├── security/
│       │   ├── vault.py             # Encrypted /data secret store (0600 key)
│       │   └── auth.py              # Ingress header check + AGENT_TOKEN guard
│       ├── db/
│       │   ├── pool.py              # psycopg3 async pool (finance DB only)
│       │   ├── migrations/          # Alembic migrations (tables, hypertables, views)
│       │   └── queries/             # Clean typed SQL repositories
│       ├── evidence/
│       │   ├── kv_store.py          # Private /data/evidence_kv.sqlite store
│       │   └── matcher.py           # Deterministic transaction -> Gmail matcher
│       ├── connectors/
│       │   ├── base.py              # Pluggable read-only connector protocol
│       │   ├── enable_banking.py    # Phase 1: DKB + comdirect banking (PSD2)
│       │   ├── gmail.py             # Phase 1: Multi-account gmail.readonly
│       │   ├── comdirect_fints.py   # Phase 2: comdirect Depot (HKWPD)
│       │   ├── paypal.py            # Phase 2: Multi-account PayPal reporting
│       │   ├── schwab.py            # Phase 2: Schwab read-only OAuth2
│       │   ├── trade_republic.py    # Phase 2: Trade Republic read-only + PDFs
│       │   └── fx_ecb.py            # Phase 3: Daily ECB FX rates
│       ├── parsers/                 # Phase 2: Deterministic broker PDF parsers
│       │   ├── base.py              # Math & ISIN reconciliation assertions
│       │   ├── comdirect_pdf.py     # Wertpapierabrechnung / Ertragsgutschrift
│       │   └── trade_republic_pdf.py# TR Abrechnung / Vorabpauschale / Steuer
│       ├── api/
│       │   ├── agent_rest.py        # Scoped REST endpoints (:8080)
│       │   ├── agent_mcp.py         # Scoped MCP server (:8080/mcp)
│       │   └── ingress_ui.py        # Admin / Re-auth / Status UI (:8099)
│       ├── scheduler/
│       │   └── runner.py            # Async sync scheduler + dedup + backoff
│       ├── ha/
│       │   └── supervisor.py        # HA sensors & expiry notifications
│       └── templates/               # Jinja2 + HTMX templates
└── tests/
    ├── unit/                        # Dedup, split invariants, KV matcher, vault
    ├── integration/                 # Postgres/TimescaleDB schema & Agent API tests
    └── fixtures/                    # Sanitized mock payloads (zero real data)
```

---

## 7. Phased Implementation Roadmap

### Phase 1 — Vertical Slice MVP (End-to-End Loop with Real Data)
**Goal:** Deployable HA App syncing **DKB + comdirect banking (Enable Banking PSD2)** and **Gmail read-only evidence KV**, writing into isolated TimescaleDB `finance` DB, and callable end-to-end by **Claude in your HA Terminal** via MCP/REST.

1. **HA App & DB Foundation**
   * Create `repository.yaml`, `ha-finance/config.yaml`, `Dockerfile`, and local dev `docker-compose.yml` (TimescaleDB for local testing).
   * Implement Alembic migrations for all core tables, TimescaleDB hypertables (`balance_snapshots`, `position_snapshots`, `fx_rates`), and initial SQL views (`v_category_paths`, `v_spending_clean`, `v_unclassified_transactions`).
   * Document exact one-time Expaso TimescaleDB setup (creating `finance` DB, enabling `timescaledb`, creating restricted `ha_finance` role).
2. **Security Vault & Pluggable Connector Core**
   * Implement `/data` encrypted secret vault (`0600` key, never logged/exported).
   * Implement `FinancialConnector` interface, idempotent transaction deduplication, sync runner, and `raw_payloads` archival.
3. **Phase 1 Connectors**
   * **Enable Banking (PSD2):** JWT auth with RSA key, `POST /auth` redirect + callback/paste-back flow in Ingress UI, stable IBAN account mapping across 180-day session renewals, conservative polling (1–2×/day, HTTP 429 backoff).
   * **Gmail (`gmail.readonly`) + Side KV Store:** Multi-account OAuth2 connect flow in Ingress UI, `/data/evidence_kv.sqlite` store, deterministic receipt matcher on intake, and transaction-scoped on-demand search.
4. **Scoped Agent API (REST + MCP) & Minimal Ingress UI**
   * Implement full read + classify/re-classify + arbitrary category tree + untracked account + transfer-linking endpoints on `:8080` (both REST and MCP).
   * Implement Jinja2 + HTMX Ingress UI on `:8099` (Dashboard, Re-Auth Center, Token Management, Read-Only Transaction/Sync Inspector).
5. **Phase 1 Verification**
   * Automated unit + Postgres/TimescaleDB integration tests: split-sum invariants, transfer-linking, clean re-classification audit trail, dedup on overlapping syncs, privilege checks (confirming `AGENT_TOKEN` is rejected on `/admin/*` and cannot mutate raw facts).
   * Manual boundary check from HA Terminal (confirm `Protection Mode = ON`: no `/var/run/docker.sock`, cannot see `ha-finance` `/data`, can reach `http://<slug>-ha-finance:8080/mcp` with `AGENT_TOKEN`).
   * Live end-to-end test: sync DKB + comdirect + Gmail, then run Claude in HA Terminal to build an initial category hierarchy and classify/re-classify real transactions.

### Phase 2 — Remaining Financial Connectors & Deterministic Broker Tax Parsing
1. **comdirect FinTS (`HKWPD` Depot) + Deterministic PostBox PDF Import:** Read-only holdings sync into `position_snapshots` hypertable, persisted FinTS client state (~90d window), photoTAN QR rendering inside Ingress Re-Auth Center, plus deterministic `comdirect_pdf` parser (for *Wertpapierabrechnung*, *Ertragsgutschrift*, *Vorabpauschale* PDFs uploaded in Ingress UI or fetched read-only via PostBox) writing verified rows to `brokerage_events` + `brokerage_tax_lines` and archiving raw PDFs in `/data/evidence_kv.sqlite` for deterministic replay if layouts ever change.
2. **PayPal (Multi-Account):** Per-account OAuth2 reporting credentials, chunked 31-day backfill + daily incremental sync, automatic `find_transfer_candidates` matching against DKB/comdirect funding legs.
3. **Schwab.com:** Read-only OAuth2 connector (accounts, cash balances, positions, transactions + structured `brokerage_events` / US withholding `brokerage_tax_lines`), 7-day refresh-token tracking + one-click paste-back re-auth in Ingress UI.
4. **Trade Republic:** Read-only `pytr`-based sync (balances, positions, timeline + downloadable PDF *Abrechnungen* parsed deterministically by `trade_republic_pdf` into `brokerage_events` + `brokerage_tax_lines`), plus Ingress UI PDF/statement import fallback for historical backfill (allowing prior `transfer_own_untracked` entries to be upgraded to linked `transfer_internal` transfers).

### Phase 3 — HA Sensors, FX Normalization & Polish
1. **HA Supervisor Integration:** Publish `sensor.ha_finance_unclassified_count`, `sensor.ha_finance_auth_status`, `sensor.ha_finance_last_sync`, optional `sensor.ha_finance_net_worth_eur`, and proactive re-auth expiry notifications (Schwab ≤2d, FinTS ≤7d, PSD2 ≤14d).
2. **Multi-Currency & Timelines:** Daily ECB FX rate ingestion into `fx_rates` hypertable; EUR-normalized net-worth (`v_net_worth_daily`) and spending views ready for Grafana.
3. **Optional Enhancements (only if needed after real usage):**
   * Amazon Order CSV / browser-export upload endpoint if Amazon.de emails omit too many item titles.
   * DKB FinTS adapter behind `FinancialConnector` as a zero-schema-change hedge against future PSD2 aggregator term changes.
   * Daily public market price mark-to-market (`security_prices`) for smoother brokerage curves between syncs.

---

## 8. One-Time Prerequisites Before Phase 1 Testing

When you're ready to test Phase 1 live on Home Assistant OS, you'll only need:
1. **Expaso TimescaleDB Add-on:** Add `finance` to `databases:` and `timescale_enabled:`, then create the two isolated Postgres roles (`ha_finance_ingestor` and `ha_finance_agent_api`) with grants solely on `finance`.
2. **Enable Banking (Free Restricted Mode):** Register an app in the Enable Banking Control Panel, download the RSA private key, and whitelist your DKB & comdirect accounts.
3. **Google Cloud Console (Free):** Create a personal OAuth2 client with only the `gmail.readonly` scope (set consent screen to Production so refresh tokens stay long-lived across your Gmail accounts).

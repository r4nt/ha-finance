# ha-finance — Architecture & Implementation Plan

> **Status:** Phase 1 implemented (Gmail live-verified; Direct FinTS implemented & unit/integration-tested, pending live DK `product_id` test) — moving to Phase 2 (Brokerage foundation + PayPal NVP, Trade Republic, Schwab.com)
> **Core Invariant:** Strictly read-only ingestion across every financial and email source; minimal, auditable core; strict privilege separation between ingestion/secrets (`ha-finance`) and AI classification (external agent via scoped REST + MCP API).

---

## 1. Architecture Overview & Security Boundaries

`ha-finance` is split into two strictly isolated security domains inside Home Assistant OS:

```mermaid
flowchart LR
    subgraph External["External Read-Only Sources"]
        EB["Enable Banking (PSD2 AISP)\nPayPal Personal, DKB, comdirect\nGET-only + POST /auth,/sessions"]
        FINTS["Direct FinTS 3.0 (DKB + comdirect)\nWire-enforced read-only HBCI allowlist"]
        SCHWAB["Schwab API (OAuth2)\nGET-only accounts, positions, trades"]
        TR["Trade Republic (Read-only + PDFs)\nCash, positions, timeline, deterministic PDFs"]
        GMAIL["Gmail API (Multi-account)\nStrict gmail.readonly scope"]
    end

    subgraph HAF["ha-finance HA App Container (Isolated /data)"]
        ING["Read-Only Ingestion Workers\n(Pluggable Connector Subdirs)"]
        VAULT["Encrypted Secret Vault\n(/data/vault, 0600 key)"]
        KV["Side Evidence KV Store\n(/data/evidence_kv.sqlite, 0600)"]
        UI["Ingress Admin & Re-Auth UI\n(Jinja2, script-src 'none', :8099)"]
        API["Scoped Agent API\n(REST + MCP, internal :8080)"]
    end

    subgraph PG["Expaso Postgres / TimescaleDB Add-on"]
        DB[("Dedicated 'finance' DB (Pure PostgreSQL)\nRoles: ha_finance_ingestor +\nha_finance_agent_api\n(Zero access to HA DB)")]
    end

    subgraph AgentEnv["HA Terminal Add-on (Protection Mode = ON)"]
        CLAUDE["Claude / Outer LLM Loop\n(Holds ONLY AGENT_TOKEN)"]
    end

    subgraph HACore["Home Assistant Core"]
        HA["Sensors & Re-Auth Notifications\n(Supervisor Core API)"]
    end

    External -->|Read-only| ING
    VAULT -.-> ING
    ING -->|Immutable facts + snapshots| DB
    ING -->|Matched receipt text & PDFs| KV
    UI -->|Auth / Status / Inspect / Rollback| VAULT
    UI --> ING
    ING --> HA
    CLAUDE -->|"AGENT_TOKEN (No secrets, no raw DB writes)"| API
    API -->|Read facts / Write allocations & categories| DB
    API -->|Read cached receipts / Tx-scoped search| KV
```

### Hard Security Invariants

1. **Wire-Enforced Read-Only Connectors**
   * **Enable Banking (PSD2 AISP — PayPal Personal, DKB, comdirect & EU banks):** `readonly_http_client` enforcing `https://api.enablebanking.com:443`, GET-only except `POST /auth` and `POST /sessions` (blocks `/payments`), RS256 JWT via `cryptography` (zero bank PINs stored).
   * **Direct FinTS 3.0 (DKB & comdirect):** Hardcoded official bank HTTPS endpoints only (`fints.dkb.de`, `fints.comdirect.de`); `_ReadOnlyFinTSHTTPSConnection` inspects every outbound HBCI segment (including `HNVSD` envelopes and `HKTAN` targets) against a strict read-only allowlist (`HKSPA`, `HKSAL`, `HKKAZ`, `HKCAZ`, and `HKWPD` for Depot holdings), blocks redirects, and enforces timeouts.
   * **Schwab.com (OAuth2):** `readonly_http_client` enforcing `https://:443`, GET-only on `api.schwabapi.com`, and exact POST allowlist on `/v1/oauth/token`.
   * **Trade Republic:** Strictly read-only portfolio/cash/timeline subscriptions + automatic API PDF download (`timelineDetailV2` allowlisted S3/API hosts, GET-only) + deterministic German PDF parser (*Abrechnung* / *Dividende* / *Vorabpauschale*).
   * **Gmail:** Strictly `https://www.googleapis.com/auth/gmail.readonly` OAuth2 scope verified fail-closed on exchange & refresh; zero SMTP, zero send/draft/delete/modify capability.
2. **Secret Isolation (`/data` only)**
   * All credentials, FinTS PINs/states, OAuth tokens, and `AGENT_TOKEN` salted hashes live exclusively inside `/data/vault` (Fernet-encrypted, `0700`/`0600`).
   * Nothing sensitive is ever written to `/config`, `/share`, Git, Postgres, HA `secrets.yaml`, or logs (`fints`/`httpx`/`httpcore`/`urllib3` clamped to `WARNING`).
3. **Agent Blast-Radius Isolation (HA Terminal with `Protection Mode = ON`)**
   * `:8080` Agent REST + MCP API is bound only to the internal `hassio` Docker network (zero published host ports), authenticated with `Authorization: Bearer <AGENT_TOKEN>`, and mounts zero admin/re-auth/vault routes.
   * Core contains zero LLM or confidence-scoring logic.
4. **PostgreSQL Isolation (Pure Standard SQL, Dual Roles)**
   * Dedicated `finance` DB auto-created on first boot (`CREATEDB`), zero TimescaleDB/`pgcrypto` extensions required.
   * `ha_finance_ingestor` owns `finance.*` and writes immutable facts; `ha_finance_agent_api` has `SELECT`-only on fact/brokerage tables and write access only to `categories`, `transaction_allocations`, `classification_audit`, `evidence_links`, and `untracked_own` pseudo-accounts (enforced by a dynamic table-owner trigger).

---

## 2. Database Schema (`finance` DB — Pure PostgreSQL, Pure `psycopg` Migrations)

* **`0001_initial_schema.sql` (Implemented):**
  * Fact tables: `accounts` (tracked + `untracked_own`), `sync_runs`, `raw_payloads`, `transactions`, `balance_snapshots`, `fx_rates`.
  * Agent tables: `categories` (arbitrary depth), `transaction_allocations` (exact `Decimal` splits, `flow_type`, `transfer_group_id`, `counterparty_account_id`, `tags`), `classification_audit`, `evidence_links`.
  * Views: `v_category_paths`, `v_spending_clean`, `v_cashflow_by_flow_type`, `v_net_worth_daily`, `v_unclassified_transactions`.
* **`0002_brokerage_schema.sql` (Phase 2):**
  * `position_snapshots` (`captured_at`, `account_id`, `isin`, `wkn`, `ticker`, `name`, `quantity`, `unit_price`, `market_value`, `cost_basis`, `currency`, `source`).
  * `brokerage_events` (immutable trades, dividends, distributions, Vorabpauschale, splits, fees, FX conversions written solely by deterministic API/PDF parsers).
  * `brokerage_tax_lines` (1-to-many German/US tax breakdown: `withholding_tax`, `capital_gains_tax`, `solidarity_surcharge`, `church_tax`, `vorabpauschale_tax`, `tax_refund`, `exemption_used`, `loss_pool_delta`).
  * `v_tax_summary_annual` & `v_latest_positions`.
  * Least-privilege `SELECT`-only grants for `ha_finance_agent_api` reconciled idempotently by `migrate.py`.

---

## 3. Modular Connector Plugin Layout

Each financial/evidence provider lives in its own **non-overlapping directory** under `ha-finance/app/connectors/<provider>/`:
* `connector.py` — implements `FinancialConnector` (and optional `BrokerageConnector`) with wire-level read-only guards.
* `routes.py` — provider-owned FastAPI `APIRouter` for `/reauth/<provider>/*` + card context builder.
* `reauth_card.html` — provider-owned Jinja2 Re-Auth card template.

`ingress_ui.py` mounts every registered plugin's router and renders its card; `SyncOrchestrator` orchestrates all connectors generically.

---

## 4. Phased Implementation Roadmap & Live-Test Status

### Phase 1 — Vertical Slice Core & Isolation
- [x] HA App packaging (`repository.yaml`, `config.yaml`, `Dockerfile`, `run.sh`), pure-`psycopg` migrations with auto-DB creation & dual-role grants.
- [x] Fernet `/data/vault`, `0600` `/data/evidence_kv.sqlite`, Ingress Admin/Re-Auth UI (`:8099`, CSP/CSRF/Disconnect buttons), isolated Agent REST + MCP API (`:8080`, `AGENT_TOKEN`, `dry_run`, atomic audit + rollback).
- [x] HA Supervisor sensors & proactive re-auth notifications (`sensor.ha_finance_unclassified_count`, `sensor.ha_finance_auth_status`, `sensor.ha_finance_last_sync`).
- [x] **Gmail Multi-Account (`gmail.readonly`) + Deterministic Receipt Matcher** — implemented, unit/integration-tested, **live-verified** against real Gmail.
- [ ] **Direct FinTS 3.0 (`DKB` & `comdirect` banking)** — implemented & unit/integration-tested against `fints==5.0.1` / `mt-940`; **pending live test once Deutsche Kreditwirtschaft emails `product_id`**.

### Phase 2 — Brokerage Foundation & Remaining Connectors
- [x] Phase 2 brokerage schema (`0002_brokerage_schema.sql`), `BrokerageConnector` protocol, read-only Agent API `list_positions` & `list_brokerage_events`, and per-connector plugin subdirs.
- [ ] **Enable Banking (`connectors/enable_banking/`):** Free Restricted Production PSD2 AISP connector covering **PayPal Personal**, **DKB**, **comdirect**, and other EU banks (RS256 JWT via `cryptography`, zero bank PINs, wire-enforced read-only, 90-day chunked backfill with silent-truncation recovery) — **PayPal Personal live-verified**; pending live test for DKB / Comdirect.
- [x] **Trade Republic (`connectors/trade_republic/`):** Strictly read-only v2 push-approval API (phone + 4-digit PIN, zero stored PIN/cookies) for cash, positions, timeline + automatic API PDF download & deterministic German PDF parser (*Abrechnung*, *Dividende*, *Vorabpauschale*) — **live-verified** (5.5y backfill, positions, brokerage events & API PDF tax lines).
- [ ] **Schwab.com (`connectors/schwab/`):** Official Individual Developer OAuth2 API (`readonly_http_client` GET-only accounts, cash, positions, trades + US withholding tax lines, 7-day refresh countdown & paste-back re-auth) — implemented & unit-tested, **pending live test**.
- [ ] **comdirect Depot (`HKWPD` in `connectors/fints/`) + Deterministic comdirect PDF Parser:** Add `HKWPD` holdings + *Wertpapierabrechnung* / *Ertragsgutschrift* PDF import once FinTS is live-tested.

### Phase 3 — Historical Backfill, Market Prices, FX Normalization & Polish
- [ ] **Banking4 Historical Export Backfill:** Deterministic, idempotent importer for Banking4 exports (dedup-safe with live PSD2/FinTS transactions) once all live connectors are verified.
- [ ] **Public Market Quotes by ISIN / Ticker:** Daily unattended price updates for synced brokerage positions (`position_snapshots` quantities × public market quotes) so portfolio valuations stay fresh without re-authenticating to brokerages.
- [ ] Daily ECB FX rate ingestion into `fx_rates` (EUR/USD normalization for Schwab & `v_net_worth_daily`).
- [ ] Optional `sensor.ha_finance_net_worth_eur` & optional Amazon CSV upload if email receipts omit item titles.

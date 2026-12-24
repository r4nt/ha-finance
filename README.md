# ha-finance

A **strictly read-only** Home Assistant App (Add-on) that ingests banking and brokerage data from multiple financial institutions into an existing Home Assistant **PostgreSQL** instance (with time-series / timeline extensions, stored in dedicated tables/schema) and supports an **AI categorization agent** that cross-references transactions with multiple Amazon accounts and email accounts.

> **Handoff Note for Next Conversation:** This repository is initialized as a private workspace so a specialized conversation can design, architect, and implement the app from scratch. Start with the **Kickoff Checklist** at the bottom of this README to confirm details with the user before writing code.

---

## Core Security Invariant: Strictly Read-Only Ingestion

This is a hard architectural constraint across **every** connector, credential, and agent tool:

- **Banking & brokerages:** Read-only scopes and endpoints only. **Zero** capability to initiate payments, transfers, trades, or account modifications (no PSD2 PIS, no order-placement endpoints/scopes, no write credentials).
- **PayPal:** Read-only transaction/balance reporting scopes only.
- **Amazon:** Read-only order/invoice history access only — never cart, checkout, or order mutation capabilities.
- **Email:** Strictly read-only access (e.g., `gmail.readonly` OAuth scope or IMAP `EXAMINE` / read-only app password; **no** SMTP credentials, no send/draft/delete/modify permissions).
- **Database isolation:** Financial data lives in dedicated table(s) / a dedicated Postgres schema (e.g. `finance.*`) inside the existing HA PostgreSQL database — never modifying Home Assistant's own `recorder` / `states` / `events` tables.
- **Secrets & financial data:** Never committed to Git. All tokens, OAuth secrets, raw statements, and exports remain in Home Assistant App config / persistent private storage (and are excluded via `.gitignore`).

---

## Target Architecture (High-Level)

1. **Home Assistant App (Add-on)**
   - Installable and configurable via Home Assistant (App Store / custom repository URL, configuration UI, optional Ingress web UI for setup, OAuth/2FA re-auth prompts, sync status, and review of uncategorized transactions).
   - Scheduled / on-demand ingestion workers per configured account, plus idempotent deduplication and audit logging.
2. **PostgreSQL + Time-Series Extension Storage**
   - Uses the user's existing HA PostgreSQL database (with timeline / time-series extension — likely **TimescaleDB**, confirm exact extension & version during kickoff).
   - Dedicated schema/tables (separate from HA tables) for:
     - Accounts & institution metadata (supporting multiple accounts per provider)
     - Normalized raw & canonical transactions (multi-currency: EUR, USD, etc., with original amount/currency + timestamps)
     - Balances & brokerage positions / snapshots (time-series hypertables for net-worth / cashflow / portfolio timelines)
     - External evidence / cross-reference records (Amazon order line items, matched email invoice metadata — minimizing stored PII where practical)
     - Categorization results (category, split line items, confidence, reasoning/provenance, agent vs. human override, review status)
     - Sync runs & ingestion cursor/watermarks
3. **Agent-Driven Categorization Pipeline**
   - Designed so an AI agent (via structured tool/API/MCP or batch worker) can inspect uncategorized or ambiguous transactions (e.g., generic `AMZN Mktp`, `PAYPAL *...`, card charges) and cross-reference:
     - **Multiple Amazon accounts** (matching charge amount/date to exact order & item descriptions, enabling transaction splits across categories)
     - **Multiple email accounts** (read-only search for matching receipts, merchant confirmations, or PayPal/bank notices when transaction descriptions are opaque)
   - Must keep raw ingested facts immutable, store categorization provenance & confidence separately, and preserve manual user overrides.

---

## Target Data Sources

### Financial Accounts (Read-Only Ingestion)

| Source | Region / Type | Notes & Key Research Areas for Kickoff |
| :--- | :--- | :--- |
| **comdirect** | Germany — Bank / Brokerage | Official REST API (OAuth2 + photoTAN/pushTAN session, supports read-only balances, transactions, depot positions) and/or FinTS/HBCI. Evaluate refresh cadence & SCA/2FA UX inside HA App. |
| **DKB** *(noted as "dbk" — confirm)* | Germany — Bank | Confirm whether this is **DKB (Deutsche Kreditbank)** or Deutsche Bank. Evaluate FinTS/HBCI vs. PSD2 aggregator (e.g. GoCardless/Nordigen, Tink, Enable Banking) vs. read-only API options and 90-day SCA re-auth UX. |
| **PayPal** *(multiple accounts)* | Global — Payments | Must support multiple distinct PayPal accounts. Evaluate PayPal Transaction Search API (read-only reporting scope) vs. OAuth/sync constraints per account and matching PayPal legs against bank/card funding transactions to avoid double-counting. |
| **Trade Republic** | Germany — Bank / Brokerage | No official public retail API. Evaluate read-only unofficial client approaches (e.g. `pytr`-style WebSocket/app auth with 2FA) vs. automated/manual statement import fallback, keeping strict read-only guarantees. |
| **Schwab.com** | US — Brokerage | Official Charles Schwab Individual Developer API (OAuth2 Trader API — use strictly read-only account/positions/transactions endpoints; note 7-day refresh token expiration and build smooth re-auth flow in HA Ingress UI). |

### Cross-Reference Sources for Agent Categorization (Read-Only)

| Source | Purpose | Notes |
| :--- | :--- | :--- |
| **Amazon** *(multiple accounts)* | Resolve opaque Amazon card/bank charges into item-level receipts & split categories | Evaluate per-account read-only order ingestion (e.g. Amazon order confirmation emails, privacy/order-history export import, or read-only browser/connector flow). |
| **Email** *(multiple accounts)* | Find merchant invoices & receipts when bank/PayPal descriptions are unclear | Strictly read-only access (e.g. Gmail API with `gmail.readonly`, or IMAP with read-only `EXAMINE` / no SMTP). Scope queries narrowly by date window, amount, and merchant keywords. |

---

## Kickoff Checklist for Specialized Conversation

Start by confirming these decisions with the user before implementing:

1. **Clarify providers & accounts**
   - Confirm `"dbk"` = **DKB (Deutsche Kreditbank)** (or Deutsche Bank).
   - Confirm whether **PSD2 open-banking aggregators** (e.g. Enable Banking / GoCardless) are acceptable for German banks (comdirect / DKB), or if direct bank connections (comdirect REST / FinTS) are preferred.
   - Confirm which **email providers** (Gmail, IMAP, self-hosted, etc.) will be cross-referenced.
2. **Confirm Home Assistant & PostgreSQL environment**
   - Confirm HA deployment type (HA OS / Supervised / Container) and whether this should be packaged as a **Home Assistant App (Add-on)** repository (`repository.yaml` + `config.yaml` + `Dockerfile` + Ingress UI) and/or also expose HA entities/sensors.
   - Inspect/confirm the existing **PostgreSQL** setup: version, exact time-series extension (**TimescaleDB**? schema/table naming conventions, existing HA DB credentials/role permissions — ideally a dedicated Postgres role with access only to the new `finance` schema!).
3. **Define schema, deduplication, and multi-currency model**
   - Design Postgres/TimescaleDB schema (`finance.*`) handling transfers/double-counting (e.g., PayPal funded by DKB/comdirect, brokerage cash transfers), multi-currency (EUR + USD), brokerage positions vs. cash transactions, and immutable raw payloads vs. normalized rows.
4. **Choose implementation stack & MVP milestone**
   - Pick stack (e.g., Python + FastAPI + SQLAlchemy/psycopg for rich banking/FinTS/Schwab/PayPal library ecosystem, or TypeScript/Rust).
   - Build MVP slice first: HA App skeleton + Postgres/TimescaleDB migrations + 1–2 connectors (e.g., comdirect + Schwab or PayPal) + Ingress status/re-auth UI, then layer in remaining sources and the categorization agent workflow.
5. **Design the categorization agent interface**
   - Decide how the agent runs (scheduled LLM job inside/outside the app, or MCP server / tool API driven by Antigravity) and define the category taxonomy, split-transaction representation, and human-in-the-loop review flow.

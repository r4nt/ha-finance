# ha-finance Agent Classification & Vacation Discovery Playbook

This playbook is also served directly by the MCP server (`:8080/mcp`) via the
`ha-finance://playbook` resource and built-in MCP prompts:

- `onboarding_full_classification`
- `incremental_sync_classification`
- `discover_and_tag_vacations`

Any zero-context AI agent connected to your Home Assistant `ha-finance` add-on over MCP
(`http://<addon-slug>:8080/mcp`, `Authorization: Bearer $HA_FINANCE_AGENT_TOKEN`) can follow this
exact repeatable workflow from scratch without custom hand-holding.

## 1. Deterministic Static Matching First (Zero LLM)

Always run deterministic accounting matching before classifying individual rows:

1. `get_ledger_overview()` — inspect total vs. unclassified counts, accounts, rules, categories, and trips.
2. `seed_starter_rules(dry_run=False)` — idempotently creates the starter category tree (including `Vacation & Travel` subcategories) and built-in German/EU + brokerage accounting rules.
3. `run_static_matcher(dry_run=True)` → review stage counts & samples → `run_static_matcher(dry_run=False)`:
   - **Stage 1 (`transfers`):** 1-to-1 opposite-sign internal transfers & monthly Visa settlements.
   - **Stage 2 (`paypal_passthrough`):** Bidirectionally deduplicates bank/card PayPal funding debits and PayPal refund pass-through credits against tracked PayPal transactions so nothing is double-counted.
   - **Stage 3 (`fx_wires`):** Pairs non-EUR brokerage wire outflows (e.g. Schwab USD) with EUR checking inflows using ECB daily FX.
   - **Stage 4 (`refunds`):** Pairs same-account exact 1-to-1 and unambiguous 2-to-1 split refunds, Amazon order-ID returns, PayPal inner-merchant refunds, same-day bank `Storno` reversals, and exact 1-to-1 medical bill → health insurance (PKV) reimbursements (expense + `refund_offset` under `Doctors, Pharmacy & Medical`).
   - **Stage 5 (`amazon_evidence`):** Classifies single-item Amazon orders deterministically using already-linked Gmail shipment/order receipts (multi-item orders stay unclassified for receipt splitting).
   - **Stage 6 (`rules`):** Priority-ordered static rules (matched against PayPal-unwrapped, SEPA-healed merchant names) for salary, Kindergeld/Elterngeld, tax refunds, dividends/interest, securities trades, capital gains tax, bank fees, generic German/EU everyday merchants, and custom rules.

Every run logs a single atomic batch in `finance.classification_audit` with one-click rollback in the Ingress UI (`/agent`).

### Upgrading Prior LLM Matches Later (`overwrite_agent=True`)

If an AI agent classified transactions earlier and you later add better static rules or import new receipts (Gmail backfill or Amazon GDPR Order History CSV):

- Check `get_ledger_overview()["classified_without_evidence_now_has_receipt"]` (and the alert banner on `/rules`) to see how many prior `agent_api` matches now have newly linked receipts arriving *after* classification (`classify_transactions` automatically attaches any already-linked `evidence_keys` when omitted).
- Run `run_static_matcher(dry_run=True, overwrite_agent=True)` (or tick **Also overwrite LLM agent matches** on `/rules`) to preview which earlier `agent_api` classifications would be upgraded by deterministic rules or receipts (`overwritten_agent_count`, marked `[Replaces LLM: ...]`).
- Existing vacation `trip_id` links are preserved on upgraded expenses/refunds, manual UI edits and `manual`/`pinned` tags are always protected, pure no-ops are skipped, and applying writes a single atomic audit batch with 1-click rollback.

## 2. Promote Clean Recurring Merchants into Static Rules

1. Call `get_unclassified_counterparties(limit=80, min_count=3)` — bank PayPal wrappers (`PayPal Europe S.a.r.l.` with `Ihr Einkauf bei ...` and card `PAYPAL..MERCHANT`) are automatically unwrapped to the real inner merchant (`paypal_wrapped_count > 0` signals using `full_text_regex` for rules).
2. For single-purpose merchants (`is_opaque_hint: false`, e.g., supermarkets, bakeries, utilities, telecoms, streaming, insurance, daycare):
   - Create priority-ordered rules with `upsert_rule(...)`.
   - Preview with `run_static_matcher(stages=["rules"], dry_run=True)`.
   - Apply with `run_static_matcher(stages=["rules"], dry_run=False)`.
3. **Never create static rules for `is_opaque_hint: true` aggregators** (`Amazon`, `PayPal`, `Apple.com/bill`, `Klarna`, `Cash/ATM`). Instead, inspect per-transaction email receipts using `get_evidence(tx_id)` or `search_transaction_evidence(tx_id)` and split multi-item orders across multiple allocations.

## 3. Auto-Discover & Tag Vacations (Cross-Year Accrual)

1. Call `list_trips()` and `discover_vacation_candidates()`.
2. Review candidate on-trip clusters (foreign currency bursts, hotels, resorts, rental cars, ski lifts) and standalone pre-trip bookings (airlines, Booking.com, Airbnb, tour operators).
3. For pre-trip bookings with `evidence_count > 0`, call `get_evidence(tx_id)` to pull exact travel dates and destinations from confirmation emails.
4. Match prior-year flight/hotel bookings to their trip window, propose the structured trip list (`name`, `start_date`, `end_date`, `destination`, `country`, `region`, `trip_type`, `travelers_count`, `tags`), and once confirmed:
   - Create each trip via `upsert_trip(...)`.
   - Attach `trip_id` + `Vacation & Travel -> *` subcategories via `classify_transactions(...)`.
5. Verify cross-year accrual vs. payment-year cashflow with `get_trip_analytics(year_mode="trip_year")` and `year_mode="payment_year"`.

## 4. Portable Config Export / Import

Categories, static rules, and trip definitions contain zero bank secrets or raw transactions and can be exported/imported anytime via `/rules/export.json` and `/rules/import` when moving from a dev environment to Home Assistant.

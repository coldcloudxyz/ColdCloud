# Automatic Lead Capture — MVP

## Scope
Build one capture module for the existing ColdCloud workspace. CRM integrations are explicitly out of scope.

Supported sources:
1. Website forms / embed widget
2. Facebook Lead Ads
3. Facebook Messenger enquiries
4. CSV import

## Product behaviour
Every captured lead is normalized into the existing workspace lead model and appears in the existing Leads view. Preserve source attribution and capture metadata. Do not trigger WhatsApp follow-ups unless the required channel consent is explicitly recorded.

## Capture record fields
- workspace_id (server-derived; never accepted from a public request)
- source: website | facebook_lead_ads | messenger | csv
- external_id (optional provider record id)
- name (required)
- phone (optional unless a configured workflow requires it)
- email (optional)
- company, interest, notes (optional)
- consent flags and consent timestamp/source where supplied
- captured_at, created_at

## Website capture
- Workspace owner creates/rotates a high-entropy public capture key from authenticated settings.
- Public endpoint resolves the key to a workspace; clients cannot choose workspace_id.
- Validate and normalize fields; enforce request size limits, honeypot and per-key rate limiting.
- Deduplicate by normalized phone/email within the workspace.
- Return generic validation/duplicate responses; never expose workspace details.
- Provide a copyable HTML embed snippet that posts to the public endpoint.
- Apply CORS allowlist for configured website domains; do not use wildcard CORS with credentials.

## Facebook Lead Ads
- Connect a Facebook Page and lead form through Meta OAuth.
- Subscribe to leadgen webhook events, verify webhook signatures, fetch lead details server-side using a securely stored Page access token.
- Store provider lead ID for idempotency; acknowledge webhook quickly and process asynchronously.
- Request only required Meta permissions and do not enable until app review/permissions are approved.

## Messenger
- Connect a Facebook Page and subscribe to messaging webhooks.
- Create or match a lead using sender PSID and available profile details; retain channel identity separately from phone/email.
- Respect Meta messaging windows and policy; do not assume Messenger permission grants WhatsApp permission.

## CSV import
- Parse CSV client-side with preview and column mapping.
- Validate rows and show row-level errors before import.
- Submit batches to authenticated API; deduplicate and report created / skipped / failed counts.
- Enforce upload and batch size limits.

## Capture Management UI
- Source cards with status, setup instructions and last-captured timestamp.
- Website: key status, rotate key, allowed domains, embed snippet, send test lead.
- Facebook Lead Ads and Messenger: connect/disconnect, page/form selection, webhook health.
- CSV: upload, preview, map, import and results.
- Activity log for captures, duplicates, validation errors and provider failures.

## Safety and reliability
- Tenant isolation on every read/write.
- Public keys are hashed at rest; never log secrets.
- No automatic marketing messages without channel-specific opt-in and policy checks.
- Idempotency for provider events and CSV retries.
- Rate limiting, payload validation, spam protection and audit logging.

## Implementation sequence
1. Website capture: key management, public endpoint, embed snippet, end-to-end test.
2. CSV import: preview, mapping, batch import and results.
3. Facebook Lead Ads: OAuth, webhook verification and lead retrieval.
4. Messenger: webhook ingestion and identity mapping.
5. Capture Management dashboard and health indicators.

## Existing code constraints
- Extend the existing Cloudflare Worker and D1 schema incrementally.
- Inspect the live D1 schema before applying any migration; the checked-in schema and Worker have historical schema differences.
- Keep existing lead creation and Leads UI working.
- Do not deploy or run production migrations without explicit approval.

# ColdCloud lead capture setup

This release adds persistent CSV imports and Meta Page capture endpoints for Facebook Lead Ads and Messenger. Instagram messaging/content is a separate Meta use case and is not enabled by this Page webhook setup.

## 1. Apply the additive D1 migration

After confirming this is the correct production D1 database, apply only:

```bash
npx wrangler d1 execute coldcloud --remote --file=migrations/2026-12-13-meta-lead-capture.sql
```

Run it from `backend/`. This migration creates the `meta_page_connections` table and indexes; it does not alter existing lead, user, or workspace rows.

## 2. Configure Worker variables and secrets

Set `META_APP_ID` as a Worker variable. Set these as encrypted Worker secrets:

- `META_APP_SECRET`
- `META_WEBHOOK_VERIFY_TOKEN` — generate a long random value and use the exact same value in Meta's Webhooks configuration.
- `JWT_SECRET` — the existing production JWT secret; do not rotate it during this release because it also encrypts stored integration tokens.

The Worker already uses `META_GRAPH_VERSION`. Production `DEV_MODE` is set to `false` in wrangler.toml.

## 3. Configure the Meta app

In Meta for Developers:

1. Add Facebook Login and Webhooks products.
2. Add `usecoldcloud.xyz` as an app domain and allow the app to run on this domain.
3. Configure the Page webhook callback as `https://api.usecoldcloud.xyz/api/meta/webhook`.
4. Enter the same `META_WEBHOOK_VERIFY_TOKEN` secret.
5. Subscribe the Page object to `leadgen`, `messages`, and `messaging_postbacks`. Configure Instagram webhooks separately in the Instagram use case; do not assume the Page subscription enables Instagram events.
6. Request the Page permissions used by the connection flow: `pages_show_list`, `pages_read_engagement`, `leads_retrieval`, `pages_manage_metadata`, and `pages_messaging`.
7. Complete Meta app review / business verification as required before connecting real customer Pages in Live mode. ColdCloud connects every eligible Page returned for the signed-in Meta user. Disconnect individual Pages from the Meta capture panel in ColdCloud.

The app's Page connection flow obtains the Pages available to the signed-in Meta user, subscribes each selected Page to the required webhook fields, and stores the Page access token encrypted in D1.

## 4. Connect Pages

In ColdCloud → Leads → Capture Sources → Facebook Lead Ads or Messenger → Continue with Facebook. Approve the requested permissions and select the Pages in the Meta authorization dialog.

## 5. Verify

- Submit a test Website form and confirm the lead appears with source `Website`.
- Import a CSV with `name` and `phone` columns. ColdCloud reports imported, duplicate, and invalid rows.
- Use Meta's Webhooks test tool for the Page `leadgen` and `messages` fields.
- Confirm Facebook Lead Ads records appear with source `Facebook Lead Ads` and Messenger conversations appear with source `Messenger`.
- Test Instagram messaging separately only after its Instagram product settings, account linkage, permissions, and webhook fields have been configured and reviewed.
- Meta-captured leads are not opted into WhatsApp automatically. A separate, explicit WhatsApp opt-in is required before automated WhatsApp follow-up.

## Notes

- CSV import accepts batches of up to 250 rows per request. The UI splits larger files into batches.
- CSV rows require a name and valid phone number. Duplicate phone numbers are skipped.
- Facebook Lead Ads can provide email without a phone. To preserve those contacts in the current phone-required lead model, the Worker stores a non-routable email-derived identifier in the phone field; it does not grant WhatsApp consent.
- Messenger contacts use a non-routable Messenger identifier in the phone field. They are not WhatsApp opted in.
- Webhook deliveries are acknowledged after processing. Review Worker logs during initial Meta test events.

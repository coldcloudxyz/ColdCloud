# ColdCloud contact form → Cloudflare Worker → Google Sheets

## Architecture
The website sends one POST request to the Cloudflare Worker at `/api/contact`. The Worker validates the request and forwards it to the Google Apps Script web app, which appends the lead to the `Leads` tab in your Google Sheet. The Apps Script URL stays in a Cloudflare Worker secret, not in the website.

## 1. Set up Google Sheets
1. Create a Google Sheet. Copy the ID from its URL (the part between `/d/` and `/edit`).
2. Open Extensions → Apps Script. Paste the contents of `google-apps-script.gs`.
3. Replace `PASTE_YOUR_GOOGLE_SHEET_ID_HERE` with your Sheet ID and save.
4. Deploy → New deployment → Web app. Execute as **Me**; set access to **Anyone**. Deploy and copy the Web app URL ending in `/exec`.
5. If you change the script later, create a new version and update the deployment.

## 2. Deploy the Cloudflare Worker
1. Put `worker.js` and `wrangler.toml` in a new folder (or merge the handler into your existing backend Worker; do not overwrite the existing ColdCloud worker).
2. From that folder run: `npx wrangler deploy`
3. Set the Apps Script URL as a secret: `npx wrangler secret put APPS_SCRIPT_URL` and paste the `/exec` URL when prompted.
4. Confirm `ALLOWED_ORIGIN` in `wrangler.toml` exactly matches your live website origin (for example `https://thecoldcloud.xyz`, no trailing slash). Add a second allowed origin in code if you also need `www` or a staging domain.
5. Your endpoint will be `https://coldcloud-contact-api.<your-workers-subdomain>.workers.dev/api/contact` (or your configured custom Worker domain).

## 3. Connect the website once
In `contact.html`, replace `https://YOUR-WORKER.YOUR-SUBDOMAIN.workers.dev/api/contact` with the deployed Worker endpoint. Upload this `contact.html` once. Future changes to the Google Sheet or forwarding logic happen in the Worker / Apps Script and do not require website edits.

## 4. Test
Submit a test inquiry through the live form. Confirm a new row appears in the `Leads` tab with timestamp, name, email, company, website, and message. Also test an invalid email and confirm the form shows an error rather than a false success.

## Important
- Never put the Google Sheet ID, service credentials, or Apps Script URL in public frontend code. The Apps Script URL is stored as a Cloudflare secret.
- This is a basic contact endpoint. Before heavy public traffic, add Cloudflare Turnstile or rate limiting.
- If your website uses `www` as its canonical origin, set `ALLOWED_ORIGIN` to that exact origin.

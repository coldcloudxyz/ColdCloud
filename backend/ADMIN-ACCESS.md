# ColdCloud Master Admin access

The internal admin overview is available at:

- `/app/admin.html`
- API: `GET /api/admin/overview`

## Access control

The API does not trust a role sent by the browser. It validates the existing signed ColdCloud session, loads the user from D1, checks that the account email matches the `COLDCLOUD_ADMIN_EMAIL` Worker secret, and requires the account's email to be verified.

Before deploying the backend change, configure the allowlisted account email as a Worker secret:

```powershell
cd backend
npx wrangler secret put COLDCLOUD_ADMIN_EMAIL
```

Enter the exact email address of the verified ColdCloud account that should have internal admin access. Do not put this value in `wrangler.toml`, frontend code, or Git.

Then deploy the API Worker through the normal reviewed deployment process. The admin page uses the existing `cc_token` session token. Sign in to ColdCloud first, then open `/app/admin.html`.

## Current scope

The first version is read-only. It shows workspace, user, lead and conversation totals and a client workspace list. It does not yet support creating clients, changing client settings, managing agents, viewing messages, or impersonating client users.

## Important

The admin page is not a substitute for backend authorization. Keep all future admin actions behind the same server-side allowlist check (or a properly managed admin-role system). Do not add admin-only actions that rely only on hiding frontend controls.

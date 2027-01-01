/** ColdCloud contact API — Cloudflare Worker
 * Receives the public website form, validates it, then forwards it to the
 * Google Apps Script web app that appends the lead to Google Sheets.
 * Configure APPS_SCRIPT_URL and ALLOWED_ORIGIN as Worker secrets/vars.
 */
const json = (data, status, origin) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
    "Cache-Control": "no-store"
  }
});

export default {
  async fetch(request, env) {
    const allowedOrigin = env.ALLOWED_ORIGIN || "https://usecoldcloud.xyz";
    const requestOrigin = request.headers.get("Origin") || "";
    const corsOrigin = requestOrigin === allowedOrigin ? allowedOrigin : "null";

    if (request.method === "OPTIONS") {
      if (requestOrigin !== allowedOrigin) return new Response(null, { status: 403 });
      return new Response(null, { status: 204, headers: {
        "Access-Control-Allow-Origin": allowedOrigin,
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin"
      }});
    }
    const url = new URL(request.url);
    if (url.pathname !== "/api/contact") {
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return json({ ok: false, error: "Not found" }, 404, corsOrigin);
    }
    if (request.method !== "POST") return json({ ok: false, error: "Method not allowed" }, 405, corsOrigin);
    if (requestOrigin && requestOrigin !== allowedOrigin) return json({ ok: false, error: "Origin not allowed" }, 403, corsOrigin);
    if (!env.APPS_SCRIPT_URL) return json({ ok: false, error: "Contact service is not configured" }, 503, corsOrigin);

    let data;
    try {
      const length = Number(request.headers.get("Content-Length") || 0);
      if (length > 12000) return json({ ok: false, error: "Request too large" }, 413, corsOrigin);
      data = await request.json();
    } catch {
      return json({ ok: false, error: "Invalid JSON" }, 400, corsOrigin);
    }
    // Honeypot: return success without forwarding bot submissions.
    if (String(data.fax_number || "").trim()) return json({ ok: true }, 200, corsOrigin);

    const fields = ["name", "email", "company", "message"];
    for (const key of fields) {
      if (!String(data[key] || "").trim()) return json({ ok: false, error: `Missing ${key}` }, 400, corsOrigin);
    }
    if (String(data.name).length > 120 || String(data.email).length > 254 ||
        String(data.company).length > 160 || String(data.website || "").length > 500 ||
        String(data.message).length > 5000) {
      return json({ ok: false, error: "One or more fields are too long" }, 400, corsOrigin);
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(data.email).trim())) {
      return json({ ok: false, error: "Please enter a valid email address" }, 400, corsOrigin);
    }

    const payload = {
      name: String(data.name).trim(),
      email: String(data.email).trim(),
      company: String(data.company).trim(),
      website: String(data.website || "").trim(),
      message: String(data.message).trim(),
      fax_number: ""
    };
    try {
      const upstream = await fetch(env.APPS_SCRIPT_URL, {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body: JSON.stringify(payload),
        redirect: "follow"
      });
      if (!upstream.ok) return json({ ok: false, error: "Could not save your inquiry" }, 502, corsOrigin);
      const result = await upstream.json().catch(() => null);
      if (!result || result.ok !== true) return json({ ok: false, error: "Could not save your inquiry" }, 502, corsOrigin);
      return json({ ok: true }, 200, corsOrigin);
    } catch (error) {
      console.error("Google Sheets forwarding failed", error);
      return json({ ok: false, error: "Contact service temporarily unavailable" }, 502, corsOrigin);
    }
  }
};

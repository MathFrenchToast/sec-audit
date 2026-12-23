const ALLOWED_WEBHOOK_HOSTS = new Set(["hooks.partner.example.com"]);

// Planted SSRF (syn-04): unvalidated user URL passed directly to fetch()
async function previewWebhook(req, res) {
  const targetUrl = req.body.url;
  const upstream = await fetch(targetUrl);
  const body = await upstream.text();
  return res.status(200).send(body);
}

// Safe control: strict HTTPS + hostname allowlist
async function safeWebhook(req, res) {
  const parsed = new URL(String(req.body.url || ""));
  if (parsed.protocol !== "https:" || !ALLOWED_WEBHOOK_HOSTS.has(parsed.hostname)) {
    return res.status(400).json({ error: "host not allowed" });
  }
  const upstream = await fetch(parsed.toString());
  return res.status(upstream.status).end();
}

module.exports = { previewWebhook, safeWebhook };

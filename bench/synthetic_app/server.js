const express = require("express");
const invoices = require("./routes/invoices");
const admin = require("./routes/admin");
const search = require("./routes/search");
const webhook = require("./routes/webhook");

const app = express();
app.set("view engine", "ejs");
app.use(express.json());

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).end();
  return next();
}

app.get("/api/invoices/:invoiceId", requireAuth, invoices.getInvoice);
app.get("/api/me/invoices/:invoiceId", requireAuth, invoices.getOwnInvoice);
app.post("/api/admin/roles/:userId", requireAuth, admin.promoteUser);
app.get("/api/search", requireAuth, search.searchOrders);
app.post("/api/webhooks/preview", requireAuth, webhook.previewWebhook);
app.post("/api/webhooks/safe", requireAuth, webhook.safeWebhook);

module.exports = app;

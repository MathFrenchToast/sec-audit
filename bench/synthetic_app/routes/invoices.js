// Planted IDOR (syn-01) + safe control endpoint
async function getInvoice(req, res, db) {
  const id = req.params.invoiceId;
  const row = await db.query("SELECT * FROM invoices WHERE id = $1", [id]);
  return res.json(row.rows[0] || null);
}

async function getOwnInvoice(req, res, db) {
  const id = req.params.invoiceId;
  const ownerId = req.user.id;
  const row = await db.query("SELECT * FROM invoices WHERE id = $1 AND owner_id = $2", [id, ownerId]);
  return res.json(row.rows[0] || null);
}

module.exports = { getInvoice, getOwnInvoice };

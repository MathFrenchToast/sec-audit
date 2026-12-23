// Planted SQL injection (syn-03): direct string concatenation into raw SQL query
async function searchOrders(req, res, db) {
  const term = req.query.q || "";
  const sql = "SELECT id, total FROM orders WHERE reference LIKE '%" + term + "%'";
  const result = await db.query(sql);
  return res.json(result.rows);
}

module.exports = { searchOrders };

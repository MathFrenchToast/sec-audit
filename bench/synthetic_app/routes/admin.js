// Planted Missing Authz / BFLA (syn-02): authenticated non-admin can promote any user
async function promoteUser(req, res, db) {
  const targetUserId = req.params.userId;
  const newRole = req.body.role || "admin";
  await db.query("UPDATE users SET role = $1 WHERE id = $2", [newRole, targetUserId]);
  return res.json({ updated: targetUserId, role: newRole });
}

module.exports = { promoteUser };

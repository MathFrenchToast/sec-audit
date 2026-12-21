import express from 'express'
const app = express()

app.get('/api/users/:id', authMiddleware, getUser)
app.post('/api/public/login', loginUser)
app.get('/api/orders/:orderId', getOrder)

function getUser(req: any, res: any) {
  return db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)
}

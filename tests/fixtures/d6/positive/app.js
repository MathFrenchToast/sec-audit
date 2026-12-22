const express = require('express');
const cors = require('cors');
const session = require('express-session');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.use(session({
  secret: 'hardcoded-session-secret-123',
  cookie: { httpOnly: false, secure: false }
}));

function verifyToken(token) {
  return jwt.verify(token, 'hardcoded-jwt-secret', { algorithms: ['HS256', 'none'] });
}

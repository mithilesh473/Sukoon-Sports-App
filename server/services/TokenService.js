const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const { db } = require('../db/database');

const generateAccessToken = (user) => {
  return jwt.sign(
    { id: user.id, email: user.email, name: user.name },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
  );
};

const generateRefreshToken = async (userId) => {
  const token = uuidv4();
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(); // 30 days

  await db.execute({
    sql: `INSERT INTO refresh_tokens (id, user_id, token, expires_at) VALUES (?, ?, ?, ?)`,
    args: [uuidv4(), userId, token, expiresAt],
  });

  return token;
};

const verifyAccessToken = (token) => {
  return jwt.verify(token, process.env.JWT_SECRET);
};

const rotateRefreshToken = async (oldToken) => {
  const result = await db.execute({
    sql: `SELECT * FROM refresh_tokens WHERE token = ? AND expires_at > datetime('now')`,
    args: [oldToken],
  });

  if (!result.rows.length) throw new Error('Invalid or expired refresh token');

  const { user_id } = result.rows[0];

  // Delete old token
  await db.execute({ sql: `DELETE FROM refresh_tokens WHERE token = ?`, args: [oldToken] });

  // Issue new tokens
  const userResult = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [user_id] });
  if (!userResult.rows.length) throw new Error('User not found');

  const user = userResult.rows[0];
  const newAccessToken = generateAccessToken(user);
  const newRefreshToken = await generateRefreshToken(user_id);

  return { accessToken: newAccessToken, refreshToken: newRefreshToken, user };
};

const revokeRefreshToken = async (token) => {
  await db.execute({ sql: `DELETE FROM refresh_tokens WHERE token = ?`, args: [token] });
};

const revokeAllUserTokens = async (userId) => {
  await db.execute({ sql: `DELETE FROM refresh_tokens WHERE user_id = ?`, args: [userId] });
};

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  rotateRefreshToken,
  revokeRefreshToken,
  revokeAllUserTokens,
};
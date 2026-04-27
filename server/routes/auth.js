const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const { OAuth2Client } = require('google-auth-library');

const { db } = require('../db/database');
const {
  generateAccessToken,
  generateRefreshToken,
  rotateRefreshToken,
  revokeRefreshToken,
  revokeAllUserTokens,
} = require('../services/tokenService');
const {
  sendVerificationEmail,
  sendPasswordResetEmail,
  sendWelcomeEmail,
} = require('../services/emailService');
const { authenticate } = require('../middleware/authMiddleware');
const {
  validate,
  signupRules,
  loginRules,
  forgotPasswordRules,
  resetPasswordRules,
} = require('../middleware/validationMiddleware');

const router = express.Router();
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// ─── Helpers ────────────────────────────────────────────────────────────────

const sanitizeUser = (user) => ({
  id: user.id,
  name: user.name,
  email: user.email,
  avatar: user.avatar,
  provider: user.provider,
  isVerified: Boolean(user.is_verified),
  createdAt: user.created_at,
});

const generateSecureToken = () => crypto.randomBytes(32).toString('hex');

// ─── POST /api/auth/signup ───────────────────────────────────────────────────
router.post('/signup', signupRules, validate, async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Check if email already exists
    const existing = await db.execute({
      sql: `SELECT id, provider FROM users WHERE email = ?`,
      args: [email],
    });

    if (existing.rows.length) {
      const user = existing.rows[0];
      if (user.provider === 'google') {
        return res.status(409).json({
          success: false,
          message: 'This email is linked to a Google account. Please sign in with Google.',
          code: 'USE_GOOGLE',
        });
      }
      return res.status(409).json({
        success: false,
        message: 'An account with this email already exists.',
        code: 'EMAIL_EXISTS',
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);
    const userId = uuidv4();

    await db.execute({
      sql: `INSERT INTO users (id, name, email, password, provider, is_verified)
            VALUES (?, ?, ?, ?, 'local', 0)`,
      args: [userId, name, email, hashedPassword],
    });

    // Create email verification token
    const verifyToken = generateSecureToken();
    const verifyExpires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

    await db.execute({
      sql: `INSERT INTO email_verification_tokens (id, user_id, token, expires_at)
            VALUES (?, ?, ?, ?)`,
      args: [uuidv4(), userId, verifyToken, verifyExpires],
    });

    // Send verification email (non-blocking)
    sendVerificationEmail(email, name, verifyToken).catch(console.error);

    return res.status(201).json({
      success: true,
      message: 'Account created! Please check your email to verify your account.',
    });
  } catch (err) {
    console.error('Signup error:', err);
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
});

// ─── POST /api/auth/login ────────────────────────────────────────────────────
router.post('/login', loginRules, validate, async (req, res) => {
  try {
    const { email, password } = req.body;

    const result = await db.execute({
      sql: `SELECT * FROM users WHERE email = ?`,
      args: [email],
    });

    const user = result.rows[0];

    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'No account found with this email.',
        code: 'USER_NOT_FOUND',
      });
    }

    if (user.provider === 'google') {
      return res.status(401).json({
        success: false,
        message: 'This account uses Google sign-in. Please continue with Google.',
        code: 'USE_GOOGLE',
      });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({
        success: false,
        message: 'Incorrect password.',
        code: 'WRONG_PASSWORD',
      });
    }

    if (!user.is_verified) {
      return res.status(403).json({
        success: false,
        message: 'Please verify your email before logging in.',
        code: 'EMAIL_NOT_VERIFIED',
      });
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = await generateRefreshToken(user.id);

    return res.json({
      success: true,
      message: 'Logged in successfully.',
      data: {
        user: sanitizeUser(user),
        accessToken,
        refreshToken,
      },
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
});

// ─── POST /api/auth/google ───────────────────────────────────────────────────
// Receives the Google ID token from the frontend after user signs in with Google
router.post('/google', async (req, res) => {
  try {
    const { idToken } = req.body;

    if (!idToken) {
      return res.status(400).json({ success: false, message: 'Google ID token required' });
    }

    // Verify token with Google
    const ticket = await googleClient.verifyIdToken({
      idToken,
      audience: process.env.GOOGLE_CLIENT_ID,
    });

    const payload = ticket.getPayload();
    const { sub: googleId, email, name, picture } = payload;

    if (!email) {
      return res.status(400).json({ success: false, message: 'No email returned from Google' });
    }

    // Check if user exists by google_id or email
    let userResult = await db.execute({
      sql: `SELECT * FROM users WHERE google_id = ? OR email = ?`,
      args: [googleId, email],
    });

    let user = userResult.rows[0];
    let isNewUser = false;

    if (!user) {
      // New user — create account
      const userId = uuidv4();
      await db.execute({
        sql: `INSERT INTO users (id, name, email, avatar, provider, google_id, is_verified)
              VALUES (?, ?, ?, ?, 'google', ?, 1)`,
        args: [userId, name, email, picture || null, googleId],
      });

      const newUser = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [userId] });
      user = newUser.rows[0];
      isNewUser = true;

      // Send welcome email (non-blocking)
      sendWelcomeEmail(email, name).catch(console.error);
    } else if (user.provider === 'local') {
      // Existing local account — link Google to it
      await db.execute({
        sql: `UPDATE users SET google_id = ?, avatar = ?, provider = 'google', is_verified = 1,
              updated_at = datetime('now') WHERE id = ?`,
        args: [googleId, picture || user.avatar, user.id],
      });

      const updated = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [user.id] });
      user = updated.rows[0];
    } else {
      // Existing Google user — just update avatar in case it changed
      await db.execute({
        sql: `UPDATE users SET avatar = ?, updated_at = datetime('now') WHERE id = ?`,
        args: [picture || user.avatar, user.id],
      });
      const updated = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [user.id] });
      user = updated.rows[0];
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = await generateRefreshToken(user.id);

    return res.json({
      success: true,
      message: isNewUser ? 'Account created with Google!' : 'Signed in with Google.',
      data: {
        user: sanitizeUser(user),
        accessToken,
        refreshToken,
        isNewUser,
      },
    });
  } catch (err) {
    console.error('Google auth error:', err);
    if (err.message?.includes('Token used too late') || err.message?.includes('Invalid token')) {
      return res.status(401).json({ success: false, message: 'Invalid or expired Google token.' });
    }
    return res.status(500).json({ success: false, message: 'Google sign-in failed. Please try again.' });
  }
});

// ─── POST /api/auth/forgot-password ─────────────────────────────────────────
router.post('/forgot-password', forgotPasswordRules, validate, async (req, res) => {
  try {
    const { email } = req.body;

    const result = await db.execute({
      sql: `SELECT * FROM users WHERE email = ?`,
      args: [email],
    });

    // Always return 200 to prevent email enumeration
    if (!result.rows.length) {
      return res.json({
        success: true,
        message: 'If an account with that email exists, a reset link has been sent.',
      });
    }

    const user = result.rows[0];

    if (user.provider === 'google') {
      return res.json({
        success: true,
        message: 'If an account with that email exists, a reset link has been sent.',
      });
    }

    // Invalidate any existing reset tokens for this user
    await db.execute({
      sql: `DELETE FROM password_reset_tokens WHERE user_id = ?`,
      args: [user.id],
    });

    const resetToken = generateSecureToken();
    const resetExpires = new Date(Date.now() + 60 * 60 * 1000).toISOString(); // 1 hour

    await db.execute({
      sql: `INSERT INTO password_reset_tokens (id, user_id, token, expires_at)
            VALUES (?, ?, ?, ?)`,
      args: [uuidv4(), user.id, resetToken, resetExpires],
    });

    sendPasswordResetEmail(email, user.name, resetToken).catch(console.error);

    return res.json({
      success: true,
      message: 'If an account with that email exists, a reset link has been sent.',
    });
  } catch (err) {
    console.error('Forgot password error:', err);
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
});

// ─── POST /api/auth/reset-password ──────────────────────────────────────────
router.post('/reset-password', resetPasswordRules, validate, async (req, res) => {
  try {
    const { token, password } = req.body;

    const result = await db.execute({
      sql: `SELECT prt.*, u.id as uid FROM password_reset_tokens prt
            JOIN users u ON u.id = prt.user_id
            WHERE prt.token = ?
              AND prt.used = 0
              AND prt.expires_at > datetime('now')`,
      args: [token],
    });

    if (!result.rows.length) {
      return res.status(400).json({
        success: false,
        message: 'This reset link is invalid or has expired.',
        code: 'INVALID_TOKEN',
      });
    }

    const { user_id, id: tokenId } = result.rows[0];
    const hashedPassword = await bcrypt.hash(password, 12);

    // Update password
    await db.execute({
      sql: `UPDATE users SET password = ?, updated_at = datetime('now') WHERE id = ?`,
      args: [hashedPassword, user_id],
    });

    // Mark token as used
    await db.execute({
      sql: `UPDATE password_reset_tokens SET used = 1 WHERE id = ?`,
      args: [tokenId],
    });

    // Revoke all refresh tokens (force re-login on all devices)
    await revokeAllUserTokens(user_id);

    return res.json({
      success: true,
      message: 'Password reset successfully. Please log in with your new password.',
    });
  } catch (err) {
    console.error('Reset password error:', err);
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
});

// ─── POST /api/auth/verify-email ─────────────────────────────────────────────
router.post('/verify-email', async (req, res) => {
  try {
    const { token } = req.body;

    if (!token) {
      return res.status(400).json({ success: false, message: 'Verification token required' });
    }

    const result = await db.execute({
      sql: `SELECT * FROM email_verification_tokens
            WHERE token = ? AND expires_at > datetime('now')`,
      args: [token],
    });

    if (!result.rows.length) {
      return res.status(400).json({
        success: false,
        message: 'This verification link is invalid or has expired.',
        code: 'INVALID_TOKEN',
      });
    }

    const { user_id } = result.rows[0];

    // Mark user as verified
    await db.execute({
      sql: `UPDATE users SET is_verified = 1, updated_at = datetime('now') WHERE id = ?`,
      args: [user_id],
    });

    // Delete used token
    await db.execute({
      sql: `DELETE FROM email_verification_tokens WHERE user_id = ?`,
      args: [user_id],
    });

    // Get user and send welcome email
    const userResult = await db.execute({ sql: `SELECT * FROM users WHERE id = ?`, args: [user_id] });
    if (userResult.rows.length) {
      sendWelcomeEmail(userResult.rows[0].email, userResult.rows[0].name).catch(console.error);
    }

    return res.json({ success: true, message: 'Email verified! You can now log in.' });
  } catch (err) {
    console.error('Verify email error:', err);
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
});

// ─── POST /api/auth/resend-verification ──────────────────────────────────────
router.post('/resend-verification', async (req, res) => {
  try {
    const { email } = req.body;

    const result = await db.execute({
      sql: `SELECT * FROM users WHERE email = ?`,
      args: [email],
    });

    // Always return 200
    if (!result.rows.length || result.rows[0].is_verified) {
      return res.json({ success: true, message: 'If applicable, a new verification link has been sent.' });
    }

    const user = result.rows[0];

    // Remove old token
    await db.execute({
      sql: `DELETE FROM email_verification_tokens WHERE user_id = ?`,
      args: [user.id],
    });

    const verifyToken = generateSecureToken();
    const verifyExpires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

    await db.execute({
      sql: `INSERT INTO email_verification_tokens (id, user_id, token, expires_at)
            VALUES (?, ?, ?, ?)`,
      args: [uuidv4(), user.id, verifyToken, verifyExpires],
    });

    sendVerificationEmail(email, user.name, verifyToken).catch(console.error);

    return res.json({ success: true, message: 'If applicable, a new verification link has been sent.' });
  } catch (err) {
    console.error('Resend verification error:', err);
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
});

// ─── POST /api/auth/refresh ───────────────────────────────────────────────────
router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ success: false, message: 'Refresh token required' });
    }

    const { accessToken, refreshToken: newRefreshToken, user } = await rotateRefreshToken(refreshToken);

    return res.json({
      success: true,
      data: {
        user: sanitizeUser(user),
        accessToken,
        refreshToken: newRefreshToken,
      },
    });
  } catch (err) {
    return res.status(401).json({ success: false, message: err.message || 'Invalid refresh token' });
  }
});

// ─── POST /api/auth/logout ───────────────────────────────────────────────────
router.post('/logout', authenticate, async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (refreshToken) await revokeRefreshToken(refreshToken);

    return res.json({ success: true, message: 'Logged out successfully.' });
  } catch (err) {
    console.error('Logout error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─── POST /api/auth/logout-all ───────────────────────────────────────────────
router.post('/logout-all', authenticate, async (req, res) => {
  try {
    await revokeAllUserTokens(req.user.id);
    return res.json({ success: true, message: 'Logged out from all devices.' });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─── GET /api/auth/me ────────────────────────────────────────────────────────
router.get('/me', authenticate, async (req, res) => {
  try {
    const result = await db.execute({
      sql: `SELECT * FROM users WHERE id = ?`,
      args: [req.user.id],
    });

    if (!result.rows.length) {
      return res.status(404).json({ success: false, message: 'User not found' });
    }

    return res.json({ success: true, data: { user: sanitizeUser(result.rows[0]) } });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

module.exports = router;
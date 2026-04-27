require('dotenv').config();
 
const express = require('express');
const cors = require('cors');
const { initSchema } = require('./db/database');
 
const authRoutes = require('./routes/auth');
 
const app = express();
const PORT = process.env.PORT || 5000;
 
// ─── Middleware ──────────────────────────────────────────────────────────────
app.use(cors({
  origin: process.env.CLIENT_URL || 'http://localhost:5173',
  credentials: true,
}));
 
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
 
// Request logger (dev only)
if (process.env.NODE_ENV !== 'production') {
  app.use((req, _res, next) => {
    console.log(`  ${req.method} ${req.path}`);
    next();
  });
}
 
// ─── Routes ─────────────────────────────────────────────────────────────────
app.use('/api/auth', authRoutes);
 
// Health check
app.get('/api/health', (_req, res) => {
  res.json({ success: true, message: 'SportsApp API is running', timestamp: new Date().toISOString() });
});
 
// 404
app.use((_req, res) => {
  res.status(404).json({ success: false, message: 'Route not found' });
});
 
// Global error handler
app.use((err, _req, res, _next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ success: false, message: 'Internal server error' });
});
 
// ─── Start ───────────────────────────────────────────────────────────────────
const start = async () => {
  await initSchema();
  app.listen(PORT, () => {
    console.log(`\n🚀 SportsApp API running on http://localhost:${PORT}`);
    console.log(`📋 Health check: http://localhost:${PORT}/api/health\n`);
    console.log('Auth endpoints:');
    console.log(`  POST /api/auth/signup`);
    console.log(`  POST /api/auth/login`);
    console.log(`  POST /api/auth/google`);
    console.log(`  POST /api/auth/forgot-password`);
    console.log(`  POST /api/auth/reset-password`);
    console.log(`  POST /api/auth/verify-email`);
    console.log(`  POST /api/auth/resend-verification`);
    console.log(`  POST /api/auth/refresh`);
    console.log(`  POST /api/auth/logout`);
    console.log(`  GET  /api/auth/me\n`);
  });
};
 
start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
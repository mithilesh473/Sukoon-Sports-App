const nodemailer = require('nodemailer');

const createTransporter = () => {
  return nodemailer.createTransport({
    host: process.env.EMAIL_HOST || 'smtp.gmail.com',
    port: parseInt(process.env.EMAIL_PORT) || 587,
    secure: false,
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS,
    },
  });
};

const baseTemplate = (content) => `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <style>
    body { margin:0; padding:0; background:#f4f4f5; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; }
    .wrapper { max-width:520px; margin:40px auto; background:#fff; border-radius:12px; overflow:hidden; box-shadow:0 2px 8px rgba(0,0,0,0.08); }
    .header { background:#6d28d9; padding:28px 32px; }
    .header h1 { margin:0; color:#fff; font-size:22px; font-weight:600; letter-spacing:-0.3px; }
    .header p { margin:4px 0 0; color:#c4b5fd; font-size:13px; }
    .body { padding:32px; }
    .body p { color:#374151; font-size:15px; line-height:1.6; margin:0 0 16px; }
    .btn { display:inline-block; background:#6d28d9; color:#fff !important; text-decoration:none; padding:13px 28px; border-radius:8px; font-size:15px; font-weight:500; margin:8px 0 16px; }
    .note { font-size:13px !important; color:#9ca3af !important; }
    .divider { border:none; border-top:1px solid #f3f4f6; margin:24px 0; }
    .footer { padding:20px 32px; background:#fafafa; border-top:1px solid #f3f4f6; }
    .footer p { margin:0; font-size:12px; color:#9ca3af; }
  </style>
</head>
<body>
  <div class="wrapper">
    <div class="header">
      <h1>🏸 SportsApp</h1>
      <p>Play together. Stay connected.</p>
    </div>
    <div class="body">${content}</div>
    <div class="footer">
      <p>You received this email because you have an account on SportsApp. If you didn't request this, you can safely ignore it.</p>
    </div>
  </div>
</body>
</html>
`;

const sendVerificationEmail = async (email, name, token) => {
  const transporter = createTransporter();
  const verifyUrl = `${process.env.CLIENT_URL}/verify-email?token=${token}`;

  await transporter.sendMail({
    from: process.env.EMAIL_FROM,
    to: email,
    subject: 'Verify your SportsApp email',
    html: baseTemplate(`
      <p>Hi <strong>${name}</strong>,</p>
      <p>Welcome to SportsApp! Please verify your email address to get started.</p>
      <a href="${verifyUrl}" class="btn">Verify Email</a>
      <hr class="divider"/>
      <p class="note">This link expires in 24 hours. If you didn't create an account, you can ignore this email.</p>
    `),
  });
};

const sendPasswordResetEmail = async (email, name, token) => {
  const transporter = createTransporter();
  const resetUrl = `${process.env.CLIENT_URL}/reset-password?token=${token}`;

  await transporter.sendMail({
    from: process.env.EMAIL_FROM,
    to: email,
    subject: 'Reset your SportsApp password',
    html: baseTemplate(`
      <p>Hi <strong>${name}</strong>,</p>
      <p>We received a request to reset your password. Click the button below to choose a new one.</p>
      <a href="${resetUrl}" class="btn">Reset Password</a>
      <hr class="divider"/>
      <p class="note">This link expires in 1 hour. If you didn't request a password reset, you can safely ignore this email.</p>
    `),
  });
};

const sendWelcomeEmail = async (email, name) => {
  const transporter = createTransporter();

  await transporter.sendMail({
    from: process.env.EMAIL_FROM,
    to: email,
    subject: 'Welcome to SportsApp! 🏸',
    html: baseTemplate(`
      <p>Hi <strong>${name}</strong>,</p>
      <p>Your account is all set up. Here's what you can do on SportsApp:</p>
      <p>🏸 &nbsp;<strong>Pick a sport</strong> — Badminton, Pickleball, Volleyball, Cricket, Football, and more</p>
      <p>👥 &nbsp;<strong>Add friends</strong> — Build your squad and create groups</p>
      <p>📊 &nbsp;<strong>Run polls</strong> — Vote on which sport to play and let the majority decide</p>
      <p>🏟️ &nbsp;<strong>Book courts</strong> — Confirm sessions and notify everyone automatically</p>
      <a href="${process.env.CLIENT_URL}/dashboard" class="btn">Go to Dashboard</a>
    `),
  });
};

module.exports = { sendVerificationEmail, sendPasswordResetEmail, sendWelcomeEmail };
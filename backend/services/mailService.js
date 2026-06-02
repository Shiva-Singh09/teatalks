const nodemailer = require('nodemailer');

let transporter;

function getTransporter() {
  if (transporter) {
    return transporter;
  }

  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS } = process.env;

  console.log('[mailService] SMTP config check —', {
    SMTP_HOST: SMTP_HOST || '(not set)',
    SMTP_PORT: SMTP_PORT || '(not set)',
    SMTP_USER: SMTP_USER || '(not set)',
    SMTP_PASS: SMTP_PASS ? '(set)' : '(not set)',
  });

  if (!SMTP_HOST || !SMTP_PORT || !SMTP_USER || !SMTP_PASS) {
    console.warn('[mailService] One or more SMTP env vars are missing — email sending is disabled.');
    return null;
  }

  transporter = nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT),
    secure: Number(SMTP_PORT) === 465,
    auth: {
      user: SMTP_USER,
      pass: SMTP_PASS,
    },
  });

  console.log(`[mailService] Transporter created (host=${SMTP_HOST}, port=${SMTP_PORT}, secure=${Number(SMTP_PORT) === 465})`);
  return transporter;
}

async function sendPasswordResetOtp(toEmail, otp) {
  const from = process.env.SMTP_FROM || process.env.SMTP_USER || 'no-reply@teatalks.local';
  const subject = 'TeaTalks Password Reset OTP';
  const text = `Your TeaTalks OTP is ${otp}. It expires in 10 minutes. If you did not request this, ignore this email.`;
  const html = `<p>Your TeaTalks OTP is <strong>${otp}</strong>.</p><p>It expires in 10 minutes.</p><p>If you did not request this, ignore this email.</p>`;

  const tx = getTransporter();
  if (!tx) {
    console.log(`[mailService] SMTP unavailable — password reset OTP for ${toEmail}: ${otp}`);
    return;
  }

  try {
    const info = await tx.sendMail({ from, to: toEmail, subject, text, html });
    console.log(`[mailService] Password reset OTP sent to ${toEmail} — messageId: ${info.messageId}`);
  } catch (err) {
    console.error(`[mailService] Failed to send password reset OTP to ${toEmail}:`, err.message);
    console.log(`[mailService] Fallback — password reset OTP for ${toEmail}: ${otp}`);
    throw err;
  }
}

async function sendRegistrationOtp(toEmail, otp) {
  const from = process.env.SMTP_FROM || process.env.SMTP_USER || 'no-reply@teatalks.local';
  const subject = 'TeaTalks Registration OTP';
  const text = `Your TeaTalks signup OTP is ${otp}. It expires in 10 minutes. If you did not request this, ignore this email.`;
  const html = `<p>Your TeaTalks signup OTP is <strong>${otp}</strong>.</p><p>It expires in 10 minutes.</p><p>If you did not request this, ignore this email.</p>`;

  const tx = getTransporter();
  if (!tx) {
    console.log(`[mailService] SMTP unavailable — registration OTP for ${toEmail}: ${otp}`);
    return;
  }

  try {
    const info = await tx.sendMail({ from, to: toEmail, subject, text, html });
    console.log(`[mailService] Registration OTP sent to ${toEmail} — messageId: ${info.messageId}`);
  } catch (err) {
    console.error(`[mailService] Failed to send registration OTP to ${toEmail}:`, err.message);
    console.log(`[mailService] Fallback — registration OTP for ${toEmail}: ${otp}`);
    throw err;
  }
}

async function sendTestEmail(toEmail) {
  const from = process.env.SMTP_FROM || process.env.SMTP_USER || 'no-reply@teatalks.local';
  const subject = 'TeaTalks SMTP Test';
  const text = 'This is a test email from TeaTalks. If you received this, SMTP is configured correctly.';
  const html = '<p>This is a test email from <strong>TeaTalks</strong>.</p><p>If you received this, SMTP is configured correctly.</p>';

  const tx = getTransporter();
  if (!tx) {
    const msg = 'SMTP is not configured — check SMTP_HOST, SMTP_PORT, SMTP_USER, and SMTP_PASS environment variables.';
    console.warn(`[mailService] sendTestEmail: ${msg}`);
    throw new Error(msg);
  }

  const info = await tx.sendMail({ from, to: toEmail, subject, text, html });
  console.log(`[mailService] Test email sent to ${toEmail} — messageId: ${info.messageId}`);
  return info;
}

module.exports = {
  sendPasswordResetOtp,
  sendRegistrationOtp,
  sendTestEmail,
};

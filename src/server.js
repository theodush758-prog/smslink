require('dotenv').config();
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const http = require('http');
const path = require('path');
const fs = require('fs/promises');
const { Server } = require('socket.io');
const { db, ready: databaseReady } = require('./db');
const { sendSms, queryGatewayStatus, verifyTextBeeSignature, getMode, isConfigured, getConfigurationError } = require('./sms');
const { calculateSmsSegments } = require('./sms-encoding');

const app = express();
const server = http.createServer(app);
const io = new Server(server);
function asyncHandler(handler) {
  return function wrappedAsyncHandler(req, res, next) {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}
for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
  const original = app[method].bind(app);
  app[method] = (route, ...handlers) => original(route, ...handlers.map(handler =>
    Array.isArray(handler) ? handler.map(asyncHandler) : asyncHandler(handler)));
}
const PORT = Number(process.env.PORT || 3000);
const TEST_SMS = 2;
async function getFreePlan() { return (await db.prepare("SELECT * FROM plans WHERE code='free'").get()); }
const MAX_SEND_ATTEMPTS = Math.max(1, Number(process.env.MAX_SMS_ATTEMPTS || 8));
const MESSAGE_REVIEW_THRESHOLD = Math.max(1, Number(process.env.SMS_REVIEW_THRESHOLD || 20));
const TERMS_VERSION = '2026-12';
const TOKEN_TTL_MS = 30 * 60 * 1000;
const EMAIL_CODE_TTL_MS = 10 * 60 * 1000;
const EMAIL_CODE_MAX_ATTEMPTS = 5;
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
function isEmailConfigured() { return Boolean(process.env.GAS_WEB_APP_URL && process.env.GAS_SHARED_SECRET); }
if (process.env.NODE_ENV === 'production') {
  if (getMode() === 'demo') throw new Error('SMS_MODE=demo is not allowed in production.');
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)
    throw new Error('Production requires a SESSION_SECRET of at least 32 characters.');
  if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12)
    throw new Error('Production requires ADMIN_USERNAME and an ADMIN_PASSWORD of at least 12 characters.');
}

class DatabaseSessionStore extends session.Store {
  async get(sid, cb) {
    try {
      const row = (await (db.prepare('SELECT sess, expired FROM sessions WHERE sid=?').get(sid)));
      if (!row) return cb(null, null);
      if (row.expired <= Date.now()) {
        (await (db.prepare('DELETE FROM sessions WHERE sid=?').run(sid)));
        return cb(null, null);
      }
      cb(null, JSON.parse(row.sess));
    } catch (e) { cb(e); }
  }
  async set(sid, sess, cb = () => {}) {
    try {
      const expires = sess.cookie?.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + (sess.cookie?.maxAge || SESSION_TTL_MS);
      (await (db.prepare(`INSERT INTO sessions(sid,sess,expired) VALUES(?,?,?)
        ON CONFLICT(sid) DO UPDATE SET sess=excluded.sess, expired=excluded.expired`)
        .run(sid, JSON.stringify(sess), expires)));
      cb(null);
    } catch (e) { cb(e); }
  }
  async destroy(sid, cb = () => {}) {
    try { (await (db.prepare('DELETE FROM sessions WHERE sid=?').run(sid))); cb(null); } catch (e) { cb(e); }
  }
  async touch(sid, sess, cb = () => {}) {
    try {
      const expires = sess.cookie?.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + (sess.cookie?.maxAge || SESSION_TTL_MS);
      (await (db.prepare('UPDATE sessions SET expired=? WHERE sid=?').run(expires, sid)));
      cb(null);
    } catch (e) { cb(e); }
  }
}

function normalizePhone(value) {
  let s = String(value || '').trim().replace(/[\s()-]/g, '');
  if (s.startsWith('07') && s.length === 10) s = '+25' + s;
  if (s.startsWith('250')) s = '+' + s;
  if (!/^\+[1-9]\d{7,14}$/.test(s)) throw new Error('Use international format, e.g. +2507XXXXXXXX.');
  return s;
}
function normalizeEmail(value) { return String(value || '').trim().toLowerCase(); }
function getPaymentInstructions() {
  const rawNumber = String(process.env.PAYMENT_RECIPIENT_NUMBER || '').trim().replace(/[\s()-]/g, '');
  const localNumber = /^07\d{8}$/.test(rawNumber)
    ? rawNumber
    : /^\+?2507\d{8}$/.test(rawNumber)
      ? `0${rawNumber.replace(/^\+?250/, '')}`
      : '';
  const recipientName = String(process.env.PAYMENT_RECIPIENT_NAME || '').trim().slice(0, 80);
  if (!localNumber || recipientName.length < 2) return { configured:false };
  return {
    configured:true,
    recipientNumber:localNumber,
    recipientName,
    ussd:{
      mtn:`*182*1*1*${localNumber}#`,
      airtel:`*182*1*2*${localNumber}#`
    }
  };
}
function hashToken(token) { return crypto.createHash('sha256').update(token).digest('hex'); }
function hashEmailCode(userId, email, code) {
  const secret = process.env.SESSION_SECRET || 'development-only-change-this-secret';
  return crypto.createHmac('sha256', secret).update(`${userId}:${email}:${code}`).digest('hex');
}
function hashIp(req) {
  const ip = String(req.ip || req.socket?.remoteAddress || 'unknown');
  return crypto.createHmac('sha256', process.env.IP_HASH_SECRET || process.env.SESSION_SECRET || 'development-ip-key').update(ip).digest('hex');
}
async function auth(req, res, next) {
  const sessionUser = req.session.user;
  if (!sessionUser) return res.status(401).json({ error: 'Please sign in.' });
  const current = (await (db.prepare('SELECT role,active,session_version FROM users WHERE id=?').get(sessionUser.id)));
  if (!current || !current.active || current.session_version !== sessionUser.sessionVersion) {
    req.session.destroy(() => {});
    return res.status(401).json({ error: 'Your session has expired. Please sign in again.' });
  }
  req.session.user.role = current.role;
  next();
}
function admin(req, res, next) {
  if (req.session.user?.role !== 'admin') return res.status(403).json({ error: 'Administrator access required.' });
  next();
}
async function writeAudit(actorId, action, targetUserId = null, details = '') {
  (await (db.prepare('INSERT INTO audit_log(actor_id,target_user_id,action,details) VALUES(?,?,?,?)')
    .run(actorId || null, targetUserId, action, String(details).slice(0, 500))));
}
async function recordCreditTransaction(userId, amount, balanceType, reason, options = {}) {
  (await (db.prepare(`INSERT INTO credit_transactions(user_id,admin_id,amount,balance_type,reason,message_id,payment_request_id)
    VALUES(?,?,?,?,?,?,?)`)
    .run(userId, options.adminId || null, amount, balanceType, reason.slice(0, 200), options.messageId || null, options.paymentRequestId || null)));
}
async function getCurrentPlan(userId) {
  const subscription = (await (db.prepare(`SELECT p.*,s.expires_at AS subscription_expires_at
    FROM subscriptions s JOIN plans p ON p.id=s.plan_id
    WHERE s.user_id=? AND s.status='active' AND datetime(s.expires_at)>datetime('now')
    ORDER BY s.id DESC LIMIT 1`).get(userId)));
  return subscription || (await (db.prepare("SELECT * FROM plans WHERE code='free'").get()));
}
async function getUser(id) {
  const user = (await (db.prepare('SELECT * FROM users WHERE id=?').get(id)));
  if (!user) return null;
  (await (db.transaction(async () => {
    const current = (await (db.prepare('SELECT * FROM users WHERE id=?').get(id)));
    if (current.role !== 'student') return;
    if (current.email_verified && current.free_period_started_at &&
        (await (db.prepare("SELECT datetime(?,'+3 months')<=datetime('now') AS expired").get(current.free_period_started_at))).expired) {
      if (current.free_remaining) (await (recordCreditTransaction(id, -current.free_remaining, 'free', 'Expired previous term allowance')));
      const freePlan = await getFreePlan();
      const freeSms = freePlan?.sms_credits ?? 10;
      (await (db.prepare('UPDATE users SET free_remaining=?,free_period_started_at=CURRENT_TIMESTAMP WHERE id=?').run(freeSms, id)));
      (await (recordCreditTransaction(id, freeSms, 'free', 'New verified term allowance')));
    }
    const latest = (await (db.prepare('SELECT * FROM users WHERE id=?').get(id)));
    if (latest.paid_credits_expires_at && Date.parse(latest.paid_credits_expires_at) <= Date.now() && latest.paid_credits > 0) {
      (await (recordCreditTransaction(id, -latest.paid_credits, 'paid', 'Expired plan credits')));
      (await (db.prepare("UPDATE users SET paid_credits=0,paid_credits_expires_at=NULL,plan_id=(SELECT id FROM plans WHERE code='free') WHERE id=?").run(id)));
      (await (db.prepare("UPDATE subscriptions SET status='expired' WHERE user_id=? AND status='active' AND datetime(expires_at)<=datetime('now')").run(id)));
    }
  })));
  return (await (db.prepare('SELECT * FROM users WHERE id=?').get(id)));
}
async function userView(user) {
  const plan = (await (getCurrentPlan(user.id)));
  const contactCount = (await (db.prepare('SELECT COUNT(*) AS count FROM contacts WHERE user_id=? AND active=1').get(user.id))).count;
  const contactLimit = plan.contact_limit;
  const risk = (await (db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE user_id=? AND reviewed=0 AND risk_level IN ('medium','high')").get(user.id))).n;
  const freeExpiry = user.free_period_started_at
    ? (await (db.prepare("SELECT datetime(?,'+3 months') AS expires_at").get(user.free_period_started_at))).expires_at
    : null;
  return { id:user.id, username:user.username, fullName:user.full_name, role:user.role,
    freeRemaining:user.free_remaining, paidCredits:user.paid_credits, active:!!user.active,
    email:user.email || '', emailVerified:!!user.email_verified, riskReview: risk > 0,
    pendingEmail:user.pending_email || '',
    schoolName:user.school_name || '', className:user.class_name || '',
    plan:{ id:plan.id, code:plan.code, name:plan.name, contactLimit,
      expiresAt:plan.subscription_expires_at || freeExpiry },
    contactCount, contactLimit,
    termsAccepted:!!user.terms_accepted_at && user.terms_version===TERMS_VERSION,
    termsVersion:user.terms_version || '', totalCredits:user.free_remaining+user.paid_credits };
}
async function logSecurityEvent({ userId = null, type, risk = 'low', details = '', ipHash = null }) {
  (await (db.prepare('INSERT INTO security_events(user_id,event_type,risk_level,details,ip_hash) VALUES(?,?,?,?,?)')
    .run(userId, type, risk, String(details).slice(0, 300), ipHash)));
}

const messagesBeingSent = new Set();
function notifyMessage(userId, details = {}) { io.to(`user:${userId}`).emit('new-message', details); }
async function getGatewayStatus() {
  return (await (db.prepare('SELECT status FROM gateway_state WHERE id=1').get()))?.status || 'unknown';
}
async function changeMessageStatus(id, status, details = '', extra = {}) {
  const userId = (await (db.transaction(async () => {
    const current = (await (db.prepare('SELECT user_id,status FROM messages WHERE id=?').get(id)));
    if (!current) return null;
    if (['delivered','failed','cancelled'].includes(current.status) && current.status !== status) return current.user_id;
    const result = (await (db.prepare(`UPDATE messages SET status=?,retry_at=?,last_error=?,provider_id=COALESCE(?,provider_id)
      WHERE id=?`).run(status, extra.retryAt ?? null, extra.error ?? null, extra.providerId || null, id)));
    if (result.changes) {
      (await (db.prepare('INSERT INTO message_events(message_id,status,details) VALUES(?,?,?)')
        .run(id, status, String(details).slice(0, 300))));
    }
    return current.user_id;
  })));
  if (userId) notifyMessage(userId);
  return userId;
}
async function refundMessageCredits(message, reason) {
  const paidCharged = message.charged_paid_segments || (message.charged_from === 'paid' ? message.segment_count : 0);
  const freeCharged = message.charged_free_segments || (message.charged_from === 'free' ? message.segment_count : 0);
  const paidRefund = Math.max(0, paidCharged - message.refunded_paid_segments);
  const freeRefund = Math.max(0, freeCharged - message.refunded_free_segments);
  if (!paidRefund && !freeRefund) return;
  if (paidRefund) {
    (await (db.prepare('UPDATE users SET paid_credits=paid_credits+? WHERE id=?').run(paidRefund, message.user_id)));
    (await (recordCreditTransaction(message.user_id, paidRefund, 'paid', reason, { messageId: message.id })));
  }
  if (freeRefund) {
    (await (db.prepare('UPDATE users SET free_remaining=free_remaining+? WHERE id=?').run(freeRefund, message.user_id)));
    (await (recordCreditTransaction(message.user_id, freeRefund, 'free', reason, { messageId: message.id })));
  }
  (await (db.prepare(`UPDATE messages SET refunded_paid_segments=?,refunded_free_segments=?,refunded_segments=?
    WHERE id=?`).run(paidCharged, freeCharged, paidCharged + freeCharged, message.id)));
}
async function updateGatewayStatus(status) {
  (await (db.prepare("UPDATE gateway_state SET status=?,updated_at=CURRENT_TIMESTAMP,last_error=NULL WHERE id=1").run(status)));
  if (status === 'offline') {
    const pending = (await (db.prepare("SELECT id,user_id FROM messages WHERE direction='out' AND status IN ('queued','retrying')").all()));
    (await (db.transaction(async () => {
      for (const message of pending) {
        (await (db.prepare("UPDATE messages SET status='waiting_gateway',retry_at=NULL WHERE id=?").run(message.id)));
        (await (db.prepare("INSERT INTO message_events(message_id,status,details) VALUES(?,'waiting_gateway','Gateway is offline')").run(message.id)));
      }
    })));
    for (const message of pending) notifyMessage(message.user_id);
  } else if (status === 'online') {
    const pending = (await (db.prepare("SELECT id,user_id FROM messages WHERE direction='out' AND status='waiting_gateway'").all()));
    (await (db.transaction(async () => {
      for (const message of pending) {
        (await (db.prepare("UPDATE messages SET status='queued',retry_at=NULL WHERE id=?").run(message.id)));
        (await (db.prepare("INSERT INTO message_events(message_id,status,details) VALUES(?,'queued','Gateway reconnected')").run(message.id)));
      }
    })));
    for (const message of pending) notifyMessage(message.user_id);
    (await (db.prepare("UPDATE gateway_state SET last_success_at=CURRENT_TIMESTAMP,last_error=NULL WHERE id=1").run()));
    void processQueuedMessages().catch(error=>console.error('Could not process the SMS outbox:',error));
  }
  io.emit('gateway-status', status);
}
async function sendQueuedMessage(id) {
  if (!isConfigured() || getMode() !== 'textbee') return;
  if (messagesBeingSent.has(id)) return;
  const message = (await (db.prepare(`SELECT m.*,c.phone FROM messages m
    JOIN contacts c ON c.id=m.contact_id
    WHERE m.id=? AND m.direction='out' AND m.status IN ('queued','retrying','waiting_gateway')`).get(id)));
  if (!message) return;
  const attempt = (await (db.prepare(`UPDATE messages SET status='processing',attempt_count=attempt_count+1
    WHERE id=? AND status IN ('queued','retrying','waiting_gateway')`).run(id)));
  if (!attempt.changes) return;
  (await (db.prepare("INSERT INTO message_events(message_id,status,details) VALUES(?,'processing','Provider submission started')").run(id)));
  notifyMessage(message.user_id);
  messagesBeingSent.add(id);
  try {
    const result = await sendSms({ to: message.phone, message: message.body, idempotencyKey: message.idempotency_key });
    (await (db.prepare("UPDATE gateway_state SET last_success_at=CURRENT_TIMESTAMP,last_error=NULL WHERE id=1").run()));
    (await (changeMessageStatus(id, result.status, 'TextBee accepted the message for processing', { providerId: result.providerId })));
  } catch (error) {
    const attemptCount = message.attempt_count + 1;
    const detail = String(error.message || 'SMS gateway is unavailable.').slice(0, 300);
    (await (db.prepare('UPDATE gateway_state SET last_error=? WHERE id=1').run(detail)));
    if (error.uncertain) {
      (await (changeMessageStatus(id, 'unknown', detail)));
    } else if (error.retryable && attemptCount < MAX_SEND_ATTEMPTS) {
      const delay = Math.min(30 * 60 * 1000, 15 * 1000 * (2 ** Math.min(attemptCount - 1, 7)));
      (await (changeMessageStatus(id, 'retrying', detail, { retryAt: Date.now() + delay, error: detail })));
    } else {
      const latest = (await (db.prepare('SELECT * FROM messages WHERE id=?').get(id)));
      (await (db.transaction(async () => {
        (await (refundMessageCredits(latest, 'SMS submission failed; reserved credits restored')));
        (await (changeMessageStatus(id, 'failed', detail, { error: detail })));
      })));
    }
    console.error(`SMS submission failed for message ${id}:`, detail);
  } finally {
    messagesBeingSent.delete(id);
    notifyMessage(message.user_id);
  }
}
async function processQueuedMessages() {
  if (!isConfigured() || getMode() !== 'textbee') return;
  const due = (await (db.prepare(`SELECT id FROM messages
    WHERE direction='out' AND status IN ('queued','retrying','waiting_gateway')
      AND (retry_at IS NULL OR retry_at<=?)
    ORDER BY id LIMIT 25`).all(Date.now())));
  for (const message of due) await sendQueuedMessage(message.id);
}

async function sendEmail(to, subject, textBody, htmlBody, code) {
  const url = process.env.GAS_WEB_APP_URL;
  const secret = process.env.GAS_SHARED_SECRET;
  if (!isEmailConfigured()) throw new Error('Recovery email is not configured. Ask the administrator to configure Google Apps Script.');
  const response = await fetch(url, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ secret, to, subject, text: textBody, html: htmlBody, ...(code ? { code } : {}) }),
    signal: AbortSignal.timeout(10000)
  });
  const responseText = await response.text();
  let result = null;
  try { result = JSON.parse(responseText); } catch {}
  if (response.ok && result?.ok === true) return;
  if (typeof result?.error === 'string' && result.error.trim()) {
    throw new Error(`Google Apps Script: ${result.error.trim().slice(0, 400)}`);
  }
  const detail = responseText.replace(/\s+/g, ' ').trim().slice(0, 200);
  if (!response.ok) {
    throw new Error(`Google Apps Script returned HTTP ${response.status}${detail ? `: ${detail}` : '.'}`);
  }
  if (!result) {
    console.error('Google Apps Script returned an invalid JSON response.', {
      status: response.status,
      contentType: response.headers.get('content-type'),
      body: responseText.slice(0, 1000)
    });
    if (/<(?:!doctype\s+html|html\b)/i.test(responseText)) {
      throw new Error('Google Apps Script returned an HTML page instead of JSON. Check that GAS_WEB_APP_URL is the deployed /exec URL and the web app is deployed to execute as you with access set to Anyone.');
    }
    throw new Error(`Google Apps Script returned an invalid JSON response (HTTP ${response.status})${detail ? `: ${detail}` : '.'}`);
  }
  throw new Error(`Google Apps Script did not confirm email delivery${detail ? `: ${detail}` : '.'}`);
}
async function createEmailToken(user, purpose) {
  const targetEmail = purpose === 'verify' ? user.pending_email || user.email : user.email;
  if (!targetEmail) throw new Error('No email address is configured for this action.');
  const isVerification = purpose === 'verify';
  let token = '';
  let tokenHash = '';
  if (isVerification) {
    for (let attempt = 0; attempt < 10; attempt += 1) {
      token = String(crypto.randomInt(100000, 1000000));
      tokenHash = hashEmailCode(user.id, targetEmail, token);
      if (!(await (db.prepare('SELECT 1 FROM email_tokens WHERE token_hash=?').get(tokenHash)))) break;
      token = '';
    }
    if (!token) throw new Error('Could not generate a unique verification code. Please try again.');
  } else {
    token = crypto.randomBytes(32).toString('hex');
    tokenHash = hashToken(token);
  }
  (await (db.prepare("UPDATE email_tokens SET used_at=COALESCE(used_at,?) WHERE user_id=? AND purpose=? AND used_at IS NULL")
    .run(Date.now(), user.id, purpose)));
  (await (db.prepare('INSERT INTO email_tokens(user_id,token_hash,purpose,email,expires_at,attempt_count) VALUES(?,?,?,?,?,0)')
    .run(user.id, tokenHash, purpose, targetEmail, Date.now() + (isVerification ? EMAIL_CODE_TTL_MS : TOKEN_TTL_MS))));
  const base = String(process.env.APP_BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
  const link = isVerification ? '' : `${base}/?reset=${token}`;
  const subject = isVerification ? 'Your FamilyLink verification code' : 'Reset your FamilyLink password';
  const textBody = isVerification
    ? `Hello ${user.full_name},\n\nYour FamilyLink verification code is: ${token}\n\nEnter this six-digit code in your account within 10 minutes. If you did not request this, ignore this email.`
    : `Hello ${user.full_name},\n\nReset your password: ${link}\n\nThis link expires in 30 minutes. If you did not request this, ignore this email.`;
  const htmlBody = isVerification
    ? `<p>Hello ${escapeHtml(user.full_name)},</p><p>Your FamilyLink verification code is:</p><p style="font-size:24px;font-weight:bold;letter-spacing:4px">${token}</p><p>Enter this six-digit code in your account within 10 minutes. If you did not request this, ignore this email.</p>`
    : `<p>Hello ${escapeHtml(user.full_name)},</p><p><a href="${link}">Reset password</a></p><p>This link expires in 30 minutes. If you did not request this, ignore this email.</p>`;
  try { await sendEmail(targetEmail, subject, textBody, htmlBody, isVerification ? token : undefined); }
  catch (e) {
    (await (db.prepare('DELETE FROM email_tokens WHERE token_hash=?').run(tokenHash)));
    throw e;
  }
}
function escapeHtml(value) { return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function seedAdmin() {
  const username = process.env.ADMIN_USERNAME || 'admin';
  const password = process.env.ADMIN_PASSWORD || 'ChangeThisAdminPassword123!';
  const existing = (await (db.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").get()));
  if (!existing) {
    const hash = bcrypt.hashSync(password, 12);
    (await (db.prepare("INSERT INTO users(username,full_name,password_hash,role,free_remaining) VALUES(?,?,?,?,0)")
      .run(username, 'Platform Administrator', hash, 'admin')));
    if (process.env.NODE_ENV !== 'production') console.warn(`Development administrator created: ${username}. Change the sample password before deployment.`);
  }
}
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'", 'ws:', 'wss:'],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"]
    }
  }
}));
// TextBee signature validation needs the exact raw request body.
app.post(['/webhooks/textbee', '/'], express.raw({ type: 'application/json', limit: '100kb' }), async (req, res) => {
  const secret = process.env.TEXTBEE_WEBHOOK_SECRET;
  const sig = req.get('X-Textbee-Signature');
  const raw = req.body.toString('utf8');
  if (!verifyTextBeeSignature(raw, sig, secret)) return res.status(401).send('Invalid webhook signature');
  let event;
  try { event = JSON.parse(raw); } catch { return res.status(400).send('Invalid JSON'); }
  const eventType = String(event.webhookEvent || '');
  if (!['MESSAGE_RECEIVED','MESSAGE_SENT','MESSAGE_DELIVERED','MESSAGE_FAILED','UNKNOWN_STATE','DEVICE_OFFLINE','DEVICE_ONLINE','SMS_STATUS_UPDATED'].includes(eventType)) return res.sendStatus(200);
  if (['DEVICE_OFFLINE','DEVICE_ONLINE'].includes(eventType) && process.env.TEXTBEE_DEVICE_ID &&
      event.deviceId && String(event.deviceId) !== process.env.TEXTBEE_DEVICE_ID) return res.sendStatus(200);
  const eventKey = String(event.idempotencyKey || event.smsId || crypto.createHash('sha256').update(raw).digest('hex'));
  let eventRecorded = false;
  try {
    const inserted = (await (db.prepare('INSERT OR IGNORE INTO webhook_events(event_key,event_type) VALUES(?,?)').run(String(eventKey), eventType)));
    if (!inserted.changes) return res.sendStatus(200);
    eventRecorded = true;
    if (eventType === 'DEVICE_OFFLINE') {
      (await (updateGatewayStatus('offline')));
    } else if (eventType === 'DEVICE_ONLINE') {
      (await (updateGatewayStatus('online')));
    } else if (eventType === 'MESSAGE_RECEIVED') {
      const rawSender = String(event.contactNumber || event.sender || 'unknown').slice(0, 40);
      const body = String(event.message || '').slice(0, 1600);
      let phone = null;
      try { phone = normalizePhone(rawSender); } catch { /* Non-phone sender goes to admin review. */ }
      const contacts = phone ? (await (db.prepare(`SELECT c.id AS contact_id,c.user_id FROM contacts c
        JOIN users u ON u.id=c.user_id WHERE c.phone=? AND c.authorization_status='terms_accepted' AND u.active=1`).all(phone))) : [];
      if (contacts.length === 1) {
        const match = contacts[0];
        const insertedMessage = (await (db.prepare(`INSERT OR IGNORE INTO messages(user_id,contact_id,direction,body,status,provider_message_id,segment_count)
          VALUES(?,?, 'in', ?, 'received', ?,0)`)
          .run(match.user_id, match.contact_id, body, String(event.smsId || eventKey))));
        if (insertedMessage.changes) {
          (await (db.prepare("INSERT INTO message_events(message_id,status,details) VALUES(?,'received','Verified inbound SMS webhook')")
            .run(Number(insertedMessage.lastInsertRowid))));
          notifyMessage(match.user_id, {
            direction: 'in',
            contactId: match.contact_id,
            messageId: Number(insertedMessage.lastInsertRowid)
          });
        }
      } else {
        const reason = contacts.length > 1 ? 'Ambiguous parent number — multiple student accounts' : 'Unmatched sender / possible carrier notification';
        (await (db.prepare('INSERT OR IGNORE INTO inbound_review(event_key,sender,body,reason) VALUES(?,?,?,?)').run(String(eventKey), rawSender, body, reason)));
        io.to('admins').emit('inbound-review');
      }
    } else if (event.smsBatchId) {
      const reportedStatus = String(event.status || '').toLowerCase();
      const status = eventType === 'MESSAGE_DELIVERED' ? 'delivered' :
        eventType === 'MESSAGE_FAILED' ? 'failed' :
        eventType === 'UNKNOWN_STATE' ? 'unknown' :
        eventType === 'SMS_STATUS_UPDATED'
          ? (['accepted','sent','delivered','failed','unknown'].includes(reportedStatus) ? reportedStatus : 'unknown')
          : 'sent';
      const affected = (await (db.prepare(`SELECT * FROM messages
        WHERE provider_id=? AND direction='out' AND status NOT IN ('delivered','failed')`).all(String(event.smsBatchId))));
      if (status === 'failed') {
        (await (db.transaction(async () => {
          for (const message of affected) {
            const detail = String(event.errorMessage || event.errorName || 'The SMS gateway reported a delivery failure.').slice(0, 300);
            (await (refundMessageCredits(message, 'Gateway confirmed SMS failure; reserved credits restored')));
            (await (changeMessageStatus(message.id, 'failed', detail, { error: detail })));
          }
        })));
      } else {
        for (const message of affected) (await (changeMessageStatus(message.id, status, `Verified ${eventType} webhook`)));
      }
    }
    return res.sendStatus(200);
  } catch (e) {
    if (eventRecorded) (await (db.prepare('DELETE FROM webhook_events WHERE event_key=?').run(String(eventKey))));
    console.error('Webhook processing error:', e);
    return res.sendStatus(500);
  }
});
app.use(express.json({ limit: '30kb' }));
app.use(express.urlencoded({ extended: false }));
const sessionMiddleware = session({
  store: new DatabaseSessionStore(),
  secret: process.env.SESSION_SECRET || 'development-only-change-this-secret',
  resave: false, saveUninitialized: false,
  name: 'familylink.sid',
  cookie: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: SESSION_TTL_MS }
});
app.use(sessionMiddleware);
app.use((req, res, next) => {
  if (!req.path.startsWith('/api/') || ['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  if (origin) {
    let originHost;
    try { originHost = new URL(origin).host; } catch { return res.status(403).json({ error: 'Invalid request origin.' }); }
    if (originHost !== req.get('host')) return res.status(403).json({ error: 'Cross-origin request rejected.' });
  }
  const supplied = Buffer.from(req.get('X-CSRF-Token') || '');
  const expected = Buffer.from(req.session.csrfToken || '');
  if (!supplied.length || supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected))
    return res.status(403).json({ error: 'Security token expired. Refresh the page and try again.' });
  next();
});
io.use((socket, next) => sessionMiddleware(socket.request, {}, next));
io.use(async (socket, next) => {
  const current = socket.request.session?.user;
  if (!current) return next(new Error('Authentication required.'));
  const user = (await (db.prepare('SELECT active,role,session_version FROM users WHERE id=?').get(current.id)));
  if (!user || !user.active || user.session_version !== current.sessionVersion) return next(new Error('Session expired.'));
  next();
});
app.get('/sms-encoding.js', (req,res)=>res.type('application/javascript').sendFile(path.join(__dirname,'sms-encoding.js')));
function configuredPublicOrigin() {
  try {
    const base = new URL(process.env.APP_BASE_URL || process.env.RENDER_EXTERNAL_URL || 'https://smslink.onrender.com');
    const hostname = base.hostname.toLowerCase();
    if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password ||
        hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '::1' ||
        /^127\./.test(hostname) || /^10\./.test(hostname) || /^192\.168\./.test(hostname) ||
        /^172\.(1[6-9]|2\d|3[01])\./.test(hostname) || hostname.endsWith('.local')) return null;
    return base.origin;
  } catch {
    return null;
  }
}
app.get('/robots.txt', (req, res) => {
  const origin = configuredPublicOrigin() || 'https://smslink.onrender.com';
  const sitemap = `Sitemap: ${origin}/sitemap.xml\n`;
  res.type('text/plain').send(`User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /socket.io/\n${sitemap}`);
});
app.get('/sitemap.xml', (req, res) => {
  const origin = configuredPublicOrigin() || 'https://smslink.onrender.com';
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url>\n    <loc>${origin}/</loc>\n  </url>\n</urlset>`;
  res.status(200)
    .set('Content-Type', 'application/xml; charset=utf-8')
    .set('X-Content-Type-Options', 'nosniff')
    .set('Cache-Control', 'public, max-age=3600')
    .send(xml);
});
app.get('/', async (req, res) => {
  const indexPath = path.join(__dirname, '..', 'public', 'index.html');
  let html = await fs.readFile(indexPath, 'utf8');
  const origin = configuredPublicOrigin();
  if (origin) {
    html = html.replace('</head>', `  <link rel="canonical" href="${origin}/">\n  <meta property="og:url" content="${origin}/">\n</head>`);
  }
  res.type('html').send(html);
});
app.use(express.static(path.join(__dirname, '..', 'public')));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const registerLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const emailLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 15, standardHeaders: true, legacyHeaders: false });
const sendLimiter = rateLimit({ windowMs: 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const paymentLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });
const feedbackLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });
app.get('/api/csrf-token', (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  res.set('Cache-Control', 'no-store');
  res.json({ token: req.session.csrfToken });
});
app.post('/api/feedback', auth, feedbackLimiter, async (req, res) => {
  const category = String(req.body.category || '').trim();
  const message = String(req.body.message || '').trim();
  if (!['idea', 'problem', 'other'].includes(category))
    return res.status(400).json({ error: 'Choose a feedback category.' });
  if (message.length < 10 || message.length > 2000)
    return res.status(400).json({ error: 'Feedback must be between 10 and 2,000 characters.' });
  const result = (await (db.prepare('INSERT INTO feedback(user_id,category,message) VALUES(?,?,?)')
    .run(req.session.user.id, category, message)));
  res.status(201).json({ ok: true, id: Number(result.lastInsertRowid) });
});
app.get('/api/announcements', auth, async (req, res) => {
  if (req.session.user.role !== 'student') return res.json([]);
  res.set('Cache-Control', 'no-store');
  res.json((await (db.prepare(`SELECT a.id,a.title,a.message,a.created_at FROM announcement_recipients r
    JOIN announcements a ON a.id=r.announcement_id WHERE r.user_id=? AND r.read_at IS NULL
    ORDER BY a.id DESC LIMIT 20`).all(req.session.user.id))));
});
app.patch('/api/announcements/:id/read', auth, async (req, res) => {
  const result = (await (db.prepare(`UPDATE announcement_recipients SET read_at=CURRENT_TIMESTAMP
    WHERE announcement_id=? AND user_id=? AND read_at IS NULL`).run(req.params.id, req.session.user.id)));
  if (!result.changes) {
    const existing = (await (db.prepare('SELECT announcement_id FROM announcement_recipients WHERE announcement_id=? AND user_id=?')
      .get(req.params.id, req.session.user.id)));
    if (!existing) return res.status(404).json({ error: 'Alert not found.' });
  }
  res.json({ ok: true });
});

app.post('/api/register', registerLimiter, async (req,res) => {
  const fullName = String(req.body.fullName || '').trim();
  const email = normalizeEmail(req.body.email);
  const schoolName = String(req.body.schoolName || '').trim();
  const className = String(req.body.className || '').trim();
  const password = String(req.body.password || '');
  if (fullName.length < 2 || fullName.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
      schoolName.length < 2 || schoolName.length > 120 || className.length < 1 || className.length > 80 ||
      password.length < 3 || password !== String(req.body.confirmPassword || ''))
    return res.status(400).json({error:'Enter your name, valid email, school, class, and matching password of at least 3 characters.'});
  if (!isEmailConfigured() && process.env.NODE_ENV === 'production')
    return res.status(503).json({error:'Email verification is not configured. Ask the administrator to configure the email service before registering.'});
  const usernameBase = (email.split('@')[0].toLowerCase().replace(/[^a-z0-9_]/g, '_').replace(/^_+|_+$/g, '').slice(0, 16) || 'student').padEnd(3, '_');
  let username = usernameBase;
  while ((await (db.prepare('SELECT id FROM users WHERE username=?').get(username))))
    username = `${usernameBase.slice(0, 18)}_${crypto.randomBytes(2).toString('hex')}`;
  const ipHash = hashIp(req);
  try {
    const hash = await bcrypt.hash(password, 12);
    const freePlan = (await (db.prepare("SELECT id FROM plans WHERE code='free'").get()));
    const result = (await (db.prepare(`INSERT INTO users(username,full_name,password_hash,free_remaining,email,school_name,class_name,plan_id)
      VALUES(?,?,?,?,?,?,?,?)`).run(username, fullName, hash, TEST_SMS, email, schoolName, className, freePlan.id)));
    const id = Number(result.lastInsertRowid);
    (await (logSecurityEvent({ userId:id, type:'registration', risk:'low', details:'New student registration', ipHash })));
    (await (recordCreditTransaction(id, TEST_SMS, 'free', 'Unverified test SMS allowance')));
    (await (writeAudit(id, 'student_registered', id, 'School/class details supplied; awaiting current terms acceptance')));
    const sameProfile = (await (db.prepare(`SELECT COUNT(*) AS count FROM users WHERE id<>? AND role='student'
      AND lower(full_name)=lower(?) AND lower(school_name)=lower(?) AND lower(class_name)=lower(?)
      AND created_at>=datetime('now','-30 days')`).get(id, fullName, schoolName, className))).count;
    const recentNetwork = (await (db.prepare("SELECT COUNT(DISTINCT user_id) AS count FROM security_events WHERE ip_hash=? AND event_type='registration' AND created_at>=datetime('now','-24 hours')").get(ipHash))).count;
    if (sameProfile || recentNetwork >= 3) {
      (await (logSecurityEvent({ userId:id, type:'possible_duplicate_registration', risk:'medium',
        details:`Multiple registration signals detected (profile match: ${sameProfile > 0}; shared-network registrations: ${recentNetwork}). This is a review signal, not proof of abuse.`,
        ipHash })));
    }
    let emailMessage = 'Email verification is not configured. Ask the administrator to configure the email service; the account remains limited to 2 test SMS.';
    if (isEmailConfigured()) {
      try {
        await createEmailToken((await (db.prepare('SELECT * FROM users WHERE id=?').get(id))), 'verify');
        emailMessage = 'Verification code sent. Your account has 2 test SMS until you verify your email.';
      } catch (error) {
        emailMessage = `Account created, but verification email could not be sent: ${error.message}`;
      }
    }
    const csrfToken = req.session.csrfToken || crypto.randomBytes(32).toString('hex');
    req.session.regenerate(err => {
      if (err) return res.status(500).json({error:'Could not start session.'});
      req.session.csrfToken = csrfToken;
      req.session.user = { id, role:'student', sessionVersion:0 };
      res.status(201).json({ok:true,emailMessage});
    });
  } catch(e) {
    if (String(e.message).includes('UNIQUE')) return res.status(409).json({error:'That email address is already registered.'});
    console.error('Registration failed:', e.message);
    res.status(500).json({error:'Could not create account.'});
  }
});
app.post('/api/login', loginLimiter, async (req,res) => {
  const identifier = String(req.body.email || req.body.username || req.body.identifier || '').trim().toLowerCase();
  const user = (await (db.prepare('SELECT * FROM users WHERE username=? OR lower(email)=?').get(identifier, identifier)));
  if (!user || !user.active || !(await bcrypt.compare(String(req.body.password||''), user.password_hash)))
    return res.status(401).json({error:'Email/username or password is incorrect, or the account is disabled.'});
  const csrfToken = req.session.csrfToken || crypto.randomBytes(32).toString('hex');
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:'Could not start session.'});
    req.session.csrfToken = csrfToken;
    req.session.user = { id:user.id, role:user.role, sessionVersion:user.session_version };
    res.json({ok:true});
  });
});
app.post('/api/logout', auth, (req,res)=>req.session.destroy(error=>{
  if(error) return res.status(500).json({error:'Could not sign out safely.'});
  res.clearCookie('familylink.sid');
  res.json({ok:true});
}));
app.post('/api/change-password', auth, async (req,res)=>{
  const current=String(req.body.currentPassword||''), next=String(req.body.newPassword||'');
  if(next.length<3) return res.status(400).json({error:'New password must be at least 3 characters.'});
  const user=(await (getUser(req.session.user.id)));
  if(!user || !(await bcrypt.compare(current,user.password_hash))) return res.status(400).json({error:'Current password is incorrect.'});
  const hash=await bcrypt.hash(next,12);
  (await (db.prepare('UPDATE users SET password_hash=?,session_version=session_version+1 WHERE id=?').run(hash,user.id)));
  req.session.user.sessionVersion += 1;
  (await (writeAudit(user.id, 'password_changed', user.id)));
  res.json({ok:true});
});
app.get('/api/me', auth, async (req,res)=>res.json((await (userView((await (getUser(req.session.user.id))))))));
app.post('/api/terms/accept', auth, async (req,res)=>{
  if(req.body.accepted !== true) return res.status(400).json({error:'Accept the current terms to continue.'});
  (await (db.prepare('UPDATE users SET terms_accepted_at=CURRENT_TIMESTAMP,terms_version=? WHERE id=?').run(TERMS_VERSION,req.session.user.id)));
  (await (writeAudit(req.session.user.id,'terms_accepted',req.session.user.id,`Terms ${TERMS_VERSION}`)));
  res.json({ok:true,termsVersion:TERMS_VERSION});
});
app.patch('/api/profile', auth, async (req,res)=>{
  const fullName=String(req.body.fullName||'').trim();
  const username=String(req.body.username||'').trim().toLowerCase();
  const schoolName=String(req.body.schoolName||'').trim();
  const className=String(req.body.className||'').trim();
  if(fullName.length<2 || fullName.length>80 || schoolName.length<2 || schoolName.length>120 || className.length<1 || className.length>80)
    return res.status(400).json({error:'Name, school, and class are required and must be within the stated length limits.'});
  if(!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return res.status(400).json({error:'Username must be 3–24 letters, numbers, or underscores.'});
  try {
    (await (db.prepare('UPDATE users SET full_name=?,username=?,school_name=?,class_name=? WHERE id=?')
      .run(fullName,username,schoolName,className,req.session.user.id)));
    (await (writeAudit(req.session.user.id, 'profile_updated', req.session.user.id, 'Name, username, school or class changed')));
    res.json((await (userView((await (getUser(req.session.user.id)))))));
  } catch(e) {
    if(String(e.message).includes('UNIQUE')) return res.status(409).json({error:'That username is already taken.'});
    console.error('Profile update failed:',e);
    res.status(500).json({error:'Could not update profile.'});
  }
});

// Students add their own recovery email from the signed-in dashboard.
app.post('/api/email', auth, emailLimiter, async (req,res)=>{
  const email=normalizeEmail(req.body.email);
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254) return res.status(400).json({error:'Enter a valid email address.'});
  if(!isEmailConfigured()) return res.status(503).json({error:'Recovery email is not configured yet. Ask the administrator to configure Google Apps Script; your address was not changed.'});
  const user=(await (getUser(req.session.user.id)));
  if(user.email_verified && user.email===email) return res.json({ok:true,alreadyVerified:true});
  const duplicate=(await (db.prepare('SELECT id FROM users WHERE id<>? AND (lower(email)=? OR lower(pending_email)=?)').get(user.id,email,email)));
  if(duplicate) return res.status(409).json({error:'That email address is already attached to another account.'});
  try {
    (await (db.prepare('UPDATE users SET pending_email=? WHERE id=?').run(email,user.id)));
    const updated={...user,pending_email:email};
    await createEmailToken(updated,'verify');
    res.json({ok:true,message:'Verification code sent.'});
  } catch(e) {
    (await (db.prepare('UPDATE users SET pending_email=NULL WHERE id=? AND pending_email=?').run(user.id,email)));
    res.status(502).json({error:e.message});
  }
});
app.post('/api/email/resend', auth, emailLimiter, async (req,res)=>{
  if(!isEmailConfigured()) return res.status(503).json({error:'Recovery email is not configured yet. Ask the administrator to configure Google Apps Script.'});
  const user=(await (getUser(req.session.user.id)));
  if(!user.pending_email && user.email_verified) return res.json({ok:true,message:'Email is already verified.'});
  if(!user.pending_email && !user.email) return res.status(400).json({error:'Add an email address first.'});
  try { await createEmailToken(user,'verify'); res.json({ok:true,message:'Verification code sent again.'}); }
  catch(e) { res.status(502).json({error:e.message}); }
});
async function completeEmailVerification(row) {
  const user=(await (db.prepare('SELECT * FROM users WHERE id=?').get(row.user_id)));
  if(!user || row.email !== (user.pending_email || user.email)) return false;
  const firstVerification=!user.email_verified_at;
  (await (db.transaction(async ()=>{
    (await (db.prepare('UPDATE email_tokens SET used_at=? WHERE id=?').run(Date.now(),row.id)));
    (await (db.prepare(`UPDATE users SET email=?,pending_email=NULL,email_verified=1,email_verified_at=COALESCE(email_verified_at,CURRENT_TIMESTAMP),
      free_period_started_at=CASE WHEN email_verified_at IS NULL THEN CURRENT_TIMESTAMP ELSE free_period_started_at END,
      free_remaining=CASE WHEN email_verified_at IS NULL THEN ? ELSE free_remaining END WHERE id=?`)
      .run(row.email,((await getFreePlan())?.sms_credits ?? 10),row.user_id)));
    if(firstVerification) {
      if(user.free_remaining) (await (recordCreditTransaction(user.id,-user.free_remaining,'free','Replaced unverified test allowance after email verification')));
      (await (recordCreditTransaction(user.id,((await getFreePlan())?.sms_credits ?? 10),'free','First verified term allowance')));
    }
  })));
  (await (writeAudit(row.user_id, 'email_verified', row.user_id)));
  return true;
}
app.post('/api/email/verify', emailLimiter, async (req,res,next)=>{
  if (Object.hasOwn(req.body, 'code')) return (await (auth(req,res,next)));
  next();
}, async (req,res)=>{
  if (Object.hasOwn(req.body, 'code')) {
    const code=String(req.body.code||'').trim();
    if(!/^\d{6}$/.test(code)) return res.status(400).json({error:'Enter the six-digit verification code from your email.'});
    const user=(await (getUser(req.session.user.id)));
    const row=(await (db.prepare(`SELECT * FROM email_tokens WHERE user_id=? AND purpose='verify'
      AND used_at IS NULL AND expires_at>? ORDER BY id DESC LIMIT 1`).get(user.id,Date.now())));
    if(!row || row.email !== (user.pending_email || user.email))
      return res.status(400).json({error:'This verification code is invalid or expired. Request a new code from your dashboard.'});
    const expected=Buffer.from(row.token_hash,'hex');
    const actual=Buffer.from(hashEmailCode(user.id,row.email,code),'hex');
    if(expected.length !== actual.length || !crypto.timingSafeEqual(expected,actual)) {
      const attempts=row.attempt_count+1;
      (await (db.prepare(`UPDATE email_tokens SET attempt_count=?,used_at=CASE WHEN ? >= ? THEN ? ELSE used_at END
        WHERE id=? AND used_at IS NULL`).run(attempts,attempts,EMAIL_CODE_MAX_ATTEMPTS,Date.now(),row.id)));
      return res.status(400).json({error:attempts >= EMAIL_CODE_MAX_ATTEMPTS
        ? 'Too many incorrect codes. Request a new verification code.'
        : 'That verification code is incorrect.'});
    }
    if(!(await (completeEmailVerification(row))))
      return res.status(400).json({error:'This verification code is no longer valid. Request a new one.'});
    return res.json({ok:true,message:'Email verified. Your free term allowance is now available.'});
  }

  const token=String(req.body.token||'');
  if(!/^[a-f0-9]{64}$/.test(token)) return res.status(400).json({error:'Invalid or expired verification link.'});
  const row=(await (db.prepare("SELECT * FROM email_tokens WHERE token_hash=? AND purpose='verify' AND used_at IS NULL AND expires_at>?").get(hashToken(token),Date.now())));
  if(!row) return res.status(400).json({error:'Invalid or expired verification link. Request a new one from your dashboard.'});
  if(!(await (completeEmailVerification(row))))
    return res.status(400).json({error:'This verification link is no longer valid. Request a new one.'});
  res.json({ok:true,message:'Email verified. Your free term allowance is now available.'});
});
app.post('/api/password/forgot', emailLimiter, async (req,res)=>{
  const email=normalizeEmail(req.body.email);
  const user=(await (db.prepare("SELECT * FROM users WHERE lower(email)=? AND role='student' AND email_verified=1").get(email)));
  // Always return the same message to avoid revealing registered usernames or emails.
  if(user?.email && user.email_verified) {
    try { await createEmailToken(user,'reset'); }
    catch(e) { console.error('Password reset email failed:',e.message); }
  }
  res.json({ok:true,message:'If the account has a verified recovery email, a password reset link has been sent.'});
});
app.post('/api/password/reset', emailLimiter, async (req,res)=>{
  const token=String(req.body.token||''), password=String(req.body.newPassword||'');
  if(!/^[a-f0-9]{64}$/.test(token) || password.length<3) return res.status(400).json({error:'Use a valid reset link and a password of at least 3 characters.'});
  const row=(await (db.prepare("SELECT * FROM email_tokens WHERE token_hash=? AND purpose='reset' AND used_at IS NULL AND expires_at>?").get(hashToken(token),Date.now())));
  if(!row) return res.status(400).json({error:'This reset link is invalid or expired. Request another one.'});
  const hash=await bcrypt.hash(password,12);
  (await (db.transaction(async ()=>{
    (await (db.prepare('UPDATE users SET password_hash=?,session_version=session_version+1 WHERE id=?').run(hash,row.user_id)));
    (await (db.prepare('UPDATE email_tokens SET used_at=? WHERE id=?').run(Date.now(),row.id)));
    (await (db.prepare("UPDATE email_tokens SET used_at=COALESCE(used_at,?) WHERE user_id=? AND purpose='reset'").run(Date.now(),row.user_id)));
    (await (writeAudit(row.user_id, 'password_reset', row.user_id)));
  })));
  res.json({ok:true,message:'Password changed. You can now sign in.'});
});

app.get('/api/contacts', auth, async (req,res)=>res.json((await (db.prepare(`SELECT c.id,c.name,c.phone,c.relationship,c.authorization_status,c.active,
  (SELECT m.body FROM messages m WHERE m.user_id=c.user_id AND m.contact_id=c.id AND m.hidden_at IS NULL ORDER BY m.id DESC LIMIT 1) AS last_message,
  (SELECT m.direction FROM messages m WHERE m.user_id=c.user_id AND m.contact_id=c.id AND m.hidden_at IS NULL ORDER BY m.id DESC LIMIT 1) AS last_message_direction,
  (SELECT COUNT(*) FROM messages m WHERE m.user_id=c.user_id AND m.contact_id=c.id AND m.direction='in'
    AND m.hidden_at IS NULL AND m.read_at IS NULL) AS unread_count
  FROM contacts c WHERE c.user_id=? AND c.active=1 ORDER BY c.name`).all(req.session.user.id)))));
app.post('/api/contacts', auth, async (req,res)=>{
  const name=String(req.body.name||'').trim();
  const relationship=String(req.body.relationship||'').trim();
  if(name.length<2 || name.length>60) return res.status(400).json({error:'Enter a contact name.'});
  if(relationship.length>40) return res.status(400).json({error:'Relationship must be 40 characters or fewer.'});
  let phone; try { phone=normalizePhone(req.body.phone); } catch(e){ return res.status(400).json({error:e.message}); }
  const uid=req.session.user.id;
  const user=(await (getUser(uid)));
  if(!user.terms_accepted_at || user.terms_version!==TERMS_VERSION) return res.status(403).json({error:'Accept the current terms before adding a guardian contact.'});
  const plan=(await (getCurrentPlan(uid)));
  const contactLimit=plan.contact_limit;
  const currentCount=(await (db.prepare('SELECT COUNT(*) AS n FROM contacts WHERE user_id=? AND active=1').get(uid))).n;
  if(currentCount>=contactLimit) return res.status(402).json({error:`Your ${plan.name} plan includes ${contactLimit} guardian numbers. Upgrade your plan to add another number.`});
  try {
    const r=(await (db.prepare(`INSERT INTO contacts(user_id,name,phone,relationship,authorization_status)
      VALUES(?,?,?,?, 'terms_accepted')`).run(uid,name,phone,relationship)));
    const added24h=(await (db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE user_id=? AND event_type='guardian_contact_added' AND created_at >= datetime('now','-24 hours')").get(uid))).n + 1;
    (await (logSecurityEvent({userId:uid,type:'guardian_contact_added',risk:added24h>3?'medium':'low',details:`Guardian contact added (${added24h} additions in the last 24 hours).`})));
    const other=(await (db.prepare('SELECT DISTINCT user_id FROM contacts WHERE phone=? AND user_id<>?').all(phone,uid)));
    if(other.length) {
      (await (logSecurityEvent({userId:uid,type:'guardian_number_used_by_multiple_accounts',risk:'medium',details:'A saved guardian number is also associated with another student account. This can be normal for siblings; review context before acting.'})));
      for(const row of other) (await (logSecurityEvent({userId:row.user_id,type:'guardian_number_used_by_multiple_accounts',risk:'medium',details:'A saved guardian number is also associated with another student account. This can be normal for siblings; review context before acting.'})));
    }
    (await (writeAudit(uid, 'guardian_contact_added', uid, `Relationship: ${relationship || 'not specified'}`)));
    res.status(201).json({id:Number(r.lastInsertRowid),name,phone,relationship,authorizationStatus:'terms_accepted'});
  } catch(error) {
    if(String(error.message).includes('UNIQUE')) return res.status(409).json({error:'This phone number is already in your contacts.'});
    console.error('Contact creation failed:', error.message);
    res.status(500).json({error:'Could not save this contact.'});
  }
});
app.patch('/api/contacts/:id', auth, async (req,res)=>{
  const name=String(req.body.name||'').trim(), relationship=String(req.body.relationship||'').trim();
  let phone; try { phone=normalizePhone(req.body.phone); } catch(error) { return res.status(400).json({error:error.message}); }
  if(name.length<2 || name.length>60 || relationship.length>40) return res.status(400).json({error:'Enter a valid name and relationship.'});
  try {
    const result=(await (db.prepare(`UPDATE contacts SET name=?,phone=?,relationship=? WHERE id=? AND user_id=? AND active=1`)
      .run(name,phone,relationship,req.params.id,req.session.user.id)));
    if(!result.changes) return res.status(404).json({error:'Contact not found.'});
    (await (logSecurityEvent({userId:req.session.user.id,type:'guardian_contact_changed',risk:'low',details:'A guardian contact was updated.'})));
    (await (writeAudit(req.session.user.id,'guardian_contact_updated',req.session.user.id)));
    res.json({ok:true});
  } catch(error) {
    if(String(error.message).includes('UNIQUE')) return res.status(409).json({error:'That phone number is already saved.'});
    console.error('Contact update failed:',error.message);
    res.status(500).json({error:'Could not update this contact.'});
  }
});
app.delete('/api/contacts/:id', auth, async (req,res)=>{
  const result=(await (db.prepare('UPDATE contacts SET active=0 WHERE id=? AND user_id=? AND active=1').run(req.params.id,req.session.user.id)));
  if(!result.changes) return res.status(404).json({error:'Contact not found.'});
  (await (logSecurityEvent({userId:req.session.user.id,type:'guardian_contact_removed',risk:'low',details:'A guardian contact was removed.'})));
  (await (writeAudit(req.session.user.id,'guardian_contact_archived',req.session.user.id)));
  res.json({ok:true});
});
app.get('/api/messages/:contactId', auth, async (req,res)=>{
  const contact=(await (db.prepare('SELECT id FROM contacts WHERE id=? AND user_id=?').get(req.params.contactId,req.session.user.id)));
  if(!contact) return res.status(404).json({error:'Contact not found.'});
  (await (db.prepare(`UPDATE messages SET read_at=CURRENT_TIMESTAMP
    WHERE user_id=? AND contact_id=? AND direction='in' AND read_at IS NULL AND hidden_at IS NULL`)
    .run(req.session.user.id,contact.id)));
  res.json((await (db.prepare(`SELECT id,direction,body,status,created_at,last_error,segment_count,encoding,attempt_count
    FROM messages WHERE user_id=? AND contact_id=? AND hidden_at IS NULL ORDER BY id DESC LIMIT 100`).all(req.session.user.id,contact.id))).reverse());
});
app.post('/api/messages', auth, sendLimiter, async (req,res)=>{
  const uid=req.session.user.id;
  const contact=(await (db.prepare('SELECT * FROM contacts WHERE id=? AND user_id=?').get(req.body.contactId,uid)));
  const body=String(req.body.message||'').trim();
  if(!contact) return res.status(404).json({error:'Choose a saved parent/guardian contact.'});
  if(!body || body.length>480) return res.status(400).json({error:'Message must be 1–480 characters.'});
  if(contact.authorization_status!=='terms_accepted') return res.status(403).json({error:'This contact is not authorized for messaging.'});
  if(!isConfigured()) return res.status(503).json({error:getConfigurationError()});
  const segmentation=calculateSmsSegments(body);
  if(!segmentation.segments) return res.status(400).json({error:'Message cannot be empty.'});
  const requestKey=String(req.body.requestKey||'');
  if(!/^[A-Za-z0-9._:-]{8,100}$/.test(requestKey)) return res.status(400).json({error:'A valid request key is required.'});
  const duplicate=(await (db.prepare('SELECT id,user_id,contact_id,body,status FROM messages WHERE request_key=?').get(requestKey)));
  if(duplicate) {
    if(duplicate.user_id!==uid || duplicate.contact_id!==contact.id || duplicate.body!==body)
      return res.status(409).json({error:'That send request key has already been used.'});
    return res.json({ok:true,id:duplicate.id,status:duplicate.status,duplicate:true,
      encoding:segmentation.encoding,segments:segmentation.segments,mode:getMode()});
  }
  const outboundVolume=(await (db.prepare(`SELECT COUNT(*) AS message_count,COALESCE(SUM(segment_count),0) AS sms_segments
    FROM messages WHERE user_id=? AND direction='out' AND created_at>=datetime('now','-1 hour')`).get(uid)));
  if(outboundVolume.sms_segments>=MESSAGE_REVIEW_THRESHOLD) {
    const recentSignal=(await (db.prepare(`SELECT id FROM security_events
      WHERE user_id=? AND event_type='high_message_volume' AND created_at>=datetime('now','-1 hour') LIMIT 1`).get(uid)));
    if(!recentSignal) (await (logSecurityEvent({userId:uid,type:'high_message_volume',risk:'medium',
      details:`At least ${MESSAGE_REVIEW_THRESHOLD} outbound SMS segments were attempted within an hour.`})));
  }
  if(outboundVolume.message_count>=30) {
    return res.status(429).json({error:'Hourly message limit reached. Please wait before sending more messages.'});
  }
  let createQueuedMessage;
  try { createQueuedMessage=(await (db.transaction(async ()=>{
    const user=(await (getUser(uid)));
    const paidUsed=Math.min(user.paid_credits,segmentation.segments);
    const freeUsed=segmentation.segments-paidUsed;
    if(user.free_remaining<freeUsed) {
      return {error:segmentation.segments>user.free_remaining+user.paid_credits
        ? `This message needs ${segmentation.segments} SMS credits (${segmentation.encoding}); you have ${user.free_remaining+user.paid_credits}.`
        : !user.email_verified
        ? 'Your 2 test SMS are finished. Verify your recovery email to unlock the free term allowance.'
        : 'Your free term allowance is finished. Choose a paid plan or request credits.',
        status:!user.email_verified?403:402};
    }
    if(paidUsed) (await (db.prepare('UPDATE users SET paid_credits=paid_credits-? WHERE id=? AND paid_credits>=?').run(paidUsed,uid,paidUsed)));
    if(freeUsed) (await (db.prepare('UPDATE users SET free_remaining=free_remaining-? WHERE id=? AND free_remaining>=?').run(freeUsed,uid,freeUsed)));
    const mode=getMode();
    const status=mode==='demo'?'demo_sent':'queued';
    const chargedFrom=paidUsed && freeUsed?'mixed':paidUsed?'paid':'free';
    const result=(await (db.prepare(`INSERT INTO messages(user_id,contact_id,direction,body,status,idempotency_key,charged_from,
      segment_count,encoding,request_key,charged_paid_segments,charged_free_segments)
      VALUES(?,?, 'out', ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(uid,contact.id,body,status,crypto.randomUUID(),chargedFrom,segmentation.segments,segmentation.encoding,
        requestKey,paidUsed,freeUsed)));
    const id=Number(result.lastInsertRowid);
    if(paidUsed) (await (recordCreditTransaction(uid,-paidUsed,'paid',`SMS message ${segmentation.segments} segment(s)`,{messageId:id})));
    if(freeUsed) (await (recordCreditTransaction(uid,-freeUsed,'free',`SMS message ${segmentation.segments} segment(s)`,{messageId:id})));
    (await (db.prepare('INSERT INTO message_events(message_id,status,details) VALUES(?,?,?)').run(id,status,`${segmentation.segments} ${segmentation.encoding} segment(s)`)));
    return {id,status,mode,paidUsed,freeUsed};
  }))); }
  catch(error) {
    if(String(error.message).includes('UNIQUE')) return res.status(409).json({error:'This message send request was already processed.'});
    console.error('Message reservation failed:',error.message);
    return res.status(500).json({error:'Could not safely reserve credits and queue this message.'});
  }
  if(createQueuedMessage.error) return res.status(createQueuedMessage.status).json({error:createQueuedMessage.error});
  if(createQueuedMessage.status==='queued') {
    void sendQueuedMessage(createQueuedMessage.id).catch(error=>console.error(`Could not process queued message ${createQueuedMessage.id}:`,error));
  }
  res.status(201).json({ok:true,id:createQueuedMessage.id,
    status:createQueuedMessage.status,
    mode:createQueuedMessage.mode,encoding:segmentation.encoding,segments:segmentation.segments,
    creditsCharged:segmentation.segments});
});
app.delete('/api/messages/:id', auth, async (req,res)=>{
  const uid=req.session.user.id;
  const result=(await (db.transaction(async ()=>{
    const message=(await (db.prepare('SELECT * FROM messages WHERE id=? AND user_id=? AND hidden_at IS NULL').get(req.params.id,uid)));
    if(!message) return {error:'Message not found.',status:404};
    if(message.status==='processing') return {error:'This message is being submitted; wait for its status before deleting it.',status:409};
    if(['queued','retrying','waiting_gateway'].includes(message.status)) {
      (await (refundMessageCredits(message,'Queued SMS cancelled; reserved credits restored')));
      (await (changeMessageStatus(message.id,'cancelled','Cancelled by student')));
    }
    (await (db.prepare('UPDATE messages SET hidden_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?').run(message.id,uid)));
    (await (writeAudit(uid,'message_hidden',uid,`Message ${message.id} removed from student history`)));
    return {ok:true};
  })));
  if(result.error) return res.status(result.status).json({error:result.error});
  res.json({ok:true});
});
app.post('/api/messages/:id/retry', auth, sendLimiter, async (req,res)=>{
  const uid=req.session.user.id;
  const result=(await (db.transaction(async ()=>{
    const message=(await (db.prepare('SELECT * FROM messages WHERE id=? AND user_id=? AND direction=?').get(req.params.id,uid,'out')));
    if(!message) return {error:'Message not found.',status:404};
    if(message.status!=='failed') return {error:message.status==='unknown'
      ? 'The provider outcome is unknown. Do not resend until an administrator reconciles the original submission.'
      : 'Only confirmed failed messages can be retried.',status:409};
    if(message.refunded_paid_segments || message.refunded_free_segments) {
      const user=(await (getUser(uid)));
      if(user.paid_credits<message.refunded_paid_segments || user.free_remaining<message.refunded_free_segments)
        return {error:'There are not enough credits to retry this message.',status:402};
      if(message.refunded_paid_segments) {
        (await (db.prepare('UPDATE users SET paid_credits=paid_credits-? WHERE id=?').run(message.refunded_paid_segments,uid)));
        (await (recordCreditTransaction(uid,-message.refunded_paid_segments,'paid','Retrying failed SMS message',{messageId:message.id})));
      }
      if(message.refunded_free_segments) {
        (await (db.prepare('UPDATE users SET free_remaining=free_remaining-? WHERE id=?').run(message.refunded_free_segments,uid)));
        (await (recordCreditTransaction(uid,-message.refunded_free_segments,'free','Retrying failed SMS message',{messageId:message.id})));
      }
      (await (db.prepare('UPDATE messages SET refunded_paid_segments=0,refunded_free_segments=0,refunded_segments=0 WHERE id=?').run(message.id)));
    }
    (await (db.prepare(`UPDATE messages SET status='queued',retry_at=NULL,last_error=NULL,attempt_count=0,
      idempotency_key=?,hidden_at=NULL WHERE id=?`).run(crypto.randomUUID(),message.id)));
    (await (db.prepare("INSERT INTO message_events(message_id,status,details) VALUES(?,'queued','Student requested a safe retry after confirmed failure')").run(message.id)));
    return {ok:true,id:message.id};
  })));
  if(result.error) return res.status(result.status).json({error:result.error});
  void sendQueuedMessage(result.id).catch(error=>console.error(`Could not retry message ${result.id}:`,error.message));
  res.json({ok:true,status:'queued'});
});
app.post('/api/demo/reply', auth, async (req,res)=>{
  if(getMode()!=='demo') return res.status(400).json({error:'Demo reply is only available in demo mode.'});
  const uid=req.session.user.id, contact=(await (db.prepare('SELECT * FROM contacts WHERE id=? AND user_id=?').get(req.body.contactId,uid)));
  const body=String(req.body.message||'').trim();
  if(!contact || !body || body.length>480) return res.status(400).json({error:'Choose a contact and enter a reply.'});
  const result=(await (db.prepare(`INSERT INTO messages(user_id,contact_id,direction,body,status,segment_count)
    VALUES(?,?, 'in', ?, 'demo_received',0)`).run(uid,contact.id,body)));
  (await (db.prepare("INSERT INTO message_events(message_id,status,details) VALUES(?,'demo_received','Local demo reply; no provider request')").run(Number(result.lastInsertRowid))));
  notifyMessage(uid, {direction:'in',contactId:contact.id,messageId:Number(result.lastInsertRowid)});
  res.json({ok:true});
});
app.get('/api/plans', auth, async (req,res)=>{
  res.json((await (db.prepare(`SELECT id,code,name,price_rwf,sms_credits,contact_limit,term_days
    FROM plans WHERE active=1 AND code<>'free' ORDER BY price_rwf,id`).all())));
});
app.get('/api/payment-info', auth, (req,res)=>res.json(getPaymentInstructions()));
app.get('/api/payment-requests', auth, async (req,res)=>{
  res.json((await (db.prepare(`SELECT p.id,p.reference,p.amount_note,p.credits_requested,p.status,p.created_at,p.reviewed_at,
      p.admin_note,pl.name AS plan_name,pl.price_rwf,b.username AS beneficiary_username
    FROM payment_requests p LEFT JOIN plans pl ON pl.id=p.plan_id
    LEFT JOIN users b ON b.id=COALESCE(p.beneficiary_user_id,p.user_id)
    WHERE p.user_id=? ORDER BY p.id DESC LIMIT 100`).all(req.session.user.id))));
});
app.get('/api/credit-transactions', auth, async (req,res)=>{
  res.json((await (db.prepare(`SELECT id,amount,balance_type,reason,message_id,payment_request_id,created_at
    FROM credit_transactions WHERE user_id=? ORDER BY id DESC LIMIT 200`).all(req.session.user.id))));
});
app.post('/api/payment-requests', auth, paymentLimiter, async (req,res)=>{
  const reference=String(req.body.reference||'').trim();
  const planId=Number(req.body.planId);
  const legacyCredits=Number(req.body.credits);
  const paymentMethod=String(req.body.paymentMethod||'manual').trim().toLowerCase();
  if(reference.length<3 || reference.length>100) return res.status(400).json({error:'Enter a payment reference or transaction ID.'});
  if(!['manual','mtn','airtel','other'].includes(paymentMethod)) return res.status(400).json({error:'Choose a supported payment method.'});
  if(['mtn','airtel'].includes(paymentMethod) && !getPaymentInstructions().configured)
    return res.status(503).json({error:'Mobile-money recipient details are not configured with a valid number. Ask the administrator to confirm the payment number before paying.'});
  if(req.session.user.role!=='student') return res.status(403).json({error:'Only student accounts can submit payment requests.'});
  const beneficiaryUsername=String(req.body.beneficiaryUsername||'').trim().toLowerCase();
  let beneficiaryUserId=req.session.user.id;
  if(beneficiaryUsername) {
    if(!/^[a-zA-Z0-9_]{3,24}$/.test(beneficiaryUsername))
      return res.status(400).json({error:'Enter a valid student username, or leave it blank to pay for yourself.'});
    const beneficiary=(await (db.prepare("SELECT id FROM users WHERE lower(username)=? AND role='student' AND active=1").get(beneficiaryUsername)));
    if(!beneficiary) return res.status(404).json({error:'No active student account matches that username.'});
    beneficiaryUserId=beneficiary.id;
  }
  let plan=null, credits=0, amountNote='';
  if(Number.isInteger(planId) && planId>0) {
    plan=(await (db.prepare('SELECT * FROM plans WHERE id=? AND active=1 AND code<>?').get(planId,'free')));
    if(!plan) return res.status(404).json({error:'The selected plan is no longer available.'});
    credits=plan.sms_credits;
    amountNote=`${plan.price_rwf} RWF`;
  } else if(Number.isInteger(legacyCredits) && legacyCredits>=1 && legacyCredits<=500) {
    credits=legacyCredits;
    amountNote=String(req.body.amountNote||'').trim().slice(0,80);
  } else return res.status(400).json({error:'Choose a subscription plan.'});
  try {
    const result=(await (db.transaction(async ()=>{
      const duplicate=(await (db.prepare('SELECT id FROM payment_requests WHERE lower(reference)=lower(?)').get(reference)));
      if(duplicate) return {error:'That payment reference has already been submitted.'};
      const inserted=(await (db.prepare(`INSERT INTO payment_requests(user_id,beneficiary_user_id,amount_note,credits_requested,reference,plan_id,payment_method)
        VALUES(?,?,?,?,?,?,?)`).run(req.session.user.id,beneficiaryUserId,amountNote,credits,reference,plan?.id||null,paymentMethod)));
      const beneficiaryNote=beneficiaryUserId===req.session.user.id?'self':`student ${beneficiaryUsername}`;
      (await (writeAudit(req.session.user.id,'payment_request_submitted',beneficiaryUserId,
        `Payment reference ${reference}; plan ${plan?.code||'legacy-credit-request'}; beneficiary ${beneficiaryNote}`)));
      if(beneficiaryUserId!==req.session.user.id) {
        (await (logSecurityEvent({userId:req.session.user.id,type:'student_sponsorship_payment',risk:'low',
          details:`Submitted a payment request to sponsor student ${beneficiaryUsername}.`})));
        (await (logSecurityEvent({userId:beneficiaryUserId,type:'student_sponsorship_received',risk:'low',
          details:`Student ${req.session.user.id} submitted a payment request to sponsor this account.`})));
      }
      return {id:Number(inserted.lastInsertRowid)};
    })));
    if(result.error) return res.status(409).json({error:result.error});
    res.status(201).json({ok:true,id:result.id,status:'pending'});
  } catch(error) {
    if(String(error.message).includes('UNIQUE')) return res.status(409).json({error:'That payment reference has already been submitted.'});
    console.error('Payment request creation failed:',error.message);
    res.status(500).json({error:'Could not submit the payment request.'});
  }
});
app.get('/api/admin/overview', auth, admin, async (req,res)=>{
  const search=`%${String(req.query.search||'').trim().slice(0,80)}%`;
  const users=(await (db.prepare(`SELECT u.id,u.username,u.full_name,u.email,u.email_verified,u.free_remaining,u.paid_credits,u.active,u.created_at,
    u.school_name,u.class_name,u.plan_id,u.subscription_expires_at,
    (SELECT COUNT(*) FROM security_events s WHERE s.user_id=u.id AND s.reviewed=0 AND s.risk_level IN ('medium','high')) AS flagged
    FROM users u WHERE u.role='student' AND (?='%%' OR u.username LIKE ? OR u.full_name LIKE ? OR u.email LIKE ?)
    ORDER BY u.created_at DESC LIMIT 300`).all(search,search,search,search)));
  const payments=(await (db.prepare(`SELECT p.*,u.username,beneficiary.username AS beneficiary_username,
      pl.name AS plan_name,pl.price_rwf FROM payment_requests p
    JOIN users u ON u.id=p.user_id
    LEFT JOIN users beneficiary ON beneficiary.id=COALESCE(p.beneficiary_user_id,p.user_id)
    LEFT JOIN plans pl ON pl.id=p.plan_id ORDER BY p.id DESC LIMIT 100`).all()));
  const inbound=(await (db.prepare('SELECT * FROM inbound_review ORDER BY id DESC LIMIT 100').all()));
  const securityEvents=(await (db.prepare(`SELECT s.*,u.username FROM security_events s LEFT JOIN users u ON u.id=s.user_id WHERE s.reviewed=0 AND s.risk_level IN ('medium','high') ORDER BY s.id DESC LIMIT 150`).all()));
  const stats=(await (db.prepare(`SELECT
    (SELECT COUNT(*) FROM users WHERE role='student') AS totalStudents,
    (SELECT COUNT(*) FROM users WHERE role='student' AND email_verified=1) AS verifiedStudents,
    (SELECT COUNT(*) FROM users WHERE role='student' AND email_verified=0) AS unverifiedStudents,
    (SELECT COUNT(*) FROM subscriptions WHERE status='active' AND datetime(expires_at)>datetime('now')) AS activeSubscriptions,
    (SELECT COUNT(*) FROM payment_requests WHERE status='pending') AS pendingPayments,
    (SELECT COUNT(*) FROM messages WHERE direction='out') AS totalMessages,
    (SELECT COUNT(*) FROM messages WHERE direction='out' AND status IN ('queued','retrying','waiting_gateway')) AS queuedMessages,
    (SELECT COUNT(*) FROM messages WHERE direction='out' AND status IN ('failed','unknown')) AS failedMessages,
    (SELECT COUNT(*) FROM messages WHERE direction='out' AND status='delivered') AS deliveredMessages,
    (SELECT MIN(created_at) FROM messages WHERE direction='out' AND status IN ('queued','retrying','waiting_gateway')) AS oldestPending
  `).get()));
  const gateway=(await (db.prepare('SELECT status,updated_at,last_success_at,last_error FROM gateway_state WHERE id=1').get()));
  const plans=(await (db.prepare('SELECT * FROM plans ORDER BY price_rwf,id').all()));
  const queue=(await (db.prepare(`SELECT m.id,m.user_id,m.body,m.status,m.created_at,m.retry_at,m.last_error,m.attempt_count,
      m.segment_count,m.encoding,u.username,c.name AS contact_name
    FROM messages m JOIN users u ON u.id=m.user_id LEFT JOIN contacts c ON c.id=m.contact_id
    WHERE m.direction='out' AND m.status IN ('queued','processing','accepted','sent','delivered','failed','retrying','unknown','waiting_gateway')
    ORDER BY m.id DESC LIMIT 100`).all()));
  res.json({users,payments,inbound,securityEvents,mode:getMode(),plans,stats,gateway,queue,
    smsConfigured:isConfigured(),smsConfigurationError:getConfigurationError(),
    paymentInfoConfigured:getPaymentInstructions().configured});
});
app.post('/api/admin/credits', auth, admin, async (req,res)=>{
  const userId=Number(req.body.userId), amount=Number(req.body.amount), reason=String(req.body.reason||'Admin adjustment').slice(0,120);
  if(!Number.isInteger(userId)||!Number.isInteger(amount)||amount===0||Math.abs(amount)>1000) return res.status(400).json({error:'Provide a user and a non-zero whole credit amount (maximum 1000).'});
  const user=(await (getUser(userId)));
  if(!user || user.role!=='student') return res.status(404).json({error:'Student not found.'});
  if(user.paid_credits+amount<0) return res.status(400).json({error:'Credit balance cannot become negative.'});
  (await (db.transaction(async ()=>{
    (await (db.prepare('UPDATE users SET paid_credits=paid_credits+? WHERE id=?').run(amount,userId)));
    (await (db.prepare('INSERT INTO credit_log(user_id,admin_id,amount,reason) VALUES(?,?,?,?)').run(userId,req.session.user.id,amount,reason)));
    (await (recordCreditTransaction(userId,amount,'paid',reason,{adminId:req.session.user.id})));
    (await (writeAudit(req.session.user.id,'credit_adjusted',userId,`${amount} paid credit(s): ${reason}`)));
  })));
  res.json({ok:true});
});
app.post('/api/admin/payments/:id/review', auth, admin, async (req,res)=>{
  const action=String(req.body.action||''), note=String(req.body.note||'').slice(0,200);
  if(!['verify','approve','reject'].includes(action)) return res.status(400).json({error:'Action must be verify or reject.'});
  const result=(await (db.transaction(async ()=>{
    const payment=(await (db.prepare('SELECT * FROM payment_requests WHERE id=?').get(req.params.id)));
    if(!payment || payment.status!=='pending') return {error:'Pending payment request not found.',status:404};
    const beneficiaryUserId=payment.beneficiary_user_id || payment.user_id;
    if(action==='reject') {
      (await (db.prepare("UPDATE payment_requests SET status='rejected',admin_note=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").run(note,payment.id)));
      (await (writeAudit(req.session.user.id,'payment_rejected',beneficiaryUserId,`Payment request ${payment.id}, submitted by student ${payment.user_id}: ${note}`)));
      return {ok:true};
    }
    const beneficiary=(await (db.prepare("SELECT username FROM users WHERE id=? AND role='student' AND active=1").get(beneficiaryUserId)));
    if(!beneficiary) return {error:'The student receiving this plan is no longer active. Reject the request or contact the student before approving it.',status:409};
    const plan=payment.plan_id ? (await (db.prepare('SELECT * FROM plans WHERE id=?').get(payment.plan_id))) : null;
    if(payment.plan_id && !plan) return {error:'The requested plan no longer exists.',status:409};
    (await (db.prepare("UPDATE payment_requests SET status='verified',admin_note=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").run(note,payment.id)));
    (await (db.prepare('UPDATE users SET paid_credits=paid_credits+?,paid_credits_expires_at=CASE WHEN ? IS NULL THEN paid_credits_expires_at ELSE ? END,plan_id=COALESCE(?,plan_id),subscription_expires_at=CASE WHEN ? IS NULL THEN subscription_expires_at ELSE ? END WHERE id=?')
      .run(payment.credits_requested,plan?.id||null,
        plan ? (await (db.prepare("SELECT datetime('now',? || ' days') AS expiry").get(String(plan.term_days)))).expiry : null,
        plan?.id||null,plan?.id||null,
        plan ? (await (db.prepare("SELECT datetime('now',? || ' days') AS expiry").get(String(plan.term_days)))).expiry : null,
        beneficiaryUserId)));
    const payer=(await (db.prepare('SELECT username FROM users WHERE id=?').get(payment.user_id)));
    const sponsorshipNote=payment.user_id===beneficiaryUserId?'':` (sponsored by @${payer?.username || 'student'})`;
    (await (db.prepare("INSERT INTO credit_log(user_id,admin_id,amount,reason) VALUES(?,?,?,?)")
      .run(beneficiaryUserId,req.session.user.id,payment.credits_requested,`Verified payment request #${payment.id}${sponsorshipNote}`)));
    (await (recordCreditTransaction(beneficiaryUserId,payment.credits_requested,'paid',`Verified payment request #${payment.id}${sponsorshipNote}`,
      {adminId:req.session.user.id,paymentRequestId:payment.id})));
    if(plan) {
      const expiry=(await (db.prepare("SELECT datetime('now',? || ' days') AS expiry").get(String(plan.term_days)))).expiry;
      (await (db.prepare("UPDATE subscriptions SET status='expired' WHERE user_id=? AND status='active'").run(beneficiaryUserId)));
      (await (db.prepare(`INSERT INTO subscriptions(user_id,plan_id,payment_request_id,status,expires_at)
        VALUES(?,?,?,'active',?)`).run(beneficiaryUserId,plan.id,payment.id,expiry)));
    }
    (await (writeAudit(req.session.user.id,'payment_verified',beneficiaryUserId,
      `Payment request ${payment.id} verified; ${payment.credits_requested} credits; paid by ${payer?.username || payment.user_id}`)));
    return {ok:true,beneficiaryUserId};
  })));
  if(result.error) return res.status(result.status).json({error:result.error});
  if(result.beneficiaryUserId) notifyMessage(result.beneficiaryUserId);
  res.json({ok:true});
});
app.get('/api/admin/plans', auth, admin, async (req,res)=>{
  res.json((await (db.prepare('SELECT * FROM plans ORDER BY price_rwf,id').all())));
});
app.post('/api/admin/plans', auth, admin, async (req,res)=>{
  const code=String(req.body.code||'').trim().toLowerCase();
  const name=String(req.body.name||'').trim();
  const price=Number(req.body.priceRwf), credits=Number(req.body.smsCredits), contactsLimit=Number(req.body.contactLimit), termDays=Number(req.body.termDays);
  if(!/^[a-z0-9_]{2,32}$/.test(code) || name.length<2 || name.length>60 || !Number.isInteger(price) || price<0 ||
      !Number.isInteger(credits) || credits<0 || credits>10000 || !Number.isInteger(contactsLimit) || contactsLimit<3 || contactsLimit>100 ||
      !Number.isInteger(termDays) || termDays<1 || termDays>365)
    return res.status(400).json({error:'Enter valid plan details, credits, price, contact limit, and term length.'});
  try {
    const result=(await (db.prepare(`INSERT INTO plans(code,name,price_rwf,sms_credits,contact_limit,term_days,active)
      VALUES(?,?,?,?,?,?,?)`).run(code,name,price,credits,contactsLimit,termDays,req.body.active===true?1:0)));
    (await (writeAudit(req.session.user.id,'plan_created',null,`Created plan ${code}`)));
    res.status(201).json({id:Number(result.lastInsertRowid)});
  } catch(error) {
    if(String(error.message).includes('UNIQUE')) return res.status(409).json({error:'That plan code already exists.'});
    console.error('Plan creation failed:',error.message);
    res.status(500).json({error:'Could not create plan.'});
  }
});
app.patch('/api/admin/plans/:id', auth, admin, async (req,res)=>{
  const name=String(req.body.name||'').trim(), price=Number(req.body.priceRwf);
  const credits=Number(req.body.smsCredits), contactsLimit=Number(req.body.contactLimit), termDays=Number(req.body.termDays);
  if(name.length<2 || name.length>60 || !Number.isInteger(price) || price<0 || !Number.isInteger(credits) ||
      credits<0 || credits>10000 || !Number.isInteger(contactsLimit) || contactsLimit<3 || contactsLimit>100 ||
      !Number.isInteger(termDays) || termDays<1 || termDays>365)
    return res.status(400).json({error:'Enter valid plan details, credits, price, contact limit, and term length.'});
  const result=(await (db.prepare(`UPDATE plans SET name=?,price_rwf=?,sms_credits=?,contact_limit=?,term_days=?,active=?,updated_at=CURRENT_TIMESTAMP
    WHERE id=?`)
    .run(name,price,credits,contactsLimit,termDays,req.body.active===true?1:0,req.params.id)));
  if(!result.changes) return res.status(404).json({error:'Plan not found.'});
  const updatedPlan = (await db.prepare('SELECT id,code FROM plans WHERE id=?').get(req.params.id));
  if (updatedPlan.code === 'free') {
    const students = await db.prepare(`SELECT u.id,u.free_remaining FROM users u
      WHERE u.role='student' AND NOT EXISTS (
        SELECT 1 FROM subscriptions s WHERE s.user_id=u.id AND s.status='active' AND datetime(s.expires_at)>datetime('now')
      )`).all();
    await db.transaction(async () => {
      for (const student of students) {
        const difference = credits - student.free_remaining;
        if (difference) await recordCreditTransaction(student.id, difference, 'free', 'Administrator updated free plan allowance', { adminId:req.session.user.id });
        await db.prepare('UPDATE users SET free_remaining=? WHERE id=?').run(credits, student.id);
      }
    });
  }
  (await (writeAudit(req.session.user.id,'plan_updated',null,`Updated plan ${req.params.id}`)));
  res.json({ok:true});
});
app.get('/api/admin/messages', auth, admin, async (req,res)=>{
  const status=String(req.query.status||'').trim();
  const search=`%${String(req.query.search||'').trim().slice(0,80)}%`;
  const messages=(await (db.prepare(`SELECT m.id,m.user_id,m.contact_id,m.body,m.status,m.created_at,m.retry_at,m.last_error,
      m.attempt_count,m.segment_count,m.encoding,m.provider_id,m.direction,u.username,c.name AS contact_name
    FROM messages m JOIN users u ON u.id=m.user_id LEFT JOIN contacts c ON c.id=m.contact_id
    WHERE (?='' OR m.status=?) AND (u.username LIKE ? OR u.full_name LIKE ? OR m.body LIKE ?)
    ORDER BY m.id DESC LIMIT 200`).all(status,status,search,search,search)));
  res.json(messages);
});
app.get('/api/admin/audit-log', auth, admin, async (req,res)=>{
  res.json((await (db.prepare(`SELECT a.*,actor.username AS actor_username,target.username AS target_username
    FROM audit_log a LEFT JOIN users actor ON actor.id=a.actor_id LEFT JOIN users target ON target.id=a.target_user_id
    ORDER BY a.id DESC LIMIT 300`).all())));
});
app.get('/api/admin/feedback', auth, admin, async (req,res)=>{
  res.json((await (db.prepare(`SELECT f.id,f.user_id,f.category,f.message,f.status,f.created_at,f.reviewed_at,
      u.username,u.full_name FROM feedback f JOIN users u ON u.id=f.user_id
    ORDER BY CASE f.status WHEN 'new' THEN 0 ELSE 1 END,f.id DESC LIMIT 300`).all())));
});
app.get('/api/admin/announcement-targets', auth, admin, async (req,res)=>{
  res.json((await (db.prepare("SELECT id,username,full_name,school_name,class_name FROM users WHERE role='student' AND active=1 ORDER BY school_name,class_name,full_name LIMIT 5000").all())));
});
app.post('/api/admin/announcements', auth, admin, async (req,res)=>{
  const title=String(req.body.title||'').trim();
  const message=String(req.body.message||'').trim();
  const audience=String(req.body.audience||'');
  const userIds=Array.isArray(req.body.userIds)
    ? [...new Set(req.body.userIds.map(Number).filter(id=>Number.isSafeInteger(id)&&id>0))]
    : [];
  if(title.length<3||title.length>100) return res.status(400).json({error:'Alert title must be 3 to 100 characters.'});
  if(message.length<5||message.length>1500) return res.status(400).json({error:'Alert message must be 5 to 1,500 characters.'});
  if(!['all','one','group'].includes(audience)) return res.status(400).json({error:'Choose who should receive this alert.'});
  if((audience==='one'&&userIds.length!==1)||(audience==='group'&&userIds.length<2))
    return res.status(400).json({error:audience==='one'?'Choose one student.':'Choose at least two students for a group alert.'});
  let recipients=[];
  if(audience==='all') {
    recipients=(await (db.prepare("SELECT id FROM users WHERE role='student' AND active=1 ORDER BY id").all())).map(row=>row.id);
  } else {
    const placeholders=userIds.map(()=>'?').join(',');
    recipients=(await (db.prepare(`SELECT id FROM users WHERE role='student' AND active=1 AND id IN (${placeholders})`).all(...userIds))).map(row=>row.id);
    if(recipients.length!==userIds.length) return res.status(400).json({error:'One or more selected student accounts are no longer active.'});
  }
  if(!recipients.length) return res.status(409).json({error:'There are no active students to receive this alert.'});
  const announcementId=await db.transaction(async()=>{
    const inserted=(await (db.prepare('INSERT INTO announcements(created_by,title,message) VALUES(?,?,?)')
      .run(req.session.user.id,title,message)));
    const id=Number(inserted.lastInsertRowid);
    const addRecipient=db.prepare('INSERT INTO announcement_recipients(announcement_id,user_id) VALUES(?,?)');
    for(const userId of recipients) (await addRecipient.run(id,userId));
    (await (writeAudit(req.session.user.id,'announcement_sent',null,`Announcement ${id}; audience ${audience}; ${recipients.length} recipients`)));
    return id;
  });
  for(const userId of recipients) io.to(`user:${userId}`).emit('announcement');
  res.status(201).json({ok:true,id:announcementId,recipientCount:recipients.length});
});
app.patch('/api/admin/feedback/:id', auth, admin, async (req,res)=>{
  const result = (await (db.prepare("UPDATE feedback SET status='reviewed',reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='new'")
    .run(req.params.id)));
  if (!result.changes) return res.status(404).json({ error: 'New feedback item not found.' });
  (await (writeAudit(req.session.user.id,'feedback_reviewed',null,`Feedback ${req.params.id}`)));
  res.json({ ok: true });
});
app.post('/api/admin/messages/:id/retry', auth, admin, async (req,res)=>{
  if(!isConfigured()) return res.status(503).json({error:getConfigurationError()});
  const result=(await (db.transaction(async ()=>{
    const message=(await (db.prepare("SELECT * FROM messages WHERE id=? AND direction='out'").get(req.params.id)));
    if(!message) return {error:'Message not found.',status:404};
    if(message.status!=='failed') return {error:message.status==='unknown'
      ? 'Unknown provider outcomes must be reconciled, not retried.'
      : 'Only confirmed failed messages are eligible for retry.',status:409};
    if(message.refunded_paid_segments || message.refunded_free_segments) {
      const user=(await (getUser(message.user_id)));
      if(user.paid_credits<message.refunded_paid_segments || user.free_remaining<message.refunded_free_segments)
        return {error:'The student no longer has enough credits for a safe retry.',status:402};
      if(message.refunded_paid_segments) {
        (await (db.prepare('UPDATE users SET paid_credits=paid_credits-? WHERE id=?').run(message.refunded_paid_segments,message.user_id)));
        (await (recordCreditTransaction(message.user_id,-message.refunded_paid_segments,'paid','Admin retry after confirmed failure',{adminId:req.session.user.id,messageId:message.id})));
      }
      if(message.refunded_free_segments) {
        (await (db.prepare('UPDATE users SET free_remaining=free_remaining-? WHERE id=?').run(message.refunded_free_segments,message.user_id)));
        (await (recordCreditTransaction(message.user_id,-message.refunded_free_segments,'free','Admin retry after confirmed failure',{adminId:req.session.user.id,messageId:message.id})));
      }
      (await (db.prepare('UPDATE messages SET refunded_paid_segments=0,refunded_free_segments=0,refunded_segments=0 WHERE id=?').run(message.id)));
    }
    (await (db.prepare(`UPDATE messages SET status='queued',retry_at=NULL,last_error=NULL,attempt_count=0,idempotency_key=? WHERE id=?`)
      .run(crypto.randomUUID(),message.id)));
    (await (db.prepare("INSERT INTO message_events(message_id,status,details) VALUES(?,'queued','Administrator requested safe retry')").run(message.id)));
    (await (writeAudit(req.session.user.id,'message_retry_requested',message.user_id,`Message ${message.id}`)));
    return {ok:true,id:message.id};
  })));
  if(result.error) return res.status(result.status).json({error:result.error});
  void sendQueuedMessage(result.id).catch(error=>console.error(`Admin message retry failed for ${result.id}:`,error.message));
  res.json({ok:true,status:'queued'});
});
app.post('/api/admin/messages/:id/reconcile', auth, admin, async (req,res)=>{
  const action=String(req.body.action||'');
  if(!['sent','delivered','not_sent'].includes(action)) return res.status(400).json({error:'Choose sent, delivered, or not_sent after checking the provider evidence.'});
  const result=(await (db.transaction(async ()=>{
    const message=(await (db.prepare("SELECT * FROM messages WHERE id=? AND direction='out' AND status='unknown'").get(req.params.id)));
    if(!message) return {error:'Unknown-outcome message not found.',status:404};
    if(action==='not_sent') (await (refundMessageCredits(message,'Administrator confirmed provider never accepted the SMS')));
    const status=action==='not_sent'?'failed':action;
    (await (changeMessageStatus(message.id,status,`Administrator reconciled unknown outcome as ${action}`,
      {error:action==='not_sent'?'Provider confirmed no SMS was sent.':null})));
    (await (writeAudit(req.session.user.id,'message_reconciled',message.user_id,`Message ${message.id}: ${action}`)));
    return {ok:true};
  })));
  if(result.error) return res.status(result.status).json({error:result.error});
  res.json({ok:true});
});
app.patch('/api/admin/inbound/:id', auth, admin, async (req,res)=>{
  const r=(await (db.prepare('UPDATE inbound_review SET reviewed=1 WHERE id=?').run(req.params.id)));
  if(!r.changes) return res.status(404).json({error:'Inbound item not found.'});
  (await (writeAudit(req.session.user.id,'inbound_sms_reviewed',null,`Inbound review ${req.params.id}`)));
  res.json({ok:true});
});
app.patch('/api/admin/security-events/:id', auth, admin, async (req,res)=>{
  const r=(await (db.prepare('UPDATE security_events SET reviewed=1 WHERE id=?').run(req.params.id)));
  if(!r.changes) return res.status(404).json({error:'Security event not found.'});
  (await (writeAudit(req.session.user.id,'security_event_reviewed',null,`Security event ${req.params.id}`)));
  res.json({ok:true});
});
app.patch('/api/admin/users/:id', auth, admin, async (req,res)=>{
  const active=req.body.active===true?1:0;
  const r=(await (db.prepare("UPDATE users SET active=? WHERE id=? AND role='student'").run(active,req.params.id)));
  if(!r.changes) return res.status(404).json({error:'Student not found.'});
  (await (db.prepare('UPDATE users SET session_version=session_version+1 WHERE id=?').run(req.params.id)));
  (await (writeAudit(req.session.user.id,active?'student_activated':'student_deactivated',Number(req.params.id))));
  res.json({ok:true});
});
app.get('/api/admin/users/:id/activity', auth, admin, async (req,res)=>{
  const user=(await (db.prepare("SELECT id,username,full_name,school_name,class_name,email,email_verified,active,free_remaining,paid_credits,created_at FROM users WHERE id=? AND role='student'").get(req.params.id)));
  if(!user) return res.status(404).json({error:'Student not found.'});
  const subscriptions=(await (db.prepare(`SELECT s.id,s.status,s.starts_at,s.expires_at,p.name,p.price_rwf,p.sms_credits,p.contact_limit
    FROM subscriptions s JOIN plans p ON p.id=s.plan_id WHERE s.user_id=? ORDER BY s.id DESC LIMIT 50`).all(user.id)));
  const activity=(await (db.prepare(`SELECT id,action,details,created_at FROM audit_log
    WHERE target_user_id=? ORDER BY id DESC LIMIT 100`).all(user.id)));
  res.json({user,subscriptions,activity});
});
app.post('/api/admin/gateway/status', auth, admin, async (req,res)=>{
  const status=String(req.body.status||'');
  if(!['offline','unknown'].includes(status))
    return res.status(400).json({error:'Online status is set only by a verified TextBee device webhook.'});
  (await (updateGatewayStatus(status)));
  (await (writeAudit(req.session.user.id,'gateway_status_set',null,status)));
  res.json({ok:true,status});
});
app.post('/api/admin/gateway/test', auth, admin, async (req,res)=>{
  try {
    const {status,device}=await queryGatewayStatus();
    (await (updateGatewayStatus(status)));
    (await (writeAudit(req.session.user.id,'gateway_status_checked',null,`TextBee device status: ${status}`)));
    const state=(await (db.prepare('SELECT status,updated_at,last_success_at,last_error FROM gateway_state WHERE id=1').get()));
    res.json({configured:true,status:state.status,lastWebhookAt:state.updated_at,lastSuccessAt:state.last_success_at,device});
  } catch(error) {
    const detail=String(error.message || 'TextBee status check failed.').slice(0,300);
    (await (db.prepare("UPDATE gateway_state SET status='unknown',updated_at=CURRENT_TIMESTAMP,last_error=? WHERE id=1").run(detail)));
    io.emit('gateway-status','unknown');
    res.status(502).json({error:detail});
  }
});
app.get('/api/health', async (req,res)=>res.json({
  ok:true,
  mode:getMode(),
  gatewayStatus:(await (getGatewayStatus())),
  smsConfigured:isConfigured(),
  emailConfigured:isEmailConfigured(),
  database:'ok'
}));
io.on('connection', socket=>{
  void (async () => {
  const current=socket.request.session.user;
  const user=(await (db.prepare('SELECT role FROM users WHERE id=?').get(current.id)));
  socket.request.session.user.role=user.role;
  socket.join(user.role==='admin'?'admins':`user:${current.id}`);
  })().catch(error => {
    console.error('Could not initialize the live session:', error.message);
    socket.disconnect(true);
  });
});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'..','public','index.html')));
async function startServer() {
  await databaseReady;
  await seedAdmin();
  await db.prepare(`UPDATE messages SET status='unknown',last_error='Server restarted during provider submission; reconcile before retrying.'
    WHERE direction='out' AND status IN ('sending','processing')`).run();
  if (getMode() === 'textbee' && await getGatewayStatus() === 'offline') {
    await db.prepare("UPDATE messages SET status='waiting_gateway' WHERE direction='out' AND status IN ('queued','retrying')").run();
  }
  await db.exec("UPDATE payment_requests SET status='verified' WHERE status='approved'");
  server.listen(PORT,()=>{
    console.log(`Family SMS Bridge running on port ${PORT} (SMS_MODE=${getMode()})`);
    void processQueuedMessages().catch(error=>console.error('Could not process the SMS outbox:',error.message));
  });
  setInterval(()=>{ void processQueuedMessages().catch(error=>console.error('Could not process the SMS outbox:',error.message)); },15000).unref();
}
if (require.main === module) startServer().catch(error => {
  console.error('Could not start Family SMS Bridge:', error);
  process.exitCode = 1;
});
module.exports={app,server,db,ready:databaseReady,processQueuedMessages,calculateSmsSegments};

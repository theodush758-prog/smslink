const Database = require('better-sqlite3');
const { createClient } = require('@libsql/client');
const path = require('path');
const fs = require('fs');
const { AsyncLocalStorage } = require('async_hooks');
const databaseUrl = String(process.env.TURSO_DATABASE_URL || '').trim();
const authToken = String(process.env.TURSO_AUTH_TOKEN || '').trim();
if (process.env.NODE_ENV === 'production' && (!databaseUrl || !authToken)) {
  throw new Error('Production requires TURSO_DATABASE_URL and TURSO_AUTH_TOKEN.');
}
if (Boolean(databaseUrl) !== Boolean(authToken)) {
  throw new Error('Set both TURSO_DATABASE_URL and TURSO_AUTH_TOKEN, or leave both unset for local SQLite.');
}
const remote = Boolean(databaseUrl);
const client = remote ? createClient({ url: databaseUrl, authToken }) : null;
let local = null;
if (!remote) {
  const databasePath = process.env.DATABASE_PATH
    ? path.resolve(process.env.DATABASE_PATH)
    : path.join(__dirname, '..', 'data', 'family-sms-bridge.db');
  fs.mkdirSync(path.dirname(databasePath), { recursive: true });
  local = new Database(databasePath);
  local.pragma('journal_mode = WAL');
  local.pragma('foreign_keys = ON');
}
const context = new AsyncLocalStorage();
let queue = Promise.resolve();
function exclusive(task) {
  const result = queue.then(task, task);
  queue = result.catch(() => {});
  return result;
}
function toObject(row, columns) {
  if (!row) return row;
  const value = {};
  for (const column of columns) value[column] = row[column];
  return value;
}
async function execute(sql, args = [], mode = 'run') {
  const state = context.getStore();
  if (remote) {
    const target = state?.tx || client;
    const result = await target.execute({ sql, args });
    if (mode === 'run') return { changes: Number(result.rowsAffected), lastInsertRowid: result.lastInsertRowid == null ? 0 : Number(result.lastInsertRowid) };
    const rows = result.rows.map(row => toObject(row, result.columns));
    return mode === 'get' ? rows[0] : rows;
  }
  const run = () => {
    const statement = local.prepare(sql);
    if (mode === 'run') return statement.run(...args);
    if (mode === 'get') return statement.get(...args);
    return statement.all(...args);
  };
  return state?.localTx ? run() : exclusive(run);
}
const db = {
  prepare(sql) {
    return {
      get: (...args) => execute(sql, args, 'get'),
      all: (...args) => execute(sql, args, 'all'),
      run: (...args) => execute(sql, args, 'run')
    };
  },
  async exec(sql) {
    const statements = String(sql).split(';').map(part => part.trim()).filter(Boolean);
    for (const statement of statements) await execute(statement, [], 'run');
  },
  async transaction(callback) {
    const active = context.getStore();
    if ((remote && active?.tx) || (!remote && active?.localTx)) return callback();
    if (remote) {
      const tx = await client.transaction('write');
      try {
        const result = await context.run({ tx }, callback);
        await tx.commit();
        return result;
      } catch (error) {
        await tx.rollback();
        throw error;
      }
    }
    return exclusive(async () => {
      local.exec('BEGIN IMMEDIATE');
      try {
        const result = await context.run({ localTx: true }, callback);
        local.exec('COMMIT');
        return result;
      } catch (error) {
        local.exec('ROLLBACK');
        throw error;
      }
    });
  }
};
async function initialize() {
(await (db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 full_name TEXT NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'student',
 free_remaining INTEGER NOT NULL DEFAULT 0,
 paid_credits INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 active INTEGER NOT NULL DEFAULT 1,
 email TEXT,
 pending_email TEXT,
 email_verified INTEGER NOT NULL DEFAULT 0,
 email_verified_at TEXT,
 free_period_started_at TEXT,
 school_name TEXT NOT NULL DEFAULT '',
 class_name TEXT NOT NULL DEFAULT '',
 terms_accepted_at TEXT,
 terms_version TEXT,
 plan_id INTEGER,
 subscription_expires_at TEXT,
 paid_credits_expires_at TEXT,
 session_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS contacts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 phone TEXT NOT NULL,
 relationship TEXT NOT NULL DEFAULT '',
 authorization_status TEXT NOT NULL DEFAULT 'terms_accepted',
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(user_id, phone)
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 contact_id INTEGER REFERENCES contacts(id),
 direction TEXT NOT NULL,
 body TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'queued',
 provider_id TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 provider_message_id TEXT UNIQUE,
 idempotency_key TEXT,
 charged_from TEXT,
 attempt_count INTEGER NOT NULL DEFAULT 0,
 retry_at INTEGER,
 last_error TEXT,
 segment_count INTEGER NOT NULL DEFAULT 1,
 encoding TEXT NOT NULL DEFAULT 'GSM-7',
 request_key TEXT,
 credit_lot_id INTEGER,
 refunded_segments INTEGER NOT NULL DEFAULT 0,
 charged_paid_segments INTEGER NOT NULL DEFAULT 0,
 charged_free_segments INTEGER NOT NULL DEFAULT 0,
 refunded_paid_segments INTEGER NOT NULL DEFAULT 0,
 refunded_free_segments INTEGER NOT NULL DEFAULT 0,
 hidden_at TEXT,
 read_at TEXT
);
CREATE TABLE IF NOT EXISTS payment_requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 beneficiary_user_id INTEGER REFERENCES users(id),
 amount_note TEXT NOT NULL,
 credits_requested INTEGER NOT NULL,
 reference TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending',
 admin_note TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 reviewed_at TEXT,
 plan_id INTEGER,
 payment_method TEXT NOT NULL DEFAULT 'manual'
);
CREATE TABLE IF NOT EXISTS credit_log (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 admin_id INTEGER REFERENCES users(id),
 amount INTEGER NOT NULL,
 reason TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS plans (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 code TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL,
 price_rwf INTEGER NOT NULL DEFAULT 0,
 sms_credits INTEGER NOT NULL DEFAULT 0,
 contact_limit INTEGER NOT NULL DEFAULT 3,
 term_days INTEGER NOT NULL DEFAULT 90,
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS subscriptions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 plan_id INTEGER NOT NULL REFERENCES plans(id),
 payment_request_id INTEGER REFERENCES payment_requests(id),
 status TEXT NOT NULL DEFAULT 'active',
 starts_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 expires_at TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS subscriptions_user_idx ON subscriptions(user_id,status,expires_at);
CREATE TABLE IF NOT EXISTS credit_transactions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 admin_id INTEGER REFERENCES users(id),
 amount INTEGER NOT NULL,
 balance_type TEXT NOT NULL CHECK(balance_type IN ('free','paid')),
 reason TEXT NOT NULL,
 message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
 payment_request_id INTEGER REFERENCES payment_requests(id) ON DELETE SET NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS credit_transactions_user_idx ON credit_transactions(user_id,id DESC);
CREATE TABLE IF NOT EXISTS message_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
 status TEXT NOT NULL,
 details TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS message_events_message_idx ON message_events(message_id,id);
CREATE TABLE IF NOT EXISTS audit_log (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 target_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 action TEXT NOT NULL,
 details TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS audit_log_created_idx ON audit_log(created_at DESC);
CREATE TABLE IF NOT EXISTS webhook_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 event_key TEXT UNIQUE NOT NULL,
 event_type TEXT NOT NULL,
 received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
 sid TEXT PRIMARY KEY,
 sess TEXT NOT NULL,
 expired INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expired_idx ON sessions(expired);
CREATE TABLE IF NOT EXISTS email_tokens (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE,
 purpose TEXT NOT NULL CHECK(purpose IN ('verify','reset')),
 email TEXT,
 expires_at INTEGER NOT NULL,
 used_at INTEGER,
 attempt_count INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS email_tokens_user_purpose_idx ON email_tokens(user_id,purpose);
CREATE TABLE IF NOT EXISTS security_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 event_type TEXT NOT NULL,
 risk_level TEXT NOT NULL DEFAULT 'low',
 details TEXT NOT NULL DEFAULT '',
 ip_hash TEXT,
 reviewed INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS security_events_review_idx ON security_events(reviewed,created_at);
CREATE TABLE IF NOT EXISTS inbound_review (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 event_key TEXT UNIQUE,
 sender TEXT NOT NULL,
 body TEXT NOT NULL,
 reason TEXT NOT NULL,
 reviewed INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS gateway_state (
 id INTEGER PRIMARY KEY CHECK(id=1),
 status TEXT NOT NULL DEFAULT 'unknown',
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 last_success_at TEXT,
 last_error TEXT
);
CREATE TABLE IF NOT EXISTS feedback (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 category TEXT NOT NULL CHECK(category IN ('idea','problem','other')),
 message TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','reviewed')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS feedback_status_created_idx ON feedback(status,created_at DESC);
CREATE TABLE IF NOT EXISTS announcements (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 created_by INTEGER NOT NULL REFERENCES users(id),
 title TEXT NOT NULL,
 message TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS announcement_recipients (
 announcement_id INTEGER NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 read_at TEXT,
 PRIMARY KEY(announcement_id,user_id)
);
CREATE INDEX IF NOT EXISTS announcement_recipients_user_idx ON announcement_recipients(user_id,read_at);
`)));
// Safe migrations for databases created by earlier project versions.
const columns = (await (db.prepare('PRAGMA table_info(users)').all())).map(c => c.name);
for (const [name, sql] of [
  ['email', 'ALTER TABLE users ADD COLUMN email TEXT'],
  ['pending_email', 'ALTER TABLE users ADD COLUMN pending_email TEXT'],
  ['email_verified', 'ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0'],
  ['email_verified_at', 'ALTER TABLE users ADD COLUMN email_verified_at TEXT'],
  ['free_period_started_at', 'ALTER TABLE users ADD COLUMN free_period_started_at TEXT'],
  ['school_name', "ALTER TABLE users ADD COLUMN school_name TEXT NOT NULL DEFAULT ''"],
  ['class_name', "ALTER TABLE users ADD COLUMN class_name TEXT NOT NULL DEFAULT ''"],
  ['terms_accepted_at', 'ALTER TABLE users ADD COLUMN terms_accepted_at TEXT'],
  ['terms_version', 'ALTER TABLE users ADD COLUMN terms_version TEXT'],
  ['plan_id', 'ALTER TABLE users ADD COLUMN plan_id INTEGER'],
  ['subscription_expires_at', 'ALTER TABLE users ADD COLUMN subscription_expires_at TEXT'],
  ['paid_credits_expires_at', 'ALTER TABLE users ADD COLUMN paid_credits_expires_at TEXT'],
  ['session_version', 'ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0']
]) if (!columns.includes(name)) (await (db.exec(sql)));
const contactColumns = (await (db.prepare('PRAGMA table_info(contacts)').all())).map(c => c.name);
for (const [name, sql] of [
  ['relationship', "ALTER TABLE contacts ADD COLUMN relationship TEXT NOT NULL DEFAULT ''"],
  ['authorization_status', "ALTER TABLE contacts ADD COLUMN authorization_status TEXT NOT NULL DEFAULT 'terms_accepted'"],
  ['active', 'ALTER TABLE contacts ADD COLUMN active INTEGER NOT NULL DEFAULT 1']
]) if (!contactColumns.includes(name)) (await (db.exec(sql)));
const messageColumns = (await (db.prepare('PRAGMA table_info(messages)').all())).map(c => c.name);
for (const [name, sql] of [
  ['idempotency_key', 'ALTER TABLE messages ADD COLUMN idempotency_key TEXT'],
  ['charged_from', 'ALTER TABLE messages ADD COLUMN charged_from TEXT'],
  ['attempt_count', 'ALTER TABLE messages ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0'],
  ['retry_at', 'ALTER TABLE messages ADD COLUMN retry_at INTEGER'],
  ['last_error', 'ALTER TABLE messages ADD COLUMN last_error TEXT'],
  ['segment_count', 'ALTER TABLE messages ADD COLUMN segment_count INTEGER NOT NULL DEFAULT 1'],
  ['encoding', "ALTER TABLE messages ADD COLUMN encoding TEXT NOT NULL DEFAULT 'GSM-7'"],
  ['request_key', 'ALTER TABLE messages ADD COLUMN request_key TEXT'],
  ['credit_lot_id', 'ALTER TABLE messages ADD COLUMN credit_lot_id INTEGER'],
  ['refunded_segments', 'ALTER TABLE messages ADD COLUMN refunded_segments INTEGER NOT NULL DEFAULT 0'],
  ['charged_paid_segments', 'ALTER TABLE messages ADD COLUMN charged_paid_segments INTEGER NOT NULL DEFAULT 0'],
  ['charged_free_segments', 'ALTER TABLE messages ADD COLUMN charged_free_segments INTEGER NOT NULL DEFAULT 0'],
  ['refunded_paid_segments', 'ALTER TABLE messages ADD COLUMN refunded_paid_segments INTEGER NOT NULL DEFAULT 0'],
  ['refunded_free_segments', 'ALTER TABLE messages ADD COLUMN refunded_free_segments INTEGER NOT NULL DEFAULT 0'],
  ['hidden_at', 'ALTER TABLE messages ADD COLUMN hidden_at TEXT'],
  ['read_at', 'ALTER TABLE messages ADD COLUMN read_at TEXT']
]) if (!messageColumns.includes(name)) (await (db.exec(sql)));
if (!messageColumns.includes('read_at'))
  (await (db.exec("UPDATE messages SET read_at=CURRENT_TIMESTAMP WHERE direction='in'")));
(await (db.exec(`UPDATE messages SET charged_paid_segments=CASE WHEN charged_from='paid' AND charged_paid_segments=0 THEN segment_count ELSE charged_paid_segments END,
  charged_free_segments=CASE WHEN charged_from='free' AND charged_free_segments=0 THEN segment_count ELSE charged_free_segments END
  WHERE direction='out'`)));
const paymentColumns = (await (db.prepare('PRAGMA table_info(payment_requests)').all())).map(c => c.name);
for (const [name, sql] of [
  ['beneficiary_user_id', 'ALTER TABLE payment_requests ADD COLUMN beneficiary_user_id INTEGER REFERENCES users(id)'],
  ['plan_id', 'ALTER TABLE payment_requests ADD COLUMN plan_id INTEGER'],
  ['payment_method', "ALTER TABLE payment_requests ADD COLUMN payment_method TEXT NOT NULL DEFAULT 'manual'"]
]) if (!paymentColumns.includes(name)) (await (db.exec(sql)));
const tokenColumns = (await (db.prepare('PRAGMA table_info(email_tokens)').all())).map(c => c.name);
if (!tokenColumns.includes('email')) (await (db.exec('ALTER TABLE email_tokens ADD COLUMN email TEXT')));
if (!tokenColumns.includes('attempt_count')) (await (db.exec('ALTER TABLE email_tokens ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0')));
const gatewayColumns = (await (db.prepare('PRAGMA table_info(gateway_state)').all())).map(c => c.name);
for (const [name, sql] of [
  ['last_success_at', 'ALTER TABLE gateway_state ADD COLUMN last_success_at TEXT'],
  ['last_error', 'ALTER TABLE gateway_state ADD COLUMN last_error TEXT']
]) if (!gatewayColumns.includes(name)) (await (db.exec(sql)));
(await (db.exec("CREATE INDEX IF NOT EXISTS messages_outbox_idx ON messages(direction,status,retry_at)")));
(await (db.exec("CREATE UNIQUE INDEX IF NOT EXISTS messages_request_key_unique ON messages(request_key) WHERE request_key IS NOT NULL")));
(await (db.exec("CREATE INDEX IF NOT EXISTS messages_provider_id_idx ON messages(provider_id)")));
(await (db.exec("CREATE INDEX IF NOT EXISTS payment_requests_beneficiary_idx ON payment_requests(beneficiary_user_id,id DESC)")));
(await (db.exec("CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique ON users(lower(email)) WHERE email IS NOT NULL AND email <> ''")));
(await (db.prepare("INSERT OR IGNORE INTO gateway_state(id,status) VALUES(1,'unknown')").run()));
(await (db.prepare(`INSERT OR IGNORE INTO plans(code,name,price_rwf,sms_credits,contact_limit,term_days,active)
  VALUES
  ('free','Free',0,10,3,90,1),
  ('pro_starter','Pro Starter',1500,40,5,90,1),
  ('pro_standard','Pro Standard',2500,80,10,90,1),
  ('pro_premium','Pro Premium',3500,120,15,90,1)`).run()));
(await (db.exec("UPDATE users SET plan_id=(SELECT id FROM plans WHERE code='free') WHERE plan_id IS NULL")));
// Existing student accounts move to the new two-message unverified trial.
(await (db.exec("UPDATE users SET free_remaining=2 WHERE role='student' AND email_verified=0 AND free_remaining>2")));
}
const ready = initialize();
module.exports = { db, ready };

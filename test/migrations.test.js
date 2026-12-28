const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const Database = require('better-sqlite3');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

test('legacy SQLite accounts and messages survive the current schema migrations', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'familylink-migration-'));
  const databasePath = path.join(directory, 'legacy.db');
  const legacy = new Database(databasePath);
  legacy.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
      full_name TEXT NOT NULL, password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'student', free_remaining INTEGER NOT NULL DEFAULT 0,
      paid_credits INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      active INTEGER NOT NULL DEFAULT 1, email TEXT, email_verified INTEGER NOT NULL DEFAULT 0,
      email_verified_at TEXT, free_period_started_at TEXT
    );
    CREATE TABLE contacts (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
      name TEXT NOT NULL, phone TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(user_id, phone)
    );
    CREATE TABLE messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
      contact_id INTEGER REFERENCES contacts(id), direction TEXT NOT NULL,
      body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', provider_id TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, provider_message_id TEXT UNIQUE,
      idempotency_key TEXT, charged_from TEXT, attempt_count INTEGER NOT NULL DEFAULT 0,
      retry_at INTEGER, last_error TEXT
    );
    CREATE TABLE payment_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
      amount_note TEXT NOT NULL, credits_requested INTEGER NOT NULL, reference TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending', admin_note TEXT DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT
    );
    CREATE TABLE gateway_state (
      id INTEGER PRIMARY KEY CHECK(id=1), status TEXT NOT NULL DEFAULT 'unknown',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    INSERT INTO users(username,full_name,password_hash,free_remaining)
      VALUES('legacy-student','Legacy Student','existing-hash',5);
    INSERT INTO contacts(user_id,name,phone) VALUES(1,'Parent','+250788100001');
    INSERT INTO messages(user_id,contact_id,direction,body,status,charged_from)
      VALUES(1,1,'out','Existing message','failed','free');
    INSERT INTO gateway_state(id,status) VALUES(1,'offline');
  `);
  legacy.close();

  const migration = spawnSync(process.execPath, ['-e', "require('./src/db').close()"], {
    cwd: path.join(__dirname, '..'),
    encoding: 'utf8',
    env: { ...process.env, DATABASE_PATH: databasePath }
  });
  assert.equal(migration.status, 0, migration.stderr);

  const migrated = new Database(databasePath);
  assert.deepEqual(migrated.prepare('SELECT username,free_remaining,school_name,class_name FROM users WHERE id=1').get(), {
    username:'legacy-student',free_remaining:2,school_name:'',class_name:''
  });
  assert.deepEqual(migrated.prepare('SELECT body,status,segment_count,charged_free_segments FROM messages WHERE id=1').get(), {
    body:'Existing message',status:'failed',segment_count:1,charged_free_segments:1
  });
  assert.ok(migrated.prepare('PRAGMA table_info(payment_requests)').all().some(column=>column.name==='beneficiary_user_id'));
  assert.ok(migrated.prepare('PRAGMA table_info(email_tokens)').all().some(column=>column.name==='attempt_count'));
  assert.equal(migrated.prepare("SELECT code FROM plans WHERE code='free'").get().code, 'free');
  assert.equal(migrated.prepare('SELECT status,last_error FROM gateway_state WHERE id=1').get().status, 'offline');
  migrated.close();

  for (const file of ['legacy.db','legacy.db-shm','legacy.db-wal']) {
    const target = path.join(directory, file);
    if (fs.existsSync(target)) fs.unlinkSync(target);
  }
  fs.rmdirSync(directory);
});

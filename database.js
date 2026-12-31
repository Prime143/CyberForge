/**
 * TOMOS Corporation Governance Engine - Database Subsystem
 *
 * Dual-Mode Hardened SQLite / Turso (libSQL) Architecture:
 * - Uses persistent cloud Turso (libSQL) automatically when TURSO_DATABASE_URL is set
 * - Falls back seamlessly to local hardened SQLite (tomos.db) for offline/local runs
 * - Strictly parameterized queries to eliminate SQL Injection (CWE-89)
 * - Complete audit trail logging with ISO-8601 UTC timestamps and secret redaction
 */

const fs = require('fs');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const { createClient } = require('@libsql/client');
require('dotenv').config();

const TURSO_URL = (process.env.TURSO_DATABASE_URL || '').trim();
const TURSO_TOKEN = (process.env.TURSO_AUTH_TOKEN || '').trim();
const IS_TURSO = Boolean(TURSO_URL);

const rawDbPath = process.env.DATABASE_PATH || 'tomos.db';
const DB_PATH = path.isAbsolute(rawDbPath)
  ? rawDbPath
  : path.resolve(process.cwd(), rawDbPath);

const SCHEMA_TABLES = [
  `CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    role TEXT DEFAULT 'junior',
    access_token TEXT UNIQUE NOT NULL,
    is_online INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    assigned_to INTEGER,
    deadline DATETIME NOT NULL,
    status TEXT CHECK(status IN ('pending', 'in_progress', 'submitted', 'completed', 'overdue')) DEFAULT 'pending',
    submission_url TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (assigned_to) REFERENCES candidates(id) ON DELETE SET NULL
  );`,
  `CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL,
    session_start DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_heartbeat DATETIME DEFAULT CURRENT_TIMESTAMP,
    active_seconds INTEGER DEFAULT 0,
    workstation_seconds INTEGER DEFAULT 0,
    external_work_seconds INTEGER DEFAULT 0,
    idle_seconds INTEGER DEFAULT 0,
    active_task_id INTEGER,
    total_interactions INTEGER DEFAULT 0,
    last_work_log TEXT,
    status TEXT CHECK(status IN ('active', 'idle', 'closed')) DEFAULT 'active',
    FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE,
    FOREIGN KEY (active_task_id) REFERENCES tasks(id) ON DELETE SET NULL
  );`,
  `CREATE TABLE IF NOT EXISTS audit_trail (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER,
    event_type TEXT NOT NULL,
    details TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE SET NULL
  );`,
  `CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL,
    subject TEXT NOT NULL,
    category TEXT CHECK(category IN ('technical', 'task_blocker', 'access_issue', 'extension_request', 'general')) DEFAULT 'technical',
    priority TEXT CHECK(priority IN ('critical', 'high', 'medium', 'low')) DEFAULT 'medium',
    description TEXT NOT NULL,
    status TEXT CHECK(status IN ('open', 'in_progress', 'resolved', 'closed')) DEFAULT 'open',
    admin_notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
  );`,
  `CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    type TEXT CHECK(type IN ('info', 'warning', 'success', 'urgent')) DEFAULT 'info',
    is_read INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
  );`,
  `CREATE TABLE IF NOT EXISTS work_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL,
    task_id INTEGER,
    log_type TEXT CHECK(log_type IN ('progress', 'git_commit', 'blocker', 'checkpoint')) DEFAULT 'progress',
    message TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE,
    FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE SET NULL
  );`,
  `CREATE TABLE IF NOT EXISTS shadow_codebase (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_code TEXT UNIQUE NOT NULL,
    module_name TEXT NOT NULL,
    do326a_track TEXT NOT NULL,
    target_path TEXT NOT NULL,
    readiness_pct INTEGER DEFAULT 100,
    is_deployed INTEGER DEFAULT 0,
    lead_backfilled_at DATETIME,
    notes TEXT,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS pipeline_telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER REFERENCES candidates(id),
    candidate_name TEXT,
    branch TEXT NOT NULL,
    target_path TEXT,
    pr_number INTEGER,
    pr_title TEXT,
    pr_url TEXT,
    commit_sha TEXT,
    path_guard_status TEXT CHECK(path_guard_status IN ('passed', 'failed', 'running', 'pending')) DEFAULT 'pending',
    ci_status TEXT CHECK(ci_status IN ('passed', 'failed', 'running', 'pending')) DEFAULT 'pending',
    ci_run_url TEXT,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS public_documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    category TEXT CHECK(category IN ('architecture', 'research', 'compliance', 'sprint_report', 'release_notes', 'whitepaper', 'general')) DEFAULT 'general',
    summary TEXT NOT NULL,
    version TEXT DEFAULT 'v1.0',
    file_name TEXT NOT NULL,
    stored_filename TEXT UNIQUE NOT NULL,
    file_size INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    redaction_note TEXT DEFAULT 'Sanitized for public release — internal credentials, tokens, and telemetry excluded.',
    is_published INTEGER DEFAULT 1,
    download_count INTEGER DEFAULT 0,
    published_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`
];

const SCHEMA_MIGRATIONS = [
  "ALTER TABLE tasks ADD COLUMN priority TEXT CHECK(priority IN ('critical', 'high', 'medium', 'low')) DEFAULT 'medium'",
  'ALTER TABLE tasks ADD COLUMN score INTEGER',
  'ALTER TABLE tasks ADD COLUMN grade TEXT',
  'ALTER TABLE tasks ADD COLUMN rubric_breakdown TEXT',
  'ALTER TABLE tasks ADD COLUMN review_feedback TEXT',
  'ALTER TABLE tasks ADD COLUMN submission_notes TEXT',
  "ALTER TABLE tasks ADD COLUMN task_category TEXT DEFAULT 'general'",
  'ALTER TABLE tasks ADD COLUMN file_url TEXT',
  'ALTER TABLE tasks ADD COLUMN file_name TEXT',
  'ALTER TABLE tasks ADD COLUMN file_size INTEGER',
  'ALTER TABLE tasks ADD COLUMN submission_file_url TEXT',
  'ALTER TABLE tasks ADD COLUMN submission_file_name TEXT',
  'ALTER TABLE tasks ADD COLUMN is_archived INTEGER DEFAULT 0',
  'ALTER TABLE tasks ADD COLUMN handover_from TEXT',
  "ALTER TABLE tasks ADD COLUMN handover_status TEXT DEFAULT 'assigned'",
  'ALTER TABLE tickets ADD COLUMN is_archived INTEGER DEFAULT 0',
  'ALTER TABLE candidates ADD COLUMN default_token TEXT',
  'ALTER TABLE candidates ADD COLUMN custom_token_set INTEGER DEFAULT 0',
  'ALTER TABLE candidates ADD COLUMN custom_token_created_at DATETIME',
  'ALTER TABLE candidates ADD COLUMN token_reset_requested INTEGER DEFAULT 0',
  'ALTER TABLE candidates ADD COLUMN token_reset_reason TEXT',
  'ALTER TABLE candidates ADD COLUMN token_entropy_score TEXT',
  "ALTER TABLE candidates ADD COLUMN governance_status TEXT DEFAULT 'active'",
  'ALTER TABLE candidates ADD COLUMN exit_reason TEXT',
  'ALTER TABLE candidates ADD COLUMN exit_timestamp DATETIME',
  'ALTER TABLE candidates ADD COLUMN do326a_track TEXT',
  'ALTER TABLE candidates ADD COLUMN target_repo_path TEXT',
  'ALTER TABLE candidates ADD COLUMN github_username TEXT',
  'ALTER TABLE candidates ADD COLUMN failsafe_active INTEGER DEFAULT 0',
  'ALTER TABLE candidates ADD COLUMN failed_attempts INTEGER DEFAULT 0',
  'ALTER TABLE candidates ADD COLUMN locked_until DATETIME',
  'ALTER TABLE candidates ADD COLUMN must_change_token INTEGER DEFAULT 0',
  'ALTER TABLE candidates ADD COLUMN last_login_at DATETIME',
  'ALTER TABLE candidates ADD COLUMN last_login_ip TEXT',
  'ALTER TABLE activity_logs ADD COLUMN workstation_seconds INTEGER DEFAULT 0',
  'ALTER TABLE activity_logs ADD COLUMN external_work_seconds INTEGER DEFAULT 0',
  'ALTER TABLE activity_logs ADD COLUMN idle_seconds INTEGER DEFAULT 0',
  'ALTER TABLE activity_logs ADD COLUMN active_task_id INTEGER REFERENCES tasks(id)',
  'ALTER TABLE activity_logs ADD COLUMN total_interactions INTEGER DEFAULT 0',
  'ALTER TABLE activity_logs ADD COLUMN last_work_log TEXT'
];

const SCHEMA_DATA_FIXUPS = [
  'UPDATE candidates SET default_token = access_token WHERE default_token IS NULL;',
  "UPDATE candidates SET governance_status = 'active' WHERE governance_status IS NULL;",
  "UPDATE candidates SET role = 'junior' WHERE role IS NULL;"
];

const SCHEMA_INDEXES = [
  'CREATE INDEX IF NOT EXISTS idx_public_docs_published ON public_documents(is_published, id DESC);',
  'CREATE INDEX IF NOT EXISTS idx_candidates_access_token ON candidates(access_token);',
  'CREATE INDEX IF NOT EXISTS idx_candidates_default_token ON candidates(default_token);',
  'CREATE INDEX IF NOT EXISTS idx_candidates_locked_until ON candidates(locked_until);',
  'CREATE INDEX IF NOT EXISTS idx_candidates_github_username ON candidates(github_username);',
  'CREATE INDEX IF NOT EXISTS idx_activity_logs_candidate_id ON activity_logs(candidate_id);',
  'CREATE INDEX IF NOT EXISTS idx_activity_logs_status ON activity_logs(status);',
  'CREATE INDEX IF NOT EXISTS idx_activity_logs_active_task ON activity_logs(active_task_id);',
  'CREATE INDEX IF NOT EXISTS idx_tasks_assigned_to ON tasks(assigned_to);',
  'CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);',
  'CREATE INDEX IF NOT EXISTS idx_audit_trail_candidate_id ON audit_trail(candidate_id);',
  'CREATE INDEX IF NOT EXISTS idx_audit_trail_event_type ON audit_trail(event_type);',
  'CREATE INDEX IF NOT EXISTS idx_tickets_candidate_id ON tickets(candidate_id);',
  'CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status);',
  'CREATE INDEX IF NOT EXISTS idx_notifications_candidate_id ON notifications(candidate_id);',
  'CREATE INDEX IF NOT EXISTS idx_notifications_is_read ON notifications(is_read);',
  'CREATE INDEX IF NOT EXISTS idx_work_logs_candidate_id ON work_logs(candidate_id);',
  'CREATE INDEX IF NOT EXISTS idx_work_logs_task_id ON work_logs(task_id);'
];

function sanitizeParams(params) {
  if (!Array.isArray(params)) return params || [];
  return params.map((v) => (v === undefined ? null : v));
}

function normalizeLibsqlRow(row, columns) {
  if (!row) return undefined;
  const out = {};
  for (const col of columns) {
    const val = row[col];
    out[col] = typeof val === 'bigint' ? Number(val) : val;
  }
  return out;
}

let db = null;
let libsqlClient = null;
let readyPromise;

if (IS_TURSO) {
  libsqlClient = createClient({
    url: TURSO_URL,
    authToken: TURSO_TOKEN || undefined
  });
  console.log(`[INFO] [DevSecOps] Connecting to persistent Turso cloud database (${TURSO_URL.split('@').pop()})...`);

  readyPromise = (async () => {
    await libsqlClient.execute('PRAGMA foreign_keys = ON;');
    for (const stmt of SCHEMA_TABLES) {
      await libsqlClient.execute(stmt);
    }
    for (const alterSql of SCHEMA_MIGRATIONS) {
      try {
        await libsqlClient.execute(alterSql);
      } catch (_) {
        // Column already exists
      }
    }
    for (const fixSql of SCHEMA_DATA_FIXUPS) {
      await libsqlClient.execute(fixSql);
    }
    for (const idxSql of SCHEMA_INDEXES) {
      await libsqlClient.execute(idxSql);
    }
    console.log('[INFO] [DevSecOps] Turso schema and indexes verified successfully.');
  })().catch((err) => {
    console.error('[CRITICAL] [DevSecOps] Failed initializing Turso database:', err.message);
    process.exit(1);
  });
} else {
  const dbDir = path.dirname(DB_PATH);
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }

  // Seamless one-time migration from legacy cyberforge.db -> tomos.db when using default path
  if (!process.env.DATABASE_PATH && !fs.existsSync(DB_PATH)) {
    const legacyDbPath = path.resolve(process.cwd(), 'cyberforge.db');
    if (fs.existsSync(legacyDbPath)) {
      try {
        for (const suffix of ['', '-wal', '-shm']) {
          if (fs.existsSync(`${legacyDbPath}${suffix}`)) {
            fs.renameSync(`${legacyDbPath}${suffix}`, `${DB_PATH}${suffix}`);
          }
        }
        console.log(`[INFO] [DevSecOps] Migrated legacy database to: ${DB_PATH}`);
      } catch (migErr) {
        console.warn('[WARN] [DevSecOps] Could not rename legacy database automatically:', migErr.message);
      }
    }
  }

  db = new sqlite3.Database(DB_PATH, (err) => {
    if (err) {
      console.error(`[CRITICAL] [DevSecOps] Failed to connect to SQLite database at ${DB_PATH}:`, err.message);
      process.exit(1);
    }
    console.log(`[INFO] [DevSecOps] Connected to local SQLite database: ${DB_PATH}`);
  });

  readyPromise = new Promise((resolve) => {
    db.serialize(() => {
      db.run('PRAGMA foreign_keys = ON;');
      db.run('PRAGMA journal_mode = WAL;');
      db.run('PRAGMA synchronous = NORMAL;');
      db.run('PRAGMA busy_timeout = 5000;');

      for (const stmt of SCHEMA_TABLES) {
        db.run(stmt);
      }
      for (const alterSql of SCHEMA_MIGRATIONS) {
        db.run(alterSql, () => {});
      }
      for (const fixSql of SCHEMA_DATA_FIXUPS) {
        db.run(fixSql, () => {});
      }
      for (const idxSql of SCHEMA_INDEXES) {
        db.run(idxSql);
      }

      db.get("SELECT sql FROM sqlite_master WHERE type='table' AND name='candidates'", (err, row) => {
        if (row && row.sql && row.sql.includes('CHECK(role IN')) {
          db.serialize(() => {
            db.run('PRAGMA foreign_keys = OFF;');
            db.run(`
              CREATE TABLE IF NOT EXISTS candidates_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                role TEXT DEFAULT 'junior',
                access_token TEXT UNIQUE NOT NULL,
                is_online INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
              );
            `);
            db.run('INSERT OR IGNORE INTO candidates_new SELECT id, name, role, access_token, is_online, created_at FROM candidates;');
            db.run('DROP TABLE candidates;');
            db.run('ALTER TABLE candidates_new RENAME TO candidates;');
            db.run('CREATE INDEX IF NOT EXISTS idx_candidates_access_token ON candidates(access_token);');
            db.run('PRAGMA foreign_keys = ON;', () => {
              console.log('[INFO] [DevSecOps] Database schema and indexes verified successfully.');
              resolve();
            });
          });
        } else {
          db.run('SELECT 1', () => {
            console.log('[INFO] [DevSecOps] Database schema and indexes verified successfully.');
            resolve();
          });
        }
      });
    });
  });
}

async function run(sql, params = []) {
  await readyPromise;
  const cleanArgs = sanitizeParams(params);
  if (IS_TURSO) {
    try {
      const res = await libsqlClient.execute({ sql, args: cleanArgs });
      return {
        lastID: res.lastInsertRowid !== undefined && res.lastInsertRowid !== null ? Number(res.lastInsertRowid) : 0,
        changes: Number(res.rowsAffected || 0)
      };
    } catch (err) {
      console.error('[ERROR] [Database::run] Turso query execution failed:', { query: sql, error: err.message });
      throw err;
    }
  }

  return new Promise((resolve, reject) => {
    db.run(sql, cleanArgs, function (err) {
      if (err) {
        console.error('[ERROR] [Database::run] Query execution failed:', { query: sql, error: err.message });
        return reject(err);
      }
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

async function get(sql, params = []) {
  await readyPromise;
  const cleanArgs = sanitizeParams(params);
  if (IS_TURSO) {
    try {
      const res = await libsqlClient.execute({ sql, args: cleanArgs });
      if (!res.rows || res.rows.length === 0) return undefined;
      return normalizeLibsqlRow(res.rows[0], res.columns || []);
    } catch (err) {
      console.error('[ERROR] [Database::get] Turso query execution failed:', { query: sql, error: err.message });
      throw err;
    }
  }

  return new Promise((resolve, reject) => {
    db.get(sql, cleanArgs, (err, row) => {
      if (err) {
        console.error('[ERROR] [Database::get] Query execution failed:', { query: sql, error: err.message });
        return reject(err);
      }
      resolve(row);
    });
  });
}

async function all(sql, params = []) {
  await readyPromise;
  const cleanArgs = sanitizeParams(params);
  if (IS_TURSO) {
    try {
      const res = await libsqlClient.execute({ sql, args: cleanArgs });
      const cols = res.columns || [];
      return (res.rows || []).map((r) => normalizeLibsqlRow(r, cols));
    } catch (err) {
      console.error('[ERROR] [Database::all] Turso query execution failed:', { query: sql, error: err.message });
      throw err;
    }
  }

  return new Promise((resolve, reject) => {
    db.all(sql, cleanArgs, (err, rows) => {
      if (err) {
        console.error('[ERROR] [Database::all] Query execution failed:', { query: sql, error: err.message });
        return reject(err);
      }
      resolve(rows);
    });
  });
}

async function exec(sql) {
  await readyPromise;
  if (IS_TURSO) {
    try {
      await libsqlClient.executeMultiple(sql);
    } catch (err) {
      console.error('[ERROR] [Database::exec] Turso exec failed:', err.message);
      throw err;
    }
    return;
  }

  return new Promise((resolve, reject) => {
    db.exec(sql, (err) => {
      if (err) {
        console.error('[ERROR] [Database::exec] Exec failed:', err.message);
        return reject(err);
      }
      resolve();
    });
  });
}

const SENSITIVE_AUDIT_KEYS = /^(access_?token|default_?token|password|passphrase|secret|api_?key|admin_?key|private_?key|auth_?header|authorization|ntfy_?topic)$/i;

function sanitizeAuditValue(value, depth = 0) {
  if (depth > 4 || value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeAuditValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_AUDIT_KEYS.test(k) && v) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeAuditValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

async function logAudit(candidateId, eventType, details = null) {
  const utcTimestamp = new Date().toISOString();
  let serializedDetails;

  if (typeof details === 'object' && details !== null) {
    const sanitized = sanitizeAuditValue(details);
    serializedDetails = JSON.stringify({ utcTimestamp, ...sanitized });
  } else if (details) {
    serializedDetails = JSON.stringify({ utcTimestamp, message: String(details) });
  } else {
    serializedDetails = JSON.stringify({ utcTimestamp });
  }

  const sql = `
    INSERT INTO audit_trail (candidate_id, event_type, details)
    VALUES (?, ?, ?)
  `;
  return run(sql, [candidateId, eventType, serializedDetails]);
}

async function createNotification(candidateId, title, message, type = 'info') {
  const sql = `
    INSERT INTO notifications (candidate_id, title, message, type)
    VALUES (?, ?, ?, ?)
  `;
  return run(sql, [candidateId || null, title, message, type]);
}

function close() {
  if (IS_TURSO) {
    try {
      if (libsqlClient && typeof libsqlClient.close === 'function') {
        libsqlClient.close();
      }
    } catch (_) {}
    console.log('[INFO] [DevSecOps] Turso database client closed cleanly.');
    return Promise.resolve();
  }

  return new Promise((resolve, reject) => {
    db.close((err) => {
      if (err) {
        console.error('[ERROR] [Database::close] Error closing database connection:', err.message);
        return reject(err);
      }
      console.log('[INFO] [DevSecOps] Database connection closed cleanly.');
      resolve();
    });
  });
}

const shutdownHandler = async () => {
  try {
    await close();
  } catch (_) {
  } finally {
    process.exit(0);
  }
};

process.on('SIGINT', shutdownHandler);
process.on('SIGTERM', shutdownHandler);

module.exports = {
  db,
  DB_PATH,
  IS_TURSO,
  ready: () => readyPromise,
  run,
  get,
  all,
  exec,
  logAudit,
  createNotification,
  close
};

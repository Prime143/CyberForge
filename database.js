/**
 * TOMOS Corporation Governance Engine - Database Subsystem
 *
 * DevSecOps Hardened SQLite Configuration:
 * - WAL (Write-Ahead Logging) for high-concurrency read/write throughput
 * - Strict Foreign Key validation enabled via PRAGMA
 * - Parameterized query abstraction to eliminate SQL Injection (CWE-89)
 * - Complete audit trail logging and schema index optimization
 */

const fs = require('fs');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
require('dotenv').config();

const rawDbPath = process.env.DATABASE_PATH || 'cyberforge.db';
const DB_PATH = path.isAbsolute(rawDbPath)
  ? rawDbPath
  : path.resolve(process.cwd(), rawDbPath);

// Ensure parent storage directory exists (e.g. for /data/cyberforge.db in Docker volumes)
const dbDir = path.dirname(DB_PATH);
if (!fs.existsSync(dbDir)) {
  fs.mkdirSync(dbDir, { recursive: true });
}

// Initialize SQLite connection with serialized execution mode
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) {
    console.error(`[CRITICAL] [DevSecOps] Failed to connect to SQLite database at ${DB_PATH}:`, err.message);
    process.exit(1);
  }
  console.log(`[INFO] [DevSecOps] Connected to SQLite database: ${DB_PATH}`);
});

/**
 * Configure database pragmas and execute initial schema creation.
 */
db.serialize(() => {
  // Enforce referential integrity & enterprise concurrency settings
  db.run('PRAGMA foreign_keys = ON;');
  db.run('PRAGMA journal_mode = WAL;');
  db.run('PRAGMA synchronous = NORMAL;');
  db.run('PRAGMA busy_timeout = 5000;');

  // Table 1: candidates (Positions & Roles Support)
  db.run(`
    CREATE TABLE IF NOT EXISTS candidates (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      role TEXT DEFAULT 'junior',
      access_token TEXT UNIQUE NOT NULL,
      is_online INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Table 2: activity_logs (Telemetry Engine: Workstation Focus vs External Task Work)
  db.run(`
    CREATE TABLE IF NOT EXISTS activity_logs (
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
    );
  `);

  // Table 3: tasks
  db.run(`
    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      description TEXT,
      assigned_to INTEGER,
      deadline DATETIME NOT NULL,
      status TEXT CHECK(status IN ('pending', 'in_progress', 'submitted', 'completed', 'overdue')) DEFAULT 'pending',
      submission_url TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (assigned_to) REFERENCES candidates(id) ON DELETE SET NULL
    );
  `);

  // Table 4: audit_trail
  db.run(`
    CREATE TABLE IF NOT EXISTS audit_trail (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      candidate_id INTEGER,
      event_type TEXT NOT NULL,
      details TEXT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE SET NULL
    );
  `);

  // Table 5: tickets (Support & Incident Ticketing)
  db.run(`
    CREATE TABLE IF NOT EXISTS tickets (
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
    );
  `);

  // Table 6: notifications (In-app Notification Center)
  db.run(`
    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      candidate_id INTEGER,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      type TEXT CHECK(type IN ('info', 'warning', 'success', 'urgent')) DEFAULT 'info',
      is_read INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
    );
  `);

  // Table 7: work_logs (Proof-of-Work Check-Ins & Real-Time Activity Stream)
  db.run(`
    CREATE TABLE IF NOT EXISTS work_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      candidate_id INTEGER NOT NULL,
      task_id INTEGER,
      log_type TEXT CHECK(log_type IN ('progress', 'git_commit', 'blocker', 'checkpoint')) DEFAULT 'progress',
      message TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE,
      FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE SET NULL
    );
  `);

  // Safe schema migrations for existing database columns
  db.run(`ALTER TABLE tasks ADD COLUMN priority TEXT CHECK(priority IN ('critical', 'high', 'medium', 'low')) DEFAULT 'medium'`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN score INTEGER`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN grade TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN rubric_breakdown TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN review_feedback TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN submission_notes TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN task_category TEXT DEFAULT 'general'`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN file_url TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN file_name TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN file_size INTEGER`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN submission_file_url TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN submission_file_name TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN is_archived INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN handover_from TEXT`, () => {});
  db.run(`ALTER TABLE tasks ADD COLUMN handover_status TEXT DEFAULT 'assigned'`, () => {});

  db.run(`ALTER TABLE tickets ADD COLUMN is_archived INTEGER DEFAULT 0`, () => {});

  db.run(`ALTER TABLE candidates ADD COLUMN default_token TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN custom_token_set INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN custom_token_created_at DATETIME`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN token_reset_requested INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN token_reset_reason TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN token_entropy_score TEXT`, () => {});

  // Aerospace DO-326A Governance & Telemetry Schema Migrations
  db.run(`ALTER TABLE candidates ADD COLUMN governance_status TEXT DEFAULT 'active'`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN exit_reason TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN exit_timestamp DATETIME`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN do326a_track TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN target_repo_path TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN github_username TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN failsafe_active INTEGER DEFAULT 0`, () => {});

  // Security Hardening & Compliance Migrations (CIS / OWASP / NIST SP 800-63B)
  db.run(`ALTER TABLE candidates ADD COLUMN failed_attempts INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN locked_until DATETIME`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN must_change_token INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN last_login_at DATETIME`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN last_login_ip TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN ntfy_topic TEXT`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN phone_push_enabled INTEGER DEFAULT 1`, () => {});
  db.run(`ALTER TABLE candidates ADD COLUMN telegram_chat_id TEXT`, () => {});

  // Table 9: push_subscriptions (Browser Web Push VAPID Endpoints per Candidate)
  db.run(`
    CREATE TABLE IF NOT EXISTS push_subscriptions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      candidate_id INTEGER NOT NULL,
      endpoint TEXT UNIQUE NOT NULL,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      user_agent TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
    );
  `);
  db.run(`CREATE INDEX IF NOT EXISTS idx_push_subs_candidate_id ON push_subscriptions(candidate_id);`);

  // Table 10: app_settings (Persistent system config such as VAPID keypair alongside DB)
  db.run(`
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Table 7: shadow_codebase (Lead Architect Failsafe Protocol)
  db.run(`
    CREATE TABLE IF NOT EXISTS shadow_codebase (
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
    );
  `);

  // Table 8: pipeline_telemetry (GitHub Actions CI & Path-Guards)
  db.run(`
    CREATE TABLE IF NOT EXISTS pipeline_telemetry (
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
    );
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS public_documents (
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
    );
  `);
  db.run(`CREATE INDEX IF NOT EXISTS idx_public_docs_published ON public_documents(is_published, id DESC);`);

  db.run(`UPDATE candidates SET default_token = access_token WHERE default_token IS NULL;`, () => {});
  db.run(`UPDATE candidates SET governance_status = 'active' WHERE governance_status IS NULL;`, () => {});
  db.run(`UPDATE candidates SET must_change_token = CASE WHEN custom_token_set = 0 THEN 1 ELSE 0 END WHERE must_change_token IS NULL OR must_change_token = 0 AND custom_token_set = 0;`, () => {});
  db.run(`UPDATE candidates SET role = 'junior';`, () => {});

  db.run(`ALTER TABLE activity_logs ADD COLUMN workstation_seconds INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE activity_logs ADD COLUMN external_work_seconds INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE activity_logs ADD COLUMN idle_seconds INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE activity_logs ADD COLUMN active_task_id INTEGER REFERENCES tasks(id)`, () => {});
  db.run(`ALTER TABLE activity_logs ADD COLUMN total_interactions INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE activity_logs ADD COLUMN last_work_log TEXT`, () => {});

  // Performance & Security Indexes
  db.run(`CREATE INDEX IF NOT EXISTS idx_candidates_access_token ON candidates(access_token);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_candidates_default_token ON candidates(default_token);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_candidates_locked_until ON candidates(locked_until);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_candidates_github_username ON candidates(github_username);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_activity_logs_candidate_id ON activity_logs(candidate_id);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_activity_logs_status ON activity_logs(status);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_activity_logs_active_task ON activity_logs(active_task_id);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_tasks_assigned_to ON tasks(assigned_to);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_audit_trail_candidate_id ON audit_trail(candidate_id);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_audit_trail_event_type ON audit_trail(event_type);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_tickets_candidate_id ON tickets(candidate_id);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_notifications_candidate_id ON notifications(candidate_id);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_notifications_is_read ON notifications(is_read);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_work_logs_candidate_id ON work_logs(candidate_id);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_work_logs_task_id ON work_logs(task_id);`);

  // Safe migration: Expand role/position constraint to allow full company hierarchy
  db.get("SELECT sql FROM sqlite_master WHERE type='table' AND name='candidates'", (err, row) => {
    if (row && row.sql && row.sql.includes("CHECK(role IN")) {
      db.serialize(() => {
        db.run("PRAGMA foreign_keys = OFF;");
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
        db.run("INSERT OR IGNORE INTO candidates_new SELECT id, name, role, access_token, is_online, created_at FROM candidates;");
        db.run("DROP TABLE candidates;");
        db.run("ALTER TABLE candidates_new RENAME TO candidates;");
        db.run("CREATE INDEX IF NOT EXISTS idx_candidates_access_token ON candidates(access_token);");
        db.run("PRAGMA foreign_keys = ON;");
        console.log('[INFO] [DevSecOps] Migrated candidates table to support enterprise company positions.');
      });
    }
  });

  console.log('[INFO] [DevSecOps] Database schema and indexes verified successfully.');
});

/**
 * Promise-based parameterized RUN wrapper (INSERT, UPDATE, DELETE)
 * Guarantees parameterized input handling to eliminate SQL injection vulnerabilities.
 *
 * @param {string} sql - Parameterized SQL query
 * @param {Array|Object} params - Query parameters
 * @returns {Promise<{lastID: number, changes: number}>}
 */
function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) {
        console.error('[ERROR] [Database::run] Query execution failed:', {
          query: sql,
          error: err.message
        });
        return reject(err);
      }
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

/**
 * Promise-based parameterized GET wrapper (SELECT single row)
 *
 * @param {string} sql - Parameterized SQL query
 * @param {Array|Object} params - Query parameters
 * @returns {Promise<Object|undefined>}
 */
function get(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) {
        console.error('[ERROR] [Database::get] Query execution failed:', {
          query: sql,
          error: err.message
        });
        return reject(err);
      }
      resolve(row);
    });
  });
}

/**
 * Promise-based parameterized ALL wrapper (SELECT multiple rows)
 *
 * @param {string} sql - Parameterized SQL query
 * @param {Array|Object} params - Query parameters
 * @returns {Promise<Array<Object>>}
 */
function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) {
        console.error('[ERROR] [Database::all] Query execution failed:', {
          query: sql,
          error: err.message
        });
        return reject(err);
      }
      resolve(rows);
    });
  });
}

/**
 * Promise-based EXEC wrapper for multi-statement DDL/maintenance scripts
 *
 * @param {string} sql - SQL batch commands
 * @returns {Promise<void>}
 */
function exec(sql) {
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

/**
 * Dedicated DevSecOps Audit Trail Recorder
 * Automatically persists governance events with ISO-8601 UTC timestamps and redacted secrets.
 *
 * @param {number|null} candidateId - Associated candidate ID
 * @param {string} eventType - Event category (e.g., 'AUTH_LOGIN', 'TASK_SUBMISSION')
 * @param {string|object} details - Additional metadata or context
 * @returns {Promise<{lastID: number, changes: number}>}
 */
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

let _onNotificationCreated = null;

/**
 * Registers an optional async post-insert hook (used for mobile Web Push & ntfy dispatch).
 */
function registerNotificationHook(fn) {
  _onNotificationCreated = typeof fn === 'function' ? fn : null;
}

/**
 * In-App Notification Recorder
 */
async function createNotification(candidateId, title, message, type = 'info', options = {}) {
  const sql = `
    INSERT INTO notifications (candidate_id, title, message, type)
    VALUES (?, ?, ?, ?)
  `;
  const result = await run(sql, [candidateId || null, title, message, type]);
  if (_onNotificationCreated && !(options && options.skipHook)) {
    Promise.resolve(_onNotificationCreated(candidateId || null, title, message, type)).catch((err) => {
      console.warn('[WARN] [Notifications] Post-insert mobile push hook failed:', err.message);
    });
  }
  return result;
}

/**
 * Graceful connection termination
 * @returns {Promise<void>}
 */
function close() {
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

// Graceful signal handlers for server shutdown
const shutdownHandler = async () => {
  try {
    await close();
  } catch (_) {
    // Already logged in close()
  } finally {
    process.exit(0);
  }
};

process.on('SIGINT', shutdownHandler);
process.on('SIGTERM', shutdownHandler);

module.exports = {
  db,
  DB_PATH,
  run,
  get,
  all,
  exec,
  logAudit,
  createNotification,
  registerNotificationHook,
  close
};


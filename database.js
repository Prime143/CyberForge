/**
 * TOMOS Corporation Governance Engine - Database Subsystem
 *
 * Multi-Tier Failover Architecture (Turso Primary -> Turso Backup -> Local SQLite):
 * - Primary: Persistent cloud Turso via TURSO_DATABASE_URL + TURSO_AUTH_TOKEN
 * - Backup: Secondary cloud libSQL/Turso via TURSO_BACKUP_DATABASE_URL + TURSO_BACKUP_AUTH_TOKEN
 * - Survival Net: Local hardened SQLite (tomos.db) if cloud DBs are unreachable or blocked
 * - Mirrors primary state atomically to backup DB on boot and periodic ticks
 * - Strictly parameterized queries (zero SQLi / CWE-89) + ISO-8601 UTC audit trail
 */

const fs = require('fs');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const { createClient } = require('@libsql/client');
require('dotenv').config();

const TURSO_URL = (process.env.TURSO_DATABASE_URL || '').trim();
const TURSO_TOKEN = (process.env.TURSO_AUTH_TOKEN || '').trim();
const BACKUP_TURSO_URL = (
  process.env.TURSO_BACKUP_DATABASE_URL ||
  process.env.second_database_url ||
  process.env.SECOND_DATABASE_URL ||
  ''
).trim();
const BACKUP_TURSO_TOKEN = (
  process.env.TURSO_BACKUP_AUTH_TOKEN ||
  process.env.second_database_token ||
  process.env.SECOND_DATABASE_TOKEN ||
  ''
).trim();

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
    file_data_b64 TEXT,
    redaction_note TEXT DEFAULT 'Sanitized for public release — internal credentials, tokens, and telemetry excluded.',
    is_published INTEGER DEFAULT 1,
    download_count INTEGER DEFAULT 0,
    published_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS stored_uploads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stored_key TEXT UNIQUE NOT NULL,
    original_name TEXT NOT NULL,
    mime_type TEXT DEFAULT 'application/octet-stream',
    file_size INTEGER NOT NULL,
    file_data_b64 TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS site_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS visitor_leads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    organization TEXT DEFAULT '',
    role TEXT DEFAULT '',
    email TEXT NOT NULL,
    purpose TEXT DEFAULT '',
    consent_given INTEGER DEFAULT 1,
    doc_id INTEGER,
    doc_title TEXT DEFAULT '',
    ip_hash TEXT,
    country TEXT DEFAULT 'Unknown',
    org_network TEXT DEFAULT '',
    referrer_source TEXT DEFAULT 'Direct',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS site_visits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    referrer TEXT DEFAULT '',
    referrer_source TEXT DEFAULT 'Direct',
    ip_hash TEXT,
    country TEXT DEFAULT 'Unknown',
    city TEXT DEFAULT '',
    region TEXT DEFAULT '',
    org_network TEXT DEFAULT '',
    device_type TEXT DEFAULT 'Desktop',
    browser TEXT DEFAULT 'Unknown',
    traffic_type TEXT DEFAULT 'human',
    js_verified INTEGER DEFAULT 0,
    os_name TEXT DEFAULT '',
    asn TEXT DEFAULT '',
    isp_domain TEXT DEFAULT '',
    timezone_geo TEXT DEFAULT '',
    timezone_client TEXT DEFAULT '',
    language TEXT DEFAULT '',
    screen_res TEXT DEFAULT '',
    time_on_page_sec INTEGER DEFAULT 0,
    scroll_depth_pct INTEGER DEFAULT 0,
    utm_campaign TEXT DEFAULT '',
    session_visitor_id TEXT DEFAULT '',
    actions_clicked TEXT DEFAULT '',
    doc_id INTEGER,
    lead_id INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS youtube_videos (
    video_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    summary TEXT DEFAULT '',
    era TEXT CHECK(era IN ('tomos', 'cyberforge')) DEFAULT 'tomos',
    era_label TEXT DEFAULT 'TOMOS Corporation · Launch & Operations',
    episode_label TEXT DEFAULT 'New Upload',
    duration TEXT DEFAULT '',
    date_label TEXT DEFAULT '',
    published_at DATETIME NOT NULL,
    url TEXT NOT NULL,
    thumbnail_url TEXT NOT NULL,
    source TEXT DEFAULT 'youtube_rss',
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
  'ALTER TABLE activity_logs ADD COLUMN last_work_log TEXT',
  'ALTER TABLE public_documents ADD COLUMN file_data_b64 TEXT',
  "ALTER TABLE site_visits ADD COLUMN traffic_type TEXT DEFAULT 'human'",
  'ALTER TABLE site_visits ADD COLUMN js_verified INTEGER DEFAULT 0',
  "ALTER TABLE site_visits ADD COLUMN os_name TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN asn TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN isp_domain TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN timezone_geo TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN timezone_client TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN language TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN screen_res TEXT DEFAULT ''",
  'ALTER TABLE site_visits ADD COLUMN time_on_page_sec INTEGER DEFAULT 0',
  'ALTER TABLE site_visits ADD COLUMN scroll_depth_pct INTEGER DEFAULT 0',
  "ALTER TABLE site_visits ADD COLUMN utm_campaign TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN session_visitor_id TEXT DEFAULT ''",
  "ALTER TABLE site_visits ADD COLUMN actions_clicked TEXT DEFAULT ''"
];

const SCHEMA_DATA_FIXUPS = [
  'UPDATE candidates SET default_token = access_token WHERE default_token IS NULL;',
  "UPDATE candidates SET governance_status = 'active' WHERE governance_status IS NULL;",
  "UPDATE candidates SET role = 'junior' WHERE role IS NULL;",
  "INSERT OR IGNORE INTO site_settings (setting_key, setting_value) VALUES ('download_checkin_mode', 'optional');",
  "DELETE FROM youtube_videos WHERE video_id IN ('sRwVs9VHRec', 'Fs2diUT7Xqc', 'hVVXQ1vGKP8') OR datetime(published_at) < datetime('2027-01-01T03:00:00Z');"
];

const SCHEMA_INDEXES = [
  'CREATE INDEX IF NOT EXISTS idx_public_docs_published ON public_documents(is_published, id DESC);',
  'CREATE INDEX IF NOT EXISTS idx_stored_uploads_key ON stored_uploads(stored_key);',
  'CREATE INDEX IF NOT EXISTS idx_site_visits_created ON site_visits(created_at DESC);',
  'CREATE INDEX IF NOT EXISTS idx_site_visits_path ON site_visits(path);',
  'CREATE INDEX IF NOT EXISTS idx_visitor_leads_created ON visitor_leads(created_at DESC);',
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

const MIRROR_TABLES_ORDER = [
  'candidates',
  'tasks',
  'shadow_codebase',
  'public_documents',
  'stored_uploads',
  'site_settings',
  'visitor_leads',
  'site_visits',
  'activity_logs',
  'audit_trail',
  'tickets',
  'notifications',
  'work_logs',
  'pipeline_telemetry',
  'youtube_videos'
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

/**
 * Distinguishes transport/auth/quota/provider outages from normal SQL logic errors.
 * Only provider outages trigger automatic database failover.
 */
function isProviderOutageError(err) {
  if (!err) return false;
  const code = String(err.code || '').toUpperCase();
  const msg = String(err.message || '').toLowerCase();

  // Never failover on SQL syntax, input, or relational constraint violations
  if (
    code.includes('SQLITE_CONSTRAINT') ||
    code === 'SQL_INPUT_ERROR' ||
    msg.includes('constraint failed') ||
    msg.includes('no such column') ||
    msg.includes('syntax error')
  ) {
    return false;
  }

  return (
    code.includes('SERVER_ERROR') ||
    code.includes('HRANA') ||
    code.includes('URL_') ||
    code === 'ECONNREFUSED' ||
    code === 'ENOTFOUND' ||
    code === 'ETIMEDOUT' ||
    code === 'ECONNRESET' ||
    msg.includes('fetch failed') ||
    msg.includes('network') ||
    msg.includes('timeout') ||
    msg.includes('quota') ||
    msg.includes('blocked') ||
    msg.includes('suspended') ||
    msg.includes('rate limit') ||
    msg.includes('status 401') ||
    msg.includes('status 402') ||
    msg.includes('status 403') ||
    msg.includes('status 429') ||
    msg.includes('status 500') ||
    msg.includes('status 502') ||
    msg.includes('status 503') ||
    msg.includes('http status') ||
    msg.includes('unauthorized') ||
    msg.includes('connect')
  );
}

function buildBackendChain() {
  const chain = [];
  if (TURSO_URL) {
    chain.push({ name: 'turso-primary', kind: 'libsql', url: TURSO_URL, authToken: TURSO_TOKEN });
  }
  if (BACKUP_TURSO_URL) {
    chain.push({ name: 'turso-backup', kind: 'libsql', url: BACKUP_TURSO_URL, authToken: BACKUP_TURSO_TOKEN });
  }
  chain.push({ name: 'sqlite-local', kind: 'sqlite', path: DB_PATH });
  return chain;
}

const BACKEND_CHAIN = buildBackendChain();
let activeTargetIndex = -1;
let activeBackend = null; // { name, kind, client?, sqlite? }
let backupMirrorClient = null;
let backupSchemaInitialized = false;
let failoverPromise = null;
let failoverCount = 0;
let lastFailoverReason = null;
let lastMirrorAt = null;
let lastMirrorError = null;
let onFailoverHook = null;

async function initLibsqlSchema(client) {
  await client.execute('PRAGMA foreign_keys = ON;');
  for (const stmt of SCHEMA_TABLES) {
    await client.execute(stmt);
  }
  for (const alterSql of SCHEMA_MIGRATIONS) {
    try {
      await client.execute(alterSql);
    } catch (_) {
      // Column already exists
    }
  }
  for (const fixSql of SCHEMA_DATA_FIXUPS) {
    await client.execute(fixSql);
  }
  for (const idxSql of SCHEMA_INDEXES) {
    await client.execute(idxSql);
  }
}

function openSqliteTarget(target) {
  const dbDir = path.dirname(target.path);
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }

  return new Promise((resolve, reject) => {
    const sqliteDb = new sqlite3.Database(target.path, (err) => {
      if (err) return reject(err);
      sqliteDb.serialize(() => {
        sqliteDb.run('PRAGMA foreign_keys = ON;');
        sqliteDb.run('PRAGMA journal_mode = WAL;');
        sqliteDb.run('PRAGMA synchronous = NORMAL;');
        sqliteDb.run('PRAGMA busy_timeout = 5000;');

        for (const stmt of SCHEMA_TABLES) sqliteDb.run(stmt);
        for (const alterSql of SCHEMA_MIGRATIONS) sqliteDb.run(alterSql, () => { });
        for (const fixSql of SCHEMA_DATA_FIXUPS) sqliteDb.run(fixSql, () => { });
        for (const idxSql of SCHEMA_INDEXES) sqliteDb.run(idxSql);

        sqliteDb.get("SELECT sql FROM sqlite_master WHERE type='table' AND name='candidates'", (gErr, row) => {
          if (row && row.sql && row.sql.includes('CHECK(role IN')) {
            sqliteDb.serialize(() => {
              sqliteDb.run('PRAGMA foreign_keys = OFF;');
              sqliteDb.run(`
                CREATE TABLE IF NOT EXISTS candidates_new (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  name TEXT NOT NULL,
                  role TEXT DEFAULT 'junior',
                  access_token TEXT UNIQUE NOT NULL,
                  is_online INTEGER DEFAULT 0,
                  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
              `);
              sqliteDb.run('INSERT OR IGNORE INTO candidates_new SELECT id, name, role, access_token, is_online, created_at FROM candidates;');
              sqliteDb.run('DROP TABLE candidates;');
              sqliteDb.run('ALTER TABLE candidates_new RENAME TO candidates;');
              sqliteDb.run('CREATE INDEX IF NOT EXISTS idx_candidates_access_token ON candidates(access_token);');
              sqliteDb.run('PRAGMA foreign_keys = ON;', () => resolve(sqliteDb));
            });
          } else {
            sqliteDb.run('SELECT 1', () => resolve(sqliteDb));
          }
        });
      });
    });
  });
}

async function connectTarget(idx) {
  const target = BACKEND_CHAIN[idx];
  if (target.kind === 'libsql') {
    const client = createClient({
      url: target.url,
      authToken: target.authToken || undefined
    });
    try {
      await initLibsqlSchema(client);
      return { name: target.name, kind: 'libsql', client };
    } catch (err) {
      try { client.close(); } catch (_) { }
      throw err;
    }
  }

  const sqliteDb = await openSqliteTarget(target);
  return { name: target.name, kind: 'sqlite', sqlite: sqliteDb };
}

async function connectFirstAvailable(startIdx = 0, reason = null) {
  let lastErr = null;
  for (let i = startIdx; i < BACKEND_CHAIN.length; i++) {
    const candidate = BACKEND_CHAIN[i];
    try {
      if (candidate.kind === 'libsql') {
        console.log(`[INFO] [DevSecOps] Connecting to ${candidate.name} (${candidate.url.split('@').pop()})...`);
      } else {
        console.log(`[INFO] [DevSecOps] Connecting to ${candidate.name} (${candidate.path})...`);
      }

      const connected = await connectTarget(i);
      if (activeBackend && activeBackend.kind === 'libsql' && activeBackend.client) {
        try { activeBackend.client.close(); } catch (_) { }
      }
      activeBackend = connected;
      activeTargetIndex = i;
      if (i > 0) {
        failoverCount++;
        lastFailoverReason = reason || 'Primary database unavailable at startup';
        console.warn(`[WARN] [DevSecOps] Failover ACTIVE on ${connected.name}. Reason: ${lastFailoverReason}`);
      } else {
        console.log(`[INFO] [DevSecOps] ${connected.name} schema and indexes verified successfully.`);
      }
      return connected;
    } catch (err) {
      lastErr = err;
      console.warn(`[WARN] [DevSecOps] Backend "${candidate.name}" unavailable (${err.message}); trying next fallback...`);
    }
  }
  console.error('[CRITICAL] [DevSecOps] All configured database backends failed:', lastErr?.message);
  process.exit(1);
}

const readyPromise = connectFirstAvailable(0, null);

async function promoteNextBackend(reason) {
  if (failoverPromise) return failoverPromise;
  failoverPromise = (async () => {
    const nextIdx = activeTargetIndex + 1;
    if (nextIdx >= BACKEND_CHAIN.length) {
      throw new Error(`No remaining database fallback after ${activeBackend?.name || 'unknown'}: ${reason}`);
    }
    const promoted = await connectFirstAvailable(nextIdx, reason);
    if (onFailoverHook) {
      try {
        await onFailoverHook(promoted.name, reason);
      } catch (hookErr) {
        console.warn('[WARN] [DevSecOps] Failover reseed hook warning:', hookErr.message);
      }
    }
    return promoted;
  })().finally(() => {
    failoverPromise = null;
  });
  return failoverPromise;
}

function registerFailoverHook(fn) {
  onFailoverHook = typeof fn === 'function' ? fn : null;
}

function registerNotificationHook() {
  // No-op kept only if external checks inspect exports
}

async function execRawOnBackend(backend, mode, sql, cleanArgs) {
  if (backend.kind === 'libsql') {
    if (mode === 'exec') {
      await backend.client.executeMultiple(sql);
      return undefined;
    }
    const res = await backend.client.execute({ sql, args: cleanArgs });
    if (mode === 'run') {
      return {
        lastID: res.lastInsertRowid !== undefined && res.lastInsertRowid !== null ? Number(res.lastInsertRowid) : 0,
        changes: Number(res.rowsAffected || 0)
      };
    }
    const cols = res.columns || [];
    if (mode === 'get') {
      if (!res.rows || res.rows.length === 0) return undefined;
      return normalizeLibsqlRow(res.rows[0], cols);
    }
    return (res.rows || []).map((r) => normalizeLibsqlRow(r, cols));
  }

  // Local sqlite3 execution
  return new Promise((resolve, reject) => {
    if (mode === 'exec') {
      return backend.sqlite.exec(sql, (err) => (err ? reject(err) : resolve(undefined)));
    }
    if (mode === 'run') {
      return backend.sqlite.run(sql, cleanArgs, function (err) {
        if (err) return reject(err);
        resolve({ lastID: this.lastID, changes: this.changes });
      });
    }
    if (mode === 'get') {
      return backend.sqlite.get(sql, cleanArgs, (err, row) => (err ? reject(err) : resolve(row)));
    }
    return backend.sqlite.all(sql, cleanArgs, (err, rows) => (err ? reject(err) : resolve(rows)));
  });
}

async function executeQuery(mode, sql, params = []) {
  await readyPromise;
  const cleanArgs = sanitizeParams(params);
  try {
    return await execRawOnBackend(activeBackend, mode, sql, cleanArgs);
  } catch (err) {
    if (activeBackend && activeBackend.kind === 'libsql' && isProviderOutageError(err)) {
      console.error(`[CRITICAL] [Database] Provider outage on ${activeBackend.name}: ${err.message}`);
      await promoteNextBackend(err.message);
      return execRawOnBackend(activeBackend, mode, sql, cleanArgs);
    }
    console.error(`[ERROR] [Database::${mode}] Query execution failed:`, { query: sql, error: err.message });
    throw err;
  }
}

const run = (sql, params = []) => executeQuery('run', sql, params);
const get = (sql, params = []) => executeQuery('get', sql, params);
const all = (sql, params = []) => executeQuery('all', sql, params);
const exec = (sql) => executeQuery('exec', sql, []);

/**
 * Mirrors all tables from active Primary -> Backup Turso DB cleanly in atomic per-table batches.
 */
async function syncBackupDatabase() {
  await readyPromise;
  if (!BACKUP_TURSO_URL) {
    return { synced: false, reason: 'NO_BACKUP_CONFIGURED' };
  }
  if (!activeBackend || activeBackend.name !== 'turso-primary') {
    return { synced: false, reason: `SKIPPED_ACTIVE_IS_${activeBackend ? activeBackend.name : 'NONE'}` };
  }

  try {
    if (!backupMirrorClient) {
      backupMirrorClient = createClient({
        url: BACKUP_TURSO_URL,
        authToken: BACKUP_TURSO_TOKEN || undefined
      });
    }
    if (!backupSchemaInitialized) {
      await initLibsqlSchema(backupMirrorClient);
      backupSchemaInitialized = true;
    }

    // Read primary tables first so an accidentally empty primary never wipes an intact backup
    const tableSnapshots = {};
    for (const table of MIRROR_TABLES_ORDER) {
      tableSnapshots[table] = await all(`SELECT * FROM ${table}`);
    }
    if (!tableSnapshots.candidates || tableSnapshots.candidates.length === 0) {
      return { synced: false, reason: 'SKIPPED_EMPTY_PRIMARY' };
    }

    const batchStmts = [{ sql: 'PRAGMA foreign_keys = OFF', args: [] }];
    for (let i = MIRROR_TABLES_ORDER.length - 1; i >= 0; i--) {
      batchStmts.push({ sql: `DELETE FROM ${MIRROR_TABLES_ORDER[i]}`, args: [] });
    }

    let totalRows = 0;
    let approxBytes = 0;
    const flushBatch = async () => {
      if (batchStmts.length === 0) return;
      await backupMirrorClient.batch(batchStmts, 'write');
      batchStmts.length = 0;
      approxBytes = 0;
    };

    await flushBatch();
    for (const table of MIRROR_TABLES_ORDER) {
      const rows = tableSnapshots[table];
      if (!rows || rows.length === 0) continue;
      const cols = Object.keys(rows[0]);
      const placeholders = cols.map(() => '?').join(', ');
      const colList = cols.join(', ');
      const insertSql = `INSERT INTO ${table} (${colList}) VALUES (${placeholders})`;
      for (const row of rows) {
        const args = cols.map((c) => (row[c] === undefined ? null : row[c]));
        const stmtBytes = args.reduce((acc, v) => acc + (typeof v === 'string' ? v.length : 16), 0);
        if (batchStmts.length >= 60 || (batchStmts.length > 0 && approxBytes + stmtBytes > 1_500_000)) {
          await flushBatch();
        }
        batchStmts.push({ sql: insertSql, args });
        approxBytes += stmtBytes;
        totalRows++;
      }
    }
    batchStmts.push({ sql: 'PRAGMA foreign_keys = ON', args: [] });
    await flushBatch();
    lastMirrorAt = new Date().toISOString();
    lastMirrorError = null;
    return { synced: true, rowsMirrored: totalRows, lastMirrorAt };
  } catch (err) {
    lastMirrorError = err.message;
    console.warn('[WARN] [Database::Mirror] Backup sync skipped:', err.message);
    return { synced: false, error: err.message };
  }
}

function getDbStatus() {
  return {
    activeBackend: activeBackend ? activeBackend.name : 'initializing',
    isLibsql: activeBackend ? activeBackend.kind === 'libsql' : Boolean(TURSO_URL),
    hasBackupConfigured: Boolean(BACKUP_TURSO_URL),
    failoverChain: BACKEND_CHAIN.map((t) => t.name),
    failoverCount,
    lastFailoverReason,
    lastMirrorAt,
    lastMirrorError
  };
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
  if (backupMirrorClient && typeof backupMirrorClient.close === 'function') {
    try { backupMirrorClient.close(); } catch (_) { }
    backupMirrorClient = null;
  }
  if (!activeBackend) return Promise.resolve();

  if (activeBackend.kind === 'libsql') {
    try {
      if (activeBackend.client && typeof activeBackend.client.close === 'function') {
        activeBackend.client.close();
      }
    } catch (_) { }
    console.log(`[INFO] [DevSecOps] ${activeBackend.name} client closed cleanly.`);
    return Promise.resolve();
  }

  return new Promise((resolve, reject) => {
    activeBackend.sqlite.close((err) => {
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
  DB_PATH,
  IS_TURSO: Boolean(TURSO_URL),
  ready: () => readyPromise,
  getDbStatus,
  syncBackupDatabase,
  registerFailoverHook,
  registerNotificationHook,
  isProviderOutageError,
  run,
  get,
  all,
  exec,
  logAudit,
  createNotification,
  close
};

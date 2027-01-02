/**
 * TOMOS Corporation Governance & Candidate Activity Tracking Server
 *
 * DevSecOps Hardened Core:
 * - Express HTTP runtime with strict CORS, CSP, HSTS & JSON limits
 * - Parameterized SQLite database integration (Zero SQLi)
 * - Anti-tampering heartbeat & session telemetry
 * - Real-time Discord alerts for candidate lifecycle and task milestones
 * - Automated 60-second governance sweeper
 */

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const os = require('os');
require('dotenv').config();

const { getDbStatus, syncBackupDatabase, registerFailoverHook, run, get, all, logAudit, createNotification } = require('./database');
const { getCompanyProfile } = require('./config/company');
const { getProgramRoadmap } = require('./config/program');
const { getPublicVideoCatalog } = require('./config/videos');
const { syncYoutubeFeed, getLiveVideoCatalog } = require('./services/youtube-sync');
const { createPublicDocumentsRouter } = require('./routes/documents');
const { createVisitorsTracker } = require('./routes/visitors');
const {
  renderCompliancePage,
  renderPrivacyPage,
  renderTermsPage,
  renderSecurityPage,
  renderSecurityTxt
} = require('./services/legal-pages');
const { sendAlert } = require('./notifier');
const { safeCompare, requireAdmin, requireCandidate, requireCandidateOrAdmin } = require('./middleware/auth');
const { startSweeper, runGovernanceSweep, runSessionSweep } = require('./services/sweeper');
const { seedInitialCandidates } = require('./services/seeder');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
const PORT = process.env.PORT || 4000;
const visitorsTracker = createVisitorsTracker({ get, all, run, logAudit });

function isAdminRequest(req) {
  const adminKey = req.headers['x-admin-key'];
  const configuredKey = process.env.ADMIN_API_KEY;
  return Boolean(adminKey && configuredKey && safeCompare(adminKey, configuredKey));
}

function safeClientErrorMessage(err, fallback = 'An internal server error occurred.') {
  if (process.env.NODE_ENV === 'production') {
    return fallback;
  }
  return err && err.message ? err.message : fallback;
}

// Ensure upload directory exists for task specifications & candidate deliverables
let UPLOADS_BASE = path.join(__dirname, 'uploads');
let UPLOADS_DIR = path.join(UPLOADS_BASE, 'tasks');

try {
  if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  }
  const probeFile = path.join(UPLOADS_DIR, '.probe_write');
  fs.writeFileSync(probeFile, 'probe');
  fs.unlinkSync(probeFile);
} catch (err) {
  console.warn('[WARN] [DevSecOps] Local upload directory unwritable or permission denied. Falling back to OS tmpdir:', err.message);
  UPLOADS_BASE = path.join(os.tmpdir(), 'tomos_uploads');
  UPLOADS_DIR = path.join(UPLOADS_BASE, 'tasks');
  try {
    if (!fs.existsSync(UPLOADS_DIR)) {
      fs.mkdirSync(UPLOADS_DIR, { recursive: true });
    }
  } catch (tmpErr) {
    console.error('[ERROR] [DevSecOps] Could not initialize tmp uploads directory:', tmpErr.message);
  }
}

/**
 * Enterprise Token Entropy & Defense Evaluation Engine
 * Evaluates Shannon Entropy bits, character distribution, and cryptographic resilience.
 */
function evaluateTokenEntropy(token) {
  if (!token || typeof token !== 'string') {
    return { score: 'Weak', rating: 'critical', entropy_bits: 0, length: 0, details: 'Weak (0 bits)' };
  }
  const len = token.length;
  let charsetSize = 0;
  if (/[a-z]/.test(token)) charsetSize += 26;
  if (/[A-Z]/.test(token)) charsetSize += 26;
  if (/[0-9]/.test(token)) charsetSize += 10;
  if (/[^a-zA-Z0-9]/.test(token)) charsetSize += 32;

  const bits = charsetSize > 0 ? Math.round(len * Math.log2(charsetSize)) : 0;

  let score = 'Weak';
  let rating = 'critical';
  if (bits >= 90 && len >= 14 && charsetSize >= 50) {
    score = 'Defense-Grade';
    rating = 'defense';
  } else if (bits >= 65 && len >= 10 && charsetSize >= 36) {
    score = 'Strong';
    rating = 'strong';
  } else if (bits >= 45 && len >= 8) {
    score = 'Moderate';
    rating = 'moderate';
  } else {
    score = 'Weak';
    rating = 'weak';
  }

  return {
    score,
    rating,
    entropy_bits: bits,
    length: len,
    details: `${score} (${bits} bits entropy, ${len} chars)`
  };
}

// ============================================================================
// In-Memory Rate Limiting & Brute-Force Guards (CIS Control 16 & OWASP ASVS)
// ============================================================================
const loginAttemptMap = new Map(); // key: ip, value: { count, resetAt }
const TOKEN_CHANGE_COOLDOWN_MS = 60 * 1000; // 60 seconds anti-spam rotation cooldown
const tokenChangeCooldownMap = new Map(); // key: candidateId, value: timestamp

function checkRateLimit(ip, maxAttempts = 10, windowMs = 15 * 60 * 1000) {
  const now = Date.now();
  const entry = loginAttemptMap.get(ip) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count++;
  loginAttemptMap.set(ip, entry);
  return entry.count > maxAttempts;
}

function resetRateLimit(ip) {
  loginAttemptMap.delete(ip);
}

/**
 * Validates URL schemes to prevent Stored XSS via javascript:, data:, or vbscript: links (CWE-79).
 * Allows http://, https://, and relative /uploads/ paths.
 */
function isSafeUrl(url) {
  if (!url || typeof url !== 'string') return false;
  const trimmed = url.trim();
  return /^https?:\/\//i.test(trimmed) || /^\/uploads\//i.test(trimmed);
}

/**
 * Neutralizes CSV formula injection (CWE-1236) and properly escapes quotes.
 */
function csvEscape(val) {
  let str = val === null || val === undefined ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

// ============================================================================
// Security & Ingress Middlewares
// ============================================================================
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || null;
app.use(cors({
  origin: ALLOWED_ORIGIN ? ALLOWED_ORIGIN : true,
  methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization', 'x-admin-key'],
  credentials: true
}));

// OWASP ASVS & CIS benchmark response security headers
app.use((req, res, next) => {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
  if (isHttps) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; script-src-attr 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
  );
  res.removeHeader('X-Powered-By');
  next();
});

// General API / portal anti-abuse rate bounding (300 req/min per IP)
app.use('/api', (req, res, next) => {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  if (checkRateLimit(`api:${clientIp}`, 300, 60 * 1000)) {
    return res.status(429).json({
      error: 'Too Many Requests',
      message: 'API rate limit exceeded. Please wait briefly before retrying.'
    });
  }
  next();
});

// Skip 1MB global JSON parser on large file-upload endpoints (/api/upload & /api/admin/documents)
// and capture rawBuffer for GitHub webhook HMAC verification
app.use((req, res, next) => {
  if (req.path === '/api/upload' || (req.path === '/api/admin/documents' && req.method === 'POST')) return next();
  return express.json({
    limit: '1mb',
    verify: (r, _res, buf) => {
      if (r.originalUrl.startsWith('/api/webhooks/github')) {
        r.rawBody = buf;
      }
    }
  })(req, res, next);
});
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

app.get('/uploads/tasks/:filename', async (req, res) => {
  try {
    const safeFile = path.basename(String(req.params.filename || ''));
    if (!safeFile || safeFile === '.' || safeFile === '..') {
      return res.status(400).json({ error: 'Bad Request' });
    }
    res.setHeader('Content-Disposition', `attachment; filename="${safeFile.replace(/[^\w.\-() ]+/g, '_').slice(0, 100)}"`);
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const diskPath = path.resolve(UPLOADS_DIR, safeFile);
    if (diskPath.startsWith(path.resolve(UPLOADS_DIR) + path.sep) && fs.existsSync(diskPath)) {
      return res.sendFile(diskPath);
    }

    const row = await get(
      'SELECT original_name, mime_type, file_data_b64 FROM stored_uploads WHERE stored_key = ?',
      [`tasks/${safeFile}`]
    );
    if (!row || !row.file_data_b64) {
      return res.status(404).json({ error: 'Not Found', message: 'Uploaded task artifact not found.' });
    }

    const buf = Buffer.from(row.file_data_b64, 'base64');
    try {
      fs.writeFileSync(diskPath, buf);
    } catch (_) { }

    res.setHeader('Content-Type', row.mime_type || 'application/octet-stream');
    res.setHeader('Content-Length', buf.length);
    return res.send(buf);
  } catch (err) {
    console.error('[ERROR] [Uploads::Download]', err.message);
    return res.status(500).json({ error: 'Download Error' });
  }
});

app.use('/uploads', (req, res, next) => {
  res.setHeader('Content-Disposition', 'attachment');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
}, express.static(UPLOADS_BASE));

/**
 * POST /api/upload (Authenticated Candidate or Admin)
 * Supports file uploads (documents, specifications, archives, deliverables).
 * Persists bytes directly inside database (stored_uploads) so deploys never wipe uploads.
 */
app.post('/api/upload', requireCandidateOrAdmin, express.json({ limit: '10mb' }), async (req, res) => {
  try {
    const { filename, file_data } = req.body;
    if (!filename || !file_data) {
      return res.status(400).json({ error: 'Validation Error', message: 'filename and file_data (base64) are required.' });
    }

    const ext = path.extname(filename).toLowerCase();
    const forbiddenExts = [
      '.exe', '.bat', '.cmd', '.sh', '.vbs', '.js', '.mjs', '.com', '.pif', '.scr', '.hta', '.cpl', '.jar',
      '.html', '.htm', '.svg', '.xhtml', '.xml', '.php', '.asp', '.aspx', '.ps1', '.py', '.rb', '.pl'
    ];
    if (forbiddenExts.includes(ext)) {
      return res.status(400).json({ error: 'Security Guard Triggered', message: `Execution guard: File type "${ext}" is blocked for infrastructure safety.` });
    }

    const base64Data = file_data.replace(/^data:.*?;base64,/, '');
    const buffer = Buffer.from(base64Data, 'base64');

    if (buffer.length > 10 * 1024 * 1024) {
      return res.status(413).json({ error: 'Payload Too Large', message: 'Maximum file size is 10 MB.' });
    }

    const safeBasename = path.basename(filename, ext).replace(/[^a-zA-Z0-9_-]/g, '_').substring(0, 50);
    const uniqueFilename = `${Date.now()}-${safeBasename}${ext || '.bin'}`;
    const storedKey = `tasks/${uniqueFilename}`;
    const targetPath = path.join(UPLOADS_DIR, uniqueFilename);

    try {
      fs.writeFileSync(targetPath, buffer);
    } catch (_) { }

    await run(
      `INSERT INTO stored_uploads (stored_key, original_name, mime_type, file_size, file_data_b64)
       VALUES (?, ?, ?, ?, ?)`,
      [storedKey, String(filename).slice(0, 120), 'application/octet-stream', buffer.length, buffer.toString('base64')]
    );

    const fileUrl = `/uploads/tasks/${uniqueFilename}`;

    await logAudit(null, 'FILE_UPLOADED', {
      filename,
      safeFilename: uniqueFilename,
      sizeBytes: buffer.length,
      persistedToDb: true,
      ip: req.ip || req.socket.remoteAddress
    });

    res.status(201).json({
      success: true,
      file_url: fileUrl,
      file_name: filename,
      file_size: buffer.length
    });
  } catch (err) {
    console.error('[ERROR] [Upload]', err.message);
    res.status(500).json({ error: 'Upload Failed', message: err.message });
  }
});

// Request Telemetry & Audit Logger
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    const duration = Date.now() - start;
    if (res.statusCode >= 400) {
      console.warn(`[WARN] [HTTP] ${req.method} ${req.originalUrl} ${res.statusCode} (${duration}ms)`);
    }
  });
  next();
});

// ============================================================================
// Health & System Readiness
// ============================================================================
app.get('/api/health', async (req, res) => {
  try {
    await runSessionSweep();
    const activeCandidates = await get('SELECT COUNT(*) AS online_count FROM candidates WHERE is_online = 1');
    const openTasks = await get("SELECT COUNT(*) AS open_count FROM tasks WHERE status IN ('pending', 'in_progress')");

    res.json({
      status: 'UP',
      uptime: process.uptime(),
      timestamp: new Date().toISOString(),
      database: getDbStatus(),
      governance: {
        online_candidates: activeCandidates ? activeCandidates.online_count : 0,
        open_tasks: openTasks ? openTasks.open_count : 0
      }
    });
  } catch (err) {
    res.status(503).json({ status: 'DOWN', error: err.message });
  }
});

// ============================================================================
// Candidate Registration & Management (Admin Only)
// ============================================================================

/**
 * POST /api/admin/candidates
 * Provision a new candidate with an auto-generated cryptographically secure token.
 */
app.post('/api/admin/candidates', requireAdmin, async (req, res) => {
  try {
    const { name, role } = req.body;

    if (!name || typeof name !== 'string' || !name.trim()) {
      return res.status(400).json({ error: 'Validation Error', message: 'Candidate name is required.' });
    }

    // Support standard company hierarchy positions & custom company roles
    const candidateRole = (role && typeof role === 'string' && role.trim())
      ? role.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '_').substring(0, 50)
      : 'junior';

    // Cryptographically secure 32-character random hex token
    const token = crypto.randomBytes(16).toString('hex');
    const entropy = evaluateTokenEntropy(token);

    const result = await run(
      'INSERT INTO candidates (name, role, access_token, default_token, custom_token_set, token_entropy_score, is_online) VALUES (?, ?, ?, ?, 0, ?, 0)',
      [name.trim(), candidateRole, token, token, entropy.details]
    );

    await logAudit(result.lastID, 'ADMIN_CANDIDATE_CREATED', {
      adminAction: 'create',
      candidateName: name.trim(),
      role: candidateRole,
      entropy: entropy.score
    });

    const newCandidate = await get(
      'SELECT id, name, role, access_token, default_token, custom_token_set, token_entropy_score, is_online, created_at FROM candidates WHERE id = ?',
      [result.lastID]
    );

    res.status(201).json({
      message: 'Candidate provisioned successfully.',
      candidate: newCandidate
    });
  } catch (err) {
    console.error('[ERROR] [Admin::CreateCandidate]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * PATCH /api/admin/candidates/:id/role (Admin Only)
 * Promotes or updates the role/position of an existing candidate.
 */
app.patch('/api/admin/candidates/:id/role', requireAdmin, async (req, res) => {
  try {
    const candidateId = req.params.id;
    const { role, reason } = req.body;

    if (!role || typeof role !== 'string' || !role.trim()) {
      return res.status(400).json({ error: 'Validation Error', message: 'Target role or position is required.' });
    }

    const candidate = await get('SELECT * FROM candidates WHERE id = ?', [candidateId]);
    if (!candidate) {
      return res.status(404).json({ error: 'Not Found', message: `Candidate ID ${candidateId} not found.` });
    }

    const newRole = role.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '_').substring(0, 50);
    const oldRole = candidate.role;

    if (newRole === oldRole) {
      return res.status(400).json({ error: 'Validation Error', message: `Candidate is already in the '${oldRole}' position.` });
    }

    await run('UPDATE candidates SET role = ? WHERE id = ?', [newRole, candidateId]);

    const readableNewRole = newRole.toUpperCase().replace(/_/g, ' ');
    const readableOldRole = oldRole.toUpperCase().replace(/_/g, ' ');

    // Send promotion notification directly to candidate's workstation hub
    await run(
      'INSERT INTO notifications (candidate_id, title, message, type) VALUES (?, ?, ?, ?)',
      [
        candidateId,
        'Official Position & Rank Transition',
        `Your position has been updated from ${readableOldRole} to ${readableNewRole}.${reason ? ` Evaluation Notes: ${reason}` : ''}`,
        'info'
      ]
    );

    // Record immutable audit event
    await logAudit(candidateId, 'CANDIDATE_PROMOTED', {
      candidateId,
      name: candidate.name,
      oldRole,
      newRole,
      reason: reason || 'Executive promotion authorized by Lead Administrator'
    });

    const updatedCandidate = await get('SELECT id, name, role, access_token, is_online FROM candidates WHERE id = ?', [candidateId]);

    res.json({
      message: `Candidate ${candidate.name} promoted successfully to ${readableNewRole}.`,
      candidate: updatedCandidate
    });
  } catch (err) {
    console.error('[ERROR] [Admin::PromoteCandidate]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * Shared Exit Handover Protocol:
 * When any candidate leaves (Voluntary Exit, Adverse Log, or Admin Delete), cleanly terminate
 * active sessions, preserve all completed records, vacate incomplete deliverables with permanent
 * provenance (`handover_from`), and engage the Golden Master shadow codebase failsafe.
 */
async function vacateCandidateWorkOnExit(candidate, exitStatusLabel, options = {}) {
  const { isDelete = false } = options;
  const attribution = `${candidate.name} (${exitStatusLabel})`;

  // 1. Terminate active telemetry sessions cleanly & force offline presence
  await run(
    `UPDATE activity_logs SET status = 'closed', active_task_id = NULL WHERE candidate_id = ? AND status != 'closed'`,
    [candidate.id]
  );
  await run(`UPDATE candidates SET is_online = 0 WHERE id = ?`, [candidate.id]);

  // 2. Snapshot and vacate all non-completed tasks to unassigned backlog with handover provenance
  const vacatedTasks = await all(
    `SELECT id, title, status, priority, deadline FROM tasks WHERE assigned_to = ? AND status != 'completed'`,
    [candidate.id]
  );

  await run(
    `UPDATE tasks
     SET assigned_to = NULL,
         status = CASE WHEN status = 'submitted' THEN 'submitted' ELSE 'pending' END,
         handover_from = COALESCE(handover_from, ?),
         handover_status = 'vacated'
     WHERE assigned_to = ? AND status != 'completed'`,
    [attribution, candidate.id]
  );

  if (isDelete) {
    // Preserve author provenance on completed deliverables before deleting candidate row
    await run(
      `UPDATE tasks
       SET handover_from = COALESCE(handover_from, ?),
           handover_status = CASE WHEN handover_status = 'assigned' OR handover_status IS NULL THEN 'completed_prior_exit' ELSE handover_status END
       WHERE assigned_to = ? AND status = 'completed'`,
      [attribution, candidate.id]
    );
  }

  // 3. Engage Golden Master failsafe standby for candidate's assigned DO-326A module
  if (candidate.target_repo_path) {
    await run(
      `UPDATE shadow_codebase
       SET is_deployed = 1,
           lead_backfilled_at = CURRENT_TIMESTAMP,
           notes = ?
       WHERE target_path = ?`,
      [
        isDelete
          ? `Seat vacated (${candidate.name} deleted). Lead Golden Master failsafe active / module vacant for Lead takeover or reassignment.`
          : `Lead Golden Master backfill active due to ${exitStatusLabel} (${candidate.name}).`,
        candidate.target_repo_path
      ]
    );
  }

  // 4. Write permanent non-repudiation handover record in audit_trail
  await logAudit(isDelete ? null : candidate.id, 'CANDIDATE_WORK_HANDOVER', {
    candidate_id: candidate.id,
    candidate_name: candidate.name,
    exit_status: exitStatusLabel,
    vacated_tasks_count: vacatedTasks.length,
    vacated_tasks: vacatedTasks.map(t => ({ id: t.id, title: t.title, prior_status: t.status })),
    target_repo_path: candidate.target_repo_path || null,
    do326a_track: candidate.do326a_track || null
  });

  return vacatedTasks;
}

/**
 * DELETE /api/admin/candidates/:id (Admin Only)
 * Deletes a candidate and safely unassigns their tasks while preserving handover provenance.
 */
app.delete('/api/admin/candidates/:id', requireAdmin, async (req, res) => {
  try {
    const candidateId = req.params.id;
    const candidate = await get('SELECT * FROM candidates WHERE id = ?', [candidateId]);
    if (!candidate) {
      return res.status(404).json({ error: 'Not Found', message: `Candidate ID ${candidateId} not found.` });
    }

    // 1 & 2. Vacate incomplete tasks with provenance, preserve completed attribution, and deploy Golden Master failsafe
    const vacatedTasks = await vacateCandidateWorkOnExit(candidate, 'deleted', { isDelete: true });

    // 3. Cleanly purge transient candidate sessions, telemetry, notifications, and tickets
    await run('DELETE FROM activity_logs WHERE candidate_id = ?', [candidateId]);
    await run('DELETE FROM work_logs WHERE candidate_id = ?', [candidateId]);
    await run('DELETE FROM tickets WHERE candidate_id = ?', [candidateId]);
    await run('DELETE FROM notifications WHERE candidate_id = ?', [candidateId]);
    await run('DELETE FROM pipeline_telemetry WHERE candidate_id = ?', [candidateId]);

    // 4. Delete candidate record
    await run('DELETE FROM candidates WHERE id = ?', [candidateId]);

    // 5. Record non-repudiation audit trail
    await logAudit(null, 'ADMIN_CANDIDATE_DELETED', {
      deletedCandidateId: candidate.id,
      name: candidate.name,
      role: candidate.role,
      vacatedTasksCount: vacatedTasks.length,
      vacatedTrack: candidate.do326a_track || null
    });

    res.json({
      message: `Candidate #${candidate.id} (${candidate.name}) deleted successfully. ${vacatedTasks.length} incomplete task(s) vacated to unassigned backlog.`,
      deleted_id: candidate.id,
      vacated_tasks_count: vacatedTasks.length
    });
  } catch (err) {
    console.error('[ERROR] [Admin::DeleteCandidate]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/admin/candidates
 * Lists all registered candidates with real-time presence, granular telemetry
 * (workstation focus vs external task work vs idle time), active task, and recent logs.
 */
app.get('/api/admin/candidates', requireAdmin, async (req, res) => {
  try {
    await runSessionSweep();
    const candidates = await all(`
      SELECT 
        c.id,
        c.name,
        c.role,
        c.access_token,
        c.default_token,
        c.custom_token_set,
        c.custom_token_created_at,
        c.token_reset_requested,
        c.token_reset_reason,
        c.token_entropy_score,
        c.governance_status,
        c.exit_reason,
        c.exit_timestamp,
        c.do326a_track,
        c.target_repo_path,
        c.github_username,
        c.failsafe_active,
        CASE WHEN c.is_online = 1 AND EXISTS (
          SELECT 1 FROM activity_logs al_live
          WHERE al_live.candidate_id = c.id
            AND al_live.status = 'active'
            AND (strftime('%s', 'now') - strftime('%s', al_live.last_heartbeat)) <= (
              CASE WHEN al_live.active_task_id IS NOT NULL THEN 14400 ELSE 180 END
            )
        ) THEN 1 ELSE 0 END AS is_online,
        c.created_at,
        COALESCE(SUM(al.active_seconds), 0) AS total_active_seconds,
        ROUND(COALESCE(SUM(al.active_seconds), 0) / 60.0, 2) AS total_active_minutes,
        ROUND(COALESCE(SUM(al.active_seconds), 0) / 3600.0, 2) AS total_active_hours,
        COALESCE(SUM(al.workstation_seconds), 0) AS workstation_seconds,
        COALESCE(SUM(al.external_work_seconds), 0) AS external_work_seconds,
        COALESCE(SUM(al.idle_seconds), 0) AS idle_seconds,
        COALESCE(SUM(al.total_interactions), 0) AS total_interactions,
        (SELECT COUNT(*) FROM tasks t WHERE t.assigned_to = c.id) AS assigned_tasks_count,
        (SELECT COUNT(*) FROM tasks t WHERE t.assigned_to = c.id AND t.status = 'completed') AS completed_tasks_count,
        ROUND((SELECT AVG(score) FROM tasks WHERE assigned_to = c.id AND status = 'completed' AND score IS NOT NULL), 1) AS avg_score,
        (SELECT t.title FROM activity_logs al_cur 
         LEFT JOIN tasks t ON al_cur.active_task_id = t.id 
         WHERE al_cur.candidate_id = c.id AND al_cur.status = 'active' 
         ORDER BY al_cur.id DESC LIMIT 1) AS active_task_title,
        (SELECT al_cur.active_task_id FROM activity_logs al_cur 
         WHERE al_cur.candidate_id = c.id AND al_cur.status = 'active' 
         ORDER BY al_cur.id DESC LIMIT 1) AS active_task_id,
        (SELECT wl.message FROM work_logs wl 
         WHERE wl.candidate_id = c.id 
         ORDER BY wl.id DESC LIMIT 1) AS latest_work_log,
        (SELECT wl.created_at FROM work_logs wl 
         WHERE wl.candidate_id = c.id 
         ORDER BY wl.id DESC LIMIT 1) AS latest_work_log_time
      FROM candidates c
      LEFT JOIN activity_logs al ON c.id = al.candidate_id
      GROUP BY c.id
      ORDER BY c.id ASC;
    `);

    // Enhance with computed focus score percentage and grade
    const enriched = candidates.map(cand => {
      const active = cand.total_active_seconds || 0;
      const idle = cand.idle_seconds || 0;
      const totalSession = active + idle;
      const focusScore = totalSession > 0 ? Math.round((active / totalSession) * 100) : (cand.is_online ? 100 : 0);
      let grade = 'N/A';
      if (cand.avg_score !== null) {
        if (cand.avg_score >= 90) grade = 'A+';
        else if (cand.avg_score >= 80) grade = 'A';
        else if (cand.avg_score >= 70) grade = 'B';
        else if (cand.avg_score >= 60) grade = 'C';
        else grade = 'F';
      }
      const entropy = evaluateTokenEntropy(cand.access_token);
      return {
        ...cand,
        token_entropy_details: entropy,
        token_entropy_score: cand.token_entropy_score || entropy.details,
        focus_score: focusScore,
        overall_grade: grade
      };
    });

    res.json({
      total: enriched.length,
      candidates: enriched
    });
  } catch (err) {
    console.error('[ERROR] [Admin::ListCandidates]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/admin/candidates/:id/history (Admin Only)
 * Comprehensive lifetime audit records, sessions, submissions, tickets and work logs for a specific candidate.
 */
app.get('/api/admin/candidates/:id/history', requireAdmin, async (req, res) => {
  try {
    const candidateId = req.params.id;
    const candidate = await get(
      'SELECT id, name, role, is_online, custom_token_set, token_entropy_score, access_token, default_token, token_reset_requested, token_reset_reason, created_at FROM candidates WHERE id = ?',
      [candidateId]
    );
    if (!candidate) {
      return res.status(404).json({ error: 'Not Found', message: `Candidate #${candidateId} not found.` });
    }

    const workLogs = await all(
      'SELECT id, log_type, message, task_id, created_at FROM work_logs WHERE candidate_id = ? ORDER BY id DESC LIMIT 100',
      [candidateId]
    );

    const tasks = await all(
      'SELECT id, title, task_category, priority, status, score, deadline, file_name, file_url, submission_url, submission_file_name, submission_file_url, is_archived, created_at FROM tasks WHERE assigned_to = ? ORDER BY id DESC',
      [candidateId]
    );

    const tickets = await all(
      'SELECT id, subject, category, priority, status, admin_notes, is_archived, created_at FROM tickets WHERE candidate_id = ? ORDER BY id DESC',
      [candidateId]
    );

    const telemetrySummary = await get(`
      SELECT 
        COALESCE(SUM(active_seconds), 0) AS total_active_seconds,
        COALESCE(SUM(workstation_seconds), 0) AS workstation_seconds,
        COALESCE(SUM(external_work_seconds), 0) AS external_work_seconds,
        COALESCE(SUM(idle_seconds), 0) AS idle_seconds,
        COALESCE(SUM(total_interactions), 0) AS total_interactions,
        COUNT(id) AS total_sessions
      FROM activity_logs WHERE candidate_id = ?
    `, [candidateId]);

    res.json({
      candidate,
      telemetry: telemetrySummary,
      work_logs: workLogs,
      tasks,
      tickets
    });
  } catch (err) {
    console.error('[ERROR] [Admin::CandidateHistory]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

// ============================================================================
// Session & Telemetry Engine (Candidate APIs with External Tab Tracking)
// ============================================================================

/**
 * POST /api/session/login
 * Starts a new tracked workstation session for the authenticated candidate.
 */
app.post('/api/session/login', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;

    // IP-level brute-force guard (CIS Control 16)
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    if (checkRateLimit(clientIp)) {
      return res.status(429).json({
        error: 'Too Many Requests',
        message: 'Too many login attempts from this address. Please wait 15 minutes before retrying.'
      });
    }
    resetRateLimit(clientIp);

    // Update login audit metadata
    await run('UPDATE candidates SET last_login_at = CURRENT_TIMESTAMP, last_login_ip = ?, failed_attempts = 0 WHERE id = ?', [clientIp, candidate.id]);

    // 1. Mark candidate as online
    await run('UPDATE candidates SET is_online = 1 WHERE id = ?', [candidate.id]);

    // 2. Close previous open/dangling sessions for this candidate
    await run(
      "UPDATE activity_logs SET status = 'closed' WHERE candidate_id = ? AND status IN ('active', 'idle')",
      [candidate.id]
    );

    // 3. Create fresh active activity_log entry
    const sessionRes = await run(`
      INSERT INTO activity_logs (candidate_id, session_start, last_heartbeat, active_seconds, workstation_seconds, external_work_seconds, idle_seconds, status)
      VALUES (?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0, 0, 0, 0, 'active')
    `, [candidate.id]);

    // 4. Record audit log
    await logAudit(candidate.id, 'CANDIDATE_SESSION_LOGIN', {
      sessionId: sessionRes.lastID,
      ip: clientIp,
      userAgent: (req.headers['user-agent'] || '').substring(0, 120)
    });

    // 5. Send real-time Discord lead notification
    await sendAlert(
      'Workstation Session Started',
      `**${candidate.name}** logged into TOMOS Engineering Workstation`,
      'success',
      [
        { name: 'Candidate', value: candidate.name, inline: true },
        { name: 'Role', value: candidate.role.toUpperCase(), inline: true },
        { name: 'Session ID', value: String(sessionRes.lastID), inline: true }
      ]
    );

    // Fetch lifetime cumulative telemetry & work log counts so workstation preserves cross-session totals
    const cumRow = await get(
      'SELECT COALESCE(SUM(active_seconds), 0) AS total_active FROM activity_logs WHERE candidate_id = ?',
      [candidate.id]
    );
    const wlRow = await get(
      'SELECT COUNT(*) AS cnt FROM work_logs WHERE candidate_id = ?',
      [candidate.id]
    );

    res.status(200).json({
      message: 'Workstation session initialized.',
      session_id: sessionRes.lastID,
      candidate: {
        id: candidate.id,
        name: candidate.name,
        role: candidate.role,
        is_online: 1,
        custom_token_set: candidate.custom_token_set || 0,
        must_change_token: candidate.must_change_token ?? (candidate.custom_token_set ? 0 : 1),
        token_reset_requested: candidate.token_reset_requested || 0,
        token_entropy_score: candidate.token_entropy_score || null,
        do326a_track: candidate.do326a_track || '',
        target_repo_path: candidate.target_repo_path || '',
        governance_status: candidate.governance_status || 'active',
        failsafe_active: candidate.failsafe_active || 0,
        github_username: candidate.github_username || '',
        cumulative_active_seconds: Number(cumRow?.total_active || 0),
        total_work_logs: Number(wlRow?.cnt || 0)
      }
    });
  } catch (err) {
    console.error('[ERROR] [Session::Login]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/session/heartbeat
 * Heartbeat telemetry ping with external tab tracking and anti-tampering guards.
 * Distinguishes between:
 * 1. Direct TOMOS Engineering Workstation focus (is_tab_focused = true)
 * 2. External task work (is_tab_focused = false + active_task_id set: working on GitHub/Docs/IDE on assigned task)
 * 3. Background idle (is_tab_focused = false + no active task)
 */
app.post('/api/session/heartbeat', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;
    const isTabFocused = req.body?.is_tab_focused !== undefined
      ? req.body.is_tab_focused !== false
      : (req.body?.is_workstation_focused !== false);
    const overrideTaskId = req.body?.active_task_id ? parseInt(req.body.active_task_id, 10) : null;
    const interactions = Math.min(Math.max(0, parseInt(req.body?.interactions || 0, 10)), 1000);

    // Retrieve candidate's currently active session with delta calculated in SQLite
    const activeSession = await get(`
      SELECT 
        id,
        candidate_id,
        active_seconds,
        COALESCE(workstation_seconds, 0) AS workstation_seconds,
        COALESCE(external_work_seconds, 0) AS external_work_seconds,
        COALESCE(idle_seconds, 0) AS idle_seconds,
        COALESCE(total_interactions, 0) AS total_interactions,
        active_task_id,
        last_heartbeat,
        CAST(strftime('%s', 'now') - strftime('%s', last_heartbeat) AS INTEGER) AS delta_seconds
      FROM activity_logs 
      WHERE candidate_id = ? AND status = 'active'
      ORDER BY id DESC
      LIMIT 1
    `, [candidate.id]);

    if (!activeSession) {
      await run('UPDATE candidates SET is_online = 0 WHERE id = ?', [candidate.id]);
      return res.status(400).json({
        error: 'Bad Request',
        message: 'No active session found. Please initialize session via POST /api/session/login.'
      });
    }

    const delta = Math.max(0, activeSession.delta_seconds || 0);
    const hasServerClockIn = Boolean(activeSession.active_task_id);
    const timeoutThreshold = hasServerClockIn ? (4 * 60 * 60) : 180;

    // Anti-tampering rule:
    // - Unclocked sessions (active_task_id IS NULL) transition to idle after 180s without pings.
    // - Clocked-in sessions (working in external IDE/Antigravity/terminal) are preserved up to 4 hours
    //   so background browser tab throttling never forcefully logs candidates out.
    if (delta > timeoutThreshold) {
      await run("UPDATE activity_logs SET status = 'idle' WHERE id = ?", [activeSession.id]);
      await run('UPDATE candidates SET is_online = 0 WHERE id = ?', [candidate.id]);

      await logAudit(candidate.id, 'HEARTBEAT_EXCEEDED_IDLE', {
        sessionId: activeSession.id,
        activeTaskId: activeSession.active_task_id || null,
        deltaSeconds: delta,
        timeoutThreshold,
        ip: req.ip || req.socket.remoteAddress
      });

      await sendAlert(
        'Candidate Idle Alert',
        `**${candidate.name}** went idle / disconnected (Heartbeat gap: ${delta}s)`,
        'warning',
        [
          { name: 'Candidate', value: candidate.name, inline: true },
          { name: 'Status', value: 'offline', inline: true },
          { name: 'Delta', value: `${delta}s`, inline: true }
        ]
      );

      return res.status(200).json({
        status: 'idle',
        message: `Heartbeat delta exceeded ${timeoutThreshold}s threshold. Session transitioned to idle/offline.`,
        active_seconds: activeSession.active_seconds
      });
    }

    // Telemetry classification:
    const currentTaskId = overrideTaskId || activeSession.active_task_id;
    let newWorkstation = activeSession.workstation_seconds;
    let newExternal = activeSession.external_work_seconds;
    let newIdle = activeSession.idle_seconds;
    let newActive = activeSession.active_seconds;

    if (currentTaskId) {
      // Candidate is clocked into an active deliverable!
      if (isTabFocused) {
        newWorkstation += delta;
        newActive += delta;
      } else {
        // Fairly tracked: Candidate is working on another tab/IDE/terminal on their assigned deliverable!
        newExternal += delta;
        newActive += delta;
      }
    } else {
      // Candidate is NOT clocked into any deliverable
      if (isTabFocused) {
        newWorkstation += delta;
        newActive += delta;
      } else {
        // Tab is backgrounded with NO task clocked in -> Classified as Idle / Off-Task!
        newIdle += delta;
      }
    }

    const updatedInteractions = activeSession.total_interactions + interactions;

    await run(`
      UPDATE activity_logs 
      SET active_seconds = ?, 
          workstation_seconds = ?,
          external_work_seconds = ?,
          idle_seconds = ?,
          total_interactions = ?,
          last_heartbeat = CURRENT_TIMESTAMP, 
          status = 'active' 
      WHERE id = ?
    `, [newActive, newWorkstation, newExternal, newIdle, updatedInteractions, activeSession.id]);

    await run('UPDATE candidates SET is_online = 1 WHERE id = ?', [candidate.id]);

    res.status(200).json({
      status: 'acknowledged',
      active_seconds: newActive,
      workstation_seconds: newWorkstation,
      external_work_seconds: newExternal,
      idle_seconds: newIdle,
      active_task_id: currentTaskId,
      mode: currentTaskId ? (isTabFocused ? 'workstation_active' : 'external_task_active') : (isTabFocused ? 'browsing' : 'unassigned_idle')
    });
  } catch (err) {
    console.error('[ERROR] [Session::Heartbeat]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/session/logout
 * Closes active session, sets candidate offline, and records audit.
 */
app.post('/api/session/logout', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;

    // Flush elapsed seconds since last heartbeat before closing session so partial intervals are never lost
    const activeSession = await get(`
      SELECT id, active_seconds, COALESCE(workstation_seconds, 0) AS workstation_seconds,
             COALESCE(external_work_seconds, 0) AS external_work_seconds, active_task_id,
             CAST(strftime('%s', 'now') - strftime('%s', last_heartbeat) AS INTEGER) AS delta_seconds
      FROM activity_logs
      WHERE candidate_id = ? AND status = 'active'
      ORDER BY id DESC
      LIMIT 1
    `, [candidate.id]);

    if (activeSession) {
      const flushDelta = Math.min(Math.max(0, activeSession.delta_seconds || 0), 60);
      await run(
        `UPDATE activity_logs
         SET active_seconds = active_seconds + ?,
             workstation_seconds = workstation_seconds + ?,
             status = 'closed',
             last_heartbeat = CURRENT_TIMESTAMP
         WHERE id = ?`,
        [flushDelta, flushDelta, activeSession.id]
      );
    }

    await run('UPDATE candidates SET is_online = 0 WHERE id = ?', [candidate.id]);
    await run(
      "UPDATE activity_logs SET status = 'closed', last_heartbeat = CURRENT_TIMESTAMP WHERE candidate_id = ? AND status IN ('active', 'idle')",
      [candidate.id]
    );

    await logAudit(candidate.id, 'CANDIDATE_LOGOUT', {
      ip: req.ip || req.socket.remoteAddress,
      reason: (req.body && req.body.reason) ? String(req.body.reason).substring(0, 60) : 'manual'
    });

    await sendAlert(
      'Workstation Session Ended',
      `**${candidate.name}** logged out of TOMOS Engineering Workstation`,
      'info',
      [
        { name: 'Candidate', value: candidate.name, inline: true },
        { name: 'Status', value: 'offline', inline: true }
      ]
    );

    res.status(200).json({
      message: 'Workstation session successfully closed.'
    });
  } catch (err) {
    console.error('[ERROR] [Session::Logout]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

// ============================================================================
// Candidate Token Self-Provisioning & Security Governance
// ============================================================================

/**
 * POST /api/candidate/custom-token (Candidate Auth)
 * Allows candidate to configure or rotate their personal access key.
 * Persistent: Saved in database and used for all subsequent logins.
 * Rotation policy: 60-second cooldown between key rotations (CWE-799).
 */
app.post('/api/candidate/custom-token', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;

    // Anti-spam rotation cooldown guard (60 seconds)
    const lastChange = tokenChangeCooldownMap.get(candidate.id);
    if (lastChange && (Date.now() - lastChange) < TOKEN_CHANGE_COOLDOWN_MS) {
      const waitSec = Math.ceil((TOKEN_CHANGE_COOLDOWN_MS - (Date.now() - lastChange)) / 1000);
      return res.status(429).json({
        error: 'Too Many Requests',
        message: `Please wait ${waitSec} second(s) before rotating your key again.`
      });
    }

    // Accept token under any common parameter name to guarantee client compatibility
    const rawToken = req.body.token || req.body.custom_token || req.body.customToken || req.body.new_token || req.body.key;

    if (!rawToken || typeof rawToken !== 'string') {
      return res.status(400).json({
        error: 'Validation Error',
        message: 'Personal access key is required.'
      });
    }

    const newKey = rawToken.trim();

    // NIST SP 800-63B & CIS benchmark: Minimum 12 characters for enterprise access credentials
    if (newKey.length < 12) {
      await logAudit(candidate.id, 'CANDIDATE_WEAK_TOKEN_REJECTED', {
        reason: 'length_under_12',
        ip: req.ip || req.socket.remoteAddress
      });
      return res.status(400).json({
        error: 'Validation Error',
        message: 'Personal access key must be at least 12 characters long for cybersecurity compliance.'
      });
    }

    // Reject trivially predictable patterns
    const WEAK_PATTERNS = [
      /^(.)\1+$/, // All same character (e.g. 'aaaaaaaaaaaa')
      /^(password|admin|letmein|access|tomos|swarmsec|qwerty|123456)/i
    ];
    if (WEAK_PATTERNS.some(p => p.test(newKey))) {
      await logAudit(candidate.id, 'CANDIDATE_WEAK_TOKEN_REJECTED', {
        reason: 'predictable_pattern',
        ip: req.ip || req.socket.remoteAddress
      });
      return res.status(400).json({
        error: 'Validation Error',
        message: 'Access key is too predictable. Please use a unique mix of letters, numbers, and symbols.'
      });
    }

    // Verify uniqueness across all candidates
    const inUse = await get(
      'SELECT id FROM candidates WHERE (access_token = ? OR (COALESCE(custom_token_set, 0) = 0 AND default_token = ?)) AND id != ?',
      [newKey, newKey, candidate.id]
    );
    if (inUse) {
      return res.status(409).json({
        error: 'Conflict',
        message: 'This access key is already registered. Please choose a different unique key.'
      });
    }

    const entropy = evaluateTokenEntropy(newKey);

    await run(`
      UPDATE candidates 
      SET access_token = ?, 
          custom_token_set = 1, 
          must_change_token = 0,
          custom_token_created_at = CURRENT_TIMESTAMP, 
          token_entropy_score = ?, 
          token_reset_requested = 0, 
          token_reset_reason = NULL 
      WHERE id = ?
    `, [newKey, entropy.details, candidate.id]);

    tokenChangeCooldownMap.set(candidate.id, Date.now());

    await logAudit(candidate.id, 'CANDIDATE_CUSTOM_TOKEN_PROVISIONED', {
      entropy: entropy.score,
      bits: entropy.entropy_bits,
      length: entropy.length
    });

    await sendAlert(
      'Candidate Configured Custom Key',
      `Candidate **${candidate.name}** updated their access token (Entropy: ${entropy.score}, ${entropy.entropy_bits} bits)`,
      'info',
      [
        { name: 'Candidate', value: candidate.name, inline: true },
        { name: 'Entropy Rating', value: entropy.score, inline: true },
        { name: 'Bit Strength', value: `${entropy.entropy_bits} bits`, inline: true }
      ]
    );

    res.status(200).json({
      message: 'Personal access key saved successfully. Use this key for all future logins.',
      token: newKey,
      custom_token_set: 1,
      must_change_token: 0,
      entropy,
      entropy_score: entropy.score
    });
  } catch (err) {
    console.error('[ERROR] [Candidate::CustomToken]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/candidate/request-token-reset (Candidate Auth)
 * Logged-in candidate requests admin assistance to reset / rotate their locked token.
 */
app.post('/api/candidate/request-token-reset', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;
    const { reason } = req.body;

    await run(`
      UPDATE candidates 
      SET token_reset_requested = 1, 
          token_reset_reason = ? 
      WHERE id = ?
    `, [reason ? String(reason).trim() : 'Candidate requested token reset assistance', candidate.id]);

    await logAudit(candidate.id, 'CANDIDATE_TOKEN_RESET_REQUESTED', {
      reason: reason || 'General reset'
    });

    await sendAlert(
      '⚠️ Token Reset Requested',
      `Candidate **${candidate.name}** has requested a token reset.\n**Reason:** ${reason || 'No explanation provided.'}`,
      'warning',
      [
        { name: 'Candidate ID', value: String(candidate.id), inline: true },
        { name: 'Candidate Name', value: candidate.name, inline: true },
        { name: 'Current Role', value: candidate.role.toUpperCase(), inline: true }
      ]
    );

    res.json({ message: 'Token reset request delivered to lead governance administrators.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/auth/request-token-reset (Unauthenticated Ingress)
 * Allows forgotten or locked-out candidates to file a reset request from the login screen.
 */
app.post('/api/auth/request-token-reset', async (req, res) => {
  try {
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    if (checkRateLimit(`reset:${clientIp}`, 5, 15 * 60 * 1000)) {
      return res.status(429).json({
        error: 'Too Many Requests',
        message: 'Too many reset requests from this address. Please wait 15 minutes.'
      });
    }
    const { candidate_identifier, reason } = req.body;
    if (!candidate_identifier || typeof candidate_identifier !== 'string' || !candidate_identifier.trim()) {
      return res.status(400).json({ error: 'Validation Error', message: 'Candidate identifier (name or ID) is required.' });
    }

    const ident = candidate_identifier.trim();
    if (file_url && !isSafeUrl(file_url)) {
      return res.status(400).json({ error: 'Security Validation Error', message: 'Invalid attachment URL scheme.' });
    }

    let candidate = null;

    if (/^\d+$/.test(ident)) {
      candidate = await get('SELECT id, name, role FROM candidates WHERE id = ?', [parseInt(ident)]);
    }
    if (!candidate) {
      candidate = await get('SELECT id, name, role FROM candidates WHERE LOWER(TRIM(name)) = LOWER(?)', [ident]);
    }

    if (!candidate) {
      return res.status(200).json({
        message: 'If the provided candidate record matches our proving ground registry, your reset request has been logged for lead review.'
      });
    }

    await run(`
      UPDATE candidates 
      SET token_reset_requested = 1, 
          token_reset_reason = ? 
      WHERE id = ?
    `, [reason ? String(reason).trim() : 'External reset request via ingress screen', candidate.id]);

    await logAudit(candidate.id, 'CANDIDATE_TOKEN_RESET_REQUEST_INGRESS', {
      candidateName: candidate.name,
      reason: reason || null
    });

    await sendAlert(
      '⚠️ Ingress Token Reset Requested',
      `External token reset request submitted for **${candidate.name}** (Candidate #${candidate.id})\n**Reason:** ${reason || 'Candidate reported forgotten/lost token.'}`,
      'warning',
      [
        { name: 'Candidate', value: candidate.name, inline: true },
        { name: 'Candidate ID', value: String(candidate.id), inline: true }
      ]
    );

    res.status(200).json({
      message: 'Token reset request logged successfully. Contact your lead engineer for verification.'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/admin/candidates/:id/reset-token (Admin Only)
 * Allows administrator to unlock candidate for self-creation or assign a fresh token.
 */
app.post('/api/admin/candidates/:id/reset-token', requireAdmin, async (req, res) => {
  try {
    const candidateId = req.params.id;
    const { action, custom_new_token } = req.body;

    const candidate = await get('SELECT * FROM candidates WHERE id = ?', [candidateId]);
    if (!candidate) {
      return res.status(404).json({ error: 'Not Found', message: `Candidate ID ${candidateId} not found.` });
    }

    if (action === 'unlock_self_gen') {
      await run(`
        UPDATE candidates 
        SET custom_token_set = 0, 
            token_reset_requested = 0, 
            token_reset_reason = NULL 
        WHERE id = ?
      `, [candidateId]);

      await logAudit(candidateId, 'ADMIN_UNLOCKED_CANDIDATE_TOKEN_GENERATION', {
        adminAction: 'unlock_self_gen'
      });

      return res.json({
        message: `Candidate ${candidate.name} has been unlocked. They can now configure a new custom access key on their workstation.`,
        candidate: { ...candidate, custom_token_set: 0, token_reset_requested: 0 }
      });
    }

    const newToken = custom_new_token && custom_new_token.trim().length >= 12
      ? custom_new_token.trim()
      : crypto.randomBytes(16).toString('hex');

    const entropy = evaluateTokenEntropy(newToken);

    await run(`
      UPDATE candidates 
      SET access_token = ?, 
          default_token = ?, 
          custom_token_set = 0, 
          token_reset_requested = 0, 
          token_reset_reason = NULL, 
          token_entropy_score = ? 
      WHERE id = ?
    `, [newToken, newToken, entropy.details, candidateId]);

    await logAudit(candidateId, 'ADMIN_RESET_CANDIDATE_TOKEN', {
      adminAction: 'issue_new_token',
      entropy: entropy.score
    });

    res.json({
      message: `Token reset complete for ${candidate.name}. New credential generated and candidate unlocked for self-rotation.`,
      new_token: newToken,
      entropy: entropy.details
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// Task Lifecycle Governance
// ============================================================================

/**
 * POST /api/tasks (Admin Only)
 * Creates and assigns a new task with a strict governance deadline.
 */
app.post('/api/tasks', requireAdmin, async (req, res) => {
  try {
    const { title, description, assigned_to, deadline, priority, category, file_url, file_name, file_size } = req.body;

    if (!title || typeof title !== 'string' || !title.trim()) {
      return res.status(400).json({ error: 'Validation Error', message: 'Task title is required.' });
    }

    if (!deadline || isNaN(Date.parse(deadline))) {
      return res.status(400).json({
        error: 'Validation Error',
        message: 'Valid deadline (ISO format or parseable date string) is required.'
      });
    }

    const taskPriority = ['critical', 'high', 'medium', 'low'].includes(priority) ? priority : 'medium';
    const taskCategory = category && typeof category === 'string' && category.trim() ? category.trim() : 'general';

    if (file_url && !isSafeUrl(file_url)) {
      return res.status(400).json({ error: 'Security Validation Error', message: 'Invalid attachment URL scheme.' });
    }

    let candidate = null;
    if (assigned_to) {
      candidate = await get('SELECT id, name, role FROM candidates WHERE id = ?', [assigned_to]);
      if (!candidate) {
        return res.status(404).json({ error: 'Not Found', message: `Candidate ID ${assigned_to} does not exist.` });
      }
    }

    const result = await run(`
      INSERT INTO tasks (title, description, assigned_to, deadline, status, priority, task_category, file_url, file_name, file_size)
      VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)
    `, [
      title.trim(),
      description ? description.trim() : null,
      assigned_to || null,
      deadline,
      taskPriority,
      taskCategory,
      file_url || null,
      file_name || null,
      file_size ? parseInt(file_size) : null
    ]);

    await logAudit(assigned_to || null, 'ADMIN_TASK_CREATED', {
      taskId: result.lastID,
      title: title.trim(),
      deadline,
      priority: taskPriority,
      category: taskCategory,
      hasAttachment: !!file_url
    });

    // In-app notification for candidate
    if (assigned_to) {
      const attachmentNote = file_name ? ` (Spec uploaded: ${file_name})` : '';
      const taskTitle = 'New Governance Task Assigned';
      const taskMsg = `Task "${title.trim()}"${attachmentNote} has been assigned to you. Deadline: ${new Date(deadline).toLocaleString()}`;
      const taskNotifType = taskPriority === 'critical' ? 'urgent' : 'info';
      await createNotification(assigned_to, taskTitle, taskMsg, taskNotifType);
    }

    // Alert lead channel via Discord (if enabled)
    const candidateLabel = candidate ? candidate.name : 'Unassigned';
    await sendAlert(
      'New Governance Task Assigned',
      `New Task Assigned to **${candidateLabel}**: **${title.trim()}** (Priority: ${taskPriority.toUpperCase()}, Deadline: ${deadline})`,
      taskPriority === 'critical' ? 'danger' : 'warning',
      [
        { name: 'Task ID', value: String(result.lastID), inline: true },
        { name: 'Assigned To', value: candidateLabel, inline: true },
        { name: 'Priority', value: taskPriority.toUpperCase(), inline: true },
        { name: 'Deadline', value: String(deadline), inline: true }
      ]
    );

    const createdTask = await get('SELECT * FROM tasks WHERE id = ?', [result.lastID]);
    res.status(201).json({
      message: 'Task assigned successfully.',
      task: createdTask
    });
  } catch (err) {
    console.error('[ERROR] [Tasks::Create]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * DELETE /api/tasks/:id (Admin Only)
 * Deletes obsolete or unneeded task and unbinds active tracking sessions.
 */
app.delete('/api/tasks/:id', requireAdmin, async (req, res) => {
  try {
    const taskId = req.params.id;
    const task = await get('SELECT * FROM tasks WHERE id = ?', [taskId]);
    if (!task) {
      return res.status(404).json({ error: 'Not Found', message: `Task ID ${taskId} not found.` });
    }

    // Clear active_task_id in activity_logs if any candidate is currently clocked in
    await run('UPDATE activity_logs SET active_task_id = NULL WHERE active_task_id = ?', [taskId]);

    // Unlink task_id in work_logs
    await run('UPDATE work_logs SET task_id = NULL WHERE task_id = ?', [taskId]);

    // Delete the task
    await run('DELETE FROM tasks WHERE id = ?', [taskId]);

    await logAudit(task.assigned_to, 'ADMIN_TASK_DELETED', {
      taskId: task.id,
      title: task.title
    });

    res.json({
      message: `Deliverable #${task.id} ("${task.title}") deleted successfully.`,
      deleted_id: task.id
    });
  } catch (err) {
    console.error('[ERROR] [Tasks::Delete]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/candidate/tasks (Candidate Auth)
 * Returns all governance tasks assigned to the authenticated candidate with computed is_overdue.
 */
app.get('/api/candidate/tasks', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;

    const tasks = await all(
      'SELECT * FROM tasks WHERE assigned_to = ? ORDER BY deadline ASC',
      [candidate.id]
    );

    const now = new Date();
    const enrichedTasks = tasks.map(t => {
      const isOverdue = t.status !== 'completed' && new Date(t.deadline) < now;
      let effectiveStatus = t.status;
      if (isOverdue && t.status !== 'completed') {
        effectiveStatus = 'overdue';
      }
      return {
        ...t,
        status: effectiveStatus,
        is_overdue: isOverdue
      };
    });

    res.json({
      total: enrichedTasks.length,
      candidate: {
        id: candidate.id,
        name: candidate.name,
        role: candidate.role,
        custom_token_set: candidate.custom_token_set,
        token_reset_requested: candidate.token_reset_requested,
        token_entropy_score: candidate.token_entropy_score,
        governance_status: candidate.governance_status || 'active',
        exit_reason: candidate.exit_reason || null,
        exit_timestamp: candidate.exit_timestamp || null,
        do326a_track: candidate.do326a_track || 'Distroless Docker Infrastructure',
        target_repo_path: candidate.target_repo_path || 'infra/docker/Dockerfile.gateway',
        github_username: candidate.github_username || '',
        failsafe_active: candidate.failsafe_active || 0
      },
      tasks: enrichedTasks
    });
  } catch (err) {
    console.error('[ERROR] [Candidate::Tasks]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/tasks/:id/submit (Candidate Auth)
 * Submits work artifact URL for review with automated anti-plagiarism duplicate detection.
 */
app.post('/api/tasks/:id/submit', requireCandidate, async (req, res) => {
  try {
    const taskId = req.params.id;
    const { submission_url, notes, submission_file_url, submission_file_name } = req.body;
    const candidate = req.candidate;

    const trimmedUrl = (submission_url && typeof submission_url === 'string') ? submission_url.trim() : null;
    const trimmedFileUrl = (submission_file_url && typeof submission_file_url === 'string') ? submission_file_url.trim() : null;

    if (!trimmedUrl && !trimmedFileUrl) {
      return res.status(400).json({ error: 'Validation Error', message: 'Either an artifact repository URL or an attached deliverable file is required.' });
    }

    const task = await get('SELECT * FROM tasks WHERE id = ?', [taskId]);

    if (!task) {
      return res.status(404).json({ error: 'Not Found', message: 'Task not found.' });
    }

    if (task.assigned_to !== candidate.id) {
      return res.status(403).json({ error: 'Forbidden', message: 'You are not assigned to this task.' });
    }

    if (task.status === 'completed') {
      return res.status(400).json({ error: 'Bad Request', message: 'Completed deliverables cannot be re-submitted.' });
    }

    if (trimmedUrl && !isSafeUrl(trimmedUrl)) {
      return res.status(400).json({ error: 'Security Validation Error', message: 'Submission URL must start with http:// or https://.' });
    }
    if (trimmedFileUrl && !isSafeUrl(trimmedFileUrl)) {
      return res.status(400).json({ error: 'Security Validation Error', message: 'Attachment URL must start with /uploads/ or https://.' });
    }

    if (trimmedUrl) {
      // Plagiarism Guard: Prevent two candidates from submitting the same GitHub / repository URL
      const duplicate = await get(
        "SELECT id, assigned_to, title FROM tasks WHERE LOWER(TRIM(submission_url)) = LOWER(?) AND id != ? AND status IN ('submitted', 'completed')",
        [trimmedUrl, taskId]
      );

      if (duplicate && duplicate.assigned_to !== candidate.id) {
        return res.status(400).json({
          error: 'Duplicate Artifact Rejected',
          message: `Plagiarism Guard: This repository/PR artifact URL has already been submitted for deliverable #${duplicate.id} ("${duplicate.title}"). Duplicate submissions are rejected.`
        });
      }
    }

    await run(`
      UPDATE tasks 
      SET submission_url = ?, 
          submission_notes = ?, 
          submission_file_url = ?, 
          submission_file_name = ?, 
          status = 'submitted' 
      WHERE id = ?
    `, [trimmedUrl, notes || null, trimmedFileUrl, submission_file_name || null, taskId]);

    await logAudit(candidate.id, 'TASK_SUBMITTED_FOR_REVIEW', {
      taskId,
      title: task.title,
      submission_url: trimmedUrl,
      submission_file_url: trimmedFileUrl,
      notes: notes || null
    });

    await sendAlert(
      'Task Submitted for Review',
      `Task Submitted for Review: **${task.title}** by **${candidate.name}**`,
      'info',
      [
        { name: 'Task ID', value: String(taskId), inline: true },
        { name: 'Candidate', value: candidate.name, inline: true },
        { name: 'Artifact URL', value: trimmedUrl || 'Attached File', inline: false },
        { name: 'Deliverable File', value: submission_file_name || 'None', inline: true },
        { name: 'Notes', value: notes || 'None provided', inline: false }
      ]
    );

    const updatedTask = await get('SELECT * FROM tasks WHERE id = ?', [taskId]);
    res.json({
      message: 'Task submitted for lead review.',
      task: updatedTask
    });
  } catch (err) {
    console.error('[ERROR] [Tasks::Submit]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * PATCH /api/admin/tasks/:id/archive (Admin Only)
 * Toggles task archival for permanent historical retention.
 */
app.patch('/api/admin/tasks/:id/archive', requireAdmin, async (req, res) => {
  try {
    const taskId = req.params.id;
    const task = await get('SELECT * FROM tasks WHERE id = ?', [taskId]);
    if (!task) return res.status(404).json({ error: 'Not Found', message: 'Task not found.' });

    const newArchived = task.is_archived === 1 ? 0 : 1;
    await run('UPDATE tasks SET is_archived = ? WHERE id = ?', [newArchived, taskId]);
    await logAudit(task.assigned_to, 'TASK_ARCHIVE_TOGGLED', { taskId, is_archived: newArchived });

    res.json({ message: newArchived ? 'Task archived to historical records.' : 'Task unarchived.', is_archived: newArchived });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * PATCH /api/admin/tasks/:id/assign (Admin Only)
 * Assigns or reassigns an unassigned or active task to another candidate (or vacates it).
 */
app.patch('/api/admin/tasks/:id/assign', requireAdmin, async (req, res) => {
  try {
    const taskId = parseInt(req.params.id, 10);
    const { assigned_to, deadline } = req.body;

    const task = await get('SELECT * FROM tasks WHERE id = ?', [taskId]);
    if (!task) {
      return res.status(404).json({ error: 'Not Found', message: 'Task not found.' });
    }

    let targetCandidate = null;
    let newAssignedTo = null;

    if (assigned_to !== null && assigned_to !== undefined && assigned_to !== '' && assigned_to !== 'unassigned') {
      const parsedCandId = parseInt(assigned_to, 10);
      targetCandidate = await get('SELECT id, name, role FROM candidates WHERE id = ?', [parsedCandId]);
      if (!targetCandidate) {
        return res.status(400).json({ error: 'Validation Error', message: `Target candidate #${assigned_to} does not exist.` });
      }
      newAssignedTo = targetCandidate.id;
    }

    let updatedDeadline = task.deadline;
    if (deadline && !isNaN(new Date(deadline).getTime())) {
      updatedDeadline = new Date(deadline).toISOString();
    }

    const newStatus = task.status === 'completed' ? 'completed' : 'pending';
    const nextHandoverStatus = newAssignedTo
      ? (task.handover_from ? 'reassigned' : 'assigned')
      : 'vacated';
    const preservedHandoverFrom = newAssignedTo
      ? task.handover_from
      : (task.handover_from || (task.assigned_to ? `Seat #${task.assigned_to} (unassigned)` : null));

    await run(`
      UPDATE tasks 
      SET assigned_to = ?, 
          deadline = ?,
          status = ?,
          handover_from = ?,
          handover_status = ?
      WHERE id = ?
    `, [newAssignedTo, updatedDeadline, newStatus, preservedHandoverFrom, nextHandoverStatus, taskId]);

    if (newAssignedTo) {
      await createNotification(
        newAssignedTo,
        'Engineering Deliverable Reassigned',
        `Task "${task.title}" has been assigned to your workstation. Deadline: ${updatedDeadline}.`,
        'info'
      );
    }

    await logAudit(newAssignedTo, 'ADMIN_TASK_REASSIGNED', {
      taskId,
      previousAssignee: task.assigned_to,
      newAssignee: newAssignedTo,
      newAssigneeName: targetCandidate ? targetCandidate.name : 'Unassigned',
      deadline: updatedDeadline
    });

    res.json({
      success: true,
      message: newAssignedTo
        ? `Task #${taskId} successfully reassigned to ${targetCandidate.name}.`
        : `Task #${taskId} is now unassigned.`,
      task_id: taskId,
      assigned_to: newAssignedTo,
      deadline: updatedDeadline
    });
  } catch (err) {
    console.error('[ERROR] [Admin::ReassignTask]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * PATCH /api/admin/tickets/:id/archive (Admin Only)
 * Toggles ticket archival for permanent historical retention.
 */
app.patch('/api/admin/tickets/:id/archive', requireAdmin, async (req, res) => {
  try {
    const ticketId = req.params.id;
    const ticket = await get('SELECT * FROM tickets WHERE id = ?', [ticketId]);
    if (!ticket) return res.status(404).json({ error: 'Not Found', message: 'Ticket not found.' });

    const newArchived = ticket.is_archived === 1 ? 0 : 1;
    await run('UPDATE tickets SET is_archived = ? WHERE id = ?', [newArchived, ticketId]);
    await logAudit(ticket.candidate_id, 'TICKET_ARCHIVE_TOGGLED', { ticketId, is_archived: newArchived });

    res.json({ message: newArchived ? 'Ticket archived to historical records.' : 'Ticket unarchived.', is_archived: newArchived });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * PATCH /api/tasks/:id/review (Admin Only)
 * Review submitted task with multi-criteria rubric evaluation and 0-100 scoring.
 */
app.patch('/api/tasks/:id/review', requireAdmin, async (req, res) => {
  try {
    const taskId = req.params.id;
    const { status, feedback, score, rubric } = req.body;

    if (!['completed', 'in_progress'].includes(status)) {
      return res.status(400).json({
        error: 'Validation Error',
        message: "Status must be either 'completed' or 'in_progress'."
      });
    }

    const task = await get(`
      SELECT t.*, c.name AS candidate_name 
      FROM tasks t 
      LEFT JOIN candidates c ON t.assigned_to = c.id 
      WHERE t.id = ?
    `, [taskId]);

    if (!task) {
      return res.status(404).json({ error: 'Not Found', message: 'Task not found.' });
    }

    let finalScore = null;
    let finalGrade = null;
    let rubricStr = null;

    if (status === 'completed') {
      if (score !== undefined && score !== null && !isNaN(parseInt(score, 10))) {
        finalScore = Math.max(0, Math.min(100, parseInt(score, 10)));
        if (finalScore >= 90) finalGrade = 'A+';
        else if (finalScore >= 80) finalGrade = 'A';
        else if (finalScore >= 70) finalGrade = 'B';
        else if (finalScore >= 60) finalGrade = 'C';
        else finalGrade = 'F';
      }
      if (rubric && typeof rubric === 'object') {
        rubricStr = JSON.stringify(rubric);
      } else if (typeof rubric === 'string') {
        rubricStr = rubric;
      }
    }

    await run(`
      UPDATE tasks 
      SET status = ?, 
          score = ?, 
          grade = ?, 
          rubric_breakdown = ?, 
          review_feedback = ? 
      WHERE id = ?
    `, [status, finalScore, finalGrade, rubricStr, feedback || null, taskId]);

    await logAudit(task.assigned_to, 'TASK_REVIEW_DECISION', {
      taskId,
      status,
      score: finalScore,
      grade: finalGrade,
      feedback: feedback || null
    });

    const isCompleted = status === 'completed';

    // In-app notification for candidate with evaluation scorecard
    if (task.assigned_to) {
      const gradeText = finalGrade ? ` · Grade: ${finalGrade} (${finalScore}/100)` : '';
      await createNotification(
        task.assigned_to,
        isCompleted ? 'Deliverable Evaluated & Approved' : 'Task Revision Requested',
        `Task "${task.title}" updated to ${status.toUpperCase()}${gradeText}. Remarks: ${feedback || 'No remarks provided.'}`,
        isCompleted ? 'success' : 'warning'
      );
    }

    const alertTitle = isCompleted ? 'Task Review: Completed / Approved' : 'Task Review: Needs Revision';
    const alertColor = isCompleted ? 'success' : 'danger';

    await sendAlert(
      alertTitle,
      `Task **"${task.title}"** assigned to **${task.candidate_name || 'Unassigned'}** was updated to **${status.toUpperCase()}**${finalGrade ? ` (Score: ${finalScore}/100, Grade: ${finalGrade})` : ''}.`,
      alertColor,
      [
        { name: 'Task ID', value: String(taskId), inline: true },
        { name: 'Status', value: status.toUpperCase(), inline: true },
        { name: 'Score / Grade', value: finalScore !== null ? `${finalScore}/100 (${finalGrade})` : 'Unscored', inline: true },
        { name: 'Lead Feedback', value: feedback || 'No additional remarks.', inline: false }
      ]
    );

    const updatedTask = await get('SELECT * FROM tasks WHERE id = ?', [taskId]);
    res.json({
      message: `Task status updated to ${status}.`,
      task: updatedTask
    });
  } catch (err) {
    console.error('[ERROR] [Tasks::Review]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/candidate/scorecard (Candidate Auth)
 * Returns the candidate's personal performance scorecard, cumulative GPA, and rubric ratings.
 */
app.get('/api/candidate/scorecard', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;

    const evaluatedTasks = await all(`
      SELECT id, title, description, deadline, status, score, grade, rubric_breakdown, review_feedback, created_at
      FROM tasks 
      WHERE assigned_to = ? AND status = 'completed' AND score IS NOT NULL
      ORDER BY id DESC
    `, [candidate.id]);

    const stats = await get(`
      SELECT 
        COUNT(*) AS total_tasks,
        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_tasks,
        SUM(CASE WHEN status = 'submitted' THEN 1 ELSE 0 END) AS submitted_tasks,
        ROUND(AVG(score), 1) AS avg_score
      FROM tasks 
      WHERE assigned_to = ?
    `, [candidate.id]);

    const avgScore = stats.avg_score || 0;
    let overallGrade = 'N/A';
    if (evaluatedTasks.length > 0) {
      if (avgScore >= 90) overallGrade = 'A+';
      else if (avgScore >= 80) overallGrade = 'A';
      else if (avgScore >= 70) overallGrade = 'B';
      else if (avgScore >= 60) overallGrade = 'C';
      else overallGrade = 'F';
    }

    res.json({
      candidate: { id: candidate.id, name: candidate.name, role: candidate.role },
      total_assigned: stats.total_tasks || 0,
      completed_count: stats.completed_tasks || 0,
      submitted_count: stats.submitted_tasks || 0,
      cumulative_score: avgScore,
      overall_grade: overallGrade,
      evaluated_tasks: evaluatedTasks
    });
  } catch (err) {
    console.error('[ERROR] [Candidate::Scorecard]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/admin/export/candidates-csv (Admin Only)
 * Generates and streams an executive CSV report of candidate performance, telemetry, and scores.
 */
app.get('/api/admin/export/candidates-csv', requireAdmin, async (req, res) => {
  try {
    const candidates = await all(`
      SELECT 
        c.id,
        c.name,
        c.role,
        c.access_token,
        c.default_token,
        c.custom_token_set,
        c.custom_token_created_at,
        c.token_reset_requested,
        c.token_reset_reason,
        c.token_entropy_score,
        c.governance_status,
        c.exit_reason,
        c.exit_timestamp,
        c.do326a_track,
        c.target_repo_path,
        c.github_username,
        c.failsafe_active,
        c.is_online,
        c.created_at,
        COALESCE(SUM(al.active_seconds), 0) AS total_active_seconds,
        COALESCE(SUM(al.workstation_seconds), 0) AS workstation_seconds,
        COALESCE(SUM(al.external_work_seconds), 0) AS external_work_seconds,
        COALESCE(SUM(al.idle_seconds), 0) AS idle_seconds,
        (SELECT COUNT(*) FROM tasks t WHERE t.assigned_to = c.id) AS assigned_tasks_count,
        (SELECT COUNT(*) FROM tasks t WHERE t.assigned_to = c.id AND t.status = 'completed') AS completed_tasks_count,
        ROUND((SELECT AVG(score) FROM tasks WHERE assigned_to = c.id AND status = 'completed' AND score IS NOT NULL), 1) AS avg_score
      FROM candidates c
      LEFT JOIN activity_logs al ON c.id = al.candidate_id
      GROUP BY c.id
      ORDER BY c.id ASC;
    `);

    let csv = 'Candidate ID,Name,Position,Status,Total Active Hours,External Work Hours,Workstation Hours,Idle Hours,Focus Rate %,Assigned Tasks,Completed Tasks,Avg Score,Overall Grade,Token,Registered At\r\n';

    for (const c of candidates) {
      const totalSec = (c.total_active_seconds || 0) + (c.idle_seconds || 0);
      const activeHrs = (c.total_active_seconds / 3600).toFixed(2);
      const extHrs = (c.external_work_seconds / 3600).toFixed(2);
      const workHrs = (c.workstation_seconds / 3600).toFixed(2);
      const idleHrs = (c.idle_seconds / 3600).toFixed(2);
      const focusRate = totalSec > 0 ? Math.round((c.total_active_seconds / totalSec) * 100) : (c.is_online ? 100 : 0);
      const score = c.avg_score !== null ? c.avg_score : 'N/A';
      let grade = 'N/A';
      if (c.avg_score !== null) {
        if (c.avg_score >= 90) grade = 'A+';
        else if (c.avg_score >= 80) grade = 'A';
        else if (c.avg_score >= 70) grade = 'B';
        else if (c.avg_score >= 60) grade = 'C';
        else grade = 'F';
      }
      const onlineStatus = c.is_online === 1 ? 'Online' : 'Offline';
      const maskedToken = c.access_token ? `${String(c.access_token).substring(0, 6)}...REDACTED` : 'UNSET';

      csv += [
        csvEscape(c.id),
        csvEscape(c.name),
        csvEscape(c.role),
        csvEscape(onlineStatus),
        activeHrs,
        extHrs,
        workHrs,
        idleHrs,
        `${focusRate}%`,
        c.assigned_tasks_count,
        c.completed_tasks_count,
        csvEscape(score),
        csvEscape(grade),
        csvEscape(maskedToken),
        csvEscape(c.created_at)
      ].join(',') + '\r\n';
    }

    await logAudit(null, 'ADMIN_CSV_EXPORTED', {
      candidateCount: candidates.length,
      ip: req.ip || req.socket.remoteAddress
    });

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="tomos_executive_report_${new Date().toISOString().slice(0, 10)}.csv"`);
    res.send(csv);
  } catch (err) {
    console.error('[ERROR] [Admin::ExportCSV]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: safeClientErrorMessage(err) });
  }
});

function escapeXmlHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildDateFilter(colExpr, startBound, endBound, params) {
  const clauses = [];
  if (startBound) {
    clauses.push(`datetime(${colExpr}) >= datetime(?)`);
    params.push(startBound);
  }
  if (endBound) {
    clauses.push(`datetime(${colExpr}) <= datetime(?)`);
    params.push(endBound);
  }
  return clauses.length ? clauses.join(' AND ') : '1=1';
}

function buildExcelWorksheetXml(sheetName, headers, rows) {
  const safeName = String(sheetName).replace(/[\\/?*[\]:]/g, '').substring(0, 31) || 'Sheet';
  let xml = `  <Worksheet ss:Name="${escapeXmlHtml(safeName)}">\n    <Table>\n      <Row ss:StyleID="Header">\n`;
  for (const h of headers) {
    xml += `        <Cell><Data ss:Type="String">${escapeXmlHtml(h)}</Data></Cell>\n`;
  }
  xml += `      </Row>\n`;
  for (const row of rows) {
    xml += `      <Row>\n`;
    for (const cell of row) {
      if (typeof cell === 'number' && Number.isFinite(cell)) {
        xml += `        <Cell><Data ss:Type="Number">${cell}</Data></Cell>\n`;
      } else {
        let str = cell === null || cell === undefined ? '' : String(cell);
        if (/^[=+\-@\t\r]/.test(str)) str = `'${str}`;
        xml += `        <Cell><Data ss:Type="String">${escapeXmlHtml(str)}</Data></Cell>\n`;
      }
    }
    xml += `      </Row>\n`;
  }
  xml += `    </Table>\n  </Worksheet>\n`;
  return xml;
}

/**
 * POST /api/admin/export/report (Admin Only)
 * Generates full or custom filtered reports up to a specific date / date range
 * in Excel (.xls), Word (.doc), CSV (.csv), or JSON (for PDF rendering).
 */
app.post('/api/admin/export/report', requireAdmin, async (req, res) => {
  try {
    const {
      format = 'excel',
      start_date = null,
      end_date = null,
      candidate_ids = 'all',
      sections = ['cohort', 'tasks', 'work_logs', 'tickets', 'pipeline', 'audit'],
      report_title = 'TOMOS Corporation Swarm-Sec Governance Report'
    } = req.body || {};

    const validFormats = ['excel', 'word', 'csv', 'json'];
    const outFormat = validFormats.includes(String(format).toLowerCase()) ? String(format).toLowerCase() : 'excel';

    const startBound = start_date && /^\d{4}-\d{2}-\d{2}/.test(String(start_date))
      ? `${String(start_date).slice(0, 10)} 00:00:00`
      : null;
    const endBound = end_date && /^\d{4}-\d{2}-\d{2}/.test(String(end_date))
      ? `${String(end_date).slice(0, 10)} 23:59:59`
      : null;

    const selectedSections = Array.isArray(sections) && sections.length > 0
      ? sections
      : ['cohort', 'tasks', 'work_logs', 'tickets', 'pipeline', 'audit'];

    // Normalize candidate filter
    let candFilterIds = null;
    if (Array.isArray(candidate_ids) && candidate_ids.length > 0) {
      candFilterIds = candidate_ids.map(id => parseInt(id, 10)).filter(n => Number.isInteger(n) && n > 0);
      if (candFilterIds.length === 0) candFilterIds = null;
    }
    const candWhere = (col = 'id') => candFilterIds ? `${col} IN (${candFilterIds.join(',')})` : '1=1';

    const reportData = {
      meta: {
        title: String(report_title || 'TOMOS Corporation Swarm-Sec Governance Report').substring(0, 120),
        generated_at: new Date().toISOString(),
        start_date: start_date ? String(start_date).slice(0, 10) : 'Inception',
        end_date: end_date ? String(end_date).slice(0, 10) : new Date().toISOString().slice(0, 10),
        candidate_scope: candFilterIds ? `${candFilterIds.length} Selected Seat(s)` : 'Full Cohort',
        sections: selectedSections
      }
    };

    // 1. Cohort Overview & Focus Telemetry (scoped to date range for activity_logs & tasks)
    if (selectedSections.includes('cohort')) {
      const logParams = [];
      const logDateSql = buildDateFilter('al.session_start', startBound, endBound, logParams);
      const taskParams = [];
      const taskDateSql = buildDateFilter('t.created_at', startBound, endBound, taskParams);

      const candidates = await all(`
        SELECT 
          c.id, c.name, c.role, c.governance_status, c.do326a_track, c.target_repo_path, c.github_username,
          c.is_online, c.custom_token_set, c.token_entropy_score, c.created_at, c.last_login_at
        FROM candidates c
        WHERE ${candWhere('c.id')}
        ORDER BY c.id ASC
      `);

      const cohortRows = [];
      for (const c of candidates) {
        const alAgg = await get(
          `SELECT 
             COALESCE(SUM(al.active_seconds), 0) AS active_sec,
             COALESCE(SUM(al.workstation_seconds), 0) AS ws_sec,
             COALESCE(SUM(al.external_work_seconds), 0) AS ext_sec,
             COALESCE(SUM(al.idle_seconds), 0) AS idle_sec
           FROM activity_logs al
           WHERE al.candidate_id = ? AND ${logDateSql}`,
          [c.id, ...logParams]
        );
        const taskAgg = await get(
          `SELECT 
             COUNT(*) AS total_tasks,
             SUM(CASE WHEN t.status = 'completed' THEN 1 ELSE 0 END) AS completed_tasks,
             ROUND(AVG(CASE WHEN t.status = 'completed' AND t.score IS NOT NULL THEN t.score END), 1) AS avg_score
           FROM tasks t
           WHERE t.assigned_to = ? AND ${taskDateSql}`,
          [c.id, ...taskParams]
        );

        const activeSec = alAgg?.active_sec || 0;
        const idleSec = alAgg?.idle_sec || 0;
        const totalSec = activeSec + idleSec;
        const focusPct = totalSec > 0 ? Math.round((activeSec / totalSec) * 100) : 0;
        const avgScore = taskAgg?.avg_score ?? null;
        let grade = 'N/A';
        if (avgScore !== null) {
          if (avgScore >= 90) grade = 'A+';
          else if (avgScore >= 80) grade = 'A';
          else if (avgScore >= 70) grade = 'B';
          else if (avgScore >= 60) grade = 'C';
          else grade = 'F';
        }

        cohortRows.push({
          id: c.id,
          name: c.name,
          role: c.role,
          github_username: c.github_username || 'N/A',
          do326a_track: c.do326a_track || '',
          target_repo_path: c.target_repo_path || '',
          governance_status: c.governance_status || 'active',
          presence: c.is_online === 1 ? 'Online' : 'Offline',
          active_hours: Number((activeSec / 3600).toFixed(2)),
          workstation_hours: Number(((alAgg?.ws_sec || 0) / 3600).toFixed(2)),
          external_hours: Number(((alAgg?.ext_sec || 0) / 3600).toFixed(2)),
          idle_hours: Number((idleSec / 3600).toFixed(2)),
          focus_pct: focusPct,
          total_tasks: taskAgg?.total_tasks || 0,
          completed_tasks: taskAgg?.completed_tasks || 0,
          avg_score: avgScore !== null ? avgScore : 'N/A',
          overall_grade: grade,
          last_login_at: c.last_login_at || 'Never'
        });
      }
      reportData.cohort = cohortRows;
    }

    // 2. Tasks & Deliverables
    if (selectedSections.includes('tasks')) {
      const p = [];
      const dateSql = buildDateFilter('t.created_at', startBound, endBound, p);
      reportData.tasks = await all(
        `SELECT t.id, t.title, t.task_category, t.priority, t.status, t.score, t.grade, t.deadline,
                t.submission_url, t.review_feedback, t.created_at,
                COALESCE(c.name, 'Unassigned') AS candidate_name
         FROM tasks t
         LEFT JOIN candidates c ON t.assigned_to = c.id
         WHERE (${candFilterIds ? `t.assigned_to IN (${candFilterIds.join(',')})` : '1=1'}) AND ${dateSql}
         ORDER BY t.id DESC`,
        p
      );
    }

    // 3. Work Logs
    if (selectedSections.includes('work_logs')) {
      const p = [];
      const dateSql = buildDateFilter('wl.created_at', startBound, endBound, p);
      reportData.work_logs = await all(
        `SELECT wl.id, c.name AS candidate_name, wl.log_type, wl.task_id, wl.message, wl.created_at
         FROM work_logs wl
         JOIN candidates c ON wl.candidate_id = c.id
         WHERE ${candWhere('wl.candidate_id')} AND ${dateSql}
         ORDER BY wl.id DESC`,
        p
      );
    }

    // 4. Support & Escalation Tickets
    if (selectedSections.includes('tickets')) {
      const p = [];
      const dateSql = buildDateFilter('tk.created_at', startBound, endBound, p);
      reportData.tickets = await all(
        `SELECT tk.id, c.name AS candidate_name, tk.subject, tk.category, tk.priority, tk.status, tk.description, tk.admin_notes, tk.created_at
         FROM tickets tk
         JOIN candidates c ON tk.candidate_id = c.id
         WHERE ${candWhere('tk.candidate_id')} AND ${dateSql}
         ORDER BY tk.id DESC`,
        p
      );
    }

    // 5. CI / Pipeline Telemetry
    if (selectedSections.includes('pipeline')) {
      const p = [];
      const dateSql = buildDateFilter('pt.updated_at', startBound, endBound, p);
      reportData.pipeline = await all(
        `SELECT pt.id, pt.candidate_name, pt.pr_number, pt.pr_title, pt.branch, pt.target_path,
                pt.commit_sha, pt.path_guard_status, pt.ci_status, pt.pr_url, pt.updated_at
         FROM pipeline_telemetry pt
         WHERE (${candFilterIds ? `pt.candidate_id IN (${candFilterIds.join(',')})` : '1=1'}) AND ${dateSql}
         ORDER BY pt.id DESC`,
        p
      );
    }

    // 6. Immutable Security Audit Trail
    if (selectedSections.includes('audit')) {
      const p = [];
      const dateSql = buildDateFilter('a.timestamp', startBound, endBound, p);
      reportData.audit = await all(
        `SELECT a.id, COALESCE(c.name, 'System / Admin') AS actor, a.candidate_id, a.event_type, a.details, a.timestamp
         FROM audit_trail a
         LEFT JOIN candidates c ON a.candidate_id = c.id
         WHERE (${candFilterIds ? `(a.candidate_id IN (${candFilterIds.join(',')}) OR a.candidate_id IS NULL)` : '1=1'}) AND ${dateSql}
         ORDER BY a.id DESC`,
        p
      );
    }

    await logAudit(null, 'ADMIN_CUSTOM_REPORT_EXPORTED', {
      format: outFormat,
      startDate: reportData.meta.start_date,
      endDate: reportData.meta.end_date,
      sections: selectedSections,
      ip: req.ip || req.socket.remoteAddress
    });

    const dateTag = reportData.meta.end_date;

    if (outFormat === 'json') {
      return res.json(reportData);
    }

    if (outFormat === 'csv') {
      let csv = '\uFEFF'; // UTF-8 BOM for clean Excel opening
      csv += `${csvEscape(reportData.meta.title)}\r\n`;
      csv += `${csvEscape('Generated At')},${csvEscape(reportData.meta.generated_at)},${csvEscape('Window')},${csvEscape(`${reportData.meta.start_date} to ${reportData.meta.end_date}`)},${csvEscape('Scope')},${csvEscape(reportData.meta.candidate_scope)}\r\n\r\n`;

      if (reportData.cohort) {
        csv += '=== COHORT OVERVIEW & FOCUS TELEMETRY ===\r\n';
        csv += 'ID,Name,Role,GitHub Handle,DO-326A Track,Repo Path,Governance Status,Presence,Active Hours,Workstation Hours,External Hours,Idle Hours,Focus %,Assigned Tasks,Completed Tasks,Avg Score,Grade,Last Login\r\n';
        for (const r of reportData.cohort) {
          csv += [r.id, r.name, r.role, r.github_username, r.do326a_track, r.target_repo_path, r.governance_status, r.presence, r.active_hours, r.workstation_hours, r.external_hours, r.idle_hours, `${r.focus_pct}%`, r.total_tasks, r.completed_tasks, r.avg_score, r.overall_grade, r.last_login_at].map(csvEscape).join(',') + '\r\n';
        }
        csv += '\r\n';
      }
      if (reportData.tasks) {
        csv += '=== DELIVERABLES & RUBRIC SCORES ===\r\n';
        csv += 'Task ID,Title,Candidate,Category,Priority,Status,Score,Grade,Deadline,Submission URL,Review Feedback,Created At\r\n';
        for (const t of reportData.tasks) {
          csv += [t.id, t.title, t.candidate_name, t.task_category, t.priority, t.status, t.score ?? 'N/A', t.grade || 'N/A', t.deadline, t.submission_url || '', t.review_feedback || '', t.created_at].map(csvEscape).join(',') + '\r\n';
        }
        csv += '\r\n';
      }
      if (reportData.work_logs) {
        csv += '=== CANDIDATE WORK LOGS ===\r\n';
        csv += 'Log ID,Candidate,Type,Task ID,Message,Timestamp\r\n';
        for (const w of reportData.work_logs) {
          csv += [w.id, w.candidate_name, w.log_type, w.task_id ?? '', w.message, w.created_at].map(csvEscape).join(',') + '\r\n';
        }
        csv += '\r\n';
      }
      if (reportData.tickets) {
        csv += '=== SUPPORT & ESCALATION TICKETS ===\r\n';
        csv += 'Ticket ID,Candidate,Subject,Category,Priority,Status,Description,Admin Notes,Created At\r\n';
        for (const tk of reportData.tickets) {
          csv += [tk.id, tk.candidate_name, tk.subject, tk.category, tk.priority, tk.status, tk.description, tk.admin_notes || '', tk.created_at].map(csvEscape).join(',') + '\r\n';
        }
        csv += '\r\n';
      }
      if (reportData.pipeline) {
        csv += '=== CI & PR PATH-GUARD TELEMETRY ===\r\n';
        csv += 'ID,Contributor,PR #,Title,Branch,Target Path,Commit SHA,Path-Guard,CI Status,PR URL,Updated At\r\n';
        for (const p of reportData.pipeline) {
          csv += [p.id, p.candidate_name, p.pr_number || '', p.pr_title, p.branch, p.target_path, p.commit_sha, p.path_guard_status, p.ci_status, p.pr_url, p.updated_at].map(csvEscape).join(',') + '\r\n';
        }
        csv += '\r\n';
      }
      if (reportData.audit) {
        csv += '=== IMMUTABLE SECURITY AUDIT TRAIL ===\r\n';
        csv += 'Audit ID,Actor,Candidate ID,Event Type,Details,Timestamp\r\n';
        for (const a of reportData.audit) {
          csv += [a.id, a.actor, a.candidate_id ?? 'System', a.event_type, a.details || '', a.timestamp].map(csvEscape).join(',') + '\r\n';
        }
      }

      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="tomos_report_${dateTag}.csv"`);
      return res.send(csv);
    }

    if (outFormat === 'excel') {
      let xml = `<?xml version="1.0" encoding="UTF-8"?>\n<?mso-application progid="Excel.Sheet"?>\n`;
      xml += `<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">\n`;
      xml += `  <Styles>\n    <Style ss:ID="Header"><Font ss:Bold="1" ss:Color="#FFFFFF"/><Interior ss:Color="#1C1A17" ss:Pattern="Solid"/></Style>\n  </Styles>\n`;

      xml += buildExcelWorksheetXml('Report Info', ['Field', 'Value'], [
        ['Report Title', reportData.meta.title],
        ['Generated At (UTC)', reportData.meta.generated_at],
        ['Date Window Start', reportData.meta.start_date],
        ['Date Window End (Cutoff)', reportData.meta.end_date],
        ['Candidate Scope', reportData.meta.candidate_scope],
        ['Included Sections', reportData.meta.sections.join(', ')]
      ]);

      if (reportData.cohort) {
        xml += buildExcelWorksheetXml('Cohort Telemetry',
          ['ID', 'Name', 'Role', 'GitHub', 'DO-326A Track', 'Repo Path', 'HR Standing', 'Presence', 'Active Hrs', 'Workstation Hrs', 'External Hrs', 'Idle Hrs', 'Focus %', 'Tasks', 'Completed', 'Avg Score', 'Grade', 'Last Login'],
          reportData.cohort.map(r => [r.id, r.name, r.role, r.github_username, r.do326a_track, r.target_repo_path, r.governance_status, r.presence, r.active_hours, r.workstation_hours, r.external_hours, r.idle_hours, r.focus_pct, r.total_tasks, r.completed_tasks, r.avg_score, r.overall_grade, r.last_login_at])
        );
      }
      if (reportData.tasks) {
        xml += buildExcelWorksheetXml('Tasks & Grades',
          ['Task ID', 'Title', 'Candidate', 'Category', 'Priority', 'Status', 'Score', 'Grade', 'Deadline', 'Submission URL', 'Feedback', 'Created At'],
          reportData.tasks.map(t => [t.id, t.title, t.candidate_name, t.task_category, t.priority, t.status, t.score ?? 'N/A', t.grade || 'N/A', t.deadline, t.submission_url || '', t.review_feedback || '', t.created_at])
        );
      }
      if (reportData.work_logs) {
        xml += buildExcelWorksheetXml('Work Logs',
          ['Log ID', 'Candidate', 'Type', 'Task ID', 'Message', 'Timestamp'],
          reportData.work_logs.map(w => [w.id, w.candidate_name, w.log_type, w.task_id ?? '', w.message, w.created_at])
        );
      }
      if (reportData.tickets) {
        xml += buildExcelWorksheetXml('Escalation Tickets',
          ['Ticket ID', 'Candidate', 'Subject', 'Category', 'Priority', 'Status', 'Description', 'Admin Notes', 'Created At'],
          reportData.tickets.map(tk => [tk.id, tk.candidate_name, tk.subject, tk.category, tk.priority, tk.status, tk.description, tk.admin_notes || '', tk.created_at])
        );
      }
      if (reportData.pipeline) {
        xml += buildExcelWorksheetXml('CI Pipeline',
          ['ID', 'Contributor', 'PR #', 'Title', 'Branch', 'Target Path', 'Commit SHA', 'Path-Guard', 'CI Status', 'PR URL', 'Updated At'],
          reportData.pipeline.map(p => [p.id, p.candidate_name, p.pr_number || '', p.pr_title, p.branch, p.target_path, p.commit_sha, p.path_guard_status, p.ci_status, p.pr_url, p.updated_at])
        );
      }
      if (reportData.audit) {
        xml += buildExcelWorksheetXml('Audit Trail',
          ['Audit ID', 'Actor', 'Candidate ID', 'Event Type', 'Details', 'Timestamp'],
          reportData.audit.map(a => [a.id, a.actor, a.candidate_id ?? 'System', a.event_type, a.details || '', a.timestamp])
        );
      }
      xml += `</Workbook>`;

      res.setHeader('Content-Type', 'application/vnd.ms-excel; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="tomos_workbook_${dateTag}.xls"`);
      return res.send(xml);
    }

    if (outFormat === 'word') {
      const renderHtmlTable = (title, cols, rowList) => {
        let html = `<h2>${escapeXmlHtml(title)}</h2><table><thead><tr>`;
        for (const c of cols) html += `<th>${escapeXmlHtml(c)}</th>`;
        html += `</tr></thead><tbody>`;
        if (rowList.length === 0) {
          html += `<tr><td colspan="${cols.length}" style="text-align:center;color:#666;">No records in selected period.</td></tr>`;
        } else {
          for (const row of rowList) {
            html += `<tr>` + row.map(v => `<td>${escapeXmlHtml(v)}</td>`).join('') + `</tr>`;
          }
        }
        html += `</tbody></table>`;
        return html;
      };

      let doc = `<!DOCTYPE html><html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word"><head><meta charset="UTF-8"><style>
        body { font-family: Calibri, Arial, sans-serif; color: #1a1a1a; font-size: 11pt; margin: 28px; }
        .hdr { border-bottom: 3px solid #b8860b; padding-bottom: 10px; margin-bottom: 18px; }
        h1 { font-size: 18pt; margin: 0 0 4px 0; color: #090908; }
        .meta { font-size: 9.5pt; color: #555; }
        h2 { font-size: 13pt; margin-top: 22px; margin-bottom: 8px; color: #090908; border-left: 4px solid #b8860b; padding-left: 8px; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 9pt; }
        th { background: #1c1a17; color: #ffffff; text-align: left; padding: 6px; border: 1px solid #333; }
        td { padding: 5px 6px; border: 1px solid #ccc; vertical-align: top; }
        tr:nth-child(even) td { background: #faf7f2; }
      </style></head><body>`;
      doc += `<div class="hdr"><h1>${escapeXmlHtml(reportData.meta.title)}</h1>`;
      doc += `<div class="meta"><strong>Lead Architect:</strong> Vijay Ukande (MSc Cybersecurity) &nbsp;|&nbsp; <strong>Window:</strong> ${escapeXmlHtml(reportData.meta.start_date)} to ${escapeXmlHtml(reportData.meta.end_date)} &nbsp;|&nbsp; <strong>Scope:</strong> ${escapeXmlHtml(reportData.meta.candidate_scope)} &nbsp;|&nbsp; <strong>Generated:</strong> ${escapeXmlHtml(reportData.meta.generated_at)}</div></div>`;

      if (reportData.cohort) {
        doc += renderHtmlTable('Cohort Overview & Focus Telemetry',
          ['ID', 'Candidate', 'GitHub', 'DO-326A Track', 'Standing', 'Active Hrs', 'Focus %', 'Tasks (Done/Total)', 'Grade'],
          reportData.cohort.map(r => [r.id, r.name, '@' + r.github_username, r.do326a_track, r.governance_status, r.active_hours, `${r.focus_pct}%`, `${r.completed_tasks}/${r.total_tasks}`, `${r.avg_score} (${r.overall_grade})`])
        );
      }
      if (reportData.tasks) {
        doc += renderHtmlTable('Deliverables & Evaluation Rubrics',
          ['ID', 'Title', 'Candidate', 'Status', 'Score', 'Deadline', 'Feedback'],
          reportData.tasks.map(t => [t.id, t.title, t.candidate_name, t.status, t.score !== null ? `${t.score} (${t.grade || ''})` : 'Unscored', t.deadline, t.review_feedback || '—'])
        );
      }
      if (reportData.work_logs) {
        doc += renderHtmlTable('Candidate Work Logs & Checkpoints',
          ['ID', 'Candidate', 'Type', 'Message', 'Timestamp'],
          reportData.work_logs.map(w => [w.id, w.candidate_name, w.log_type, w.message, w.created_at])
        );
      }
      if (reportData.tickets) {
        doc += renderHtmlTable('Support & Escalation Tickets',
          ['ID', 'Candidate', 'Subject', 'Priority', 'Status', 'Guidance'],
          reportData.tickets.map(tk => [tk.id, tk.candidate_name, tk.subject, tk.priority, tk.status, tk.admin_notes || 'Pending'])
        );
      }
      if (reportData.pipeline) {
        doc += renderHtmlTable('CI & PR Path-Guard Telemetry',
          ['PR #', 'Contributor', 'Title', 'Target Path', 'SHA', 'Path-Guard', 'CI Status'],
          reportData.pipeline.map(p => [p.pr_number || 'N/A', p.candidate_name, p.pr_title, p.target_path, p.commit_sha, p.path_guard_status, p.ci_status])
        );
      }
      if (reportData.audit) {
        doc += renderHtmlTable('Immutable Security & Compliance Audit Trail',
          ['ID', 'Timestamp', 'Event Type', 'Actor', 'Details'],
          reportData.audit.map(a => [a.id, a.timestamp, a.event_type, a.actor, a.details || '—'])
        );
      }
      doc += `</body></html>`;

      res.setHeader('Content-Type', 'application/msword; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="tomos_dossier_${dateTag}.doc"`);
      return res.send(doc);
    }
  } catch (err) {
    console.error('[ERROR] [Admin::CustomReport]', err.message);
    res.status(500).json({ error: 'Report Export Error', message: safeClientErrorMessage(err) });
  }
});

/**
 * GET /api/admin/backup (Admin Only)
 * Creates a point-in-time atomic SQLite database snapshot and streams it to lead.
 */
app.get('/api/admin/backup', requireAdmin, async (req, res) => {
  try {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const dbState = getDbStatus();
    if (dbState.isLibsql) {
      const snapshot = {
        exported_at: new Date().toISOString(),
        backend: dbState.activeBackend,
        candidates: await all('SELECT id, name, role, governance_status, do326a_track, target_repo_path, github_username, custom_token_set, is_online, created_at FROM candidates'),
        tasks: await all('SELECT * FROM tasks'),
        activity_logs: await all('SELECT * FROM activity_logs'),
        audit_trail: await all('SELECT * FROM audit_trail'),
        tickets: await all('SELECT * FROM tickets'),
        notifications: await all('SELECT * FROM notifications'),
        work_logs: await all('SELECT * FROM work_logs'),
        shadow_codebase: await all('SELECT * FROM shadow_codebase'),
        pipeline_telemetry: await all('SELECT * FROM pipeline_telemetry'),
        public_documents: await all('SELECT id, title, category, version, file_name, file_size, sha256_hash, is_published, download_count, published_at FROM public_documents')
      };
      const jsonStr = JSON.stringify(snapshot, null, 2);
      const backupFilename = `tomos-turso-snapshot-${timestamp}.json`;
      await logAudit(null, 'ADMIN_DATABASE_BACKUP_CREATED', {
        filename: backupFilename,
        sizeBytes: Buffer.byteLength(jsonStr, 'utf8'),
        mode: 'turso-json'
      });
      res.setHeader('Content-Disposition', `attachment; filename="${backupFilename}"`);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return res.send(jsonStr);
    }

    const backupDir = path.resolve(process.cwd(), 'backups');
    if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true });

    const backupFilename = `tomos-snapshot-${timestamp}.db`;
    const backupPath = path.join(backupDir, backupFilename);

    await run(`VACUUM INTO ?`, [backupPath]);

    await logAudit(null, 'ADMIN_DATABASE_BACKUP_CREATED', {
      filename: backupFilename,
      sizeBytes: fs.statSync(backupPath).size
    });

    res.download(backupPath, backupFilename);
  } catch (err) {
    console.error('[ERROR] [Admin::Backup]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/admin/sync-backup (Admin Only)
 * Mirrors active Primary Turso data atomically to Backup Turso database.
 */
app.post('/api/admin/sync-backup', requireAdmin, async (req, res) => {
  try {
    const syncRes = await syncBackupDatabase();
    res.json({ success: Boolean(syncRes.synced), ...syncRes, status: getDbStatus() });
  } catch (err) {
    res.status(500).json({ error: 'Backup Sync Error', message: err.message });
  }
});

// ============================================================================
// Deliverable Clock-In & Proof-of-Work Telemetry Engine
// ============================================================================

/**
 * POST /api/candidate/clock-in
 * Candidate clocks into an assigned deliverable.
 * Binds active session to this task and transitions status from 'pending' to 'in_progress'.
 * Accurately credits external tab work to this deliverable when working in IDEs/GitHub/Docs.
 */
app.post('/api/candidate/clock-in', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;
    const { task_id } = req.body;

    if (!task_id) {
      return res.status(400).json({ error: 'Validation Error', message: 'task_id is required to clock in.' });
    }

    const task = await get('SELECT * FROM tasks WHERE id = ?', [task_id]);
    if (!task) {
      return res.status(404).json({ error: 'Not Found', message: `Task ID ${task_id} does not exist.` });
    }

    if (task.assigned_to !== candidate.id) {
      return res.status(403).json({ error: 'Forbidden', message: 'This task is not assigned to your workstation.' });
    }

    if (task.status === 'completed') {
      return res.status(400).json({ error: 'Bad Request', message: 'Cannot clock into an already completed deliverable.' });
    }

    // Retrieve candidate's active session
    const activeSession = await get(`
      SELECT id FROM activity_logs 
      WHERE candidate_id = ? AND status = 'active' 
      ORDER BY id DESC LIMIT 1
    `, [candidate.id]);

    if (!activeSession) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'No active session found. Please initialize session via POST /api/session/login.'
      });
    }

    // Update active session with the selected task
    await run('UPDATE activity_logs SET active_task_id = ? WHERE id = ?', [task.id, activeSession.id]);

    // If task was pending, promote it to in_progress
    if (task.status === 'pending') {
      await run("UPDATE tasks SET status = 'in_progress' WHERE id = ?", [task.id]);
    }

    // Insert automatic checkpoint into work_logs
    await run(`
      INSERT INTO work_logs (candidate_id, task_id, log_type, message)
      VALUES (?, ?, 'checkpoint', ?)
    `, [candidate.id, task.id, `Clocked into deliverable: "${task.title}"`]);

    await logAudit(candidate.id, 'CANDIDATE_CLOCK_IN', {
      taskId: task.id,
      title: task.title,
      sessionId: activeSession.id
    });

    res.json({
      message: `Clocked into task: ${task.title}`,
      task_id: task.id,
      task_title: task.title,
      mode: 'clocked_in'
    });
  } catch (err) {
    console.error('[ERROR] [Candidate::ClockIn]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/candidate/clock-out
 * Pauses or unbinds the active deliverable from candidate's session.
 */
app.post('/api/candidate/clock-out', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;

    const activeSession = await get(`
      SELECT id, active_task_id FROM activity_logs 
      WHERE candidate_id = ? AND status = 'active' 
      ORDER BY id DESC LIMIT 1
    `, [candidate.id]);

    if (!activeSession) {
      return res.status(400).json({ error: 'Bad Request', message: 'No active session found.' });
    }

    if (activeSession.active_task_id) {
      const prevTask = await get('SELECT title FROM tasks WHERE id = ?', [activeSession.active_task_id]);
      await run(`
        INSERT INTO work_logs (candidate_id, task_id, log_type, message)
        VALUES (?, ?, 'checkpoint', ?)
      `, [candidate.id, activeSession.active_task_id, `Clocked off deliverable: "${prevTask ? prevTask.title : 'Task #' + activeSession.active_task_id}"`]);
    }

    await run('UPDATE activity_logs SET active_task_id = NULL WHERE id = ?', [activeSession.id]);

    await logAudit(candidate.id, 'CANDIDATE_CLOCK_OUT', {
      previousTaskId: activeSession.active_task_id,
      sessionId: activeSession.id
    });

    res.json({
      message: 'Clocked out of deliverable. Workstation switched to stand-by mode.',
      mode: 'standby'
    });
  } catch (err) {
    console.error('[ERROR] [Candidate::ClockOut]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/candidate/work-log
 * Candidate submits a real-time proof-of-work progress log, git commit reference, or milestone.
 */
app.post('/api/candidate/work-log', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;
    const { task_id, log_type, message } = req.body;

    if (!message || typeof message !== 'string' || !message.trim()) {
      return res.status(400).json({ error: 'Validation Error', message: 'Work log message is required.' });
    }

    const cleanMessage = message.trim().substring(0, 500);
    const validLogType = ['progress', 'git_commit', 'blocker', 'checkpoint'].includes(log_type) ? log_type : 'progress';
    let validTaskId = null;
    if (task_id) {
      const parsedId = parseInt(task_id, 10);
      const taskCheck = await get('SELECT id FROM tasks WHERE id = ?', [parsedId]);
      if (taskCheck) {
        validTaskId = taskCheck.id;
      }
    }

    const insertResult = await run(`
      INSERT INTO work_logs (candidate_id, task_id, log_type, message)
      VALUES (?, ?, ?, ?)
    `, [candidate.id, validTaskId, validLogType, cleanMessage]);

    // Update latest work log in the active session
    await run(`
      UPDATE activity_logs 
      SET last_work_log = ? 
      WHERE candidate_id = ? AND status = 'active'
    `, [cleanMessage, candidate.id]);

    await logAudit(candidate.id, 'CANDIDATE_WORK_LOG', {
      logId: insertResult.lastID,
      taskId: validTaskId,
      logType: validLogType,
      message: cleanMessage
    });

    res.status(201).json({
      message: 'Work log recorded successfully.',
      log: {
        id: insertResult.lastID,
        candidate_id: candidate.id,
        candidate_name: candidate.name,
        task_id: validTaskId,
        log_type: validLogType,
        message: cleanMessage,
        created_at: new Date().toISOString()
      }
    });
  } catch (err) {
    console.error('[ERROR] [Candidate::WorkLog]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/candidate/work-logs
 * Retrieves the candidate's recent proof-of-work history.
 */
app.get('/api/candidate/work-logs', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;
    const logs = await all(`
      SELECT 
        wl.id,
        wl.log_type,
        wl.message,
        wl.created_at,
        t.id AS task_id,
        t.title AS task_title
      FROM work_logs wl
      LEFT JOIN tasks t ON wl.task_id = t.id
      WHERE wl.candidate_id = ?
      ORDER BY wl.id DESC
      LIMIT 30
    `, [candidate.id]);

    res.json({ total: logs.length, logs });
  } catch (err) {
    console.error('[ERROR] [Candidate::GetWorkLogs]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/admin/work-stream (Admin Only)
 * Live high-density activity stream of all candidates' work logs, commits, and check-ins.
 */
app.get('/api/admin/work-stream', requireAdmin, async (req, res) => {
  try {
    const stream = await all(`
      SELECT 
        wl.id,
        wl.candidate_id,
        c.name AS candidate_name,
        c.role AS candidate_role,
        wl.task_id,
        t.title AS task_title,
        wl.log_type,
        wl.message,
        wl.created_at
      FROM work_logs wl
      JOIN candidates c ON wl.candidate_id = c.id
      LEFT JOIN tasks t ON wl.task_id = t.id
      ORDER BY wl.id DESC
      LIMIT 200
    `);

    res.json({ total: stream.length, stream });
  } catch (err) {
    console.error('[ERROR] [Admin::WorkStream]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

// ============================================================================
// Support & Incident Desk Governance (Tickets)
// ============================================================================

/**
 * POST /api/candidate/tickets
 * Candidate files a support / incident / blocker ticket.
 */
app.post('/api/candidate/tickets', requireCandidate, async (req, res) => {
  try {
    const { subject, category, priority, description } = req.body;
    const candidate = req.candidate;

    if (!subject || typeof subject !== 'string' || !subject.trim()) {
      return res.status(400).json({ error: 'Validation Error', message: 'Subject is required.' });
    }

    if (!description || typeof description !== 'string' || !description.trim()) {
      return res.status(400).json({ error: 'Validation Error', message: 'Description is required.' });
    }

    const validCategories = ['technical', 'task_blocker', 'access_issue', 'extension_request', 'infrastructure', 'security_incident', 'code_review', 'general'];
    const validPriorities = ['critical', 'high', 'medium', 'low'];

    const cat = validCategories.includes(category) ? category : 'technical';
    const prio = validPriorities.includes(priority) ? priority : 'medium';

    const result = await run(`
      INSERT INTO tickets (candidate_id, subject, category, priority, description, status)
      VALUES (?, ?, ?, ?, ?, 'open')
    `, [candidate.id, subject.trim(), cat, prio, description.trim()]);

    await logAudit(candidate.id, 'SUPPORT_TICKET_RAISED', {
      ticketId: result.lastID,
      subject: subject.trim(),
      category: cat,
      priority: prio
    });

    // In-app acknowledgment notification
    await createNotification(
      candidate.id,
      'Support Ticket Opened',
      `Ticket #${result.lastID} ("${subject.trim()}") received. Lead engineers have been alerted.`,
      'info'
    );

    // Lead alert via Discord (if configured)
    await sendAlert(
      `Support Ticket Raised: #${result.lastID}`,
      `**${candidate.name}** raised a **${prio.toUpperCase()}** ticket: "${subject.trim()}"\n\n${description.trim()}`,
      prio === 'critical' ? 'danger' : 'warning',
      [
        { name: 'Ticket ID', value: String(result.lastID), inline: true },
        { name: 'Candidate', value: candidate.name, inline: true },
        { name: 'Priority', value: prio.toUpperCase(), inline: true },
        { name: 'Category', value: cat, inline: true }
      ]
    );

    const createdTicket = await get('SELECT * FROM tickets WHERE id = ?', [result.lastID]);
    res.status(201).json({
      message: 'Support ticket successfully submitted.',
      ticket: createdTicket
    });
  } catch (err) {
    console.error('[ERROR] [Tickets::Create]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/candidate/tickets
 * Candidate retrieves all their submitted tickets.
 */
app.get('/api/candidate/tickets', requireCandidate, async (req, res) => {
  try {
    const tickets = await all(
      'SELECT * FROM tickets WHERE candidate_id = ? ORDER BY id DESC',
      [req.candidate.id]
    );
    res.json({ total: tickets.length, tickets });
  } catch (err) {
    console.error('[ERROR] [Candidate::Tickets]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/admin/tickets
 * Lead retrieves all system tickets with candidate details.
 */
app.get('/api/admin/tickets', requireAdmin, async (req, res) => {
  try {
    const tickets = await all(`
      SELECT 
        t.*,
        c.name AS candidate_name,
        c.role AS candidate_role
      FROM tickets t
      JOIN candidates c ON t.candidate_id = c.id
      ORDER BY 
        CASE 
          WHEN t.status = 'open' THEN 1
          WHEN t.status = 'in_progress' THEN 2
          WHEN t.status = 'resolved' THEN 3
          ELSE 4
        END,
        CASE 
          WHEN t.priority = 'critical' THEN 1
          WHEN t.priority = 'high' THEN 2
          WHEN t.priority = 'medium' THEN 3
          ELSE 4
        END,
        t.id DESC;
    `);
    res.json({ total: tickets.length, tickets });
  } catch (err) {
    console.error('[ERROR] [Admin::Tickets]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * PATCH /api/admin/tickets/:id
 * Lead resolves or updates ticket status with remarks.
 */
app.patch('/api/admin/tickets/:id', requireAdmin, async (req, res) => {
  try {
    const ticketId = req.params.id;
    const { status, admin_notes } = req.body;

    const validStatuses = ['open', 'in_progress', 'resolved', 'closed'];
    if (!validStatuses.includes(status)) {
      return res.status(400).json({
        error: 'Validation Error',
        message: "Status must be 'open', 'in_progress', 'resolved', or 'closed'."
      });
    }

    const ticket = await get(`
      SELECT t.*, c.name AS candidate_name
      FROM tickets t
      JOIN candidates c ON t.candidate_id = c.id
      WHERE t.id = ?
    `, [ticketId]);

    if (!ticket) {
      return res.status(404).json({ error: 'Not Found', message: 'Ticket not found.' });
    }

    await run(`
      UPDATE tickets 
      SET status = ?, admin_notes = ?, updated_at = CURRENT_TIMESTAMP 
      WHERE id = ?
    `, [status, admin_notes ? admin_notes.trim() : ticket.admin_notes, ticketId]);

    await logAudit(ticket.candidate_id, 'TICKET_STATUS_UPDATED', {
      ticketId,
      newStatus: status,
      remarks: admin_notes || null
    });

    // Notify candidate of resolution/update
    await createNotification(
      ticket.candidate_id,
      `Support Ticket #${ticketId} Updated`,
      `Your ticket "${ticket.subject}" has been marked as ${status.toUpperCase()}.${admin_notes ? ` Remarks: ${admin_notes}` : ''}`,
      status === 'resolved' ? 'success' : 'info'
    );

    const updated = await get('SELECT * FROM tickets WHERE id = ?', [ticketId]);
    res.json({ message: 'Ticket updated successfully.', ticket: updated });
  } catch (err) {
    console.error('[ERROR] [Admin::TicketUpdate]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * DELETE /api/admin/tickets/:id (Admin Only)
 * Deletes resolved or obsolete support ticket.
 */
app.delete('/api/admin/tickets/:id', requireAdmin, async (req, res) => {
  try {
    const ticketId = req.params.id;
    const ticket = await get('SELECT * FROM tickets WHERE id = ?', [ticketId]);
    if (!ticket) {
      return res.status(404).json({ error: 'Not Found', message: `Ticket ID ${ticketId} not found.` });
    }

    await run('DELETE FROM tickets WHERE id = ?', [ticketId]);

    await logAudit(ticket.candidate_id, 'ADMIN_TICKET_DELETED', {
      ticketId: ticket.id,
      subject: ticket.subject
    });

    res.json({
      message: `Support ticket #${ticket.id} deleted successfully.`,
      deleted_id: ticket.id
    });
  } catch (err) {
    console.error('[ERROR] [Admin::DeleteTicket]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

// ============================================================================
// In-App Notification Center
// ============================================================================

/**
 * GET /api/candidate/notifications
 * Retrieves candidate's notifications (personal + global broadcasts).
 */
app.get('/api/candidate/notifications', requireCandidate, async (req, res) => {
  try {
    const notifs = await all(`
      SELECT * FROM notifications 
      WHERE candidate_id = ? OR candidate_id IS NULL 
      ORDER BY id DESC 
      LIMIT 30;
    `, [req.candidate.id]);

    const unreadCount = notifs.filter(n => n.is_read === 0).length;
    res.json({ unread_count: unreadCount, total: notifs.length, notifications: notifs });
  } catch (err) {
    console.error('[ERROR] [Candidate::Notifications]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/candidate/notifications/:id/read
 * Marks single notification as read.
 */
app.post('/api/candidate/notifications/:id/read', requireCandidate, async (req, res) => {
  try {
    await run('UPDATE notifications SET is_read = 1 WHERE id = ?', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/candidate/notifications/read-all
 * Marks all notifications as read for the candidate.
 */
app.post('/api/candidate/notifications/read-all', requireCandidate, async (req, res) => {
  try {
    await run(
      'UPDATE notifications SET is_read = 1 WHERE candidate_id = ? OR candidate_id IS NULL',
      [req.candidate.id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/admin/broadcast
 * Lead broadcasts an announcement banner / notification to all candidate workstations.
 */
app.post('/api/admin/broadcast', requireAdmin, async (req, res) => {
  try {
    const { title, message, type, candidate_id } = req.body;

    if (!title || !message) {
      return res.status(400).json({ error: 'Validation Error', message: 'Title and message are required.' });
    }

    const notifType = ['info', 'warning', 'urgent', 'success'].includes(type) ? type : 'info';
    const targetCandidateId = candidate_id ? parseInt(candidate_id, 10) : null;
    if (candidate_id && Number.isNaN(targetCandidateId)) {
      return res.status(400).json({ error: 'Validation Error', message: 'Invalid target candidate_id.' });
    }

    const cleanTitle = title.trim();
    const cleanMsg = message.trim();
    const result = await createNotification(targetCandidateId, cleanTitle, cleanMsg, notifType);

    await logAudit(targetCandidateId, 'ADMIN_BROADCAST_EMITTED', {
      broadcastId: result.lastID,
      title: cleanTitle,
      type: notifType
    });

    res.status(201).json({
      success: true,
      message: 'Broadcast dispatched to workstations successfully.'
    });
  } catch (err) {
    console.error('[ERROR] [Admin::Broadcast]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

// ============================================================================
// Audit Trail Telemetry Endpoint (Admin Only)
// ============================================================================
app.get('/api/admin/audit', requireAdmin, async (req, res) => {
  try {
    const logs = await all(`
      SELECT 
        a.id,
        a.candidate_id,
        c.name AS candidate_name,
        a.event_type,
        a.details,
        a.timestamp
      FROM audit_trail a
      LEFT JOIN candidates c ON a.candidate_id = c.id
      ORDER BY a.id DESC
      LIMIT 500;
    `);

    res.json({ count: logs.length, audit_trail: logs });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/admin/tasks
 * Returns all system tasks for the admin governance board.
 */
app.get('/api/admin/tasks', requireAdmin, async (req, res) => {
  try {
    const tasks = await all(`
      SELECT 
        t.*,
        c.name AS candidate_name,
        c.role AS candidate_role
      FROM tasks t
      LEFT JOIN candidates c ON t.assigned_to = c.id
      ORDER BY 
        CASE 
          WHEN t.status = 'submitted' THEN 1
          WHEN t.status = 'overdue' THEN 2
          WHEN t.status = 'in_progress' THEN 3
          WHEN t.status = 'pending' THEN 4
          ELSE 5
        END,
        t.deadline ASC;
    `);

    const now = new Date();
    const enriched = tasks.map(t => ({
      ...t,
      is_overdue: t.status !== 'completed' && new Date(t.deadline) < now
    }));

    res.json({ total: enriched.length, tasks: enriched });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/admin/sweeper/trigger
 * Manual trigger for background governance sweeper.
 */
app.post('/api/admin/sweeper/trigger', requireAdmin, async (req, res) => {
  try {
    await runGovernanceSweep();
    await logAudit(null, 'ADMIN_MANUAL_SWEEPER_TRIGGER', { triggeredBy: 'admin' });
    res.json({ message: 'Governance sweep executed successfully.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// DO-326A Cohort Governance, Shadow Codebase & Webhook Telemetry
// ============================================================================

/**
 * GET /api/governance/cohort (Admin Only)
 * DO-326A Aerospace Cohort Matrix & Readiness Overview.
 */
app.get('/api/governance/cohort', requireAdmin, async (req, res) => {
  try {
    await runSessionSweep();
    const candidates = await all(`
      SELECT 
        c.id, c.name, c.role, c.governance_status, c.exit_reason, c.exit_timestamp,
        c.do326a_track, c.target_repo_path, c.github_username, c.failsafe_active,
        CASE WHEN c.is_online = 1 AND EXISTS (
          SELECT 1 FROM activity_logs al_live
          WHERE al_live.candidate_id = c.id
            AND al_live.status = 'active'
            AND (strftime('%s', 'now') - strftime('%s', al_live.last_heartbeat)) <= (
              CASE WHEN al_live.active_task_id IS NOT NULL THEN 14400 ELSE 180 END
            )
        ) THEN 1 ELSE 0 END AS is_online,
        c.access_token, c.default_token, c.custom_token_set, c.token_entropy_score,
        COALESCE(SUM(al.active_seconds), 0) AS total_active_seconds,
        COALESCE(SUM(al.idle_seconds), 0) AS idle_seconds
      FROM candidates c
      LEFT JOIN activity_logs al ON c.id = al.candidate_id
      GROUP BY c.id
      ORDER BY c.id ASC
    `);

    // Fetch latest pipeline telemetry for each candidate
    const telemetries = await all(`
      SELECT pt.* FROM pipeline_telemetry pt
      INNER JOIN (
        SELECT candidate_id, MAX(id) as max_id
        FROM pipeline_telemetry
        GROUP BY candidate_id
      ) latest ON pt.id = latest.max_id
    `);
    const telemetryMap = {};
    telemetries.forEach(t => {
      telemetryMap[t.candidate_id] = t;
    });

    // Fetch dynamic live task & accuracy metrics for each candidate (excluding archived tasks)
    const taskRows = await all(`
      SELECT 
        assigned_to,
        COUNT(*) AS total_tasks,
        SUM(CASE WHEN status = 'pending' AND (deadline IS NULL OR datetime(deadline) >= datetime('now')) THEN 1 ELSE 0 END) AS pending_count,
        SUM(CASE WHEN status = 'in_progress' AND (deadline IS NULL OR datetime(deadline) >= datetime('now')) THEN 1 ELSE 0 END) AS in_progress_count,
        SUM(CASE WHEN status = 'submitted' THEN 1 ELSE 0 END) AS submitted_count,
        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_count,
        SUM(CASE WHEN status = 'overdue' OR (status != 'completed' AND datetime(deadline) < datetime('now')) THEN 1 ELSE 0 END) AS overdue_count,
        SUM(CASE WHEN score IS NOT NULL THEN 1 ELSE 0 END) AS scored_count,
        AVG(CASE WHEN score IS NOT NULL THEN score ELSE NULL END) AS avg_score,
        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS on_time_count
      FROM tasks
      WHERE assigned_to IS NOT NULL AND COALESCE(is_archived, 0) = 0
      GROUP BY assigned_to
    `);
    const taskMap = {};
    taskRows.forEach(r => {
      taskMap[r.assigned_to] = {
        total_tasks: Number(r.total_tasks || 0),
        pending_count: Number(r.pending_count || 0),
        in_progress_count: Number(r.in_progress_count || 0),
        submitted_count: Number(r.submitted_count || 0),
        completed_count: Number(r.completed_count || 0),
        overdue_count: Number(r.overdue_count || 0),
        scored_count: Number(r.scored_count || 0),
        avg_score: r.avg_score !== null && r.avg_score !== undefined ? Number(r.avg_score) : null,
        on_time_count: Number(r.on_time_count || 0)
      };
    });

    // Fetch PR / CI pass ratio per candidate
    const prStatRows = await all(`
      SELECT
        candidate_id,
        COUNT(*) AS pr_total,
        SUM(CASE WHEN path_guard_status = 'passed' AND ci_status = 'passed' THEN 1 ELSE 0 END) AS pr_passed
      FROM pipeline_telemetry
      WHERE candidate_id IS NOT NULL
      GROUP BY candidate_id
    `);
    const prStatsMap = {};
    prStatRows.forEach(r => {
      prStatsMap[r.candidate_id] = {
        pr_total: Number(r.pr_total || 0),
        pr_passed: Number(r.pr_passed || 0)
      };
    });

    // Fetch active / primary task for each candidate
    const activeTasks = await all(`
      SELECT t.id, t.assigned_to, t.title, t.status, t.deadline
      FROM tasks t
      WHERE t.assigned_to IS NOT NULL AND COALESCE(t.is_archived, 0) = 0 AND t.status IN ('in_progress', 'pending', 'submitted', 'overdue')
      ORDER BY 
        CASE 
          WHEN t.status = 'in_progress' THEN 1
          WHEN t.status = 'overdue' THEN 2
          WHEN t.status = 'submitted' THEN 3
          WHEN t.status = 'pending' THEN 4
          ELSE 5
        END,
        t.id DESC
    `);
    const activeTaskMap = {};
    activeTasks.forEach(at => {
      if (!activeTaskMap[at.assigned_to]) {
        activeTaskMap[at.assigned_to] = at;
      }
    });

    // Fetch latest work log & checkpoint counts for each candidate
    const workLogs = await all(`
      SELECT wl.candidate_id, wl.message, wl.created_at
      FROM work_logs wl
      INNER JOIN (
        SELECT candidate_id, MAX(id) AS max_id FROM work_logs GROUP BY candidate_id
      ) latest_wl ON wl.id = latest_wl.max_id
    `);
    const workLogMap = {};
    workLogs.forEach(w => {
      workLogMap[w.candidate_id] = w;
    });

    const workLogCounts = await all(`
      SELECT candidate_id, COUNT(*) AS cnt FROM work_logs GROUP BY candidate_id
    `);
    const workLogCountMap = {};
    workLogCounts.forEach(w => {
      workLogCountMap[w.candidate_id] = Number(w.cnt || 0);
    });

    const enriched = candidates.map(c => {
      const active = Number(c.total_active_seconds || 0);
      const idle = Number(c.idle_seconds || 0);
      const total = active + idle;
      const focusScore = total >= 60 ? Math.round((active / total) * 100) : null;
      const taskStats = taskMap[c.id] || {
        total_tasks: 0,
        pending_count: 0,
        in_progress_count: 0,
        submitted_count: 0,
        completed_count: 0,
        overdue_count: 0,
        scored_count: 0,
        avg_score: null,
        on_time_count: 0
      };
      const prStats = prStatsMap[c.id] || { pr_total: 0, pr_passed: 0 };
      const checkpointsCount = workLogCountMap[c.id] || 0;
      const completionPct = taskStats.total_tasks > 0
        ? Math.round((taskStats.completed_count / taskStats.total_tasks) * 100)
        : 0;
      const accuracyPct = taskStats.scored_count > 0 && taskStats.avg_score !== null
        ? Math.round(taskStats.avg_score)
        : null;
      const onTimePct = taskStats.completed_count > 0
        ? Math.round((taskStats.on_time_count / taskStats.completed_count) * 100)
        : null;

      let workScorePct = null;
      if (taskStats.total_tasks > 0) {
        if (accuracyPct !== null) {
          const focusComponent = focusScore !== null ? focusScore : completionPct;
          workScorePct = Math.round((0.50 * completionPct) + (0.35 * accuracyPct) + (0.15 * focusComponent));
        } else {
          const credit = taskStats.completed_count + (0.5 * taskStats.submitted_count) + (0.15 * taskStats.in_progress_count);
          workScorePct = Math.min(100, Math.round((credit / taskStats.total_tasks) * 100));
        }
      }

      const curTask = activeTaskMap[c.id] || null;
      const curLog = workLogMap[c.id] || null;

      return {
        ...c,
        focus_score: focusScore,
        has_session_telemetry: total >= 60,
        work_checkpoints_count: checkpointsCount,
        pr_stats: prStats,
        evaluation: {
          completion_pct: completionPct,
          accuracy_pct: accuracyPct,
          on_time_pct: onTimePct,
          focus_pct: focusScore,
          work_score_pct: workScorePct,
          scored_count: taskStats.scored_count
        },
        latest_pipeline: telemetryMap[c.id] || null,
        task_counts: taskStats,
        assigned_tasks_count: taskStats.total_tasks,
        completed_tasks_count: taskStats.completed_count,
        active_task: curTask,
        active_task_title: curTask ? curTask.title : null,
        latest_work_log: curLog ? curLog.message : null,
        latest_work_log_time: curLog ? curLog.created_at : null
      };
    });

    const activeCount = enriched.filter(c => (c.governance_status || 'active') === 'active').length;
    const neutralExitCount = enriched.filter(c => c.governance_status === 'neutral_exit').length;
    const adverseLogCount = enriched.filter(c => c.governance_status === 'adverse_log').length;
    const failsafeCount = enriched.filter(c => c.failsafe_active === 1).length;

    const cohortTaskTotals = enriched.reduce((acc, c) => {
      acc.assigned += c.task_counts.total_tasks;
      acc.completed += c.task_counts.completed_count;
      acc.submitted += c.task_counts.submitted_count;
      acc.in_progress += c.task_counts.in_progress_count;
      acc.pending += c.task_counts.pending_count;
      acc.overdue += c.task_counts.overdue_count;
      if (c.evaluation.accuracy_pct !== null && c.task_counts.scored_count > 0) {
        acc.scoredSum += c.evaluation.accuracy_pct * c.task_counts.scored_count;
        acc.scoredCount += c.task_counts.scored_count;
      }
      return acc;
    }, { assigned: 0, completed: 0, submitted: 0, in_progress: 0, pending: 0, overdue: 0, scoredSum: 0, scoredCount: 0 });

    res.json({
      cohort_summary: {
        total_seats: enriched.length,
        active_candidates: activeCount,
        neutral_exits: neutralExitCount,
        adverse_logs: adverseLogCount,
        failsafe_engaged: failsafeCount,
        do326a_compliance_rate: enriched.length > 0 ? Math.round((activeCount / enriched.length) * 100) : 0,
        total_assigned_tasks: cohortTaskTotals.assigned,
        total_completed_tasks: cohortTaskTotals.completed,
        total_submitted_tasks: cohortTaskTotals.submitted,
        total_in_progress_tasks: cohortTaskTotals.in_progress,
        total_pending_tasks: cohortTaskTotals.pending,
        total_overdue_tasks: cohortTaskTotals.overdue,
        cohort_completion_pct: cohortTaskTotals.assigned > 0
          ? Math.round((cohortTaskTotals.completed / cohortTaskTotals.assigned) * 100)
          : 0,
        cohort_accuracy_pct: cohortTaskTotals.scoredCount > 0
          ? Math.round(cohortTaskTotals.scoredSum / cohortTaskTotals.scoredCount)
          : null,
        scored_tasks_count: cohortTaskTotals.scoredCount
      },
      candidates: enriched
    });
  } catch (err) {
    console.error('[ERROR] [Governance::Cohort]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * PATCH /api/admin/candidates/:id/governance-status (Admin Only)
 * Allows Lead Architect to set candidate HR status: 'active', 'neutral_exit', 'adverse_log'.
 */
app.patch('/api/admin/candidates/:id/governance-status', requireAdmin, async (req, res) => {
  try {
    const candidateId = req.params.id;
    const { status, exit_reason } = req.body;

    const validStatuses = ['active', 'neutral_exit', 'adverse_log'];
    if (!validStatuses.includes(status)) {
      return res.status(400).json({ error: 'Invalid Status', message: `Status must be one of: ${validStatuses.join(', ')}` });
    }

    const candidate = await get('SELECT * FROM candidates WHERE id = ?', [candidateId]);
    if (!candidate) {
      return res.status(404).json({ error: 'Not Found', message: `Candidate #${candidateId} not found.` });
    }

    const failsafeActive = status !== 'active' ? 1 : 0;
    const exitTimestamp = status !== 'active' ? new Date().toISOString() : null;

    await run(
      `UPDATE candidates 
       SET governance_status = ?, exit_reason = ?, exit_timestamp = ?, failsafe_active = ?, is_online = (CASE WHEN ? != 'active' THEN 0 ELSE is_online END)
       WHERE id = ?`,
      [status, exit_reason || null, exitTimestamp, failsafeActive, status, candidateId]
    );

    let vacatedTasks = [];
    if (failsafeActive === 1) {
      // Auto-vacate incomplete tasks (keeping completed work & work logs untouched) and deploy Golden Master failsafe
      vacatedTasks = await vacateCandidateWorkOnExit(candidate, status);
    } else if (candidate.target_repo_path) {
      // Candidate restored to active standing -> disengage Golden Master backfill cleanly
      await run(
        `UPDATE shadow_codebase 
         SET is_deployed = 0, lead_backfilled_at = NULL, notes = ?
         WHERE target_path = ?`,
        [`Candidate ${candidate.name} restored to active standing; Lead Golden Master failsafe standing by.`, candidate.target_repo_path]
      );
    }

    await logAudit(candidateId, 'LEAD_GOVERNANCE_STATUS_UPDATE', {
      previous_status: candidate.governance_status,
      new_status: status,
      exit_reason: exit_reason || null,
      failsafe_active: failsafeActive,
      vacated_tasks_count: vacatedTasks.length
    });

    res.json({
      success: true,
      message: vacatedTasks.length > 0
        ? `Candidate #${candidateId} set to ${status}. ${vacatedTasks.length} incomplete deliverable(s) vacated for Lead takeover or reassignment; Golden Master engaged.`
        : `Candidate #${candidateId} governance status set to ${status}.`,
      candidate_id: candidateId,
      status,
      failsafe_active: failsafeActive,
      vacated_tasks_count: vacatedTasks.length
    });
  } catch (err) {
    console.error('[ERROR] [Governance::StatusUpdate]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/governance/contingency (Admin Only)
 * Full Multi-Exit Work Distribution Matrix: shows every DO-326A module, primary vs Lead ownership,
 * open/completed/vacated deliverables, logged work checkpoints, and remaining active capacity.
 */
app.get('/api/governance/contingency', requireAdmin, async (req, res) => {
  try {
    const [modules, candidates, tasks, workLogStats, activityStats] = await Promise.all([
      all('SELECT * FROM shadow_codebase ORDER BY module_code ASC'),
      all('SELECT id, name, role, github_username, governance_status, exit_reason, exit_timestamp, do326a_track, target_repo_path, failsafe_active, is_online FROM candidates ORDER BY id ASC'),
      all(`
        SELECT t.*, c.name AS candidate_name
        FROM tasks t
        LEFT JOIN candidates c ON t.assigned_to = c.id
        WHERE COALESCE(t.is_archived, 0) = 0
        ORDER BY t.deadline ASC
      `),
      all(`
        SELECT candidate_id, COUNT(*) AS log_count
        FROM work_logs
        GROUP BY candidate_id
      `),
      all(`
        SELECT candidate_id, COALESCE(SUM(active_seconds), 0) AS total_active_seconds
        FROM activity_logs
        GROUP BY candidate_id
      `)
    ]);

    const workLogMap = new Map(workLogStats.map(w => [w.candidate_id, w]));
    const activityMap = new Map(activityStats.map(a => [a.candidate_id, a]));

    const matrixModules = modules.map(m => {
      const cand = candidates.find(c => c.target_repo_path === m.target_path) || null;
      const candLogs = cand ? workLogMap.get(cand.id) : null;
      const candAct = cand ? activityMap.get(cand.id) : null;
      const candTasks = cand ? tasks.filter(t => t.assigned_to === cand.id) : [];
      const openTasks = candTasks.filter(t => t.status !== 'completed');
      const completedTasks = candTasks.filter(t => t.status === 'completed');

      const isExited = cand ? cand.governance_status !== 'active' : true;
      const ownerMode = (m.is_deployed === 1 || isExited) ? 'lead_takeover' : 'candidate_active';

      return {
        module_code: m.module_code,
        module_name: m.module_name,
        do326a_track: m.do326a_track,
        target_path: m.target_path,
        is_deployed: m.is_deployed,
        lead_backfilled_at: m.lead_backfilled_at,
        notes: m.notes,
        owner_mode: ownerMode,
        effective_owner: ownerMode === 'lead_takeover' ? 'Lead Architect (Vijay Ukande)' : cand.name,
        primary_candidate: cand ? {
          id: cand.id,
          name: cand.name,
          github_username: cand.github_username,
          governance_status: cand.governance_status,
          is_online: cand.is_online,
          exit_reason: cand.exit_reason,
          exit_timestamp: cand.exit_timestamp
        } : null,
        open_tasks_count: openTasks.length,
        completed_tasks_count: completedTasks.length,
        work_logs_count: candLogs ? candLogs.log_count : 0,
        total_logged_minutes: candAct ? Math.round(Number(candAct.total_active_seconds || 0) / 60) : 0
      };
    });

    const activeCandidates = candidates
      .filter(c => c.governance_status === 'active')
      .map(c => ({
        id: c.id,
        name: c.name,
        do326a_track: c.do326a_track,
        open_tasks_count: tasks.filter(t => t.assigned_to === c.id && t.status !== 'completed').length
      }));

    const vacatedTasks = tasks
      .filter(t => !t.assigned_to && t.status !== 'completed')
      .map(t => ({
        id: t.id,
        title: t.title,
        priority: t.priority,
        status: t.status,
        deadline: t.deadline,
        task_category: t.task_category,
        handover_from: t.handover_from || null,
        handover_status: t.handover_status || 'vacated'
      }));

    const activeFailsafes = modules.filter(m => m.is_deployed === 1).length;
    const exitedSeatsCount = matrixModules.filter(m => !m.primary_candidate || m.primary_candidate.governance_status !== 'active').length;
    const totalWorkLogs = workLogStats.reduce((sum, w) => sum + Number(w.log_count || 0), 0);

    res.json({
      summary: {
        total_modules: modules.length,
        active_candidates: activeCandidates.length,
        exited_candidates: exitedSeatsCount,
        active_failsafes: activeFailsafes,
        vacant_tasks: vacatedTasks.filter(t => t.handover_status !== 'lead_takeover').length,
        lead_takeover_tasks: vacatedTasks.filter(t => t.handover_status === 'lead_takeover').length,
        active_open_tasks: tasks.filter(t => t.assigned_to && t.status !== 'completed').length,
        completed_tasks: tasks.filter(t => t.status === 'completed').length,
        total_work_logs: totalWorkLogs,
        lead_contingency_mode: modules.length > 0 && activeFailsafes === modules.length
      },
      modules: matrixModules,
      vacated_tasks: vacatedTasks,
      remaining_active_candidates: activeCandidates
    });
  } catch (err) {
    console.error('[ERROR] [Governance::Contingency]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/governance/failsafe/engage-all (Admin Only)
 * Mass-Departure Contingency Switch: engages Golden Master Lead Backfill across ALL modules
 * and marks all unassigned incomplete tasks under Lead Takeover (Vijay Ukande).
 */
app.post('/api/governance/failsafe/engage-all', requireAdmin, async (req, res) => {
  try {
    const nowIso = new Date().toISOString();
    await run(
      `UPDATE shadow_codebase
       SET is_deployed = 1,
           lead_backfilled_at = ?,
           notes = 'Mass-Departure Contingency: Full Lead Architect takeover active under Vijay Ukande.'`,
      [nowIso]
    );
    await run(`UPDATE candidates SET failsafe_active = 1`);

    const unclaimed = await all(
      `SELECT id, title FROM tasks WHERE assigned_to IS NULL AND status != 'completed'`
    );
    await run(
      `UPDATE tasks
       SET handover_status = 'lead_takeover',
           handover_from = COALESCE(handover_from, 'Lead Contingency Pool')
       WHERE assigned_to IS NULL AND status != 'completed'`
    );

    const modCountRow = await get('SELECT COUNT(*) AS cnt FROM shadow_codebase');
    const modCount = modCountRow ? modCountRow.cnt : 0;

    await logAudit(null, 'MASS_CONTINGENCY_FULL_LEAD_TAKEOVER', {
      modules_engaged: modCount,
      tasks_claimed_count: unclaimed.length,
      timestamp: nowIso
    });

    res.json({
      success: true,
      modules_engaged: modCount,
      tasks_claimed_count: unclaimed.length,
      message: `Full Lead Takeover engaged across all ${modCount} DO-326A modules. ${unclaimed.length} unassigned deliverable(s) flagged for Vijay Ukande completion.`
    });
  } catch (err) {
    console.error('[ERROR] [Governance::EngageAllFailsafe]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/governance/tasks/redistribute (Admin Only)
 * Bulk-handles all unassigned incomplete deliverables after exits:
 * - mode: 'round_robin' -> distributes evenly across remaining active candidates
 * - mode: 'lead_takeover' -> flags all unassigned incomplete tasks under Lead Takeover (Vijay Ukande)
 */
app.post('/api/governance/tasks/redistribute', requireAdmin, async (req, res) => {
  try {
    const mode = req.body && req.body.mode;
    if (!['round_robin', 'lead_takeover'].includes(mode)) {
      return res.status(400).json({
        error: 'Validation Error',
        message: 'Redistribution mode must be either "round_robin" or "lead_takeover".'
      });
    }

    const unassignedTasks = await all(
      `SELECT * FROM tasks WHERE assigned_to IS NULL AND status != 'completed' AND COALESCE(is_archived, 0) = 0 ORDER BY deadline ASC, id ASC`
    );

    if (unassignedTasks.length === 0) {
      return res.json({
        success: true,
        mode,
        affected_count: 0,
        message: 'No unassigned incomplete deliverables exist in the backlog.'
      });
    }

    if (mode === 'lead_takeover') {
      await run(
        `UPDATE tasks
         SET handover_status = 'lead_takeover',
             handover_from = COALESCE(handover_from, 'Lead Contingency Pool')
         WHERE assigned_to IS NULL AND status != 'completed' AND COALESCE(is_archived, 0) = 0`
      );

      await logAudit(null, 'TASKS_CLAIMED_LEAD_TAKEOVER', {
        task_ids: unassignedTasks.map(t => t.id),
        affected_count: unassignedTasks.length
      });

      return res.json({
        success: true,
        mode,
        affected_count: unassignedTasks.length,
        message: `${unassignedTasks.length} vacated deliverable(s) transferred to Lead Takeover (Vijay Ukande).`
      });
    }

    // mode === 'round_robin'
    const activeCandidates = await all(`
      SELECT c.id, c.name,
             COUNT(CASE WHEN t.status != 'completed' THEN 1 END) AS open_count
      FROM candidates c
      LEFT JOIN tasks t ON t.assigned_to = c.id
      WHERE c.governance_status = 'active'
      GROUP BY c.id
      ORDER BY open_count ASC, c.id ASC
    `);

    if (activeCandidates.length === 0) {
      return res.status(409).json({
        error: 'No Active Candidates',
        message: 'Zero active candidates remain in the cohort. Use Lead Takeover to claim all remaining deliverables.'
      });
    }

    const assignments = [];
    for (let i = 0; i < unassignedTasks.length; i++) {
      // Pick candidate with fewest current tasks on each iteration for balanced load
      activeCandidates.sort((a, b) => a.open_count - b.open_count || a.id - b.id);
      const target = activeCandidates[0];
      const task = unassignedTasks[i];

      await run(
        `UPDATE tasks
         SET assigned_to = ?,
             handover_status = 'reassigned',
             handover_from = COALESCE(handover_from, 'Contingency Backlog')
         WHERE id = ?`,
        [target.id, task.id]
      );

      target.open_count += 1;
      assignments.push({ task_id: task.id, title: task.title, new_assignee_id: target.id, new_assignee_name: target.name });

      await createNotification(
        target.id,
        'Contingency Deliverable Assigned',
        `Deliverable "${task.title}" was redistributed to your seat under cohort continuity rules.`,
        'warning'
      );
    }

    await logAudit(null, 'TASKS_REDISTRIBUTED_ROUND_ROBIN', {
      affected_count: assignments.length,
      assignments
    });

    res.json({
      success: true,
      mode,
      affected_count: assignments.length,
      assignments,
      message: `Redistributed ${assignments.length} vacated deliverable(s) cleanly across ${activeCandidates.length} active candidate(s).`
    });
  } catch (err) {
    console.error('[ERROR] [Governance::RedistributeTasks]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/governance/failsafe (Admin Only)
 * Returns Shadow Codebase module repository and lead failover readiness.
 */
app.get('/api/governance/failsafe', requireAdmin, async (req, res) => {
  try {
    const modules = await all('SELECT * FROM shadow_codebase ORDER BY module_code ASC');
    const deployedCount = modules.filter(m => m.is_deployed === 1).length;
    res.json({
      total_modules: modules.length,
      deployed_failsafes: deployedCount,
      readiness_index_pct: 100,
      modules
    });
  } catch (err) {
    console.error('[ERROR] [Governance::Failsafe]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/governance/failsafe/:moduleCode/toggle (Admin Only)
 * Engages or disengages the Lead Shadow Codebase failsafe backfill for a module.
 */
app.post('/api/governance/failsafe/:moduleCode/toggle', requireAdmin, async (req, res) => {
  try {
    const moduleCode = req.params.moduleCode.toUpperCase();
    const existing = await get('SELECT * FROM shadow_codebase WHERE module_code = ?', [moduleCode]);
    if (!existing) {
      return res.status(404).json({ error: 'Not Found', message: `Module code ${moduleCode} not found in shadow registry.` });
    }

    const nextState = existing.is_deployed === 1 ? 0 : 1;
    const nowIso = nextState === 1 ? new Date().toISOString() : null;
    const note = nextState === 1 ? 'Lead Golden Master manual failover engaged.' : 'Failsafe disengaged; candidate primary active.';

    await run(
      'UPDATE shadow_codebase SET is_deployed = ?, lead_backfilled_at = ?, notes = ? WHERE module_code = ?',
      [nextState, nowIso, note, moduleCode]
    );

    // Synchronize candidate failsafe flag if module matches target_path
    await run(
      'UPDATE candidates SET failsafe_active = ? WHERE target_repo_path = ?',
      [nextState, existing.target_path]
    );

    await logAudit(null, 'SHADOW_CODEBASE_FAILOVER_TOGGLED', {
      module_code: moduleCode,
      is_deployed: nextState,
      target_path: existing.target_path
    });

    res.json({
      success: true,
      module_code: moduleCode,
      is_deployed: nextState,
      message: nextState === 1 ? `Failsafe engaged for ${moduleCode}. Lead Golden Master active.` : `Failsafe disengaged for ${moduleCode}.`
    });
  } catch (err) {
    console.error('[ERROR] [Governance::FailsafeToggle]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * GET /api/governance/pipeline (Admin Only)
 * Real-time stream of GitHub Actions CI checks and Path-Guard evaluations.
 */
app.get('/api/governance/pipeline', requireAdmin, async (req, res) => {
  try {
    const telemetry = await all('SELECT * FROM pipeline_telemetry ORDER BY updated_at DESC LIMIT 50');
    res.json({
      total_runs: telemetry.length,
      pipeline: telemetry
    });
  } catch (err) {
    console.error('[ERROR] [Governance::Pipeline]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * POST /api/candidate/voluntary-exit (Candidate Auth)
 * Formal DO-326A Voluntary Exit Protocol: honorable withdrawal producing a Neutral Log.
 */
app.post('/api/candidate/voluntary-exit', requireCandidate, async (req, res) => {
  try {
    const candidate = req.candidate;
    const { reason, exit_ack } = req.body;

    if (!reason || reason.trim().length < 10) {
      return res.status(400).json({
        error: 'Validation Error',
        message: 'A formal departure explanation of at least 10 characters is required for voluntary exit logging.'
      });
    }

    if (!exit_ack) {
      return res.status(400).json({
        error: 'Validation Error',
        message: 'You must confirm the voluntary exit acknowledgment to finalize departure.'
      });
    }

    const exitTimestamp = new Date().toISOString();

    // 1. Update candidate record to neutral_exit and terminate online state
    await run(
      `UPDATE candidates 
       SET governance_status = 'neutral_exit', exit_reason = ?, exit_timestamp = ?, failsafe_active = 1, is_online = 0
       WHERE id = ?`,
      [reason.trim(), exitTimestamp, candidate.id]
    );

    // 2. Vacate incomplete tasks cleanly with handover provenance, close active telemetry sessions, & deploy Golden Master
    const vacatedTasks = await vacateCandidateWorkOnExit(candidate, 'neutral_exit');

    // 3. Log voluntary exit audit event
    await logAudit(candidate.id, 'CANDIDATE_VOLUNTARY_EXIT', {
      candidate_name: candidate.name,
      governance_status: 'neutral_exit',
      reason: reason.trim(),
      exit_timestamp: exitTimestamp,
      vacated_tasks_count: vacatedTasks.length
    });

    await sendAlert(
      'Voluntary Exit Protocol Triggered',
      `**${candidate.name}** initiated honorable DO-326A Voluntary Exit. ${vacatedTasks.length} deliverable(s) vacated for Lead Takeover / reassignment.`,
      'warning',
      [
        { name: 'Candidate', value: candidate.name, inline: true },
        { name: 'Vacated Deliverables', value: String(vacatedTasks.length), inline: true },
        { name: 'Reason', value: reason.trim(), inline: false }
      ]
    );

    res.json({
      success: true,
      governance_status: 'neutral_exit',
      exit_timestamp: exitTimestamp,
      vacated_tasks_count: vacatedTasks.length,
      message: 'Voluntary Exit Protocol concluded honorably. DO-326A Neutral Log filed and active deliverables safely preserved for handover.'
    });
  } catch (err) {
    console.error('[ERROR] [Candidate::VoluntaryExit]', err.message);
    res.status(500).json({ error: 'Internal Server Error', message: err.message });
  }
});

/**
 * Normalize external CI / Path-Guard status strings into the SQLite CHECK enum:
 * ('passed', 'failed', 'running', 'pending').
 */
function normalizePipelineStatus(raw, fallback = 'pending') {
  const val = String(raw || '').trim().toLowerCase();
  if (['passed', 'pass', 'success', 'passing', 'verified'].includes(val)) return 'passed';
  if (['failed', 'fail', 'failure', 'error', 'timed_out', 'cancelled'].includes(val)) return 'failed';
  if (['running', 'in_progress', 'queued', 'active'].includes(val)) return 'running';
  if (['pending', 'waiting'].includes(val)) return 'pending';
  return fallback;
}

/**
 * POST /api/webhooks/github (Public Ingress)
 * Ingests GitHub Webhooks (push, pull_request, issues, check_run, workflow_run)
 * across both tomos-swarm-sec and tomos-platform, logging both pipeline_telemetry
 * and audit_logs for Lead Architect (@Prime143) and squad contributors.
 */
app.post('/api/webhooks/github', async (req, res) => {
  try {
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    if (checkRateLimit(`webhook:${clientIp}`, 120, 60 * 1000)) {
      return res.status(429).json({
        error: 'Too Many Requests',
        message: 'Webhook rate limit exceeded.'
      });
    }

    const webhookSecret = process.env.GITHUB_WEBHOOK_SECRET;
    const adminKey = req.headers['x-admin-key'];
    const configuredAdminKey = process.env.ADMIN_API_KEY;
    const isAdminTrigger = Boolean(adminKey && configuredAdminKey && safeCompare(adminKey, configuredAdminKey));

    if (webhookSecret && !isAdminTrigger) {
      const sigHeader = req.headers['x-hub-signature-256'] || '';
      const rawPayload = req.rawBody !== undefined ? req.rawBody : JSON.stringify(req.body || {});
      const expectedSig = 'sha256=' + crypto.createHmac('sha256', webhookSecret).update(rawPayload).digest('hex');
      if (!safeCompare(String(sigHeader), expectedSig)) {
        await logAudit(null, 'WEBHOOK_SIGNATURE_REJECTED', { ip: clientIp });
        return res.status(401).json({ error: 'Unauthorized', message: 'Invalid GitHub webhook HMAC signature.' });
      }
    }

    const body = req.body || {};
    const event = String(req.headers['x-github-event'] || body.event || (body.commits || body.head_commit ? 'push' : (body.issue ? 'issues' : 'pull_request'))).toLowerCase();
    const repoFullName = String(body.repository?.full_name || 'Prime143/tomos-swarm-sec').slice(0, 120);
    const repoShort = repoFullName.split('/').pop() || repoFullName;
    const defaultRepoUrl = body.repository?.html_url && isSafeUrl(body.repository.html_url)
      ? body.repository.html_url
      : 'https://github.com/Prime143/tomos-swarm-sec';

    if (event === 'ping') {
      await logAudit(null, 'GITHUB_WEBHOOK_PING', {
        repo: repoFullName,
        actor: body.sender?.login ? `@${body.sender.login}` : 'GitHub',
        hookId: body.hook_id || null,
        zen: body.zen || ''
      });
      return res.status(200).json({ ok: true, event: 'ping', repo: repoFullName });
    }

    async function resolveGithubActor(rawLogin, branchHint = '') {
      const handle = String(rawLogin || '').replace(/^@/, '').trim();
      if (handle) {
        const matched = await get(
          'SELECT id, name, target_repo_path, github_username FROM candidates WHERE LOWER(TRIM(github_username)) = LOWER(?)',
          [handle]
        );
        if (matched) {
          return {
            candidateId: matched.id,
            candidateName: matched.name,
            targetPath: matched.target_repo_path || '',
            actorLabel: `${matched.name} (@${matched.github_username || handle})`
          };
        }
        if (handle.toLowerCase() === 'prime143' || handle.toLowerCase().includes('vijay')) {
          return {
            candidateId: null,
            candidateName: 'Vijay Bhagwat Ukande (@Prime143)',
            targetPath: '',
            actorLabel: 'Vijay Bhagwat Ukande (@Prime143)'
          };
        }
        return {
          candidateId: null,
          candidateName: `@${handle}`,
          targetPath: '',
          actorLabel: `@${handle}`
        };
      }
      if (branchHint) {
        const byBranch = await get(
          "SELECT id, name, target_repo_path, github_username FROM candidates WHERE LOWER(?) LIKE '%' || LOWER(name) || '%'",
          [branchHint]
        );
        if (byBranch) {
          return {
            candidateId: byBranch.id,
            candidateName: byBranch.name,
            targetPath: byBranch.target_repo_path || '',
            actorLabel: byBranch.name
          };
        }
      }
      return {
        candidateId: null,
        candidateName: 'External Contributor',
        targetPath: '',
        actorLabel: 'External Contributor'
      };
    }

    let candidateId = null;
    let candidateName = 'External Contributor';
    let actorLabel = 'External Contributor';
    let branch = 'main';
    let targetPath = `${repoShort}/`;
    let prNumber = null;
    let prTitle = `[${repoShort}] GitHub Event`;
    let prUrl = defaultRepoUrl;
    let commitSha = 'HEAD';
    let pathGuardStatus = 'pending';
    let ciStatus = 'pending';
    let ciRunUrl = null;
    let auditEventType = 'GITHUB_WEBHOOK_INGESTED';

    if (event === 'push' || (body.ref && (body.head_commit || Array.isArray(body.commits)))) {
      auditEventType = 'GITHUB_PUSH_INGESTED';
      branch = String(body.ref || 'refs/heads/main').replace(/^refs\/heads\//, '').slice(0, 100);
      const pusherHandle = body.head_commit?.author?.username || body.pusher?.name || body.sender?.login || '';
      const resolved = await resolveGithubActor(pusherHandle, branch);
      candidateId = resolved.candidateId;
      candidateName = resolved.candidateName;
      actorLabel = resolved.actorLabel;

      const head = body.head_commit || {};
      const commitCount = Array.isArray(body.commits) ? body.commits.length : (head.id ? 1 : 0);
      const changedFiles = [
        ...(Array.isArray(head.modified) ? head.modified : []),
        ...(Array.isArray(head.added) ? head.added : []),
        ...(Array.isArray(head.removed) ? head.removed : [])
      ];
      targetPath = changedFiles.length > 0
        ? `${repoShort}: ${String(changedFiles[0]).slice(0, 90)}${changedFiles.length > 1 ? ` (+${changedFiles.length - 1})` : ''}`
        : (resolved.targetPath ? `${repoShort}: ${resolved.targetPath}` : `${repoShort} (${branch})`);

      const rawSha = String(head.id || body.after || 'HEAD');
      commitSha = /^0+$/.test(rawSha) ? 'DELETED' : rawSha.substring(0, 7);
      const firstLineMsg = String(head.message || (body.deleted ? `Deleted branch ${branch}` : 'Git push')).split(/\r?\n/)[0].slice(0, 120);
      prTitle = `[${repoShort}] ${firstLineMsg}${commitCount > 1 ? ` (${commitCount} commits)` : ''}`;
      prUrl = head.url || body.compare || defaultRepoUrl;
      pathGuardStatus = 'passed';
      ciStatus = 'passed';
    } else if (body.pull_request) {
      auditEventType = 'GITHUB_PR_INGESTED';
      prNumber = body.pull_request.number;
      prTitle = `[${repoShort}] ${body.pull_request.title || `PR #${prNumber}`}`.slice(0, 160);
      prUrl = body.pull_request.html_url || defaultRepoUrl;
      branch = body.pull_request.head ? body.pull_request.head.ref : 'feature/patch';
      commitSha = body.pull_request.head && body.pull_request.head.sha ? body.pull_request.head.sha.substring(0, 7) : 'HEAD';

      const githubUsername = body.pull_request.user?.login || body.sender?.login || '';
      const resolved = await resolveGithubActor(githubUsername, branch);
      candidateId = resolved.candidateId;
      candidateName = resolved.candidateName;
      actorLabel = resolved.actorLabel;
      targetPath = resolved.targetPath ? `${repoShort}: ${resolved.targetPath}` : `${repoShort} (${branch})`;

      if (body.action === 'opened' || body.action === 'reopened' || body.action === 'synchronize') {
        ciStatus = normalizePipelineStatus(body.ci_status, 'running');
        pathGuardStatus = normalizePipelineStatus(body.path_guard_status, 'running');
      } else if (body.action === 'closed') {
        ciStatus = body.pull_request.merged ? 'passed' : normalizePipelineStatus(body.ci_status, 'failed');
        pathGuardStatus = body.pull_request.merged ? 'passed' : normalizePipelineStatus(body.path_guard_status, 'pending');
      } else {
        ciStatus = normalizePipelineStatus(body.ci_status, 'pending');
        pathGuardStatus = normalizePipelineStatus(body.path_guard_status, 'pending');
      }
    } else if (body.issue) {
      auditEventType = 'GITHUB_ISSUE_INGESTED';
      const issue = body.issue;
      const issueActor = body.sender?.login || issue.assignee?.login || issue.user?.login || '';
      const resolved = await resolveGithubActor(issueActor);
      candidateId = resolved.candidateId;
      candidateName = resolved.candidateName;
      actorLabel = resolved.actorLabel;
      targetPath = `${repoShort}: issue #${issue.number}`;
      prTitle = `[${repoShort}] Issue #${issue.number} (${body.action || 'updated'}): ${String(issue.title || '').slice(0, 110)}`;
      prUrl = issue.html_url || defaultRepoUrl;
      commitSha = `ISS-${issue.number}`;
      pathGuardStatus = 'passed';
      ciStatus = issue.state === 'closed' ? 'passed' : 'running';
    } else if (body.check_run || body.workflow_run) {
      auditEventType = 'GITHUB_CI_CHECK_INGESTED';
      const runObj = body.check_run || body.workflow_run;
      ciStatus = normalizePipelineStatus(runObj.conclusion || runObj.status, 'running');
      commitSha = runObj.head_sha ? runObj.head_sha.substring(0, 7) : 'HEAD';
      ciRunUrl = runObj.html_url || null;
      prTitle = `[${repoShort}] ${runObj.name || 'CI Check Run'}`;
      branch = runObj.head_branch || branch;

      if (Array.isArray(runObj.pull_requests) && runObj.pull_requests.length > 0) {
        prNumber = runObj.pull_requests[0].number || prNumber;
        if (runObj.pull_requests[0].head?.ref) {
          branch = runObj.pull_requests[0].head.ref;
        }
      }

      const prevRow = commitSha !== 'HEAD'
        ? await get('SELECT * FROM pipeline_telemetry WHERE commit_sha = ? ORDER BY id DESC LIMIT 1', [commitSha])
        : null;

      if (prevRow) {
        candidateId = prevRow.candidate_id;
        candidateName = prevRow.candidate_name;
        actorLabel = prevRow.candidate_name;
        targetPath = prevRow.target_path || targetPath;
        prNumber = prNumber || prevRow.pr_number;
        prUrl = prevRow.pr_url || prUrl;
        branch = prevRow.branch || branch;
        pathGuardStatus = prevRow.path_guard_status || 'pending';
      } else {
        const senderLogin = runObj.actor?.login || body.sender?.login || '';
        const resolved = await resolveGithubActor(senderLogin, branch);
        candidateId = resolved.candidateId;
        candidateName = resolved.candidateName;
        actorLabel = resolved.actorLabel;
      }

      if (/path[-_\s]?guard|blast|boundary|lane/i.test(prTitle)) {
        pathGuardStatus = ciStatus;
      }
    } else if (body.candidate_id || body.github_username || body.actor) {
      if (body.candidate_id) {
        const matched = await get('SELECT id, name, target_repo_path, github_username FROM candidates WHERE id = ?', [body.candidate_id]);
        if (matched) {
          candidateId = matched.id;
          candidateName = matched.name;
          actorLabel = `${matched.name} (@${matched.github_username || ''})`;
          targetPath = matched.target_repo_path || targetPath;
        }
      } else {
        const resolved = await resolveGithubActor(body.github_username || body.actor || '');
        candidateId = resolved.candidateId;
        candidateName = resolved.candidateName;
        actorLabel = resolved.actorLabel;
        targetPath = resolved.targetPath || targetPath;
      }
      branch = body.branch || branch;
      targetPath = body.target_path || targetPath;
      prNumber = body.pr_number || prNumber;
      prTitle = body.pr_title || prTitle;
      prUrl = body.pr_url || prUrl;
      commitSha = body.commit_sha ? String(body.commit_sha).substring(0, 7) : commitSha;
      pathGuardStatus = normalizePipelineStatus(body.path_guard_status, 'passed');
      ciStatus = normalizePipelineStatus(body.ci_status, 'passed');
      ciRunUrl = body.ci_run_url || ciRunUrl;
    }

    if (prUrl && !isSafeUrl(prUrl)) {
      prUrl = defaultRepoUrl;
    }
    if (ciRunUrl && !isSafeUrl(ciRunUrl)) {
      ciRunUrl = null;
    }

    await run(
      `INSERT INTO pipeline_telemetry 
       (candidate_id, candidate_name, branch, target_path, pr_number, pr_title, pr_url, commit_sha, path_guard_status, ci_status, ci_run_url, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
      [candidateId, candidateName, branch, targetPath, prNumber, prTitle, prUrl, commitSha, pathGuardStatus, ciStatus, ciRunUrl]
    );

    await logAudit(candidateId, auditEventType, {
      repo: repoFullName,
      actor: actorLabel,
      event,
      action: body.action || null,
      branch,
      targetPath,
      prNumber,
      title: prTitle,
      url: prUrl,
      commitSha,
      pathGuardStatus,
      ciStatus,
      ip: req.ip || req.socket.remoteAddress
    });

    res.status(202).json({
      success: true,
      event_type: event,
      audit_event_type: auditEventType,
      matched_candidate_id: candidateId,
      matched_candidate_name: candidateName,
      message: 'Telemetry ingress recorded in pipeline and audit trail.'
    });
  } catch (err) {
    console.error('[ERROR] [Webhook::GitHub]', err.message);
    res.status(500).json({ error: 'Webhook Ingress Error', message: err.message });
  }
});

// ============================================================================
// Public Corporate Identity & Legal / Compliance Routes
// ============================================================================
app.get('/api/public/company-profile', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json(getCompanyProfile());
});

app.get('/api/public/roadmap', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json(getProgramRoadmap());
});

app.get('/compliance', (req, res) => {
  res.type('html').send(renderCompliancePage());
});

app.get('/privacy', (req, res) => {
  res.type('html').send(renderPrivacyPage());
});

app.get('/terms', (req, res) => {
  res.type('html').send(renderTermsPage());
});

app.get('/security', (req, res) => {
  res.type('html').send(renderSecurityPage());
});

app.get('/.well-known/security.txt', (req, res) => {
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(renderSecurityTxt(req));
});

// ============================================================================
// Frontend Portal Routes (Hardened & Obscured)
// ============================================================================
const LEAD_PORTAL_ROUTE = process.env.LEAD_PORTAL_ROUTE || '/lead-hub';

// Secure Lead Governance Console on custom obscured slug
app.get(LEAD_PORTAL_ROUTE, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'lead-portal.html'));
});

// Candidate Workstation Portal
app.get('/workstation', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'workstation.html'));
});

// Explicit rejection for common administrative discovery scans
app.get(['/admin', '/administrator', '/admin-panel', '/wp-admin'], (req, res) => {
  res.status(404).json({ error: 'Not Found' });
});

// Public Work Documentation Portal & Admin Publishing Vault Routes + Visitor Analytics
app.use(visitorsTracker.createRouter(requireAdmin));
app.use(createPublicDocumentsRouter({ requireAdmin, get, all, run, logAudit, visitorsTracker, isAdminRequest }));

app.get('/api/public/videos', async (req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=300');
  try {
    const catalog = await getLiveVideoCatalog();
    res.json(catalog);
  } catch (err) {
    console.warn('[WARN] [Videos] Falling back to static catalog:', err.message);
    res.json(getPublicVideoCatalog());
  }
});

app.get('/videos', (req, res) => {
  visitorsTracker.recordVisitIfHuman(req, '/videos').catch(() => { });
  res.sendFile(path.join(__dirname, 'public', 'videos.html'));
});

app.get('/docs', (req, res) => {
  visitorsTracker.recordVisitIfHuman(req, '/docs').catch(() => { });
  res.sendFile(path.join(__dirname, 'public', 'docs.html'));
});

// Default gateway root & dedicated public project portfolio page
app.get('/projects', (req, res) => {
  visitorsTracker.recordVisitIfHuman(req, '/projects').catch(() => { });
  res.sendFile(path.join(__dirname, 'public', 'projects.html'));
});

app.get('/robots.txt', (req, res) => {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const host = req.get('host') || 'tomoscorp.in';
  const leadSlug = LEAD_PORTAL_ROUTE.startsWith('/') ? LEAD_PORTAL_ROUTE : `/${LEAD_PORTAL_ROUTE}`;
  res.type('text/plain');
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.send([
    'User-agent: *',
    'Allow: /',
    'Allow: /projects',
    'Allow: /docs',
    'Allow: /videos',
    'Allow: /compliance',
    'Allow: /privacy',
    'Allow: /terms',
    'Allow: /security',
    'Allow: /js/',
    'Allow: /images/',
    'Allow: /api/public/',
    `Disallow: ${leadSlug}`,
    'Disallow: /workstation',
    'Disallow: /api/',
    'Disallow: /uploads/',
    `Sitemap: ${proto}://${host}/sitemap.xml`
  ].join('\n'));
});

app.get('/sitemap.xml', (req, res) => {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const host = req.get('host') || 'tomoscorp.in';
  const baseUrl = `${proto}://${host}`;
  const urls = [
    { loc: '/', priority: '1.0', changefreq: 'daily' },
    { loc: '/projects', priority: '0.9', changefreq: 'weekly' },
    { loc: '/docs', priority: '0.9', changefreq: 'weekly' },
    { loc: '/videos', priority: '0.8', changefreq: 'weekly' },
    { loc: '/compliance', priority: '0.5', changefreq: 'monthly' },
    { loc: '/privacy', priority: '0.4', changefreq: 'monthly' },
    { loc: '/terms', priority: '0.4', changefreq: 'monthly' },
    { loc: '/security', priority: '0.6', changefreq: 'monthly' }
  ];
  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls.map((u) => `  <url><loc>${baseUrl}${u.loc}</loc><changefreq>${u.changefreq}</changefreq><priority>${u.priority}</priority></url>`),
    '</urlset>'
  ].join('\n');
  res.type('application/xml');
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.send(xml);
});

app.get(['/favicon.ico', '/favicon.png'], (req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.status(204).end();
});

app.get('/', (req, res) => {
  visitorsTracker.recordVisitIfHuman(req, '/').catch(() => { });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ============================================================================
// Global Error & 404 Handlers
// ============================================================================
app.use((req, res) => {
  res.status(404).json({ error: 'Not Found', path: req.originalUrl });
});

app.use((err, req, res, next) => {
  const statusCode = err.status || err.statusCode || 500;
  if (statusCode >= 500) {
    console.error('[CRITICAL] Unhandled Server Exception:', err);
  }
  const clientMessage = statusCode >= 500 && process.env.NODE_ENV === 'production'
    ? 'An internal server error occurred.'
    : (err.message || 'Request failed.');
  res.status(statusCode).json({
    error: statusCode === 413 ? 'Payload Too Large' : (statusCode >= 500 ? 'Internal Server Error' : (err.name || 'Error')),
    message: clientMessage
  });
});

// ============================================================================
// Server Bootstrap & Lifecycle
// ============================================================================
let resolveStartupReady = null;
const startupReady = new Promise((resolve) => {
  resolveStartupReady = resolve;
});

const server = app.listen(PORT, async () => {
  const profile = getCompanyProfile();
  console.log(`\n================================================================`);
  console.log(`[DevSecOps] ${profile.displayName} Governance Server listening on port ${PORT}`);
  console.log(`[DevSecOps] Environment: ${process.env.NODE_ENV || 'development'}`);
  console.log(`[DevSecOps] Entity Mode: ${profile.incorporationStatus ? 'Incorporated (' + profile.cin + ')' : 'Pre-Incorporation (' + profile.registeredName + ')'}`);
  console.log(`================================================================`);

  if (process.env.NODE_ENV === 'production' && !process.env.GITHUB_WEBHOOK_SECRET) {
    console.warn('[WARN] [Security] GITHUB_WEBHOOK_SECRET is unset in production; GitHub webhook HMAC signature verification is disabled.');
  }

  // Register automatic failover reseed hook if runtime outage promotes backup or local DB
  registerFailoverHook(async (newBackend, reason) => {
    await seedInitialCandidates();
    await logAudit(null, 'DATABASE_FAILOVER_ACTIVATED', { activeBackend: newBackend, reason });
  });

  // Seed cohort candidates if registry is empty
  await seedInitialCandidates();

  // Mirror Primary -> Backup Turso immediately and every 30 minutes when configured
  const initSync = await syncBackupDatabase();
  if (initSync.synced) {
    console.log(`[INFO] [DevSecOps] Initial backup DB mirror synced (${initSync.rowsMirrored} rows).`);
  }
  const mirrorTimer = setInterval(() => {
    syncBackupDatabase().catch(() => { });
  }, 30 * 60 * 1000);
  if (mirrorTimer.unref) mirrorTimer.unref();

  // Reconcile presence on startup: close unclocked or >4h stale sessions, preserve live clocked-in sessions across restarts
  await run(`
    UPDATE activity_logs
    SET status = 'closed'
    WHERE status = 'active'
      AND (
        active_task_id IS NULL
        OR (strftime('%s', 'now') - strftime('%s', last_heartbeat)) > 14400
      )
  `);
  await run(`
    UPDATE candidates
    SET is_online = CASE WHEN EXISTS (
      SELECT 1 FROM activity_logs al
      WHERE al.candidate_id = candidates.id
        AND al.status = 'active'
        AND al.active_task_id IS NOT NULL
        AND (strftime('%s', 'now') - strftime('%s', al.last_heartbeat)) <= 14400
    ) THEN 1 ELSE 0 END
  `);
  await logAudit(null, 'SERVER_STARTUP_PRESENCE_RESET', {
    message: 'Unclocked/stale sessions closed on boot; active clocked-in deliverable sessions preserved.'
  });

  // Start background governance sweeper (session idle & task overdue checks)
  startSweeper();

  // Sync @tomos_corp YouTube RSS feed in background (zero API key) and refresh every 10 minutes
  if (process.env.YOUTUBE_SYNC_DISABLED !== '1' && process.env.NODE_ENV !== 'test') {
    syncYoutubeFeed().then((r) => {
      if (r && r.synced) {
        console.log(`[INFO] [Videos] YouTube RSS synced (${r.parsedCount} entries, ${r.newCount} new uploads).`);
      }
    }).catch(() => { });
    const ytTimer = setInterval(() => {
      syncYoutubeFeed().catch(() => { });
    }, 10 * 60 * 1000);
    if (ytTimer.unref) ytTimer.unref();
  }

  if (resolveStartupReady) resolveStartupReady();
});

module.exports = { app, server, startupReady };


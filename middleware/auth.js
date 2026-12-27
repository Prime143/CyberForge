/**
 * TOMOS Corporation DevSecOps - Authentication & Governance Middlewares
 * 
 * Security hardening per OWASP ASVS & CIS Benchmark controls:
 * - CWE-208: Timing-safe credential comparison (crypto.timingSafeEqual)
 * - CWE-307: Account lockout on repeated failures
 * - CWE-287: Parameterized token lookup (zero SQLi)
 * - CWE-532: No credential exposure in logs (token prefix only)
 */

const crypto = require('crypto');
const { get, run, logAudit } = require('../database');
require('dotenv').config();

// IP-based brute-force protection across auth endpoints (CWE-307)
const authFailMap = new Map(); // key: ip, value: { count, resetAt }
const AUTH_MAX_FAILS = 15;
const AUTH_WINDOW_MS = 15 * 60 * 1000;

function isAuthRateLimited(ip) {
  const now = Date.now();
  const entry = authFailMap.get(ip);
  if (!entry) return false;
  if (now > entry.resetAt) {
    authFailMap.delete(ip);
    return false;
  }
  return entry.count >= AUTH_MAX_FAILS;
}

function recordAuthFailure(ip) {
  const now = Date.now();
  const entry = authFailMap.get(ip);
  if (!entry || now > entry.resetAt) {
    authFailMap.set(ip, { count: 1, resetAt: now + AUTH_WINDOW_MS });
  } else {
    entry.count++;
  }
}

function clearAuthFailures(ip) {
  authFailMap.delete(ip);
}

/**
 * Constant-time string comparison to prevent timing-based token oracle attacks.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const aBuf = Buffer.from(a, 'utf8');
  const bBuf = Buffer.from(b, 'utf8');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

/**
 * Admin Authentication Middleware
 * Validates 'x-admin-key' against ADMIN_API_KEY environment variable.
 * Uses timing-safe comparison and brute-force IP lockout.
 */
async function requireAdmin(req, res, next) {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  if (isAuthRateLimited(clientIp)) {
    return res.status(429).json({
      error: 'Too Many Requests',
      message: 'Too many failed authentication attempts. Please wait 15 minutes before retrying.'
    });
  }

  const adminKey = req.headers['x-admin-key'];
  const configuredKey = process.env.ADMIN_API_KEY;

  if (!adminKey || !configuredKey || !safeCompare(adminKey, configuredKey)) {
    recordAuthFailure(clientIp);
    try {
      await logAudit(null, 'UNAUTHORIZED_ADMIN_ACCESS_ATTEMPT', {
        ip: clientIp,
        path: req.originalUrl,
        method: req.method
      });
    } catch (_) {}

    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Missing or invalid administrator API key.'
    });
  }

  clearAuthFailures(clientIp);
  req.isAdmin = true;
  next();
}

/**
 * Candidate Authentication Middleware
 * Validates 'Authorization: Bearer <access_token>' against the candidates table.
 * Invalidates default_token once custom_token_set = 1.
 */
async function requireCandidate(req, res, next) {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  if (isAuthRateLimited(clientIp)) {
    return res.status(429).json({
      error: 'Too Many Requests',
      message: 'Too many failed authentication attempts. Please wait 15 minutes before retrying.'
    });
  }

  const authHeader = req.headers['authorization'];

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Candidate access token required. Header format: Authorization: Bearer <access_token>'
    });
  }

  const token = authHeader.substring(7).trim();

  if (!token) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Empty candidate access token provided.'
    });
  }

  try {
    // Once a candidate rotates to a custom key (custom_token_set = 1), only access_token is valid
    const candidate = await get(
      `SELECT id, name, role, access_token, default_token, custom_token_set, 
              custom_token_created_at, token_reset_requested, token_reset_reason, 
              token_entropy_score, governance_status, exit_reason, exit_timestamp, 
              do326a_track, target_repo_path, github_username, failsafe_active, 
              is_online, created_at, failed_attempts, locked_until, must_change_token,
              last_login_at, last_login_ip
       FROM candidates
       WHERE access_token = ? OR (COALESCE(custom_token_set, 0) = 0 AND default_token = ?)`,
      [token, token]
    );

    if (!candidate) {
      recordAuthFailure(clientIp);
      await logAudit(null, 'INVALID_CANDIDATE_TOKEN_ATTEMPT', {
        ip: clientIp,
        tokenExcerpt: token.substring(0, 6) + '...',
        path: req.originalUrl
      });

      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid candidate access token.'
      });
    }

    // CWE-307: Account lockout enforcement
    if (candidate.locked_until) {
      const lockExpiry = new Date(candidate.locked_until);
      if (lockExpiry > new Date()) {
        const remainingMs = lockExpiry - new Date();
        const remainingMin = Math.ceil(remainingMs / 60000);
        await logAudit(candidate.id, 'AUTH_ATTEMPT_WHILE_LOCKED', {
          ip: clientIp,
          remainingMinutes: remainingMin
        });
        return res.status(423).json({
          error: 'Account Locked',
          message: `Account temporarily locked due to repeated failed authentication attempts. Try again in ${remainingMin} minute(s).`
        });
      }
      // Lock expired — clear it
      run('UPDATE candidates SET locked_until = NULL, failed_attempts = 0 WHERE id = ?', [candidate.id]).catch(() => {});
    }

    // Strict Governance Access Guard: Decommissioned candidates cannot hold an active session
    if (candidate.governance_status === 'adverse_log' || candidate.governance_status === 'neutral_exit') {
      await logAudit(candidate.id, 'DECOMMISSIONED_ACCESS_BLOCKED', {
        ip: clientIp,
        governance_status: candidate.governance_status,
        path: req.originalUrl
      });
      await run('UPDATE candidates SET is_online = 0 WHERE id = ?', [candidate.id]);
      return res.status(403).json({
        error: 'Access Decommissioned',
        message: `Workstation access is closed (${candidate.governance_status}). Contact Lead Governance Administrators.`
      });
    }

    clearAuthFailures(clientIp);
    req.candidate = candidate;
    next();
  } catch (err) {
    console.error('[ERROR] [AuthMiddleware] Verification error:', err.message);
    res.status(500).json({ error: 'Internal server error during authentication' });
  }
}

/**
 * Allows either authenticated Lead Admin OR authenticated Candidate (for shared endpoints like /api/upload).
 */
async function requireCandidateOrAdmin(req, res, next) {
  const adminKey = req.headers['x-admin-key'];
  const configuredKey = process.env.ADMIN_API_KEY;
  if (adminKey && configuredKey && safeCompare(adminKey, configuredKey)) {
    req.isAdmin = true;
    return next();
  }
  return requireCandidate(req, res, next);
}

module.exports = {
  safeCompare,
  requireAdmin,
  requireCandidate,
  requireCandidateOrAdmin
};

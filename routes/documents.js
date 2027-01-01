/**
 * TOMOS Corporation — Public Work Documentation & Admin Publishing Routes
 *
 * Security Guarantees:
 * - Strict separation between internal task artifacts (/uploads/tasks) and cleared public docs.
 * - Visitors may ONLY view metadata and download files where is_published = 1.
 * - Server-side allowlist blocks executable/script/config extensions (.exe, .sh, .js, .html, .svg, .env, .db).
 * - Pre-publish secret/PII scanner inspects text-based files (.md, .txt, .csv) for tokens, private keys,
 *   webhook URLs, and env secrets — rejecting leaks or applying explicit redaction prior to disk write.
 * - Downloads enforce path containment (CWE-22), attachment disposition, nosniff, and sandbox CSP.
 */

const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const MAX_PUBLIC_DOC_BYTES = 10 * 1024 * 1024;

const ALLOWED_PUBLIC_EXTENSIONS = {
  '.pdf': 'application/pdf',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.zip': 'application/zip'
};

const TEXT_SCANNABLE_EXTS = new Set(['.md', '.txt', '.csv']);
const VALID_CATEGORIES = new Set([
  'architecture',
  'research',
  'compliance',
  'sprint_report',
  'release_notes',
  'whitepaper',
  'general'
]);

const SECRET_PATTERNS = [
  { label: 'PEM Private Key', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { label: 'Server Env Secret Assignment', regex: /\b(?:ADMIN_API_KEY|GITHUB_WEBHOOK_SECRET|VAPID_PRIVATE_KEY|DISCORD_WEBHOOK_URL)\s*=\s*[^\s\r\n]+/g },
  { label: 'Discord Webhook URL', regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[^\s)"']+/g },
  { label: 'Bearer / Token Credential Assignment', regex: /(?:Authorization:\s*Bearer\s+|(?:access_token|default_token|x-admin-key)\s*[:=]\s*["']?)[A-Za-z0-9_.\-]{12,}["']?/gi },
  { label: 'Revoked Token Marker', regex: /\bREVOKED_[a-f0-9]{16,}\b/g },
  { label: 'Private ntfy Channel Topic', regex: /\bcf-[a-f0-9]{20,}\b/g }
];

function resolvePublicDocsDir(customBaseDir = null) {
  const targetDir = customBaseDir || path.join(__dirname, '..', 'storage', 'public-docs');
  try {
    if (!fs.existsSync(targetDir)) fs.mkdirSync(targetDir, { recursive: true });
    const probe = path.join(targetDir, '.probe');
    fs.writeFileSync(probe, 'ok');
    fs.unlinkSync(probe);
    return targetDir;
  } catch (_) {
    const tmpDir = path.join(os.tmpdir(), 'tomos_public_docs');
    if (!fs.existsSync(tmpDir)) fs.mkdirSync(tmpDir, { recursive: true });
    return tmpDir;
  }
}

/**
 * Scans UTF-8 text documents for credentials, webhook URLs, private keys, or live DB tokens.
 * When autoRedact is true, replaces matches with [REDACTED_FOR_PUBLIC_RELEASE].
 */
async function inspectAndSanitizePublicBuffer(buffer, ext, all, { autoRedact = false } = {}) {
  if (!TEXT_SCANNABLE_EXTS.has(ext)) {
    return { blocked: false, buffer, findings: [], redactionsApplied: 0 };
  }

  let text = buffer.toString('utf8');
  const findings = new Set();
  let redactionsApplied = 0;

  for (const rule of SECRET_PATTERNS) {
    rule.regex.lastIndex = 0;
    const matches = text.match(rule.regex);
    if (matches && matches.length > 0) {
      findings.add(rule.label);
      if (autoRedact) {
        text = text.replace(rule.regex, () => {
          redactionsApplied++;
          return '[REDACTED_FOR_PUBLIC_RELEASE]';
        });
      }
    }
  }

  // Exact checks against configured server secrets & active DB tokens
  const dynamicSecrets = [];
  for (const envKey of ['ADMIN_API_KEY', 'GITHUB_WEBHOOK_SECRET', 'VAPID_PRIVATE_KEY', 'DISCORD_WEBHOOK_URL']) {
    const val = (process.env[envKey] || '').trim();
    if (val && val.length >= 10 && !val.includes('webhooks/...')) {
      dynamicSecrets.push({ label: `Configured ${envKey}`, value: val });
    }
  }

  try {
    const rows = await all('SELECT access_token, default_token, ntfy_topic FROM candidates');
    for (const r of rows) {
      if (r.access_token && r.access_token.length >= 10) {
        dynamicSecrets.push({ label: 'Candidate Access Token', value: r.access_token });
      }
      if (r.default_token && r.default_token.length >= 10) {
        dynamicSecrets.push({ label: 'Candidate Default Token', value: r.default_token });
      }
      if (r.ntfy_topic && r.ntfy_topic.length >= 10) {
        dynamicSecrets.push({ label: 'Candidate Private ntfy Topic', value: r.ntfy_topic });
      }
    }
  } catch (_) {}

  for (const sec of dynamicSecrets) {
    if (text.includes(sec.value)) {
      findings.add(sec.label);
      if (autoRedact) {
        const parts = text.split(sec.value);
        redactionsApplied += parts.length - 1;
        text = parts.join('[REDACTED_FOR_PUBLIC_RELEASE]');
      }
    }
  }

  if (findings.size > 0 && !autoRedact) {
    return {
      blocked: true,
      buffer,
      findings: Array.from(findings),
      redactionsApplied: 0
    };
  }

  return {
    blocked: false,
    buffer: autoRedact && redactionsApplied > 0 ? Buffer.from(text, 'utf8') : buffer,
    findings: Array.from(findings),
    redactionsApplied
  };
}

function serializePublicDoc(row) {
  return {
    id: row.id,
    title: row.title,
    category: row.category,
    summary: row.summary,
    version: row.version || 'v1.0',
    file_name: row.file_name,
    file_size: row.file_size,
    mime_type: row.mime_type,
    sha256_hash: row.sha256_hash,
    redaction_note: row.redaction_note || '',
    download_count: row.download_count || 0,
    published_at: row.published_at || row.created_at,
    download_url: `/api/public/documents/${row.id}/download`
  };
}

function createPublicDocumentsRouter({
  requireAdmin,
  get,
  all,
  run,
  logAudit,
  storageDir = null,
  visitorsTracker = null,
  isAdminRequest = null
}) {
  const router = express.Router();
  const docsDir = resolvePublicDocsDir(storageDir);

  // Visitor: List published documentation only (never drafts, stored_filename, file_data_b64, or internal telemetry)
  router.get('/api/public/documents', async (req, res) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      const rows = await all(
        `SELECT id, title, category, summary, version, file_name, file_size, mime_type, sha256_hash, redaction_note, download_count, published_at, created_at
         FROM public_documents
         WHERE is_published = 1
         ORDER BY id DESC`
      );
      res.json({
        total: rows.length,
        documents: rows.map(serializePublicDoc)
      });
    } catch (err) {
      console.error('[ERROR] [PublicDocs::List]', err.message);
      res.status(500).json({ error: 'Internal Server Error', message: 'Failed to load public documentation.' });
    }
  });

  // Visitor: Safe forced-attachment download strictly for is_published = 1 documents
  // Serves from local cache when warm and transparently restores from Turso DB after redeploys.
  router.get('/api/public/documents/:id/download', async (req, res) => {
    try {
      const docId = parseInt(req.params.id, 10);
      if (!Number.isInteger(docId) || docId <= 0) {
        return res.status(400).json({ error: 'Bad Request', message: 'Invalid document ID.' });
      }

      const isAdminCall = typeof isAdminRequest === 'function' ? isAdminRequest(req) : false;
      if (visitorsTracker && !isAdminCall) {
        const mode = await visitorsTracker.getCheckinMode();
        if (mode === 'required') {
          const dlToken = req.query.dl_token || req.headers['x-download-token'] || '';
          if (!visitorsTracker.verifyDownloadToken(dlToken, docId)) {
            return res.status(403).json({
              error: 'Check-In Required',
              message: 'Please complete the brief visitor check-in on /docs before downloading this file.'
            });
          }
        }
      }

      const doc = await get(
        'SELECT id, file_name, stored_filename, mime_type, is_published, file_data_b64 FROM public_documents WHERE id = ? AND is_published = 1',
        [docId]
      );
      if (!doc) {
        return res.status(404).json({ error: 'Not Found', message: 'Requested public document is unavailable.' });
      }

      const safeStoredName = path.basename(doc.stored_filename || '');
      const fullPath = path.resolve(docsDir, safeStoredName);
      let fileBuffer = null;

      if (fullPath.startsWith(path.resolve(docsDir) + path.sep) && fs.existsSync(fullPath)) {
        fileBuffer = fs.readFileSync(fullPath);
      } else if (doc.file_data_b64) {
        fileBuffer = Buffer.from(doc.file_data_b64, 'base64');
        try {
          if (fullPath.startsWith(path.resolve(docsDir) + path.sep)) {
            fs.writeFileSync(fullPath, fileBuffer);
          }
        } catch (_) {}
      }

      if (!fileBuffer || fileBuffer.length === 0) {
        return res.status(404).json({ error: 'Not Found', message: 'Document asset not found in storage or database.' });
      }

      await run('UPDATE public_documents SET download_count = download_count + 1 WHERE id = ?', [doc.id]);
      if (visitorsTracker && !isAdminCall) {
        visitorsTracker.recordVisitIfHuman(req, `download:${doc.id}`, { docId: doc.id }).catch(() => {});
      }

      const safeDownloadName = String(doc.file_name || 'tomos-document')
        .replace(/[^\w.\-() ]+/g, '_')
        .slice(0, 100);

      res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${safeDownloadName}"`);
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Length', fileBuffer.length);
      return res.send(fileBuffer);
    } catch (err) {
      console.error('[ERROR] [PublicDocs::Download]', err.message);
      res.status(500).json({ error: 'Download Error', message: 'Unable to stream requested document.' });
    }
  });

  // Admin: List all uploaded public docs & staged drafts
  router.get('/api/admin/documents', requireAdmin, async (req, res) => {
    try {
      const rows = await all(
        `SELECT id, title, category, summary, version, file_name, file_size, mime_type, sha256_hash, redaction_note, is_published, download_count, published_at, created_at,
                CASE WHEN file_data_b64 IS NOT NULL AND LENGTH(file_data_b64) > 0 THEN 1 ELSE 0 END AS has_db_blob
         FROM public_documents
         ORDER BY id DESC`
      );
      res.json({
        total: rows.length,
        published_count: rows.filter(r => r.is_published === 1).length,
        documents: rows.map(r => ({
          ...serializePublicDoc(r),
          is_published: r.is_published === 1 ? 1 : 0,
          has_db_blob: Number(r.has_db_blob) === 1,
          created_at: r.created_at
        }))
      });
    } catch (err) {
      console.error('[ERROR] [AdminDocs::List]', err.message);
      res.status(500).json({ error: 'Internal Server Error', message: err.message });
    }
  });

  // Admin: Upload & optionally sanitize/publish work documentation (12MB JSON body for 10MB decoded asset)
  router.post('/api/admin/documents', requireAdmin, express.json({ limit: '12mb' }), async (req, res) => {
    try {
      const {
        title,
        category = 'architecture',
        summary,
        version = 'v1.0',
        redaction_note = 'Reviewed & sanitized for public release — internal credentials, tokens, and operational telemetry excluded.',
        is_published = true,
        auto_redact = true,
        filename,
        file_data
      } = req.body || {};

      if (!title || !String(title).trim() || !summary || !String(summary).trim() || !filename || !file_data) {
        return res.status(400).json({
          error: 'Validation Error',
          message: 'title, summary, filename, and file_data (base64) are required.'
        });
      }

      const cleanCat = VALID_CATEGORIES.has(String(category).trim().toLowerCase())
        ? String(category).trim().toLowerCase()
        : 'general';
      const origName = path.basename(String(filename).trim());
      const ext = path.extname(origName).toLowerCase();

      if (!ALLOWED_PUBLIC_EXTENSIONS[ext]) {
        return res.status(400).json({
          error: 'Security Guard Triggered',
          message: `File type "${ext || 'unknown'}" is not allowed for public documentation. Allowed: ${Object.keys(ALLOWED_PUBLIC_EXTENSIONS).join(', ')}`
        });
      }

      const base64Data = String(file_data).replace(/^data:.*?;base64,/, '');
      const rawBuffer = Buffer.from(base64Data, 'base64');

      if (!rawBuffer.length || rawBuffer.length > MAX_PUBLIC_DOC_BYTES) {
        return res.status(rawBuffer.length > MAX_PUBLIC_DOC_BYTES ? 413 : 400).json({
          error: rawBuffer.length > MAX_PUBLIC_DOC_BYTES ? 'Payload Too Large' : 'Validation Error',
          message: 'Document must be non-empty and at most 10 MB.'
        });
      }

      const scan = await inspectAndSanitizePublicBuffer(rawBuffer, ext, all, {
        autoRedact: Boolean(auto_redact)
      });
      if (scan.blocked) {
        await logAudit(null, 'ADMIN_PUBLIC_DOC_LEAK_BLOCKED', {
          filename: origName,
          detectedCategories: scan.findings,
          ip: req.ip || req.socket.remoteAddress
        });
        return res.status(400).json({
          error: 'Sensitive Information Detected',
          message: `Upload blocked by Pre-Publish Guard (${scan.findings.join(', ')} detected). Remove or redact sensitive strings, or enable Auto-Redact before publishing.`
        });
      }

      const finalBuffer = scan.buffer;
      const finalBase64 = finalBuffer.toString('base64');
      const sha256 = crypto.createHash('sha256').update(finalBuffer).digest('hex');
      const safeStem = path.basename(origName, ext).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48) || 'document';
      const storedFilename = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}-${safeStem}${ext}`;
      const diskPath = path.resolve(docsDir, storedFilename);
      try {
        fs.writeFileSync(diskPath, finalBuffer);
      } catch (_) {}

      const finalNote = scan.redactionsApplied > 0
        ? `${String(redaction_note).trim()} (Auto-redacted ${scan.redactionsApplied} sensitive match(es))`
        : String(redaction_note).trim();
      const pubFlag = is_published === false || is_published === 0 ? 0 : 1;

      const ins = await run(
        `INSERT INTO public_documents (title, category, summary, version, file_name, stored_filename, file_size, mime_type, sha256_hash, file_data_b64, redaction_note, is_published)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          String(title).trim().slice(0, 140),
          cleanCat,
          String(summary).trim().slice(0, 1000),
          String(version || 'v1.0').trim().slice(0, 32),
          origName.slice(0, 120),
          storedFilename,
          finalBuffer.length,
          ALLOWED_PUBLIC_EXTENSIONS[ext],
          sha256,
          finalBase64,
          finalNote.slice(0, 320),
          pubFlag
        ]
      );

      await logAudit(null, 'ADMIN_PUBLIC_DOC_UPLOADED', {
        docId: ins.lastID,
        title: String(title).trim().slice(0, 140),
        category: cleanCat,
        fileName: origName,
        isPublished: pubFlag === 1,
        redactionsApplied: scan.redactionsApplied,
        sha256Prefix: sha256.slice(0, 12)
      });

      const created = await get(
        `SELECT id, title, category, summary, version, file_name, file_size, mime_type, sha256_hash, redaction_note, is_published, download_count, published_at, created_at
         FROM public_documents WHERE id = ?`,
        [ins.lastID]
      );
      res.status(201).json({
        success: true,
        redactions_applied: scan.redactionsApplied,
        message: pubFlag === 1
          ? 'Public documentation uploaded, persisted to database, and published to visitor portal.'
          : 'Document saved persistently to database as internal draft.',
        document: { ...serializePublicDoc(created), is_published: pubFlag, has_db_blob: true }
      });
    } catch (err) {
      console.error('[ERROR] [AdminDocs::Upload]', err.message);
      res.status(500).json({ error: 'Upload Failed', message: err.message });
    }
  });

  // Admin: Publish / hide / edit public documentation metadata
  router.patch('/api/admin/documents/:id', requireAdmin, async (req, res) => {
    try {
      const docId = parseInt(req.params.id, 10);
      const existing = await get('SELECT * FROM public_documents WHERE id = ?', [docId]);
      if (!existing) {
        return res.status(404).json({ error: 'Not Found', message: `Document #${docId} not found.` });
      }

      const nextPublished = req.body.is_published !== undefined
        ? (req.body.is_published ? 1 : 0)
        : existing.is_published;
      const nextTitle = req.body.title ? String(req.body.title).trim().slice(0, 140) : existing.title;
      const nextCategory = req.body.category && VALID_CATEGORIES.has(String(req.body.category).trim().toLowerCase())
        ? String(req.body.category).trim().toLowerCase()
        : existing.category;
      const nextSummary = req.body.summary ? String(req.body.summary).trim().slice(0, 1000) : existing.summary;
      const nextVersion = req.body.version ? String(req.body.version).trim().slice(0, 32) : existing.version;
      const nextNote = req.body.redaction_note !== undefined ? String(req.body.redaction_note).trim().slice(0, 320) : existing.redaction_note;

      await run(
        `UPDATE public_documents
         SET title = ?, category = ?, summary = ?, version = ?, redaction_note = ?, is_published = ?,
             published_at = CASE WHEN ? = 1 AND is_published = 0 THEN CURRENT_TIMESTAMP ELSE published_at END
         WHERE id = ?`,
        [nextTitle, nextCategory, nextSummary, nextVersion, nextNote, nextPublished, nextPublished, docId]
      );

      await logAudit(null, 'ADMIN_PUBLIC_DOC_UPDATED', {
        docId,
        title: nextTitle,
        isPublished: nextPublished === 1
      });

      const updated = await get('SELECT * FROM public_documents WHERE id = ?', [docId]);
      res.json({
        success: true,
        document: { ...serializePublicDoc(updated), is_published: updated.is_published === 1 ? 1 : 0 }
      });
    } catch (err) {
      console.error('[ERROR] [AdminDocs::Update]', err.message);
      res.status(500).json({ error: 'Internal Server Error', message: err.message });
    }
  });

  // Admin: Permanently delete a document from disk & DB
  router.delete('/api/admin/documents/:id', requireAdmin, async (req, res) => {
    try {
      const docId = parseInt(req.params.id, 10);
      const existing = await get('SELECT * FROM public_documents WHERE id = ?', [docId]);
      if (!existing) {
        return res.status(404).json({ error: 'Not Found', message: `Document #${docId} not found.` });
      }

      const fullPath = path.resolve(docsDir, path.basename(existing.stored_filename || ''));
      if (fullPath.startsWith(path.resolve(docsDir) + path.sep) && fs.existsSync(fullPath)) {
        try { fs.unlinkSync(fullPath); } catch (_) {}
      }

      await run('DELETE FROM public_documents WHERE id = ?', [docId]);
      await logAudit(null, 'ADMIN_PUBLIC_DOC_DELETED', { docId, title: existing.title });

      res.json({ success: true, deleted_id: docId, message: `Document "${existing.title}" deleted.` });
    } catch (err) {
      console.error('[ERROR] [AdminDocs::Delete]', err.message);
      res.status(500).json({ error: 'Internal Server Error', message: err.message });
    }
  });

  return router;
}

module.exports = {
  createPublicDocumentsRouter,
  inspectAndSanitizePublicBuffer,
  ALLOWED_PUBLIC_EXTENSIONS
};

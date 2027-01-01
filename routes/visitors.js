/**
 * TOMOS Corporation — Transparent Visitor Telemetry & Evaluator Check-In Routes
 *
 * Design Guarantees:
 * - Privacy-safe: Raw visitor IPs are HMAC-hashed before storage (no raw PII IP persisted).
 * - Non-blocking Geo/Network enrichment resolves Country, City, and ISP/Org asynchronously
 *   with strict timeouts and skips network calls during unit tests or loopback requests.
 * - Filters out automated bots/crawlers so /lead-hub surfaces genuine visitors & evaluators.
 */

const express = require('express');
const crypto = require('crypto');

const VISITOR_HASH_SALT = process.env.ADMIN_API_KEY || process.env.SESSION_SECRET || 'tomos-visitor-salt-2027';
const DOWNLOAD_TOKEN_SECRET = process.env.ADMIN_API_KEY || process.env.GITHUB_WEBHOOK_SECRET || 'tomos-dl-secret-2027';
const GEO_CACHE_MAX = 500;
const GEO_TTL_MS = 24 * 60 * 60 * 1000;
const geoCache = new Map();

const BOT_UA_REGEX = /(bot|crawler|spider|slurp|curl|wget|python-requests|httpx|go-http-client|headlesschrome|lighthouse|pingdom|uptimerobot|render\/|healthcheck)/i;

function extractClientIp(req) {
  const cfIp = req.headers['cf-connecting-ip'];
  const xff = req.headers['x-forwarded-for'];
  let raw = '';
  if (typeof cfIp === 'string' && cfIp.trim()) {
    raw = cfIp.trim();
  } else if (typeof xff === 'string' && xff.trim()) {
    raw = xff.split(',')[0].trim();
  } else {
    raw = req.ip || req.socket?.remoteAddress || '';
  }
  return String(raw).replace(/^::ffff:/i, '').trim();
}

function isPrivateOrLocalIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip === 'localhost' || ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.')) {
    return true;
  }
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
  if (ip.toLowerCase().startsWith('fc') || ip.toLowerCase().startsWith('fd') || ip.toLowerCase().startsWith('fe80:')) {
    return true;
  }
  return false;
}

function hashVisitorIp(ip) {
  if (!ip) return 'unknown';
  return crypto.createHmac('sha256', VISITOR_HASH_SALT).update(ip).digest('hex').slice(0, 16);
}

function isBotUserAgent(ua) {
  if (!ua || typeof ua !== 'string') return false;
  return BOT_UA_REGEX.test(ua);
}

function parseDeviceAndBrowser(uaRaw) {
  const ua = String(uaRaw || '');
  let device_type = 'Desktop';
  if (/ipad|tablet|playbook|silk/i.test(ua)) device_type = 'Tablet';
  else if (/mobile|iphone|ipod|android.*mobile|windows phone/i.test(ua)) device_type = 'Mobile';

  let browser = 'Other';
  if (/edg\//i.test(ua)) browser = 'Edge';
  else if (/opr\/|opera/i.test(ua)) browser = 'Opera';
  else if (/chrome|crios/i.test(ua) && !/edg\//i.test(ua)) browser = 'Chrome';
  else if (/firefox|fxios/i.test(ua)) browser = 'Firefox';
  else if (/safari/i.test(ua) && !/chrome|crios/i.test(ua)) browser = 'Safari';

  return { device_type, browser };
}

function parseReferrerSource(referrerRaw, currentHost = '') {
  if (!referrerRaw || typeof referrerRaw !== 'string') return 'Direct';
  try {
    const parsed = new URL(referrerRaw.trim());
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (!host || (currentHost && host === currentHost.toLowerCase().replace(/^www\./, ''))) {
      return 'Direct';
    }
    if (host.includes('youtube.com') || host === 'youtu.be') return 'YouTube';
    if (host.includes('linkedin.com') || host === 'lnkd.in') return 'LinkedIn';
    if (host.includes('github.com') || host === 'github.io') return 'GitHub';
    if (host.includes('google.')) return 'Google';
    if (host === 't.co' || host.includes('twitter.com') || host === 'x.com') return 'X / Twitter';
    if (host.includes('reddit.com')) return 'Reddit';
    return host.slice(0, 60);
  } catch (_) {
    return 'Direct';
  }
}

async function resolveGeoMetadata(ip) {
  if (process.env.NODE_ENV === 'test' || isPrivateOrLocalIp(ip)) {
    return null;
  }
  const cached = geoCache.get(ip);
  if (cached && (Date.now() - cached.ts) < GEO_TTL_MS) {
    return cached.data;
  }

  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(1600)
    });
    if (!res.ok) return null;
    const json = await res.json();
    if (!json || json.success === false) return null;

    const conn = json.connection || {};
    const data = {
      country: String(json.country || json.country_code || 'Unknown').slice(0, 64),
      region: String(json.region || '').slice(0, 64),
      city: String(json.city || '').slice(0, 64),
      org_network: String(conn.org || conn.isp || '').slice(0, 120)
    };

    if (geoCache.size >= GEO_CACHE_MAX) {
      const oldestKey = geoCache.keys().next().value;
      if (oldestKey) geoCache.delete(oldestKey);
    }
    geoCache.set(ip, { ts: Date.now(), data });
    return data;
  } catch (_) {
    return null;
  }
}

function issueDownloadToken(docId) {
  const numericId = Number(docId || 0);
  const exp = Date.now() + (30 * 60 * 1000);
  const payload = `${numericId}:${exp}`;
  const sig = crypto.createHmac('sha256', DOWNLOAD_TOKEN_SECRET).update(payload).digest('hex').slice(0, 24);
  return `${payload}:${sig}`;
}

function verifyDownloadToken(token, docId) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.trim().split(':');
  if (parts.length !== 3) return false;
  const [tokDocId, expStr, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() > exp) return false;
  if (Number(tokDocId) !== Number(docId) && Number(tokDocId) !== 0) return false;

  const expected = crypto.createHmac('sha256', DOWNLOAD_TOKEN_SECRET).update(`${tokDocId}:${expStr}`).digest('hex').slice(0, 24);
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function createVisitorsTracker({ get, all, run, logAudit }) {
  async function getCheckinMode() {
    try {
      const row = await get("SELECT setting_value FROM site_settings WHERE setting_key = 'download_checkin_mode'");
      return row && row.setting_value === 'required' ? 'required' : 'optional';
    } catch (_) {
      return 'optional';
    }
  }

  async function recordVisitIfHuman(req, pathLabel, opts = {}) {
    try {
      const ua = req.headers['user-agent'] || '';
      if (isBotUserAgent(ua)) return null;

      const ip = extractClientIp(req);
      const ipHash = hashVisitorIp(ip);
      const headerCountry = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || '').trim();
      const cachedGeo = !isPrivateOrLocalIp(ip) ? geoCache.get(ip)?.data : null;
      const initialCountry = (cachedGeo?.country || (headerCountry && headerCountry !== 'XX' ? headerCountry : '') || (isPrivateOrLocalIp(ip) ? 'Local / Dev' : 'Unknown')).slice(0, 64);

      const refRaw = String(req.headers['referer'] || req.headers['referrer'] || '').slice(0, 300);
      const refSource = parseReferrerSource(refRaw, req.headers['host'] || '');
      const { device_type, browser } = parseDeviceAndBrowser(ua);

      const ins = await run(
        `INSERT INTO site_visits (path, referrer, referrer_source, ip_hash, country, city, region, org_network, device_type, browser, doc_id, lead_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          String(pathLabel || '/').slice(0, 120),
          refRaw,
          refSource,
          ipHash,
          initialCountry,
          cachedGeo?.city || '',
          cachedGeo?.region || '',
          cachedGeo?.org_network || '',
          device_type,
          browser,
          opts.docId || null,
          opts.leadId || null
        ]
      );

      if (!cachedGeo && !isPrivateOrLocalIp(ip) && process.env.NODE_ENV !== 'test' && ins.lastID) {
        resolveGeoMetadata(ip)
          .then(async (geo) => {
            if (!geo) return;
            await run(
              'UPDATE site_visits SET country = ?, city = ?, region = ?, org_network = ? WHERE id = ?',
              [geo.country, geo.city, geo.region, geo.org_network, ins.lastID]
            );
          })
          .catch(() => {});
      }

      return ins.lastID;
    } catch (_) {
      return null;
    }
  }

  function createRouter(requireAdmin) {
    const router = express.Router();

    // Public: Visitor check-in policy configuration
    router.get('/api/public/visitor-config', async (req, res) => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const mode = await getCheckinMode();
        res.json({ checkin_mode: mode });
      } catch (err) {
        res.json({ checkin_mode: 'optional' });
      }
    });

    // Public: Voluntary or download-linked evaluator check-in (transparent, consent-based)
    router.post('/api/public/visitor-checkin', async (req, res) => {
      try {
        const {
          name,
          organization = '',
          role = '',
          email,
          purpose = '',
          consent_given = false,
          doc_id = null,
          doc_title = ''
        } = req.body || {};

        const cleanName = String(name || '').trim().slice(0, 100);
        const cleanEmail = String(email || '').trim().slice(0, 140);
        const cleanOrg = String(organization || '').trim().slice(0, 120);
        const cleanRole = String(role || '').trim().slice(0, 80);
        const cleanPurpose = String(purpose || '').trim().slice(0, 400);

        if (cleanName.length < 2) {
          return res.status(400).json({ error: 'Validation Error', message: 'Please enter your name (at least 2 characters).' });
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
          return res.status(400).json({ error: 'Validation Error', message: 'Please provide a valid email address.' });
        }
        if (!consent_given) {
          return res.status(400).json({ error: 'Consent Required', message: 'Please confirm consent so TOMOS Corporation may record your check-in.' });
        }

        const ip = extractClientIp(req);
        const ipHash = hashVisitorIp(ip);
        const cachedGeo = !isPrivateOrLocalIp(ip) ? geoCache.get(ip)?.data : null;
        const headerCountry = String(req.headers['cf-ipcountry'] || '').trim();
        const initialCountry = (cachedGeo?.country || (headerCountry && headerCountry !== 'XX' ? headerCountry : '') || (isPrivateOrLocalIp(ip) ? 'Local / Dev' : 'Unknown')).slice(0, 64);
        const refSource = parseReferrerSource(req.headers['referer'] || req.headers['referrer'] || '', req.headers['host'] || '');

        let resolvedDocTitle = String(doc_title || '').trim().slice(0, 160);
        const parsedDocId = doc_id ? parseInt(doc_id, 10) : null;
        if (parsedDocId && !resolvedDocTitle) {
          const docRow = await get('SELECT title FROM public_documents WHERE id = ?', [parsedDocId]);
          if (docRow && docRow.title) resolvedDocTitle = String(docRow.title).slice(0, 160);
        }

        const ins = await run(
          `INSERT INTO visitor_leads (name, organization, role, email, purpose, consent_given, doc_id, doc_title, ip_hash, country, org_network, referrer_source)
           VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
          [
            cleanName,
            cleanOrg,
            cleanRole,
            cleanEmail,
            cleanPurpose,
            parsedDocId || null,
            resolvedDocTitle,
            ipHash,
            initialCountry,
            cachedGeo?.org_network || '',
            refSource
          ]
        );

        await recordVisitIfHuman(req, parsedDocId ? `checkin:doc:${parsedDocId}` : 'checkin:portal', {
          docId: parsedDocId || null,
          leadId: ins.lastID
        });

        if (!cachedGeo && !isPrivateOrLocalIp(ip) && process.env.NODE_ENV !== 'test' && ins.lastID) {
          resolveGeoMetadata(ip)
            .then(async (geo) => {
              if (!geo) return;
              await run(
                'UPDATE visitor_leads SET country = ?, org_network = ? WHERE id = ?',
                [geo.country, geo.org_network, ins.lastID]
              );
            })
            .catch(() => {});
        }

        await logAudit(null, 'VISITOR_EVALUATOR_CHECKIN', {
          leadId: ins.lastID,
          organization: cleanOrg || 'Individual',
          role: cleanRole || 'Unspecified',
          docId: parsedDocId || null,
          referrerSource: refSource
        });

        const downloadToken = issueDownloadToken(parsedDocId || 0);
        res.status(201).json({
          success: true,
          lead_id: ins.lastID,
          download_token: downloadToken,
          message: 'Check-in recorded. Thank you for reviewing TOMOS Corporation documentation.'
        });
      } catch (err) {
        console.error('[ERROR] [Visitors::CheckIn]', err.message);
        res.status(500).json({ error: 'Internal Server Error', message: 'Unable to record check-in.' });
      }
    });

    // Admin: Retrieve website traffic summary, recent visitor hits, and identified leads
    router.get('/api/admin/visitors', requireAdmin, async (req, res) => {
      try {
        const totalVisitsRow = await get('SELECT COUNT(*) AS cnt FROM site_visits');
        const uniqueNetworksRow = await get("SELECT COUNT(DISTINCT ip_hash) AS cnt FROM site_visits WHERE ip_hash IS NOT NULL AND ip_hash != 'unknown'");
        const downloadsRow = await get("SELECT COUNT(*) AS cnt FROM site_visits WHERE path LIKE 'download:%'");
        const totalLeadsRow = await get('SELECT COUNT(*) AS cnt FROM visitor_leads');

        const visits = await all(
          `SELECT id, path, referrer, referrer_source, ip_hash, country, city, region, org_network, device_type, browser, doc_id, lead_id, created_at
           FROM site_visits
           ORDER BY id DESC
           LIMIT 80`
        );
        const leads = await all(
          `SELECT id, name, organization, role, email, purpose, doc_id, doc_title, country, org_network, referrer_source, created_at
           FROM visitor_leads
           ORDER BY id DESC
           LIMIT 80`
        );
        const topSources = await all(
          `SELECT referrer_source AS source, COUNT(*) AS visits
           FROM site_visits
           GROUP BY referrer_source
           ORDER BY visits DESC
           LIMIT 8`
        );
        const topCountries = await all(
          `SELECT country, COUNT(*) AS visits
           FROM site_visits
           GROUP BY country
           ORDER BY visits DESC
           LIMIT 8`
        );
        const checkinMode = await getCheckinMode();

        res.json({
          summary: {
            total_visits: Number(totalVisitsRow?.cnt || 0),
            unique_networks: Number(uniqueNetworksRow?.cnt || 0),
            downloads_count: Number(downloadsRow?.cnt || 0),
            total_leads: Number(totalLeadsRow?.cnt || 0),
            checkin_mode: checkinMode
          },
          visits,
          leads,
          top_sources: topSources,
          top_countries: topCountries
        });
      } catch (err) {
        console.error('[ERROR] [AdminVisitors::List]', err.message);
        res.status(500).json({ error: 'Internal Server Error', message: err.message });
      }
    });

    // Admin: Toggle download check-in mode ('optional' vs 'required') persisted in Turso
    router.patch('/api/admin/visitors/settings', requireAdmin, async (req, res) => {
      try {
        const mode = String(req.body?.checkin_mode || '').trim().toLowerCase();
        if (mode !== 'optional' && mode !== 'required') {
          return res.status(400).json({ error: 'Validation Error', message: 'checkin_mode must be "optional" or "required".' });
        }

        await run(
          `INSERT INTO site_settings (setting_key, setting_value, updated_at)
           VALUES ('download_checkin_mode', ?, CURRENT_TIMESTAMP)
           ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = CURRENT_TIMESTAMP`,
          [mode]
        );

        await logAudit(null, 'ADMIN_VISITOR_POLICY_UPDATED', { checkin_mode: mode });
        res.json({ success: true, checkin_mode: mode, message: `Download check-in mode set to "${mode}".` });
      } catch (err) {
        console.error('[ERROR] [AdminVisitors::Settings]', err.message);
        res.status(500).json({ error: 'Internal Server Error', message: err.message });
      }
    });

    // Admin: Delete a lead record (e.g. spam or test submission)
    router.delete('/api/admin/visitors/leads/:id', requireAdmin, async (req, res) => {
      try {
        const leadId = parseInt(req.params.id, 10);
        if (!Number.isInteger(leadId) || leadId <= 0) {
          return res.status(400).json({ error: 'Bad Request', message: 'Invalid lead ID.' });
        }
        await run('DELETE FROM visitor_leads WHERE id = ?', [leadId]);
        res.json({ success: true, deleted_id: leadId });
      } catch (err) {
        res.status(500).json({ error: 'Internal Server Error', message: err.message });
      }
    });

    return router;
  }

  return {
    createRouter,
    recordVisitIfHuman,
    getCheckinMode,
    verifyDownloadToken,
    issueDownloadToken
  };
}

module.exports = {
  createVisitorsTracker,
  parseReferrerSource,
  parseDeviceAndBrowser,
  isBotUserAgent,
  verifyDownloadToken,
  issueDownloadToken
};

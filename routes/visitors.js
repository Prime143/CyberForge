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

const BOT_UA_REGEX = /(bot|crawler|spider|slurp|curl|wget|python-requests|httpx|go-http-client|headlesschrome|lighthouse|pingdom|uptimerobot|render\/|healthcheck|facebookexternalhit|facebot|whatsapp\/|telegrambot|twitterbot|linkedinbot|discordbot|slackbot|applebot|bingbot|yandex|semrush|ahrefs|mj12bot|dotbot|petalbot|bytespider|gptbot|oai-searchbot|claudebot|anthropic-ai|ccbot|perplexitybot|amazonbot|censys|shodan|zgrab|masscan|nuclei|nmap|sqlmap|nikto|playwright|puppeteer|selenium|phantomjs|mechanize|scrapy|aiohttp|urllib|okhttp|axios\/|node-fetch|undici|postmanruntime|insomnia)/i;

const DATACENTER_ORG_REGEX = /(\bovh\b|digitalocean|amazon\.com|amazon data services|\baws\b|google llc|google cloud|microsoft corporation|\bazure\b|oracle public cloud|oracle corporation|leaseweb|hetzner|linode|akamai connected cloud|vultr|scaleway|\bm247\b|netcup|contabo|choopa|hostroyale|rackdog|tamatiya|zestysolutions|web2objects|code200|dongguan safenet|isp wifi|cloudflare|fastly|datacamp|fly\.io|render\.com|heroku|alibaba|tencent|zenlayer|cogent|psychz|quadranet|frantech|buyvm|sharktech|dedicated server|hosting|colocation|datacenter|data center|\bvps\b)/i;

function isDatacenterOrg(orgNetwork) {
  if (!orgNetwork || typeof orgNetwork !== 'string') return false;
  return DATACENTER_ORG_REGEX.test(orgNetwork);
}

function classifyTrafficRow(row) {
  if (!row) return 'bot_headless';
  const pathVal = String(row.path || '');
  if (pathVal.startsWith('download:') || pathVal.startsWith('checkin:')) {
    return 'human';
  }
  if (row.traffic_type === 'bot_ua') return 'bot_ua';
  if (row.traffic_type === 'bot_cloud' || isDatacenterOrg(row.org_network)) return 'bot_cloud';
  if (row.traffic_type === 'bot_headless') return 'bot_headless';
  if (Number(row.js_verified || 0) !== 1 && (row.browser === 'Other' || row.browser === 'Unknown')) {
    return 'bot_headless';
  }
  return 'human';
}

function parseOsName(uaRaw) {
  const ua = String(uaRaw || '');
  if (/windows nt 10\.0/i.test(ua)) return 'Windows 10/11';
  if (/windows nt/i.test(ua)) return 'Windows';
  const androidMatch = ua.match(/android\s+([0-9.]+)/i);
  if (androidMatch) return `Android ${androidMatch[1]}`;
  if (/android/i.test(ua)) return 'Android';
  const iosMatch = ua.match(/(?:iphone|ipad|ipod).*?os\s+([0-9_]+)/i);
  if (iosMatch) return `iOS ${iosMatch[1].replace(/_/g, '.')}`;
  if (/iphone|ipad|ipod/i.test(ua)) return 'iOS';
  if (/cros/i.test(ua)) return 'ChromeOS';
  if (/mac os x/i.test(ua)) return 'macOS';
  if (/linux/i.test(ua)) return 'Linux';
  return 'Unknown';
}

function extractUtmSummary(req) {
  try {
    const q = req.query || {};
    const parts = [];
    if (q.utm_source) parts.push(`src=${String(q.utm_source).slice(0, 32)}`);
    if (q.utm_medium) parts.push(`med=${String(q.utm_medium).slice(0, 32)}`);
    if (q.utm_campaign) parts.push(`cmp=${String(q.utm_campaign).slice(0, 40)}`);
    return parts.join(' · ').slice(0, 120);
  } catch (_) {
    return '';
  }
}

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
  if (/instagram/i.test(ua)) browser = 'Instagram In-App';
  else if (/linkedinapp/i.test(ua)) browser = 'LinkedIn In-App';
  else if (/fban|fbav/i.test(ua)) browser = 'Facebook In-App';
  else if (/edg\//i.test(ua)) browser = 'Edge';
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
    const tz = json.timezone || {};
    const data = {
      country: String(json.country || json.country_code || 'Unknown').slice(0, 64),
      region: String(json.region || '').slice(0, 64),
      city: String(json.city || '').slice(0, 64),
      org_network: String(conn.org || conn.isp || '').slice(0, 120),
      asn: conn.asn ? `AS${String(conn.asn).replace(/^AS/i, '')}`.slice(0, 24) : '',
      isp_domain: String(conn.domain || '').slice(0, 80),
      timezone_geo: String(tz.id || '').slice(0, 64)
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
      const isActionPath = String(pathLabel || '').startsWith('download:') || String(pathLabel || '').startsWith('checkin:');
      const isBotUa = isBotUserAgent(ua);
      const hasAcceptLang = Boolean(req.headers['accept-language'] && String(req.headers['accept-language']).trim());
      const acceptLangPrimary = hasAcceptLang
        ? String(req.headers['accept-language']).split(',')[0].split(';')[0].trim().slice(0, 24)
        : '';

      const ip = extractClientIp(req);
      const ipHash = hashVisitorIp(ip);
      const headerCountry = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || '').trim();
      const cachedGeo = !isPrivateOrLocalIp(ip) ? geoCache.get(ip)?.data : null;
      const initialCountry = (cachedGeo?.country || (headerCountry && headerCountry !== 'XX' ? headerCountry : '') || (isPrivateOrLocalIp(ip) ? 'Local / Dev' : 'Unknown')).slice(0, 64);

      const refRaw = String(req.headers['referer'] || req.headers['referrer'] || '').slice(0, 300);
      const refSource = parseReferrerSource(refRaw, req.headers['host'] || '');
      const { device_type, browser } = parseDeviceAndBrowser(ua);
      const osName = parseOsName(ua);
      const utmSummary = extractUtmSummary(req);

      let initialTrafficType = 'human';
      if (!isActionPath) {
        if (isBotUa) initialTrafficType = 'bot_ua';
        else if (cachedGeo?.org_network && isDatacenterOrg(cachedGeo.org_network)) initialTrafficType = 'bot_cloud';
        else if (!hasAcceptLang || browser === 'Other') initialTrafficType = 'bot_headless';
      }

      const ins = await run(
        `INSERT INTO site_visits (
           path, referrer, referrer_source, ip_hash, country, city, region, org_network,
           device_type, browser, traffic_type, js_verified, os_name, asn, isp_domain, timezone_geo,
           language, utm_campaign, doc_id, lead_id
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
          initialTrafficType,
          osName,
          cachedGeo?.asn || '',
          cachedGeo?.isp_domain || '',
          cachedGeo?.timezone_geo || '',
          acceptLangPrimary,
          utmSummary,
          opts.docId || null,
          opts.leadId || null
        ]
      );

      if (!cachedGeo && !isPrivateOrLocalIp(ip) && process.env.NODE_ENV !== 'test' && ins.lastID) {
        resolveGeoMetadata(ip)
          .then(async (geo) => {
            if (!geo) return;
            let resolvedType = initialTrafficType;
            if (!isActionPath && resolvedType !== 'bot_ua' && isDatacenterOrg(geo.org_network)) {
              resolvedType = 'bot_cloud';
            }
            await run(
              `UPDATE site_visits
               SET country = ?, city = ?, region = ?, org_network = ?, asn = ?, isp_domain = ?, timezone_geo = ?, traffic_type = ?
               WHERE id = ?`,
              [geo.country, geo.city, geo.region, geo.org_network, geo.asn, geo.isp_domain, geo.timezone_geo, resolvedType, ins.lastID]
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

    // Public: Keen real-browser telemetry ping (stay time, scroll %, screen, timezone, actions, UTM)
    router.post('/api/public/visitor-ping', async (req, res) => {
      try {
        const ua = req.headers['user-agent'] || '';
        const body = req.body || {};
        const pathVal = String(body.path || '/').slice(0, 120);
        const isWebdriver = Boolean(body.webdriver);
        const timezoneClient = String(body.timezone || '').trim().slice(0, 64);
        const languageClient = String(body.language || '').trim().slice(0, 24);
        const screenRes = String(body.screen || '').trim().slice(0, 24);
        const sessionVisitorId = String(body.session_id || '').trim().slice(0, 48);
        const utmClient = String(body.utm || '').trim().slice(0, 120);
        const incomingSec = Math.min(Math.max(0, Math.round(Number(body.time_on_page_sec || 0))), 7200);
        const incomingScroll = Math.min(Math.max(0, Math.round(Number(body.scroll_depth_pct || 0))), 100);
        const actionLabel = String(body.action || '').trim().slice(0, 60);

        const ip = extractClientIp(req);
        const ipHash = hashVisitorIp(ip);

        const latest = await get(
          `SELECT id, org_network, traffic_type, time_on_page_sec, scroll_depth_pct, actions_clicked, utm_campaign, language
           FROM site_visits
           WHERE ip_hash = ? AND path = ?
           ORDER BY id DESC LIMIT 1`,
          [ipHash, pathVal]
        );

        if (latest && latest.id) {
          let nextType = latest.traffic_type || 'human';
          if (isBotUserAgent(ua)) nextType = 'bot_ua';
          else if (isWebdriver) nextType = 'bot_headless';
          else if (isDatacenterOrg(latest.org_network)) nextType = 'bot_cloud';
          else nextType = 'human';

          const existingActions = String(latest.actions_clicked || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
          if (actionLabel && !existingActions.includes(actionLabel)) {
            existingActions.push(actionLabel);
          }
          const mergedActions = existingActions.join(', ').slice(0, 240);

          const nextSec = Math.max(Number(latest.time_on_page_sec || 0), incomingSec);
          const nextScroll = Math.max(Number(latest.scroll_depth_pct || 0), incomingScroll);

          await run(
            `UPDATE site_visits
             SET js_verified = ?,
                 traffic_type = ?,
                 timezone_client = COALESCE(NULLIF(?, ''), timezone_client),
                 language = COALESCE(NULLIF(?, ''), language),
                 screen_res = COALESCE(NULLIF(?, ''), screen_res),
                 session_visitor_id = COALESCE(NULLIF(?, ''), session_visitor_id),
                 utm_campaign = COALESCE(NULLIF(?, ''), utm_campaign),
                 time_on_page_sec = ?,
                 scroll_depth_pct = ?,
                 actions_clicked = ?
             WHERE id = ?`,
            [
              isWebdriver ? 0 : 1,
              nextType,
              timezoneClient,
              languageClient,
              screenRes,
              sessionVisitorId,
              utmClient,
              nextSec,
              nextScroll,
              mergedActions,
              latest.id
            ]
          );
        }
        res.status(204).end();
      } catch (_) {
        res.status(204).end();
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

    // Admin: Retrieve website traffic split into Real Human Visitors vs Bots/Cloud Scanners, plus leads
    router.get('/api/admin/visitors', requireAdmin, async (req, res) => {
      try {
        const allRawVisits = await all(
          `SELECT id, path, referrer, referrer_source, ip_hash, country, city, region, org_network,
                  device_type, browser, traffic_type, js_verified, os_name, asn, isp_domain,
                  timezone_geo, timezone_client, language, screen_res, time_on_page_sec,
                  scroll_depth_pct, utm_campaign, session_visitor_id, actions_clicked, doc_id, lead_id, created_at
           FROM site_visits
           ORDER BY id DESC
           LIMIT 500`
        );

        const hitsByIp = new Map();
        const pagesByKey = new Map();
        for (const r of allRawVisits) {
          const k = r.ip_hash || 'unknown';
          hitsByIp.set(k, (hitsByIp.get(k) || 0) + 1);
          const sessionKey = r.session_visitor_id || k;
          if (!pagesByKey.has(sessionKey)) pagesByKey.set(sessionKey, []);
          const arr = pagesByKey.get(sessionKey);
          if (!arr.includes(r.path)) arr.unshift(r.path);
        }

        const enrichedAll = allRawVisits.map((v) => {
          const traffic_class = classifyTrafficRow(v);
          const k = v.ip_hash || 'unknown';
          const sessionKey = v.session_visitor_id || k;
          const journey = (pagesByKey.get(sessionKey) || [v.path]).slice(0, 6);
          const vpn_tz_mismatch = Boolean(
            v.timezone_geo && v.timezone_client &&
            v.timezone_geo.toLowerCase() !== v.timezone_client.toLowerCase() &&
            traffic_class === 'human'
          );
          return {
            ...v,
            traffic_class,
            visitor_total_hits: hitsByIp.get(k) || 1,
            session_journey: journey,
            vpn_tz_mismatch
          };
        });

        const humanVisits = enrichedAll.filter((v) => v.traffic_class === 'human');
        const botVisits = enrichedAll.filter((v) => v.traffic_class !== 'human');

        const downloadsCount = humanVisits.filter((v) => String(v.path || '').startsWith('download:')).length;
        const uniqueHumans = new Set(
          humanVisits.map((v) => v.ip_hash).filter((h) => h && h !== 'unknown')
        ).size;

        const engagedDurations = humanVisits
          .map((v) => Number(v.time_on_page_sec || 0))
          .filter((sec) => sec > 0);
        const avgEngagementSec = engagedDurations.length > 0
          ? Math.round(engagedDurations.reduce((a, b) => a + b, 0) / engagedDurations.length)
          : 0;

        const sourceMap = new Map();
        const countryMap = new Map();
        for (const v of humanVisits) {
          const src = v.referrer_source || 'Direct';
          const ctry = v.country || 'Unknown';
          sourceMap.set(src, (sourceMap.get(src) || 0) + 1);
          countryMap.set(ctry, (countryMap.get(ctry) || 0) + 1);
        }
        const topSources = [...sourceMap.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([source, visits]) => ({ source, visits }));
        const topCountries = [...countryMap.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([country, visits]) => ({ country, visits }));

        const totalLeadsRow = await get('SELECT COUNT(*) AS cnt FROM visitor_leads');
        const leads = await all(
          `SELECT id, name, organization, role, email, purpose, doc_id, doc_title, country, org_network, referrer_source, created_at
           FROM visitor_leads
           ORDER BY id DESC
           LIMIT 80`
        );
        const checkinMode = await getCheckinMode();

        res.json({
          summary: {
            total_visits: humanVisits.length,
            human_hits: humanVisits.length,
            unique_networks: uniqueHumans,
            human_unique_visitors: uniqueHumans,
            bot_hits: botVisits.length,
            downloads_count: downloadsCount,
            total_leads: Number(totalLeadsRow?.cnt || 0),
            avg_engagement_sec: avgEngagementSec,
            checkin_mode: checkinMode
          },
          visits: humanVisits.slice(0, 120),
          human_visits: humanVisits.slice(0, 120),
          bot_visits: botVisits.slice(0, 120),
          leads,
          top_sources: topSources,
          top_countries: topCountries
        });
      } catch (err) {
        console.error('[ERROR] [AdminVisitors::List]', err.message);
        res.status(500).json({ error: 'Internal Server Error', message: err.message });
      }
    });

    // Admin: Optional manual cleanup of recorded bot/cloud scanner rows
    router.delete('/api/admin/visitors/purge-bots', requireAdmin, async (req, res) => {
      try {
        const rows = await all(
          'SELECT id, path, org_network, browser, device_type, traffic_type, js_verified FROM site_visits'
        );
        const botIds = rows.filter((r) => classifyTrafficRow(r) !== 'human').map((r) => r.id);
        for (const id of botIds) {
          await run('DELETE FROM site_visits WHERE id = ?', [id]);
        }
        await logAudit(null, 'ADMIN_VISITOR_BOTS_PURGED', { purged_count: botIds.length });
        res.json({ success: true, purged_count: botIds.length });
      } catch (err) {
        console.error('[ERROR] [AdminVisitors::PurgeBots]', err.message);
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
  parseOsName,
  isBotUserAgent,
  isDatacenterOrg,
  classifyTrafficRow,
  verifyDownloadToken,
  issueDownloadToken
};

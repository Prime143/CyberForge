/**
 * TOMOS Corporation - Discord Webhook & Mobile Notification Notifier
 *
 * Real-time DevSecOps Alerting Channel:
 * - Emits security, candidate activity, and governance alerts to designated lead Discord channels
 * - Non-blocking architecture with timeout protection (never halts transaction workflows)
 * - Flexible color mapping (hex strings, integer codes, or semantic presets)
 * - Rate-limit (HTTP 429) awareness and secure payload truncation
 */

const axios = require('axios');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const webpush = require('web-push');
const { DB_PATH, get, all, run } = require('./database');
require('dotenv').config();

const DB_VAPID_STORE_PATH = path.join(path.dirname(DB_PATH || __dirname), '.vapid-keys.json');
const LOCAL_VAPID_STORE_PATH = path.join(__dirname, '.vapid-keys.json');
let cachedVapidKeys = null;

/**
 * Loads or generates persistent VAPID keys so browser Web Push subscriptions
 * survive server restarts without breaking existing phone registrations.
 * Priority: Environment variables > DB directory store > Repo store > Generate once.
 */
function getVapidKeys() {
  if (cachedVapidKeys) return cachedVapidKeys;

  const envPub = (process.env.VAPID_PUBLIC_KEY || '').trim();
  const envPriv = (process.env.VAPID_PRIVATE_KEY || '').trim();
  const subject = (process.env.VAPID_SUBJECT || 'mailto:security@tomoscorp.in').trim();

  if (envPub && envPriv) {
    cachedVapidKeys = { publicKey: envPub, privateKey: envPriv, subject, source: 'env' };
  } else {
    for (const candidatePath of [DB_VAPID_STORE_PATH, LOCAL_VAPID_STORE_PATH]) {
      try {
        if (fs.existsSync(candidatePath)) {
          const parsed = JSON.parse(fs.readFileSync(candidatePath, 'utf8'));
          if (parsed.publicKey && parsed.privateKey) {
            cachedVapidKeys = { publicKey: parsed.publicKey, privateKey: parsed.privateKey, subject, source: 'file' };
            break;
          }
        }
      } catch (_) {}
    }

    if (!cachedVapidKeys) {
      const generated = webpush.generateVAPIDKeys();
      cachedVapidKeys = { publicKey: generated.publicKey, privateKey: generated.privateKey, subject, source: 'ephemeral_generated' };
      persistVapidFiles(cachedVapidKeys);
    }
  }

  try {
    webpush.setVapidDetails(cachedVapidKeys.subject, cachedVapidKeys.publicKey, cachedVapidKeys.privateKey);
  } catch (err) {
    console.warn('[WARN] [Push] Invalid VAPID key configuration:', err.message);
  }
  return cachedVapidKeys;
}

function persistVapidFiles(keys) {
  const serialized = JSON.stringify({
    publicKey: keys.publicKey,
    privateKey: keys.privateKey,
    subject: keys.subject
  }, null, 2);

  for (const targetPath of new Set([DB_VAPID_STORE_PATH, LOCAL_VAPID_STORE_PATH])) {
    try {
      fs.writeFileSync(targetPath, serialized, { mode: 0o600 });
    } catch (_) {}
  }
}

/**
 * Synchronizes VAPID keys with SQLite app_settings on boot so persistent DB disks
 * preserve Web Push keys across code deployments even when VAPID_* env vars are unset.
 */
async function initPersistentVapidKeys() {
  const envPub = (process.env.VAPID_PUBLIC_KEY || '').trim();
  const envPriv = (process.env.VAPID_PRIVATE_KEY || '').trim();
  const subject = (process.env.VAPID_SUBJECT || 'mailto:security@tomoscorp.in').trim();

  if (envPub && envPriv) {
    cachedVapidKeys = { publicKey: envPub, privateKey: envPriv, subject, source: 'env' };
    webpush.setVapidDetails(subject, envPub, envPriv);
    return cachedVapidKeys;
  }

  try {
    const row = await get("SELECT value FROM app_settings WHERE key = 'vapid_keys'");
    if (row && row.value) {
      const parsed = JSON.parse(row.value);
      if (parsed.publicKey && parsed.privateKey) {
        cachedVapidKeys = { publicKey: parsed.publicKey, privateKey: parsed.privateKey, subject, source: 'sqlite' };
        persistVapidFiles(cachedVapidKeys);
        webpush.setVapidDetails(subject, cachedVapidKeys.publicKey, cachedVapidKeys.privateKey);
        return cachedVapidKeys;
      }
    }

    const keys = getVapidKeys();
    await run(
      `INSERT INTO app_settings (key, value, updated_at)
       VALUES ('vapid_keys', ?, CURRENT_TIMESTAMP)
       ON CONFLICT(key) DO NOTHING`,
      [JSON.stringify({ publicKey: keys.publicKey, privateKey: keys.privateKey })]
    );
    return keys;
  } catch (err) {
    console.warn('[WARN] [Push] Could not sync VAPID keys with SQLite:', err.message);
    return getVapidKeys();
  }
}

function getVapidPublicKey() {
  return getVapidKeys().publicKey;
}

/**
 * Derives a permanently fixed, unguessable 96-bit default ntfy topic per candidate.
 * Independent of IP, port, host, or restart state so phones never lose sync.
 */
function deriveDefaultNtfyTopic(identity, fallbackSalt = '') {
  const digest = crypto
    .createHmac('sha256', `tomos-swarm-sec-fixed-channel-v1:${String(fallbackSalt || '')}`)
    .update(`tomos-ntfy:${String(identity || '').trim().toLowerCase()}`)
    .digest('hex')
    .slice(0, 24);
  return `cf-${digest}`;
}

/**
 * Provisions or retrieves an unguessable 96-bit ntfy topic for a candidate.
 * Uses deterministic HMAC topic by default; random only when forceRotate=true.
 */
async function ensureCandidateNtfyTopic(candidateId, forceRotate = false) {
  const row = await get('SELECT id, name, github_username, default_token, ntfy_topic FROM candidates WHERE id = ?', [candidateId]);
  if (!row) return null;

  if (!forceRotate && row.ntfy_topic && row.ntfy_topic.startsWith('cf-')) {
    return row.ntfy_topic;
  }

  const newTopic = forceRotate
    ? `cf-${crypto.randomBytes(12).toString('hex')}`
    : deriveDefaultNtfyTopic(row.github_username || row.name || `cand-${row.id}`, row.default_token || '');
  await run('UPDATE candidates SET ntfy_topic = ? WHERE id = ?', [newTopic, candidateId]);
  return newTopic;
}

/**
 * Sanitizes HTTP header values strictly to printable ASCII so Node never throws ERR_INVALID_CHAR.
 */
function toAsciiHeaderValue(value, fallback, maxLen) {
  const cleaned = String(value || fallback || '')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return (cleaned || fallback).slice(0, maxLen);
}

/**
 * Sends a native mobile push via ntfy (works on iOS and Android without accounts).
 * Supports NTFY_TOKEN Bearer auth, respects brief 429 Retry-After, and returns
 * a browser-relayable descriptor on 429 so clean client IPs can complete delivery.
 */
async function sendNtfyPush(topic, title, message, type = 'info') {
  if (!topic) return { sent: false, reason: 'NO_TOPIC' };
  const baseUrl = (process.env.NTFY_BASE_URL || 'https://ntfy.sh').replace(/\/+$/, '');
  const priorityMap = { urgent: '5', warning: '4', success: '3', info: '3' };
  const tagMap = { urgent: 'rotating_light', warning: 'warning', success: 'white_check_mark', info: 'bell' };

  const cleanTitle = toAsciiHeaderValue(title, 'TOMOS Corporation Alert', 120);
  const cleanBody = String(message || '').slice(0, 1000);
  const priority = priorityMap[type] || '3';
  const tags = tagMap[type] || 'bell';

  const headers = {
    'Title': cleanTitle,
    'Priority': priority,
    'Tags': tags
  };

  const ntfyToken = (process.env.NTFY_TOKEN || process.env.NTFY_ACCESS_TOKEN || '').trim();
  if (ntfyToken) {
    headers['Authorization'] = `Bearer ${ntfyToken}`;
  }

  const publicBase = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  let clickUrl = '';
  if (publicBase && /^https?:\/\//i.test(publicBase)) {
    clickUrl = `${publicBase}/workstation`;
    headers['Click'] = clickUrl;
  }

  const endpointUrl = `${baseUrl}/${encodeURIComponent(topic)}`;
  const attemptPost = () => axios.post(endpointUrl, cleanBody, { headers, timeout: 5500 });

  try {
    await attemptPost();
    return { sent: true };
  } catch (err) {
    let statusCode = err.response ? err.response.status : 0;
    if (statusCode === 429) {
      const retryAfterSec = Number(err.response?.headers?.['retry-after'] || 0);
      if (retryAfterSec > 0 && retryAfterSec <= 2) {
        await new Promise((r) => setTimeout(r, retryAfterSec * 1000 + 150));
        try {
          await attemptPost();
          return { sent: true };
        } catch (retryErr) {
          statusCode = retryErr.response ? retryErr.response.status : statusCode;
        }
      }
    }

    const reason = statusCode ? `HTTP ${statusCode}` : err.message;
    console.warn(`[WARN] [Push::ntfy] Failed delivering to topic ${topic}: ${reason}`);
    return {
      sent: false,
      statusCode,
      rateLimited: statusCode === 429,
      error: reason,
      fallbackPayload: {
        url: baseUrl,
        topic,
        title: cleanTitle,
        body: cleanBody,
        priority: Number(priority) || 3,
        tags: [tags],
        click: clickUrl || undefined
      }
    };
  }
}

/**
 * Sends encrypted Web Push notifications to all registered browser devices for a candidate.
 * Automatically prunes dead/expired/key-mismatched endpoints (400/401/403/404/410).
 */
async function sendWebPushToCandidate(candidateId, title, message, type = 'info') {
  getVapidKeys();
  const subs = await all(
    'SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE candidate_id = ?',
    [candidateId]
  );
  if (!subs || subs.length === 0) return { sentCount: 0, total: 0, pruned: 0, errors: [] };

  const payload = JSON.stringify({
    title: String(title || 'TOMOS Engineering Workstation').slice(0, 120),
    body: String(message || '').slice(0, 400),
    type,
    url: '/workstation',
    tag: `tomos-${candidateId}-${type}`
  });

  let sentCount = 0;
  let pruned = 0;
  const errors = [];
  for (const sub of subs) {
    try {
      await webpush.sendNotification(
        { endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } },
        payload,
        { TTL: 86400 }
      );
      sentCount++;
    } catch (err) {
      const code = err.statusCode || 0;
      const errDetail = code ? `HTTP ${code}` : (err.message || 'WebPush failed');
      errors.push(errDetail);
      console.warn(`[WARN] [Push::WebPush] Candidate #${candidateId} delivery error (${errDetail}): ${err.body || err.message}`);
      if ([400, 401, 403, 404, 410].includes(code)) {
        await run('DELETE FROM push_subscriptions WHERE id = ?', [sub.id]).catch(() => {});
        pruned++;
      }
    }
  }
  return { sentCount, total: subs.length, pruned, errors };
}

/**
 * Sends a direct lock-screen alert via Telegram Bot API (zero shared-IP 429 limits on Render).
 */
async function sendTelegramPush(chatId, title, message, type = 'info') {
  const botToken = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const cleanChatId = String(chatId || '').trim();
  if (!botToken || !cleanChatId) return { sent: false, reason: 'NOT_CONFIGURED' };

  const badge = type === 'urgent' ? '[URGENT]' : (type === 'warning' ? '[WARN]' : '[TOMOS]');
  const text = `${badge} ${String(title || 'TOMOS Corporation Alert').slice(0, 120)}\n\n${String(message || '').slice(0, 1200)}`;
  try {
    await axios.post(
      `https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`,
      { chat_id: cleanChatId, text },
      { timeout: 5500 }
    );
    return { sent: true };
  } catch (err) {
    const reason = err.response ? `HTTP ${err.response.status}` : err.message;
    console.warn(`[WARN] [Push::Telegram] Failed delivering to chat ${cleanChatId}: ${reason}`);
    return { sent: false, error: reason };
  }
}

/**
 * Unified phone push dispatcher: fans out to a single candidate or all active candidates (when candidateId === null).
 * Sends via registered Browser Web Push, Telegram Bot (if configured), AND private ntfy topic.
 */
async function dispatchPhoneNotification(candidateId, title, message, type = 'info') {
  try {
    let targets = [];
    if (candidateId) {
      const c = await get(
        "SELECT id, name, github_username, default_token, ntfy_topic, telegram_chat_id, COALESCE(phone_push_enabled, 1) AS phone_push_enabled FROM candidates WHERE id = ? AND COALESCE(governance_status, 'active') = 'active'",
        [candidateId]
      );
      if (c) targets = [c];
    } else {
      targets = await all(
        "SELECT id, name, github_username, default_token, ntfy_topic, telegram_chat_id, COALESCE(phone_push_enabled, 1) AS phone_push_enabled FROM candidates WHERE COALESCE(governance_status, 'active') = 'active'"
      );
    }

    const summary = {
      web_push_sent: 0,
      telegram_sent: 0,
      ntfy_sent: 0,
      paused_targets: 0,
      pruned_subs: 0,
      targets: targets.length,
      errors: [],
      fallback_ntfy_dispatches: []
    };
    for (const target of targets) {
      if (target.phone_push_enabled === 0) {
        summary.paused_targets++;
        continue;
      }

      const wp = await sendWebPushToCandidate(target.id, title, message, type);
      summary.web_push_sent += wp.sentCount;
      summary.pruned_subs += wp.pruned || 0;
      if (wp.errors && wp.errors.length > 0) {
        summary.errors.push(...wp.errors.map(e => `WebPush(${target.name}): ${e}`));
      }

      if (target.telegram_chat_id && (process.env.TELEGRAM_BOT_TOKEN || '').trim()) {
        const tg = await sendTelegramPush(target.telegram_chat_id, title, message, type);
        if (tg.sent) {
          summary.telegram_sent++;
        } else if (tg.error) {
          summary.errors.push(`Telegram(${target.name}): ${tg.error}`);
        }
      }

      const topic = target.ntfy_topic || await ensureCandidateNtfyTopic(target.id, false);
      if (topic) {
        const nf = await sendNtfyPush(topic, title, message, type);
        if (nf.sent) {
          summary.ntfy_sent++;
        } else {
          if (nf.error) {
            summary.errors.push(`ntfy(${target.name}): ${nf.error}`);
          }
          if (nf.fallbackPayload) {
            summary.fallback_ntfy_dispatches.push({
              candidate_name: target.name,
              ...nf.fallbackPayload
            });
          }
        }
      }
    }
    return summary;
  } catch (err) {
    console.warn('[WARN] [PhonePush] Dispatch skipped:', err.message);
    return {
      web_push_sent: 0,
      telegram_sent: 0,
      ntfy_sent: 0,
      paused_targets: 0,
      pruned_subs: 0,
      targets: 0,
      errors: [err.message],
      fallback_ntfy_dispatches: []
    };
  }
}

// Standard DevSecOps Severity Palette
const COLOR_PALETTE = {
  success: 0x2ECC71,  // Green (e.g., candidate login, task completed)
  info: 0x3498DB,     // Blue (e.g., heartbeat resumed, candidate online)
  warning: 0xF39C12,  // Amber (e.g., candidate went idle, deadline approaching)
  danger: 0xE74C3C,   // Red (e.g., task overdue, unauthorized access attempt)
  lead: 0x9B59B6,     // Purple (e.g., lead promotion, critical governance event)
  default: 0x5865F2   // Discord Blurple
};

/**
 * Normalizes input color to Discord's required decimal integer format.
 *
 * @param {string|number} color - Preset name, hex string, or decimal integer
 * @returns {number}
 */
function resolveColor(color) {
  if (typeof color === 'number' && Number.isInteger(color)) {
    return color;
  }

  if (typeof color === 'string') {
    const normalized = color.trim().toLowerCase();
    if (COLOR_PALETTE[normalized]) {
      return COLOR_PALETTE[normalized];
    }
    // Handle hex strings like "#2ECC71" or "2ECC71"
    const hex = normalized.replace(/^#/, '');
    if (/^[0-9a-f]{6}$/.test(hex)) {
      return parseInt(hex, 16);
    }
  }

  return COLOR_PALETTE.default;
}

/**
 * Broadcasts real-time events to the configured Discord channel via webhook.
 * Designed to be fail-safe: failures are logged without crashing the calling process.
 *
 * @param {string} title - Brief headline of the event
 * @param {string} message - Detailed event description or markdown-formatted summary
 * @param {string|number} [color='info'] - Semantic preset ('success'|'info'|'warning'|'danger'|'lead') or hex code
 * @param {Array<{name: string, value: string, inline?: boolean}>} [fields=[]] - Optional structured metadata fields
 * @returns {Promise<{success: boolean, error?: string}>}
 */
async function sendAlert(title, message, color = 'info', fields = []) {
  const webhookUrl = process.env.DISCORD_WEBHOOK_URL;

  // Silent fallback when Discord webhook is unconfigured or not in use
  if (!webhookUrl || webhookUrl.includes('webhooks/...')) {
    return { success: false, reason: 'DISCORD_NOT_CONFIGURED' };
  }

  // Ensure title and description fit within Discord limits
  const safeTitle = (title || 'TOMOS Corporation Governance Alert').substring(0, 256);
  const safeMessage = (message || '').substring(0, 4000);

  const payload = {
    username: 'TOMOS Lead Governance Bot',
    avatar_url: 'https://cdn-icons-png.flaticon.com/512/9440/9440539.png',
    embeds: [
      {
        title: safeTitle,
        description: safeMessage,
        color: resolveColor(color),
        fields: Array.isArray(fields) ? fields.slice(0, 25) : [],
        timestamp: new Date().toISOString(),
        footer: {
          text: 'TOMOS Corporation · Governance & Activity Engine'
        }
      }
    ]
  };

  try {
    await axios.post(webhookUrl, payload, {
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 5000 // 5-second timeout to prevent blocking worker threads
    });

    console.log(`[INFO] [Notifier] Successfully dispatched Discord alert: "${safeTitle}"`);
    return { success: true };
  } catch (err) {
    const errorDetails = err.response
      ? `HTTP ${err.response.status} - ${JSON.stringify(err.response.data)}`
      : err.message;

    console.error(`[ERROR] [Notifier] Failed to dispatch Discord alert: ${errorDetails}`);
    return { success: false, error: errorDetails };
  }
}

module.exports = {
  sendAlert,
  COLOR_PALETTE,
  getVapidKeys,
  getVapidPublicKey,
  initPersistentVapidKeys,
  deriveDefaultNtfyTopic,
  ensureCandidateNtfyTopic,
  sendNtfyPush,
  sendTelegramPush,
  sendWebPushToCandidate,
  dispatchPhoneNotification
};


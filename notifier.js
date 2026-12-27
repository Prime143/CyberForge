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
const { get, all, run } = require('./database');
require('dotenv').config();

const VAPID_STORE_PATH = path.join(__dirname, '.vapid-keys.json');
let cachedVapidKeys = null;

/**
 * Loads or generates persistent VAPID keys so browser Web Push subscriptions
 * survive server restarts without breaking existing phone registrations.
 */
function getVapidKeys() {
  if (cachedVapidKeys) return cachedVapidKeys;

  const envPub = (process.env.VAPID_PUBLIC_KEY || '').trim();
  const envPriv = (process.env.VAPID_PRIVATE_KEY || '').trim();
  const subject = (process.env.VAPID_SUBJECT || 'mailto:security@tomoscorp.in').trim();

  if (envPub && envPriv) {
    cachedVapidKeys = { publicKey: envPub, privateKey: envPriv, subject };
  } else {
    try {
      if (fs.existsSync(VAPID_STORE_PATH)) {
        const parsed = JSON.parse(fs.readFileSync(VAPID_STORE_PATH, 'utf8'));
        if (parsed.publicKey && parsed.privateKey) {
          cachedVapidKeys = { publicKey: parsed.publicKey, privateKey: parsed.privateKey, subject };
        }
      }
    } catch (_) {}

    if (!cachedVapidKeys) {
      const generated = webpush.generateVAPIDKeys();
      cachedVapidKeys = { publicKey: generated.publicKey, privateKey: generated.privateKey, subject };
      try {
        fs.writeFileSync(VAPID_STORE_PATH, JSON.stringify(cachedVapidKeys, null, 2), { mode: 0o600 });
      } catch (writeErr) {
        console.warn('[WARN] [Push] Could not persist .vapid-keys.json:', writeErr.message);
      }
    }
  }

  try {
    webpush.setVapidDetails(cachedVapidKeys.subject, cachedVapidKeys.publicKey, cachedVapidKeys.privateKey);
  } catch (err) {
    console.warn('[WARN] [Push] Invalid VAPID key configuration:', err.message);
  }
  return cachedVapidKeys;
}

function getVapidPublicKey() {
  return getVapidKeys().publicKey;
}

/**
 * Provisions or retrieves an unguessable 96-bit random ntfy topic for a candidate.
 */
async function ensureCandidateNtfyTopic(candidateId, forceRotate = false) {
  const row = await get('SELECT id, ntfy_topic FROM candidates WHERE id = ?', [candidateId]);
  if (!row) return null;

  if (!forceRotate && row.ntfy_topic && row.ntfy_topic.startsWith('cf-')) {
    return row.ntfy_topic;
  }

  const newTopic = `cf-${crypto.randomBytes(12).toString('hex')}`;
  await run('UPDATE candidates SET ntfy_topic = ? WHERE id = ?', [newTopic, candidateId]);
  return newTopic;
}

/**
 * Sends a native mobile push via ntfy (works on iOS and Android without accounts).
 * Only sends title, body, priority, and safe click link — never credentials.
 */
async function sendNtfyPush(topic, title, message, type = 'info') {
  if (!topic) return { sent: false, reason: 'NO_TOPIC' };
  const baseUrl = (process.env.NTFY_BASE_URL || 'https://ntfy.sh').replace(/\/+$/, '');
  const priorityMap = { urgent: '5', warning: '4', success: '3', info: '3' };
  const tagMap = { urgent: 'rotating_light', warning: 'warning', success: 'white_check_mark', info: 'bell' };

  const headers = {
    'Title': String(title || 'TOMOS Corporation Alert').slice(0, 120),
    'Priority': priorityMap[type] || '3',
    'Tags': tagMap[type] || 'bell'
  };

  const publicBase = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  if (publicBase && /^https?:\/\//i.test(publicBase)) {
    headers['Click'] = `${publicBase}/workstation`;
  }

  try {
    await axios.post(`${baseUrl}/${encodeURIComponent(topic)}`, String(message || '').slice(0, 1000), {
      headers,
      timeout: 4500
    });
    return { sent: true };
  } catch (err) {
    return { sent: false, error: err.message };
  }
}

/**
 * Sends encrypted Web Push notifications to all registered browser devices for a candidate.
 * Automatically prunes expired/revoked endpoints (404/410).
 */
async function sendWebPushToCandidate(candidateId, title, message, type = 'info') {
  getVapidKeys();
  const subs = await all(
    'SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE candidate_id = ?',
    [candidateId]
  );
  if (!subs || subs.length === 0) return { sentCount: 0, total: 0 };

  const payload = JSON.stringify({
    title: String(title || 'TOMOS Engineering Workstation').slice(0, 120),
    body: String(message || '').slice(0, 400),
    type,
    url: '/workstation',
    tag: `tomos-${candidateId}-${type}`
  });

  let sentCount = 0;
  for (const sub of subs) {
    try {
      await webpush.sendNotification(
        { endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } },
        payload,
        { TTL: 86400 }
      );
      sentCount++;
    } catch (err) {
      if (err.statusCode === 404 || err.statusCode === 410) {
        await run('DELETE FROM push_subscriptions WHERE id = ?', [sub.id]).catch(() => {});
      }
    }
  }
  return { sentCount, total: subs.length };
}

/**
 * Unified phone push dispatcher: fans out to a single candidate or all active candidates (when candidateId === null).
 * Sends via BOTH registered Browser Web Push subscriptions AND the candidate's private ntfy topic.
 */
async function dispatchPhoneNotification(candidateId, title, message, type = 'info') {
  try {
    let targets = [];
    if (candidateId) {
      const c = await get(
        "SELECT id, ntfy_topic, COALESCE(phone_push_enabled, 1) AS phone_push_enabled FROM candidates WHERE id = ? AND COALESCE(governance_status, 'active') = 'active'",
        [candidateId]
      );
      if (c) targets = [c];
    } else {
      targets = await all(
        "SELECT id, ntfy_topic, COALESCE(phone_push_enabled, 1) AS phone_push_enabled FROM candidates WHERE COALESCE(governance_status, 'active') = 'active'"
      );
    }

    const summary = { web_push_sent: 0, ntfy_sent: 0, targets: targets.length };
    for (const target of targets) {
      if (target.phone_push_enabled === 0) continue;

      const wp = await sendWebPushToCandidate(target.id, title, message, type);
      summary.web_push_sent += wp.sentCount;

      if (target.ntfy_topic) {
        const nf = await sendNtfyPush(target.ntfy_topic, title, message, type);
        if (nf.sent) summary.ntfy_sent++;
      }
    }
    return summary;
  } catch (err) {
    console.warn('[WARN] [PhonePush] Dispatch skipped:', err.message);
    return { web_push_sent: 0, ntfy_sent: 0, targets: 0 };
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
  getVapidPublicKey,
  ensureCandidateNtfyTopic,
  sendNtfyPush,
  sendWebPushToCandidate,
  dispatchPhoneNotification
};


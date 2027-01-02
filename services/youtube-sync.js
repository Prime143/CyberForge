/**
 * TOMOS Corporation — Automatic YouTube Channel RSS Sync Service
 *
 * Polls the public Atom feed for @tomos_corp (no API key or OAuth required),
 * persists newly published public videos into `youtube_videos` so older entries
 * never drop off after YouTube's 15-entry RSS window, and merges them cleanly
 * with the curated baseline archive in config/videos.js.
 */

const { getPublicVideoCatalog, YOUTUBE_CHANNEL, STARTUP_VIDEOS } = require('../config/videos');
const { all, run, ready } = require('../database');

const SYNC_COOLDOWN_MS = 45 * 1000; // Check YouTube at most every 45 seconds for rapid new-upload pickup
const FETCH_TIMEOUT_MS = 6000;
const CURATED_IDS = new Set(STARTUP_VIDEOS.map((v) => v.id));
// Only auto-import new uploads published after Launch Night (2027-01-01T02:01:50Z);
// earlier CyberForge/TOMOS videos are curated in config/videos.js, excluding pre-startup personal uploads.
const AUTO_SYNC_MIN_PUBLISHED_MS = Date.parse('2027-01-01T03:00:00Z');
const EXCLUDED_NON_TOMOS_IDS = new Set(['sRwVs9VHRec', 'Fs2diUT7Xqc', 'hVVXQ1vGKP8']);

function isEligibleAutoSyncVideo(videoId, publishedAt) {
  if (!videoId || EXCLUDED_NON_TOMOS_IDS.has(videoId) || CURATED_IDS.has(videoId)) return false;
  const pubMs = Date.parse(publishedAt);
  return Number.isFinite(pubMs) && pubMs >= AUTO_SYNC_MIN_PUBLISHED_MS;
}

let lastSyncAttemptAt = 0;
let inFlightSync = null;

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(Number(dec)));
}

function summarizeDescription(rawDesc) {
  const clean = decodeXmlEntities(rawDesc)
    .replace(/\r/g, '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !/^https?:\/\//i.test(l) && !l.startsWith('#'))
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();

  if (!clean) {
    return 'Public engineering update published on TOMOS Corp. Security Operations YouTube channel.';
  }
  return clean.length > 210 ? clean.slice(0, 207).trimEnd() + '...' : clean;
}

function formatVideoDateLabel(isoDateStr) {
  const d = new Date(isoDateStr);
  if (Number.isNaN(d.getTime())) return 'Latest';
  return d.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'Asia/Kolkata'
  });
}

function parseYoutubeAtomFeed(xmlText) {
  if (!xmlText || typeof xmlText !== 'string') return [];
  const entries = [];
  const entryMatches = xmlText.match(/<entry>[\s\S]*?<\/entry>/g) || [];

  for (const block of entryMatches) {
    const idMatch = block.match(/<yt:videoId>([A-Za-z0-9_-]{11})<\/yt:videoId>/);
    const titleMatch = block.match(/<title>([\s\S]*?)<\/title>/);
    const publishedMatch = block.match(/<published>([^<]+)<\/published>/);
    if (!idMatch || !titleMatch || !publishedMatch) continue;

    const videoId = idMatch[1];
    const title = decodeXmlEntities(titleMatch[1]).replace(/\s+/g, ' ').trim();
    const publishedAt = publishedMatch[1].trim();
    if (!isEligibleAutoSyncVideo(videoId, publishedAt)) continue;

    const descMatch = block.match(/<media:description>([\s\S]*?)<\/media:description>/);
    const thumbMatch = block.match(/<media:thumbnail[^>]*url="([^"]+)"/);

    const era = 'tomos';

    entries.push({
      id: videoId,
      title,
      summary: summarizeDescription(descMatch ? descMatch[1] : ''),
      era,
      eraLabel: era === 'tomos'
        ? 'TOMOS Corporation · Launch & Operations'
        : 'CyberForge Origin · Early Build & Cohort',
      episodeLabel: 'New Upload',
      duration: '',
      dateLabel: formatVideoDateLabel(publishedAt),
      publishedAt,
      url: `https://www.youtube.com/watch?v=${videoId}`,
      thumbnailUrl: (thumbMatch && thumbMatch[1].startsWith('https://'))
        ? thumbMatch[1]
        : `https://i.ytimg.com/vi/${videoId}/hqdefault.jpg`
    });
  }

  return entries;
}

async function persistSyncedVideos(entries) {
  if (!Array.isArray(entries) || entries.length === 0) return 0;
  await ready();
  let insertedOrUpdated = 0;

  for (const v of entries) {
    if (!v || !/^[A-Za-z0-9_-]{11}$/.test(v.id) || !isEligibleAutoSyncVideo(v.id, v.publishedAt)) continue;
    await run(
      `INSERT INTO youtube_videos
       (video_id, title, summary, era, era_label, episode_label, duration, date_label, published_at, url, thumbnail_url, source)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'youtube_rss')
       ON CONFLICT(video_id) DO UPDATE SET
         title = excluded.title,
         summary = excluded.summary,
         date_label = excluded.date_label,
         thumbnail_url = excluded.thumbnail_url`,
      [
        v.id,
        v.title,
        v.summary,
        v.era,
        v.eraLabel,
        v.episodeLabel,
        v.duration || '',
        v.dateLabel,
        v.publishedAt,
        v.url,
        v.thumbnailUrl
      ]
    );
    if (!CURATED_IDS.has(v.id)) insertedOrUpdated++;
  }

  return insertedOrUpdated;
}

async function syncYoutubeFeed({ force = false, feedUrl } = {}) {
  const targetUrl = feedUrl || `https://www.youtube.com/feeds/videos.xml?channel_id=${YOUTUBE_CHANNEL.channelId}`;
  const now = Date.now();

  if (!force && (now - lastSyncAttemptAt) < SYNC_COOLDOWN_MS) {
    return { skipped: true, reason: 'cooldown' };
  }
  if (inFlightSync) return inFlightSync;

  lastSyncAttemptAt = now;
  inFlightSync = (async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const res = await fetch(targetUrl, {
        cache: 'no-store',
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; TOMOS-VideoSync/1.0; +https://tomoscorp.in)',
          'Accept': 'application/atom+xml, application/xml, text/xml',
          'Cache-Control': 'no-cache'
        },
        signal: controller.signal
      });
      if (!res.ok) {
        console.warn(`[WARN] [Videos] YouTube RSS returned HTTP ${res.status}`);
        return { synced: false, status: res.status };
      }
      const xml = await res.text();
      const parsed = parseYoutubeAtomFeed(xml);
      const newCount = await persistSyncedVideos(parsed);
      return { synced: true, parsedCount: parsed.length, newCount };
    } catch (err) {
      console.warn('[WARN] [Videos] YouTube RSS sync error:', err.message);
      return { synced: false, error: err.message };
    } finally {
      clearTimeout(timer);
      inFlightSync = null;
    }
  })();

  return inFlightSync;
}

async function getLiveVideoCatalog({ allowRemoteSync = true } = {}) {
  await ready();

  if (allowRemoteSync && process.env.YOUTUBE_SYNC_DISABLED !== '1') {
    await syncYoutubeFeed();
  }

  const baseCatalog = getPublicVideoCatalog();
  let dbRows = [];
  try {
    dbRows = await all(
      `SELECT video_id, title, summary, era, era_label, episode_label, duration, date_label, published_at, url, thumbnail_url
       FROM youtube_videos
       ORDER BY datetime(published_at) DESC, created_at DESC`
    );
  } catch (_) {
    dbRows = [];
  }

  // Prepend newly auto-synced post-launch uploads (excluding curated and pre-startup personal videos)
  const newUploads = dbRows
    .filter((row) => isEligibleAutoSyncVideo(row.video_id, row.published_at))
    .map((row) => ({
      id: row.video_id,
      era: row.era === 'cyberforge' ? 'cyberforge' : 'tomos',
      eraLabel: row.era_label || 'TOMOS Corporation · Launch & Operations',
      episodeLabel: row.episode_label || 'New Upload',
      duration: row.duration || '',
      dateLabel: row.date_label || formatVideoDateLabel(row.published_at),
      publishedAt: row.published_at,
      title: row.title,
      summary: row.summary || '',
      url: row.url || `https://www.youtube.com/watch?v=${row.video_id}`,
      thumbnailUrl: row.thumbnail_url || `https://i.ytimg.com/vi/${row.video_id}/hqdefault.jpg`,
      autoSynced: true
    }));

  const combined = [...newUploads, ...baseCatalog.videos];
  // Strictly order videos sequentially: TOMOS era (newest first) followed by CyberForge era (newest first)
  const sortByPublishedDesc = (a, b) => {
    const ta = Date.parse(a.publishedAt || 0) || 0;
    const tb = Date.parse(b.publishedAt || 0) || 0;
    return tb - ta;
  };
  const tomosSorted = combined.filter((v) => v.era === 'tomos').sort(sortByPublishedDesc);
  const cyberforgeSorted = combined.filter((v) => v.era !== 'tomos').sort(sortByPublishedDesc);
  const mergedVideos = [...tomosSorted, ...cyberforgeSorted];

  return {
    channel: baseCatalog.channel,
    totalCount: mergedVideos.length,
    tomosCount: tomosSorted.length,
    cyberforgeCount: cyberforgeSorted.length,
    autoSyncedCount: newUploads.length,
    videos: mergedVideos
  };
}

module.exports = {
  decodeXmlEntities,
  parseYoutubeAtomFeed,
  persistSyncedVideos,
  syncYoutubeFeed,
  getLiveVideoCatalog
};

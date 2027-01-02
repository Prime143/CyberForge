/**
 * TOMOS Corporation — Verified Public Build Logs & Origin Video Archive
 *
 * Documents the startup's full public progression from the founding CyberForge
 * initiative and cohort evaluations into TOMOS Corporation (tomoscorp.in).
 */

const YOUTUBE_CHANNEL = {
  handle: '@tomos_corp',
  channelId: 'UCGlEzPpwgTRWGq-FrMdWF0Q',
  name: 'TOMOS Corp. Security Operations',
  url: 'https://www.youtube.com/@tomos_corp',
  videosTabUrl: 'https://www.youtube.com/@tomos_corp/videos'
};

const STARTUP_VIDEOS = [
  {
    id: 'XE1hw5sP4fw',
    era: 'tomos',
    eraLabel: 'TOMOS Corporation · Launch & Operations',
    episodeLabel: 'Day 2 Build Log',
    duration: '3:46',
    dateLabel: 'Jan 2, 2027',
    publishedAt: '2027-01-02T09:27:29+00:00',
    title: 'Day 2 Build Log | Finishing Abandoned Drone Core, Ed25519 Verification & Live GitHub Audit | TOMOS',
    summary: 'Completing the abandoned TelemetryEmitter with PyNaCl Ed25519 signing, hardening ReplayGuard and KinematicFilter, merging Ed25519Verifier, fixing developer session timeouts, and wiring live GitHub webhooks across both repos.'
  },
  {
    id: 'vdB3pTe5MnE',
    era: 'tomos',
    eraLabel: 'TOMOS Corporation · Launch & Operations',
    episodeLabel: 'Launch Night Log',
    duration: '3:14',
    dateLabel: 'Jan 1, 2027',
    publishedAt: '2027-01-01T02:01:50+00:00',
    title: 'Awake All Night on Launch Day (Jan 1) | Securing Database, Bots & Google Search on tomoscorp.in',
    summary: 'Overnight engineering log covering production database persistence, visitor/bot telemetry filtering, domain verification, and Google Search readiness on tomoscorp.in.'
  },
  {
    id: '89cGprqzCsc',
    era: 'tomos',
    eraLabel: 'TOMOS Corporation · Launch & Operations',
    episodeLabel: 'Pre-Kickoff Log',
    duration: '4:02',
    dateLabel: 'Dec 31, 2026',
    publishedAt: '2026-12-31T18:45:13+00:00',
    title: 'Hours Before Day 1 Kickoff: Custom Domain, Persistent Cloud DB & Full Squad Alignment | TOMOS',
    summary: 'Transitioning infrastructure to tomoscorp.in, wiring persistent Turso cloud storage with automatic failover, and aligning the squad ahead of January 1.'
  },
  {
    id: 'A3bsIZdt2hk',
    era: 'tomos',
    eraLabel: 'TOMOS Corporation · Launch & Operations',
    episodeLabel: 'Day 0 Squad Brief',
    duration: '17:37',
    dateLabel: 'Dec 31, 2026',
    publishedAt: '2026-12-31T11:42:26+00:00',
    title: 'Our Final Team Meeting Before January 1 Kickoff | TOMOS Swarm-Sec (Day 0)',
    summary: 'Full Day-0 engineering briefing covering branch governance, workstation setup, DO-326A sprint tracks, and execution rules for January 1 kickoff.'
  },
  {
    id: 'uIfWLBHLDvw',
    era: 'tomos',
    eraLabel: 'TOMOS Corporation · Launch & Operations',
    episodeLabel: 'Core Telemetry Build',
    duration: '3:34',
    dateLabel: 'Dec 30, 2026',
    publishedAt: '2026-12-30T18:09:46+00:00',
    title: 'How We Built Anti-Replay & GPS Spoof Defense Before Day 1 | TOMOS Swarm-Sec',
    summary: 'Technical walkthrough of the MAVLink v2 anti-replay guard and 3D kinematic jump filter protecting telemetry streams ahead of Day-1 integration.'
  },
  {
    id: 'qX6fZPGnkjU',
    era: 'tomos',
    eraLabel: 'TOMOS Corporation · Launch & Operations',
    episodeLabel: 'Founder Vlog · Day 0',
    duration: '34:18',
    dateLabel: 'Dec 30, 2026',
    publishedAt: '2026-12-30T10:03:55+00:00',
    title: 'Day 0 of My Startup: 4-Temple Bike Ride Before Launch Day',
    summary: 'Personal founder vlog recorded on Day 0 before officially kicking off the startup launch sprint.'
  },
  {
    id: '5U83lgmPSLk',
    era: 'cyberforge',
    eraLabel: 'CyberForge Origin · Early Build & Cohort',
    episodeLabel: 'Rebrand Milestone',
    duration: '5:04',
    dateLabel: 'Dec 2026',
    publishedAt: '2026-12-26T13:35:57+00:00',
    title: "Ready for Jan 1, 2027: Inside Today's Final Push on CyberForge Swarm-Sec",
    summary: 'Final development push under the original CyberForge name just before evolving and unifying the company under TOMOS Corporation.'
  },
  {
    id: '9ZLKR8W2PAw',
    era: 'cyberforge',
    eraLabel: 'CyberForge Origin · Early Build & Cohort',
    episodeLabel: 'Cohort Interview 06',
    duration: '26:20',
    dateLabel: 'Nov 2026',
    publishedAt: '2026-11-10T14:51:30+00:00',
    title: 'CyberForge Initiative | Interview 06: Rudrarajsinh Ghelot — Technical Cohort Evaluation',
    summary: 'Recorded technical evaluation interview during the founding CyberForge engineering cohort selection process.'
  },
  {
    id: 'X8liNdusNsQ',
    era: 'cyberforge',
    eraLabel: 'CyberForge Origin · Early Build & Cohort',
    episodeLabel: 'Cohort Interview 04',
    duration: '18:30',
    dateLabel: 'Nov 2026',
    publishedAt: '2026-11-10T14:44:52+00:00',
    title: 'CyberForge Initiative | Interview 04: Khot Maaz — Technical Cohort Evaluation',
    summary: 'Technical cohort evaluation with Khot Maaz covering systems security and adversarial testing concepts.'
  },
  {
    id: 'u7MK8fuHoq8',
    era: 'cyberforge',
    eraLabel: 'CyberForge Origin · Early Build & Cohort',
    episodeLabel: 'Cohort Interview 03',
    duration: '25:53',
    dateLabel: 'Nov 2026',
    publishedAt: '2026-11-10T14:44:20+00:00',
    title: 'CyberForge Initiative | Interview 03: Tejal Puthran — Technical Cohort Evaluation',
    summary: 'Technical cohort evaluation recorded during early CyberForge squad formation.'
  },
  {
    id: 'FidXbn6VRzM',
    era: 'cyberforge',
    eraLabel: 'CyberForge Origin · Early Build & Cohort',
    episodeLabel: 'Cohort Interview 02',
    duration: '40:40',
    dateLabel: 'Nov 2026',
    publishedAt: '2026-11-10T14:44:02+00:00',
    title: 'CyberForge Initiative | Interview 02: Nadir Murudkar — Technical Cohort Evaluation',
    summary: 'In-depth systems and cryptography evaluation with Co-Founder & Cryptography Lead Nadir Murudkar.'
  },
  {
    id: '8TY_nB4r2Q0',
    era: 'cyberforge',
    eraLabel: 'CyberForge Origin · Early Build & Cohort',
    episodeLabel: 'Cohort Interview 01',
    duration: '31:47',
    dateLabel: 'Nov 2026',
    publishedAt: '2026-11-10T14:02:13+00:00',
    title: 'CyberForge Initiative | Interview 01: Kaif Pathan — Technical Cohort Evaluation',
    summary: 'Inaugural cohort evaluation interview with Kaif Pathan covering container security and DevSecOps.'
  },
  {
    id: 'Qx8dEmKEvWk',
    era: 'cyberforge',
    eraLabel: 'CyberForge Origin · Early Build & Cohort',
    episodeLabel: 'Origin Story #00',
    duration: '12:19',
    dateLabel: 'Nov 2026',
    publishedAt: '2026-11-01T12:00:00+00:00',
    title: 'Why I Started CyberForge: A Practical Security Initiative for Students',
    summary: 'Where the journey began: the founding vision behind CyberForge before growing into TOMOS Corporation and Project Swarm-Sec.'
  }
].map((v) => ({
  ...v,
  url: `https://www.youtube.com/watch?v=${v.id}`,
  thumbnailUrl: `https://i.ytimg.com/vi/${v.id}/hqdefault.jpg`
}));

function getPublicVideoCatalog() {
  return {
    channel: YOUTUBE_CHANNEL,
    totalCount: STARTUP_VIDEOS.length,
    tomosCount: STARTUP_VIDEOS.filter((v) => v.era === 'tomos').length,
    cyberforgeCount: STARTUP_VIDEOS.filter((v) => v.era === 'cyberforge').length,
    videos: STARTUP_VIDEOS
  };
}

module.exports = {
  YOUTUBE_CHANNEL,
  STARTUP_VIDEOS,
  getPublicVideoCatalog
};

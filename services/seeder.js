/**
 * TOMOS Corporation Cohort Initial Seeder & Repository Sync
 *
 * Automatically provisions active Swarm-Sec cohort,
 * Golden Master Shadow Codebase records, and verifies clean PR telemetry baseline.
 */

const { get, run, all, logAudit } = require('../database');
const { deriveDefaultNtfyTopic } = require('../notifier');

const INITIAL_COHORT = [
  {
    id: 1,
    name: 'Kaif Pathan',
    role: 'junior',
    default_token: '04521968ccdc2d5bc71066dd3aed7f82',
    do326a_track: 'Distroless Docker Infrastructure',
    target_repo_path: 'infra/docker/Dockerfile.gateway',
    github_username: 'Kaif2470'
  },
  {
    id: 2,
    name: 'Nadir Murudkar',
    role: 'junior',
    default_token: '1f4297bf57f572146c5281df4db52c6d',
    do326a_track: 'Ed25519 Cryptographic Verifier',
    target_repo_path: 'services/ingress_gateway/crypto/verifier.py',
    github_username: 'NadirMurudkar'
  },
  {
    id: 4,
    name: 'Khot Maaz',
    role: 'junior',
    default_token: '2e16602939e3e77a4ea4e9b263ce6885',
    do326a_track: 'Adversary MITM Proxy',
    target_repo_path: 'services/adversary_harness/mitm_proxy.py',
    github_username: 'MaazKhot'
  }
];

const INITIAL_SHADOW_MODULES = [
  {
    module_code: 'MOD-01',
    module_name: 'Distroless Docker Infrastructure',
    do326a_track: 'Minimal Container Hardening & MAVLink v2 Sidecar',
    target_path: 'infra/docker/Dockerfile.gateway',
    readiness_pct: 100,
    notes: 'Golden Master non-root Google Distroless multi-stage sidecar blocking unsafe firmware bypass.'
  },
  {
    module_code: 'MOD-02',
    module_name: 'Ed25519 Cryptographic Verifier',
    do326a_track: 'Zero-Trust MAVLink v2 Ingress & PyNaCl Verification',
    target_path: 'services/ingress_gateway/crypto/verifier.py',
    readiness_pct: 100,
    notes: 'Constant-time Ed25519 verification dropping unsigned ArduPilot/PX4 telemetry commands.'
  },
  {
    module_code: 'MOD-03',
    module_name: 'Kinematics Anomaly Filter',
    do326a_track: 'MAVLink v2 Physics & +0.005° GPS Spoof Guard',
    target_path: 'services/ingress_gateway/filters/kinematics.py',
    readiness_pct: 100,
    notes: 'State-space trajectory checking detecting mid-flight +0.005° GPS coordinate spoofing.'
  },
  {
    module_code: 'MOD-04',
    module_name: 'Adversary MITM Proxy',
    do326a_track: 'Red-Team UDP MITM & MAVLink Spoofing Harness',
    target_path: 'services/adversary_harness/mitm_proxy.py',
    readiness_pct: 100,
    notes: 'Automated UDP MITM packet-injection harness validating defenses against ArduPilot SITL streams.'
  },
  {
    module_code: 'MOD-05',
    module_name: 'Anti-Replay Guard',
    do326a_track: 'MAVLink v2 Sequence Window & Anti-Replay Guard',
    target_path: 'services/ingress_gateway/filters/replay_guard.py',
    readiness_pct: 100,
    notes: 'Sliding window nonce/sequence cache dropping replayed MAVLink v2 telemetry frames.'
  }
];

async function seedInitialCandidates() {
  try {
    // 0. Ensure decommissioned/attrited pre-launch quitters remain permanently expunged
    const purgedRows = await all("SELECT id FROM candidates WHERE name IN ('Tejal Puthran', 'Prarthana Shah')");
    for (const p of purgedRows) {
      await run('DELETE FROM push_subscriptions WHERE candidate_id = ?', [p.id]);
      await run('DELETE FROM activity_logs WHERE candidate_id = ?', [p.id]);
      await run('DELETE FROM work_logs WHERE candidate_id = ?', [p.id]);
      await run('DELETE FROM tickets WHERE candidate_id = ?', [p.id]);
      await run('DELETE FROM notifications WHERE candidate_id = ?', [p.id]);
      await run('DELETE FROM pipeline_telemetry WHERE candidate_id = ?', [p.id]);
      await run('DELETE FROM candidates WHERE id = ?', [p.id]);
    }

    // 1. Sync / Re-align active TOMOS Swarm-Sec candidates
    for (const member of INITIAL_COHORT) {
      const existingByName = await get('SELECT * FROM candidates WHERE name = ? OR id = ?', [member.name, member.id]);
      const stableTopic = deriveDefaultNtfyTopic(member.github_username || member.name, member.default_token);
      if (existingByName) {
        // Guarantee default_token and private ntfy_topic are always provisioned
        await run(
          `UPDATE candidates 
           SET role = 'junior',
               default_token = ?,
               access_token = CASE WHEN custom_token_set = 1 AND access_token IS NOT NULL AND access_token != '' THEN access_token ELSE ? END,
               do326a_track = ?,
               target_repo_path = ?,
               github_username = ?,
               governance_status = COALESCE(governance_status, 'active'),
               ntfy_topic = COALESCE(ntfy_topic, ?),
               phone_push_enabled = COALESCE(phone_push_enabled, 1)
           WHERE id = ?`,
          [member.default_token, member.default_token, member.do326a_track, member.target_repo_path, member.github_username, stableTopic, existingByName.id]
        );
      } else {
        await run(
          `INSERT INTO candidates (id, name, role, access_token, default_token, custom_token_set, do326a_track, target_repo_path, github_username, governance_status, ntfy_topic, phone_push_enabled, is_online)
           VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, 'active', ?, 1, 0)`,
          [member.id, member.name, member.role, member.default_token, member.default_token, member.do326a_track, member.target_repo_path, member.github_username, stableTopic]
        );
      }
    }

    // Ensure IDs 1-5 alignment
    // Check if Kaif Pathan has ID 2 and need to align to 1:
    const kaif = await get("SELECT * FROM candidates WHERE name = 'Kaif Pathan'");
    if (kaif && kaif.id !== 1) {
      const slot1 = await get('SELECT id FROM candidates WHERE id = 1');
      if (!slot1) {
        await run('UPDATE candidates SET id = 1 WHERE name = ?', ['Kaif Pathan']);
        await run('UPDATE activity_logs SET candidate_id = 1 WHERE candidate_id = ?', [kaif.id]);
        await run('UPDATE work_logs SET candidate_id = 1 WHERE candidate_id = ?', [kaif.id]);
        await run('UPDATE tickets SET candidate_id = 1 WHERE candidate_id = ?', [kaif.id]);
        await run('UPDATE notifications SET candidate_id = 1 WHERE candidate_id = ?', [kaif.id]);
        await run('UPDATE audit_trail SET candidate_id = 1 WHERE candidate_id = ?', [kaif.id]);
      }
    }

    // 2. Sync Shadow Codebase entries to match the 5 real Swarm-Sec modules (keep Lead backfill engaged on MOD-03 & MOD-05)
    const attritionPaths = new Set([
      'services/ingress_gateway/filters/kinematics.py',
      'services/ingress_gateway/filters/replay_guard.py'
    ]);
    await run('DELETE FROM shadow_codebase WHERE module_code NOT IN ("MOD-01", "MOD-02", "MOD-03", "MOD-04", "MOD-05")');
    for (const mod of INITIAL_SHADOW_MODULES) {
      const existing = await get('SELECT id FROM shadow_codebase WHERE module_code = ?', [mod.module_code]);
      const deployed = attritionPaths.has(mod.target_path) ? 1 : 0;
      const notes = deployed
        ? `${mod.notes} [Quitted Candidate Purged — Pre-Launch Attrition Lead Backfill Active]`
        : mod.notes;
      if (existing) {
        await run(
          `UPDATE shadow_codebase 
           SET module_name = ?, do326a_track = ?, target_path = ?, readiness_pct = ?,
               is_deployed = CASE WHEN ? = 1 THEN 1 ELSE COALESCE(is_deployed, 0) END,
               lead_backfilled_at = CASE WHEN ? = 1 THEN COALESCE(lead_backfilled_at, CURRENT_TIMESTAMP) ELSE lead_backfilled_at END,
               notes = ?
           WHERE module_code = ?`,
          [mod.module_name, mod.do326a_track, mod.target_path, mod.readiness_pct, deployed, deployed, notes, mod.module_code]
        );
      } else {
        await run(
          `INSERT INTO shadow_codebase (module_code, module_name, do326a_track, target_path, readiness_pct, is_deployed, lead_backfilled_at, notes)
           VALUES (?, ?, ?, ?, ?, ?, CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE NULL END, ?)`,
          [mod.module_code, mod.module_name, mod.do326a_track, mod.target_path, mod.readiness_pct, deployed, deployed, notes]
        );
      }
    }

    // 3. Clear all fake/mock PR telemetry & legacy test task so every candidate starts with clean Sprint 1 slate
    await run('DELETE FROM pipeline_telemetry WHERE pr_number IN (101, 102, 103, 104) OR pr_url LIKE "%CyberForge/core%"');
    await run("DELETE FROM tasks WHERE title = 'Checking if the task get to you or not'");

    console.log('[DevSecOps] TOMOS Corporation Swarm-Sec Cohort Matrix and Shadow Codebase synchronized.');
  } catch (err) {
    console.error('[ERROR] [Seeder] Failed to seed Swarm-Sec cohort / failsafe:', err.message);
  }
}

module.exports = {
  INITIAL_COHORT,
  INITIAL_SHADOW_MODULES,
  seedInitialCandidates
};

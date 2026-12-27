/**
 * CyberForge Production Database Cleanup & Hardening Sweep
 *
 * DevSecOps Sanitization:
 * 1. Purges mock/test candidate records, leaving only the 5 authentic Sprint 1 cohort members.
 * 2. Purges ALL tasks, work logs, tickets, notifications, telemetry, and activity logs.
 * 3. Cleans audit trail, preserving authentic cohort seed & startup presence events.
 * 4. Resets is_online to 0, governance_status to 'active', failsafe_active to 0, and shadow modules to standby.
 */

const { run, all, close } = require('../database');

async function cleanProductionDatabase() {
  console.log('\n' + '='.repeat(80));
  console.log('[DevSecOps] STARTING PRODUCTION DATABASE PURGE & HARDENING');
  console.log('='.repeat(80));

  // 1. Delete synthetic/mock candidates outside the 5 real Sprint 1 cohort seats
  const validCohortNames = ['Kaif Pathan', 'Nadir Murudkar', 'Tejal Puthran', 'Khot Maaz', 'Prarthana Shah'];
  const deletedCandidates = await run(`
    DELETE FROM candidates 
    WHERE name NOT IN (?, ?, ?, ?, ?)
  `, validCohortNames);
  console.log(`[CLEANUP] Deleted ${deletedCandidates.changes} mock/temporary candidate account(s).`);

  // Reset online & governance status across active seats (1,2,4) while keeping revoked seats (3,5) locked & backfilled
  await run("UPDATE candidates SET is_online = 0, governance_status = 'active', exit_reason = NULL, exit_timestamp = NULL, failsafe_active = 0 WHERE id NOT IN (3, 5)");
  await run("UPDATE candidates SET is_online = 0, governance_status = 'adverse_log', failsafe_active = 1, default_token = NULL, ntfy_topic = NULL, phone_push_enabled = 0 WHERE id IN (3, 5)");
  await run('DELETE FROM push_subscriptions WHERE candidate_id IN (3, 5)');
  await run("UPDATE shadow_codebase SET is_deployed = 0, lead_backfilled_at = NULL WHERE module_code NOT IN ('MOD-03', 'MOD-05')");
  await run("UPDATE shadow_codebase SET is_deployed = 1, lead_backfilled_at = COALESCE(lead_backfilled_at, CURRENT_TIMESTAMP) WHERE module_code IN ('MOD-03', 'MOD-05')");
  console.log('[CLEANUP] Reset active cohort seats (#1, #2, #4) and enforced Lead backfill on revoked seats (#3, #5).');

  // 2. Purge all tasks so Sprint 1 starts with an empty queue until Lead Hub assigns deliverables
  const deletedTasks = await run('DELETE FROM tasks');
  console.log(`[CLEANUP] Cleared ${deletedTasks.changes} task(s).`);

  // 3. Clear work logs, support tickets, notifications, telemetry, and activity logs
  const deletedWorkLogs = await run('DELETE FROM work_logs');
  const deletedTickets = await run('DELETE FROM tickets');
  const deletedNotifications = await run('DELETE FROM notifications');
  const deletedTelemetry = await run('DELETE FROM pipeline_telemetry');
  const deletedLogs = await run('DELETE FROM activity_logs');
  console.log(`[CLEANUP] Cleared work_logs(${deletedWorkLogs.changes}), tickets(${deletedTickets.changes}), notifications(${deletedNotifications.changes}), telemetry(${deletedTelemetry.changes}), activity_logs(${deletedLogs.changes}).`);

  // 4. Purge mock/seeded audit trail events, keeping authentic cohort seed events
  const deletedAudits = await run(`
    DELETE FROM audit_trail 
    WHERE event_type NOT IN ('COHORT_AUTO_SEEDED', 'SERVER_STARTUP_PRESENCE_RESET')
  `);
  console.log(`[CLEANUP] Purged ${deletedAudits.changes} mock/seeded audit event(s). Preserved authentic cohort seeds.`);

  // 5. Run SQLite vacuum to reclaim space and optimize WAL
  await run('VACUUM');
  console.log('[CLEANUP] Executed SQLite VACUUM optimization.');

  console.log('\n--- SANITIZED COHORT REGISTRY ---');
  console.table(await all('SELECT id, name, role, github_username, governance_status, is_online FROM candidates ORDER BY id ASC'));

  console.log('--- SANITIZED GOVERNANCE TASKS ---');
  console.table(await all('SELECT id, title, assigned_to, deadline, status FROM tasks ORDER BY id ASC'));

  console.log('--- SANITIZED AUDIT TRAIL ---');
  console.table(await all('SELECT id, candidate_id, event_type, details, timestamp FROM audit_trail ORDER BY id ASC'));

  console.log('='.repeat(80));
  console.log('[DevSecOps] PRODUCTION SWEEP COMPLETED SUCCESSFULLY.');
  console.log('='.repeat(80) + '\n');

  await close();
  process.exit(0);
}

cleanProductionDatabase().catch(async (err) => {
  console.error('[CRITICAL] [Cleanup] Database sanitization failed:', err.message);
  try { await close(); } catch (_) {}
  process.exit(1);
});


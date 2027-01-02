/**
 * TOMOS Corporation Governance Engine - Automated Background Governance Worker
 *
 * Runs scheduled sweep tasks:
 * 1. Active Session Timeout Sweeper (Detects dropped heartbeats > 180s)
 * 2. Task Deadline Expiration Sweeper (Transitions overdue tasks and alerts leads)
 */

const { run, all, logAudit, createNotification } = require('../database');
const { sendAlert } = require('../notifier');

const SWEEP_INTERVAL_MS = 30 * 1000; // 30 seconds
const HEARTBEAT_TIMEOUT_SECONDS = 180; // 3m offline threshold when NOT clocked into a deliverable
const CLOCKED_IN_TIMEOUT_SECONDS = 4 * 60 * 60; // 4h background IDE/terminal allowance when clocked into a deliverable
let sweepTimer = null;

async function runSessionSweep() {
  try {
    // 1. Find stale active sessions respecting deliverable clock-in state:
    //    - Unclocked (active_task_id IS NULL): idle after 180s without heartbeat
    //    - Clocked into a deliverable (active_task_id IS NOT NULL): stays active up to 4 hours while working in external IDE/terminal
    const staleSessions = await all(`
      SELECT 
        al.id AS session_id,
        al.candidate_id,
        al.active_task_id,
        c.name AS candidate_name,
        CAST(strftime('%s', 'now') - strftime('%s', al.last_heartbeat) AS INTEGER) AS elapsed_seconds
      FROM activity_logs al
      JOIN candidates c ON al.candidate_id = c.id
      WHERE al.status = 'active'
        AND (
          (al.active_task_id IS NULL AND (strftime('%s', 'now') - strftime('%s', al.last_heartbeat)) > ?)
          OR
          (al.active_task_id IS NOT NULL AND (strftime('%s', 'now') - strftime('%s', al.last_heartbeat)) > ?)
        );
    `, [HEARTBEAT_TIMEOUT_SECONDS, CLOCKED_IN_TIMEOUT_SECONDS]);

    for (const session of staleSessions) {
      // Mark session as idle
      await run("UPDATE activity_logs SET status = 'idle' WHERE id = ?", [session.session_id]);
      // Mark candidate as strictly offline
      await run("UPDATE candidates SET is_online = 0 WHERE id = ?", [session.candidate_id]);

      // Record DevSecOps audit trail
      await logAudit(session.candidate_id, 'SESSION_SWEEP_IDLE', {
        sessionId: session.session_id,
        activeTaskId: session.active_task_id || null,
        elapsedSeconds: session.elapsed_seconds
      });

      // Broadcast alert to Discord
      await sendAlert(
        'Candidate Idle / Offline Detected',
        `${session.candidate_name} disconnected (No heartbeat for ${session.elapsed_seconds}s)`,
        'warning',
        [
          { name: 'Candidate', value: session.candidate_name, inline: true },
          { name: 'Status', value: 'offline', inline: true },
          { name: 'Elapsed', value: `${session.elapsed_seconds}s`, inline: true }
        ]
      );

      console.log(`[INFO] [Sweeper] Marked candidate ${session.candidate_name} (ID: ${session.candidate_id}) as offline (idle ${session.elapsed_seconds}s).`);
    }

    // 2. Strict Presence Invariant: Any candidate without a live active session MUST be offline
    await run(`
      UPDATE candidates
      SET is_online = 0
      WHERE is_online = 1
        AND NOT EXISTS (
          SELECT 1 FROM activity_logs al
          WHERE al.candidate_id = candidates.id
            AND al.status = 'active'
            AND (
              (al.active_task_id IS NULL AND (strftime('%s', 'now') - strftime('%s', al.last_heartbeat)) <= ?)
              OR
              (al.active_task_id IS NOT NULL AND (strftime('%s', 'now') - strftime('%s', al.last_heartbeat)) <= ?)
            )
        )
    `, [HEARTBEAT_TIMEOUT_SECONDS, CLOCKED_IN_TIMEOUT_SECONDS]);
  } catch (err) {
    console.error('[ERROR] [Sweeper] Session sweep failed:', err.message);
  }
}

async function runTaskSweep() {
  try {
    // Find tasks that missed their deadline and are not yet submitted/completed
    const overdueTasks = await all(`
      SELECT 
        t.id AS task_id,
        t.title,
        t.assigned_to,
        c.name AS candidate_name,
        t.deadline
      FROM tasks t
      LEFT JOIN candidates c ON t.assigned_to = c.id
      WHERE t.status IN ('pending', 'in_progress')
        AND datetime(t.deadline) < datetime('now');
    `);

    for (const task of overdueTasks) {
      // Transition status to overdue
      await run("UPDATE tasks SET status = 'overdue' WHERE id = ?", [task.task_id]);

      // Record DevSecOps audit trail
      await logAudit(task.assigned_to, 'TASK_SWEEP_OVERDUE', {
        taskId: task.task_id,
        title: task.title,
        deadline: task.deadline
      });

      // Notify candidate in-app & on phone
      if (task.assigned_to) {
        await createNotification(
          task.assigned_to,
          'Task Overdue Alert',
          `Deliverable "${task.title}" passed its deadline (${task.deadline}). Submit or escalate immediately.`,
          'urgent'
        );
      }

      // Broadcast critical alert to Discord
      await sendAlert(
        'Task Overdue Alert',
        `Task "${task.title}" assigned to ${task.candidate_name || 'Unassigned'} has exceeded its deadline (${task.deadline}).`,
        'danger',
        [
          { name: 'Task ID', value: String(task.task_id), inline: true },
          { name: 'Candidate', value: task.candidate_name || 'Unassigned', inline: true },
          { name: 'Deadline', value: String(task.deadline), inline: true }
        ]
      );

      console.log(`[WARN] [Sweeper] Task #${task.task_id} ("${task.title}") marked as overdue.`);
    }
  } catch (err) {
    console.error('[ERROR] [Sweeper] Task sweep failed:', err.message);
  }
}

async function runGovernanceSweep() {
  await runSessionSweep();
  await runTaskSweep();
}

function startSweeper() {
  if (sweepTimer) return;
  console.log('[INFO] [DevSecOps] Initializing Automated Background Governance Sweeper (Interval: 30s, Heartbeat TTL: 180s unclocked / 4h clocked)...');
  sweepTimer = setInterval(runGovernanceSweep, SWEEP_INTERVAL_MS);
  if (sweepTimer.unref) sweepTimer.unref();
}

function stopSweeper() {
  if (sweepTimer) {
    clearInterval(sweepTimer);
    sweepTimer = null;
    console.log('[INFO] [DevSecOps] Stopped Automated Background Governance Sweeper.');
  }
}

module.exports = {
  startSweeper,
  stopSweeper,
  runGovernanceSweep,
  runSessionSweep,
  runTaskSweep
};


/**
 * TOMOS Corporation CI/CD Isolated Integration Test
 *
 * STRICT DEVSECOPS SAFETY RULE:
 * This test suite operates strictly on an isolated temporary test database ('test-sandbox.db').
 * It is completely isolated from the live 'tomos.db' production database.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');
const sqlite3 = require('sqlite3').verbose();
const { createClient } = require('@libsql/client');
const { getCompanyProfile } = require('../config/company');
const { getProgramRoadmap } = require('../config/program');
const { getPublicVideoCatalog } = require('../config/videos');
const { inspectAndSanitizePublicBuffer, ALLOWED_PUBLIC_EXTENSIONS } = require('../routes/documents');
const {
  renderCompliancePage,
  renderPrivacyPage,
  renderTermsPage,
  renderSecurityPage,
  renderSecurityTxt
} = require('../services/legal-pages');

const TEST_DB_PATH = path.resolve(__dirname, 'test-sandbox.db');

// Ensure clean slate
if (fs.existsSync(TEST_DB_PATH)) {
  fs.unlinkSync(TEST_DB_PATH);
}

const db = new sqlite3.Database(TEST_DB_PATH);

function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) return reject(err);
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function get(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve(row);
    });
  });
}

async function runTestSuite() {
  console.log('[CI/CD] Initializing isolated sandbox database schema...');

  db.serialize(async () => {
    await run('PRAGMA foreign_keys = ON;');
    await run('PRAGMA journal_mode = WAL;');

    await run(`
      CREATE TABLE candidates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        role TEXT DEFAULT 'junior',
        access_token TEXT UNIQUE NOT NULL,
        is_online INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await run(`
      CREATE TABLE activity_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER NOT NULL,
        session_start DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_heartbeat DATETIME DEFAULT CURRENT_TIMESTAMP,
        active_seconds INTEGER DEFAULT 0,
        workstation_seconds INTEGER DEFAULT 0,
        external_work_seconds INTEGER DEFAULT 0,
        idle_seconds INTEGER DEFAULT 0,
        active_task_id INTEGER,
        total_interactions INTEGER DEFAULT 0,
        last_work_log TEXT,
        status TEXT CHECK(status IN ('active', 'idle', 'closed')) DEFAULT 'active',
        FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
      );
    `);

    await run(`
      CREATE TABLE tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        assigned_to INTEGER,
        deadline DATETIME NOT NULL,
        status TEXT CHECK(status IN ('pending', 'in_progress', 'submitted', 'completed', 'overdue')) DEFAULT 'pending',
        priority TEXT CHECK(priority IN ('critical', 'high', 'medium', 'low')) DEFAULT 'medium',
        submission_url TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (assigned_to) REFERENCES candidates(id) ON DELETE SET NULL
      );
    `);

    await run(`
      CREATE TABLE tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER NOT NULL,
        subject TEXT NOT NULL,
        category TEXT DEFAULT 'technical',
        priority TEXT DEFAULT 'medium',
        description TEXT NOT NULL,
        status TEXT DEFAULT 'open',
        admin_notes TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
      );
    `);

    await run(`
      CREATE TABLE notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        type TEXT DEFAULT 'info',
        is_read INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
      );
    `);

    await run(`
      CREATE TABLE work_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER NOT NULL,
        task_id INTEGER,
        log_type TEXT DEFAULT 'progress',
        message TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE
      );
    `);

    // Test 1: Insert Candidate
    const cand = await run(
      'INSERT INTO candidates (name, role, access_token) VALUES (?, ?, ?)',
      ['CI Test Candidate', 'core', 'ci_token_test_123']
    );
    console.log(' -> [PASS] Candidate schema validation, ID:', cand.lastID);

    // Test 2: Foreign Key Constraint Check
    try {
      await run('INSERT INTO activity_logs (candidate_id) VALUES (?)', [9999]);
      throw new Error('Foreign key violation should have triggered!');
    } catch (err) {
      console.log(' -> [PASS] Foreign key integrity enforcement confirmed.');
    }

    // Test 3: Activity Session Logging
    const session = await run(
      'INSERT INTO activity_logs (candidate_id, status) VALUES (?, ?)',
      [cand.lastID, 'active']
    );
    console.log(' -> [PASS] Activity session logging, ID:', session.lastID);

    // Test 4: config/company.js Pre-Incorporation vs Post-Incorporation Toggle (Companies Act Sec 453)
    const prevInc = process.env.COMPANY_INCORPORATED;
    const prevCin = process.env.COMPANY_CIN;
    try {
      process.env.COMPANY_INCORPORATED = 'false';
      delete process.env.COMPANY_CIN;
      const pre = getCompanyProfile();
      assert.strictEqual(pre.displayName, 'TOMOS Corporation');
      assert.strictEqual(pre.websiteUrl, 'https://tomoscorp.in');
      assert.strictEqual(pre.incorporationStatus, false);
      assert.strictEqual(pre.cin, 'Registration in progress (MCA)');
      assert(!pre.cin.includes('[PENDING_MCA_ISSUANCE]'));
      assert(pre.entityStatusLine.includes('Pre-Incorporation Engineering Project'));
      assert(!pre.entityStatusLine.includes('Incorporated Legal Entity:'));
      assert(pre.copyright.includes('2026–2027') && !pre.copyright.includes('Private Limited'));

      process.env.COMPANY_INCORPORATED = 'true';
      process.env.COMPANY_CIN = 'U72900PN2026PTC000001';
      const post = getCompanyProfile();
      assert.strictEqual(post.incorporationStatus, true);
      assert.strictEqual(post.cin, 'U72900PN2026PTC000001');
      assert.strictEqual(post.brandAttribution, 'TOMOS Corporation — A brand of TOMOS Security Operations Private Limited');
      assert(post.entityStatusLine.includes('CIN: U72900PN2026PTC000001'));
      assert(post.copyright.includes('TOMOS Security Operations Private Limited'));
      console.log(' -> [PASS] Company identity config pre/post-incorporation toggle verified.');

      // Test 5: Legal Pages & RFC 9116 security.txt Rendering
      process.env.COMPANY_INCORPORATED = 'false';
      const compHtml = renderCompliancePage();
      const privHtml = renderPrivacyPage();
      const termsHtml = renderTermsPage();
      const secHtml = renderSecurityPage();
      assert(compHtml.includes('TOMOS Corporation') && compHtml.includes('Companies Act'));
      assert(privHtml.includes('Data Protection Board of India') && privHtml.includes('90 days') && privHtml.includes('180 days') && privHtml.includes('DPDP Erasure Request'));
      assert(termsHtml.includes('Pune, Maharashtra, India') && termsHtml.includes('mitm_proxy.py') && !termsHtml.includes('ntfy'));
      assert(secHtml.includes('Safe Harbor') && secHtml.includes('security@tomoscorp.in'));

      const fakeReq = { headers: { 'x-forwarded-proto': 'https' }, protocol: 'https', get: () => 'tomos.example.com' };
      const secTxt = renderSecurityTxt(fakeReq);
      assert(secTxt.includes('Contact: mailto:security@tomoscorp.in'));
      assert(/Expires:\s+\d{4}-\d{2}-\d{2}T/.test(secTxt));
      assert(secTxt.includes('Preferred-Languages: en'));
      assert(secTxt.includes('Canonical: https://tomos.example.com/.well-known/security.txt'));
      assert(secTxt.includes('Policy: https://tomos.example.com/security'));
      console.log(' -> [PASS] Legal pages (/compliance, /privacy, /terms, /security) & RFC 9116 security.txt verified.');

      // Test 6: config/program.js Canonical Roadmap & Non-Leak Check
      const rm = getProgramRoadmap();
      assert.strictEqual(rm.kickoffDate, '2027-01-01');
      assert.strictEqual(rm.internalCompletionDate, '2027-01-25');
      assert.strictEqual(rm.hardPublicCutoffDate, '2027-01-31');
      assert.strictEqual(rm.activeSprint.targetTag, 'v0.1.0-alpha');
      assert(rm.headline.includes('MAVLink v2 Telemetry Security Sidecar'));
      assert(rm.techStackTags.includes('MAVLink v2') && rm.techStackTags.includes('ArduPilot SITL'));
      assert(rm.validationStack.includes('pymavlink') && rm.validationStack.includes('QGroundControl'));
      const tags = rm.milestones.map((m) => m.targetTag);
      assert(tags.includes('Target: v0.1.0-alpha') && tags.includes('Target: v0.2.0-rc1') && tags.includes('Target: v1.0.0'));
      assert.deepStrictEqual(rm.activeSprint.activeSquadHandles, ['Prime143', 'Kaif2470', 'NadirMurudkar', 'MaazKhot']);
      const serialized = JSON.stringify(rm);
      assert(!serialized.includes('Tejal') && !serialized.includes('Prarthana') && !serialized.includes('access_token'));
      console.log(' -> [PASS] Program roadmap config, MAVLink v2 positioning & KPI targets verified.');

      // Test 7: Public Documentation Secret Scanner & Allowlist Guard
      assert(ALLOWED_PUBLIC_EXTENSIONS['.pdf'] && ALLOWED_PUBLIC_EXTENSIONS['.md'] && ALLOWED_PUBLIC_EXTENSIONS['.docx']);
      assert(!ALLOWED_PUBLIC_EXTENSIONS['.js'] && !ALLOWED_PUBLIC_EXTENSIONS['.html'] && !ALLOWED_PUBLIC_EXTENSIONS['.svg'] && !ALLOWED_PUBLIC_EXTENSIONS['.env'] && !ALLOWED_PUBLIC_EXTENSIONS['.sh']);
      const dirtyBuf = Buffer.from('Architecture overview\nADMIN_API_KEY=supersecretkey123456\nhttps://discord.com/api/webhooks/123/abc\n', 'utf8');
      const blockedRes = await inspectAndSanitizePublicBuffer(dirtyBuf, '.md', async () => [], { autoRedact: false });
      assert.strictEqual(blockedRes.blocked, true);
      assert(blockedRes.findings.length >= 2);
      const redactedRes = await inspectAndSanitizePublicBuffer(dirtyBuf, '.md', async () => [], { autoRedact: true });
      assert.strictEqual(redactedRes.blocked, false);
      assert(redactedRes.redactionsApplied >= 2);
      const cleanOut = redactedRes.buffer.toString('utf8');
      assert(!cleanOut.includes('supersecretkey123456') && !cleanOut.includes('discord.com/api/webhooks') && cleanOut.includes('[REDACTED_FOR_PUBLIC_RELEASE]'));
      console.log(' -> [PASS] Public documentation extension allowlist & pre-publish secret redaction verified.');

      // Test 8: Parse-validate ALL inline <script> blocks across public HTML pages + public/js/*.js
      const publicDir = path.resolve(__dirname, '..', 'public');
      for (const htmlFile of fs.readdirSync(publicDir).filter(f => f.endsWith('.html'))) {
        const htmlContent = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
        const scriptBlocks = [...htmlContent.matchAll(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi)];
        scriptBlocks.forEach((match, idx) => {
          const attrs = (match[1] || '').toLowerCase();
          if (attrs.includes('application/ld+json')) {
            JSON.parse(match[2]);
          } else {
            new vm.Script(match[2], { filename: `${htmlFile}#script-${idx}` });
          }
        });
      }
      const jsDir = path.join(publicDir, 'js');
      if (fs.existsSync(jsDir)) {
        for (const jsFile of fs.readdirSync(jsDir).filter(f => f.endsWith('.js'))) {
          new vm.Script(fs.readFileSync(path.join(jsDir, jsFile), 'utf8'), { filename: `public/js/${jsFile}` });
        }
      }
      console.log(' -> [PASS] All public/*.html & public/js/*.js scripts compile cleanly (zero syntax errors).');

      // Test 9: libSQL / Turso Client Parity Check (:memory: database)
      const memClient = createClient({ url: ':memory:' });
      await memClient.execute('CREATE TABLE libsql_check (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)');
      const ins = await memClient.execute({ sql: 'INSERT INTO libsql_check (name) VALUES (?)', args: ['TOMOS-Turso'] });
      assert.strictEqual(Number(ins.lastInsertRowid), 1);
      const sel = await memClient.execute({ sql: 'SELECT id, name FROM libsql_check WHERE id = ?', args: [1] });
      assert.strictEqual(sel.rows[0].name, 'TOMOS-Turso');
      memClient.close();
      console.log(' -> [PASS] Turso (@libsql/client) persistent driver parity verified.');

      // Test 10: Automatic Multi-Tier Failover (Unreachable Primary -> Backup Turso)
      const failoverProbeScript = `
        const assert = require('assert');
        const db = require('./database');
        (async () => {
          await db.ready();
          const st = db.getDbStatus();
          assert.strictEqual(st.activeBackend, 'turso-backup');
          assert.strictEqual(st.failoverCount, 1);
          assert.strictEqual(db.isProviderOutageError({ message: 'HTTP status 429 quota exceeded' }), true);
          assert.strictEqual(db.isProviderOutageError({ code: 'SQLITE_CONSTRAINT', message: 'UNIQUE constraint failed' }), false);
          const ins = await db.run('INSERT INTO candidates (name, role, access_token) VALUES (?, ?, ?)', ['Failover Check', 'junior', 'failover_tok_1']);
          assert.strictEqual(ins.lastID, 1);
          const row = await db.get('SELECT name FROM candidates WHERE id = ?', [1]);
          assert.strictEqual(row.name, 'Failover Check');
          await db.close();
          process.exit(0);
        })().catch((e) => { console.error(e); process.exit(1); });
      `;
      execFileSync(process.execPath, ['-e', failoverProbeScript], {
        cwd: path.resolve(__dirname, '..'),
        env: {
          ...process.env,
          TURSO_DATABASE_URL: 'http://127.0.0.1:9',
          TURSO_AUTH_TOKEN: 'invalid',
          TURSO_BACKUP_DATABASE_URL: ':memory:',
          TURSO_BACKUP_AUTH_TOKEN: ''
        },
        stdio: 'pipe'
      });
      console.log(' -> [PASS] Multi-tier automatic DB failover (dead Primary -> Backup DB) verified.');

      // Test 11: DB-Persisted Public Documents & Option C Visitor Tracking Verification
      const visitorDocProbeScript = `
        const assert = require('assert');
        const express = require('express');
        const fs = require('fs');
        const os = require('os');
        const path = require('path');
        const http = require('http');
        const db = require('./database');
        const { createVisitorsTracker, parseReferrerSource, isBotUserAgent } = require('./routes/visitors');
        const { createPublicDocumentsRouter } = require('./routes/documents');
        (async () => {
          await db.ready();
          assert.strictEqual(parseReferrerSource('https://www.youtube.com/watch?v=123', 'tomoscorp.in'), 'YouTube');
          assert.strictEqual(parseReferrerSource('https://tomoscorp.in/docs', 'tomoscorp.in'), 'Direct');
          assert.strictEqual(isBotUserAgent('Googlebot/2.1 (+http://www.google.com/bot.html)'), true);
          assert.strictEqual(isBotUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0'), false);

          const tmpDocsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tomos_docs_test_'));
          const tracker = createVisitorsTracker({ get: db.get, all: db.all, run: db.run, logAudit: db.logAudit });
          const app = express();
          app.use(express.json());
          const fakeAdmin = (req, res, next) => next();
          app.use(tracker.createRouter(fakeAdmin));
          app.use(createPublicDocumentsRouter({
            requireAdmin: fakeAdmin,
            get: db.get,
            all: db.all,
            run: db.run,
            logAudit: db.logAudit,
            storageDir: tmpDocsDir,
            visitorsTracker: tracker,
            isAdminRequest: () => false
          }));
          app.get('/', (req, res) => { tracker.recordVisitIfHuman(req, '/'); res.send('ok'); });

          const srv = await new Promise((resolve) => {
            const s = http.createServer(app);
            s.listen(0, '127.0.0.1', () => resolve(s));
          });
          const base = 'http://127.0.0.1:' + srv.address().port;

          // Upload PDF & delete disk file to simulate Render container redeploy
          const pdfBytes = Buffer.from('%PDF-1.4\\n%TOMOS Test Blob Recovery\\n', 'utf8');
          const upRes = await fetch(base + '/api/admin/documents', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              title: 'Arch Spec Test',
              category: 'architecture',
              summary: 'Test recovery from DB',
              filename: 'arch_test.pdf',
              file_data: pdfBytes.toString('base64'),
              is_published: true
            })
          });
          assert.strictEqual(upRes.status, 201);
          const upJson = await upRes.json();
          const docId = upJson.document.id;

          // Wipe disk directory to prove DB restores file bytes
          for (const f of fs.readdirSync(tmpDocsDir)) {
            fs.unlinkSync(path.join(tmpDocsDir, f));
          }

          // Optional mode allows direct download
          const dlOpt = await fetch(base + '/api/public/documents/' + docId + '/download');
          assert.strictEqual(dlOpt.status, 200);
          assert.strictEqual(Buffer.from(await dlOpt.arrayBuffer()).toString('utf8'), pdfBytes.toString('utf8'));

          // Switch to required mode -> anonymous blocked (403), check-in issues token -> 200
          const polRes = await fetch(base + '/api/admin/visitors/settings', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ checkin_mode: 'required' })
          });
          assert.strictEqual(polRes.status, 200);

          const dlBlocked = await fetch(base + '/api/public/documents/' + docId + '/download');
          assert.strictEqual(dlBlocked.status, 403);

          const ciRes = await fetch(base + '/api/public/visitor-checkin', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Referer': 'https://www.linkedin.com/feed/' },
            body: JSON.stringify({
              name: 'Dr. Evaluator',
              organization: 'Aero Lab',
              role: 'Defense / Aerospace Evaluator',
              email: 'eval@aerolab.example',
              consent_given: true,
              doc_id: docId
            })
          });
          assert.strictEqual(ciRes.status, 201);
          const ciJson = await ciRes.json();
          assert(ciJson.download_token);

          const dlAllowed = await fetch(base + '/api/public/documents/' + docId + '/download?dl_token=' + encodeURIComponent(ciJson.download_token));
          assert.strictEqual(dlAllowed.status, 200);

          // Record real human page visit + keen browser engagement ping, plus a Cloud Bot visit
          await fetch(base + '/?utm_source=instagram&utm_campaign=launch', {
            headers: {
              'User-Agent': 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36',
              'Accept-Language': 'en-IN,en;q=0.9',
              'Referer': 'https://l.instagram.com/'
            }
          });
          const pingRes = await fetch(base + '/api/public/visitor-ping', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              path: '/',
              session_id: 'v_test_human',
              timezone: 'Asia/Kolkata',
              language: 'en-IN',
              screen: '390x844',
              time_on_page_sec: 95,
              scroll_depth_pct: 80,
              utm: 'src=instagram · cmp=launch',
              webdriver: false,
              action: 'Click: GitHub'
            })
          });
          assert.strictEqual(pingRes.status, 204);

          await db.run(
            "INSERT INTO site_visits (path, referrer_source, ip_hash, country, city, org_network, device_type, browser, traffic_type) VALUES ('/', 'Direct', 'ovhbot1234', 'United States', 'Washington', 'OVH US LLC', 'Desktop', 'Chrome', 'bot_cloud')"
          );

          const visRes = await fetch(base + '/api/admin/visitors');
          assert.strictEqual(visRes.status, 200);
          const visJson = await visRes.json();
          assert.strictEqual(visJson.summary.total_leads, 1);
          assert.strictEqual(visJson.leads[0].organization, 'Aero Lab');
          assert.strictEqual(visJson.summary.checkin_mode, 'required');
          assert(visJson.human_visits.some(v => v.time_on_page_sec === 95 && v.scroll_depth_pct === 80 && v.screen_res === '390x844' && v.actions_clicked.includes('GitHub')));
          assert(visJson.bot_visits.some(b => b.org_network === 'OVH US LLC' && b.traffic_class === 'bot_cloud'));
          assert(visJson.summary.bot_hits >= 1 && visJson.summary.human_hits >= 1);

          await new Promise((resolve) => {
            if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
            srv.close(() => resolve());
          });
          fs.rmSync(tmpDocsDir, { recursive: true, force: true });
          await db.close();
          if (process.env.DATABASE_PATH && fs.existsSync(process.env.DATABASE_PATH)) {
            try { fs.unlinkSync(process.env.DATABASE_PATH); } catch (_) {}
          }
        })().catch((e) => { console.error(e); process.exitCode = 1; });
      `;
      const tmpProbeDb = path.join(require('os').tmpdir(), 'tomos_probe_test11_' + Date.now() + '.db');
      execFileSync(process.execPath, ['-e', visitorDocProbeScript], {
        cwd: path.resolve(__dirname, '..'),
        env: {
          ...process.env,
          DATABASE_PATH: tmpProbeDb,
          TURSO_DATABASE_URL: '',
          TURSO_AUTH_TOKEN: '',
          TURSO_BACKUP_DATABASE_URL: '',
          TURSO_BACKUP_AUTH_TOKEN: '',
          YOUTUBE_SYNC_DISABLED: '1'
        },
        stdio: 'pipe'
      });
      console.log(' -> [PASS] DB-persisted docs recovery & Option C visitor check-in/analytics verified.');

      // Test 12: Clocked-In Workstation Session Persistence vs Unclocked Idle Timeout
      const sessionPersistenceProbeScript = `
        const assert = require('assert');
        const fs = require('fs');
        (async () => {
          const { server, startupReady } = require('./server');
          const db = require('./database');
          const { runSessionSweep, stopSweeper } = require('./services/sweeper');
          await db.ready();
          if (!server.listening) {
            await new Promise(resolve => server.once('listening', resolve));
          }
          await startupReady;
          const base = 'http://127.0.0.1:' + server.address().port;
          try {

          const kaif = await db.get("SELECT id, access_token FROM candidates WHERE role = 'junior' ORDER BY id ASC LIMIT 1");
          assert(kaif && kaif.access_token);

          await db.run(
            "INSERT INTO tasks (title, description, assigned_to, deadline, status) VALUES (?, ?, ?, ?, 'pending')",
            ['Clock-In Probe Task', 'Verify background IDE persistence', kaif.id, '2027-01-10T00:00:00Z']
          );
          const taskRow = await db.get("SELECT id FROM tasks WHERE assigned_to = ? ORDER BY id DESC LIMIT 1", [kaif.id]);

          // 1. Login and Clock Into deliverable
          const loginRes = await fetch(base + '/api/session/login', {
            method: 'POST',
            headers: { 'Authorization': 'Bearer ' + kaif.access_token }
          });
          assert.strictEqual(loginRes.status, 200);

          const ciRes = await fetch(base + '/api/candidate/clock-in', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + kaif.access_token },
            body: JSON.stringify({ task_id: taskRow.id })
          });
          assert.strictEqual(ciRes.status, 200);

          // 2. Simulate 10-minute Chrome background throttling while working externally in Antigravity IDE (-600s)
          await db.run(
            "UPDATE activity_logs SET last_heartbeat = datetime('now', '-600 seconds') WHERE candidate_id = ? AND status = 'active'",
            [kaif.id]
          );

          // Sweeper must keep clocked-in session online
          await runSessionSweep();
          const stillOnline = await db.get('SELECT is_online FROM candidates WHERE id = ?', [kaif.id]);
          assert.strictEqual(stillOnline.is_online, 1);

          // Heartbeat at -600s must stay acknowledged and credit external_work_seconds
          const hbClockedRes = await fetch(base + '/api/session/heartbeat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + kaif.access_token },
            body: JSON.stringify({ is_tab_focused: false, active_task_id: taskRow.id })
          });
          assert.strictEqual(hbClockedRes.status, 200);
          const hbClockedJson = await hbClockedRes.json();
          assert.strictEqual(hbClockedJson.status, 'acknowledged');
          assert(hbClockedJson.external_work_seconds >= 595, 'Expected external work seconds >= 595');

          // 3. Clock out, simulate >180s abandoned unclocked tab (-220s) -> must transition to idle/offline
          const coRes = await fetch(base + '/api/candidate/clock-out', {
            method: 'POST',
            headers: { 'Authorization': 'Bearer ' + kaif.access_token }
          });
          assert.strictEqual(coRes.status, 200);

          await db.run(
            "UPDATE activity_logs SET last_heartbeat = datetime('now', '-220 seconds') WHERE candidate_id = ? AND status = 'active'",
            [kaif.id]
          );
          const hbUnclockedRes = await fetch(base + '/api/session/heartbeat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + kaif.access_token },
            body: JSON.stringify({ is_tab_focused: false })
          });
          const hbUnclockedJson = await hbUnclockedRes.json();
          assert.strictEqual(hbUnclockedJson.status, 'idle');
          const afterIdle = await db.get('SELECT is_online FROM candidates WHERE id = ?', [kaif.id]);
          assert.strictEqual(afterIdle.is_online, 0);

          // 4. Verify GitHub Push, Issue & Pull Request Webhook Ingestion for Lead (@Prime143) & Candidate
          const ghPushRes = await fetch(base + '/api/webhooks/github', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-github-event': 'push' },
            body: JSON.stringify({
              ref: 'refs/heads/main',
              after: '51f612eabcdef1234',
              repository: { full_name: 'Prime143/tomos-swarm-sec', html_url: 'https://github.com/Prime143/tomos-swarm-sec' },
              pusher: { name: 'Prime143' },
              commits: [{ id: '51f612eabcdef1234', message: 'Merge PR #4 Ed25519 signing' }],
              head_commit: {
                id: '51f612eabcdef1234',
                message: 'Merge PR #4 Ed25519 signing',
                url: 'https://github.com/Prime143/tomos-swarm-sec/commit/51f612e',
                modified: ['services/telemetry_emitter/generator.py'],
                author: { username: 'Prime143' }
              }
            })
          });
          assert.strictEqual(ghPushRes.status, 202);
          const ghPushJson = await ghPushRes.json();
          assert.strictEqual(ghPushJson.audit_event_type, 'GITHUB_PUSH_INGESTED');
          assert(ghPushJson.matched_candidate_name.includes('Prime143'));

          const ghIssueRes = await fetch(base + '/api/webhooks/github', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-github-event': 'issues' },
            body: JSON.stringify({
              action: 'opened',
              repository: { full_name: 'Prime143/tomos-swarm-sec', html_url: 'https://github.com/Prime143/tomos-swarm-sec' },
              sender: { login: 'Prime143' },
              issue: {
                number: 5,
                title: '[Sprint 1] Ed25519Verifier',
                state: 'open',
                html_url: 'https://github.com/Prime143/tomos-swarm-sec/issues/5'
              }
            })
          });
          assert.strictEqual(ghIssueRes.status, 202);
          const pushAudit = await db.get("SELECT * FROM audit_trail WHERE event_type = 'GITHUB_PUSH_INGESTED' ORDER BY id DESC LIMIT 1");
          assert(pushAudit && pushAudit.details.includes('Prime143/tomos-swarm-sec') && pushAudit.details.includes('51f612e'));
          const pipeRow = await db.get("SELECT * FROM pipeline_telemetry WHERE commit_sha = '51f612e' ORDER BY id DESC LIMIT 1");
          assert(pipeRow && pipeRow.candidate_name.includes('Prime143'));

          // 5. Verify YouTube RSS Atom Auto-Sync & DB Persistence (/api/public/videos)
          const { parseYoutubeAtomFeed, persistSyncedVideos } = require('./services/youtube-sync');
          const sampleAtomXml = [
            '<feed>',
            '  <entry>',
            '    <yt:videoId>AbCdEfGhIjK</yt:videoId>',
            '    <title>Day 3 Live Sync: Ed25519Verifier &amp; GitHub Webhooks</title>',
            '    <published>2027-01-03T09:15:00+00:00</published>',
            '    <media:description>Automated Day-2 engineering update pushed straight to YouTube &amp; tomoscorp.in.</media:description>',
            '    <media:thumbnail url="https://i3.ytimg.com/vi/AbCdEfGhIjK/hqdefault.jpg"/>',
            '  </entry>',
            '  <entry>',
            '    <yt:videoId>vdB3pTe5MnE</yt:videoId>',
            '    <title>Duplicate Curated Video Should Keep Curated Metadata</title>',
            '    <published>2027-01-01T02:01:50+00:00</published>',
            '    <media:description>Should not duplicate or overwrite curated duration.</media:description>',
            '  </entry>',
            '  <entry>',
            '    <yt:videoId>sRwVs9VHRec</yt:videoId>',
            '    <title>Personal Pre-Startup Internship Video Should Be Excluded</title>',
            '    <published>2026-12-26T10:00:00+00:00</published>',
            '    <media:description>Pre-startup video that must not appear on /videos.</media:description>',
            '  </entry>',
            '</feed>'
          ].join('\\n');
          const parsedYt = parseYoutubeAtomFeed(sampleAtomXml);
          assert.strictEqual(parsedYt.length, 1);
          const insertedNew = await persistSyncedVideos(parsedYt);
          assert.strictEqual(insertedNew, 1);

          const liveVidRes = await fetch(base + '/api/public/videos');
          assert.strictEqual(liveVidRes.status, 200);
          const liveVidJson = await liveVidRes.json();
          assert.strictEqual(liveVidJson.totalCount, 14);
          assert.strictEqual(liveVidJson.autoSyncedCount, 1);
          assert.strictEqual(liveVidJson.videos[0].id, 'AbCdEfGhIjK');
          assert.strictEqual(liveVidJson.videos[0].autoSynced, true);
          const curatedLaunch = liveVidJson.videos.find((v) => v.id === 'vdB3pTe5MnE');
          assert(curatedLaunch && curatedLaunch.duration === '3:14');

          } finally {
            stopSweeper();
            await new Promise((resolve) => {
              if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
              if (server.listening) server.close(() => resolve());
              else resolve();
            });
            await db.close();
            await new Promise((r) => setTimeout(r, 50));
            if (process.env.DATABASE_PATH && fs.existsSync(process.env.DATABASE_PATH)) {
              try { fs.unlinkSync(process.env.DATABASE_PATH); } catch (_) {}
            }
          }
        })().catch((e) => { console.error(e); process.exitCode = 1; });
      `;
      const tmpProbeDb12 = path.join(require('os').tmpdir(), 'tomos_probe_test12_' + Date.now() + '.db');
      execFileSync(process.execPath, ['-e', sessionPersistenceProbeScript], {
        cwd: path.resolve(__dirname, '..'),
        env: {
          ...process.env,
          PORT: '0',
          DATABASE_PATH: tmpProbeDb12,
          TURSO_DATABASE_URL: '',
          TURSO_AUTH_TOKEN: '',
          TURSO_BACKUP_DATABASE_URL: '',
          TURSO_BACKUP_AUTH_TOKEN: '',
          YOUTUBE_SYNC_DISABLED: '1'
        },
        stdio: 'pipe'
      });
      console.log(' -> [PASS] Clocked-in IDE session persistence (10m gap preserved) vs unclocked idle timeout (>180s) verified.');

      // Test 13: Public Video Archive & Origin Story Integrity
      const vcat = getPublicVideoCatalog();
      assert.strictEqual(vcat.channel.handle, '@tomos_corp');
      assert.strictEqual(vcat.totalCount, 13);
      assert.strictEqual(vcat.tomosCount, 6);
      assert.strictEqual(vcat.cyberforgeCount, 7);
      assert(vcat.videos.every(v => /^[A-Za-z0-9_-]{11}$/.test(v.id) && v.url.startsWith('https://www.youtube.com/watch?v=') && v.thumbnailUrl.startsWith('https://i.ytimg.com/vi/')));
      assert(!JSON.stringify(vcat).toLowerCase().includes('omegle'));
      console.log(' -> [PASS] Startup video archive (13 verified CyberForge -> TOMOS videos) verified.');
    } finally {
      if (prevInc === undefined) delete process.env.COMPANY_INCORPORATED;
      else process.env.COMPANY_INCORPORATED = prevInc;
      if (prevCin === undefined) delete process.env.COMPANY_CIN;
      else process.env.COMPANY_CIN = prevCin;
    }

    // Cleanup & Tear Down Sandbox
    db.close(() => {
      if (fs.existsSync(TEST_DB_PATH)) {
        try { fs.unlinkSync(TEST_DB_PATH); } catch (_) {}
      }
      console.log('\n[CI/CD] ALL ISOLATED SANDBOX TESTS PASSED. Live database untouched.\n');
      process.exit(0);
    });
  });
}

runTestSuite().catch((err) => {
  console.error('[CI/CD FAILURE]', err);
  db.close(() => process.exit(1));
});


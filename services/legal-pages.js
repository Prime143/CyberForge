/**
 * TOMOS Corporation — Legal, Privacy, Security & Compliance Pages
 *
 * Pre-incorporation aware templates rendering identical header & footer chrome
 * to all static public pages (index.html, projects.html, docs.html).
 */

const { getCompanyProfile } = require('../config/company');

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderLegalShell({ title, eyebrow, heading, subtitle, bodyHtml, activePath }) {
  const profile = getCompanyProfile();
  const canonicalUrl = `${profile.websiteUrl.replace(/\/$/, '')}${activePath || ''}`;

  const navLinks = [
    { href: '/', label: 'Company' },
    { href: '/#leadership', label: 'Team' },
    { href: '/#roadmap', label: 'Roadmap' },
    { href: '/projects', label: 'Projects' },
    { href: '/docs', label: 'Documentation' },
    { href: '/videos', label: 'Videos' },
    { href: '/compliance', label: 'Compliance' },
    { href: '/security', label: 'Security' }
  ];

  const desktopNavHtml = navLinks
    .map((item) => `<a href="${item.href}" class="nav-link ${activePath === item.href ? 'active' : ''}">${item.label}</a>`)
    .join('\n        ');

  const mobileNavHtml = navLinks
    .map((item) => `<a href="${item.href}" ${activePath === item.href ? 'class="active"' : ''}>${item.label}</a>`)
    .join('\n      ');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link rel="shortcut icon" href="/favicon.ico">
  <link rel="icon" type="image/png" sizes="48x48" href="/favicon-48x48.png">
  <link rel="icon" type="image/png" sizes="192x192" href="/favicon-192x192.png">
  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
  <title>${escapeHtml(title)} | ${escapeHtml(profile.displayName)}</title>
  <meta name="description" content="${escapeHtml(subtitle)}">
  <meta name="robots" content="index, follow">
  <link rel="canonical" href="${escapeHtml(canonicalUrl)}">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-root: #090908;
      --bg-surface: #121110;
      --bg-surface-elevated: #1c1a17;
      --border-subtle: rgba(230, 204, 178, 0.12);
      --border-strong: rgba(212, 175, 55, 0.28);
      --text-primary: #ffffff;
      --text-secondary: #d6cec2;
      --text-muted: #968d81;
      --accent-gold: #d4af37;
      --accent-gold-bright: #e6c67c;
      --accent-cyan: #22d3ee;
      --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      background-color: var(--bg-root);
      background-image:
        radial-gradient(circle at 50% 0%, rgba(34, 211, 238, 0.05), transparent 45%),
        radial-gradient(circle, rgba(230, 204, 178, 0.035) 1px, transparent 1px);
      background-size: 100% 100%, 28px 28px;
      color: var(--text-primary);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.65;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }

    header.top-nav {
      position: sticky;
      top: 0;
      z-index: 40;
      background: rgba(9, 9, 8, 0.94);
      backdrop-filter: blur(12px);
      border-bottom: 1px solid var(--border-subtle);
    }
    .nav-inner {
      max-width: 1200px;
      margin: 0 auto;
      padding: 0.78rem 1.5rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
    }
    .brand-group {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      text-decoration: none;
    }
    .brand-mark { font-size: 15px; font-weight: 700; color: var(--text-primary); letter-spacing: 0.03em; }
    .brand-tag {
      font-family: var(--font-mono);
      font-size: 10px;
      color: var(--accent-cyan);
      background: rgba(34, 211, 238, 0.08);
      border: 1px solid rgba(34, 211, 238, 0.28);
      padding: 2px 7px;
      border-radius: 3px;
    }
    .nav-menu {
      display: flex;
      align-items: center;
      gap: 1.15rem;
      flex-wrap: wrap;
    }
    .nav-link {
      color: var(--text-secondary);
      text-decoration: none;
      font-size: 13px;
      font-weight: 500;
      transition: color 0.15s;
    }
    .nav-link:hover, .nav-link.active { color: var(--accent-gold-bright); }
    .btn-primary-nav {
      background: rgba(212, 175, 55, 0.14);
      border: 1px solid rgba(212, 175, 55, 0.4);
      color: var(--accent-gold-bright);
      padding: 0.42rem 0.9rem;
      border-radius: 4px;
      text-decoration: none;
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
    }
    .btn-primary-nav:hover { background: rgba(212, 175, 55, 0.24); color: #ffffff; }
    .mobile-nav-strip {
      display: none;
      gap: 0.85rem;
      padding: 0.5rem 1rem 0.65rem;
      border-top: 1px solid var(--border-subtle);
      overflow-x: auto;
      white-space: nowrap;
    }
    .mobile-nav-strip a {
      color: var(--text-secondary);
      text-decoration: none;
      font-size: 12px;
      font-weight: 500;
    }
    .mobile-nav-strip a.active { color: var(--accent-gold-bright); }

    main.legal-container {
      max-width: 980px;
      width: 100%;
      margin: 0 auto;
      padding: 2.25rem 1.25rem 3.5rem;
      flex: 1;
    }
    .page-header {
      border-bottom: 1px solid var(--border-subtle);
      padding-bottom: 1.25rem;
      margin-bottom: 1.5rem;
    }
    .eyebrow {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--accent-cyan);
      letter-spacing: 0.06em;
      margin-bottom: 0.4rem;
    }
    h1 {
      font-size: 28px;
      font-weight: 700;
      color: var(--text-primary);
      letter-spacing: -0.02em;
      margin-bottom: 0.5rem;
    }
    .page-subtitle {
      color: var(--text-secondary);
      font-size: 14px;
      max-width: 820px;
    }
    .notice-banner {
      background: rgba(212, 175, 55, 0.07);
      border: 1px solid rgba(212, 175, 55, 0.28);
      border-left: 3px solid var(--accent-gold);
      border-radius: 6px;
      padding: 0.9rem 1.1rem;
      margin-bottom: 1.5rem;
      font-size: 12px;
      color: var(--text-secondary);
    }
    .legal-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: 6px;
      padding: 1.4rem 1.5rem;
      margin-bottom: 1.25rem;
    }
    .legal-card h2 {
      font-size: 16px;
      font-weight: 600;
      color: var(--text-primary);
      margin-bottom: 0.75rem;
      border-bottom: 1px solid var(--border-subtle);
      padding-bottom: 0.45rem;
    }
    .legal-card p, .legal-card li {
      color: var(--text-secondary);
      font-size: 13px;
      line-height: 1.65;
    }
    .legal-card ul {
      padding-left: 1.25rem;
      margin-top: 0.4rem;
      display: grid;
      gap: 0.45rem;
    }
    .kv-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr));
      gap: 0.85rem;
      margin-top: 0.5rem;
    }
    .kv-item {
      background: var(--bg-root);
      border: 1px solid var(--border-subtle);
      border-radius: 4px;
      padding: 0.75rem 0.9rem;
    }
    .kv-label {
      font-family: var(--font-mono);
      font-size: 10px;
      color: var(--text-muted);
      letter-spacing: 0.04em;
      text-transform: uppercase;
      margin-bottom: 0.2rem;
    }
    .kv-val {
      font-size: 13px;
      font-weight: 500;
      color: var(--text-primary);
      word-break: break-word;
    }
    code {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--accent-cyan);
      background: rgba(34, 211, 238, 0.08);
      padding: 1px 5px;
      border-radius: 3px;
    }
    a.inline-link {
      color: var(--accent-cyan);
      text-decoration: underline;
    }
    footer.statutory-footer {
      border-top: 1px solid var(--border-strong);
      background: rgba(9, 9, 8, 0.98);
      padding: 1.85rem 1.5rem;
      font-size: 12px;
      color: var(--text-muted);
      margin-top: auto;
    }
    .footer-inner {
      max-width: 1200px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .footer-top {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 1rem;
    }
    .footer-links {
      display: flex;
      flex-wrap: wrap;
      gap: 0.85rem 1.25rem;
    }
    .footer-links a {
      color: var(--text-secondary);
      text-decoration: none;
    }
    .footer-links a:hover { color: var(--accent-cyan); }
    .footer-statutory-line {
      font-size: 11px;
      color: var(--text-muted);
      border-top: 1px solid var(--border-subtle);
      padding-top: 0.7rem;
      line-height: 1.6;
    }
    @media (max-width: 900px) {
      .nav-menu { display: none; }
      .mobile-nav-strip { display: flex; }
    }
    @media (max-width: 640px) {
      .brand-tag { display: none; }
      h1 { font-size: 22px; }
    }
  </style>
</head>
<body>
  <header class="top-nav">
    <div class="nav-inner">
      <a href="/" class="brand-group">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M12 2L20 6V12C20 17.2 16.6 20.9 12 22C7.4 20.9 4 17.2 4 12V6L12 2Z" stroke="#22d3ee" stroke-width="1.6"/>
          <path d="M12 7L15.5 12L12 17L8.5 12L12 7Z" fill="#e6c67c"/>
        </svg>
        <span class="brand-mark">${escapeHtml(profile.displayName)}</span>
        <span class="brand-tag">THREAT OVERSIGHT &amp; SECURITY</span>
      </a>

      <nav class="nav-menu" aria-label="Primary navigation">
        ${desktopNavHtml}
      </nav>

      <div>
        <a href="/docs" class="btn-primary-nav">Public Docs &rarr;</a>
      </div>
    </div>

    <nav class="mobile-nav-strip" aria-label="Mobile quick navigation">
      ${mobileNavHtml}
    </nav>
  </header>

  <main class="legal-container">
    <div class="page-header">
      <div class="eyebrow">${escapeHtml(eyebrow)}</div>
      <h1>${escapeHtml(heading)}</h1>
      <p class="page-subtitle">${escapeHtml(subtitle)}</p>
    </div>

    <div class="notice-banner">
      <strong>${escapeHtml(profile.brandAttribution)}</strong> &middot; ${escapeHtml(profile.entityStatusLine)}<br>
      ${escapeHtml(profile.legalNotice)}
    </div>

    ${bodyHtml}
  </main>

  <footer class="statutory-footer">
    <div class="footer-inner">
      <div class="footer-top">
        <div>
          <strong style="color:var(--text-primary);">${escapeHtml(profile.brandAttribution)}</strong> &middot;
          <span style="font-size:11px; color:var(--text-secondary);">${escapeHtml(profile.tagline)}</span><br>
          <span style="font-size:11px; color:var(--text-secondary);">${escapeHtml(profile.entityStatusLine)}</span>
        </div>
        <div class="footer-links">
          <a href="/projects">Projects</a>
          <a href="/docs">Documentation</a>
          <a href="/videos">Videos</a>
          <a href="/compliance">Compliance</a>
          <a href="/privacy">Privacy Policy</a>
          <a href="/terms">Terms of Use</a>
          <a href="/security">Security Policy</a>
          <a href="/.well-known/security.txt">security.txt</a>
          <a href="${escapeHtml(profile.repositoryUrl)}" target="_blank" rel="noopener" style="color:var(--accent-cyan);">GitHub Repository &nearr;</a>
        </div>
      </div>
      <div class="footer-statutory-line">
        Location: ${escapeHtml(profile.registeredOffice)} &middot;
        Jurisdiction: ${escapeHtml(profile.jurisdiction)} &middot;
        Contact: <a href="mailto:${escapeHtml(profile.contactEmail)}" class="inline-link">${escapeHtml(profile.contactEmail)}</a> &middot;
        Grievance Officer: ${escapeHtml(profile.grievanceOfficer)}<br>
        ${escapeHtml(profile.copyright)}
      </div>
      <div style="font-size:11px; color:var(--text-muted);">
        Analytics &amp; Transparency Notice: Page views and file downloads log browser category, referrer domain, coarse city/network metadata, and an irreversible HMAC-hashed IP. Identifying contact details are stored only upon voluntary submission via Evaluator Check-In. See our <a href="/privacy" class="inline-link">Privacy Policy</a> for retention and deletion details.
      </div>
    </div>
  </footer>
</body>
</html>`;
}

function renderCompliancePage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Disclosures & Governance',
    eyebrow: '// ENTITY STATUS & ENGINEERING GOVERNANCE',
    heading: 'Project Disclosures & Engineering Governance',
    subtitle: 'Entity formation status, applied technical engineering standards, and grievance contact details for TOMOS Corporation.',
    activePath: '/compliance',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Entity Formation &amp; Operating Disclosures</h2>
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">Operating Name</div>
            <div class="kv-val">${escapeHtml(profile.brandAttribution)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">${profile.incorporationStatus ? 'Registered Legal Entity' : 'Proposed Entity Name'}</div>
            <div class="kv-val">${escapeHtml(profile.registeredName)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Registration / CIN Status</div>
            <div class="kv-val" style="font-family:var(--font-mono);">${escapeHtml(profile.cin)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Incorporation Status</div>
            <div class="kv-val">${profile.incorporationStatus ? 'Active Incorporated Entity' : 'Pre-incorporation stage — MCA registration in progress'}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Operating Location &amp; Jurisdiction</div>
            <div class="kv-val">${escapeHtml(profile.registeredOffice)} &middot; ${escapeHtml(profile.jurisdiction)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Official Contact</div>
            <div class="kv-val">${escapeHtml(profile.contactEmail)} &middot; ${escapeHtml(profile.phone)}</div>
          </div>
        </div>
      </section>

      <section class="legal-card">
        <h2>2. Applied Engineering &amp; Verification Practices</h2>
        <ul>
          <li><strong>DO-326A / ED-202A Process Principles (Project Swarm-Sec):</strong> Separation between untrusted telemetry links and flight-stack execution via Ed25519 signature checks, sliding-window sequence validation, and 3D kinematic jump thresholds. Project Swarm-Sec is open-source research software and is not certified avionics hardware/software.</li>
          <li><strong>CI Path-Guard Isolation:</strong> Pull requests on <code>Prime143/tomos-swarm-sec</code> run automated diff checks restricting contributors to assigned module directories prior to merge.</li>
          <li><strong>Structured Operational Logging:</strong> Authentication events, role changes, and documentation uploads write ISO-8601 UTC audit rows with credential fields scrubbed before persistence and periodic replication to an isolated backup Turso database. Logs are stored in application SQL tables and are not cryptographically hash-chained at the storage layer.</li>
          <li><strong>India DPDP Act, 2023 Alignment:</strong> Visitor analytics omit raw public IP storage via HMAC hashing, while Evaluator Check-In captures identity fields strictly on voluntary submission with deletion rights.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. Grievance Redressal Officer</h2>
        <p>
          Questions regarding platform security, incorporation disclosures, or personal data rights may be addressed to:
        </p>
        <div class="kv-grid" style="margin-top:0.85rem;">
          <div class="kv-item">
            <div class="kv-label">Grievance Officer</div>
            <div class="kv-val">${escapeHtml(profile.grievanceOfficer)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Contact Channels</div>
            <div class="kv-val"><a href="mailto:${escapeHtml(profile.email)}" class="inline-link">${escapeHtml(profile.email)}</a> &middot; <a href="mailto:${escapeHtml(profile.contactEmail)}" class="inline-link">${escapeHtml(profile.contactEmail)}</a></div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Response Window</div>
            <div class="kv-val">Acknowledgment within 24 hours; formal resolution target within 15 working days.</div>
          </div>
        </div>
      </section>
    `
  });
}

function renderPrivacyPage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Privacy Policy (India DPDP Act, 2023)',
    eyebrow: '// DIGITAL PERSONAL DATA PROTECTION ACT, 2023 COMPLIANCE',
    heading: 'Privacy Policy & Visitor Analytics Notice',
    subtitle: 'Transparent summary of data collected from public website visitors, documentation downloaders, and internal team contributors, including retention periods and deletion rights.',
    activePath: '/privacy',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Data Fiduciary Identity</h2>
        <p>
          The Data Fiduciary responsible for processing personal data on <strong>https://tomoscorp.in</strong> is <strong>${escapeHtml(profile.displayName)}</strong> (${escapeHtml(profile.entityStatusLine)}), led by ${escapeHtml(profile.grievanceOfficer)} in ${escapeHtml(profile.jurisdiction)}.
        </p>
      </section>

      <section class="legal-card">
        <h2>2. Data Processed: Public Visitors vs. Contributors</h2>
        <ul>
          <li><strong>Passive Website Visits &amp; Documentation Downloads:</strong> When you load <code>/</code>, <code>/projects</code>, <code>/docs</code>, or download a public file, our server logs the requested path, referrer source (e.g., YouTube, LinkedIn, GitHub, Direct), device/browser family, coarse geolocation/network organization (city, country, ISP/ASN name), and an irreversible HMAC-SHA256 hashed IP identifier. Raw public visitor IP addresses are not stored in the analytics table. Automated crawler user-agents are filtered out.</li>
          <li><strong>Voluntary Evaluator Check-In:</strong> When you submit the Evaluator Check-In form before downloading technical briefs, we store only the details you choose to enter (Name, Organization/Lab, Role, Contact Email, optional Purpose, downloaded document reference, and consent timestamp). Unless check-in is toggled to required for a protected brief, visitors may skip check-in via <em>Continue Without Details</em>.</li>
          <li><strong>Authorized Engineering Contributors:</strong> Team contributors authenticated into internal portals have their name, GitHub handle, PR/CI webhook events, and session timestamps recorded for project coordination.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. Access Control &amp; Zero Commercial Sharing</h2>
        <p>
          Analytics records and Evaluator Check-In submissions are accessible solely to the Project Lead and Data Fiduciary Administrator (<strong>${escapeHtml(profile.grievanceOfficer)}</strong>) via authenticated administrative controls. Records are replicated only to our primary and backup cloud databases (Turso) for resilience.
        </p>
        <p style="margin-top:0.55rem;">
          TOMOS Corporation does <strong>not</strong> sell personal data, run third-party ad-tech trackers or cookies, or share contact emails with external marketers.
        </p>
      </section>

      <section class="legal-card">
        <h2>4. Retention Schedule</h2>
        <ul>
          <li><strong>Passive Traffic Telemetry (<code>site_visits</code>):</strong> Retained for up to <strong>90 days</strong> for aggregate traffic and automated-scanner filtering, then purged on scheduled cleanup.</li>
          <li><strong>Evaluator Check-In Records (<code>visitor_leads</code>):</strong> Retained for up to <strong>180 days</strong> or deleted sooner upon verified Data Principal erasure request.</li>
          <li><strong>Contributor Audit &amp; Security Events:</strong> Retained during active project participation and for <strong>180 days</strong> post-completion for security review before deletion.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>5. Rights &amp; How to Request Deletion (DPDP Act, 2023)</h2>
        <p>Under the Digital Personal Data Protection Act, 2023, every Data Principal holds the right to access, correct, withdraw consent, or erase their personal data:</p>
        <ul>
          <li><strong>How to Request Deletion or Access:</strong> Email <a href="mailto:${escapeHtml(profile.email)}" class="inline-link">${escapeHtml(profile.email)}</a> or <a href="mailto:${escapeHtml(profile.contactEmail)}" class="inline-link">${escapeHtml(profile.contactEmail)}</a> with the subject line <code>DPDP Erasure Request</code> and include the email address used during check-in (or the approximate visit date/organization).</li>
          <li><strong>Resolution Timeline:</strong> Requests are acknowledged within <strong>24 hours</strong> and verified deletions are executed across both primary and backup databases within <strong>15 working days</strong> (typically within 72 hours). Unresolved grievances may be escalated to the <strong>Data Protection Board of India</strong>.</li>
          <li><strong>Breach Notification:</strong> Confirmed personal data incidents affecting Data Principals will be notified promptly with remediation steps within 72 hours of confirmation.</li>
        </ul>
      </section>
    `
  });
}

function renderTermsPage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Terms of Use & Acceptable Use Policy',
    eyebrow: '// PLATFORM ACCESS & LAB TOOL SAFETY',
    heading: 'Terms of Use & Acceptable Use Policy',
    subtitle: 'Conditions governing public website access, authorized team accounts, lab security tooling, and intellectual property.',
    activePath: '/terms',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Scope &amp; Portal Access</h2>
        <p>
          By accessing public pages or authorized engineering consoles operated by <strong>${escapeHtml(profile.displayName)}</strong> (${escapeHtml(profile.registeredName)} — pre-incorporation project), you agree to abide by these Terms and applicable laws of India. Internal contributor and administration routes remain strictly restricted privileges.
        </p>
      </section>

      <section class="legal-card">
        <h2>2. Credential Hygiene</h2>
        <ul>
          <li>Contributor access tokens and administrative API keys are assigned per individual and must not be shared or committed to source repositories.</li>
          <li>Attempts to bypass authentication, lockout guards, or RBAC boundaries result in immediate token revocation.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. Lab Adversary Tooling Restriction</h2>
        <p>Visitors and contributors MUST NOT:</p>
        <ul>
          <li>Execute denial-of-service floods, credential stuffing, or intrusive scanning outside the good-faith boundaries of our <a href="/security" class="inline-link">Security Policy</a>.</li>
          <li>Run adversary harnesses (such as <code>services/adversary_harness/mitm_proxy.py</code>) against any third-party drone, radio link, or network outside local lab/SITL environments.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>4. Governing Law &amp; Jurisdiction</h2>
        <p>
          These Terms are governed by the laws of the Republic of India, with exclusive jurisdiction in the competent courts of <strong>${escapeHtml(profile.jurisdiction)}</strong>. Open-source components published under <code>Prime143/tomos-swarm-sec</code> remain subject to their repository license notice.
        </p>
      </section>
    `
  });
}

function renderSecurityPage() {
  const profile = getCompanyProfile();
  return renderLegalShell({
    title: 'Security Policy & Disclosure',
    eyebrow: '// COORDINATED VULNERABILITY DISCLOSURE & SAFE HARBOR',
    heading: 'Security Policy & Vulnerability Disclosure',
    subtitle: 'Safe Harbor protections, contact channels, scope boundaries, and response targets for independent security researchers.',
    activePath: '/security',
    bodyHtml: `
      <section class="legal-card">
        <h2>1. Coordinated Disclosure Channel</h2>
        <p>
          Report suspected security issues directly to <a href="mailto:${escapeHtml(profile.email)}" class="inline-link">${escapeHtml(profile.email)}</a> (published in RFC 9116 format at <a href="/.well-known/security.txt" class="inline-link">/.well-known/security.txt</a>). Include clear reproduction steps and affected URLs or modules, and allow reasonable remediation time prior to public disclosure.
        </p>
      </section>

      <section class="legal-card">
        <h2>2. Safe Harbor</h2>
        <p>
          ${escapeHtml(profile.displayName)} will not pursue legal action against researchers conducting good-faith vulnerability discovery who:
        </p>
        <ul>
          <li>Avoid accessing, modifying, or exfiltrating personal data beyond minimal proof-of-concept demonstration.</li>
          <li>Avoid volumetric Denial-of-Service (DoS), spam, social engineering, or physical interference.</li>
        </ul>
      </section>

      <section class="legal-card">
        <h2>3. Scope &amp; Triage Targets</h2>
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">In-Scope Assets</div>
            <div class="kv-val"><code>https://tomoscorp.in</code> web routes, public API endpoints, authentication controls, and <code>Prime143/tomos-swarm-sec</code>.</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Initial Triage Target</div>
            <div class="kv-val">24–48 hour acknowledgment for High/Critical issues; fix verification scheduled in active sprint cycle.</div>
          </div>
        </div>
      </section>
    `
  });
}

function renderSecurityTxt(req) {
  const profile = getCompanyProfile();
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const host = req.get('host') || 'tomoscorp.in';
  const origin = `${proto}://${host}`;
  const expires = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();

  return [
    '# TOMOS Corporation — Vulnerability Disclosure Contact (RFC 9116)',
    '# Initial triage response target: 24-48 hours',
    `Contact: mailto:${profile.email}`,
    `Expires: ${expires}`,
    'Preferred-Languages: en',
    `Canonical: ${origin}/.well-known/security.txt`,
    `Policy: ${origin}/security`,
    `Acknowledgments: ${origin}/security`,
    ''
  ].join('\n');
}

module.exports = {
  renderCompliancePage,
  renderPrivacyPage,
  renderTermsPage,
  renderSecurityPage,
  renderSecurityTxt
};
